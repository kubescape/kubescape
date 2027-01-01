package cautils

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/olmbundle"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/valyala/fastjson"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"sigs.k8s.io/kustomize/kyaml/resid"
)

const (
	// maxTerraformFileBytes is the default fallback limit matching DefaultMaxFileSize.
	maxTerraformFileBytes = DefaultMaxFileSize
)

var (
	// ErrTerraformFileNotRegular is returned when a Terraform file is not a regular file.
	ErrTerraformFileNotRegular = errors.New("terraform file is not a regular file")
	// ErrTerraformFileTooLarge is returned when a Terraform file exceeds the maximum allowed size.
	ErrTerraformFileTooLarge = errors.New("terraform file exceeds maximum size limit")
)

// readTerraformFile returns the contents of the Terraform file at path, reading at most
// getMaxFileSize() bytes (configurable via KUBESCAPE_MAX_FILE_SIZE, defaulting to
// DefaultMaxFileSize) so that reading remains bounded.
func readTerraformFile(path string) ([]byte, error) {
	return filesizelimit.ReadBoundedFile(path, ErrTerraformFileNotRegular, ErrTerraformFileTooLarge)
}

// IsTerraformDirectory reports whether path is a directory with configuration
// files of Terraform or OpenTofu.
func IsTerraformDirectory(path string) bool {
	return isTerraformDirectory(path)
}

func isTerraformDirectory(path string) bool {
	if !isDir(path) {
		return false
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && IsTerraformFile(e.Name()) && !isHiddenTerraformFile(e.Name()) {
			return true
		}
	}
	return false
}

// IsTerraformFile reports whether path is a configuration file of Terraform
// (.tf or .tf.json) or of OpenTofu, which reads .tofu and .tofu.json files as
// well.
func IsTerraformFile(path string) bool {
	return terraformFileExtension(path) != ""
}

// terraformFileExtension returns the extension of a configuration file, such
// as .tf or .tf.json, and an empty string for any other file.
func terraformFileExtension(path string) string {
	name, syntax := strings.CutSuffix(path, terraformJSONSuffix)
	ext := filepath.Ext(name)
	if ext != terraformExtension && ext != opentofuExtension {
		return ""
	}
	if syntax {
		ext += terraformJSONSuffix
	}
	return ext
}

// isHiddenTerraformFile reports whether Terraform ignores a configuration file
// because its name starts with a dot.
func isHiddenTerraformFile(name string) bool {
	return strings.HasPrefix(name, ".")
}

const terraformExtension = ".tf"

// opentofuExtension is the extension of the files only OpenTofu reads. They
// have the same syntax as .tf files.
const opentofuExtension = ".tofu"

// terraformConfigurationEntries returns the entries of directory dir that are
// configuration files, the paths of the ones that lead out of workspaceDir
// (when it is set), and the names of the .tf files left out. Like OpenTofu, it
// leaves out main.tf when there is a main.tofu, which takes its place, and
// main.tf.json when there is a main.tofu.json. A
// main.tofu that leads out of the workspace is not read, so it doesn't take
// the place of main.tf.
func terraformConfigurationEntries(dir, workspaceDir string, entries []os.DirEntry) (files []os.DirEntry, outside, replaced []string) {
	var contained []os.DirEntry
	tofu := map[string]bool{}
	for _, entry := range entries {
		if !IsTerraformFile(entry.Name()) || isHiddenTerraformFile(entry.Name()) {
			continue
		}
		if f := filepath.Join(dir, entry.Name()); workspaceDir != "" && !pathcontainment.IsPathContained(workspaceDir, f) {
			outside = append(outside, f)
			continue
		}
		contained = append(contained, entry)
		if strings.HasPrefix(terraformFileExtension(entry.Name()), opentofuExtension) && !entry.IsDir() {
			tofu[entry.Name()] = true
		}
	}
	for _, entry := range contained {
		ext := terraformFileExtension(entry.Name())
		if syntax, ok := strings.CutPrefix(ext, terraformExtension); ok && tofu[strings.TrimSuffix(entry.Name(), ext)+opentofuExtension+syntax] {
			replaced = append(replaced, entry.Name())
			continue
		}
		files = append(files, entry)
	}
	return files, outside, replaced
}

type TerraformDirectory struct {
	path         string
	workspaceDir string
	// sourceLocations holds the resource block location of each workload of
	// the last GetWorkloads call, by workload path.
	sourceLocations map[string]SourceLocation
	// moduleInputs, when set, are the values a module block passes to this
	// directory. They take the place of its tfvars files, which Terraform
	// reads for the root module only.
	moduleInputs *terraformModuleInputs
	// moduleInstance names the module call that renders this directory, see
	// SourceLocation.Instance. It is empty for a root module.
	moduleInstance string
	// moduleCalls are the module blocks with a local source found by the
	// last GetWorkloads call.
	moduleCalls []terraformModuleCall
	// outsideFiles are the files the last GetWorkloads call left out because
	// they lead out of workspaceDir.
	outsideFiles []string
	// indexOffsets continue the workload index of each file across renders
	// of the same module, so every call keeps its own workload paths.
	indexOffsets map[string]int
	// rootDir is the directory of the root module that leads to this one. It is
	// empty for a root module.
	rootDir string
	// input is the folder that the files expressions read must be in. It is
	// empty when that is this directory.
	input string
	// filter has the scan's exclusions.
	filter *PathFilter
}

func NewTerraformDirectory(path string, workspaceOpt ...string) *TerraformDirectory {
	td := &TerraformDirectory{path: path}
	if len(workspaceOpt) > 0 {
		td.workspaceDir = workspaceOpt[0]
	}
	return td
}

// GetWorkloads extracts embedded K8s manifests from resource "kubernetes_manifest" and
// "kubectl_manifest" blocks.
// Literals, built-in functions, locals, and var.x references resolved from a
// same-module default, an auto-loaded tfvars file or, for a module rendered
// through a local module call, the values the call passes are evaluated —
// deliberately not a full Terraform evaluator (see LoadResourcesFromTerraform doc).
func (td *TerraformDirectory) GetWorkloads(path string) (map[string][]workloadinterface.IMetadata, []error) {
	td.sourceLocations = make(map[string]SourceLocation)
	td.moduleCalls = nil
	td.outsideFiles = nil
	path = filepath.Clean(path)
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, []error{err}
	}

	parser := hclparse.NewParser()
	var errs []error
	entries, outside, replaced := terraformConfigurationEntries(path, td.workspaceDir, entries)
	for _, f := range outside {
		logger.L().Warning("Skipping Terraform file outside workspace root", helpers.String("path", f), helpers.String("workspace", td.workspaceDir))
	}
	td.outsideFiles = append(td.outsideFiles, outside...)
	for _, name := range replaced {
		logger.L().Warning("Skipping Terraform file because OpenTofu reads the .tofu file with the same name instead", helpers.String("path", filepath.Join(path, name)))
	}
	// Override files (override.tf, *_override.tf and the like) are merged into the primary
	// files rather than read as configuration of their own, as in Terraform.
	// os.ReadDir lists entries sorted by name, the order Terraform applies
	// override files in.
	var files, overrideFiles []*hcl.File
	var parsedPaths []string
	for _, entry := range entries {
		f := filepath.Join(path, entry.Name())
		// Let the reader report invalid entries, including directories.
		content, readErr := readTerraformFile(f)
		if readErr != nil {
			errs = append(errs, fmt.Errorf("reading %s: %w", f, readErr))
			continue
		}
		file, diags := parseTerraformFile(parser, content, f)
		if diags.HasErrors() {
			errs = append(errs, fmt.Errorf("parsing %s: %w", f, diags))
			continue
		}
		if isTerraformOverrideFile(f) {
			overrideFiles = append(overrideFiles, file)
			continue
		}
		files = append(files, file)
		parsedPaths = append(parsedPaths, f)
	}

	merged, overrideErrs := applyTerraformOverrides(files, overrideFiles)
	errs = append(errs, overrideErrs...)
	files = merged.files

	varDefaults := map[string]cty.Value{}
	declared := map[string]terraformVariable{}
	for _, file := range files {
		collectVariableDefaults(file.Body, varDefaults, declared)
	}
	applyTerraformVariableOverrides(merged.variables, varDefaults, declared)
	if td.moduleInputs != nil {
		errs = append(errs, applyTerraformModuleInputs(*td.moduleInputs, declared, varDefaults)...)
	} else if len(files) > 0 {
		outsideFiles, varFileErrs := applyTerraformVarFiles(parser, path, td.workspaceDir, declared, varDefaults)
		td.outsideFiles = append(td.outsideFiles, outsideFiles...)
		errs = append(errs, varFileErrs...)
	}
	sensitivity := newTerraformSensitivity(declared, varDefaults, td.moduleInputs)
	moduleFiles := td.files(path)
	locals, localExpressions := resolveLocals(files, varDefaults, sensitivity, moduleFiles)
	evalCtx := newTerraformEvalContext(varDefaults, locals, moduleFiles)
	sensitivity.bind(evalCtx)
	references := terraformReferenceChecker{localExpressions: localExpressions, moduleCtx: evalCtx, declaredVariables: declared, sourceSizes: merged.sourceSizes, sensitivity: sensitivity}
	td.moduleCalls = collectTerraformModuleCalls(files, path, evalCtx, references)
	for i := range td.moduleCalls {
		td.moduleCalls[i].inputs.usesFiles = moduleFiles.used
	}

	workloads := map[string][]workloadinterface.IMetadata{}
	for i, file := range files {
		manifests, fileErrs := extractKubernetesManifestResources(file.Body, evalCtx, references)
		errs = append(errs, fileErrs...)

		typedManifests, typedErrs := extractTypedResourceManifests(file.Body, evalCtx, references)
		errs = append(errs, typedErrs...)
		for _, manifest := range typedManifests {
			// A resource with unresolved values is reported through its
			// *terraformResourceError instead of being scanned incomplete.
			if !manifest.incomplete {
				manifests = append(manifests, manifest)
			}
		}

		src := parsedPaths[i]
		manifests, invalidErrs := decodeTerraformManifests(src, manifests)
		errs = append(errs, invalidErrs...)
		offset := td.indexOffsets[src]
		if td.indexOffsets != nil {
			td.indexOffsets[src] += len(manifests)
		}
		for j, manifest := range manifests {
			workloadPath := terraformWorkloadPath(src, offset+j)
			// List items share the enclosing manifest's workload path, and so do
			// the objects of a ClusterServiceVersion.
			location := manifest.source.SourceLocation
			location.Instance = td.moduleInstance + manifest.resource + location.Instance
			if _, list, _ := listEnvelopeKind(manifest.object); !list && !olmbundle.Is(manifest.object) {
				location.tree = manifest.source
			}
			location.sensitiveFields = terraformWorkloadFields(manifest.object, manifest.sensitiveFields)
			td.sourceLocations[workloadPath] = location
			for _, w := range manifest.workloads {
				if td.workspaceDir != "" && !pathcontainment.IsPathContained(td.workspaceDir, src) {
					continue
				}
				lw := localworkload.NewLocalWorkload(w.GetObject())
				lw.SetPath(workloadPath)
				workloads[src] = append(workloads[src], lw)
			}
		}
	}
	// Any file of the module can be the first with an expression that reads one.
	for workloadPath, location := range td.sourceLocations {
		location.UsesFiles = moduleFiles.used
		td.sourceLocations[workloadPath] = location
	}
	return workloads, errs
}

// files returns the files that the expressions of the module in dir can read.
func (td *TerraformDirectory) files(dir string) *terraformFiles {
	rootDir, input := td.rootDir, td.input
	if rootDir == "" {
		rootDir = dir
	}
	if input == "" {
		input = dir
	}
	roots := []string{input}
	if td.workspaceDir != "" {
		roots = append(roots, td.workspaceDir)
	}
	files := newTerraformFiles(rootDir, dir, roots, td.filter)
	files.used = td.moduleInputs != nil && td.moduleInputs.usesFiles
	return files
}

// decodeTerraformManifests reads the Kubernetes objects of the manifests from
// the file src. A resource with a manifest that isn't one, such as a List whose
// items are no array, is left out with all its instances and returned as an
// error, like a resource that can't be resolved. Entries of an object that can't
// be read are returned as an error too, but the rest of the object is kept.
func decodeTerraformManifests(src string, manifests []terraformManifest) ([]terraformManifest, []error) {
	var errs []error
	invalid := map[string]bool{}
	for i := range manifests {
		data, err := json.Marshal(manifests[i].object)
		if err == nil {
			manifests[i].workloads, err = ReadFile(data, JSON_FILE_FORMAT)
		}
		if _, list, _ := listEnvelopeKind(manifests[i].object); list && len(manifests[i].sensitiveFields) > 0 {
			// A parameter of a Template can be written as a number or a date,
			// which has another text in JSON. It can name a field, and the
			// sensitive ones are found by their name.
			if read, err := fastjson.ParseBytes(data); err == nil {
				manifests[i].object = convertFastjsonToMap(read)
			}
		}
		resource := manifests[i].resource
		switch {
		case err == nil:
		case onlySchemaErrors(err):
			// A schema error leaves nothing out of the scan, even when the
			// manifest is an empty list and so has no workloads.
			logger.L().Warning("Terraform manifest does not match the Kubernetes schema", helpers.String("resource", resource), helpers.Error(err))
		case OnlySkippedEntries(err):
			errs = append(errs, &terraformResourceError{resource: resource, entriesOnly: true,
				err: fmt.Errorf("%s: entries of %s can't be read: %w", src, resource, err)})
		default:
			invalid[resource] = true
			errs = append(errs, &terraformResourceError{resource: resource, invalid: true,
				err: fmt.Errorf("%s: %s is not a valid Kubernetes object: %w", src, resource, err)})
		}
	}
	return slices.DeleteFunc(manifests, func(manifest terraformManifest) bool { return invalid[manifest.resource] }), errs
}

// terraformManifestShapeError says what the manifest attribute holds instead of
// an object.
func terraformManifestShapeError(attr *hcl.Attribute, val cty.Value) error {
	switch {
	case val.IsNull():
		return fmt.Errorf("%s: manifest must be an object, not null", attr.Range)
	case val.Type() == cty.String:
		return fmt.Errorf("%s: manifest must be an object, not string; use yamldecode() or jsondecode() for a manifest written as text", attr.Range)
	default:
		return fmt.Errorf("%s: manifest must be an object, not %s", attr.Range, val.Type().FriendlyName())
	}
}

// collectVariableDefaults walks top-level `variable "x" { default = ... }` blocks
// and records the default so resource blocks can resolve var.x references.
// Every declared variable is recorded with its type constraint so tfvars values
// are only accepted for declared variables and converted the way Terraform does.
func collectVariableDefaults(body hcl.Body, defaults map[string]cty.Value, declared map[string]terraformVariable) {
	schema := &hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "variable", LabelNames: []string{"name"}},
		},
	}
	content, _, _ := body.PartialContent(schema)
	for _, block := range content.Blocks {
		if len(block.Labels) == 0 {
			continue
		}
		name := block.Labels[0]
		attrSchema := &hcl.BodySchema{
			Attributes: []hcl.AttributeSchema{{Name: "default"}, {Name: "type"}, {Name: "nullable"}, {Name: "sensitive"}},
		}
		attrContent, _, _ := block.Body.PartialContent(attrSchema)
		variable := newTerraformVariable(attrContent.Attributes["type"])
		if attr, ok := attrContent.Attributes["nullable"]; ok {
			if nonNullable, ok := terraformVariableNonNullable(attr); ok {
				variable.nonNullable = nonNullable
			}
		}
		if attr, ok := attrContent.Attributes["sensitive"]; ok {
			variable.sensitive = terraformVariableSensitive(attr)
		}
		if attr, ok := attrContent.Attributes["default"]; ok {
			if val, diags := attr.Expr.Value(nil); !diags.HasErrors() {
				if val, err := variable.convert(val); err == nil {
					defaults[name] = val
					variable.defaultVal = val
				}
			}
		}
		declared[name] = variable
	}
}

// terraformVariableNonNullable reads a variable's nullable argument, reporting
// whether it is set to false. As in Terraform, a value that converts to bool,
// such as "false", is accepted; ok is false when the value isn't a known bool
// after conversion.
func terraformVariableNonNullable(attr *hcl.Attribute) (nonNullable, ok bool) {
	nullable, ok := terraformVariableBool(attr)
	return ok && !nullable, ok
}

// terraformVariableSensitive reads a variable's sensitive argument. Terraform
// rejects a value that isn't a known bool; the variable is then taken to be
// sensitive.
func terraformVariableSensitive(attr *hcl.Attribute) bool {
	sensitive, ok := terraformVariableBool(attr)
	return sensitive || !ok
}

func terraformVariableBool(attr *hcl.Attribute) (value, ok bool) {
	val, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || !val.IsWhollyKnown() || val.IsNull() {
		return false, false
	}
	val, err := convert.Convert(val, cty.Bool)
	if err != nil || !val.IsKnown() || val.IsNull() {
		return false, false
	}
	return val.True(), true
}

// terraformManifestAttributes are the resources that hold a whole Kubernetes
// object, with the attribute it is in. The kubernetes provider takes an object,
// the kubectl provider takes YAML text.
var terraformManifestAttributes = map[string]string{
	"kubernetes_manifest": "manifest",
	"kubectl_manifest":    "yaml_body",
}

// kubectlManifestObject returns the Kubernetes object in the text of a
// yaml_body. The provider reads the text like kubectl reads a file, not like
// yamldecode(): 0400 is an octal number. So it is read like a YAML file here.
func kubectlManifestObject(text string) (map[string]interface{}, error) {
	docs, err := splitYAMLDocuments([]byte(text))
	if err != nil {
		return nil, err
	}
	var object map[string]interface{}
	for _, doc := range docs {
		if err := checkYAMLSize(doc, maxTerraformFunctionSize); err != nil {
			return nil, err
		}
		var decoded any
		if err := unmarshalWholeDocument(doc, &decoded); err != nil {
			return nil, err
		}
		converted, err := convertYamlToJson(decoded)
		if err != nil {
			return nil, err
		}
		if converted == nil {
			continue
		}
		fields, ok := converted.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("it must be the YAML of an object")
		}
		if object != nil {
			return nil, fmt.Errorf("it must have one YAML document, a kubectl_manifest applies one object")
		}
		// As in readYamlFile, a document that doesn't match the schema can
		// have the booleans of YAML 1.1, such as yes.
		if validateManifestAgainstScheme(fields) != nil {
			if reparsed, ok := reparseAsYAML11(doc); ok && validateManifestAgainstScheme(reparsed) == nil {
				fields = reparsed
			}
		}
		object = fields
	}
	if object == nil {
		return nil, fmt.Errorf("it has no Kubernetes object")
	}
	return object, nil
}

// kubectlManifestFields is kubectlManifestObject for the value of a yaml_body.
// If a part of the text is sensitive, every field of the object is, and an error
// has no details, as the YAML parser can quote the text in it.
func kubectlManifestFields(attr *hcl.Attribute, evalCtx *hcl.EvalContext, val cty.Value, sensitivity *terraformSensitivity) (map[string]interface{}, error) {
	text, err := convert.Convert(val, cty.String)
	if err == nil && text.IsNull() {
		err = fmt.Errorf("it is null")
	}
	sensitive := sensitivity.value(attr.Expr, evalCtx, val).ContainsMarked()
	var object map[string]interface{}
	if err == nil {
		object, err = kubectlManifestObject(text.AsString())
		if err != nil && sensitive {
			err = fmt.Errorf("it is not the YAML of one object, the details are left out because it has a sensitive value")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", attr.Range, attr.Name, err)
	}
	if sensitive {
		markAllTerraformFields(object)
	}
	return object, nil
}

// isClusterScopedKind reports whether objects of a built-in kind live in no
// namespace.
func isClusterScopedKind(apiVersion, kind string) bool {
	group, version := resid.ParseGroupVersion(apiVersion)
	return resid.NewGvk(group, version, kind).IsClusterScoped()
}

// overrideTerraformNamespace sets the namespace of a kubectl_manifest that has
// an override_namespace. As in the provider, an empty one changes nothing, and
// neither does any value for a cluster-scoped object. So the value isn't
// needed for such an object, and the object is scanned even when the value
// can't be resolved.
func overrideTerraformNamespace(object map[string]interface{}, attr *hcl.Attribute, evalCtx *hcl.EvalContext, reference terraformReferenceChecker) error {
	if attr == nil {
		return nil
	}
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	if isClusterScopedKind(apiVersion, kind) {
		return nil
	}
	val, diags := attr.Expr.Value(evalCtx)
	if diags.HasErrors() {
		return diags
	}
	val, _ = val.UnmarkDeep()
	if !val.IsWhollyKnown() || reference.hasUnresolvableVariables(attr.Expr, evalCtx) {
		return fmt.Errorf("%s contains unresolved references", attr.Name)
	}
	if val.IsNull() {
		return nil
	}
	val, err := convert.Convert(val, cty.String)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", attr.Range, attr.Name, err)
	}
	if val.AsString() == "" {
		return nil
	}
	metadata, ok := object["metadata"].(map[string]interface{})
	if !ok {
		metadata = map[string]interface{}{}
		object["metadata"] = metadata
	}
	metadata["namespace"] = val.AsString()
	return nil
}

// extractKubernetesManifests finds resource "kubernetes_manifest" "x" { manifest = {...} }
// and resource "kubectl_manifest" "x" { yaml_body = "..." } blocks and returns
// each manifest as a plain Go map, ready for json.Marshal.
// A resource with count or for_each gives one manifest per known instance. A
// manifest, count or for_each that can't be resolved leaves out only that
// resource, and is returned as a *terraformResourceError so the loader reports
// it, like a typed resource. references checks count and for_each for
// unresolved references, including ones hidden in locals.
func extractKubernetesManifests(body hcl.Body, evalCtx *hcl.EvalContext, references ...terraformReferenceChecker) ([]map[string]interface{}, []error) {
	manifests, errs := extractKubernetesManifestResources(body, evalCtx, references...)
	return terraformManifestObjects(manifests), errs
}

// extractKubernetesManifestResources is extractKubernetesManifests, keeping
// the source range of the resource block each manifest came from.
func extractKubernetesManifestResources(body hcl.Body, evalCtx *hcl.EvalContext, references ...terraformReferenceChecker) ([]terraformManifest, []error) {
	var reference terraformReferenceChecker
	if len(references) > 0 {
		reference = references[0]
	}
	var errs []error
	schema := &hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "resource", LabelNames: []string{"type", "name"}},
		},
	}
	content, _, _ := body.PartialContent(schema)

	var manifests []terraformManifest
	for _, block := range content.Blocks {
		if len(block.Labels) < 2 {
			continue
		}
		resourceType := block.Labels[0]
		manifestAttribute, ok := terraformManifestAttributes[resourceType]
		if !ok {
			continue
		}
		attrSchema := &hcl.BodySchema{
			Attributes: []hcl.AttributeSchema{{Name: manifestAttribute}, {Name: "count"}, {Name: "for_each"}},
		}
		if resourceType == "kubectl_manifest" {
			attrSchema.Attributes = append(attrSchema.Attributes, hcl.AttributeSchema{Name: "override_namespace"})
		}
		attrContent, _, _ := block.Body.PartialContent(attrSchema)
		attr, ok := attrContent.Attributes[manifestAttribute]
		if !ok {
			continue
		}
		var sourceSize int
		if synBody, ok := block.Body.(*hclsyntax.Body); ok {
			sourceSize = reference.sourceSize(synBody, synBody.SrcRange.End.Byte-synBody.SrcRange.Start.Byte)
		}
		path := resourceType + "." + block.Labels[1]
		reference.sensitivity.startBlock()
		instances, err := terraformResourceInstances(attrContent.Attributes["count"], attrContent.Attributes["for_each"],
			evalCtx, reference, path, sourceSize)
		if err != nil {
			errs = append(errs, &terraformResourceError{resource: path, err: err})
			continue
		}
		// Like a typed resource, the resource is left out when any of its
		// instances can't be resolved or isn't an object, so it is never
		// reported as skipped while part of it is scanned.
		var converted []terraformManifest
		leftOut := false
		for _, instanceCtx := range instances {
			val, diags := attr.Expr.Value(instanceCtx)
			checkReferences := len(attr.Expr.Variables()) > 0 || hasUnavailableTerraformFunctions(attr.Expr, instanceCtx)
			if diags.HasErrors() || !val.IsWhollyKnown() || (checkReferences && reference.hasUnresolvableVariables(attr.Expr, instanceCtx)) {
				var err error = diags
				if !diags.HasErrors() {
					err = fmt.Errorf("%s contains unresolved references", manifestAttribute)
				}
				errs = append(errs, &terraformResourceError{resource: path, err: err})
				leftOut = true
				continue
			}
			var m map[string]interface{}
			var invalid error
			if resourceType == "kubectl_manifest" {
				m, invalid = kubectlManifestFields(attr, instanceCtx, val, reference.sensitivity)
			} else if object, ok := ctyToGo(val).(map[string]interface{}); ok {
				m = object
				reference.sensitivity.markFields(m, attr.Expr, instanceCtx, val)
			} else {
				invalid = terraformManifestShapeError(attr, val)
			}
			if invalid != nil {
				errs = append(errs, &terraformResourceError{resource: path, invalid: true, err: invalid})
				leftOut = true
				continue
			}
			sensitiveFields := reference.sensitivity.takeFields(m)
			if err := overrideTerraformNamespace(m, attrContent.Attributes["override_namespace"], instanceCtx, reference); err != nil {
				errs = append(errs, &terraformResourceError{resource: path, err: err})
				leftOut = true
				continue
			}
			source := newTerraformLocation(block.DefRange)
			source.Instance = terraformInstanceKey(instanceCtx)
			source.expression(attr.Expr, instanceCtx)
			converted = append(converted, terraformManifest{resource: path, object: m, source: source, sensitiveFields: sensitiveFields})
		}
		if !leftOut {
			manifests = append(manifests, converted...)
		}
	}
	return manifests, errs
}

// ctyToGo converts a cty.Value into plain Go types (map[string]interface{}, []interface{},
// string, float64, bool, nil) so it can be json.Marshal'd. Unresolved/unknown values
// (e.g. references to things we didn't evaluate) become nil rather than erroring, so one
// unresolved field doesn't drop the whole manifest.
func ctyToGo(v cty.Value) interface{} {
	if v.IsNull() || !v.IsKnown() {
		return nil
	}
	t := v.Type()
	switch {
	case t.IsObjectType() || t.IsMapType():
		out := map[string]interface{}{}
		for k, val := range v.AsValueMap() {
			out[k] = ctyToGo(val)
		}
		return out
	case t.IsTupleType() || t.IsListType() || t.IsSetType():
		// Not a nil slice, which is null in JSON: a List without items is valid.
		out := []interface{}{}
		for _, val := range v.AsValueSlice() {
			out = append(out, ctyToGo(val))
		}
		return out
	case t == cty.String:
		return v.AsString()
	case t == cty.Bool:
		return v.True()
	case t == cty.Number:
		return json.Number(v.AsBigFloat().Text('f', -1))
	default:
		return nil
	}
}
