package cautils

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/opa-utils/reporthandling"
	"gopkg.in/yaml.v3"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/kustomize/api/konfig"
	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/resid"
)

// TraceKustomizePatch inspects the Kustomize directory that rendered resource to
// determine if any of the finding paths were introduced or modified by an overlay patch.
// If an identifiable patch is found, it returns the patch file's path relative to
// the scan root (e.g. "overlay/patch.yaml" or "overlay/kustomization.yaml").
// If no patch modifies the given paths, it returns "".
func TraceKustomizePatch(resource workloadinterface.IMetadata, paths []string, source reporthandling.Source) string {
	if resource == nil || len(paths) == 0 {
		return ""
	}
	if source.FileType != reporthandling.SourceTypeKustomizeDirectory || source.KustomizeDirectoryName == "" {
		return ""
	}

	cleanPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		cp := CleanFindingPath(p)
		if cp != "" {
			cleanPaths = append(cleanPaths, cp)
		}
	}
	if len(cleanPaths) == 0 {
		return ""
	}

	kustFile := selectedKustomizationFile(source.KustomizeDirectoryName)
	if kustFile == "" {
		return ""
	}
	contents, err := readKustomizationFile(kustFile)
	if err != nil {
		return ""
	}
	var kustomization types.Kustomization
	if err := kustomization.Unmarshal(contents); err != nil {
		return ""
	}

	// Unify all patches in Kustomize application order:
	// 1. patchesStrategicMerge (legacy)
	// 2. patches (modern), before name, label and annotation transformers
	// 3. patchesJson6902 (legacy), after those transformers
	var allPatches []types.Patch

	for _, smp := range kustomization.PatchesStrategicMerge { //nolint:staticcheck // SA1019: legacy patchesStrategicMerge must still be traced for backwards compatibility
		pStr := string(smp)
		candidate := filepath.Clean(filepath.Join(source.KustomizeDirectoryName, filepath.FromSlash(pStr)))
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			allPatches = append(allPatches, types.Patch{Path: pStr})
		} else {
			allPatches = append(allPatches, types.Patch{Patch: pStr})
		}
	}

	allPatches = append(allPatches, kustomization.Patches...)
	beforeTransformers := len(allPatches)
	allPatches = append(allPatches, kustomization.PatchesJson6902...) //nolint:staticcheck // trace legacy patches

	// Walk backwards. Once a possible writer cannot be resolved, reporting an
	// earlier writer would be just as misleading as reporting the uncertain one.
	if len(kustomization.Replacements) != 0 || len(kustomization.Transformers) != 0 {
		return ""
	}
	// Patches also select by the name and namespace a nested base or component
	// gave the resource first, which this directory alone cannot reveal.
	nestedInput := len(kustomization.Components) != 0
	inputs := append(slices.Clone(kustomization.Resources), kustomization.Bases...) //nolint:staticcheck // Legacy bases are still nested inputs.
	for _, entry := range inputs {
		path, err := pathcontainment.ResolveContainedPath(source.KustomizeDirectoryName, entry)
		if err != nil {
			nestedInput = true
			continue
		}
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			nestedInput = true
		}
	}
	hiddenOrigin := nestedInput
	legacyLabels := len(kustomization.CommonLabels) != 0 //nolint:staticcheck // Legacy commonLabels still changes patch selection metadata.
	metadataKnown := true
	identityKnown := true
	originalName := resource.GetName()
	if kustomization.NamePrefix != "" || kustomization.NameSuffix != "" {
		switch {
		case resource.GetKind() == "Namespace", resource.GetKind() == "CustomResourceDefinition", resource.GetKind() == "APIService" && strings.HasPrefix(resource.GetApiVersion(), "apiregistration.k8s.io/"):
			// Kustomize skips these built-in identities when adding affixes.
		default:
			name, ok := strings.CutPrefix(originalName, kustomization.NamePrefix)
			if !ok {
				return ""
			}
			originalName, ok = strings.CutSuffix(name, kustomization.NameSuffix)
			if !ok || originalName == "" {
				return ""
			}
		}
	}
	orgName := originalName
	var org workloadinterface.IMetadata
	if hiddenOrigin {
		if org = recordedOrigin(source, resource, originalName); org != nil {
			// The recorded file gives the first name and the rendered one the
			// last. A base chain that renames twice keeps a middle name that
			// only merge patches select, and that case is still not traced.
			hiddenOrigin = false
			orgName = org.GetName()
		}
	}
	// The replica transformer runs after every patch and selects by any name
	// the resource has had. An entry that may name it decides the count.
	// Names a nested base gave it between its origin and this overlay are
	// never recorded, so a nested input only rules entries out by count.
	if slices.ContainsFunc(cleanPaths, func(p string) bool { return pointerMatchesPath([]string{"spec", "replicas"}, p) }) {
		spec, _ := resource.GetObject()["spec"].(map[string]any)
		names := []string{orgName, originalName, kustomization.NamePrefix + originalName, resource.GetName()}
		for _, r := range kustomization.Replicas {
			if fmt.Sprint(spec["replicas"]) != strconv.FormatInt(r.Count, 10) {
				continue // this entry did not set the rendered count
			}
			if nestedInput || slices.Contains(names, r.Name) || patchesMayRename(source.KustomizeDirectoryName, kustFile, allPatches) {
				return ""
			}
		}
	}
	for i := len(allPatches) - 1; i >= 0; i-- {
		patch := allPatches[i]
		if i == beforeTransformers-1 && (len(kustomization.Labels) != 0 || legacyLabels || len(kustomization.CommonAnnotations) != 0) {
			metadataKnown = false
		}
		path, docs, err := patchDocuments(source.KustomizeDirectoryName, kustFile, patch)
		if err != nil {
			return ""
		}
		matched, shifted, maybe := false, false, false
		for _, doc := range docs {
			if len(docs) > 1 {
				// Kustomize reads JSON operations from the first document only.
				// Only strategic-merge mappings can be traced across documents.
				var mapping map[string]any
				if err := yaml.Unmarshal(doc, &mapping); err != nil || mapping == nil {
					return ""
				}
			}
			if patchMayChangeIdentity(patch, doc) {
				identityKnown = false
				metadataKnown = false
			}
			match, shift, err := patchMatchesPaths(doc, patch.Target, resource, originalName, cleanPaths)
			if err != nil {
				return ""
			}
			if !match && patch.Target == nil && orgName != originalName {
				// Merge patches select by any name the resource has had.
				match, _, _ = patchMatchesPaths(doc, nil, resource, orgName, cleanPaths)
			}
			if !match && hiddenOrigin && patch.Target == nil {
				// It may name an original identity we cannot see.
				anyName, _, _ := patchMatchesPaths(doc, nil, resource, "", cleanPaths)
				maybe = maybe || anyName
			}
			matched = matched || match
			shifted = shifted || shift
		}
		if !matched && !shifted {
			if maybe {
				return ""
			}
			continue
		}
		selection := resource
		target := patch.Target
		if target == nil && !identityKnown {
			return ""
		}
		if target != nil && target.Namespace != "" && i < beforeTransformers && kustomization.Namespace != "" {
			// The rendered namespace may differ from the one used for selection.
			return ""
		}
		if target != nil && (!identityKnown || (!metadataKnown && (target.LabelSelector != "" || target.AnnotationSelector != ""))) {
			// A direct resource is exactly the input to the first overlay patch.
			// For intermediate or composed resources we cannot reconstruct the
			// selection metadata reliably from either end of the build.
			if i != 0 || i >= beforeTransformers || len(kustomization.Components) != 0 {
				return ""
			}
			selection = directPatchInput(kustomization.Resources, source, resource, originalName)
			if selection == nil {
				return ""
			}
		}
		if target != nil && len(kustomization.BuildMetadata) != 0 && selectsBuildMetadata(target) {
			return ""
		}
		if target != nil && target.Namespace != "" && org != nil {
			// Kustomize also accepts the namespace the resource started with.
			if sel, err := types.NewSelectorRegex(target); err == nil && sel.MatchNamespace(kustomizeID(org, orgName).EffectiveNamespace()) {
				original := *target
				original.Namespace = ""
				target = &original
			}
		}
		if matchKustomizeTarget(target, selection, originalName) ||
			(target != nil && orgName != originalName && matchKustomizeTarget(target, selection, orgName)) ||
			(i >= beforeTransformers && matchKustomizeTarget(target, selection, resource.GetName())) {
			if !matched {
				// The patch moved the element to this index, so neither it nor
				// an earlier patch to the same index is known to have written it.
				return ""
			}
			return formatRelativePatchPath(source.Path, path)
		}
		if hiddenOrigin && target != nil {
			anyIdentity := *target
			anyIdentity.Name, anyIdentity.Namespace = "", ""
			if matchKustomizeTarget(&anyIdentity, selection, originalName) {
				return ""
			}
		}
	}
	return ""
}

// patchDocuments loads the YAML documents of a patch and the path to report
// for it: its own file, or the kustomization that inlines it.
func patchDocuments(dir, kustFile string, patch types.Patch) (string, [][]byte, error) {
	data, path := []byte(patch.Patch), kustFile
	if patch.Path != "" {
		resolved, err := pathcontainment.ResolveContainedPath(dir, filepath.FromSlash(patch.Path))
		if err != nil {
			return "", nil, err
		}
		if data, err = readKustomizationFile(resolved); err != nil {
			return "", nil, err
		}
		path = filepath.Join(dir, filepath.FromSlash(patch.Path))
	}
	docs, err := splitYAMLDocuments(data)
	return path, docs, err
}

// patchMayChangeIdentity reports whether a patch document could rename the
// resource or change its kind.
func patchMayChangeIdentity(patch types.Patch, doc []byte) bool {
	return !isPatchDocumentProvablySafe(doc) || (patch.Options != nil && (patch.Options.AllowNameChange || patch.Options.AllowKindChange))
}

// patchesMayRename reports whether any patch could give the resource a name
// that neither end of the build shows. An unreadable patch counts as one.
func patchesMayRename(dir, kustFile string, patches []types.Patch) bool {
	for _, patch := range patches {
		_, docs, err := patchDocuments(dir, kustFile, patch)
		if err != nil || slices.ContainsFunc(docs, func(doc []byte) bool { return patchMayChangeIdentity(patch, doc) }) {
			return true
		}
	}
	return false
}

// recordedOrigin reads the resource as written in its recorded origin file,
// before any kustomization renamed it. It needs a single plausible document.
func recordedOrigin(source reporthandling.Source, rendered workloadinterface.IMetadata, name string) workloadinterface.IMetadata {
	if source.Path == "" || source.RelativePath == "" {
		return nil
	}
	origin, err := pathcontainment.ResolveContainedPath(source.Path, source.RelativePath)
	if err != nil {
		return nil
	}
	data, err := readKustomizationFile(origin)
	if err != nil {
		return nil
	}
	docs, err := splitYAMLDocuments(data)
	if err != nil {
		return nil
	}
	var named, others []workloadinterface.IMetadata
	for _, doc := range docs {
		var obj map[string]any
		if err := yaml.Unmarshal(doc, &obj); err != nil || obj == nil {
			continue
		}
		input := workloadinterface.NewWorkloadObj(obj)
		if input.GetKind() != rendered.GetKind() || input.GetApiVersion() != rendered.GetApiVersion() {
			continue
		}
		if input.GetName() == name {
			named = append(named, input)
		} else {
			others = append(others, input)
		}
	}
	switch {
	case len(named) == 1:
		return named[0]
	case len(named) == 0 && len(others) == 1:
		return others[0]
	}
	return nil
}

// kustomizeTransformationsAnnotation is where buildMetadata: [transformerAnnotations]
// records the transformers that changed a resource.
const kustomizeTransformationsAnnotation = "alpha.config.kubernetes.io/transformations"

// selectsBuildMetadata reports whether a selector reads metadata that Kustomize
// writes after the whole build or tracks internally, so the rendered value
// says nothing about what the patch saw. An unparsable selector counts as one.
func selectsBuildMetadata(target *types.Selector) bool {
	reads := func(selector string, keys ...string) bool {
		if selector == "" {
			return false
		}
		sel, err := labels.Parse(selector)
		if err != nil {
			return true
		}
		requirements, _ := sel.Requirements()
		return slices.ContainsFunc(requirements, func(r labels.Requirement) bool { return slices.Contains(keys, r.Key()) })
	}
	return reads(target.LabelSelector, konfig.ManagedbyLabelKey) ||
		reads(target.AnnotationSelector, kustomizeOriginAnnotation, kustomizeTransformationsAnnotation)
}

// directPatchInput identifies a single input document from the recorded origin
// or, for directory-only evidence, from the sole declared resource and its identity.
func directPatchInput(resources []string, source reporthandling.Source, rendered workloadinterface.IMetadata, name string) workloadinterface.IMetadata {
	if source.Path == "" || source.RelativePath == "" {
		return nil
	}
	origin, err := pathcontainment.ResolveContainedPath(source.Path, source.RelativePath)
	if err != nil {
		return nil
	}
	// With selectors, origin tracking can retain only the directory. Its
	// sole direct input can still be identified by its Kubernetes identity.
	directory, err := pathcontainment.ResolveContainedPath(source.KustomizeDirectoryName, ".")
	if err != nil {
		return nil
	}
	singleInput := len(resources) == 1 && origin == directory
	for _, entry := range resources {
		path, err := pathcontainment.ResolveContainedPath(source.KustomizeDirectoryName, entry)
		if err != nil || (!singleInput && path != origin) {
			continue
		}
		data, err := readKustomizationFile(path)
		if err != nil {
			return nil
		}
		docs, err := splitYAMLDocuments(data)
		if err != nil || len(docs) != 1 {
			return nil
		}
		var obj map[string]any
		if err := yaml.Unmarshal(docs[0], &obj); err != nil {
			return nil
		}
		input := workloadinterface.NewWorkloadObj(obj)
		if input.GetName() == name && (!singleInput || input.GetNamespace() == rendered.GetNamespace()) && input.GetKind() == rendered.GetKind() && input.GetApiVersion() == rendered.GetApiVersion() {
			return input
		}
	}
	return nil
}

// CleanFindingPath extracts the raw dot-notation field path from an evidence entry,
// stripping current value markers, container names, line numbers, or assignment values,
// and one optional leading dot. A path with more than one leading dot is malformed and
// yields "", since parsing the result would strip the next dot too.
func CleanFindingPath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "@ ") {
		return ""
	}
	if idx := strings.Index(p, " (current: "); idx >= 0 {
		p = p[:idx]
	}
	if idx := strings.Index(p, " ("); idx >= 0 {
		p = p[:idx]
	}
	p = strings.TrimSpace(pathparse.TruncateAtValueSeparator(p))
	if strings.HasPrefix(p, ".") {
		return ""
	}
	return p
}

func getMetadataMap(resource workloadinterface.IMetadata, key string) map[string]string {
	if resource == nil {
		return nil
	}
	obj := resource.GetObject()
	if obj == nil {
		return nil
	}
	meta, ok := obj["metadata"].(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := meta[key].(map[string]any)
	if !ok {
		return nil
	}
	res := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			res[k] = s
		}
	}
	return res
}

// kustomizeID is the Kustomize identity of resource under name.
func kustomizeID(resource workloadinterface.IMetadata, name string) resid.ResId {
	group, version := resid.ParseGroupVersion(resource.GetApiVersion())
	return resid.NewResIdWithNamespace(resid.NewGvk(group, version, resource.GetKind()), name, resource.GetNamespace())
}

func matchKustomizeTarget(target *types.Selector, resource workloadinterface.IMetadata, name string) bool {
	if target == nil {
		return true
	}
	selector, err := types.NewSelectorRegex(target)
	if err != nil {
		return false
	}
	id := kustomizeID(resource, name)
	if !selector.MatchName(name) || !selector.MatchGvk(id.Gvk) || !selector.MatchNamespace(id.EffectiveNamespace()) {
		return false
	}
	if target.LabelSelector != "" {
		sel, err := labels.Parse(target.LabelSelector)
		if err != nil || !sel.Matches(labels.Set(getMetadataMap(resource, "labels"))) {
			return false
		}
	}
	if target.AnnotationSelector != "" {
		sel, err := labels.Parse(target.AnnotationSelector)
		if err != nil || !sel.Matches(labels.Set(getMetadataMap(resource, "annotations"))) {
			return false
		}
	}
	return true
}

// matchYamlHeader reports whether a merge patch header selects resource under
// name. An empty name accepts any patch name.
func matchYamlHeader(yamlObj map[string]any, resource workloadinterface.IMetadata, name string) bool {
	if k, ok := yamlObj["kind"].(string); ok && k != "" && !strings.EqualFold(k, resource.GetKind()) {
		return false
	}
	if apiVer, ok := yamlObj["apiVersion"].(string); ok && apiVer != "" {
		if !strings.EqualFold(apiVer, resource.GetApiVersion()) {
			return false
		}
	}
	if meta, ok := yamlObj["metadata"].(map[string]any); ok {
		if n, ok := meta["name"].(string); ok && n != "" && name != "" && n != name {
			return false
		}
		if ns, ok := meta["namespace"].(string); ok && strings.TrimSpace(ns) != "" && resource.GetNamespace() != "" && strings.TrimSpace(ns) != resource.GetNamespace() {
			return false
		}
	}
	return true
}

// jsonPatchOp is the part of a JSON 6902 operation that says where it applies.
type jsonPatchOp struct {
	Op   string `json:"op" yaml:"op"`
	Path string `json:"path" yaml:"path"`
	From string `json:"from" yaml:"from"`
}

// patchMatchesPaths reports whether a patch document writes any of the finding
// paths. If it writes none of them, shifted reports whether it instead moved a
// different list element to an index one of them goes through.
func patchMatchesPaths(patchData []byte, target *types.Selector, resource workloadinterface.IMetadata, name string, cleanPaths []string) (matched, shifted bool, err error) {
	var ops []jsonPatchOp
	if err := yaml.Unmarshal(patchData, &ops); err == nil && len(ops) > 0 && ops[0].Path != "" {
		for _, cp := range cleanPaths {
			// The last operation to affect a path decides it.
			for _, op := range slices.Backward(ops) {
				writes, shifts := op.effectOn(cp)
				if writes {
					return true, false, nil
				}
				if shifts {
					shifted = true
					break
				}
			}
		}
		return false, shifted, nil
	}

	var obj map[string]any
	if err := yaml.Unmarshal(patchData, &obj); err != nil {
		return false, false, err
	}
	if target == nil && !matchYamlHeader(obj, resource, name) {
		return false, false, nil
	}
	for _, cp := range cleanPaths {
		if yamlDefinesField(obj, cp, resource) {
			return true, false, nil
		}
	}
	return false, false, nil
}

// effectOn reports whether the operation writes the value at a finding path, or
// shifts a different list element to an index the path goes through.
func (op jsonPatchOp) effectOn(path string) (writes, shifts bool) {
	pointer := splitJSONPointer(op.Path)
	switch strings.ToLower(op.Op) {
	case "test":
		return false, false
	case "remove":
		shifts = shiftsPathIndex(pointer, path, true)
	case "add", "copy", "move":
		shifts = shiftsPathIndex(pointer, path, false)
	}
	if shifts {
		return false, true
	}
	if pointerMatchesPath(pointer, path) {
		return true, false
	}
	// A move also removes its source.
	if strings.EqualFold(op.Op, "move") {
		from := splitJSONPointer(op.From)
		if shiftsPathIndex(from, path, true) {
			return false, true
		}
		if pointerMatchesPath(from, path) {
			return true, false
		}
		return false, strings.Contains(op.From, "/-") && negativeMoveMayAffectPath(from, path)
	}
	return false, false
}

// Later patches can change list lengths. Try the finding's own indexes as
// possible matches, but never credit a move based on a guessed index.
func negativeMoveMayAffectPath(from []string, path string) bool {
	segments, err := pathparse.ParsePath(path)
	if err != nil {
		return false
	}
	for _, seg := range segments {
		if seg.Index < 0 {
			continue
		}
		for i := 1; i < len(from); i++ {
			index, err := strconv.Atoi(from[i])
			if err == nil && index < 0 && from[i-1] == seg.Key {
				from[i] = strconv.Itoa(seg.Index)
			}
		}
	}
	return pointerMatchesPath(from, path) || shiftsPathIndex(from, path, true)
}

// shiftsPathIndex reports whether removing or inserting the list element at
// pointer changes which element a list index in path refers to. Removing an
// element shifts its own index and those after it. An inserted element is itself
// at its index, so only those after it shift.
func shiftsPathIndex(pointer []string, path string, remove bool) bool {
	segments, err := pathparse.ParsePath(path)
	if err != nil || len(pointer) == 0 {
		return false
	}
	list := pointer[:len(pointer)-1]
	// Not a number: a map key, or "-", which appends and shifts nothing.
	index, err := strconv.Atoi(pointer[len(pointer)-1])
	if err != nil {
		return false
	}
	var prefix []string
	for _, seg := range segments {
		prefix = append(prefix, seg.Key)
		if seg.Index < 0 {
			continue
		}
		if hasSuffix(list, prefix) {
			// Kustomize counts negative indexes from the end: -1 is the last
			// element, and any other may be before this one.
			return index != -1 && (index < seg.Index || (remove && index == seg.Index))
		}
		prefix = append(prefix, strconv.Itoa(seg.Index))
	}
	return false
}

// splitJSONPointer splits a JSON pointer into its decoded segments. A numeric
// segment stays as written: the pointer alone does not say whether it is a list
// index or a map key.
func splitJSONPointer(ptr string) []string {
	ptr = strings.TrimPrefix(ptr, "/")
	if ptr == "" {
		return nil
	}
	parts := strings.Split(ptr, "/")
	for i, seg := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
	}
	return parts
}

// pointerMatchesPath reports whether a decoded JSON pointer and a finding path
// are equal, or one ends with the other. An indexed path segment stands for two
// pointer segments, its key and its index, and is never split by a suffix. A
// pointer to a map or list that encloses the finding also matches, since writing
// it writes the finding too. A malformed path matches nothing.
func pointerMatchesPath(pointer []string, path string) bool {
	segments, err := pathparse.ParsePath(path)
	if err != nil || len(segments) == 0 || len(pointer) == 0 {
		return false
	}
	var suffix []string
	for _, seg := range slices.Backward(segments) {
		if seg.Index >= 0 {
			suffix = slices.Insert(suffix, 0, seg.Key, strconv.Itoa(seg.Index))
		} else {
			suffix = slices.Insert(suffix, 0, seg.Key)
		}
		if slices.Equal(pointer, suffix) {
			return true
		}
	}
	if hasSuffix(pointer, suffix) {
		return true
	}
	// Enclosing values are compared from the start of the path: a shorter
	// suffix such as metadata.labels could belong to another object. Until the
	// path enters a list, the pointer must be equal to the prefix, because a key
	// such as spec also ends pointers to other objects.
	var prefix []string
	inList := false
	for _, seg := range segments {
		prefix = append(prefix, seg.Key)
		inList = inList || seg.Index >= 0
		if slices.Equal(pointer, prefix) || (inList && hasSuffix(pointer, prefix)) {
			return true
		}
		if seg.Index >= 0 {
			prefix = append(prefix, strconv.Itoa(seg.Index))
			if hasSuffix(pointer, prefix) {
				return true
			}
		}
	}
	return false
}

func hasSuffix(s, suffix []string) bool {
	return len(s) >= len(suffix) && slices.Equal(s[len(s)-len(suffix):], suffix)
}

func yamlDefinesField(obj map[string]any, dotPath string, resource workloadinterface.IMetadata) bool {
	if len(obj) == 0 {
		return false
	}
	segments, err := pathparse.ParsePath(dotPath)
	if err != nil || len(segments) == 0 {
		return false
	}
	if walkObject(obj, segments, resource, nil) {
		return true
	}
	spec := pathparse.Segment{Key: "spec", Index: -1}
	template := pathparse.Segment{Key: "template", Index: -1}
	if len(segments) >= 3 && segments[0] == spec && segments[1] == template && segments[2] == spec {
		shorter := append([]pathparse.Segment{spec}, segments[3:]...)
		if walkObject(obj, shorter, resource, []pathparse.Segment{spec, template}) {
			return true
		}
	}
	if len(segments) >= 2 && segments[0] == spec && segments[1] != template {
		longer := append([]pathparse.Segment{spec, template, spec}, segments[1:]...)
		if walkObject(obj, longer, resource, nil) {
			return true
		}
	}
	return false
}

// getRenderedElementName returns the name of the rendered object at prefix, or
// "" if there is none.
func getRenderedElementName(resource workloadinterface.IMetadata, prefix []pathparse.Segment) string {
	if resource == nil {
		return ""
	}
	var curr any = resource.GetObject()
	for _, seg := range prefix {
		m, ok := curr.(map[string]any)
		if !ok {
			return ""
		}
		curr = m[seg.Key]
		if seg.Index >= 0 {
			arr, ok := curr.([]any)
			if !ok || seg.Index >= len(arr) {
				return ""
			}
			curr = arr[seg.Index]
		}
	}
	if elemMap, ok := curr.(map[string]any); ok {
		if n, ok := elemMap["name"].(string); ok {
			return n
		}
	}
	return ""
}

// walkObject reports whether a merge patch value defines the field at segments.
// Only a segment with an index selects a list element; a key that merely looks
// indexed, such as 'foo[1]', is looked up as written.
func walkObject(curr any, segments []pathparse.Segment, resource workloadinterface.IMetadata, traversed []pathparse.Segment) bool {
	if len(segments) == 0 {
		return curr != nil
	}
	seg := segments[0]
	switch val := curr.(type) {
	case map[string]any:
		subVal, ok := val[seg.Key]
		if !ok {
			return false
		}
		prefix := append(traversed, seg)
		if seg.Index < 0 {
			// A present final key also writes the path when null deletes it.
			if len(segments) == 1 {
				return true
			}
			return walkObject(subVal, segments[1:], resource, prefix)
		}
		subSlice, ok := subVal.([]any)
		if !ok {
			return false
		}
		if targetName := getRenderedElementName(resource, prefix); targetName != "" {
			for _, item := range subSlice {
				if itemMap, ok := item.(map[string]any); ok {
					if n, ok := itemMap["name"].(string); ok && n == targetName {
						return walkObject(item, segments[1:], resource, prefix)
					}
				}
			}
			return false
		}
		return seg.Index < len(subSlice) && walkObject(subSlice[seg.Index], segments[1:], resource, prefix)
	case []any:
		for _, item := range val {
			if walkObject(item, segments, resource, traversed) {
				return true
			}
		}
	}
	return false
}

func formatRelativePatchPath(repoRoot, patchPath string) string {
	if repoRoot == "" {
		return filepath.ToSlash(filepath.Clean(patchPath))
	}
	rel, err := filepath.Rel(repoRoot, patchPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(filepath.Clean(patchPath))
	}
	return filepath.ToSlash(filepath.Clean(rel))
}
