package cautils

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/zclconf/go-cty/cty"
)

const (
	// maxTerraformModuleDepth bounds how deep module calls are followed
	// from a root module.
	maxTerraformModuleDepth = 10
	// maxTerraformModuleCalls bounds how many module calls one Terraform
	// load follows, since count and for_each on nested calls multiply.
	maxTerraformModuleCalls = 1000

	// terraformModuleOutsideInputReason marks a local module whose source is
	// outside the scan input, so neither the call nor the module is scanned.
	terraformModuleOutsideInputReason = "Terraform module source is outside the scan input; scan a folder that contains it to include it"
)

// terraformModuleMetaArguments are the arguments of a module block that are
// not inputs to the module.
var terraformModuleMetaArguments = map[string]bool{
	"source":     true,
	"version":    true,
	"count":      true,
	"for_each":   true,
	"providers":  true,
	"depends_on": true,
}

// terraformModuleInputs are the values a module block passes to the module's
// variables. Arguments whose value can't be resolved are listed in
// unresolved: the variable is left without a value rather than falling back
// to its default, which Terraform would not use.
type terraformModuleInputs struct {
	values     map[string]cty.Value
	unresolved map[string]bool
	// sensitive holds the values with sensitive parts once more, with those
	// parts marked.
	sensitive map[string]cty.Value
	// origins holds the origins of the inputs that aren't open, also of unresolved ones.
	origins map[string]terraformOrigin
	// usesFiles is set when the caller read files, whose content can be in
	// the values.
	usesFiles bool
}

// terraformModuleCall is one instance of a module block with a local source.
type terraformModuleCall struct {
	name string
	// key is the count or for_each key of the instance, such as [0].
	key    string
	dir    string
	inputs terraformModuleInputs
	// err is set when the call's count or for_each can't be resolved, so the
	// call has no instances to render.
	err error
}

// terraformLocalModuleDir returns the directory a module source points to
// when the source is a local path. Terraform only reads a source as a local
// path when it starts with "./" or "../"; anything else is a registry or
// remote address.
func terraformLocalModuleDir(callerDir string, source cty.Value) (string, bool) {
	if !source.IsKnown() || source.IsNull() || source.Type() != cty.String {
		return "", false
	}
	s := source.AsString()
	if !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../") {
		return "", false
	}
	return filepath.Clean(filepath.Join(callerDir, filepath.FromSlash(s))), true
}

// terraformFoundModuleDir returns the directory in dirs that a module source
// points to. On a file system that ignores case, "./Modules/App" opens the
// folder "modules/app", so a directory that differs only in case is a match
// when it is the same folder on disk.
func terraformFoundModuleDir(moduleDir string, dirs map[string]bool) (string, bool) {
	if dirs[moduleDir] {
		return moduleDir, true
	}
	info, err := os.Stat(moduleDir)
	if err != nil {
		return "", false
	}
	for dir := range dirs {
		if !strings.EqualFold(dir, moduleDir) {
			continue
		}
		if dirInfo, err := os.Stat(dir); err == nil && os.SameFile(info, dirInfo) {
			return dir, true
		}
	}
	return "", false
}

// collectTerraformModuleCalls returns the module blocks with a local source in
// files, with the value of each argument evaluated in the caller's context,
// once per count or for_each instance. A module block whose count or for_each
// can't be resolved is returned once, with the error.
func collectTerraformModuleCalls(files []*hcl.File, dir string, evalCtx *hcl.EvalContext, references terraformReferenceChecker) []terraformModuleCall {
	schema := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "module", LabelNames: []string{"name"}}}}
	var calls []terraformModuleCall
	for _, file := range files {
		content, _, _ := file.Body.PartialContent(schema)
		for _, block := range content.Blocks {
			body, ok := block.Body.(*hclsyntax.Body)
			if !ok {
				continue
			}
			source, ok := body.Attributes["source"]
			if !ok {
				continue
			}
			sourceVal, diags := source.Expr.Value(nil)
			if diags.HasErrors() {
				continue
			}
			moduleDir, ok := terraformLocalModuleDir(dir, sourceVal)
			if !ok {
				continue
			}
			name := "module." + block.Labels[0]
			var count, forEach *hcl.Attribute
			if attr, ok := body.Attributes["count"]; ok {
				count = attr.AsHCLAttribute()
			}
			if attr, ok := body.Attributes["for_each"]; ok {
				forEach = attr.AsHCLAttribute()
			}
			sourceSize := references.sourceSize(body, body.SrcRange.End.Byte-body.SrcRange.Start.Byte)
			references.sensitivity.startBlock()
			instances, err := terraformResourceInstances(count, forEach, evalCtx, references, name, sourceSize)
			if err != nil {
				calls = append(calls, terraformModuleCall{name: name, dir: moduleDir, err: err})
				continue
			}
			for _, instanceCtx := range instances {
				inputs := terraformModuleInputs{values: map[string]cty.Value{}, unresolved: map[string]bool{}, sensitive: map[string]cty.Value{}, origins: map[string]terraformOrigin{}}
				for argName, attr := range body.Attributes {
					if terraformModuleMetaArguments[argName] {
						continue
					}
					if origin, isOpen := references.sensitivity.origin(attr.Expr, instanceCtx); !isOpen {
						inputs.origins[argName] = origin
					}
					if references.hasUnresolvableVariables(attr.Expr, instanceCtx) {
						inputs.unresolved[argName] = true
						continue
					}
					val, diags := attr.Expr.Value(instanceCtx)
					if diags.HasErrors() || !val.IsWhollyKnown() {
						inputs.unresolved[argName] = true
						continue
					}
					inputs.values[argName] = val
					if marked := references.sensitivity.value(attr.Expr, instanceCtx, val); marked.ContainsMarked() {
						inputs.sensitive[argName] = marked
					}
				}
				calls = append(calls, terraformModuleCall{name: name, key: terraformInstanceKey(instanceCtx), dir: moduleDir, inputs: inputs})
			}
		}
	}
	return calls
}

// applyTerraformModuleInputs sets a module's variables from the values its
// caller passes, the way Terraform does: each value is converted to the
// variable's type, null gives the default for a non-nullable variable, and an
// argument the caller passes but that can't be resolved leaves the variable
// without a value. Arguments for undeclared variables are ignored.
func applyTerraformModuleInputs(inputs terraformModuleInputs, declared map[string]terraformVariable, values map[string]cty.Value) []error {
	var errs []error
	for name := range inputs.unresolved {
		delete(values, name)
	}
	for name, val := range inputs.values {
		variable, ok := declared[name]
		if !ok {
			continue
		}
		val, err := variable.convert(val)
		if err != nil {
			delete(values, name)
			errs = append(errs, fmt.Errorf("module input %q: %w", name, err))
			continue
		}
		if val.IsNull() && variable.nonNullable {
			if variable.defaultVal != cty.NilVal {
				values[name] = variable.defaultVal
			} else {
				delete(values, name)
				errs = append(errs, fmt.Errorf("module input %q: the variable is not nullable and has no default, so it may not be set to null", name))
			}
			continue
		}
		values[name] = val
	}
	return errs
}

// terraformModuleCallers returns, for each directory in dirs that a module
// block in another directory in dirs calls by a local source, the directories
// calling it. Like Terraform, only directories nothing calls are root
// modules; a called directory is scanned through its calls, with the values
// they pass. Override files are left out, as module blocks in them are not
// merged.
func terraformModuleCallers(dirs []string, workspaceDir string) map[string][]string {
	inDirs := make(map[string]bool, len(dirs))
	for _, dir := range dirs {
		inDirs[filepath.Clean(dir)] = true
	}
	parser := hclparse.NewParser()
	schema := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "module", LabelNames: []string{"name"}}}}
	callers := map[string][]string{}
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		if workspaceDir != "" && !pathcontainment.IsPathContained(workspaceDir, dir) {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		entries, _, _ = terraformConfigurationEntries(dir, workspaceDir, entries)
		for _, entry := range entries {
			f := filepath.Join(dir, entry.Name())
			if entry.IsDir() || isTerraformOverrideFile(f) {
				continue
			}
			content, err := readTerraformFile(f)
			if err != nil {
				continue
			}
			file, diags := parseTerraformFile(parser, content, f)
			if diags.HasErrors() {
				continue
			}
			blocks, _, _ := file.Body.PartialContent(schema)
			for _, block := range blocks.Blocks {
				attrs, _ := block.Body.JustAttributes()
				source, ok := attrs["source"]
				if !ok {
					continue
				}
				val, diags := source.Expr.Value(nil)
				if diags.HasErrors() {
					continue
				}
				moduleDir, ok := terraformLocalModuleDir(dir, val)
				if !ok {
					continue
				}
				moduleDir, ok = terraformFoundModuleDir(moduleDir, inDirs)
				if ok && moduleDir != dir && !slices.Contains(callers[moduleDir], dir) {
					callers[moduleDir] = append(callers[moduleDir], dir)
				}
			}
		}
	}
	return callers
}

// terraformModuleLoad is the state of one directory scan in
// LoadResourcesFromTerraformWithLocations: the root modules, and the local
// modules they call.
type terraformModuleLoad struct {
	ctx          context.Context
	workspaceDir string
	// root is the directory the scan was started on when it holds .tf files
	// itself. It is always scanned as a root module, as before, even when an
	// example below it calls it.
	root                   string
	input                  string                     // absolute scan input folder (the folder of a file input); module calls outside it are reported
	filter                 *PathFilter                // the scan's exclusions; an excluded module call is not reported
	dirs                   map[string]bool            // every Terraform directory found under the scan root
	callers                map[string][]string        // directories another directory calls as a local module, with their callers
	transitiveCallersCache map[string]map[string]bool // caller reachability by module directory
	rendered               map[string]bool            // called directories rendered through at least one call
	done                   map[string]bool            // directories rendered, or tried, as a root or through a call
	scannedAlone           map[string]bool            // directories rendered as a root module, on their own
	outsideInput           []os.FileInfo              // module folders reported as outside the scan input
	calls                  int
	limitWarned            bool
	locations              map[string]SourceLocation
	workloads              map[string][]workloadinterface.IMetadata
	skips                  []SkippedManifest
	indexOffsets           map[string]int
}

func newTerraformModuleLoad(ctx context.Context, dirs []string, root, workspaceDir string, locations map[string]SourceLocation) *terraformModuleLoad {
	l := &terraformModuleLoad{
		ctx:          ctx,
		workspaceDir: workspaceDir,
		dirs:         make(map[string]bool, len(dirs)),
		rendered:     map[string]bool{},
		done:         map[string]bool{},
		scannedAlone: map[string]bool{},
		locations:    locations,
		workloads:    map[string][]workloadinterface.IMetadata{},
		indexOffsets: map[string]int{},
	}
	if root != "" {
		l.root = filepath.Clean(root)
	}
	for _, dir := range dirs {
		l.dirs[filepath.Clean(dir)] = true
	}
	return l
}

// run renders every root module and the local modules it calls. A called
// module that no call rendered (its callers failed to render, every call
// failed to render, or a call's count or for_each could not be resolved or
// was empty) is still scanned on its own, as before, once everything that
// calls it, directly or through other modules, has been tried, so a module is
// never scanned both on its own and through a call.
func (l *terraformModuleLoad) run(dirs []string) error {
	l.callers = terraformModuleCallers(dirs, l.workspaceDir)
	delete(l.callers, l.root)
	l.cacheTransitiveCallers()
	var pending []string
	for _, dir := range dirs {
		if len(l.callers[filepath.Clean(dir)]) > 0 {
			pending = append(pending, dir)
			continue
		}
		if err := l.renderRoot(dir, filepath.Clean(dir) == l.root); err != nil {
			return err
		}
	}
	for len(pending) > 0 {
		var next []string
		progress := false
		for _, dir := range pending {
			clean := filepath.Clean(dir)
			if l.rendered[clean] {
				progress = true
				continue
			}
			if !l.callersDone(clean) {
				next = append(next, dir)
				continue
			}
			progress = true
			if err := l.renderRoot(dir, false); err != nil {
				return err
			}
		}
		if !progress {
			// Modules that only call each other: scan one on its own. It is
			// taken from a loop that nothing outside the loop can still call,
			// so a module the loop calls isn't scanned on its own first.
			i := l.loopFallback(next)
			if err := l.renderRoot(next[i], false); err != nil {
				return err
			}
			next = slices.Delete(next, i, i+1)
		}
		pending = next
	}
	return nil
}

// loopFallback returns the index of the first directory in pending whose
// callers that aren't done are all in a loop with it, so no caller outside
// that loop can still render it.
func (l *terraformModuleLoad) loopFallback(pending []string) int {
	for i, dir := range pending {
		clean := filepath.Clean(dir)
		inLoop := true
		for caller := range l.transitiveCallers(clean) {
			if !l.done[caller] && !l.transitiveCallers(caller)[clean] {
				inLoop = false
				break
			}
		}
		if inLoop {
			return i
		}
	}
	return 0
}

// cacheTransitiveCallers precomputes caller reachability after the caller graph is built.
func (l *terraformModuleLoad) cacheTransitiveCallers() {
	graphDirs := make(map[string]struct{}, len(l.callers))
	for dir, callers := range l.callers {
		graphDirs[dir] = struct{}{}
		for _, caller := range callers {
			graphDirs[caller] = struct{}{}
		}
	}

	l.transitiveCallersCache = make(map[string]map[string]bool, len(graphDirs))
	for dir := range graphDirs {
		l.transitiveCallersCache[dir] = l.computeTransitiveCallers(dir)
	}
}

// transitiveCallers returns the directories that call dir, directly or
// through other modules. Once the graph is complete, results are reused from
// the per-load cache.
func (l *terraformModuleLoad) transitiveCallers(dir string) map[string]bool {
	if callers, ok := l.transitiveCallersCache[dir]; ok {
		return callers
	}
	return l.computeTransitiveCallers(dir)
}

func (l *terraformModuleLoad) computeTransitiveCallers(dir string) map[string]bool {
	seen := map[string]bool{}
	queue := slices.Clone(l.callers[dir])
	for len(queue) > 0 {
		caller := queue[0]
		queue = queue[1:]
		if seen[caller] {
			continue
		}
		seen[caller] = true
		queue = append(queue, l.callers[caller]...)
	}
	return seen
}

// callersDone reports whether every directory that calls dir, directly or
// through other modules, has been rendered or tried. A direct caller being
// done is not enough: it can be rendered again later through another caller
// that is still pending, and that render may call dir.
func (l *terraformModuleLoad) callersDone(dir string) bool {
	for caller := range l.transitiveCallers(dir) {
		if caller != dir && !l.done[caller] {
			return false
		}
	}
	return true
}

func (l *terraformModuleLoad) addWorkloads(wls map[string][]workloadinterface.IMetadata) {
	for src, list := range wls {
		l.workloads[src] = append(l.workloads[src], list...)
	}
}

// reportOutsideFiles reports files that were left out because they lead out of
// the workspace root. A module can be rendered more than once; each file is
// reported once. The other entries are left alone, since the coverage score
// counts them.
func (l *terraformModuleLoad) reportOutsideFiles(files []string) {
	for _, file := range files {
		if slices.ContainsFunc(l.skips, func(skip SkippedManifest) bool {
			return skip.Path == file && skip.Reason == workspaceEscapeReason
		}) {
			continue
		}
		l.skips = append(l.skips, SkippedManifest{Path: file, Reason: workspaceEscapeReason})
	}
}

// reportResourcesLeftOut logs and records the resources of the configuration in
// dir that errs left out, once for the ones that can't be resolved, once for the
// ones that are no Kubernetes object and once for the ones that are scanned
// without some entries of their object. module is the name of the call that
// rendered dir, empty for a root module: another call to the same module can
// pass values that leave out nothing. Every call that leaves out resources has
// its own entry, because each entry lowers the coverage score.
func (l *terraformModuleLoad) reportResourcesLeftOut(dir, module string, errs []error) {
	var unresolvedErrs, invalidErrs, entryErrs []error
	for _, err := range errs {
		var resourceErr *terraformResourceError
		switch isResource := errors.As(err, &resourceErr); {
		case isResource && resourceErr.invalid:
			invalidErrs = append(invalidErrs, err)
		case isResource && resourceErr.entriesOnly:
			entryErrs = append(entryErrs, err)
		default:
			unresolvedErrs = append(unresolvedErrs, err)
		}
	}
	unresolved, _, _ := splitTerraformResourceErrors(unresolvedErrs)
	if len(unresolved) > 0 {
		logTerraformResourcesLeftOut(l.ctx, "Scanning Terraform configuration without the resources that use values that can't be resolved", dir, module, unresolved, unresolvedErrs)
		l.skips = append(l.skips, terraformUnresolvedResourcesSkip(dir, unresolved))
	}
	invalid, _, _ := splitTerraformResourceErrors(invalidErrs)
	if len(invalid) > 0 {
		logTerraformResourcesLeftOut(l.ctx, "Scanning Terraform configuration without the resources whose manifest is not a valid Kubernetes object", dir, module, invalid, invalidErrs)
		// A resource whose instances have both problems is recorded once.
		invalid = slices.DeleteFunc(invalid, func(resource string) bool { return slices.Contains(unresolved, resource) })
		if len(invalid) > 0 {
			l.skips = append(l.skips, terraformInvalidResourcesSkip(dir, invalid))
		}
	}
	inPart, _, _ := splitTerraformResourceErrors(entryErrs)
	if len(inPart) > 0 {
		logTerraformResourcesLeftOut(l.ctx, "Scanning Terraform resources without the entries of their manifest that can't be read", dir, module, inPart, entryErrs)
		inPart = slices.DeleteFunc(inPart, func(resource string) bool {
			return slices.Contains(unresolved, resource) || slices.Contains(invalid, resource)
		})
		if len(inPart) > 0 {
			l.skips = append(l.skips, terraformSkippedEntriesSkip(dir, inPart))
		}
	}
}

// renderRoot renders dir as a root module, then the local modules it calls.
// explicit is true when dir is the directory the scan was started on, where a
// render error fails the scan instead of being skipped.
func (l *terraformModuleLoad) renderRoot(dir string, explicit bool) error {
	l.done[filepath.Clean(dir)] = true
	if l.workspaceDir != "" && !pathcontainment.IsPathContained(l.workspaceDir, dir) {
		if explicit {
			return fmt.Errorf("%w: Terraform directory %q outside workspace root", pathcontainment.ErrPathEscapesWorkspace, dir)
		}
		logger.L().Ctx(l.ctx).Warning("Skipping Terraform directory outside workspace root", helpers.String("path", dir))
		return nil
	}
	td := NewTerraformDirectory(dir, l.workspaceDir)
	td.indexOffsets = l.indexOffsets
	td.input, td.filter = l.input, l.filter
	wls, dirErrs := td.GetWorkloads(dir)
	l.reportOutsideFiles(td.outsideFiles)
	maps.Copy(l.locations, td.SourceLocations())
	if _, ok := onlyTerraformResourceErrors(dirErrs); ok {
		// Only the resources that use values the scan can't resolve, or that
		// are no Kubernetes object, and entries of others were left out; the
		// rest of the configuration is scanned.
		l.reportResourcesLeftOut(dir, "", dirErrs)
		dirErrs = nil
	}
	if len(dirErrs) > 0 {
		// Override blocks with no primary definition are skipped without
		// affecting the rest of the configuration, so the workloads it
		// defines are kept. The configuration error is still reported.
		// Resources left out for unresolved values may come with them; they
		// are reported as well instead of dropping the whole configuration.
		_, resourceErrs, others := splitTerraformResourceErrors(dirErrs)
		overridesOnly := onlyTerraformMissingOverrideTargets(others)
		if explicit {
			if overridesOnly {
				l.addWorkloads(wls)
			}
			return fmt.Errorf("failed to render Terraform resources from %q: %w", dir, errors.Join(dirErrs...))
		}
		if !overridesOnly {
			logger.L().Ctx(l.ctx).Warning("Skipping nested Terraform configuration that failed to render", helpers.String("path", dir), helpers.Error(errors.Join(dirErrs...)))
			// HCL diagnostics contain source filenames and resource labels that
			// report anonymization cannot safely identify; keep them in logs.
			l.skips = append(l.skips, SkippedManifest{Path: dir, Reason: terraformNotRenderedReason})
			return nil
		}
		logger.L().Ctx(l.ctx).Warning("Nested Terraform configuration has override blocks that could not be applied; scanning the resources it defines without them",
			helpers.String("path", dir), helpers.Error(errors.Join(others...)))
		l.skips = append(l.skips, SkippedManifest{Path: dir, Reason: terraformOverridesNotAppliedReason})
		l.reportResourcesLeftOut(dir, "", resourceErrs)
	}
	l.scannedAlone[filepath.Clean(dir)] = true
	l.addWorkloads(wls)
	l.renderModuleCalls(td.moduleCalls, []string{filepath.Clean(dir)}, "")
	return nil
}

// reportModuleOutsideInput reports a module call whose folder exists outside
// the scan input. Terraform renders it, but the scan can't, so its resources
// would otherwise be left out with nothing saying so.
func (l *terraformModuleLoad) reportModuleOutsideInput(call terraformModuleCall) {
	if l.input == "" || l.filter.Excluded(call.dir, true) {
		// The user excluded it, checked on the path the call names, before
		// a symlink there leads outside the input.
		return
	}
	if l.workspaceDir != "" && !pathcontainment.IsPathContained(l.workspaceDir, call.dir) {
		// Outside the workspace root the scan neither reads folders nor
		// names them, as for the calls it renders.
		return
	}
	info, err := os.Stat(call.dir)
	if err != nil || !info.IsDir() {
		return
	}
	if pathcontainment.IsPathContained(l.input, call.dir) {
		return
	}
	// Calls reaching one folder through different paths, a symlink or other
	// case on a case-insensitive file system, are one module left out. The
	// first call's path is kept for the report.
	for _, reported := range l.outsideInput {
		if os.SameFile(reported, info) {
			return
		}
	}
	l.outsideInput = append(l.outsideInput, info)
	logger.L().Ctx(l.ctx).Warning("Terraform module source is outside the scan input; its resources are not scanned",
		helpers.String("module", call.name), helpers.String("path", call.dir))
	l.skips = append(l.skips, SkippedManifest{Path: call.dir, Reason: terraformModuleOutsideInputReason})
}

// terraformModuleInstance names a module call in callerDir. Two folders can call
// a module with the same name, so the one of the caller is part of it, relative
// to the module since the scan can start anywhere.
func terraformModuleInstance(call terraformModuleCall, callerDir string) string {
	from, err := filepath.Rel(call.dir, callerDir)
	if err != nil {
		from = filepath.Base(callerDir)
	}
	return filepath.ToSlash(from) + ":" + call.name + call.key + "/"
}

// renderModuleCalls renders each local module call with the values it passes,
// then the calls inside that module. stack holds the modules on the way from
// the root, to stop a module that calls itself. caller is the instance of the
// module with the calls, see SourceLocation.Instance.
func (l *terraformModuleLoad) renderModuleCalls(calls []terraformModuleCall, stack []string, caller string) {
	for _, call := range calls {
		dir, found := terraformFoundModuleDir(call.dir, l.dirs)
		if found {
			call.dir = dir
		}
		if !found {
			// Not found under the scan root: excluded from the scan, which
			// is left out on purpose, or outside the scan input.
			l.reportModuleOutsideInput(call)
			continue
		}
		if call.dir == l.root {
			// The scan root itself, which is scanned on its own.
			continue
		}
		if call.err != nil {
			// Like a call that fails to render, the module is scanned on its
			// own instead once its callers are done.
			logger.L().Ctx(l.ctx).Warning("Terraform module call has a count or for_each that can't be resolved; the module is scanned with its own defaults instead",
				helpers.String("module", call.name), helpers.String("path", call.dir), helpers.Error(call.err))
			l.skips = append(l.skips, SkippedManifest{Path: call.dir, Reason: terraformModuleCallNotRenderedReason})
			continue
		}
		if slices.Contains(stack, call.dir) {
			logger.L().Ctx(l.ctx).Warning("Skipping Terraform module call that calls a module already being rendered", helpers.String("module", call.name), helpers.String("path", call.dir))
			continue
		}
		if l.scannedAlone[call.dir] {
			// Only a loop of module calls reaches a module after it was
			// rendered on its own; rendering it again would scan it twice.
			logger.L().Ctx(l.ctx).Warning("Skipping Terraform module call to a module already scanned on its own", helpers.String("module", call.name), helpers.String("path", call.dir))
			continue
		}
		if len(stack) > maxTerraformModuleDepth || l.calls >= maxTerraformModuleCalls {
			if !l.limitWarned {
				l.limitWarned = true
				logger.L().Ctx(l.ctx).Warning("Skipping Terraform module calls: module nesting or call limit reached", helpers.String("module", call.name), helpers.String("path", call.dir))
				l.skips = append(l.skips, SkippedManifest{Path: call.dir, Reason: terraformModuleCallLimitReachedReason})
			}
			continue
		}
		l.calls++
		if l.workspaceDir != "" && !pathcontainment.IsPathContained(l.workspaceDir, call.dir) {
			logger.L().Ctx(l.ctx).Warning("Skipping Terraform directory outside workspace root", helpers.String("path", call.dir))
			continue
		}
		inputs := call.inputs
		td := NewTerraformDirectory(call.dir, l.workspaceDir)
		td.moduleInputs = &inputs
		td.moduleInstance = caller + terraformModuleInstance(call, stack[len(stack)-1])
		td.indexOffsets = l.indexOffsets
		td.rootDir, td.input, td.filter = stack[0], l.input, l.filter
		wls, errs := td.GetWorkloads(call.dir)
		l.reportOutsideFiles(td.outsideFiles)
		if _, ok := onlyTerraformResourceErrors(errs); ok {
			// As for a root module: only the resources that use a value the
			// call can't resolve are left out, not replaced by the defaults.
			l.reportResourcesLeftOut(call.dir, call.name, errs)
			errs = nil
		}
		_, resourceErrs, others := splitTerraformResourceErrors(errs)
		if len(errs) > 0 && !onlyTerraformMissingOverrideTargets(others) {
			// The module is scanned on its own instead once its callers are
			// done, unless another call to it renders.
			logger.L().Ctx(l.ctx).Warning("Terraform module call failed to render; the module is scanned with its own defaults instead",
				helpers.String("module", call.name), helpers.String("path", call.dir), helpers.Error(errors.Join(errs...)))
			l.skips = append(l.skips, SkippedManifest{Path: call.dir, Reason: terraformModuleCallNotRenderedReason})
			continue
		}
		if len(errs) > 0 {
			logger.L().Ctx(l.ctx).Warning("Terraform module has override blocks that could not be applied; scanning the resources it defines without them",
				helpers.String("module", call.name), helpers.String("path", call.dir), helpers.Error(errors.Join(others...)))
			l.skips = append(l.skips, SkippedManifest{Path: call.dir, Reason: terraformOverridesNotAppliedReason})
			l.reportResourcesLeftOut(call.dir, call.name, resourceErrs)
		}
		l.rendered[call.dir] = true
		l.done[call.dir] = true
		maps.Copy(l.locations, td.SourceLocations())
		l.addWorkloads(wls)
		l.renderModuleCalls(td.moduleCalls, append(slices.Clone(stack), call.dir), td.moduleInstance)
	}
}
