package resourcehandler

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	giturl "github.com/kubescape/go-git-url"
	azure "github.com/kubescape/go-git-url/azureparser/v1"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"k8s.io/apimachinery/pkg/version"
)

// ErrNoScannableResources is wrapped by the error for a local input that has
// files, but no Kubernetes object in them.
var ErrNoScannableResources = errors.New("no scannable Kubernetes resources found")

// FileResourceHandler handle resources from files and URLs
type FileResourceHandler struct{}

func NewFileResourceHandler() *FileResourceHandler {
	return &FileResourceHandler{}
}

func (fileHandler *FileResourceHandler) GetResources(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (cautils.K8SResources, map[string]workloadinterface.IMetadata, cautils.ExternalResources, map[string]bool, error) {
	allResources := map[string]workloadinterface.IMetadata{}
	externalResources := cautils.ExternalResources{}

	if len(scanInfo.InputPatterns) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("missing input")
	}

	// A scanned repository is untrusted input: by default a Kustomize build does
	// not fetch the remote resources or Helm chart repositories it declares, and
	// never honours a Helm configHome. The flag opts into the remote fetches only.
	ctx = cautils.WithKustomizeRemoteResourcesAllowed(ctx, scanInfo.EnableKustomizeRemote)

	logger.L().Start("Accessing local objects...")

	// load resources from all input paths
	mappedResources := map[string][]workloadinterface.IMetadata{}
	sessionObj.CloneRoots = make(map[string]string)
	sessionObj.CloneIdentities = make(map[string]string)
	sessionObj.ManifestDigests = make(cautils.ManifestDigests)
	sessionObj.LegacyAzureResourceIDs = nil
	sessionObj.AzureManifestIDsAnonymized = false
	// A non-nil empty map records that this file scan found no Azure
	// manifests. Older reports without the field carry no such evidence.
	sessionObj.AzureManifestIDs = make(map[string]string)
	sessionObj.AzureRefManifestIDs = make(map[string]string)
	var inputs []loadedInput
	var inputErrors []error
	helmRendered := false
	var standaloneCharts []string
	var kustomizeOwnedCharts []string
	for path := range scanInfo.InputPatterns {
		var input loadedInput
		digests := make(cautils.ManifestDigests)
		var skipped []cautils.SkippedManifest
		var ignoreFile string
		var inputRenderedHelm bool
		var inputStandaloneCharts []string
		var inputKustomizeOwnedCharts []string

		cloneDepth := scanInfo.EffectiveGitCloneDepth()
		helmValueOpts := helmValueOptionsFromScanInfo(scanInfo)
		err := cautils.CheckInputURL(scanInfo.InputPatterns[path])
		if err == nil && scanInfo.ChartPath != "" && scanInfo.FilePath != "" {
			// A chart-and-file input names one workload, leaving nothing to narrow.
			input.sources, input.workloads, err = getWorkloadFromHelmChart(ctx, scanInfo.InputPatterns[path], scanInfo.ChartPath, scanInfo.FilePath, helmValueOpts, cloneDepth, scanInfo.WorkspaceDir)
			inputRenderedHelm = err == nil
			if inputRenderedHelm {
				inputStandaloneCharts = append(inputStandaloneCharts, scanInfo.ChartPath)
			}
		} else if err == nil {
			pathFilter, filterErr := pathFilterFromScanInfo(ctx, scanInfo.InputPatterns[path], scanInfo)
			if filterErr != nil {
				err = filterErr
				// Record the ignore file the error names. The anonymizer
				// can't find it again from the input for a repository cloned
				// with another depth, or a directory gone by then.
				var ignoreErr *cautils.IgnoreFileError
				if errors.As(filterErr, &ignoreErr) {
					ignoreFile = ignoreErr.Path
				}
			} else {
				input.terraformLocations = map[string]cautils.SourceLocation{}
				input.helmChartIDs = map[string]string{}
				input.root, input.sources, input.workloads, skipped, err = getResourcesFromInputWithChartAccountingAndHelmIDs(ctx, scanInfo.InputPatterns[path], helmValueOpts, pathFilter, cloneDepth, input.terraformLocations, input.helmChartIDs, &inputRenderedHelm, &inputStandaloneCharts, &inputKustomizeOwnedCharts, digests, scanInfo.WorkspaceDir)
				input.cloneRoot = cautils.GetClonedPath(scanInfo.InputPatterns[path], cloneDepth)
				if input.cloneRoot != "" {
					if gitURL, parseErr := giturl.NewGitAPI(scanInfo.InputPatterns[path]); parseErr == nil {
						input.remote = gitRemoteName(gitURL)
						sessionObj.CloneIdentities[input.cloneRoot] = logicalRemoteName(gitURL)
					}
				}
			}
		}
		sessionObj.SkippedManifests = append(sessionObj.SkippedManifests, skipped...)
		// An input that fails to load is discarded with any chart it rendered. A
		// chart whose values leave the input no resources still counts.
		if err == nil || errors.Is(err, ErrNoScannableResources) {
			helmRendered = helmRendered || inputRenderedHelm
			standaloneCharts = append(standaloneCharts, inputStandaloneCharts...)
			kustomizeOwnedCharts = append(kustomizeOwnedCharts, inputKustomizeOwnedCharts...)
		}
		if err != nil {
			if len(scanInfo.InputPatterns) > 1 {
				name := cautils.DisplayInput(scanInfo.InputPatterns[path])
				logger.L().Ctx(ctx).Warning("failed to load input path, skipping",
					helpers.String("path", name),
					helpers.Error(err))
				sessionObj.SkippedManifests = append(sessionObj.SkippedManifests, cautils.SkippedManifest{
					Path:       name,
					Reason:     fmt.Sprintf("failed to load input: %v", err),
					IgnoreFile: ignoreFile,
				})
				inputErrors = append(inputErrors, fmt.Errorf("input %q: %w", name, err))
				continue
			}
			return nil, allResources, nil, nil, err
		}
		if len(input.workloads) == 0 {
			continue
		}
		sessionObj.ManifestDigests.Merge(digests)
		inputs = append(inputs, input)
	}

	if len(inputs) == 0 && len(inputErrors) > 0 {
		return nil, allResources, nil, nil, errors.Join(inputErrors...)
	}

	anchorInputs(ctx, inputs)
	separateTerraformRenders(inputs)
	separateHelmRenders(inputs)
	for _, input := range inputs {
		maps.Copy(sessionObj.ResourceSource, input.sources)
		// Anchor first so two checkouts containing the same path stay distinct.
		if input.cloneRoot != "" {
			for id, source := range input.sources {
				if isPlainManifest(source) {
					sessionObj.CloneRoots[id] = input.cloneRoot
				}
			}
		}
		maps.Copy(sessionObj.AzureManifestIDs, input.azureManifestIDs)
		maps.Copy(sessionObj.AzureRefManifestIDs, input.azureRefManifestIDs)
		if len(input.legacyAzureIDs) != 0 {
			if sessionObj.LegacyAzureResourceIDs == nil {
				sessionObj.LegacyAzureResourceIDs = make(map[string]string)
			}
			maps.Copy(sessionObj.LegacyAzureResourceIDs, input.legacyAzureIDs)
		}
		if len(input.terraformLocations) > 0 {
			if sessionObj.TerraformSourceLocations == nil {
				sessionObj.TerraformSourceLocations = map[string]cautils.SourceLocation{}
			}
			maps.Copy(sessionObj.TerraformSourceLocations, input.terraformLocations)
		}

		// map all resources: map["/apiVersion/version/kind"][]<k8s workloads>
		addWorkloadsToResourcesMap(mappedResources, input.workloads)
	}
	warnKustomizeOwnedHelmFlags(ctx, scanInfo, kustomizeOwnedCharts, standaloneCharts)
	if !helmRendered {
		warnHelmFlagsWithoutChart(ctx, scanInfo)
	}

	sessionObj.SingleResourceScan = nil
	selected, err := findScanObjectResource(mappedResources, scanInfo.ScanObject)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if selected != nil {
		workload := workloadinterface.NewWorkloadObj(selected.GetObject())
		sessionObj.SingleResourceScan = workload
		if workloadHasParent(workload.GetObject()) {
			return nil, nil, nil, nil, fmt.Errorf("resource %s has a parent and cannot be scanned", workload.GetID())
		}
	}

	scanningScope := cautils.GetScanningScope(sessionObj.Metadata.ContextMetadata)

	// build a resources map, based on the policies
	// map resources based on framework required resources: map["/group/version/kind"][]<k8s workloads ids>
	offlineResolver := newOfflineManifestResourceResolver(mappedResources)
	resourceToQuery, excludedRulesMap := getQueryableResourceMapFromPolicies(sessionObj.Policies, sessionObj.SingleResourceScan, scanningScope, offlineResolver)
	k8sResources := resourceToQuery.ToK8sResourceMap()

	// save only relevant resources
	for i := range mappedResources {
		if _, ok := k8sResources[i]; ok {
			var ids []string
			for j := range mappedResources[i] {
				ids = append(ids, mappedResources[i][j].GetID())
				allResources[mappedResources[i][j].GetID()] = mappedResources[i][j]
			}
			k8sResources[i] = append(k8sResources[i], ids...)
		}
	}

	logger.L().StopSuccess("Done accessing local objects")
	skipControls, includeControls := sessionObj.SkipControls, sessionObj.IncludeControls
	if scanInfo != nil {
		if skipControls == "" {
			skipControls = scanInfo.SkipControls
		}
		if includeControls == "" {
			includeControls = scanInfo.IncludeControls
		}
	}
	effectivePolicies := sessionObj.Policies
	if skipControls != "" || includeControls != "" {
		if filtered, filterErr := cautils.FilterFrameworkControls(sessionObj.Policies, strings.Split(skipControls, ","), strings.Split(includeControls, ",")); filterErr == nil {
			effectivePolicies = filtered
		}
	}
	effectiveK8sResources := k8sResources
	if selected != nil || skipControls != "" || includeControls != "" {
		effectiveResourceToQuery, _ := getQueryableResourceMapFromPolicies(effectivePolicies, nil, scanningScope, offlineResolver)
		effectiveK8sResources = effectiveResourceToQuery.ToK8sResourceMap()
	}

	// Determine policy applicability for the selected target from the effective control set
	// before addSingleResourceToResourceMaps inserts its resolved key into k8sResources.
	selectedMatched := false
	if selected != nil {
		id := selected.GetID()
		for i := range mappedResources {
			if _, ok := effectiveK8sResources[i]; !ok {
				continue
			}
			for j := range mappedResources[i] {
				if mappedResources[i][j].GetID() == id {
					selectedMatched = true
					break
				}
			}
			if selectedMatched {
				break
			}
		}
	}
	// save input resource in resource maps
	addSingleResourceToResourceMaps(k8sResources, allResources, selected, offlineResolver)

	seenSkipped := make(map[string]struct{})
	if selected != nil {
		id := selected.GetID()
		if !selectedMatched && hasEmbeddedPodSpec(selected.GetObject()) && isKindInScopeForSkip(selected.GetKind(), scanInfo) && isNamespaceInScopeForSkip(selected.GetNamespace(), scanInfo) {
			path := skippedManifestPath(sessionObj, scanInfo, id, len(inputs), 1)
			sessionObj.SkippedManifests = append(sessionObj.SkippedManifests, cautils.SkippedManifest{
				Path:   path,
				Reason: fmt.Sprintf("workload %s/%s embeds a PodSpec that is not evaluated by the selected policies", selected.GetApiVersion(), selected.GetKind()),
			})
		}
	} else {
		evaluatedIDs := make(map[string]struct{})
		for i := range mappedResources {
			if _, evaluated := effectiveK8sResources[i]; !evaluated {
				continue
			}
			for j := range mappedResources[i] {
				evaluatedIDs[mappedResources[i][j].GetID()] = struct{}{}
			}
		}
		skippedIdx := 0
		for i := range mappedResources {
			for j := range mappedResources[i] {
				wl := mappedResources[i][j]
				id := wl.GetID()
				if _, evaluated := evaluatedIDs[id]; evaluated {
					continue
				}
				if _, dup := seenSkipped[id]; dup {
					continue
				}
				if !hasEmbeddedPodSpec(wl.GetObject()) {
					continue
				}
				if !isKindInScopeForSkip(wl.GetKind(), scanInfo) || !isNamespaceInScopeForSkip(wl.GetNamespace(), scanInfo) {
					continue
				}
				seenSkipped[id] = struct{}{}
				skippedIdx++
				path := skippedManifestPath(sessionObj, scanInfo, id, len(inputs), skippedIdx)
				sessionObj.SkippedManifests = append(sessionObj.SkippedManifests, cautils.SkippedManifest{
					Path:   path,
					Reason: fmt.Sprintf("workload %s/%s embeds a PodSpec that is not evaluated by the selected policies", wl.GetApiVersion(), wl.GetKind()),
				})
			}
		}
	}

	if len(sessionObj.SkippedManifests) > 0 {
		logger.L().Ctx(ctx).Warning(fmt.Sprintf("%d manifests skipped during scan", len(sessionObj.SkippedManifests)))
		for _, sk := range sessionObj.SkippedManifests {
			logger.L().Ctx(ctx).Warning(fmt.Sprintf("  %s: %s", sk.Path, sk.Reason))
		}
	}

	context, err := applyKindFilter(k8sResources, allResources, scanInfo, sessionObj.SingleResourceScan)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	sessionObj.KindFilterContext = context

	return k8sResources, allResources, externalResources, excludedRulesMap, nil
}

// terraformFileType is the FileType of the sources of resources converted from
// .tf files.
const terraformFileType = "Terraform"

// loadedInput is one scan input's resources before they are merged with those
// of the other inputs.
type loadedInput struct {
	cloneRoot           string
	root                string       // local root its paths are reported against; "" when it has none
	remote              remoteAnchor // zero for a local input
	legacyAzureIDs      map[string]string
	azureManifestIDs    map[string]string
	azureRefManifestIDs map[string]string
	sources             map[string]reporthandling.Source
	workloads           []workloadinterface.IMetadata
	// terraformLocations is the Terraform resource block of each resource
	// converted from a .tf file, by resource ID.
	terraformLocations map[string]cautils.SourceLocation
	// helmChartIDs records a per-chart identifier for each Helm workload before
	// remote chart paths are collapsed to the repository URL.
	helmChartIDs map[string]string
}

// anchorInputs keeps the resources of a scan with several roots apart.
//
// Outside a git repository each input is its own root, and the ID of a plain
// manifest's resource is derived from its path relative to that root. Scanning
// dev and prod recorded dev/pod.yaml and prod/pod.yaml both as pod.yaml, so two
// Pods with the same name got the same ID and one silently replaced the other.
//
// Local inputs are therefore reported relative to the deepest directory their
// roots share: dev/pod.yaml and prod/pod.yaml, the paths and IDs a scan of their
// parent directory, or of both inside one git repository, already produces. A
// cloned remote repository is checked out in a random temporary directory, so
// it is named by its repository instead, which stays the same from run to run.
// A scan with a single root, local or remote, is left unchanged.
//
// Local roots that share no directory, such as two Windows volumes, are left as
// they are, and resources with the same relative path and identity can still
// merge.
func anchorInputs(ctx context.Context, inputs []loadedInput) {
	anchors := make(map[[2]string]struct{}, len(inputs))
	legacyAnchors := make(map[[2]string]struct{}, len(inputs))
	for _, input := range inputs {
		if input.root != "" || input.remote.qualified != "" {
			anchors[[2]string{input.root, input.remote.qualified}] = struct{}{}
			legacyAnchors[[2]string{input.root, input.remote.legacy}] = struct{}{}
		}
	}
	if len(anchors) < 2 {
		for i := range inputs {
			if inputs[i].remote.azure {
				rekeyPlainManifests(&inputs[i], "", nil, unchangedSource)
			}
		}
		return
	}

	// The old loader left paths untouched when all projects shared a
	// single anchor. Start with exactly those IDs, including local rebasing.
	single := len(legacyAnchors) < 2
	shared := sharedRoot(ctx, inputs)
	for i := range inputs {
		input := &inputs[i]
		switch {
		case input.remote.azure:
			// Reserve all other inputs' final IDs before choosing Azure paths.
			continue
		case input.remote.qualified != "":
			rekeyPlainManifests(input, input.remote.legacy, nil, unchangedSource)
		case shared != "" && input.root != "" && input.root != shared:
			prefix, err := filepath.Rel(shared, input.root)
			if err != nil {
				continue
			}
			root := input.root
			rekeyPlainManifests(input, prefix, nil, func(source reporthandling.Source) reporthandling.Source {
				if source.Path == root && !filepath.IsAbs(source.RelativePath) {
					source.Path = shared
					source.RelativePath = filepath.Join(prefix, source.RelativePath)
				}
				return source
			})
		}
	}
	prefixes := azureManifestPrefixes(inputs, single)
	for i := range inputs {
		input := &inputs[i]
		if input.remote.azure {
			rekeyPlainManifests(input, input.remote.legacyPrefix(single), prefixes, unchangedSource)
		}
	}
}

func unchangedSource(source reporthandling.Source) reporthandling.Source { return source }

func (r remoteAnchor) legacyPrefix(single bool) string {
	if single {
		return ""
	}
	return r.legacy
}

type remoteManifest struct {
	remote         remoteAnchor
	path, identity string
}

// Reserve every existing ID before qualifying collisions. A local manifest
// may already occupy even the project-qualified path.
func azureManifestPrefixes(inputs []loadedInput, single bool) map[remoteManifest]string {
	if !slices.ContainsFunc(inputs, func(input loadedInput) bool { return input.remote.azure }) {
		return nil
	}
	reserved := map[string]int{}
	manifests := map[remoteManifest]*localworkload.LocalWorkload{}
	var collisions []remoteManifest
	for _, input := range inputs {
		for _, w := range input.workloads {
			lw, ok := w.(*localworkload.LocalWorkload)
			if !input.remote.azure || !ok || !isPlainManifest(input.sources[w.GetID()]) {
				reserved[w.GetID()]++
				continue
			}
			m := remoteManifest{input.remote, lw.GetPath(), lw.BaseObject.GetID()}
			if _, seen := manifests[m]; seen {
				continue
			}
			manifests[m] = lw
			if prefix := input.remote.legacyPrefix(single); prefix != "" {
				lw.SetPath(filepath.Join(prefix, m.path))
			}
			reserved[lw.GetID()]++
		}
	}
	for m, lw := range manifests {
		if reserved[lw.GetID()] > 1 {
			collisions = append(collisions, m)
		}
		lw.SetPath(m.path)
	}
	// Resolve competing candidates in a stable order, independent of input order.
	slices.SortFunc(collisions, func(a, b remoteManifest) int {
		return cmp.Or(cmp.Compare(a.remote.qualified, b.remote.qualified), cmp.Compare(a.path, b.path), cmp.Compare(a.identity, b.identity))
	})
	prefixes := make(map[remoteManifest]string, len(collisions))
	for _, m := range collisions {
		lw := manifests[m]
		prefix := m.remote.qualified
		for n := 1; ; n++ {
			lw.SetPath(filepath.Join(prefix, m.path))
			id := lw.GetID()
			if reserved[id] == 0 {
				reserved[id]++
				prefixes[m] = prefix
				break
			}
			prefix = filepath.Join(fmt.Sprintf("~azure-%d", n), m.remote.qualified)
		}
		lw.SetPath(m.path)
	}
	return prefixes
}

// rekeyPlainManifests records the plain manifests of input below prefix, which
// changes their IDs, and passes every source through rebase.
func rekeyPlainManifests(input *loadedInput, prefix string, prefixes map[remoteManifest]string, rebase func(reporthandling.Source) reporthandling.Source) {
	// Re-keyed entries go into a new map, so a new ID can never overwrite an old
	// one that is still to be visited.
	rebased := make(map[string]reporthandling.Source, len(input.sources))
	for id, source := range input.sources {
		if !isPlainManifest(source) {
			rebased[id] = rebase(source)
		}
	}
	for _, w := range input.workloads {
		lw, ok := w.(*localworkload.LocalWorkload)
		if !ok {
			continue
		}
		source, ok := input.sources[lw.GetID()]
		if !ok || !isPlainManifest(source) {
			continue
		}
		originalPath := lw.GetPath()
		if prefix != "" {
			lw.SetPath(filepath.Join(prefix, originalPath))
		}
		if final, ok := prefixes[remoteManifest{input.remote, originalPath, lw.BaseObject.GetID()}]; ok && final != prefix {
			legacyID := lw.GetID()
			lw.SetPath(filepath.Join(final, originalPath))
			if input.legacyAzureIDs == nil {
				input.legacyAzureIDs = make(map[string]string)
			}
			input.legacyAzureIDs[lw.GetID()] = legacyID
		}
		id := lw.GetID()
		if input.remote.azure {
			// Keep project identity even when this scan needs no qualification.
			// Use the normal workload ID format without the document index.
			file := source.RelativePath
			if file == "" {
				file = originalPath
			}
			final := lw.GetPath()
			// The selected ref can change between baseline and head. Keep
			// it in the scan path, but compare the file within its repository.
			lw.SetPath(filepath.ToSlash(filepath.Join(input.remote.repository, file)))
			if input.azureManifestIDs == nil {
				input.azureManifestIDs = make(map[string]string)
			}
			input.azureManifestIDs[id] = lw.GetID()
			lw.SetPath(filepath.ToSlash(filepath.Join(input.remote.qualified, file)))
			if input.azureRefManifestIDs == nil {
				input.azureRefManifestIDs = make(map[string]string)
			}
			input.azureRefManifestIDs[id] = lw.GetID()
			lw.SetPath(final)
		}
		rebased[id] = rebase(source)
	}
	input.sources = rebased
}

// separateTerraformRenders keeps the resources apart that several inputs render
// from the same Terraform file with different values.
//
// The ID of such a resource is derived from its file and its number among the
// resources rendered from that file. A scan of one directory goes on counting
// when a module is called again, but every input starts at 0. A configuration
// and the local module it calls, both named as inputs, gave the Pod with the
// values of the call and the Pod with the module's defaults the same ID, and
// the later input silently replaced the other.
//
// A resource whose ID an earlier input uses for something else gets the next
// free number. One that an earlier input has from the same block, with the same
// values on the same lines, gets the ID it has there, so it is still reported
// once.
func separateTerraformRenders(inputs []loadedInput) {
	if len(inputs) < 2 {
		return
	}
	taken := map[string]bool{}                       // IDs
	earlierPaths := map[[sha256.Size]byte][]string{} // by digest
	earlierLocations := map[string]cautils.SourceLocation{}
	// By taken ID, a higher number of the same object below which none is free.
	// The searches of many copies of a resource would otherwise try the same
	// taken numbers over and over.
	nextNumber := map[string]int{}
	for i := range inputs {
		input := &inputs[i]
		reused := map[[sha256.Size]byte]int{} // how many of earlierPaths are taken
		newPaths := map[[sha256.Size]byte][]string{}
		sources := map[string]reporthandling.Source{}
		locations := map[string]cautils.SourceLocation{}
		renders := terraformRenders(input)
		for _, render := range renders {
			location, hasLocation := input.terraformLocations[render.id]
			digest, err := render.digest(location)
			if err != nil {
				continue // unreachable, the objects were made from JSON
			}
			if n := reused[digest]; n < len(earlierPaths[digest]) {
				render.setPath(earlierPaths[digest][n])
				reused[digest]++
			} else {
				lw, number := render.workloads[0], render.number
				var tried []string
				for id := lw.GetID(); taken[id]; id = lw.GetID() {
					tried = append(tried, id)
					number = max(number+1, nextNumber[id])
					lw.SetPath(fmt.Sprintf("%s:%d", render.file, number))
				}
				for _, id := range tried {
					nextNumber[id] = number
				}
				render.setPath(lw.GetPath())
				newPaths[digest] = append(newPaths[digest], render.workloads[0].GetPath())
			}
			id := render.workloads[0].GetID()
			taken[id] = true
			sources[id] = input.sources[render.id]
			if hasLocation {
				// Coalesced renders share one SARIF identity. Pick the smallest
				// instance across inputs (the standalone root sorts first), while
				// retaining sensitive fields from every render.
				if previous, ok := earlierLocations[id]; ok {
					location.Instance = min(previous.Instance, location.Instance)
					location = location.WithSensitiveFieldsOf(previous)
				}
				locations[id] = location
			}
		}
		for _, render := range renders {
			delete(input.sources, render.id)
			delete(input.terraformLocations, render.id)
		}
		maps.Copy(input.sources, sources)
		maps.Copy(input.terraformLocations, locations)
		maps.Copy(earlierLocations, locations)
		for digest, paths := range newPaths {
			earlierPaths[digest] = append(earlierPaths[digest], paths...)
		}
	}
}

// terraformRender is what an input has for one ID of a Terraform file. It is
// more than one object if they share the ID, like two items of a List with the
// same name.
type terraformRender struct {
	id        string // the ID the input was loaded with
	file      string
	number    int
	workloads []*localworkload.LocalWorkload
}

// terraformRenders returns the resources of input that were rendered from
// Terraform files, in the order they were loaded in.
func terraformRenders(input *loadedInput) []*terraformRender {
	var renders []*terraformRender
	byID := map[string]*terraformRender{}
	for _, w := range input.workloads {
		lw, ok := w.(*localworkload.LocalWorkload)
		if !ok {
			continue
		}
		id := lw.GetID()
		if input.sources[id].FileType != terraformFileType {
			continue
		}
		file, number, ok := splitTerraformWorkloadPath(lw.GetPath())
		if !ok {
			continue
		}
		if byID[id] == nil {
			byID[id] = &terraformRender{id: id, file: file, number: number}
			renders = append(renders, byID[id])
		}
		byID[id].workloads = append(byID[id].workloads, lw)
	}
	return renders
}

// setPath gives every object of the render the same path, and so the same ID.
func (r *terraformRender) setPath(path string) {
	for _, lw := range r.workloads {
		lw.SetPath(path)
	}
}

// digest returns the digest of the file, the positions of the block and its
// fields, and the objects without the path that their ID is derived from. Two
// blocks of a file can render the same object, and so can one block that writes
// a field on another line when its keys are computed. Each has to be reported.
func (r *terraformRender) digest(location cautils.SourceLocation) ([sha256.Size]byte, error) {
	// JSON sorts the keys of maps. It would also replace the bytes of a file
	// name that are not UTF-8, so the name is quoted.
	content := []any{strconv.Quote(r.file), location.Positions()}
	for _, lw := range r.workloads {
		object := maps.Clone(lw.GetObject())
		delete(object, localworkload.PathKey)
		content = append(content, object)
	}
	encoded, err := json.Marshal(content)
	return sha256.Sum256(encoded), err
}

// splitTerraformWorkloadPath splits the path of a resource from a Terraform
// file, "<file>:<number>".
func splitTerraformWorkloadPath(workloadPath string) (string, int, bool) {
	colon := strings.LastIndex(workloadPath, ":")
	if colon < 0 {
		return "", 0, false
	}
	number, err := strconv.Atoi(workloadPath[colon+1:])
	return workloadPath[:colon], number, err == nil
}

// separateHelmRenders keeps the resources apart that several inputs render
// from the same Helm template file under different charts (for example when a
// scan names both a parent chart and its subchart, "shop shop/charts/web").
//
// Each Helm resource's ID is derived from its LocalWorkload path
// ("<templatePath>:<docIndex>" or "<templatePath>"). Unlike Terraform
// resources, the trailing ":<docIndex>" is the YAML document position inside
// the rendered template, which SARIF location resolution and fix helpers parse
// from the last colon. Disambiguating colliding renders therefore prefixes the
// chart path before the template path while keeping the trailing ":<docIndex>"
// intact. Identical renders from the same chart still share one ID and are
// reported once.
func separateHelmRenders(inputs []loadedInput) {
	if len(inputs) < 2 {
		return
	}
	taken := map[string]bool{}
	earlierPaths := map[[sha256.Size]byte][]string{}
	for i := range inputs {
		input := &inputs[i]
		reused := map[[sha256.Size]byte]int{}
		newPaths := map[[sha256.Size]byte][]string{}
		sources := map[string]reporthandling.Source{}
		chartIDs := map[string]string{}
		renders := helmRenders(input)
		for _, render := range renders {
			source := input.sources[render.id]
			chartID := helmChartIdentity(input, render.id, source)
			digest, err := render.digest(chartID, source)
			if err != nil {
				continue
			}
			if n := reused[digest]; n < len(earlierPaths[digest]) {
				render.setPath(earlierPaths[digest][n])
				reused[digest]++
			} else {
				lw := render.workloads[0]
				if taken[lw.GetID()] {
					qualifier := chartID
					candidate := fmt.Sprintf("%s#%s%s", qualifier, render.basePath, render.suffix)
					lw.SetPath(candidate)
					for n := 2; taken[lw.GetID()]; n++ {
						candidate = fmt.Sprintf("%s#%d#%s%s", qualifier, n, render.basePath, render.suffix)
						lw.SetPath(candidate)
					}
					render.setPath(lw.GetPath())
				}
				newPaths[digest] = append(newPaths[digest], lw.GetPath())
			}
			id := render.workloads[0].GetID()
			taken[id] = true
			sources[id] = source
			if rawChartID, ok := input.helmChartIDs[render.id]; ok {
				chartIDs[id] = rawChartID
			}
		}
		for _, render := range renders {
			delete(input.sources, render.id)
			delete(input.helmChartIDs, render.id)
		}
		maps.Copy(input.sources, sources)
		if input.helmChartIDs != nil {
			maps.Copy(input.helmChartIDs, chartIDs)
		}
		for digest, paths := range newPaths {
			earlierPaths[digest] = append(earlierPaths[digest], paths...)
		}
	}
}

func helmChartIdentity(input *loadedInput, id string, source reporthandling.Source) string {
	chartID := ""
	if input != nil {
		chartID = input.helmChartIDs[id]
	}
	if chartID == "" {
		chartID = source.HelmPath
	}
	if chartID == "" {
		chartID = source.HelmChartName
	}
	if input != nil && input.remote.qualified != "" && chartID != "" {
		return input.remote.qualified + ":" + chartID
	}
	return chartID
}

type helmRender struct {
	id        string
	basePath  string
	suffix    string // ":<docIndex>" when present, or ""
	workloads []*localworkload.LocalWorkload
}

func helmRenders(input *loadedInput) []*helmRender {
	var renders []*helmRender
	byID := map[string]*helmRender{}
	for _, w := range input.workloads {
		lw, ok := w.(*localworkload.LocalWorkload)
		if !ok {
			continue
		}
		id := lw.GetID()
		if input.sources[id].FileType != reporthandling.SourceTypeHelmChart {
			continue
		}
		if byID[id] == nil {
			basePath, suffix := splitHelmWorkloadPath(lw.GetPath())
			byID[id] = &helmRender{id: id, basePath: basePath, suffix: suffix}
			renders = append(renders, byID[id])
		}
		byID[id].workloads = append(byID[id].workloads, lw)
	}
	return renders
}

func (r *helmRender) setPath(workloadPath string) {
	for _, lw := range r.workloads {
		lw.SetPath(workloadPath)
	}
}

func (r *helmRender) digest(chartID string, source reporthandling.Source) ([sha256.Size]byte, error) {
	if chartID == "" {
		chartID = source.HelmPath
	}
	if chartID == "" {
		chartID = source.HelmChartName
	}
	objects := make([]string, 0, len(r.workloads))
	for _, lw := range r.workloads {
		object := maps.Clone(lw.GetObject())
		delete(object, localworkload.PathKey)
		raw, err := json.Marshal(object)
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		objects = append(objects, string(raw))
	}
	slices.Sort(objects)
	content := []any{
		strconv.Quote(chartID),
		strconv.Quote(source.RelativePath),
		strconv.Quote(r.basePath),
		r.suffix,
		objects,
	}
	encoded, err := json.Marshal(content)
	return sha256.Sum256(encoded), err
}

// splitHelmWorkloadPath splits a Helm LocalWorkload path ("<template>:<docIndex>"
// or "<template>") into its path prefix and optional ":<docIndex>" suffix,
// ignoring a Windows drive-letter colon.
func splitHelmWorkloadPath(workloadPath string) (basePath, suffix string) {
	volume := filepath.VolumeName(workloadPath)
	rest := workloadPath[len(volume):]
	colon := strings.LastIndex(rest, ":")
	if colon < 0 {
		return workloadPath, ""
	}
	if idx, err := strconv.Atoi(rest[colon+1:]); err != nil || idx < 0 {
		return workloadPath, ""
	}
	splitAt := len(volume) + colon
	return workloadPath[:splitAt], workloadPath[splitAt:]
}

// logicalRemoteName keeps the catalog's existing anchor format except where
// it omits the project or the requested commit. Keep catalog IDs unchanged.
func logicalRemoteName(gitURL giturl.IGitAPI) string {
	sha := cautils.GitURLCommit(gitURL)
	if sha == "" && (gitURL.GetProvider() != "azure" || cautils.GitURLTag(gitURL) != "") {
		return gitRemoteName(gitURL).legacy
	}
	owner := gitURL.GetOwnerName()
	if project, ok := gitURL.(interface{ GetProjectName() string }); ok && gitURL.GetProvider() == "azure" {
		owner = path.Join(owner, project.GetProjectName(), "_git")
	}
	name := path.Join(gitURL.GetHostName(), owner, gitURL.GetRepoName())
	if sha != "" {
		return name + "@commit~" + strings.ToLower(sha)
	}
	if branch := gitURL.GetBranchName(); branch != "" {
		return name + "@" + branch
	}
	return name
}

type remoteAnchor struct {
	azure             bool
	legacy, qualified string
	repository        string
}

// Escape percent so a literal escape sequence stays distinct from its decoding.
var azureAnchorComponent = strings.NewReplacer("%", "%25", "/", "%2F", "\\", "%5C", "@", "%40")
var azureAnchorOwner = strings.NewReplacer("%", "%25", "/", "%2F", "\\", "%5C", "~", "%7E")

func gitRemoteName(gitURL giturl.IGitAPI) remoteAnchor {
	host, owner, repo := gitURL.GetHostName(), gitURL.GetOwnerName(), gitURL.GetRepoName()
	refMarker, ref := "", ""
	if branch := gitURL.GetBranchName(); branch != "" {
		refMarker, ref = "@", branch
	} else if tag := cautils.GitURLTag(gitURL); tag != "" {
		refMarker, ref = "@tag~", tag
	}
	legacyOwner := owner
	if azureURL, ok := gitURL.(*azure.AzureURL); ok {
		project := azureURL.GetProjectName()
		owner = azureAnchorOwner.Replace(owner)
		if project != "" {
			owner += "~" + azureAnchorOwner.Replace(project)
		}
		if refMarker == "@tag~" {
			legacyOwner += "~" + project
		}
		repository := path.Join(host, owner, azureAnchorComponent.Replace(repo))
		return remoteAnchor{
			repository: repository,
			azure:      true,
			legacy:     path.Join(host, legacyOwner, repo) + refMarker + ref,
			qualified:  repository + refMarker + azureAnchorComponent.Replace(ref),
		}
	}
	name := path.Join(host, owner, repo) + refMarker + ref
	return remoteAnchor{legacy: name, qualified: name}
}

// isPlainManifest reports whether source is a YAML or JSON file read as is,
// whose resources carry a root-relative path in their IDs. Rendered Helm,
// Kustomize and Terraform resources carry their own absolute paths.
func isPlainManifest(source reporthandling.Source) bool {
	return source.FileType == reporthandling.SourceTypeYaml || source.FileType == reporthandling.SourceTypeJson
}

// sharedRoot returns the deepest directory containing every input root, or ""
// when the inputs have fewer than two distinct roots or share no directory.
func sharedRoot(ctx context.Context, inputs []loadedInput) string {
	var first, shared string
	distinct := false
	for _, input := range inputs {
		switch {
		case input.root == "":
		case first == "":
			first, shared = input.root, input.root
		default:
			distinct = distinct || input.root != first
			for !isWithinDir(shared, input.root) {
				parent := filepath.Dir(shared)
				if parent == shared {
					logger.L().Ctx(ctx).Warning("scan inputs share no common directory; resources with the same relative path and identity may be reported once",
						helpers.String("first", first), helpers.String("other", input.root))
					return ""
				}
				shared = parent
			}
		}
	}
	if !distinct {
		return ""
	}
	return shared
}

// isWithinDir reports whether target is dir or lies below it.
func isWithinDir(dir, target string) bool {
	rel, err := filepath.Rel(dir, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (fileHandler *FileResourceHandler) GetCloudProvider() string {
	return ""
}

// Preflight is not supported for file-based scans: there is no API server to
// check RBAC access against.
func (fileHandler *FileResourceHandler) Preflight(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (*PreflightResult, error) {
	return nil, ErrPreflightNotSupported
}

// EstimateClusterSize always returns 0 for file-based scans since streaming
// is not needed for local or URL-based resources.
func (fileHandler *FileResourceHandler) EstimateClusterSize(ctx context.Context, scanInfo *cautils.ScanInfo) (int, error) {
	return 0, nil
}

// StreamResourcesBatches provides a streaming interface for file-based resources.
// This implementation loads all resources via GetResources and returns them as a
// single batch — it provides no memory bound and behaves identically to the
// non-streaming path. File-based scans should not rely on --enable-streaming for
// memory reduction.
func (fileHandler *FileResourceHandler) StreamResourcesBatches(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (<-chan *cautils.ResourceBatch, <-chan error, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, err
	}
	batchChan := make(chan *cautils.ResourceBatch, 1)
	errChan := make(chan error, 1)

	// Collect synchronously so sessionObj mutations (ExcludedRules,
	// SingleResourceScan, ResourceSource) happen-before the caller's
	// NewOPAProcessor/ProcessWithStreaming read them, instead of racing from a
	// producer goroutine like the eager path did. File collection is local and
	// fast, so this blocks no longer than the old async body did.
	k8sResources, allResources, externalResources, excludedRulesMap, err := fileHandler.GetResources(ctx, sessionObj, scanInfo)
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, err
	}
	if err != nil {
		return nil, nil, 0, err
	}
	if err := checkScanTargets(scanInfo, k8sResources, allResources, externalResources, sessionObj.KindFilterContext); err != nil {
		return nil, nil, 0, err
	}
	sessionObj.ExcludedRules = excludedRulesMap

	go func() {
		defer close(errChan)
		defer close(batchChan)

		// Create a single batch with all resources
		batch := cautils.NewResourceBatch(cautils.ClusterScope)
		batch.K8SResources = k8sResources
		batch.AllResources = allResources
		batch.ExternalResources = externalResources

		publishFileResourceBatch(ctx, batchChan, errChan, batch)
	}()

	return batchChan, errChan, 0, nil
}

func publishFileResourceBatch(ctx context.Context, batchChan chan<- *cautils.ResourceBatch, errChan chan<- error, batch *cautils.ResourceBatch) {
	if err := ctx.Err(); err != nil {
		errChan <- err
		return
	}

	select {
	case batchChan <- batch:
	case <-ctx.Done():
		errChan <- ctx.Err()
	}
}

// helmValueOptionsFromScanInfo extracts the user-supplied Helm value/release/capability flags from ScanInfo
// into the cautils.HelmValueOptions used by chart rendering.
func helmValueOptionsFromScanInfo(scanInfo *cautils.ScanInfo) cautils.HelmValueOptions {
	if scanInfo == nil {
		return cautils.HelmValueOptions{}
	}
	return cautils.HelmValueOptions{
		ValueFiles:       scanInfo.HelmValueFiles,
		Values:           scanInfo.HelmSetValues,
		StringValues:     scanInfo.HelmSetStringValues,
		FileValues:       scanInfo.HelmSetFileValues,
		ReleaseName:      scanInfo.HelmReleaseName,
		ReleaseNamespace: scanInfo.HelmReleaseNamespace,
		KubeVersion:      scanInfo.HelmKubeVersion,
		APIVersions:      scanInfo.HelmAPIVersions,
	}
}

// setHelmValueFlags returns the Helm rendering flags set on scanInfo, in the
// order the scan command declares them.
func setHelmValueFlags(scanInfo *cautils.ScanInfo) []string {
	if scanInfo == nil {
		return nil
	}
	var flags []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"--values", len(scanInfo.HelmValueFiles) > 0},
		{"--set", len(scanInfo.HelmSetValues) > 0},
		{"--set-string", len(scanInfo.HelmSetStringValues) > 0},
		{"--set-file", len(scanInfo.HelmSetFileValues) > 0},
		{"--release-name", scanInfo.HelmReleaseName != ""},
		{"--release-namespace", scanInfo.HelmReleaseNamespace != ""},
		{"--kube-version", scanInfo.HelmKubeVersion != ""},
		{"--api-versions", len(scanInfo.HelmAPIVersions) > 0},
	} {
		if f.set {
			flags = append(flags, f.name)
		}
	}
	return flags
}

// warnKustomizeOwnedHelmFlags warns per Kustomize-owned chart when CLI Helm
// flags are set, because Kustomize's HelmChartInflationGenerator renders those
// charts independently and ignores standalone Helm flags.
func warnKustomizeOwnedHelmFlags(ctx context.Context, scanInfo *cautils.ScanInfo, kustomizeOwnedCharts, standaloneCharts []string) {
	flags := setHelmValueFlags(scanInfo)
	if len(flags) == 0 || len(kustomizeOwnedCharts) == 0 {
		return
	}
	owned := slices.Clone(kustomizeOwnedCharts)
	slices.Sort(owned)
	owned = slices.Compact(owned)

	standalone := slices.Clone(standaloneCharts)
	slices.Sort(standalone)
	standalone = slices.Compact(standalone)

	flagList := strings.Join(flags, ", ")
	for _, chartDir := range owned {
		fields := []helpers.IDetails{helpers.String("chart", chartDir)}
		if len(standalone) > 0 {
			fields = append(fields, helpers.String("standaloneCharts", strings.Join(standalone, ", ")))
		}
		logger.L().Ctx(ctx).Warning(
			"Helm flags do not apply to Kustomize-owned Helm chart (rendered independently via HelmChartInflationGenerator): "+flagList,
			fields...,
		)
	}
}

// warnHelmFlagsWithoutChart warns about the Helm rendering flags set on a scan
// that rendered no Helm chart. Plain manifests, Kustomize builds and Terraform
// files never read these flags, so the scan would otherwise report its input as
// if the overrides had applied.
func warnHelmFlagsWithoutChart(ctx context.Context, scanInfo *cautils.ScanInfo) {
	if flags := setHelmValueFlags(scanInfo); len(flags) > 0 {
		logger.L().Ctx(ctx).Warning("Helm flags have no effect, as no Helm chart was rendered from the scan input: " + strings.Join(flags, ", "))
	}
}

// pathFilterFromScanInfo compiles the exclusions that apply to a single scan input, from the
// ignore file at its root and from --exclude-path. It returns nil when nothing is excluded.
func pathFilterFromScanInfo(ctx context.Context, input string, scanInfo *cautils.ScanInfo) (*cautils.PathFilter, error) {
	if scanInfo == nil {
		return nil, nil
	}

	filter, err := cautils.NewScanPathFilter(input, scanInfo.ExcludePaths, !scanInfo.NoIgnoreFile, scanInfo.EffectiveGitCloneDepth())
	if err != nil {
		return nil, err
	}
	if filter != nil {
		logger.L().Ctx(ctx).Info("Path exclusions in effect",
			helpers.String("root", filter.Root()),
			helpers.Int("patterns", len(filter.Patterns())))
		logger.L().Debug("Path exclusion patterns", helpers.Interface("patterns", filter.Patterns()))
	}

	return filter, nil
}

func getWorkloadFromHelmChart(ctx context.Context, path, helmPath, workloadPath string, helmValueOpts cautils.HelmValueOptions, cloneDepth int, workspaceOpt ...string) (map[string]reporthandling.Source, []workloadinterface.IMetadata, error) {
	clonedRepo := cautils.GetClonedPath(path, cloneDepth)
	if clonedRepo != "" {
		workloadPath = filepath.Join(clonedRepo, workloadPath)
	}

	helmSourceToWorkloads, helmSourceToChart, _, err := cautils.LoadResourcesFromHelmChartsInClone(ctx, helmPath, clonedRepo, helmValueOpts, nil, nil, workspaceOpt...)
	if err != nil {
		return nil, nil, err
	}

	templatePath := workloadPath
	if clonedRepo == "" {
		templatePath, err = filepath.Abs(workloadPath)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve Helm workload path %q: %w", workloadPath, err)
		}
	}

	wlSource, ok := helmSourceToWorkloads[templatePath]
	if ok && clonedRepo == "" {
		// filepath.Abs can collapse "link/.." before the filesystem resolves the symlink.
		requested, statErr := os.Stat(workloadPath)
		if statErr == nil {
			template, templateErr := os.Stat(templatePath)
			ok = templateErr == nil && os.SameFile(requested, template)
		} else {
			// A packaged template's path can be missing or have a non-directory component.
			ok = errors.Is(statErr, os.ErrNotExist) || errors.Is(statErr, syscall.ENOTDIR)
		}
	}
	if !ok && clonedRepo == "" {
		var ambiguous bool
		templatePath, ambiguous = findLocalHelmTemplateAlias(workloadPath, helmSourceToWorkloads, workspaceOpt...)
		if ambiguous {
			return nil, nil, fmt.Errorf("workload %s matches multiple templates in chart %s", workloadPath, helmPath)
		}
		wlSource, ok = helmSourceToWorkloads[templatePath]
	}
	if !ok {
		return nil, nil, fmt.Errorf("workload %s not found in chart %s", workloadPath, helmPath)
	}

	if len(wlSource) != 1 {
		return nil, nil, fmt.Errorf("workload %s found multiple times in chart %s", workloadPath, helmPath)
	}

	helmChart, ok := helmSourceToChart[templatePath]
	if !ok {
		return nil, nil, fmt.Errorf("helmChart not found for workload %s", workloadPath)
	}

	repoPath := filepath.Dir(templatePath)
	if clonedRepo != "" {
		repoPath = clonedRepo
	}
	repoRoot, gitRepo := extractGitRepo(repoPath)
	workloadSource := getWorkloadSourceHelmChart(repoRoot, templatePath, gitRepo, helmChart)

	workloadIDToSource := make(map[string]reporthandling.Source, 1)
	workloadIDToSource[wlSource[0].GetID()] = workloadSource

	var workloads []workloadinterface.IMetadata
	workloads = append(workloads, wlSource...)

	return workloadIDToSource, workloads, nil

}

func findLocalHelmTemplateAlias(workloadPath string, templates map[string][]workloadinterface.IMetadata, workspaceOpt ...string) (match string, ambiguous bool) {
	if len(workspaceOpt) > 0 && workspaceOpt[0] != "" && !pathcontainment.IsPathContained(workspaceOpt[0], workloadPath) {
		return "", false
	}
	requested, err := os.Stat(workloadPath)
	if err != nil || !requested.Mode().IsRegular() {
		return "", false
	}
	for templatePath := range templates {
		template, err := os.Stat(templatePath)
		if err != nil || !os.SameFile(requested, template) {
			continue
		}
		if match != "" {
			return "", true
		}
		match = templatePath
	}
	return match, false
}

func getWorkloadSourceHelmChart(repoRoot string, source string, gitRepo *cautils.LocalGitRepository, helmChart cautils.Chart) reporthandling.Source {
	relSource, err := cautils.RelativeToRoot(repoRoot, source)
	if err == nil {
		source = relSource
	}

	var lastCommit reporthandling.LastCommit
	if gitRepo != nil {
		commitInfo, _ := gitRepo.GetFileLastCommit(source)
		if commitInfo != nil {
			lastCommit = reporthandling.LastCommit{
				Hash:           commitInfo.SHA,
				Date:           commitInfo.Author.Date,
				CommitterName:  commitInfo.Author.Name,
				CommitterEmail: commitInfo.Author.Email,
				Message:        commitInfo.Message,
			}
		}
	}

	return reporthandling.Source{
		Path:             repoRoot,
		HelmPath:         helmChart.Path,
		RelativePath:     source,
		FileType:         reporthandling.SourceTypeHelmChart,
		HelmChartName:    helmChart.Name,
		HelmTemplateFile: helmChart.Provenance.TemplateFile,
		HelmValuesPaths:  helmChart.Provenance.ValuesPaths,
		HelmTemplateLine: helmChart.Provenance.TemplateLine,
		LastCommit:       lastCommit,
	}
}

// resolveHelmRemotePath returns the repository-level remote path used to rewrite helm
// chart provenance, or "" when this is not a cloned-repo scan or the remote URL is
// unavailable — in which case callers fall back to local paths.
func resolveHelmRemotePath(clonedRepo string, gitRepo *cautils.LocalGitRepository) string {
	if clonedRepo == "" || gitRepo == nil {
		return ""
	}
	url, err := gitRepo.GetRemoteUrl()
	if err != nil {
		logger.L().Warning("failed to get remote url, helm sources will use local paths", helpers.Error(err))
		return ""
	}
	return strings.TrimSuffix(url, ".git")
}

// excludeFilesUnderDirectories drops entries from sourceToWorkloads whose source path falls
// under any of dirs. Used to keep a nested Kustomize directory's local inputs out of the
// plain-manifest results once that directory has already been rendered on its own, so the
// transformed and raw identities of the same resource don't both end up in the scan.
func excludeFilesUnderDirectories(sourceToWorkloads map[string][]workloadinterface.IMetadata, dirs []string) {
	if len(dirs) == 0 {
		return
	}
	for source := range sourceToWorkloads {
		if cautils.IsUnderAnyDir(source, dirs) {
			delete(sourceToWorkloads, source)
		}
	}
}

// getResourcesFromPath loads every scannable resource under path, from plain
// manifests, helm charts and kustomize directories, and maps each workload to the
// source file it came from. When workspace containment is configured via workspaceOpt,
// external references and symlinks outside the workspace are contained or skipped.
func getResourcesFromPath(ctx context.Context, path string, helmValueOpts cautils.HelmValueOptions, pathFilter *cautils.PathFilter, workspaceOpt ...string) (map[string]reporthandling.Source, []workloadinterface.IMetadata, []cautils.SkippedManifest, error) {
	_, workloadIDToSource, workloads, skips, err := getResourcesFromInput(ctx, path, helmValueOpts, pathFilter, cautils.DefaultGitCloneDepth, nil, nil, nil, workspaceOpt...)
	return workloadIDToSource, workloads, skips, err
}

func getResourcesFromInput(ctx context.Context, path string, helmValueOpts cautils.HelmValueOptions, pathFilter *cautils.PathFilter, cloneDepth int, terraformLocations map[string]cautils.SourceLocation, helmRendered *bool, digests cautils.ManifestDigests, workspaceOpt ...string) (string, map[string]reporthandling.Source, []workloadinterface.IMetadata, []cautils.SkippedManifest, error) {
	return getResourcesFromInputWithChartAccounting(ctx, path, helmValueOpts, pathFilter, cloneDepth, terraformLocations, helmRendered, nil, nil, digests, workspaceOpt...)
}

// getResourcesFromInputWithChartAccounting loads one scan input. It also returns the local root the
// input's paths are reported against, or "" for a cloned remote repository, whose
// temporary checkout must not leak into resource IDs. When terraformLocations
// is not nil, it is filled with the Terraform resource block of each resource
// converted from a .tf file, by resource ID. When helmRendered is not nil, it
// is set to true if a Helm chart was rendered. When standaloneCharts or
// kustomizeOwnedCharts are not nil, they record the chart directories rendered
// by standalone Helm vs. owned by Kustomize.
func getResourcesFromInputWithChartAccounting(ctx context.Context, path string, helmValueOpts cautils.HelmValueOptions, pathFilter *cautils.PathFilter, cloneDepth int, terraformLocations map[string]cautils.SourceLocation, helmRendered *bool, standaloneCharts, kustomizeOwnedCharts *[]string, digests cautils.ManifestDigests, workspaceOpt ...string) (string, map[string]reporthandling.Source, []workloadinterface.IMetadata, []cautils.SkippedManifest, error) {
	return getResourcesFromInputWithChartAccountingAndHelmIDs(ctx, path, helmValueOpts, pathFilter, cloneDepth, terraformLocations, nil, helmRendered, standaloneCharts, kustomizeOwnedCharts, digests, workspaceOpt...)
}

func getResourcesFromInputWithChartAccountingAndHelmIDs(ctx context.Context, path string, helmValueOpts cautils.HelmValueOptions, pathFilter *cautils.PathFilter, cloneDepth int, terraformLocations map[string]cautils.SourceLocation, helmChartIDs map[string]string, helmRendered *bool, standaloneCharts, kustomizeOwnedCharts *[]string, digests cautils.ManifestDigests, workspaceOpt ...string) (string, map[string]reporthandling.Source, []workloadinterface.IMetadata, []cautils.SkippedManifest, error) {
	var workspaceDir string
	if len(workspaceOpt) > 0 {
		workspaceDir = workspaceOpt[0]
	}

	workloadIDToSource := make(map[string]reporthandling.Source)
	var workloads []workloadinterface.IMetadata
	var allSkips []cautils.SkippedManifest

	clonedRepo := cautils.GetClonedPath(path, cloneDepth)
	if clonedRepo != "" {
		// A cloned repository is read at the folder or file its URL names,
		// such as .../tree/main/deploy, and at its root when the URL names none.
		clonedInput, err := cautils.ClonedInputPath(path, cloneDepth)
		if err != nil {
			return "", nil, nil, nil, err
		}
		path = clonedInput
	}

	// The files of a cloned repository are untrusted. A manifest or Terraform
	// file that is a symlink out of the clone is skipped, also when it leads
	// to a file in the workspace. A clone that is not in the workspace is held
	// to the workspace, which leaves out all its files.
	filesDir := workspaceDir
	if clonedRepo != "" && (workspaceDir == "" || pathcontainment.IsPathContained(workspaceDir, clonedRepo)) {
		filesDir = clonedRepo
	}

	// Get repo root. A glob input is not a path on disk: anchor it at the
	// directory file discovery walks, as the ignore file and --watch already do.
	rootInput, isGlob := cautils.GlobInputRoot(path)
	repoRoot, gitRepo := extractGitRepo(rootInput)

	// when scanning a single file, we consider the repository root to be
	// the directory of the scanned file. This applies to every file type: a
	// JSON or Terraform file left as the root makes its own relative path ".",
	// and the file is then reported without a source.
	if info, err := os.Stat(repoRoot); err == nil && !info.IsDir() {
		repoRoot = filepath.Dir(repoRoot)
	}

	// A broad directory input may contain Kustomize configurations below its root.
	// Render them first so the generic Helm and plain-manifest passes can respect
	// only the configurations whose builds actually succeeded.
	kustomizeResult, err := cautils.LoadResourcesFromKustomizeDirectoriesFiltered(ctx, path, pathFilter, filesDir)
	if err != nil {
		return "", nil, nil, nil, err
	}
	allSkips = append(allSkips, kustomizeResult.Skipped...)

	// Charts owned by a successful Kustomize build must not also be rendered as
	// standalone Helm releases. Unreferenced charts remain in generic discovery.
	var ownedHelmCharts []string
	if filesDir != "" {
		for _, d := range kustomizeResult.OwnedHelmChartDirectories {
			if pathcontainment.IsPathContained(filesDir, d) {
				ownedHelmCharts = append(ownedHelmCharts, d)
			}
		}
	} else {
		ownedHelmCharts = kustomizeResult.OwnedHelmChartDirectories
	}
	// A chart of a cloned repository must stay in the clone, like its other
	// files. The values files are the user's, so the clone is not passed as
	// the workspace, which would hold them to it too.
	helmSourceToWorkloads, helmSourceToChart, renderedCharts, helmSkips, err := cautils.LoadResourcesFromHelmChartsInCloneWithSkips(ctx, path, clonedRepo, helmValueOpts, ownedHelmCharts, pathFilter, workspaceDir)
	if err != nil {
		return "", nil, nil, nil, err
	}
	allSkips = append(allSkips, helmSkips...)
	// A rendered chart counts even when its values leave it no resources.
	if helmRendered != nil && len(renderedCharts) > 0 {
		*helmRendered = true
	}
	if standaloneCharts != nil && len(renderedCharts) > 0 {
		*standaloneCharts = append(*standaloneCharts, renderedCharts...)
	}
	if kustomizeOwnedCharts != nil && len(ownedHelmCharts) > 0 {
		*kustomizeOwnedCharts = append(*kustomizeOwnedCharts, ownedHelmCharts...)
	}

	// load resource from local file system
	// Kustomize-owned chart templates are covered by that build even though the
	// generic Helm renderer left them alone. CRDs are filtered separately according
	// to includeCRDs, so an omitted CRD remains available to the raw-file pass.
	coveredChartDirectories := append(append([]string{}, renderedCharts...), ownedHelmCharts...)
	// Use the same spelling as CloneRoots for digest keys and relative paths.
	// Git can resolve a symlink or expand a Windows short name in the temp path.
	manifestRoot := repoRoot
	if clonedRepo != "" {
		manifestRoot = clonedRepo
	}
	sourceToWorkloads, fileSkips, filesErr := digests.LoadResourcesFromFilesFiltered(ctx, path, manifestRoot, coveredChartDirectories, pathFilter, filesDir)
	allSkips = append(allSkips, fileSkips...)
	allSkips = append(allSkips, kustomizeResult.NotInBuildSkips(path, coveredChartDirectories, pathFilter, filesDir)...)
	allSkips = cautils.DeduplicateSkippedManifests(allSkips)
	if filesErr != nil && !errors.Is(filesErr, cautils.ErrNoManifestFiles) {
		if !errors.Is(filesErr, cautils.ErrManifestsNotLoaded) {
			return "", nil, nil, allSkips, filesErr
		}
		// A directory or glob can still have resources from the other loaders.
		// A malformed file named as the input must still fail immediately.
		if !isGlob {
			info, statErr := os.Stat(path)
			if statErr != nil || !info.IsDir() {
				return "", nil, nil, allSkips, filesErr
			}
		}
	}
	terraformSourceToWorkloads, terraformSkips, terraformPathLocations, err := cautils.LoadResourcesFromTerraformWithLocations(ctx, path, pathFilter, filesDir)
	// Both loaders report a file that leads out of the workspace root. The other
	// Terraform entries are all kept, also when two calls to a module leave out
	// the same: each of them lowers the coverage score.
	allSkips = append(allSkips, slices.DeleteFunc(terraformSkips, func(skip cautils.SkippedManifest) bool {
		return slices.ContainsFunc(allSkips, func(other cautils.SkippedManifest) bool {
			return other.Path == skip.Path && other.Reason == skip.Reason
		})
	})...)
	if err != nil {
		return "", nil, nil, allSkips, err
	}
	// merge Terraform-derived workloads, same pattern as the Kustomize block below
	for source, ws := range terraformSourceToWorkloads {
		workloads = append(workloads, ws...)
		relSource, err := cautils.RelativeToRoot(repoRoot, source)
		if err == nil {
			source = relSource
		}

		var lastCommit reporthandling.LastCommit
		if gitRepo != nil {
			if commitInfo, _ := gitRepo.GetFileLastCommit(source); commitInfo != nil {
				lastCommit = reporthandling.LastCommit{
					Hash:           commitInfo.SHA,
					Date:           commitInfo.Author.Date,
					CommitterName:  commitInfo.Author.Name,
					CommitterEmail: commitInfo.Author.Email,
					Message:        commitInfo.Message,
				}
			}
		}

		var workloadSource reporthandling.Source
		if clonedRepo != "" {
			workloadSource = reporthandling.Source{
				Path:         "",
				RelativePath: source,
				FileType:     terraformFileType,
				LastCommit:   lastCommit,
			}
		} else {
			workloadSource = reporthandling.Source{
				Path:         repoRoot,
				RelativePath: source,
				FileType:     terraformFileType,
				LastCommit:   lastCommit,
			}
		}

		for i := range ws {
			workloadIDToSource[ws[i].GetID()] = workloadSource
			if terraformLocations == nil {
				continue
			}
			if lw, ok := ws[i].(*localworkload.LocalWorkload); ok {
				if location, ok := terraformPathLocations[lw.GetPath()]; ok {
					terraformLocations[ws[i].GetID()] = location
				}
			}
		}
	}

	// update workloads and workloadIDToSource
	var warnIssued bool
	for source, ws := range sourceToWorkloads {
		// Kustomize can transform identity fields, so identity deduplication cannot
		// reliably remove the corresponding raw input. Exclude only paths covered by
		// successful builds; broken nested configurations retain their raw fallback.
		if kustomizeResult.OwnsPlainFile(source) {
			rel, err := cautils.RelativeToRoot(manifestRoot, source)
			if err != nil {
				rel = source
			}
			digests.Forget(filepath.Join(manifestRoot, rel))
			continue
		}
		workloads = append(workloads, ws...)

		relSource, err := cautils.RelativeToRoot(manifestRoot, source)

		if err == nil {
			source = relSource
		}

		var filetype string
		if cautils.IsYaml(source) {
			filetype = reporthandling.SourceTypeYaml
		} else if cautils.IsJson(source) {
			filetype = reporthandling.SourceTypeJson
		} else {
			continue
		}

		var lastCommit reporthandling.LastCommit
		if gitRepo != nil {
			commitInfo, err := gitRepo.GetFileLastCommit(source)
			if err != nil && !warnIssued {
				logger.L().Debug("Git scan skipped", helpers.Error(err))
				warnIssued = true // croak only once
			}

			if commitInfo != nil {
				lastCommit = reporthandling.LastCommit{
					Hash:           commitInfo.SHA,
					Date:           commitInfo.Author.Date,
					CommitterName:  commitInfo.Author.Name,
					CommitterEmail: commitInfo.Author.Email,
					Message:        commitInfo.Message,
				}
			}
		}

		// source falls back to the unmodified path when filepath.Rel failed above;
		// relSource is empty there, and a source with no relative path is dropped
		// outright by the SARIF and GitLab SAST printers
		var workloadSource reporthandling.Source
		if clonedRepo != "" {
			workloadSource = reporthandling.Source{
				Path:         "",
				RelativePath: source,
				FileType:     filetype,
				LastCommit:   lastCommit,
			}
		} else {
			workloadSource = reporthandling.Source{
				Path:         repoRoot,
				RelativePath: source,
				FileType:     filetype,
				LastCommit:   lastCommit,
			}
		}

		for i := range ws {
			workloadIDToSource[ws[i].GetID()] = workloadSource
		}
	}

	if len(workloads) == 0 {
		logger.L().Debug("files found in local storage", helpers.Int("files", len(sourceToWorkloads)), helpers.Int("workloads", len(workloads)))
	}

	helmRemotePath := resolveHelmRemotePath(clonedRepo, gitRepo)

	// process the helm charts rendered above
	for source, ws := range helmSourceToWorkloads {
		workloads = append(workloads, ws...)
		helmChart := helmSourceToChart[source]
		chartIdentity := helmChart.Path

		chartRoot := repoRoot
		if helmRemotePath != "" {
			if relChart, relErr := cautils.RelativeToRoot(clonedRepo, helmChart.Path); relErr == nil && relChart != "" && relChart != "." {
				chartIdentity = strings.TrimRight(helmRemotePath, "/") + "/" + filepath.ToSlash(relChart)
			} else {
				chartIdentity = helmRemotePath
			}
			helmChart.Path = helmRemotePath
			chartRoot = ""
			source = strings.TrimPrefix(source, fmt.Sprintf("%s/", clonedRepo))
		}

		workloadSource := getWorkloadSourceHelmChart(chartRoot, source, gitRepo, helmChart)

		for i := range ws {
			id := ws[i].GetID()
			workloadIDToSource[id] = workloadSource
			if helmChartIDs != nil {
				helmChartIDs[id] = chartIdentity
			}
		}
	}

	if len(helmSourceToWorkloads) > 0 { // && len(helmSourceToNodes) > 0
		logger.L().Debug("helm templates found in local storage", helpers.Int("helmTemplates", len(helmSourceToWorkloads)), helpers.Int("workloads", len(workloads)))
	}

	// lastCommitOf looks each file up once: several resources can come from one.
	commits := map[string]reporthandling.LastCommit{}
	lastCommitOf := func(file string) reporthandling.LastCommit {
		if commit, ok := commits[file]; ok {
			return commit
		}
		var lastCommit reporthandling.LastCommit
		if gitRepo != nil {
			commitInfo, _ := gitRepo.GetFileLastCommit(file)
			if commitInfo != nil {
				lastCommit = reporthandling.LastCommit{
					Hash:           commitInfo.SHA,
					Date:           commitInfo.Author.Date,
					CommitterName:  commitInfo.Author.Name,
					CommitterEmail: commitInfo.Author.Email,
					Message:        commitInfo.Message,
				}
			}
		}
		commits[file] = lastCommit
		return lastCommit
	}

	// update workloads and workloadIDToSource with workloads from Kustomize directories
	for source, ws := range kustomizeResult.SourceToWorkloads {
		workloads = append(workloads, ws...)
		// GetWorkloads keys its result by the rendered Kustomize directory's own path, so source
		// (before it is rewritten to a repo-relative path below) is that directory's name — the
		// correct owner for each entry even when several Kustomize directories were rendered.
		kustomizeDirectoryName := source
		relSource, err := cautils.RelativeToRoot(repoRoot, source)

		if err == nil {
			source = relSource
			// The scan may have reached the root through a symlink. Naming the
			// directory under the same root lets consumers compare the two.
			if repoRoot != "" && filepath.IsLocal(relSource) {
				kustomizeDirectoryName = filepath.Join(repoRoot, relSource)
			}
		}

		// Path carries the root RelativePath was computed against, so consumers can
		// resolve the file without guessing at the scan's base
		workloadSource := reporthandling.Source{
			Path:                   repoRoot,
			RelativePath:           source,
			FileType:               reporthandling.SourceTypeKustomizeDirectory,
			KustomizeDirectoryName: kustomizeDirectoryName,
			LastCommit:             lastCommitOf(source),
		}

		for i := range ws {
			id := ws[i].GetID()
			workloadIDToSource[id] = kustomizeWorkloadSource(workloadSource, kustomizeResult.OriginFiles[id], repoRoot, lastCommitOf)
		}
	}

	// Successful renderers already exclude their owned raw inputs. Preserve all
	// remaining sources, even when their Kubernetes identities match.
	if len(workloads) == 0 {
		// Something was found but all of it was left out, such as Terraform
		// resources with values that can't be resolved. Say that and why,
		// instead of reporting that there were no manifest files at all.
		if len(allSkips) > 0 && (filesErr == nil || errors.Is(filesErr, cautils.ErrNoManifestFiles)) {
			reason := allSkips[0].Reason
			if len(allSkips) > 1 {
				reason = fmt.Sprintf("%s (and %d more skipped)", reason, len(allSkips)-1)
			}
			return "", nil, nil, allSkips, fmt.Errorf("%w for input %q: %s", ErrNoScannableResources, path, reason)
		}
		if filesErr != nil {
			return "", nil, nil, allSkips, filesErr
		}
		return "", nil, nil, allSkips, fmt.Errorf("%w for input %q", ErrNoScannableResources, path)
	}
	if errors.Is(filesErr, cautils.ErrManifestsNotLoaded) {
		logger.L().Ctx(ctx).Warning("Skipping invalid manifest files", helpers.Error(filesErr))
	}

	inputRoot := repoRoot
	if clonedRepo != "" {
		inputRoot = ""
	}
	return inputRoot, workloadIDToSource, workloads, allSkips, nil
}

// kustomizeWorkloadSource returns the source to report for one resource that a
// Kustomize directory rendered. The directory is the fallback: it names the
// build the resource came out of. When Kustomize recorded the file the resource
// was read from, that file is reported instead, with its own last commit,
// because it is the file a person would open to change the resource. The line
// stays unreported on purpose: the rendered resource is the composition of a
// base and its overlays, so no line in any one file is the line of a field.
//
// Only a file inside the scan root is used, after symlinks are resolved. One
// outside it would make a path that is relative to the root escape it, which
// printers that refuse such a location would then drop. Kustomize records the
// file under the path the scan was given, which may reach the repository
// through a symlink its root does not have, so the two are related the way the
// other sources are.
func kustomizeWorkloadSource(directorySource reporthandling.Source, originFile, repoRoot string, lastCommitOf func(string) reporthandling.LastCommit) reporthandling.Source {
	if originFile == "" || repoRoot == "" {
		return directorySource
	}
	relative, err := cautils.RelativeToRoot(repoRoot, originFile)
	if err != nil || !filepath.IsLocal(relative) {
		return directorySource
	}
	// IsLocal reads the text of the path only. A symlink inside the root whose
	// target is outside it passes that test, and Kustomize reads through it, so
	// the file it names would be one the scan has no business attributing a
	// resource to. The check that follows symlinks decides; the path reported is
	// still the one the repository shows.
	if _, err := pathcontainment.ResolveContainedPath(repoRoot, originFile); err != nil {
		return directorySource
	}
	source := directorySource
	source.RelativePath = relative
	source.LastCommit = lastCommitOf(relative)
	return source
}

// extractGitRepo returns the root every reported path for this scan is relative to,
// along with the git repository when its metadata is usable enough to attribute commits.
func extractGitRepo(path string) (string, *cautils.LocalGitRepository) {
	gitRepo, err := cautils.NewLocalGitRepository(path)
	if err == nil && gitRepo != nil {
		repoRoot, _ := gitRepo.GetRootDir()
		return repoRoot, gitRepo
	}

	// The git metadata is unusable, but reported paths must still be anchored to the
	// repository root when there is one, or a scan of a subdirectory loses its prefix
	// and the paths resolve against nothing. Reuse the repository the constructor
	// already opened rather than opening it a second time.
	var repoRoot string
	var rootErr error
	if gitRepo != nil {
		repoRoot, rootErr = gitRepo.GetRootDir()
	} else {
		repoRoot, rootErr = cautils.GetGitRootDir(path)
	}

	if rootErr == nil && repoRoot != "" {
		// re-anchoring is invisible in the output otherwise, and any ancestor .git
		// counts, including one left behind by a stray `git init`
		if absPath, err := filepath.Abs(path); err != nil || absPath != repoRoot {
			logger.L().Debug("anchoring reported paths on the repository root", helpers.String("root", repoRoot), helpers.String("scanPath", path))
		}
		return repoRoot, gitRepo
	}

	repoRoot, _ = filepath.Abs(path)
	return repoRoot, gitRepo
}

func (fileHandler *FileResourceHandler) GetClusterAPIServerInfo(_ context.Context) *version.Info {
	return nil
}

func hasEmbeddedPodSpec(obj map[string]interface{}) bool {
	if obj == nil {
		return false
	}
	spec, _ := obj["spec"].(map[string]interface{})
	if spec == nil {
		return false
	}
	for _, tmplKey := range []string{"template", "jobTemplate", "jobTargetRef"} {
		tmpl, _ := spec[tmplKey].(map[string]interface{})
		if tmpl == nil {
			continue
		}
		switch tmplKey {
		case "jobTemplate":
			if jtSpec, ok := tmpl["spec"].(map[string]interface{}); ok {
				tmpl, _ = jtSpec["template"].(map[string]interface{})
			}
		case "jobTargetRef":
			tmpl, _ = tmpl["template"].(map[string]interface{})
		}
		if tmpl == nil {
			continue
		}
		if podSpec, ok := tmpl["spec"].(map[string]interface{}); ok {
			for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
				if list, ok := podSpec[field].([]interface{}); ok && len(list) > 0 {
					return true
				}
			}
		}
	}
	return false
}

func isKindInScopeForSkip(kind string, scanInfo *cautils.ScanInfo) bool {
	if scanInfo == nil {
		return true
	}
	if inc := strings.TrimSpace(scanInfo.IncludeKinds); inc != "" {
		matched := false
		for _, k := range strings.Split(inc, ",") {
			if strings.EqualFold(strings.TrimSpace(k), kind) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if exc := strings.TrimSpace(scanInfo.ExcludeKinds); exc != "" {
		for _, k := range strings.Split(exc, ",") {
			if strings.EqualFold(strings.TrimSpace(k), kind) {
				return false
			}
		}
	}
	return true
}

func isNamespaceInScopeForSkip(namespace string, scanInfo *cautils.ScanInfo) bool {
	if scanInfo == nil {
		return true
	}
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		return true
	}
	if inc := strings.TrimSpace(scanInfo.IncludeNamespaces); inc != "" {
		matched := false
		for _, n := range strings.Split(inc, ",") {
			if strings.TrimSpace(n) == ns {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if exc := strings.TrimSpace(scanInfo.ExcludedNamespaces); exc != "" {
		for _, n := range strings.Split(exc, ",") {
			if strings.TrimSpace(n) == ns {
				return false
			}
		}
	}
	return true
}

func skippedManifestPath(sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo, id string, inputCount, index int) string {
	path := sessionObj.ResourceSource[id].RelativePath
	if scanInfo != nil && (scanInfo.Hide || scanInfo.EncryptionEnabled) {
		if path == "" {
			return fmt.Sprintf("workload-%d", index)
		}
		if inputCount > 1 {
			return fmt.Sprintf("%s (workload-%d)", path, index)
		}
		return path
	}
	if path == "" {
		return id
	}
	if inputCount > 1 {
		return fmt.Sprintf("%s (%s)", path, id)
	}
	return path
}
