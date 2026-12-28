package mcpserver

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	findWorkloadsDefaultLimit = 20
	findWorkloadsMaxLimit     = 100
)

const findWorkloadsByPackageNote = "One row per workload container, installed package and package version. " +
	"A package matches by its installed name or by a source (upstream) package name, so openssl also finds libssl3 on Debian/Ubuntu. " +
	"The tool reads the vulnerability reports Kubescape stored, which list packages with a recorded vulnerability, not every installed package: " +
	"a package with no recorded vulnerability has no row, and an empty answer does not prove that no workload runs the package. " +
	"vulnerabilities counts each vulnerability Kubescape stored and could attribute to the package once, whatever its severity; " +
	"namespace-less findings are omitted when several package namespaces make attribution ambiguous, in which case warnings notes the exclusion and ambiguous_findings_excluded is set to true on any row to which an omitted finding might belong (meaning its count may be incomplete, not that the finding necessarily belongs to that row). " +
	"loaded is yes when at least one of them is in the container's filtered (relevancy) report, " +
	"no when none is and that report was made from the container's completed runtime profile, " +
	"and unknown when relevancy is off, the container has only its image's report, the filtered report was written before runtime profiling completed, or package attribution is ambiguous."

func createFindWorkloadsByPackageTool(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool("find_workloads_by_package",
		mcp.WithDescription("Answer \"which workloads run package X, and is it loaded?\" from the vulnerability reports Kubescape has already stored, "+
			"for example after a new advisory for a widely used library. "+
			"Returns one row per workload container, installed package and package version, with the number of stored vulnerabilities in that package and whether the package is loaded at runtime. "+
			"It matches the installed package name or a source (upstream) package name, so openssl also finds libssl3 on Debian/Ubuntu. "+
			"It only sees packages with a recorded vulnerability in those reports, so an empty answer does not prove that no workload runs the package. "+
			"Read-only; it never starts a scan. Use namespace and version to narrow the answer rather than raising limit."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("package", mcp.Required(), mcp.Description("Package name to look for (case-insensitive): the installed package name or a source (upstream) package name, e.g. openssl also matches libssl3 on Debian/Ubuntu")),
		mcp.WithString("version", mcp.Description("Only match this version or versions in the same release line, e.g. 3.0 matches 3.0.7 but 3.1 does not match 3.10.2; a prefix that ends at a separator, like 3.0., also matches, and a Debian epoch (1:) or a leading v or go is ignored, so 3.0 matches 1:3.0.11 and 0.17 matches v0.17.0 (optional)")),
		mcp.WithString("namespace", mcp.Description("Only search workloads in this namespace (optional; omit for the whole cluster)")),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("How many workload rows to return, 1 to %d (default %d)", findWorkloadsMaxLimit, findWorkloadsDefaultLimit))),
		mcp.WithNumber("offset", mcp.Description("Number of matching rows to skip (default 0). Pass next_offset from the previous response with the same filters to continue.")),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, toolErr := mcpObjectArgs(request.Params.Arguments)
		if toolErr != nil {
			return toolErr, nil
		}
		packageName, toolErr := mcpRequiredStringArg(args, "package")
		if toolErr != nil {
			return toolErr, nil
		}
		versionPrefix, toolErr := mcpStringArg(args, "version")
		if toolErr != nil {
			return toolErr, nil
		}
		namespace, toolErr := mcpStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}
		limit, toolErr := boundedIntArg(args, "limit", findWorkloadsDefaultLimit, 1, findWorkloadsMaxLimit)
		if toolErr != nil {
			return toolErr, nil
		}
		offset, toolErr := findingOffset(args)
		if toolErr != nil {
			return toolErr, nil
		}

		params := url.Values{
			"package":   {packageName},
			"version":   {versionPrefix},
			"namespace": {namespace},
			"limit":     {strconv.Itoa(limit)},
			"offset":    {strconv.Itoa(offset)},
		}
		return ksServer.doAnalysis(ctx, "find_workloads_by_package", params, func(ctx context.Context) *mcp.CallToolResult {
			return ksServer.findWorkloadsByPackage(ctx, packageName, versionPrefix, namespace, limit, offset)
		}), nil
	})
}

// packageRowKey identifies one workload container running one version of one
// installed package. A workload can run several versions of the same package
// (say, two Go binaries), and a source-package match can put several
// installed packages in one answer (libssl3 and openssl share a version), so
// the package name and version are part of the row.
type packageRowKey struct {
	namespace string
	kind      string
	name      string
	container string
	pkg       string
	version   string
}

// packageRow is keyed by vulnerability ID: more than one stored report can
// name the same vulnerability for one container, and the count must match
// the distinct vulnerabilities, as prioritize's dedupe does.
type packageRow struct {
	loadedByID      map[string]prioritize.Loaded
	ambiguousLoaded bool
	// ambiguousExcluded marks a row whose package copy has a namespace-less
	// finding that could not be attributed to one package and was left out of
	// its count, whatever that finding's loaded state.
	ambiguousExcluded bool
}

func (r packageRow) add(id string, state prioritize.Loaded) {
	if prev, seen := r.loadedByID[id]; !seen || loadedStrength(state) > loadedStrength(prev) {
		r.loadedByID[id] = state
	}
}

// loadedState collapses the loaded signal of the package's vulnerabilities:
// any loaded one makes the package loaded, and a partial profile keeps
// "unknown" rather than claiming the package is unused.
func (r packageRow) loadedState() prioritize.Loaded {
	state := prioritize.LoadedNo
	if r.ambiguousLoaded {
		state = prioritize.LoadedUnknown
	}
	for _, l := range r.loadedByID {
		if loadedStrength(l) > loadedStrength(state) {
			state = l
		}
	}
	return state
}

func loadedStrength(l prioritize.Loaded) int {
	switch l {
	case prioritize.LoadedYes:
		return 2
	case prioritize.LoadedUnknown:
		return 1
	}
	return 0
}

// packageArtifact identifies an installed package beyond its name: the same
// name can name different packages in different ecosystems, such as a deb and
// an npm package both called "common", so a source package recorded for one
// must not match the other.
type packageArtifact struct {
	name string
	typ  string
	purl string
}

func packageArtifactOf(name, typ, purl string) packageArtifact {
	return packageArtifact{name: strings.ToLower(name), typ: typ, purl: purl}
}

// packageCopyKey identifies a finding's installed package within one workload
// container, apart from its PURL. kubevuln can record the same installed
// package under different PURLs in a container's image report and its
// filtered report, so this is what makes one finding a copy of another.
// PURL namespaces are compared separately: two ecosystems can share an
// installed name, type and version, so findings with different namespaces are
// not copies of each other.
type packageCopyKey struct {
	container string
	name      string
	typ       string
	version   string
}

func packageCopyOf(f prioritize.Finding) packageCopyKey {
	return packageCopyKey{container: f.Container, name: strings.ToLower(f.Package), typ: f.Type, version: f.Version}
}

// purlNamespace returns the namespace segment of a purl, the part between the
// type and the package name ("debian" in pkg:deb/debian/libssl3@3.0.11, and
// "github.com/foo" in pkg:golang/github.com/foo/bar@v1.2.3). It is empty when
// the purl has none or is unparseable.
func purlNamespace(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[:i]
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 3 {
		return ""
	}
	return strings.Join(parts[1:len(parts)-1], "/")
}

// copyNamespacesAdmit reports whether a finding can be associated with a
// selected package copy. A namespace-less finding is ambiguous when the
// same container contains packages in multiple known PURL namespaces.
func copyNamespacesAdmit(selected, known map[string]bool, purl string) bool {
	if len(selected) == 0 {
		return false
	}
	if ns := purlNamespace(purl); ns != "" {
		return selected[ns]
	}
	return len(known) <= 1
}

// installedPackagesMatching returns the artifacts that the stored reports
// record as the queried package, either under that name themselves or as a
// source (upstream) package. kubevuln records the source package in
// artifact.upstreams: on Debian/Ubuntu the OpenSSL library is the libssl3
// package, built from the openssl source package, so "openssl" must find it.
// Matching collects artifacts from every report, so a copy that omits the
// upstream still matches once any report names it, while an unrelated
// artifact that only shares the installed name does not.
func installedPackagesMatching(manifests []storagev1beta1.VulnerabilityManifest, packageName string) map[packageArtifact]bool {
	packages := map[packageArtifact]bool{}
	for i := range manifests {
		for _, match := range manifests[i].Spec.Payload.Matches {
			artifact := match.Artifact
			matched := strings.EqualFold(artifact.Name, packageName)
			for _, upstream := range artifact.Upstreams {
				if strings.EqualFold(upstream.Name, packageName) {
					matched = true
					break
				}
			}
			if matched {
				packages[packageArtifactOf(artifact.Name, string(artifact.Type), artifact.PURL)] = true
			}
		}
	}
	return packages
}

// versionMatchesPrefix reports whether version is the prefix itself or
// extends it at a version boundary, so 3.0 matches 3.0.7 but 3.1 does not
// match 3.10.2, which is a different release line. A prefix that already ends
// at a separator names the next component, so 3.0. also matches 3.0.7.
func versionMatchesPrefix(version, prefix string) bool {
	version, prefix = versionReleaseLine(version), versionReleaseLine(prefix)
	if prefix == "" {
		return false
	}
	if !strings.HasPrefix(version, prefix) {
		return false
	}
	if len(version) == len(prefix) {
		return true
	}
	if last := prefix[len(prefix)-1]; last < '0' || last > '9' {
		return true
	}
	next := version[len(prefix)]
	return next < '0' || next > '9'
}

// versionReleaseLine drops what is not part of the release line a caller
// names: a Debian epoch (1:3.0.11 is release 3.0.11) and a leading v or go on
// ecosystem versions (v0.17.0, go1.20.4).
func versionReleaseLine(version string) string {
	if colon := strings.IndexByte(version, ':'); colon > 0 && allDigits(version[:colon]) {
		version = version[colon+1:]
	}
	for _, prefix := range []string{"go", "v"} {
		if strings.HasPrefix(version, prefix) && len(version) > len(prefix) && isDigit(version[len(prefix)]) {
			return version[len(prefix):]
		}
	}
	return version
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func (ksServer *KubescapeMcpserver) findWorkloadsByPackage(ctx context.Context, packageName, versionPrefix, namespace string, limit, offset int) *mcp.CallToolResult {
	ksClient, err := ksServer.getKsClient()
	if err != nil {
		return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to connect to Kubescape storage: %v", err), nil)
	}

	// Every severity is kept here: the question is which workloads contain
	// the package, not which findings are urgent.
	manifests, err := listExposureManifests(ctx, ksClient.VulnerabilityManifests(""))
	if err != nil {
		return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list VulnerabilityManifest objects: %v", err), map[string]any{"resource_type": "VulnerabilityManifest"})
	}
	// With relevancy off, and before a container's runtime profile is ready,
	// kubevuln stores only the image's report, which names no workload; the
	// workload's VulnerabilityManifestSummary is what links it to that report.
	var notes []string
	summaries, err := listManifestSummaries(ctx, ksClient.VulnerabilityManifestSummaries(""))
	if err != nil {
		summaries = nil
		notes = append(notes, fmt.Sprintf("could not list VulnerabilityManifestSummary objects (%v), so workloads that have only their image's report are not matched", err))
	}
	findingsByWorkload, manifestNotes := findingsFromManifests(manifests.Items, summaries, namespace, vulnexposure.SeverityUnknown)
	notes = append(notes, manifestNotes...)

	matchedArtifacts := installedPackagesMatching(manifests.Items, packageName)
	rows := map[packageRowKey]*packageRow{}

	ambiguityDetected := false
	for w, findings := range findingsByWorkload {
		rowCopies := map[packageRowKey]map[packageCopyKey]bool{}
		ambiguousCopies := map[packageCopyKey]bool{}
		excludedCopies := map[packageCopyKey]bool{}
		// Only a finding of a selected artifact creates a row at first, so an
		// unrelated package that shares a name and ecosystem cannot slip in.
		// A copy of a selected artifact in the same container (the same
		// package, version and ecosystem under another PURL, as the image
		// report and the filtered report may record it) is then admitted to
		// attach its loaded state to that row.
		matchedCopies := map[packageCopyKey]map[string]bool{}
		knownNamespaces := map[packageCopyKey]map[string]bool{}
		for _, f := range findings {
			ns := purlNamespace(f.PURL)
			if ns == "" {
				continue
			}
			key := packageCopyOf(f)
			if knownNamespaces[key] == nil {
				knownNamespaces[key] = map[string]bool{}
			}
			knownNamespaces[key][ns] = true
		}
		for _, f := range findings {
			if matchedArtifacts[packageArtifactOf(f.Package, f.Type, f.PURL)] {
				key := packageCopyOf(f)
				if matchedCopies[key] == nil {
					matchedCopies[key] = map[string]bool{}
				}
				matchedCopies[key][purlNamespace(f.PURL)] = true
			}
		}
		for _, f := range findings {
			copyKey := packageCopyOf(f)
			directMatch := matchedArtifacts[packageArtifactOf(f.Package, f.Type, f.PURL)]
			if versionPrefix != "" && !versionMatchesPrefix(f.Version, versionPrefix) {
				continue
			}
			localUpstreamMatch := false
			for _, upstream := range f.Upstreams {
				if strings.EqualFold(upstream, packageName) {
					localUpstreamMatch = true
					break
				}
			}
			if !localUpstreamMatch && !strings.EqualFold(f.Package, packageName) && purlNamespace(f.PURL) == "" &&
				len(matchedCopies[copyKey]) > 0 && len(knownNamespaces[copyKey]) > 1 {
				ambiguityDetected = true
				excludedCopies[copyKey] = true
				if f.Loaded != prioritize.LoadedNo {
					ambiguousCopies[copyKey] = true
				}
				continue
			}
			if !directMatch && !copyNamespacesAdmit(matchedCopies[copyKey], knownNamespaces[copyKey], f.PURL) {
				continue
			}
			key := packageRowKey{namespace: w.Namespace, kind: w.Kind, name: w.Name, container: f.Container, pkg: f.Package, version: f.Version}
			row := rows[key]
			if row == nil {
				row = &packageRow{loadedByID: map[string]prioritize.Loaded{}}
				rows[key] = row
			}
			if rowCopies[key] == nil {
				rowCopies[key] = map[packageCopyKey]bool{}
			}
			rowCopies[key][copyKey] = true
			row.add(f.ID, f.Loaded)
		}
		for key, copies := range rowCopies {
			for copyKey := range copies {
				if ambiguousCopies[copyKey] {
					rows[key].ambiguousLoaded = true
				}
				if excludedCopies[copyKey] {
					rows[key].ambiguousExcluded = true
				}
			}
		}
	}
	if ambiguityDetected {
		notes = append(notes, "Some namespace-less package findings could not be attributed unambiguously and were excluded from vulnerability counts; ambiguous runtime evidence does not establish that a selected package is loaded.")
	}

	result := map[string]any{
		"scope": map[string]any{"package": packageName, "version": versionPrefix, "namespace": scopeName(namespace)},
		"note":  findWorkloadsByPackageNote,
	}
	if len(rows) == 0 {
		result["total"], result["returned"], result["truncated"] = 0, 0, false
		result["items"] = []any{}
		if len(notes) > 0 {
			result["warnings"] = notes
		}
		return marshalToolResult(result)
	}

	keys := make([]packageRowKey, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.namespace != b.namespace {
			return a.namespace < b.namespace
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.name != b.name {
			return a.name < b.name
		}
		if a.container != b.container {
			return a.container < b.container
		}
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		return a.version < b.version
	})

	byLoaded := map[string]int{"yes": 0, "no": 0, "unknown": 0}
	byNamespace := map[string]int{}
	workloads := map[vulnexposure.Workload]struct{}{}
	for _, key := range keys {
		byLoaded[string(rows[key].loadedState())]++
		byNamespace[key.namespace]++
		workloads[vulnexposure.Workload{Namespace: key.namespace, Kind: key.kind, Name: key.name}] = struct{}{}
	}

	shown, truncated, nextOffset := pageFindings(keys, limit, offset)
	if truncated {
		result["next_offset"] = nextOffset
		if namespace == "" && len(byNamespace) > 1 {
			result["narrow_with"] = map[string]any{"namespace": byNamespace}
		}
	}
	items := make([]map[string]any, 0, len(shown))
	for _, key := range shown {
		row := rows[key]
		item := map[string]any{
			"namespace":       key.namespace,
			"kind":            key.kind,
			"name":            key.name,
			"container":       key.container,
			"package":         key.pkg,
			"version":         key.version,
			"loaded":          row.loadedState(),
			"vulnerabilities": len(row.loadedByID),
		}
		if row.ambiguousExcluded {
			// The count may be missing a finding that could belong to this
			// package or to another copy of it; which one is not known.
			item["ambiguous_findings_excluded"] = true
		}
		items = append(items, item)
	}
	result["counts"] = map[string]any{"workloads": len(workloads), "rows": len(keys), "by_loaded": byLoaded}
	result["total"] = len(keys)
	result["returned"] = len(items)
	result["truncated"] = truncated
	result["items"] = items
	if len(notes) > 0 {
		result["warnings"] = notes
	}
	return marshalToolResult(result)
}
