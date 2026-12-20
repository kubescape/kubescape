package mcpserver

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	topVulnerabilitiesDefaultLimit = 20
	topVulnerabilitiesMaxLimit     = 100
	// topVulnerabilitiesMaxOffset only keeps offset a sane integer; an offset
	// past the end returns no items.
	topVulnerabilitiesMaxOffset = 1 << 30
	// How many packages and workloads one CVE lists; its counts cover all.
	topVulnerabilitiesListed = 3
)

const topVulnerabilitiesNote = "One item per CVE, across workloads Kubescape can associate with stored reports. " +
	"Check warnings for incomplete coverage. " +
	"Items are ordered by severity, then by how many workloads load the vulnerable package at runtime, then by how many workloads have it, fixable first, then by ID. " +
	"A workload's loaded value for a CVE is the most certain one among its packages with that CVE: yes, then unknown, then no. " +
	"counts cover every CVE that matched, not only the items returned."

func createTopVulnerabilitiesTool(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool("top_vulnerabilities",
		mcp.WithDescription("Answer \"what are the worst CVEs in the cluster?\" from the vulnerability reports Kubescape has already stored. "+
			"Returns one item per CVE, most urgent first: by severity, then by how many workloads load the vulnerable package at runtime (from the filtered report), then by how many workloads have it, fixable first. "+
			"Each item says how many workloads have the CVE and load it, which packages carry it, whether a fixed version exists, and names a few of the workloads. "+
			"Counts cover every CVE that matched. Read-only; it never starts a scan. Use namespace, min_severity, loaded_only and fixable_only to narrow the answer rather than raising limit; "+
			"use what_to_fix_first to rank workloads instead of CVEs."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("namespace", mcp.Description("Only count workloads in this namespace (optional; omit for the whole cluster)")),
		mcp.WithString("min_severity", mcp.Description("Lowest vulnerability severity to consider: Critical, High, Medium, Low, Negligible (default High)")),
		mcp.WithBoolean("loaded_only", mcp.Description("Only count findings whose package is loaded at runtime; \"unknown\" is kept because it is not proof the package is unused (optional)")),
		mcp.WithBoolean("fixable_only", mcp.Description("Only count findings with a fixed version (optional)")),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("How many CVEs to return, 1 to %d (default %d)", topVulnerabilitiesMaxLimit, topVulnerabilitiesDefaultLimit))),
		mcp.WithNumber("offset", mcp.Description("How many CVEs to skip, for programs that read every item (default 0). An agent should narrow with the filters instead.")),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok && request.Params.Arguments != nil {
			// Treating another JSON shape as no arguments would drop the
			// caller's filters and widen the query.
			return mcpToolError(ErrCodeInvalidArgument, "arguments must be a JSON object", nil), nil
		}
		if args == nil {
			args = map[string]any{}
		}
		namespace, toolErr := mcpStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}
		minSeverity := vulnexposure.SeverityHigh
		rawSeverity, toolErr := mcpStringArg(args, "min_severity")
		if toolErr != nil {
			return toolErr, nil
		}
		if rawSeverity != "" {
			minSeverity = vulnexposure.ParseSeverity(rawSeverity)
			if minSeverity == vulnexposure.SeverityUnknown {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("min_severity must be one of Critical, High, Medium, Low, Negligible (got %q)", rawSeverity), map[string]any{"argument": "min_severity", "supported_values": []string{"Critical", "High", "Medium", "Low", "Negligible"}}), nil
			}
		}
		loadedOnly, toolErr := mcpBoolArg(args, "loaded_only")
		if toolErr != nil {
			return toolErr, nil
		}
		fixableOnly, toolErr := mcpBoolArg(args, "fixable_only")
		if toolErr != nil {
			return toolErr, nil
		}
		limit, toolErr := boundedIntArg(args, "limit", topVulnerabilitiesDefaultLimit, 1, topVulnerabilitiesMaxLimit)
		if toolErr != nil {
			return toolErr, nil
		}
		offset, toolErr := boundedIntArg(args, "offset", 0, 0, topVulnerabilitiesMaxOffset)
		if toolErr != nil {
			return toolErr, nil
		}

		params := url.Values{
			"namespace":    {namespace},
			"min_severity": {fmt.Sprint(minSeverity)},
			"loaded_only":  {strconv.FormatBool(loadedOnly)},
			"fixable_only": {strconv.FormatBool(fixableOnly)},
			"limit":        {strconv.Itoa(limit)},
			"offset":       {strconv.Itoa(offset)},
		}
		return ksServer.doAnalysis(ctx, "top_vulnerabilities", params, func(ctx context.Context) *mcp.CallToolResult {
			return ksServer.topVulnerabilities(ctx, namespace, minSeverity, loadedOnly, fixableOnly, limit, offset)
		}), nil
	})
}

// cveWorkload is one workload that has a CVE: the most certain loaded value
// among its packages with that CVE.
type cveWorkload struct {
	workload vulnexposure.Workload
	loaded   prioritize.Loaded
}

// cveEntry gathers one CVE over every workload that has it.
type cveEntry struct {
	id        string
	severity  vulnexposure.Severity
	fixable   bool
	fixedIn   []string
	packages  []map[string]string
	workloads map[vulnexposure.Workload]prioritize.Loaded
	// byLoaded counts the workloads by their loaded value.
	byLoaded map[prioritize.Loaded]int
}

// loadedOrder ranks loaded values from the most certain that the package
// runs (yes) to the least (no).
func loadedOrder(l prioritize.Loaded) int {
	switch l {
	case prioritize.LoadedYes:
		return 0
	case prioritize.LoadedUnknown:
		return 1
	}
	return 2
}

// mostLoaded is the more certain of two loaded values.
func mostLoaded(a, b prioritize.Loaded) prioritize.Loaded {
	if loadedOrder(b) < loadedOrder(a) {
		return b
	}
	return a
}

// groupByCVE turns findings per workload into one entry per CVE, in the
// tool's order.
func groupByCVE(findingsByWorkload map[vulnexposure.Workload][]prioritize.Finding) []*cveEntry {
	byID := map[string]*cveEntry{}
	seenPackage := map[string]map[[4]string]bool{}
	for w, findings := range findingsByWorkload {
		for _, f := range findings {
			e := byID[f.ID]
			if e == nil {
				e = &cveEntry{id: f.ID, workloads: map[vulnexposure.Workload]prioritize.Loaded{}}
				byID[f.ID] = e
				seenPackage[f.ID] = map[[4]string]bool{}
			}
			// Sources can disagree on a CVE's severity; keep the highest.
			e.severity = max(e.severity, vulnexposure.ParseSeverity(f.Severity))
			if f.Fixable {
				e.fixable = true
				// FixedIn joins a finding's fixed versions with ", ".
				for _, v := range strings.Split(f.FixedIn, ", ") {
					if v != "" && !slices.Contains(e.fixedIn, v) {
						e.fixedIn = append(e.fixedIn, v)
					}
				}
			}
			// The PURL tells apart packages with the same name, version and
			// type, such as two Maven artifacts in different groups.
			if k := [4]string{f.Package, f.Version, f.Type, f.PURL}; !seenPackage[f.ID][k] {
				seenPackage[f.ID][k] = true
				p := map[string]string{"name": f.Package, "version": f.Version, "type": f.Type}
				if f.PURL != "" {
					p["purl"] = f.PURL
				}
				e.packages = append(e.packages, p)
			}
			if prev, ok := e.workloads[w]; ok {
				e.workloads[w] = mostLoaded(prev, f.Loaded)
			} else {
				e.workloads[w] = f.Loaded
			}
		}
	}

	entries := make([]*cveEntry, 0, len(byID))
	for _, e := range byID {
		e.byLoaded = map[prioritize.Loaded]int{}
		for _, l := range e.workloads {
			e.byLoaded[l]++
		}
		slices.Sort(e.fixedIn)
		slices.SortFunc(e.packages, func(a, b map[string]string) int {
			return cmp.Or(cmp.Compare(a["name"], b["name"]), cmp.Compare(a["version"], b["version"]), cmp.Compare(a["type"], b["type"]), cmp.Compare(a["purl"], b["purl"]))
		})
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b *cveEntry) int {
		return cmp.Or(
			cmp.Compare(b.severity, a.severity),
			cmp.Compare(b.byLoaded[prioritize.LoadedYes], a.byLoaded[prioritize.LoadedYes]),
			cmp.Compare(len(b.workloads), len(a.workloads)),
			compareBoolFirst(a.fixable, b.fixable),
			cmp.Compare(a.id, b.id),
		)
	})
	return entries
}

// compareBoolFirst orders true before false.
func compareBoolFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// loaded is the most certain loaded value among the CVE's workloads.
func (e *cveEntry) loaded() prioritize.Loaded {
	for _, l := range []prioritize.Loaded{prioritize.LoadedYes, prioritize.LoadedUnknown} {
		if e.byLoaded[l] > 0 {
			return l
		}
	}
	return prioritize.LoadedNo
}

func (e *cveEntry) item() map[string]any {
	workloads := make([]cveWorkload, 0, len(e.workloads))
	for w, l := range e.workloads {
		workloads = append(workloads, cveWorkload{workload: w, loaded: l})
	}
	slices.SortFunc(workloads, func(a, b cveWorkload) int {
		return cmp.Or(
			cmp.Compare(loadedOrder(a.loaded), loadedOrder(b.loaded)),
			cmp.Compare(a.workload.Namespace, b.workload.Namespace),
			cmp.Compare(a.workload.Kind, b.workload.Kind),
			cmp.Compare(a.workload.Name, b.workload.Name),
		)
	})
	listed := make([]map[string]string, 0, topVulnerabilitiesListed)
	for _, w := range workloads[:min(len(workloads), topVulnerabilitiesListed)] {
		listed = append(listed, map[string]string{"namespace": w.workload.Namespace, "kind": w.workload.Kind, "name": w.workload.Name, "loaded": string(w.loaded)})
	}
	item := map[string]any{
		"id":       e.id,
		"severity": e.severity.String(),
		"fixable":  e.fixable,
		"loaded":   string(e.loaded()),
		"workloads": map[string]int{
			"total":      len(e.workloads),
			"loaded":     e.byLoaded[prioritize.LoadedYes],
			"unknown":    e.byLoaded[prioritize.LoadedUnknown],
			"not_loaded": e.byLoaded[prioritize.LoadedNo],
		},
		"packages":          e.packages[:min(len(e.packages), topVulnerabilitiesListed)],
		"packages_total":    len(e.packages),
		"example_workloads": listed,
	}
	if e.fixable {
		item["fixed_in"] = e.fixedIn
	}
	return item
}

func (ksServer *KubescapeMcpserver) topVulnerabilities(ctx context.Context, namespace string, minSeverity vulnexposure.Severity, loadedOnly, fixableOnly bool, limit, offset int) *mcp.CallToolResult {
	ksClient, err := ksServer.getKsClient()
	if err != nil {
		return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to connect to Kubescape storage: %v", err), nil)
	}
	// kubevuln stores reports in its own namespace whatever namespace the
	// workload runs in, so list them all and filter by the workload's
	// namespace, which the report's WLID names.
	manifests, err := listExposureManifests(ctx, ksClient.VulnerabilityManifests(""))
	if err != nil {
		return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list VulnerabilityManifest objects: %v", err), map[string]any{"resource_type": "VulnerabilityManifest"})
	}
	var warnings []string
	summaries, err := listManifestSummaries(ctx, ksClient.VulnerabilityManifestSummaries(""))
	if err != nil {
		summaries = nil
		warnings = append(warnings, fmt.Sprintf("could not list VulnerabilityManifestSummary objects (%v), so workloads that have only their image's report are not counted", err))
	}
	findingsByWorkload, notes := findingsFromManifests(manifests.Items, summaries, namespace, minSeverity)
	warnings = append(warnings, notes...)

	if loadedOnly || fixableOnly {
		for w, findings := range findingsByWorkload {
			findingsByWorkload[w] = slices.DeleteFunc(findings, func(f prioritize.Finding) bool {
				return (loadedOnly && f.Loaded == prioritize.LoadedNo) || (fixableOnly && !f.Fixable)
			})
			if len(findingsByWorkload[w]) == 0 {
				delete(findingsByWorkload, w)
			}
		}
	}

	entries := groupByCVE(findingsByWorkload)
	bySeverity := map[string]int{}
	byLoaded := map[string]int{}
	fixable := 0
	for _, e := range entries {
		bySeverity[e.severity.String()]++
		byLoaded[string(e.loaded())]++
		if e.fixable {
			fixable++
		}
	}
	scope := map[string]any{"namespace": scopeName(namespace), "min_severity": minSeverity.String()}
	if loadedOnly {
		scope["loaded_only"] = true
	}
	if fixableOnly {
		scope["fixable_only"] = true
	}
	result := map[string]any{
		"scope": scope,
		"counts": map[string]any{
			"cves":        len(entries),
			"workloads":   len(findingsByWorkload),
			"by_severity": bySeverity,
			"by_loaded":   byLoaded,
			"fixable":     fixable,
		},
		"note": topVulnerabilitiesNote,
	}

	start := min(offset, len(entries))
	shown := entries[start:min(start+limit, len(entries))]
	items := make([]map[string]any, 0, len(shown))
	for _, e := range shown {
		items = append(items, e.item())
	}
	result["total"] = len(entries)
	result["returned"] = len(items)
	result["truncated"] = start+len(items) < len(entries)
	if result["truncated"] == true {
		result["next_offset"] = start + len(items)
		if namespace == "" {
			// How many CVEs each namespace has: narrowing to one of them
			// cuts the answer most.
			byNamespace := map[string]map[string]bool{}
			for w, findings := range findingsByWorkload {
				if byNamespace[w.Namespace] == nil {
					byNamespace[w.Namespace] = map[string]bool{}
				}
				for _, f := range findings {
					byNamespace[w.Namespace][f.ID] = true
				}
			}
			if len(byNamespace) > 1 {
				counts := make(map[string]int, len(byNamespace))
				for ns, ids := range byNamespace {
					counts[ns] = len(ids)
				}
				result["narrow_with"] = map[string]any{"namespace": counts}
			}
		}
	}
	result["items"] = items
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return marshalToolResult(result)
}
