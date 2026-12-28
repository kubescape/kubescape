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
	"github.com/mark3labs/mcp-go/mcp"
)

const (
	findWorkloadsByCVEDefaultLimit = 10
	findWorkloadsByCVEMaxLimit     = 50
)

type cveWorkloadIdentity struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

type cveWorkloadMatch struct {
	Workload cveWorkloadIdentity  `json:"workload"`
	Loaded   prioritize.Loaded    `json:"loaded"`
	Findings []prioritize.Finding `json:"findings"`
}

func createFindWorkloadsByCVETool(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool("find_workloads_by_cve",
		mcp.WithDescription("Find every workload whose stored vulnerability reports contain a given CVE, and report whether the vulnerable package is loaded at runtime. "+
			"Read-only; it never starts a scan. Use namespace to narrow the search rather than raising limit."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("cve_id", mcp.Required(), mcp.Description("CVE identifier to search for (case-insensitive, e.g. CVE-2023-24531)")),
		mcp.WithString("namespace", mcp.Description("Only return workloads in this namespace (optional; omit for the whole cluster)")),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("How many workloads to return, 1 to %d (default %d)", findWorkloadsByCVEMaxLimit, findWorkloadsByCVEDefaultLimit))),
		mcp.WithNumber("offset", mcp.Description("Number of matching workloads to skip (default 0). Pass next_offset from the previous response with the same filters to continue.")),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, toolErr := mcpObjectArgs(request.Params.Arguments)
		if toolErr != nil {
			return toolErr, nil
		}
		cveID, toolErr := mcpRequiredStringArg(args, "cve_id")
		if toolErr != nil {
			return toolErr, nil
		}
		namespace, toolErr := mcpStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}
		limit, toolErr := boundedIntArg(args, "limit", findWorkloadsByCVEDefaultLimit, 1, findWorkloadsByCVEMaxLimit)
		if toolErr != nil {
			return toolErr, nil
		}
		offset, toolErr := findingOffset(args)
		if toolErr != nil {
			return toolErr, nil
		}

		normalizedCVE := strings.ToUpper(cveID)
		params := url.Values{
			"cve_id":    {normalizedCVE},
			"namespace": {namespace},
			"limit":     {strconv.Itoa(limit)},
			"offset":    {strconv.Itoa(offset)},
		}
		return ksServer.doAnalysis(ctx, "find_workloads_by_cve", params, func(ctx context.Context) *mcp.CallToolResult {
			return ksServer.findWorkloadsByCVE(ctx, normalizedCVE, namespace, limit, offset)
		}), nil
	})
}

func (ksServer *KubescapeMcpserver) findWorkloadsByCVE(ctx context.Context, cveID, namespace string, limit, offset int) *mcp.CallToolResult {
	ksClient, err := ksServer.getKsClient()
	if err != nil {
		return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to connect to Kubescape storage: %v", err), nil)
	}

	manifests, err := listExposureManifests(ctx, ksClient.VulnerabilityManifests(""))
	if err != nil {
		return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list VulnerabilityManifest objects: %v", err), map[string]any{"resource_type": "VulnerabilityManifest"})
	}
	var warnings []string
	summaries, err := listManifestSummaries(ctx, ksClient.VulnerabilityManifestSummaries(""))
	if err != nil {
		summaries = nil
		warnings = append(warnings, fmt.Sprintf("could not list VulnerabilityManifestSummary objects (%v), so workloads that have only their image's report are not included", err))
	}

	findingsByWorkload, notes := findingsFromManifests(manifests.Items, summaries, namespace, vulnexposure.SeverityUnknown)
	warnings = append(warnings, notes...)

	items := make([]cveWorkloadMatch, 0)
	loadedCount := 0
	for w, findings := range findingsByWorkload {
		matched := make([]prioritize.Finding, 0)
		for _, f := range findings {
			if findingHasID(f, cveID) {
				matched = append(matched, f)
			}
		}
		if len(matched) == 0 {
			continue
		}
		sortCVEFindingMatches(matched)
		workloadLoaded := aggregateLoadedState(matched)
		if workloadLoaded == prioritize.LoadedYes {
			loadedCount++
		}
		items = append(items, cveWorkloadMatch{
			Workload: cveWorkloadIdentity{
				Namespace: w.Namespace,
				Kind:      w.Kind,
				Name:      w.Name,
			},
			Loaded:   workloadLoaded,
			Findings: matched,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		ri, rj := loadedRank(items[i].Loaded), loadedRank(items[j].Loaded)
		if ri != rj {
			return ri < rj
		}
		return compareWorkloads(items[i].Workload, items[j].Workload) < 0
	})

	total := len(items)
	page, truncated, nextOffset := pageFindings(items, limit, offset)
	var narrowWith map[string]any
	if truncated && namespace == "" {
		nsCounts := map[string]int{}
		for _, item := range items {
			nsCounts[item.Workload.Namespace]++
		}
		narrowWith = map[string]any{"namespace": nsCounts}
	}

	result := map[string]any{
		"scope": map[string]any{
			"cve_id":    cveID,
			"namespace": scopeName(namespace),
		},
		"total":     total,
		"loaded":    loadedCount,
		"returned":  len(page),
		"truncated": truncated,
		"items":     page,
	}
	if truncated {
		result["next_offset"] = nextOffset
	}
	if narrowWith != nil {
		result["narrow_with"] = narrowWith
	}
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return marshalToolResult(result)
}

// findingHasID reports whether a finding is the given vulnerability, under
// its own ID or one of its aliases: grype names a package matched through
// the GitHub advisory database by its GHSA ID and lists the CVE as related.
func findingHasID(f prioritize.Finding, id string) bool {
	if strings.EqualFold(f.ID, id) {
		return true
	}
	for _, alias := range f.Aliases {
		if strings.EqualFold(alias, id) {
			return true
		}
	}
	return false
}

// aggregateLoadedState summarizes the loaded state across all matching packages
// in a workload: yes if any match is loaded, unknown if none is loaded and at
// least one is unknown, and no only when every match is confirmed unloaded.
func aggregateLoadedState(findings []prioritize.Finding) prioritize.Loaded {
	hasUnknown := false
	for _, f := range findings {
		switch f.Loaded {
		case prioritize.LoadedYes:
			return prioritize.LoadedYes
		case prioritize.LoadedUnknown:
			hasUnknown = true
		}
	}
	if hasUnknown {
		return prioritize.LoadedUnknown
	}
	return prioritize.LoadedNo
}

func loadedRank(l prioritize.Loaded) int {
	switch l {
	case prioritize.LoadedYes:
		return 0
	case prioritize.LoadedUnknown:
		return 1
	default:
		return 2
	}
}

func sortCVEFindingMatches(findings []prioritize.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := loadedRank(findings[i].Loaded), loadedRank(findings[j].Loaded)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Container != findings[j].Container {
			return findings[i].Container < findings[j].Container
		}
		if findings[i].Package != findings[j].Package {
			return findings[i].Package < findings[j].Package
		}
		if findings[i].Version != findings[j].Version {
			return findings[i].Version < findings[j].Version
		}
		return findings[i].PURL < findings[j].PURL
	})
}

func compareWorkloads(a, b cveWorkloadIdentity) int {
	if a.Namespace != b.Namespace {
		return strings.Compare(a.Namespace, b.Namespace)
	}
	if a.Kind != b.Kind {
		return strings.Compare(a.Kind, b.Kind)
	}
	return strings.Compare(a.Name, b.Name)
}
