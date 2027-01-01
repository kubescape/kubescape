package mcpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type findByCVEOutput struct {
	Scope struct {
		CVEID     string `json:"cve_id"`
		Namespace string `json:"namespace"`
	} `json:"scope"`
	Total      int                `json:"total"`
	Loaded     int                `json:"loaded"`
	Returned   int                `json:"returned"`
	Truncated  bool               `json:"truncated"`
	NextOffset *int               `json:"next_offset"`
	NarrowWith map[string]any     `json:"narrow_with"`
	Items      []cveWorkloadMatch `json:"items"`
	Warnings   []string           `json:"warnings"`
}

func callFindWorkloadsByCVERaw(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	ksServer := newHTTPStorageServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifestsummaries" {
			if summaries == nil {
				http.Error(w, "storage unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			page := *summaries
			page.TypeMeta = metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "VulnerabilityManifestSummaryList"}
			_ = json.NewEncoder(w).Encode(&page)
			return
		}
		if r.URL.Path != "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifests" {
			http.Error(w, "expected a cluster-wide list", http.StatusBadRequest)
			return
		}
		page := &storagev1.VulnerabilityManifestList{}
		for _, m := range reports {
			page.Items = append(page.Items, *m)
		}
		writeExposureManifestPage(w, page)
	})
	createFindWorkloadsByCVETool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "find_workloads_by_cve", args))
}

func callFindWorkloadsByCVE(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, args map[string]any) findByCVEOutput {
	t.Helper()
	result := callFindWorkloadsByCVERaw(t, reports, summaries, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out findByCVEOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

func TestFindWorkloadsByCVEInvalidArgs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    map[string]any
		wantArg string
	}{
		{"missing cve_id", map[string]any{}, "cve_id"},
		{"empty cve_id", map[string]any{"cve_id": "   "}, "cve_id"},
		{"limit below min", map[string]any{"cve_id": "CVE-2024-0001", "limit": 0}, "limit"},
		{"negative offset", map[string]any{"cve_id": "CVE-2024-0001", "offset": -1}, "offset"},
		{"fractional offset", map[string]any{"cve_id": "CVE-2024-0001", "offset": 1.5}, "offset"},
		{"limit negative", map[string]any{"cve_id": "CVE-2024-0001", "limit": -5}, "limit"},
		{"limit above max", map[string]any{"cve_id": "CVE-2024-0001", "limit": findWorkloadsByCVEMaxLimit + 1}, "limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := callFindWorkloadsByCVERaw(t, nil, &storagev1.VulnerabilityManifestSummaryList{}, tc.args)
			require.True(t, res.IsError)
			var errPayload struct {
				Message string         `json:"message"`
				Code    ErrorCode      `json:"code"`
				Details map[string]any `json:"details"`
			}
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &errPayload))
			require.Equal(t, ErrCodeInvalidArgument, errPayload.Code)
			require.Equal(t, tc.wantArg, errPayload.Details["argument"])
			require.Contains(t, errPayload.Message, tc.wantArg)
		})
	}
}

func TestFindWorkloadsByCVELoadedStatesAndCaseInsensitive(t *testing.T) {
	fullLoaded := imageReport("sha-loaded", wtffMatch("CVE-2024-1111", "Critical", "openssl", "3.0.2"))
	filteredLoaded := workloadReport("prod", "api", "sha-loaded", true, "complete", wtffMatch("CVE-2024-1111", "Critical", "openssl", "3.0.2"))

	fullUnloaded := imageReport("sha-unloaded", wtffMatch("CVE-2024-1111", "Critical", "openssl", "3.0.2"))
	filteredUnloaded := workloadReport("prod", "worker", "sha-unloaded", true, "complete")

	fullPartial := imageReport("sha-partial", wtffMatch("CVE-2024-1111", "Critical", "openssl", "3.0.2"))
	filteredPartial := workloadReport("prod", "cron", "sha-partial", true, "partial")

	reports := []*storagev1.VulnerabilityManifest{
		fullLoaded, filteredLoaded,
		fullUnloaded, filteredUnloaded,
		fullPartial, filteredPartial,
	}

	out := callFindWorkloadsByCVE(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id": "cve-2024-1111",
	})
	require.Equal(t, "CVE-2024-1111", out.Scope.CVEID)
	require.Equal(t, 3, out.Total)
	require.Equal(t, 1, out.Loaded)
	require.Equal(t, 3, out.Returned)
	require.False(t, out.Truncated)
	require.Len(t, out.Items, 3)

	// Ordered: loaded yes -> unknown -> no.
	require.Equal(t, "api", out.Items[0].Workload.Name)
	require.Equal(t, prioritize.LoadedYes, out.Items[0].Loaded)
	require.Len(t, out.Items[0].Findings, 1)
	require.Equal(t, "app", out.Items[0].Findings[0].Container)
	require.Equal(t, "openssl", out.Items[0].Findings[0].Package)
	require.Equal(t, "1.0", out.Items[0].Findings[0].Version)
	require.Equal(t, "3.0.2", out.Items[0].Findings[0].FixedIn)

	require.Equal(t, "cron", out.Items[1].Workload.Name)
	require.Equal(t, prioritize.LoadedUnknown, out.Items[1].Loaded)
	require.NotEmpty(t, out.Items[1].Findings[0].LoadedReason)

	require.Equal(t, "worker", out.Items[2].Workload.Name)
	require.Equal(t, prioritize.LoadedNo, out.Items[2].Loaded)
}

func TestFindWorkloadsByCVENamespaceFilter(t *testing.T) {
	full := imageReport("sha-app", wtffMatch("CVE-2024-2222", "High", "curl", "8.6.0"))
	wProd := workloadReport("prod", "web", "sha-app", true, "complete", wtffMatch("CVE-2024-2222", "High", "curl", "8.6.0"))
	wStaging := workloadReport("staging", "web", "sha-app", true, "complete", wtffMatch("CVE-2024-2222", "High", "curl", "8.6.0"))

	out := callFindWorkloadsByCVE(t, []*storagev1.VulnerabilityManifest{full, wProd, wStaging}, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id":    "CVE-2024-2222",
		"namespace": "staging",
	})
	require.Equal(t, "staging", out.Scope.Namespace)
	require.Equal(t, 1, out.Total)
	require.Equal(t, 1, out.Loaded)
	require.Len(t, out.Items, 1)
	require.Equal(t, "staging", out.Items[0].Workload.Namespace)
}

func TestFindWorkloadsByCVETwoPackagesOneContainer(t *testing.T) {
	m1 := wtffMatch("CVE-2024-3333", "High", "libssl", "1.1.1w")
	m2 := wtffMatch("CVE-2024-3333", "High", "libcrypto", "")
	full := imageReport("sha-two", m1, m2)
	filtered := workloadReport("prod", "proxy", "sha-two", true, "complete", m1)

	out := callFindWorkloadsByCVE(t, []*storagev1.VulnerabilityManifest{full, filtered}, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id": "CVE-2024-3333",
	})
	require.Equal(t, 1, out.Total)
	require.Equal(t, 1, out.Loaded)
	require.Len(t, out.Items, 1)
	require.Equal(t, prioritize.LoadedYes, out.Items[0].Loaded)
	require.Len(t, out.Items[0].Findings, 2)
	require.Equal(t, "libssl", out.Items[0].Findings[0].Package)
	require.Equal(t, prioritize.LoadedYes, out.Items[0].Findings[0].Loaded)
	require.Equal(t, "libcrypto", out.Items[0].Findings[1].Package)
	require.Equal(t, prioritize.LoadedNo, out.Items[0].Findings[1].Loaded)
}

func TestFindWorkloadsByCVENotFound(t *testing.T) {
	full := imageReport("sha-other", wtffMatch("CVE-2024-9999", "Low", "zlib", ""))
	filtered := workloadReport("prod", "web", "sha-other", true, "complete", wtffMatch("CVE-2024-9999", "Low", "zlib", ""))

	out := callFindWorkloadsByCVE(t, []*storagev1.VulnerabilityManifest{full, filtered}, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id": "CVE-2024-0000",
	})
	require.Equal(t, 0, out.Total)
	require.Equal(t, 0, out.Loaded)
	require.Equal(t, 0, out.Returned)
	require.False(t, out.Truncated)
	require.Empty(t, out.Items)
}

func TestFindWorkloadsByCVEPaging(t *testing.T) {
	const id = "CVE-2024-4444"
	match := wtffMatch(id, "High", "openssl", "3.0.1")
	reports := []*storagev1.VulnerabilityManifest{
		imageReport("sha-page", match),
		workloadReport("dev", "other", "sha-page", true, "complete", match),
	}
	// A namespace filter alone cannot reach every match in prod.
	const total = findWorkloadsByCVEMaxLimit + 2
	for i := total - 1; i >= 0; i-- {
		reports = append(reports, workloadReport("prod", fmt.Sprintf("app-%02d", i), "sha-page", true, "complete", match))
	}
	args := map[string]any{"cve_id": id, "namespace": "prod", "limit": findWorkloadsByCVEMaxLimit}
	page := func() findByCVEOutput {
		out := callFindWorkloadsByCVE(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, args)
		require.Equal(t, total, out.Total)
		require.Equal(t, total, out.Loaded)
		require.Len(t, out.Items, out.Returned)
		return out
	}
	first := page()
	require.True(t, first.Truncated)
	require.NotNil(t, first.NextOffset)
	require.Equal(t, findWorkloadsByCVEMaxLimit, *first.NextOffset)
	args["offset"] = *first.NextOffset
	last := page()
	require.Equal(t, 2, last.Returned)
	require.False(t, last.Truncated)
	require.Nil(t, last.NextOffset)
	for i, item := range append(first.Items, last.Items...) {
		require.Equal(t, fmt.Sprintf("app-%02d", i), item.Workload.Name)
	}
	args["offset"] = total
	empty := page()
	require.Equal(t, []cveWorkloadMatch{}, empty.Items)
	require.False(t, empty.Truncated)
	require.Nil(t, empty.NextOffset)
}

func TestFindWorkloadsByCVELimitBounds(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		imageReport("sha-lim", wtffMatch("CVE-2024-4444", "High", "openssl", "3.0.1")),
	}
	for i := 0; i < findWorkloadsByCVEMaxLimit+2; i++ {
		ns := "ns-a"
		if i%2 == 1 {
			ns = "ns-b"
		}
		name := fmt.Sprintf("app-%02d", i)
		reports = append(reports, workloadReport(ns, name, "sha-lim", true, "complete", wtffMatch("CVE-2024-4444", "High", "openssl", "3.0.1")))
	}

	t.Run("limit=1", func(t *testing.T) {
		out := callFindWorkloadsByCVE(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
			"cve_id": "CVE-2024-4444",
			"limit":  1,
		})
		require.Equal(t, findWorkloadsByCVEMaxLimit+2, out.Total)
		require.Equal(t, findWorkloadsByCVEMaxLimit+2, out.Loaded)
		require.Equal(t, 1, out.Returned)
		require.True(t, out.Truncated)
		require.Len(t, out.Items, 1)
		require.NotNil(t, out.NarrowWith["namespace"])
	})

	t.Run("limit=max", func(t *testing.T) {
		out := callFindWorkloadsByCVE(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
			"cve_id": "CVE-2024-4444",
			"limit":  findWorkloadsByCVEMaxLimit,
		})
		require.Equal(t, findWorkloadsByCVEMaxLimit+2, out.Total)
		require.Equal(t, findWorkloadsByCVEMaxLimit, out.Returned)
		require.True(t, out.Truncated)
		require.Len(t, out.Items, findWorkloadsByCVEMaxLimit)
	})
}

func TestFindWorkloadsByCVERawJSONKeys(t *testing.T) {
	full := imageReport("sha-json", wtffMatch("CVE-2024-5555", "High", "openssl", "3.0.1"))
	filtered := workloadReport("prod", "web", "sha-json", true, "complete", wtffMatch("CVE-2024-5555", "High", "openssl", "3.0.1"))

	res := callFindWorkloadsByCVERaw(t, []*storagev1.VulnerabilityManifest{full, filtered}, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id": "CVE-2024-5555",
	})
	require.False(t, res.IsError, toolResultText(t, res))

	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &raw))
	items, ok := raw["items"].([]any)
	require.True(t, ok)
	require.Len(t, items, 1)

	item := items[0].(map[string]any)
	workload := item["workload"].(map[string]any)
	require.Equal(t, "prod", workload["namespace"])
	require.Equal(t, "Deployment", workload["kind"])
	require.Equal(t, "web", workload["name"])
	require.NotContains(t, workload, "Namespace")
	require.NotContains(t, workload, "Kind")
	require.NotContains(t, workload, "Name")
}

// Grype names a package matched through the GitHub advisory database by its
// GHSA ID and lists the CVE under related vulnerabilities; the workload must
// still be found by the CVE.
func TestFindWorkloadsByCVEMatchesRelatedCVE(t *testing.T) {
	ghsa := wtffMatch("GHSA-xxxx-yyyy-zzzz", "High", "golang.org/x/net", "0.17.0")
	ghsa.RelatedVulnerabilities = []storagev1.VulnerabilityMetadata{
		{ID: "GHSA-xxxx-yyyy-zzzz"},
		{ID: "CVE-2023-44487"},
	}
	full := imageReport("sha-ghsa", ghsa)
	filtered := workloadReport("prod", "api", "sha-ghsa", true, "complete", ghsa)
	other := imageReport("sha-other", wtffMatch("CVE-2023-99999", "High", "openssl", ""))
	otherFiltered := workloadReport("prod", "web", "sha-other", true, "complete")

	out := callFindWorkloadsByCVE(t, []*storagev1.VulnerabilityManifest{full, filtered, other, otherFiltered}, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id": "cve-2023-44487",
	})
	require.Equal(t, 1, out.Total)
	require.Equal(t, 1, out.Loaded)
	require.Len(t, out.Items, 1)
	require.Equal(t, "api", out.Items[0].Workload.Name)
	require.Equal(t, prioritize.LoadedYes, out.Items[0].Loaded)
	require.Len(t, out.Items[0].Findings, 1)
	require.Equal(t, "GHSA-xxxx-yyyy-zzzz", out.Items[0].Findings[0].ID)
	require.Equal(t, []string{"CVE-2023-44487"}, out.Items[0].Findings[0].Aliases)

	// The advisory's own ID still finds it.
	out = callFindWorkloadsByCVE(t, []*storagev1.VulnerabilityManifest{full, filtered}, &storagev1.VulnerabilityManifestSummaryList{}, map[string]any{
		"cve_id": "ghsa-xxxx-yyyy-zzzz",
	})
	require.Equal(t, 1, out.Total)
}

func TestVulnerabilityAliases(t *testing.T) {
	m := wtffMatch("GHSA-1", "High", "pkg", "")
	m.RelatedVulnerabilities = []storagev1.VulnerabilityMetadata{
		{ID: "ghsa-1"}, {ID: "CVE-1"}, {ID: ""}, {ID: "cve-1"}, {ID: "CVE-2"},
	}
	require.Equal(t, []string{"CVE-1", "CVE-2"}, vulnerabilityAliases(m))
	require.Nil(t, vulnerabilityAliases(wtffMatch("CVE-1", "High", "pkg", "")))
}
