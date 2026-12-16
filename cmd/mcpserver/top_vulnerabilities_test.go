package mcpserver

import (
	"encoding/json"
	"net/http"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type topVulnItem struct {
	ID        string              `json:"id"`
	Severity  string              `json:"severity"`
	Fixable   bool                `json:"fixable"`
	FixedIn   []string            `json:"fixed_in"`
	Loaded    string              `json:"loaded"`
	Workloads map[string]int      `json:"workloads"`
	Packages  []map[string]string `json:"packages"`
	PackagesN int                 `json:"packages_total"`
	Examples  []map[string]string `json:"example_workloads"`
}

type topVulnOutput struct {
	Scope  map[string]any `json:"scope"`
	Counts struct {
		CVEs       int            `json:"cves"`
		Workloads  int            `json:"workloads"`
		BySeverity map[string]int `json:"by_severity"`
		ByLoaded   map[string]int `json:"by_loaded"`
		Fixable    int            `json:"fixable"`
	} `json:"counts"`
	Total      int            `json:"total"`
	Returned   int            `json:"returned"`
	Truncated  bool           `json:"truncated"`
	NextOffset *int           `json:"next_offset"`
	NarrowWith map[string]any `json:"narrow_with"`
	Items      []topVulnItem  `json:"items"`
	Warnings   []string       `json:"warnings"`
	Note       string         `json:"note"`
}

// callTopVulnerabilitiesRaw serves reports and summaries from a fake storage;
// a nil summaries list makes listing them fail.
func callTopVulnerabilitiesRaw(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, args any) *mcp.CallToolResult {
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
	createTopVulnerabilitiesTool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "top_vulnerabilities", args))
}

func callTopVulnerabilities(t *testing.T, reports []*storagev1.VulnerabilityManifest, args map[string]any) topVulnOutput {
	t.Helper()
	result := callTopVulnerabilitiesRaw(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out topVulnOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

// inNamespace moves a workload report to another workload namespace.
func inNamespace(m *storagev1.VulnerabilityManifest, ns, name string) *storagev1.VulnerabilityManifest {
	m.Name = "deployment-" + ns + "-" + name + "-app"
	m.Annotations["kubescape.io/wlid"] = "wlid://cluster-test/namespace-" + ns + "/deployment-" + name
	return m
}

// topVulnReports: web loads openssl (CVE-A) and not curl (CVE-B), from its
// completed profile; api and worker have unfiltered reports, so their
// packages are "unknown". CVE-A is in 2 workloads and loaded in 1; CVE-B is
// in all 3 and loaded in none; CVE-C is High and fixable, in worker only.
func topVulnReports() []*storagev1.VulnerabilityManifest {
	a := wtffMatch("CVE-A", "Critical", "openssl", "")
	b := wtffMatch("CVE-B", "Critical", "curl", "8.0.1")
	c := wtffMatch("CVE-C", "High", "zlib", "1.3.1")
	return []*storagev1.VulnerabilityManifest{
		imageReport("sha-web", a, b),
		workloadReport("prod", "web", "sha-web", true, "complete", a),
		workloadReport("prod", "api", "sha-api", false, "", a, b),
		inNamespace(workloadReport("batch", "worker", "sha-worker", false, "", b, c), "batch", "worker"),
	}
}

func TestTopVulnerabilitiesGroupsFindingsByCVE(t *testing.T) {
	out := callTopVulnerabilities(t, topVulnReports(), nil)
	require.Equal(t, 3, out.Total)
	require.Equal(t, 3, out.Returned)
	require.False(t, out.Truncated)
	require.Nil(t, out.NextOffset)

	// Critical first; of the two Critical CVEs, the one loaded somewhere
	// comes first, though the other is in more workloads.
	require.Equal(t, []string{"CVE-A", "CVE-B", "CVE-C"}, []string{out.Items[0].ID, out.Items[1].ID, out.Items[2].ID})

	a := out.Items[0]
	require.Equal(t, "Critical", a.Severity)
	require.Equal(t, "yes", a.Loaded)
	require.Equal(t, map[string]int{"total": 2, "loaded": 1, "unknown": 1, "not_loaded": 0}, a.Workloads)
	require.False(t, a.Fixable)
	require.Empty(t, a.FixedIn)
	// The workload that loads it is named first.
	require.Equal(t, []map[string]string{
		{"namespace": "prod", "kind": "Deployment", "name": "web", "loaded": "yes"},
		{"namespace": "prod", "kind": "Deployment", "name": "api", "loaded": "unknown"},
	}, a.Examples)
	require.Equal(t, []map[string]string{{"name": "openssl", "version": "1.0", "type": ""}}, a.Packages)

	b := out.Items[1]
	require.Equal(t, "unknown", b.Loaded)
	require.Equal(t, map[string]int{"total": 3, "loaded": 0, "unknown": 2, "not_loaded": 1}, b.Workloads)
	require.True(t, b.Fixable)
	require.Equal(t, []string{"8.0.1"}, b.FixedIn)

	require.Equal(t, 3, out.Counts.CVEs)
	require.Equal(t, 3, out.Counts.Workloads)
	require.Equal(t, map[string]int{"Critical": 2, "High": 1}, out.Counts.BySeverity)
	require.Equal(t, map[string]int{"yes": 1, "unknown": 2}, out.Counts.ByLoaded)
	require.Equal(t, 2, out.Counts.Fixable)
	require.Equal(t, map[string]any{"namespace": "all namespaces", "min_severity": "High"}, out.Scope)
}

// A CVE in two packages of one workload counts the workload once, with the
// most certain loaded value; both packages are listed. Sources that disagree
// on the severity give the highest.
func TestTopVulnerabilitiesOneWorkloadManyPackages(t *testing.T) {
	inLib := wtffMatch("CVE-X", "High", "libssl", "")
	inBin := wtffMatch("CVE-X", "Critical", "openssl", "3.0.9")
	inBin.Vulnerability.Fix.Versions = []string{"3.0.9", "3.1.1"}
	inLib.Vulnerability.Fix = storagev1.Fix{State: "fixed", Versions: []string{"3.1.1"}}
	reports := []*storagev1.VulnerabilityManifest{
		imageReport("sha-web", inLib, inBin),
		workloadReport("prod", "web", "sha-web", true, "complete", inBin),
	}
	out := callTopVulnerabilities(t, reports, nil)
	require.Len(t, out.Items, 1)
	x := out.Items[0]
	require.Equal(t, "Critical", x.Severity)
	require.Equal(t, "yes", x.Loaded)
	require.Equal(t, map[string]int{"total": 1, "loaded": 1, "unknown": 0, "not_loaded": 0}, x.Workloads)
	require.Equal(t, 2, x.PackagesN)
	require.Equal(t, "libssl", x.Packages[0]["name"])
	require.Equal(t, "openssl", x.Packages[1]["name"])
	require.True(t, x.Fixable)
	require.Equal(t, []string{"3.0.9", "3.1.1"}, x.FixedIn)
}

// Two packages with the same name, version and type but another PURL (two
// Maven artifacts in different groups) are two packages; the same package
// seen twice is one.
func TestTopVulnerabilitiesTellsPackagesApartByPURL(t *testing.T) {
	first := wtffMatch("CVE-J", "Critical", "parser", "")
	first.Artifact.Type, first.Artifact.PURL = "java-archive", "pkg:maven/org.first/parser@1.0"
	second := first
	second.Artifact.PURL = "pkg:maven/org.second/parser@1.0"
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", false, "", first, second),
		workloadReport("prod", "api", "sha-api", false, "", first),
	}
	out := callTopVulnerabilities(t, reports, nil)
	require.Len(t, out.Items, 1)
	require.Equal(t, 2, out.Items[0].PackagesN)
	require.Equal(t, "pkg:maven/org.first/parser@1.0", out.Items[0].Packages[0]["purl"])
	require.Equal(t, "pkg:maven/org.second/parser@1.0", out.Items[0].Packages[1]["purl"])
	require.Equal(t, 2, out.Items[0].Workloads["total"])
}

func TestTopVulnerabilitiesFilters(t *testing.T) {
	t.Run("loaded_only drops the workloads that do not load it", func(t *testing.T) {
		out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"loaded_only": true})
		require.Equal(t, 3, out.Total)
		require.Equal(t, "CVE-B", out.Items[1].ID)
		require.Equal(t, map[string]int{"total": 2, "loaded": 0, "unknown": 2, "not_loaded": 0}, out.Items[1].Workloads)
		require.Equal(t, true, out.Scope["loaded_only"])
	})
	t.Run("fixable_only", func(t *testing.T) {
		out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"fixable_only": true})
		require.Equal(t, 2, out.Total)
		require.Equal(t, "CVE-B", out.Items[0].ID)
		require.Equal(t, "CVE-C", out.Items[1].ID)
		require.Equal(t, 3, out.Counts.Workloads)
		require.Equal(t, 3, out.Items[0].Workloads["total"])
	})
	t.Run("namespace", func(t *testing.T) {
		out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"namespace": "batch"})
		require.Equal(t, 2, out.Total)
		require.Equal(t, []string{"CVE-B", "CVE-C"}, []string{out.Items[0].ID, out.Items[1].ID})
		require.Equal(t, map[string]int{"total": 1, "loaded": 0, "unknown": 1, "not_loaded": 0}, out.Items[0].Workloads)
		require.Equal(t, 1, out.Counts.Workloads)
	})
	t.Run("min_severity", func(t *testing.T) {
		reports := append(topVulnReports(), workloadReport("prod", "cache", "sha-cache", false, "", wtffMatch("CVE-M", "Medium", "pcre", "")))
		out := callTopVulnerabilities(t, reports, map[string]any{"min_severity": "Critical"})
		require.Equal(t, 2, out.Total)
		out = callTopVulnerabilities(t, reports, map[string]any{"min_severity": "Medium"})
		require.Equal(t, 4, out.Total)
		require.Equal(t, "CVE-M", out.Items[3].ID)
	})
	t.Run("nothing matches", func(t *testing.T) {
		out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"namespace": "empty"})
		require.Equal(t, 0, out.Total)
		require.Empty(t, out.Items)
		require.NotNil(t, out.Items)
		require.False(t, out.Truncated)
	})
}

// A program can walk every CVE with limit and offset; each comes once, in
// order. A truncated answer says which namespace would narrow it.
func TestTopVulnerabilitiesPages(t *testing.T) {
	out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"limit": 1})
	require.True(t, out.Truncated)
	require.Equal(t, 1, out.Returned)
	require.Equal(t, 3, out.Total)
	require.Equal(t, map[string]any{"namespace": map[string]any{"prod": float64(2), "batch": float64(2)}}, out.NarrowWith)

	var walked []string
	offset := 0
	for range 5 {
		out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"limit": 1, "offset": offset})
		for _, it := range out.Items {
			walked = append(walked, it.ID)
		}
		if out.NextOffset == nil {
			require.False(t, out.Truncated)
			break
		}
		offset = *out.NextOffset
	}
	require.Equal(t, []string{"CVE-A", "CVE-B", "CVE-C"}, walked)

	out = callTopVulnerabilities(t, topVulnReports(), map[string]any{"offset": 99})
	require.Empty(t, out.Items)
	require.Equal(t, 3, out.Total)
	require.False(t, out.Truncated)

	// With a namespace there is nothing narrower to suggest.
	out = callTopVulnerabilities(t, topVulnReports(), map[string]any{"namespace": "prod", "limit": 1})
	require.True(t, out.Truncated)
	require.Nil(t, out.NarrowWith)
}

func TestTopVulnerabilitiesWarnsWhenSummariesCannotBeListed(t *testing.T) {
	result := callTopVulnerabilitiesRaw(t, topVulnReports(), nil, nil)
	require.False(t, result.IsError, toolResultText(t, result))
	var out topVulnOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Equal(t, 3, out.Total)
	require.Len(t, out.Warnings, 1)
	require.Contains(t, out.Warnings[0], "could not list VulnerabilityManifestSummary objects")
	t.Logf("total=%d truncated=%t note=%q warnings=%q", out.Total, out.Truncated, out.Note, out.Warnings)
	require.Contains(t, out.Note, "across workloads Kubescape can associate with stored reports")
	require.Contains(t, out.Note, "Check warnings for incomplete coverage.")
}

func TestTopVulnerabilitiesRejectsBadArguments(t *testing.T) {
	for name, args := range map[string]any{
		"arguments array":  []any{map[string]any{"namespace": "prod"}},
		"limit 0":          map[string]any{"limit": 0},
		"limit too large":  map[string]any{"limit": 101},
		"limit fraction":   map[string]any{"limit": 1.5},
		"negative offset":  map[string]any{"offset": -1},
		"unknown severity": map[string]any{"min_severity": "Severe"},
		"loaded_only text": map[string]any{"loaded_only": "yes"},
		"namespace number": map[string]any{"namespace": 3},
	} {
		t.Run(name, func(t *testing.T) {
			result := callTopVulnerabilitiesRaw(t, topVulnReports(), &storagev1.VulnerabilityManifestSummaryList{}, args)
			require.True(t, result.IsError, toolResultText(t, result))
			require.Contains(t, toolResultText(t, result), "INVALID_ARGUMENT")
		})
	}
	out := callTopVulnerabilities(t, topVulnReports(), map[string]any{"limit": 100})
	require.Equal(t, 3, out.Returned)
}
