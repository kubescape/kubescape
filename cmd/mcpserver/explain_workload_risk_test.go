package mcpserver

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

type explainOutput struct {
	Rank             *int   `json:"rank"`
	RankedWorkloads  int    `json:"ranked_workloads"`
	Score            int    `json:"score"`
	NotRankedBecause string `json:"not_ranked_because"`
	Scope            struct {
		RankAmong   string   `json:"rank_among"`
		MinSeverity string   `json:"min_severity"`
		Exposure    []string `json:"exposure"`
		LoadedOnly  bool     `json:"loaded_only"`
		FixableOnly bool     `json:"fixable_only"`
	} `json:"scope"`
	Workload struct {
		Namespace string `json:"namespace"`
		Kind      string `json:"kind"`
		Name      string `json:"name"`
	} `json:"workload"`
	ScoreBreakdown struct {
		Finding map[string]string `json:"finding"`
		Points  prioritize.Points `json:"points"`
	} `json:"score_breakdown"`
	Exposure    prioritize.Signal `json:"exposure"`
	BlastRadius prioritize.Signal `json:"blast_radius"`
	Findings    struct {
		Counts   prioritize.Counts `json:"counts"`
		ByLoaded map[string]int    `json:"by_loaded"`
	} `json:"findings"`
	Evidence struct {
		VulnerabilityReports []explainReport `json:"vulnerability_reports"`
	} `json:"evidence"`
	Hardening  explainHardening           `json:"hardening"`
	Total      int                        `json:"total"`
	Returned   int                        `json:"returned"`
	Truncated  bool                       `json:"truncated"`
	NextOffset *int                       `json:"next_offset"`
	Items      []prioritize.ScoredFinding `json:"items"`
	Warnings   []string                   `json:"warnings"`
}

// explainFixture is what the fake storage serves: vulnerability reports,
// their summaries and container profiles, with an optional status code for
// profile lists.
type explainFixture struct {
	reports           []*storagev1.VulnerabilityManifest
	summaries         []storagev1.VulnerabilityManifestSummary
	profiles          []*storagev1.ContainerProfile
	profileListStatus int32
	summaryListStatus int32

	mu        sync.Mutex
	selectors []string
}

func (f *explainFixture) serve(w http.ResponseWriter, r *http.Request) {
	const group = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/"
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == group+"vulnerabilitymanifests":
		page := &storagev1.VulnerabilityManifestList{}
		for _, m := range f.reports {
			page.Items = append(page.Items, *m)
		}
		writeExposureManifestPage(w, page)
	case r.URL.Path == group+"vulnerabilitymanifestsummaries":
		if f.summaryListStatus != 0 {
			w.WriteHeader(int(f.summaryListStatus))
			_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusFailure, Code: f.summaryListStatus, Reason: metav1.StatusReasonForbidden, Message: "forbidden"})
			return
		}
		list := &storagev1.VulnerabilityManifestSummaryList{TypeMeta: metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "VulnerabilityManifestSummaryList"}, Items: f.summaries}
		_ = json.NewEncoder(w).Encode(list)
	case strings.HasPrefix(r.URL.Path, group+"namespaces/") && strings.Contains(r.URL.Path, "/containerprofiles"):
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, group+"namespaces/"), "/")
		namespace := parts[0]
		if len(parts) == 2 {
			f.mu.Lock()
			f.selectors = append(f.selectors, r.URL.Query().Get("labelSelector"))
			f.mu.Unlock()
			if f.profileListStatus != 0 {
				reason := metav1.StatusReasonInternalError
				if f.profileListStatus == http.StatusForbidden {
					reason = metav1.StatusReasonForbidden
				}
				w.WriteHeader(int(f.profileListStatus))
				_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusFailure, Code: f.profileListStatus, Reason: reason, Message: string(reason)})
				return
			}
			list := &storagev1.ContainerProfileList{TypeMeta: metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "ContainerProfileList"}}
			for _, p := range f.profiles {
				if p.Namespace == namespace && strings.Contains(r.URL.Query().Get("labelSelector"), p.Labels[helpersv1.RelatedNameMetadataKey]) {
					// A list carries metadata only, as storage serves it.
					list.Items = append(list.Items, storagev1.ContainerProfile{ObjectMeta: p.ObjectMeta})
				}
			}
			_ = json.NewEncoder(w).Encode(list)
			return
		}
		for _, p := range f.profiles {
			if p.Namespace == namespace && p.Name == parts[2] {
				out := p.DeepCopy()
				out.TypeMeta = metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "ContainerProfile"}
				_ = json.NewEncoder(w).Encode(out)
				return
			}
		}
		http.NotFound(w, r)
	default:
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusBadRequest)
	}
}

func callExplainRaw(t *testing.T, f *explainFixture, objects []runtime.Object, args any) *mcp.CallToolResult {
	t.Helper()
	ksServer := newHTTPStorageServer(t, f.serve, objects...)
	createExplainWorkloadRiskTool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "explain_workload_risk", args))
}

func callExplain(t *testing.T, f *explainFixture, objects []runtime.Object, args map[string]any) explainOutput {
	t.Helper()
	result := callExplainRaw(t, f, objects, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out explainOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

func explainArgs(ns, name string, extra map[string]any) map[string]any {
	args := map[string]any{"namespace": ns, "kind": "Deployment", "name": name}
	for k, v := range extra {
		args[k] = v
	}
	return args
}

// deploymentWithContainer is a Deployment whose pod template has one
// container named app, so its profile can be compared with it.
func deploymentWithContainer(ns, name string) *unstructured.Unstructured {
	d := unstructuredDeployment(ns, name, map[string]any{"app": name})
	_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": "nginx"}}, "spec", "template", "spec", "containers")
	return d
}

// containerProfile is the profile node-agent writes for container app of a
// Deployment running nginx (deploymentWithContainer), with the image written
// as node-agent records it; status and completion are its annotations,
// omitted when empty.
func containerProfile(ns, workload, status, completion string, capabilities ...string) *storagev1.ContainerProfile {
	p := &storagev1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      "replicaset-" + workload + "-5d8f-app",
			Labels: map[string]string{
				helpersv1.RelatedKindMetadataKey:   "Deployment",
				helpersv1.RelatedNameMetadataKey:   workload,
				helpersv1.ContainerNameMetadataKey: "app",
			},
			Annotations: map[string]string{},
		},
		Spec: storagev1.ContainerProfileSpec{ImageTag: "docker.io/library/nginx:latest", Capabilities: capabilities},
	}
	if status != "" {
		p.Annotations[helpersv1.StatusMetadataKey] = status
	}
	if completion != "" {
		p.Annotations[helpersv1.CompletionMetadataKey] = completion
	}
	return p
}

// The answer gives the same rank and score as what_to_fix_first, and the
// points per signal add up to the score.
func TestExplainWorkloadRiskMatchesWhatToFixFirst(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "public", "sha-1", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1")),
		imageReport("sha-1", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"), wtffMatch("CVE-2", "High", "curl", "")),
		workloadReport("prod", "internal", "sha-2", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		deploymentWithContainer("prod", "public"),
		deploymentWithContainer("prod", "internal"),
		unstructuredServiceWithSelector("prod", "public-lb", "LoadBalancer", map[string]any{"app": "public"}),
	}
	ranking := callWhatToFixFirst(t, reports, objects, map[string]any{})
	require.Len(t, ranking.Items, 2)

	for _, item := range ranking.Items {
		out := callExplain(t, &explainFixture{reports: reports}, objects, explainArgs("prod", item.Workload.Name, nil))
		require.NotNil(t, out.Rank)
		require.Equal(t, item.Rank, *out.Rank, item.Workload.Name)
		require.Equal(t, item.Score, out.Score, item.Workload.Name)
		require.Equal(t, 2, out.RankedWorkloads)
		require.Equal(t, item.Exposure, out.Exposure)
		require.Equal(t, item.BlastRadius, out.BlastRadius)
		require.Equal(t, item.Findings, out.Findings.Counts)
		p := out.ScoreBreakdown.Points
		require.Equal(t, out.Score, p.Total)
		require.Equal(t, p.Total, p.Severity+p.Loaded+p.Exposure+p.BlastRadius+p.Fixable)
		require.Equal(t, "all namespaces", out.Scope.RankAmong)
	}

	out := callExplain(t, &explainFixture{reports: reports}, objects, explainArgs("prod", "public", nil))
	require.Equal(t, 1, *out.Rank)
	require.Equal(t, map[string]string{"id": "CVE-1", "package": "openssl", "version": "1.0", "container": "app"}, out.ScoreBreakdown.Finding)
	require.Equal(t, prioritize.Points{Severity: 40, Loaded: 30, Exposure: 25, BlastRadius: 0, Fixable: 10, Total: 105}, out.ScoreBreakdown.Points)
	require.Equal(t, "none", out.BlastRadius.Value)
	require.Equal(t, []string{"LoadBalancer prod/public-lb"}, out.Exposure.Via)
	require.Equal(t, map[string]int{"yes": 1, "no": 1}, out.Findings.ByLoaded)
	// The evidence names the filtered report and the image report it was
	// paired with, and nothing of the other workload.
	require.Equal(t, []explainReport{
		{Namespace: "kubescape", Name: "deployment-public-app", Kind: "filtered", Container: "app", Completion: "complete"},
		{Namespace: "kubescape", Name: "image-sha-1", Kind: "image"},
	}, out.Evidence.VulnerabilityReports)
}

// With what_to_fix_first's filters, explain ranks the workload as
// what_to_fix_first does with the same filters, and a workload the filters
// leave out is not ranked, with the filter named.
func TestExplainWorkloadRiskFollowsWhatToFixFirstFilters(t *testing.T) {
	// public: a complete filtered report (CVE-1 loaded and fixable, CVE-2
	// not loaded and not fixable) and a LoadBalancer, so external.
	// internal: a report that is not filtered (CVE-1 loaded unknown, no fix)
	// and no Service.
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "public", "sha-1", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1")),
		imageReport("sha-1", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"), wtffMatch("CVE-2", "High", "curl", "")),
		workloadReport("prod", "internal", "sha-2", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		deploymentWithContainer("prod", "public"),
		deploymentWithContainer("prod", "internal"),
		unstructuredServiceWithSelector("prod", "public-lb", "LoadBalancer", map[string]any{"app": "public"}),
	}
	f := &explainFixture{reports: reports}

	for _, filters := range []map[string]any{
		{"exposure": "external"},
		{"loaded_only": true},
		{"fixable_only": true},
		{"exposure": "external,isolated,open,unknown", "loaded_only": true, "fixable_only": true},
	} {
		ranking := callWhatToFixFirst(t, reports, objects, filters)
		ranked := map[string]bool{}
		for _, item := range ranking.Items {
			ranked[item.Workload.Name] = true
			out := callExplain(t, f, objects, explainArgs("prod", item.Workload.Name, filters))
			require.NotNil(t, out.Rank, filters)
			require.Equal(t, item.Rank, *out.Rank, filters)
			require.Equal(t, item.Score, out.Score, filters)
			require.Equal(t, ranking.Total, out.RankedWorkloads, filters)
			require.Equal(t, item.Findings, out.Findings.Counts, filters)
			require.Equal(t, out.Findings.Counts.Total, out.Total, filters)
		}
		for _, name := range []string{"public", "internal"} {
			if ranked[name] {
				continue
			}
			out := callExplain(t, f, objects, explainArgs("prod", name, filters))
			require.Nil(t, out.Rank, filters)
			require.Contains(t, out.NotRankedBecause, "without that filter", filters)
		}
	}

	// The exposure filter leaves internal out, and says why.
	out := callExplain(t, f, objects, explainArgs("prod", "internal", map[string]any{"exposure": "external"}))
	require.Nil(t, out.Rank)
	require.Contains(t, out.NotRankedBecause, "which the exposure filter (external) leaves out")
	require.Equal(t, []string{"external"}, out.Scope.Exposure)

	// internal has no finding with a fix.
	out = callExplain(t, f, objects, explainArgs("prod", "internal", map[string]any{"fixable_only": true}))
	require.Nil(t, out.Rank)
	require.Equal(t, "none of its findings is left by fixable_only; call again without that filter to see its rank", out.NotRankedBecause)
	require.True(t, out.Scope.FixableOnly)

	// loaded_only drops public's CVE-2 (not loaded) and keeps internal's
	// CVE-1 (loaded unknown).
	out = callExplain(t, f, objects, explainArgs("prod", "public", map[string]any{"loaded_only": true}))
	require.Equal(t, 1, out.Total)
	require.Equal(t, map[string]int{"yes": 1}, out.Findings.ByLoaded)
	require.True(t, out.Scope.LoadedOnly)
	out = callExplain(t, f, objects, explainArgs("prod", "internal", map[string]any{"loaded_only": true}))
	require.NotNil(t, out.Rank)
	require.Equal(t, 2, out.RankedWorkloads)
}

// Every finding can be read a page at a time; counts cover all of them.
func TestExplainWorkloadRiskPagesThroughFindings(t *testing.T) {
	var matches []storagev1.Match
	for _, id := range []string{"CVE-a", "CVE-b", "CVE-c", "CVE-d", "CVE-e"} {
		matches = append(matches, wtffMatch(id, "High", "pkg-"+id, ""))
	}
	matches[3].Vulnerability.Severity = "Critical"
	f := &explainFixture{reports: []*storagev1.VulnerabilityManifest{workloadReport("prod", "web", "sha-1", false, "", matches...)}}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}

	var seen []string
	offset := 0
	for page := 0; page < 10; page++ {
		out := callExplain(t, f, objects, explainArgs("prod", "web", map[string]any{"limit": 2, "offset": offset}))
		require.Equal(t, 5, out.Total)
		require.Equal(t, 5, out.Findings.Counts.Total)
		for _, it := range out.Items {
			seen = append(seen, it.ID)
		}
		if out.NextOffset == nil {
			require.False(t, out.Truncated)
			break
		}
		require.True(t, out.Truncated)
		offset = *out.NextOffset
	}
	require.Equal(t, []string{"CVE-d", "CVE-a", "CVE-b", "CVE-c", "CVE-e"}, seen, "most urgent first, each finding once")

	out := callExplain(t, f, objects, explainArgs("prod", "web", map[string]any{"offset": 99}))
	require.Equal(t, 5, out.Total)
	require.Equal(t, 0, out.Returned)
	require.Empty(t, out.Items)
	require.False(t, out.Truncated)
	require.Nil(t, out.NextOffset)

	out = callExplain(t, f, objects, explainArgs("prod", "web", map[string]any{"limit": explainMaxLimit}))
	require.Equal(t, 5, out.Returned)
	require.Nil(t, out.NextOffset)
}

// Two Maven packages that differ only in their PURL are two findings, and the
// breakdown names the PURL of the one the score comes from.
func TestExplainWorkloadRiskTellsPackagesApartByPURL(t *testing.T) {
	f := &explainFixture{reports: []*storagev1.VulnerabilityManifest{
		imageReport("sha-1", mavenMatch("org.first"), mavenMatch("org.second")),
		workloadReport("prod", "web", "sha-1", true, "complete", mavenMatch("org.second")),
	}}
	out := callExplain(t, f, []runtime.Object{deploymentWithContainer("prod", "web")}, explainArgs("prod", "web", nil))
	require.Equal(t, 2, out.Total)
	require.Equal(t, map[string]int{"yes": 1, "no": 1}, out.Findings.ByLoaded)
	require.Equal(t, map[string]string{
		"id": "CVE-parser", "package": "parser", "version": "1.0", "package_type": "java-archive",
		"purl": "pkg:maven/org.second/parser@1.0", "container": "app",
	}, out.ScoreBreakdown.Finding)
	require.Equal(t, "pkg:maven/org.second/parser@1.0", out.Items[0].PURL)
	require.Equal(t, prioritize.LoadedYes, out.Items[0].Loaded)
	require.Equal(t, "pkg:maven/org.first/parser@1.0", out.Items[1].PURL)
	require.Equal(t, prioritize.LoadedNo, out.Items[1].Loaded)
}

// With relevancy off, kubevuln stores only the image's report and links the
// workload to it through a VulnerabilityManifestSummary. Such a workload is
// explained like any other, and the evidence names the summary.
// When two image reports name the same image, the evidence names the one
// the ranking paired the filtered report with, and only that one.
func TestExplainWorkloadRiskNamesTheImageReportTheRankingRead(t *testing.T) {
	older := imageReport("sha-1", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	older.Name = "nginx-1.27-sha-1"
	newer := imageReport("sha-1", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"), wtffMatch("CVE-3", "High", "zlib", ""))
	newer.Name = "nginx-latest-sha-1"
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-1", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1")),
		older,
		newer,
	}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}

	ranking := callWhatToFixFirst(t, reports, objects, map[string]any{})
	require.Len(t, ranking.Items, 1)
	out := callExplain(t, &explainFixture{reports: reports}, objects, explainArgs("prod", "web", nil))
	require.Equal(t, ranking.Items[0].Findings, out.Findings.Counts)
	require.Equal(t, 2, out.Total, "CVE-3 is only in the newer report")
	require.Equal(t, []explainReport{
		{Namespace: "kubescape", Name: "deployment-web-app", Kind: "filtered", Container: "app", Completion: "complete"},
		{Namespace: "kubescape", Name: "nginx-latest-sha-1", Kind: "image"},
	}, out.Evidence.VulnerabilityReports)
}

func TestExplainWorkloadRiskWorkloadKnownOnlyThroughItsSummary(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	f := &explainFixture{
		reports:   []*storagev1.VulnerabilityManifest{image},
		summaries: []storagev1.VulnerabilityManifestSummary{manifestSummary("prod", "deployment", "web", "app", image.Name, "")},
	}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}
	out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
	require.NotNil(t, out.Rank)
	require.Equal(t, 1, *out.Rank)
	require.Empty(t, out.Warnings)
	require.Equal(t, []explainReport{{
		Namespace: "kubescape", Name: image.Name, Kind: "image", Container: "app",
		Via: "VulnerabilityManifestSummary prod/deployment-web-app",
	}}, out.Evidence.VulnerabilityReports)
	require.Equal(t, map[string]int{"unknown": 1}, out.Findings.ByLoaded)
	require.Equal(t, loadedReasonImageOnly, out.Items[0].LoadedReason)

	// The same workload in what_to_fix_first has the same rank and score.
	wtff := whatToFixFirstWithSummaries(t, f.reports, summaryList(f.summaries...), objects, map[string]any{})
	require.Len(t, wtff.Items, 1)
	require.Equal(t, wtff.Items[0].Score, out.Score)

	// A summary whose image report is not stored: the workload is known, not
	// ranked, and the answer says which report is missing.
	f = &explainFixture{summaries: []storagev1.VulnerabilityManifestSummary{manifestSummary("prod", "deployment", "web", "app", "gone", "")}}
	out = callExplain(t, f, objects, explainArgs("prod", "web", nil))
	require.Nil(t, out.Rank)
	require.Contains(t, out.NotRankedBecause, "kubescape/gone, named by prod/deployment-web-app")
	require.True(t, out.Evidence.VulnerabilityReports[0].Missing)

	// A container with a report of its own is explained from that report;
	// its summary adds nothing.
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	f = &explainFixture{
		reports:   []*storagev1.VulnerabilityManifest{filtered, image},
		summaries: []storagev1.VulnerabilityManifestSummary{manifestSummary("prod", "deployment", "web", "app", image.Name, filtered.Name)},
	}
	out = callExplain(t, f, objects, explainArgs("prod", "web", nil))
	for _, r := range out.Evidence.VulnerabilityReports {
		require.Empty(t, r.Via, "the summary is not used when the container has its own report")
	}
}

// rank_among picks the workloads the rank is counted among.
// When summaries cannot be listed, a workload with no report of its own is
// not reported as unknown: the error says the summaries could not be read.
// A workload with its own report is still explained, with the warning.
func TestExplainWorkloadRiskSummariesUnreadable(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	objects := []runtime.Object{deploymentWithContainer("prod", "web"), deploymentWithContainer("prod", "api")}
	f := &explainFixture{
		reports:           []*storagev1.VulnerabilityManifest{image, workloadReport("prod", "api", "sha-api", false, "", wtffMatch("CVE-2", "High", "curl", ""))},
		summaries:         []storagev1.VulnerabilityManifestSummary{manifestSummary("prod", "deployment", "web", "app", image.Name, "")},
		summaryListStatus: http.StatusForbidden,
	}

	result := callExplainRaw(t, f, objects, explainArgs("prod", "web", nil))
	require.True(t, result.IsError)
	got := toolErrorOf(t, result)
	require.NotEqual(t, ErrCodeResourceNotFound, got.Code)
	require.Contains(t, got.Message, "VulnerabilityManifestSummary objects could not be listed")

	out := callExplain(t, f, objects, explainArgs("prod", "api", nil))
	require.NotNil(t, out.Rank)
	require.NotEmpty(t, out.Warnings)
	require.Contains(t, out.Warnings[0], "could not list VulnerabilityManifestSummary objects")
}

// When two summaries name the same container and the first one's image
// report is not stored, the ranking uses the second one's report, and so
// does the evidence.
func TestExplainWorkloadRiskUsesTheSummaryTheRankingUsed(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	stale := manifestSummary("prod", "deployment", "web", "app", "gone", "")
	current := manifestSummary("prod", "deployment", "web", "app", image.Name, "")
	current.Name += "-2"
	f := &explainFixture{reports: []*storagev1.VulnerabilityManifest{image}, summaries: []storagev1.VulnerabilityManifestSummary{stale, current}}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}

	out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
	require.NotNil(t, out.Rank)
	require.Equal(t, []explainReport{{
		Namespace: "kubescape", Name: image.Name, Kind: "image", Container: "app",
		Via: "VulnerabilityManifestSummary prod/deployment-web-app-2",
	}}, out.Evidence.VulnerabilityReports)
}

func TestExplainWorkloadRiskRankAmong(t *testing.T) {
	f := &explainFixture{reports: []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "a", "sha-a", false, "", wtffMatch("CVE-a", "Critical", "p", "")),
		workloadReport("dev", "b", "sha-b", false, "", wtffMatch("CVE-b", "High", "p", "")),
	}}
	objects := []runtime.Object{deploymentWithContainer("prod", "a"), deploymentWithContainer("dev", "b")}

	out := callExplain(t, f, objects, explainArgs("dev", "b", nil))
	require.Equal(t, 2, *out.Rank)
	require.Equal(t, 2, out.RankedWorkloads)

	out = callExplain(t, f, objects, explainArgs("dev", "b", map[string]any{"rank_among": "Namespace"}))
	require.Equal(t, 1, *out.Rank)
	require.Equal(t, 1, out.RankedWorkloads)
	require.Equal(t, "dev", out.Scope.RankAmong)
}

// A workload with no report is an error that says where to look; the kind
// is matched whatever its case.
func TestExplainWorkloadRiskUnknownWorkload(t *testing.T) {
	f := &explainFixture{reports: []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "p", "")),
	}}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}

	for _, args := range []map[string]any{
		explainArgs("prod", "nope", nil),
		explainArgs("dev", "web", nil),
		{"namespace": "prod", "kind": "StatefulSet", "name": "web"},
	} {
		result := callExplainRaw(t, f, objects, args)
		require.True(t, result.IsError, args)
		toolErr := toolErrorOf(t, result)
		require.Equal(t, ErrCodeResourceNotFound, toolErr.Code)
		require.Contains(t, toolErr.Message, "what_to_fix_first")
	}

	out := callExplain(t, f, objects, map[string]any{"namespace": "prod", "kind": "deployment", "name": "web"})
	require.Equal(t, 1, *out.Rank)
	require.Equal(t, "Deployment", out.Workload.Kind)
}

// A workload with reports but no rank says why, instead of failing.
func TestExplainWorkloadRiskNotRanked(t *testing.T) {
	f := &explainFixture{reports: []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "Medium", "p", "")),
		workloadReport("prod", "gone", "sha-2", false, "", wtffMatch("CVE-2", "Critical", "p", "")),
	}}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}

	out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
	require.Nil(t, out.Rank)
	require.Contains(t, out.NotRankedBecause, "min_severity")
	require.Empty(t, out.Items)
	require.Len(t, out.Evidence.VulnerabilityReports, 1)

	out = callExplain(t, f, objects, explainArgs("prod", "web", map[string]any{"min_severity": "Medium"}))
	require.NotNil(t, out.Rank)

	// A report without any vulnerability, or only ones of unknown severity:
	// no min_severity would rank it, so the answer does not suggest one.
	f2 := &explainFixture{reports: []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-1", false, ""),
	}}
	out = callExplain(t, f2, objects, explainArgs("prod", "web", map[string]any{"min_severity": "Negligible"}))
	require.Nil(t, out.Rank)
	require.Equal(t, "its stored vulnerability reports list no vulnerabilities", out.NotRankedBecause)
	f2.reports = []*storagev1.VulnerabilityManifest{workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-3", "", "p", ""))}
	out = callExplain(t, f2, objects, explainArgs("prod", "web", nil))
	require.Equal(t, "none of its stored vulnerabilities has a known severity, so none reaches any min_severity", out.NotRankedBecause)

	// Its report is stored, but the workload itself is not in the cluster.
	out = callExplain(t, f, objects, explainArgs("prod", "gone", nil))
	require.Nil(t, out.Rank)
	require.Contains(t, out.NotRankedBecause, "could not be resolved live")
}

// Hardening comes from the workload's container profiles, compared with
// the live workload as get_configuration_drift compares them.
func TestExplainWorkloadRiskHardening(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "p", "")),
	}
	objects := []runtime.Object{deploymentWithContainer("prod", "web")}

	t.Run("complete profile", func(t *testing.T) {
		f := &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{
			containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full),
			containerProfile("prod", "other", helpersv1.Completed, helpersv1.Full),
		}}
		out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
		require.Len(t, out.Hardening.Profiles, 1)
		h := out.Hardening.Profiles[0]
		require.Equal(t, "replicaset-web-5d8f-app", h.Profile)
		require.Equal(t, "app", h.Container)
		require.Equal(t, []explainSuggestion{
			{Path: "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", Value: "true"},
			{Path: "spec.template.spec.containers[0].securityContext.capabilities.drop", Value: `["ALL"]`},
		}, h.Suggestions)
		require.Empty(t, h.Note)
		require.Equal(t, []string{"kubescape.io/workload-kind=Deployment,kubescape.io/workload-name=web"}, f.selectors)
	})

	t.Run("profile still learning", func(t *testing.T) {
		f := &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{
			containerProfile("prod", "web", "ready", helpersv1.Partial, "CHOWN"),
		}}
		out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
		require.Len(t, out.Hardening.Profiles, 1)
		h := out.Hardening.Profiles[0]
		require.Contains(t, h.Note, "not complete")
		// The capabilities it has not used so far are still suggested for
		// dropping, as get_configuration_drift suggests them; the note says
		// where they come from.
		require.Contains(t, h.Note, "not used so far")
		require.Equal(t, []explainSuggestion{
			{Path: "spec.template.spec.containers[0].securityContext.capabilities.drop", Value: `["NET_ADMIN","SYS_ADMIN"]`},
		}, h.Suggestions)
	})

	// Which container a profile describes comes from its label; without
	// it only a one-container workload can be compared. A profile that
	// cannot be compared says so instead of showing an empty list.
	// The note follows the drift detector: a completion annotation that is
	// present but empty marks the profile incomplete, as it does there.
	t.Run("profile with an empty completion", func(t *testing.T) {
		p := containerProfile("prod", "web", helpersv1.Completed, "")
		p.Annotations[helpersv1.CompletionMetadataKey] = ""
		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, objects, explainArgs("prod", "web", nil))
		require.Len(t, out.Hardening.Profiles, 1)
		require.Contains(t, out.Hardening.Profiles[0].Note, "not complete")
		for _, sug := range out.Hardening.Profiles[0].Suggestions {
			require.NotContains(t, sug.Path, "readOnlyRootFilesystem")
		}
	})

	t.Run("profile that cannot be compared", func(t *testing.T) {
		unlabeled := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
		delete(unlabeled.Labels, helpersv1.ContainerNameMetadataKey)
		renamed := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
		renamed.Labels[helpersv1.ContainerNameMetadataKey] = "old"

		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{unlabeled}}, objects, explainArgs("prod", "web", nil))
		require.Len(t, out.Hardening.Profiles[0].Suggestions, 2, "one container: an unlabeled profile is compared")
		require.Empty(t, out.Hardening.Profiles[0].Note)

		two := deploymentWithContainer("prod", "web")
		_ = unstructured.SetNestedSlice(two.Object, []any{map[string]any{"name": "app"}, map[string]any{"name": "sidecar"}}, "spec", "template", "spec", "containers")
		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{unlabeled}}, []runtime.Object{two}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, "has 2 containers, so it was not compared")

		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{renamed}}, objects, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, `container "old", which the workload does not have now`)
	})

	// During a rollout storage keeps the old pod template's profiles. A
	// profile recorded for another image says nothing about what the live
	// image needs, so only the profile of the live image is compared.
	t.Run("rollout to a new image", func(t *testing.T) {
		old := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
		old.Name = "replicaset-web-4c7e-app"
		old.Spec.ImageTag = "docker.io/library/nginx:1.26"
		current := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)

		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{old, current}}, objects, explainArgs("prod", "web", nil))
		require.Len(t, out.Hardening.Profiles, 2)
		stale, live := out.Hardening.Profiles[0], out.Hardening.Profiles[1]
		require.Equal(t, "replicaset-web-4c7e-app", stale.Profile)
		require.Equal(t, "docker.io/library/nginx:1.26", stale.Image)
		require.Empty(t, stale.Suggestions)
		require.Contains(t, stale.Note, `recorded for image "docker.io/library/nginx:1.26", but the container now runs "nginx"`)
		require.Equal(t, "replicaset-web-5d8f-app", live.Profile)
		require.Len(t, live.Suggestions, 2)
		require.Empty(t, live.Note)

		// Only the old image's profile is stored yet: no suggestion at all.
		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{old}}, objects, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, "has not been profiled yet")

		// The old pods ran index.index.docker.io/acme/app:v1, which node-agent
		// records as index.docker.io/acme/app:v1: the same name as the new
		// Docker Hub image docker.io/acme/app:v1, written another way.
		old.Spec.ImageTag = "index.docker.io/acme/app:v1"
		d := deploymentWithContainer("prod", "web")
		_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": "docker.io/acme/app:v1"}}, "spec", "template", "spec", "containers")
		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{old}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, "may have been learned from another image")
	})

	t.Run("profile without its image", func(t *testing.T) {
		p := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
		p.Spec.ImageTag = ""
		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, objects, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, "does not record the image")
	})

	// The workload names the image as its author wrote it; node-agent
	// records it with its registry and tag. Both forms are the same image.
	t.Run("one image written two ways", func(t *testing.T) {
		for live, recorded := range map[string]string{
			"nginx":                                   "docker.io/library/nginx:latest",
			"docker.io/library/nginx:latest":          "docker.io/library/nginx:latest",
			"index.docker.io/library/nginx":           "docker.io/library/nginx:latest",
			"ghcr.io/acme/api:v2":                     "ghcr.io/acme/api:v2",
			"registry.local:5000/team/app:v1":         "registry.local:5000/team/app:v1",
			"nginx@sha256:" + strings.Repeat("a", 64): "index.docker.io/library/nginx@sha256:" + strings.Repeat("a", 64),
		} {
			d := deploymentWithContainer("prod", "web")
			_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": live}}, "spec", "template", "spec", "containers")
			p := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
			p.Spec.ImageTag = recorded
			out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
			require.Empty(t, out.Hardening.Profiles[0].Note, live)
			require.Len(t, out.Hardening.Profiles[0].Suggestions, 2, live)
		}
		// Another tag of the same repository is another image.
		d := deploymentWithContainer("prod", "web")
		_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": "nginx:1.27"}}, "spec", "template", "spec", "containers")
		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, "now runs \"nginx:1.27\"")

		// Only the registry is Docker Hub's alias: a repository whose name
		// contains it is another image, so its profile is not used.
		for live, recorded := range map[string]string{
			"ghcr.io/acme/index.docker.io-app:v1": "ghcr.io/acme/docker.io-app:v1",
			"ghcr.io/acme/docker.io-app:v1":       "ghcr.io/acme/index.docker.io-app:v1",
		} {
			d := deploymentWithContainer("prod", "web")
			_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": live}}, "spec", "template", "spec", "containers")
			p := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
			p.Spec.ImageTag = recorded
			out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
			require.Empty(t, out.Hardening.Profiles[0].Suggestions, live)
			require.Contains(t, out.Hardening.Profiles[0].Note, "was recorded for image", live)
		}
	})

	// node-agent records an image as ref.Name() with the first
	// "index.docker.io" written as "docker.io", wherever it is, so a stored
	// tag with "docker.io" after its registry may come from another image.
	// The tags below are the ones node-agent writes for the images on the
	// left. The workload now runs the image the tag spells, which is another
	// image, so neither profile is used.
	t.Run("tag node-agent may have rewritten", func(t *testing.T) {
		for recordedFrom, recorded := range map[string]string{
			"ghcr.io/acme/index.docker.io-app:v1": "ghcr.io/acme/docker.io-app:v1",
			"ghcr.io/acme/app:index.docker.io":    "ghcr.io/acme/app:docker.io",
			"index.index.docker.io/acme/app:v1":   "index.docker.io/acme/app:v1",
			"index.docker.io:5000/acme/app:v1":    "docker.io:5000/acme/app:v1",
		} {
			live := recorded
			d := deploymentWithContainer("prod", "web")
			_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": live}}, "spec", "template", "spec", "containers")
			p := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
			p.Spec.ImageTag = recorded
			out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
			require.Empty(t, out.Hardening.Profiles[0].Suggestions, recordedFrom)
			require.Contains(t, out.Hardening.Profiles[0].Note, "may have been learned from another image", recordedFrom)
		}

		// Pinned by digest, the image the profile was learned from is known
		// from its imageID, whatever its tag says.
		digest := "sha256:" + strings.Repeat("b", 64)
		pinned := "ghcr.io/acme/docker.io-app@" + digest
		d := deploymentWithContainer("prod", "web")
		_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": pinned}}, "spec", "template", "spec", "containers")
		p := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
		p.Spec.ImageTag = pinned
		p.Spec.ImageID = pinned
		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Note)
		require.Len(t, out.Hardening.Profiles[0].Suggestions, 2)

		p.Spec.ImageID = "ghcr.io/acme/index.docker.io-app@sha256:" + strings.Repeat("c", 64)
		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.Contains(t, out.Hardening.Profiles[0].Note, "may have been learned from another image")

		// Without an imageID, the digest in the recorded image is used.
		p.Spec.ImageID = ""
		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Note)
		require.Len(t, out.Hardening.Profiles[0].Suggestions, 2)
		p.Spec.ImageTag = "ghcr.io/acme/docker.io-app@sha256:" + strings.Repeat("c", 64)
		out = callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1.ContainerProfile{p}}, []runtime.Object{d}, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles[0].Suggestions)
		require.NotEmpty(t, out.Hardening.Profiles[0].Note)
	})

	t.Run("no profile", func(t *testing.T) {
		out := callExplain(t, &explainFixture{reports: reports}, objects, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles)
		require.Contains(t, out.Hardening.Note, "no container profile is stored")
	})

	t.Run("profiles forbidden", func(t *testing.T) {
		f := &explainFixture{reports: reports, profileListStatus: http.StatusForbidden}
		out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
		require.Empty(t, out.Hardening.Profiles)
		require.Contains(t, out.Hardening.Note, "forbidden")
		require.NotNil(t, out.Rank, "the ranking does not need the profiles")
	})

	t.Run("profiles unreadable", func(t *testing.T) {
		f := &explainFixture{reports: reports, profileListStatus: http.StatusInternalServerError}
		out := callExplain(t, f, objects, explainArgs("prod", "web", nil))
		require.Contains(t, out.Hardening.Note, "could not be listed")
		require.Len(t, out.Warnings, 1)
		require.Contains(t, out.Warnings[0], "listing container profiles")
	})
}

func TestExplainWorkloadRiskRejectsBadArguments(t *testing.T) {
	f := &explainFixture{}
	for _, args := range []map[string]any{
		{},
		{"namespace": "prod", "kind": "Deployment"},
		{"namespace": "prod", "name": "web"},
		{"kind": "Deployment", "name": "web"},
		explainArgs("prod", "web", map[string]any{"limit": 0}),
		explainArgs("prod", "web", map[string]any{"limit": explainMaxLimit + 1}),
		explainArgs("prod", "web", map[string]any{"offset": -1}),
		explainArgs("prod", "web", map[string]any{"offset": 1.5}),
		explainArgs("prod", "web", map[string]any{"min_severity": "urgent"}),
		explainArgs("prod", "web", map[string]any{"rank_among": "fleet"}),
		explainArgs("prod", "web", map[string]any{"exposure": "everywhere"}),
		explainArgs("prod", "web", map[string]any{"loaded_only": "yes"}),
		explainArgs("prod", "web", map[string]any{"fixable_only": 1}),
	} {
		result := callExplainRaw(t, f, nil, args)
		require.True(t, result.IsError, args)
		require.Equal(t, ErrCodeInvalidArgument, toolErrorOf(t, result).Code, args)
	}
	// Arguments in another JSON shape are an error that says so, not a call
	// without them.
	result := callExplainRaw(t, f, nil, []any{explainArgs("prod", "web", nil)})
	require.True(t, result.IsError)
	require.Equal(t, ErrCodeInvalidArgument, toolErrorOf(t, result).Code)
	require.Contains(t, toolResultText(t, result), "arguments must be a JSON object")
}

// normalizedImage renames only the registry, as node-agent's imageTag names
// Docker Hub, and keeps the repository, tag and digest as written.
func TestNormalizedImage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]string{
		"nginx":                               "docker.io/library/nginx:latest",
		"nginx:1.27":                          "docker.io/library/nginx:1.27",
		"index.docker.io/acme/app:v1":         "docker.io/acme/app:v1",
		"docker.io/acme/index.docker.io-app":  "docker.io/acme/index.docker.io-app:latest",
		"ghcr.io/acme/index.docker.io-app:v1": "ghcr.io/acme/index.docker.io-app:v1",
		"ghcr.io/acme/docker.io-app:v1":       "ghcr.io/acme/docker.io-app:v1",
		"registry.local:5000/team/app:v1":     "registry.local:5000/team/app:v1",
		"nginx@" + digest:                     "docker.io/library/nginx@" + digest,
		"not a reference":                     "not a reference",
	} {
		require.Equal(t, want, normalizedImage(in), in)
	}
}
