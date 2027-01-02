package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"testing"

	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	storagefake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

type wtffItem struct {
	Rank     int `json:"rank"`
	Score    int `json:"score"`
	Workload struct {
		Namespace string `json:"namespace"`
		Kind      string `json:"kind"`
		Name      string `json:"name"`
	} `json:"workload"`
	Exposure    prioritize.Signal `json:"exposure"`
	BlastRadius prioritize.Signal `json:"blast_radius"`
	Findings    prioritize.Counts `json:"findings"`
	TopFindings []struct {
		ID           string `json:"id"`
		Package      string `json:"package"`
		PackageType  string `json:"package_type"`
		PURL         string `json:"purl"`
		Loaded       string `json:"loaded"`
		LoadedReason string `json:"loaded_reason"`
		Fixable      bool   `json:"fixable"`
		FixedIn      string `json:"fixed_in"`
		Score        int    `json:"score"`
	} `json:"top_findings"`
}

type wtffOutput struct {
	Incomplete bool `json:"incomplete"`
	// ExposureIncomplete and ControlsPendingScan are what
	// prioritize --format sarif refuses on.
	ExposureIncomplete  bool           `json:"exposure_incomplete"`
	ControlsPendingScan int            `json:"controls_pending_scan"`
	Total               int            `json:"total"`
	Returned            int            `json:"returned"`
	Truncated           bool           `json:"truncated"`
	NarrowWith          map[string]any `json:"narrow_with"`
	Items               []wtffItem     `json:"items"`
	Warnings            []string       `json:"warnings"`
}

// wtffMatch is one grype match on package pkg, with a fix when fixedIn is set.
func wtffMatch(id, severity, pkg, fixedIn string) storagev1.Match {
	m := storagev1.Match{
		Vulnerability: storagev1.Vulnerability{VulnerabilityMetadata: storagev1.VulnerabilityMetadata{ID: id, Severity: severity}},
		Artifact:      storagev1.GrypePackage{Name: pkg, Version: "1.0"},
	}
	if fixedIn != "" {
		m.Vulnerability.Fix = storagev1.Fix{State: "fixed", Versions: []string{fixedIn}}
	}
	return m
}

// workloadReport is the per-container report kubevuln writes for a
// workload; filtered marks a relevancy (loaded-only) report. Completion
// "complete" is a report made from the container's finished profile: watched
// from its start, and status completed when the report was made.
func workloadReport(ns, name, imageID string, filtered bool, completion string, matches ...storagev1.Match) *storagev1.VulnerabilityManifest {
	m := vulnerabilityManifest("kubescape", "deployment-"+name+"-app", "wlid://cluster-test/namespace-"+ns+"/deployment-"+name, matches...)
	m.Annotations[manifestImageIDAnnotation] = imageID
	m.Annotations[manifestContainerAnnotation] = "app"
	if completion != "" {
		m.Annotations[manifestCompletionAnnot] = completion
		if completion == manifestCompletionComplete {
			m.Annotations[manifestProfileStatusAnnot] = profileStatusCompleted
		}
	}
	m.Labels = map[string]string{manifestContextLabel: "non-filtered"}
	if filtered {
		m.Labels[manifestContextLabel] = manifestContextFiltered
	}
	return m
}

// imageReport is the full per-image report: every vulnerability, no WLID.
func imageReport(imageID string, matches ...storagev1.Match) *storagev1.VulnerabilityManifest {
	m := vulnerabilityManifest("kubescape", "image-"+imageID, "", matches...)
	m.Annotations[manifestImageIDAnnotation] = imageID
	m.Labels = map[string]string{manifestContextLabel: "non-filtered"}
	return m
}

func callWhatToFixFirst(t *testing.T, reports []*storagev1.VulnerabilityManifest, objects []runtime.Object, args map[string]any, setup ...func(*dynamicfake.FakeDynamicClient)) wtffOutput {
	t.Helper()
	result := callWhatToFixFirstRaw(t, reports, objects, args, setup...)
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

func callWhatToFixFirstRaw(t *testing.T, reports []*storagev1.VulnerabilityManifest, objects []runtime.Object, args map[string]any, setup ...func(*dynamicfake.FakeDynamicClient)) *mcp.CallToolResult {
	t.Helper()
	return callWhatToFixFirstWithSummaries(t, reports, &storagev1.VulnerabilityManifestSummaryList{}, objects, args, setup...)
}

// callWhatToFixFirstWithSummaries also serves the given summaries; a nil list
// makes listing them fail.
func callWhatToFixFirstWithSummaries(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, objects []runtime.Object, args map[string]any, setup ...func(*dynamicfake.FakeDynamicClient)) *mcp.CallToolResult {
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
	}, objects...)
	for _, f := range setup {
		f(ksServer.k8sClient.DynamicClient.(*dynamicfake.FakeDynamicClient))
	}
	createWhatToFixFirstTool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "what_to_fix_first", args))
}

// The loaded signal pairs a workload's filtered report with its image's full
// report: in the filtered report = yes; only in the full report = no when the
// filtered report was made from the container's completed profile, unknown
// otherwise. Completion "complete" alone is not enough: node-agent sets it as
// soon as it starts watching, and kubevuln makes reports from learning
// ("ready") profiles too.
func TestWhatToFixFirstLoadedComesFromPairingReports(t *testing.T) {
	full := imageReport("sha-web",
		wtffMatch("CVE-loaded", "Critical", "openssl", "3.0.1"),
		wtffMatch("CVE-not-loaded", "Critical", "curl", ""))
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		notLoaded   string
	}{
		{"made from the completed profile", map[string]string{manifestCompletionAnnot: "complete", manifestProfileStatusAnnot: "completed"}, "no"},
		{"made while the profile was learning", map[string]string{manifestCompletionAnnot: "complete", manifestProfileStatusAnnot: "ready"}, "unknown"},
		{"profile status not recorded", map[string]string{manifestCompletionAnnot: "complete"}, "unknown"},
		{"completed, not watched from the start", map[string]string{manifestCompletionAnnot: "partial", manifestProfileStatusAnnot: "completed"}, "unknown"},
		{"no annotations", nil, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filtered := workloadReport("prod", "web", "sha-web", true, "", wtffMatch("CVE-loaded", "Critical", "openssl", "3.0.1"))
			maps.Copy(filtered.Annotations, tc.annotations)
			out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
				[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{"top_findings": 5})
			require.Len(t, out.Items, 1)
			item := out.Items[0]
			require.Equal(t, "web", item.Workload.Name)
			require.Equal(t, prioritize.Counts{Total: 2, CriticalHigh: 2, Loaded: 1, LoadedFixable: 1}, item.Findings)
			loaded := map[string]string{}
			reasons := map[string]string{}
			for _, f := range item.TopFindings {
				loaded[f.ID] = f.Loaded
				reasons[f.ID] = f.LoadedReason
			}
			require.Equal(t, map[string]string{"CVE-loaded": "yes", "CVE-not-loaded": tc.notLoaded}, loaded)
			require.Empty(t, reasons["CVE-loaded"], "a known value needs no reason")
			if tc.notLoaded == "unknown" {
				require.Equal(t, loadedReasonProfiling, reasons["CVE-not-loaded"])
			} else {
				require.Empty(t, reasons["CVE-not-loaded"])
			}
			require.Equal(t, "CVE-loaded", item.TopFindings[0].ID, "a loaded, fixable finding ranks first")
			require.Equal(t, "3.0.1", item.TopFindings[0].FixedIn)
		})
	}
}

// Without the full image report only the loaded part is known: it is ranked,
// and the answer says what is missing.
func TestWhatToFixFirstWarnsWhenTheFullReportIsMissing(t *testing.T) {
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-loaded", "High", "openssl", ""))
	out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered},
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Len(t, out.Items, 1)
	require.Equal(t, 1, out.Items[0].Findings.Loaded)
	require.Len(t, out.Warnings, 1)
	require.Contains(t, out.Warnings[0], "full image report is missing for 1 container(s)")
	require.Contains(t, out.Warnings[0], "prod/web/app")
	require.True(t, out.Incomplete)
}

// A workload report without relevancy (not filtered) says nothing about
// what is loaded.
func TestWhatToFixFirstUnfilteredReportGivesUnknownLoaded(t *testing.T) {
	report := workloadReport("prod", "web", "sha-web", false, "complete", wtffMatch("CVE-1", "Critical", "openssl", ""))
	out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report},
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Len(t, out.Items, 1)
	require.Equal(t, "unknown", out.Items[0].TopFindings[0].Loaded)
	require.Equal(t, loadedReasonRelevancyOff, out.Items[0].TopFindings[0].LoadedReason)
	require.Empty(t, out.Warnings)
}

// An externally reachable workload outranks an isolated one with the same
// vulnerability, and the answer names the path.
func TestWhatToFixFirstExposureChangesTheOrder(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "internal", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
		workloadReport("prod", "public", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "internal", map[string]any{"app": "internal"}),
		unstructuredDeployment("prod", "public", map[string]any{"app": "public"}),
		unstructuredServiceWithSelector("prod", "public-lb", "LoadBalancer", map[string]any{"app": "public"}),
	}
	out := callWhatToFixFirst(t, reports, objects, map[string]any{})
	require.Len(t, out.Items, 2)
	require.Equal(t, "public", out.Items[0].Workload.Name)
	require.Equal(t, "external", out.Items[0].Exposure.Value)
	require.Equal(t, []string{"LoadBalancer prod/public-lb"}, out.Items[0].Exposure.Via)
	require.Equal(t, "internal", out.Items[1].Workload.Name)
	require.NotEqual(t, "external", out.Items[1].Exposure.Value)
	require.Greater(t, out.Items[0].Score, out.Items[1].Score)
}

// namespace and min_severity narrow the answer; limit cuts it and says how
// to narrow it instead.
func TestWhatToFixFirstScopeAndLimit(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "a", "sha-a", false, "", wtffMatch("CVE-a", "Critical", "p", "")),
		workloadReport("prod", "b", "sha-b", false, "", wtffMatch("CVE-b", "High", "p", "")),
		workloadReport("dev", "c", "sha-c", false, "", wtffMatch("CVE-c", "Medium", "p", "")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "a", map[string]any{"app": "a"}),
		unstructuredDeployment("prod", "b", map[string]any{"app": "b"}),
		unstructuredDeployment("dev", "c", map[string]any{"app": "c"}),
	}

	out := callWhatToFixFirst(t, reports, objects, map[string]any{"min_severity": "Medium", "limit": 1})
	require.Equal(t, 3, out.Total)
	require.Equal(t, 1, out.Returned)
	require.True(t, out.Truncated)
	require.False(t, out.Incomplete)
	require.Equal(t, "a", out.Items[0].Workload.Name)
	require.Equal(t, map[string]any{"namespace": map[string]any{"prod": float64(2), "dev": float64(1)}}, out.NarrowWith)

	out = callWhatToFixFirst(t, reports, objects, map[string]any{})
	require.Equal(t, 2, out.Total, "default min_severity is High")

	out = callWhatToFixFirst(t, reports, objects, map[string]any{"namespace": "dev", "min_severity": "Low"})
	require.Equal(t, 1, out.Total)
	require.False(t, out.Truncated)
	require.Nil(t, out.NarrowWith)
	require.Equal(t, "c", out.Items[0].Workload.Name)

	out = callWhatToFixFirst(t, reports, objects, map[string]any{"namespace": "nowhere"})
	require.Equal(t, 0, out.Total)
	require.Empty(t, out.Items)

	out = callWhatToFixFirst(t, reports, objects, map[string]any{"min_severity": "Medium", "top_findings": 0})
	require.Len(t, out.Items, 3)
	for _, it := range out.Items {
		require.Empty(t, it.TopFindings)
		require.Equal(t, 1, it.Findings.Total, "counts cover every finding even when none are listed")
	}
}

func TestWhatToFixFirstRejectsArgumentsOutOfRange(t *testing.T) {
	for _, args := range []map[string]any{
		{"limit": 0},
		{"limit": whatToFixFirstMaxLimit + 1},
		{"limit": 2.5},
		{"top_findings": -1},
		{"top_findings": whatToFixFirstMaxTopFindings + 1},
		{"min_severity": "urgent"},
		{"namespace": 3},
	} {
		result := callWhatToFixFirstRaw(t, nil, nil, args)
		require.True(t, result.IsError, args)
		require.Equal(t, ErrCodeInvalidArgument, toolErrorOf(t, result).Code, args)
	}
	for _, args := range []map[string]any{
		{"limit": 1}, {"limit": whatToFixFirstMaxLimit}, {"top_findings": 0}, {"top_findings": whatToFixFirstMaxTopFindings}, {"min_severity": "negligible"},
	} {
		result := callWhatToFixFirstRaw(t, nil, nil, args)
		require.False(t, result.IsError, args)
	}
}

func TestWhatToFixFirstEmptyInventory(t *testing.T) {
	out := callWhatToFixFirst(t, nil, nil, map[string]any{})
	require.Equal(t, 0, out.Total)
	require.False(t, out.Truncated)
	require.Empty(t, out.Items)
	require.Empty(t, out.Warnings)
}

// When a source of external exposure cannot be read, a workload with no path
// found is "unknown", never "isolated" or "open"; a path that was found still
// counts.
func TestWhatToFixFirstUnreadableExposureSourceGivesUnknown(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "internal", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
		workloadReport("prod", "public", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "internal", map[string]any{"app": "internal"}),
		unstructuredDeployment("prod", "public", map[string]any{"app": "public"}),
		unstructuredServiceWithSelector("prod", "public-lb", "LoadBalancer", map[string]any{"app": "public"}),
	}
	t.Run("services", func(t *testing.T) {
		out := callWhatToFixFirst(t, reports, objects, map[string]any{}, func(d *dynamicfake.FakeDynamicClient) {
			d.PrependReactor("list", serviceGVR.Resource, forbidden(serviceGVR))
		})
		require.False(t, out.Incomplete)
		require.True(t, out.ExposureIncomplete)
		require.Len(t, out.Items, 2)
		for _, it := range out.Items {
			require.Equal(t, "unknown", it.Exposure.Value, it.Workload.Name)
		}
		require.Contains(t, out.Warnings[0], "external exposure could not be determined")
	})
	t.Run("ingresses", func(t *testing.T) {
		out := callWhatToFixFirst(t, reports, objects, map[string]any{}, func(d *dynamicfake.FakeDynamicClient) {
			d.PrependReactor("list", ingressGVR.Resource, forbidden(ingressGVR))
		})
		require.True(t, out.ExposureIncomplete)
		require.Len(t, out.Items, 2)
		require.Equal(t, "public", out.Items[0].Workload.Name)
		require.Equal(t, "external", out.Items[0].Exposure.Value)
		require.Equal(t, "unknown", out.Items[1].Exposure.Value)
	})
	t.Run("every source listed", func(t *testing.T) {
		out := callWhatToFixFirst(t, reports, objects, map[string]any{})
		require.False(t, out.ExposureIncomplete)
		require.Contains(t, []string{out.Items[0].Exposure.Value, out.Items[1].Exposure.Value}, "external")
	})
}

// The same CVE in two versions of a package: only the version in the
// filtered report is loaded.
func TestWhatToFixFirstLoadedMatchesThePackageVersion(t *testing.T) {
	old := wtffMatch("CVE-go", "Critical", "stdlib", "")
	old.Artifact.Version = "go1.20"
	cur := wtffMatch("CVE-go", "Critical", "stdlib", "")
	cur.Artifact.Version = "go1.22"
	full := imageReport("sha-web", old, cur)
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", cur)
	out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Len(t, out.Items, 1)
	require.Equal(t, 2, out.Items[0].Findings.Total)
	require.Equal(t, 1, out.Items[0].Findings.Loaded)
}

// mavenMatch is a Critical match on the Maven package parser 1.0 in group;
// group "" leaves the PURL out.
func mavenMatch(group string) storagev1.Match {
	m := wtffMatch("CVE-parser", "Critical", "parser", "1.1")
	m.Artifact.Type = "java-archive"
	if group != "" {
		m.Artifact.PURL = "pkg:maven/" + group + "/parser@1.0"
	}
	return m
}

func loadedByPURL(item wtffItem) map[string]string {
	got := map[string]string{}
	for _, f := range item.TopFindings {
		got[f.PURL] = f.Loaded
	}
	return got
}

// Two Maven artifacts share the name, version and CVE but not the group ID.
// Only the one in the filtered report is loaded; both are ranked.
func TestWhatToFixFirstLoadedTellsPackagesApartByPURL(t *testing.T) {
	full := imageReport("sha-web", mavenMatch("org.first"), mavenMatch("org.second"))
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", mavenMatch("org.first"))
	out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{"top_findings": 5})
	require.Len(t, out.Items, 1)
	require.Equal(t, prioritize.Counts{Total: 2, CriticalHigh: 2, Loaded: 1, LoadedFixable: 1}, out.Items[0].Findings)
	require.Equal(t, map[string]string{
		"pkg:maven/org.first/parser@1.0":  "yes",
		"pkg:maven/org.second/parser@1.0": "no",
	}, loadedByPURL(out.Items[0]))
	require.Equal(t, "java-archive", out.Items[0].TopFindings[0].PackageType)
}

// When the PURLs of the two reports cannot be compared, the full report's
// entry is "unknown" with a reason, never "yes" or "no". The filtered
// report's own entry is still "yes".
func TestWhatToFixFirstLoadedIsUnknownWhenPURLsCannotBeMatched(t *testing.T) {
	for _, tc := range []struct{ name, filtered, full string }{
		{"no PURL in the filtered report", "", "org.first"},
		{"no PURL in the image report", "org.first", ""},
		{"PURL written differently", "org.first", "org.first.renamed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := imageReport("sha-web", mavenMatch(tc.full))
			filtered := workloadReport("prod", "web", "sha-web", true, "complete", mavenMatch(tc.filtered))
			out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
				[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{"top_findings": 5})
			require.Len(t, out.Items, 1)
			require.Equal(t, 2, out.Items[0].Findings.Total)
			require.Equal(t, 1, out.Items[0].Findings.Loaded)
			reasons := map[string]string{}
			for _, f := range out.Items[0].TopFindings {
				reasons[f.PURL] = f.LoadedReason
			}
			require.Equal(t, map[string]string{mavenMatch(tc.filtered).Artifact.PURL: "", mavenMatch(tc.full).Artifact.PURL: loadedReasonPURL}, reasons)
			require.Equal(t, map[string]string{mavenMatch(tc.filtered).Artifact.PURL: "yes", mavenMatch(tc.full).Artifact.PURL: "unknown"}, loadedByPURL(out.Items[0]))
		})
	}
}

// A vulnerability only the filtered report holds (its scan used a newer
// database, say) is ranked as loaded instead of being dropped.
func TestWhatToFixFirstRanksVulnerabilitiesOnlyTheFilteredReportHolds(t *testing.T) {
	full := imageReport("sha-web", wtffMatch("CVE-old", "High", "curl", ""))
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-new", "Critical", "openssl", "3.0.1"))
	out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{"top_findings": 5})
	require.Len(t, out.Items, 1)
	require.Equal(t, prioritize.Counts{Total: 2, CriticalHigh: 2, Loaded: 1, LoadedFixable: 1}, out.Items[0].Findings)
	require.Equal(t, "CVE-new", out.Items[0].TopFindings[0].ID)
	require.Equal(t, "yes", out.Items[0].TopFindings[0].Loaded)
	require.Equal(t, "no", out.Items[0].TopFindings[1].Loaded)
}

// A Gateway API route in another namespace points at the workload's Service,
// and ReferenceGrants cannot be listed, so whether the route really exposes
// it is unknown. The workload is then "unknown" with that reason, never
// "open" or "isolated"; a path that is confirmed still makes it "external".
func TestWhatToFixFirstUncheckedReferenceGrantGivesUnknown(t *testing.T) {
	report := workloadReport("prod", "web", "sha-web", false, "", wtffMatch("CVE-1", "Critical", "openssl", ""))
	forbidGrants := func(d *dynamicfake.FakeDynamicClient) {
		_, err := d.Resource(gatewayGVR).Namespace("edge").Create(context.Background(), grantTestGateway(), metav1.CreateOptions{})
		require.NoError(t, err)
		d.PrependReactor("list", "referencegrants", forbidden(referenceGrantGVR))
	}
	base := []runtime.Object{
		unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
		unstructuredServiceWithSelector("prod", "web-svc", "ClusterIP", map[string]any{"app": "web"}),
		crossNamespaceRoute(),
	}

	t.Run("no confirmed path", func(t *testing.T) {
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, base, map[string]any{}, forbidGrants)
		require.Len(t, out.Items, 1)
		require.Equal(t, "unknown", out.Items[0].Exposure.Value)
		require.Contains(t, out.Items[0].Exposure.Reason, "ReferenceGrant")
	})
	t.Run("a confirmed path as well", func(t *testing.T) {
		objects := append(append([]runtime.Object{}, base...), unstructuredServiceWithSelector("prod", "web-np", "NodePort", map[string]any{"app": "web"}))
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, objects, map[string]any{}, forbidGrants)
		require.Len(t, out.Items, 1)
		require.Equal(t, "external", out.Items[0].Exposure.Value)
		require.Equal(t, []string{"NodePort prod/web-np"}, out.Items[0].Exposure.Via)
	})
}

func statefulSetReport(ns, name string, matches ...storagev1.Match) *storagev1.VulnerabilityManifest {
	m := workloadReport(ns, name, "sha-"+name, false, "", matches...)
	m.Name = "statefulset-" + name + "-app"
	m.Annotations[helpers.WlidMetadataKey] = "wlid://cluster-test/namespace-" + ns + "/statefulset-" + name
	return m
}

// A StatefulSet with no live Pods may or may not get the generated
// apps.kubernetes.io/pod-index label. The exposure tool reports the union of
// what both cases reach; ranking must only score what both cases agree on.
func TestWhatToFixFirstStatefulSetPodIndexFallback(t *testing.T) {
	report := statefulSetReport("prod", "kafka", wtffMatch("CVE-1", "Critical", "openssl", ""))
	sts := unstructuredStatefulSet("prod", "kafka", 1, map[string]any{"app": "kafka"})
	indexService := unstructuredServiceWithSelector("prod", "kafka-0-lb", "LoadBalancer", map[string]any{"app": "kafka", appsv1.PodIndexLabel: "0"})
	exposure := func(t *testing.T, objects ...runtime.Object) wtffItem {
		t.Helper()
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, append([]runtime.Object{sts}, objects...), map[string]any{})
		require.Len(t, out.Items, 1)
		return out.Items[0]
	}

	t.Run("a path only the generated label reaches is unknown", func(t *testing.T) {
		item := exposure(t, indexService)
		require.Equal(t, "unknown", item.Exposure.Value)
		require.Empty(t, item.Exposure.Via)
		require.Contains(t, item.Exposure.Reason, "Pod index label")
	})
	t.Run("a path both cases reach stays external", func(t *testing.T) {
		item := exposure(t, indexService, unstructuredServiceWithSelector("prod", "kafka-np", "NodePort", map[string]any{"app": "kafka"}))
		require.Equal(t, "external", item.Exposure.Value)
		require.Equal(t, []string{"NodePort prod/kafka-np"}, item.Exposure.Via)
	})
	t.Run("a path only the template's own index label reaches is unknown", func(t *testing.T) {
		templated := unstructuredStatefulSet("prod", "kafka", 1, map[string]any{"app": "kafka", appsv1.PodIndexLabel: "7"})
		out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{report}, []runtime.Object{templated,
			unstructuredServiceWithSelector("prod", "kafka-7-lb", "LoadBalancer", map[string]any{"app": "kafka", appsv1.PodIndexLabel: "7"})}, map[string]any{})
		require.Len(t, out.Items, 1)
		require.Equal(t, "unknown", out.Items[0].Exposure.Value)
		require.Contains(t, out.Items[0].Exposure.Reason, "Pod template")
	})
	t.Run("a pod-name path is the same in both cases", func(t *testing.T) {
		item := exposure(t, unstructuredServiceWithSelector("prod", "kafka-0-ext", "LoadBalancer", map[string]any{"app": "kafka", appsv1.StatefulSetPodNameLabel: "kafka-0"}))
		require.Equal(t, "external", item.Exposure.Value)
	})

	denyIngress := func(selector map[string]any) runtime.Object {
		return unstructuredNetworkPolicy("prod", "deny", map[string]any{
			"podSelector": map[string]any{"matchLabels": selector},
			"policyTypes": []any{"Ingress"},
		})
	}
	t.Run("ingress that depends on the generated label is unknown", func(t *testing.T) {
		item := exposure(t, denyIngress(map[string]any{"app": "kafka", appsv1.PodIndexLabel: "0"}))
		require.Equal(t, "unknown", item.Exposure.Value)
		require.Contains(t, item.Exposure.Reason, "Pod index label")
	})
	t.Run("ingress both cases agree on is kept", func(t *testing.T) {
		item := exposure(t, denyIngress(map[string]any{"app": "kafka"}))
		require.Equal(t, "isolated", item.Exposure.Value)
	})
}

func TestWhatToFixFirst_NilDynamicClientReturnsError(t *testing.T) {
	ksServer := &KubescapeMcpserver{
		s:         server.NewMCPServer("kubescape-test", "test", server.WithToolCapabilities(false)),
		ksClient:  storagefake.NewClientset().SpdxV1beta1(),
		k8sClient: &k8sinterface.KubernetesApi{},
	}
	createWhatToFixFirstTool(ksServer)

	require.NotPanics(t, func() {
		result := registeredToolResult(t, dispatchRegisteredTool(t, ksServer, "what_to_fix_first", map[string]any{}))
		require.True(t, result.IsError)
		var toolErr ToolError
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &toolErr))
		require.Equal(t, ErrCodeK8sClientError, toolErr.Code)
	})
}

func fullImageIndexFixture(shared bool) []storagev1.VulnerabilityManifest {
	const workloads, matches = 32, 128
	full := []storagev1.Match{mavenMatch("org.full")}
	for i := 1; i < matches; i++ {
		// Distinct package identities exercise reuse of the full package index.
		full = append(full, wtffMatch(fmt.Sprintf("CVE-%d", i), "Critical", fmt.Sprintf("fixture-package-%d", i), ""))
	}
	items := []storagev1.VulnerabilityManifest{*imageReport("image-0", full...)}
	for i := range workloads {
		image := "image-0"
		if !shared && i > 0 {
			image = fmt.Sprintf("image-%d", i)
			items = append(items, *imageReport(image, full...))
		}
		items = append(items, *workloadReport("prod", fmt.Sprintf("app-%d", i), image, true, "complete", mavenMatch("org.filtered")))
	}
	return items
}

func TestFindingsReuseFullImageIndex(t *testing.T) {
	shared, distinct := fullImageIndexFixture(true), fullImageIndexFixture(false)
	findings, notes := findingsFromManifests(shared, nil, "prod", vulnexposure.SeverityHigh)
	want, wantNotes := findingsFromManifests(distinct, nil, "prod", vulnexposure.SeverityHigh)
	require.Equal(t, want, findings)
	require.Equal(t, wantNotes, notes)
	require.Len(t, findings, 32)
	for _, workloadFindings := range findings {
		require.Len(t, workloadFindings, 129)
		require.Equal(t, prioritize.LoadedUnknown, workloadFindings[0].Loaded)
		require.Equal(t, loadedReasonPURL, workloadFindings[0].LoadedReason)
		require.Equal(t, prioritize.LoadedYes, workloadFindings[128].Loaded)
	}
	allocs := func(items []storagev1.VulnerabilityManifest) float64 {
		return testing.AllocsPerRun(5, func() {
			findingsFromManifests(items, nil, "prod", vulnexposure.SeverityHigh)
		})
	}
	sharedAllocs, distinctAllocs := allocs(shared), allocs(distinct)
	t.Logf("workloads=32, full matches=128, shared allocs=%.0f, distinct allocs=%.0f, findings per workload=129", sharedAllocs, distinctAllocs)
	require.Less(t, sharedAllocs, distinctAllocs*0.75)
}

func TestFindingsFullImageIndexConstructionAndClassification(t *testing.T) {
	first, second, unmatched := mavenMatch("org.first"), mavenMatch("org.second"), mavenMatch("org.unmatched")
	unique := wtffMatch("CVE-unique", "Critical", "openssl", "")
	learning := workloadReport("prod", "learning", "shared", true, "complete", second)
	learning.Annotations[manifestProfileStatusAnnot] = "ready"
	shared := []storagev1.VulnerabilityManifest{
		*imageReport("shared", first, second, unique),
		*workloadReport("prod", "completed", "shared", true, "complete", first),
		*learning,
		*workloadReport("prod", "mismatch", "shared", true, "complete", unmatched),
	}

	type classification struct {
		loaded prioritize.Loaded
		reason string
	}
	yes := classification{loaded: prioritize.LoadedYes}
	no := classification{loaded: prioritize.LoadedNo}
	profiling := classification{prioritize.LoadedUnknown, loadedReasonProfiling}
	purl := classification{prioritize.LoadedUnknown, loadedReasonPURL}
	want := map[string]map[string]classification{
		"completed": {first.Artifact.PURL: yes, second.Artifact.PURL: no, unique.Vulnerability.ID: no},
		"learning":  {first.Artifact.PURL: profiling, second.Artifact.PURL: yes, unique.Vulnerability.ID: profiling},
		"mismatch":  {first.Artifact.PURL: purl, second.Artifact.PURL: purl, unique.Vulnerability.ID: no, unmatched.Artifact.PURL: yes},
	}
	check := func(items []storagev1.VulnerabilityManifest) (map[string]map[string]classification, map[string]int) {
		builds := make(map[string]int)
		findings, notes, missingReports := findingsWithFullReportIndexer(items, nil, "prod", vulnexposure.SeverityHigh, func(report *storagev1.VulnerabilityManifest) fullReportIndex {
			builds[report.Name]++
			return indexFullReport(report)
		})
		require.Empty(t, notes)
		require.False(t, missingReports)
		got := make(map[string]map[string]classification, len(findings))
		for workload, values := range findings {
			got[workload.Name] = make(map[string]classification, len(values))
			for _, f := range values {
				key := f.PURL
				if key == "" {
					key = f.ID
				}
				require.NotContains(t, got[workload.Name], key)
				got[workload.Name][key] = classification{f.Loaded, f.LoadedReason}
			}
		}
		return got, builds
	}

	got, builds := check(shared)
	require.Equal(t, want, got)
	require.Equal(t, map[string]int{"image-shared": 1}, builds)
	for _, name := range []string{"completed", "learning", "mismatch"} {
		t.Logf("%s loaded classifications and reasons: %v", name, got[name])
	}

	_, distinctBuilds := check(fullImageIndexFixture(false))
	require.Len(t, distinctBuilds, 32)
	for i := range 32 {
		require.Equal(t, 1, distinctBuilds[fmt.Sprintf("image-image-%d", i)])
	}

	again, freshBuilds := check(shared)
	require.Equal(t, want, again)
	require.Equal(t, builds, freshBuilds)
	t.Logf("shared builds=%d, distinct reports built once=%d, fresh shared builds=%d", builds["image-shared"], len(distinctBuilds), freshBuilds["image-shared"])
}

func BenchmarkFindingsSharedFullImage(b *testing.B) {
	items := fullImageIndexFixture(true)
	b.ReportAllocs()
	for b.Loop() {
		findingsFromManifests(items, nil, "prod", vulnexposure.SeverityHigh)
	}
}

func TestWhatToFixFirstLoadedAcrossReportVersions(t *testing.T) {
	for _, tc := range []struct{ name, scanner, db, absent string }{
		{"aligned", "v1", "db1", "no"},
		{"scanner changed", "v2", "db1", "unknown"},
		{"database changed", "v1", "db2", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			known := wtffMatch("CVE-known", "High", "example-package", "")
			known.Artifact.PURL = "pkg:deb/example-package"
			added := known
			added.Vulnerability.ID = "CVE-added"
			unrelated := wtffMatch("CVE-unrelated", "High", "other-package", "")
			full := imageReport("sha-web", known, added, unrelated)
			filtered := workloadReport("prod", "web", "sha-web", true, "complete", known)
			filtered.Spec.Metadata.Tool.Version, filtered.Spec.Metadata.Tool.DatabaseVersion = "v1", "db1"
			full.Spec.Metadata.Tool.Version, full.Spec.Metadata.Tool.DatabaseVersion = tc.scanner, tc.db
			out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
				[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{"top_findings": 5})
			require.Len(t, out.Items, 1)
			got := map[string]string{}
			for _, f := range out.Items[0].TopFindings {
				got[f.ID] = f.Loaded
			}
			t.Logf("loaded: known=%s added=%s unrelated=%s", got["CVE-known"], got["CVE-added"], got["CVE-unrelated"])
			require.Equal(t, map[string]string{"CVE-known": "yes", "CVE-added": "yes", "CVE-unrelated": tc.absent}, got)
		})
	}
}

func TestWhatToFixFirstLoadedWithoutPURLPreservesOnlyDirectEvidence(t *testing.T) {
	for _, overlap := range []bool{true, false} {
		t.Run(fmt.Sprintf("filtered_finding_in_full=%t", overlap), func(t *testing.T) {
			known := mavenMatch("")
			other := known
			other.Vulnerability.ID = "CVE-other-parser"
			matches := []storagev1.Match{other}
			if overlap {
				matches = append(matches, known)
			}
			full := imageReport("sha-web", matches...)
			filtered := workloadReport("prod", "web", "sha-web", true, "complete", known)
			out := callWhatToFixFirst(t, []*storagev1.VulnerabilityManifest{filtered, full},
				[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{"top_findings": 5})
			require.Len(t, out.Items, 1)
			got, reasons := map[string]string{}, map[string]string{}
			for _, f := range out.Items[0].TopFindings {
				got[f.ID] = f.Loaded
				reasons[f.ID] = f.LoadedReason
			}
			t.Logf("loaded: filtered=%s full_only=%s total=%d loaded_count=%d", got[known.Vulnerability.ID], got[other.Vulnerability.ID], out.Items[0].Findings.Total, out.Items[0].Findings.Loaded)
			require.Equal(t, map[string]string{known.Vulnerability.ID: "yes", other.Vulnerability.ID: "unknown"}, got)
			require.Equal(t, map[string]string{known.Vulnerability.ID: "", other.Vulnerability.ID: loadedReasonPURL}, reasons)
			require.Equal(t, 2, out.Items[0].Findings.Total)
			require.Equal(t, 1, out.Items[0].Findings.Loaded)
		})
	}
}
