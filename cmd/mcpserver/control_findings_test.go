package mcpserver

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	vulnerabilityManifestsPath = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifests"
	manifestSummariesPath      = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/vulnerabilitymanifestsummaries"
	configSummariesResource    = "workloadconfigurationscansummaries"
)

// configSummary is the WorkloadConfigurationScanSummary the operator stores
// for a workload: its WLID, kind label and per-control status and severity.
func configSummary(ns, kind, name, wlid string, controls map[string]storagev1.ScannedControlSummary) storagev1.WorkloadConfigurationScanSummary {
	return storagev1.WorkloadConfigurationScanSummary{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        "apps-v1-" + strings.ToLower(kind) + "-" + ns + "-" + name,
			Labels:      map[string]string{helpers.RelatedKindMetadataKey: kind, helpers.RelatedNameMetadataKey: name, helpers.RelatedNamespaceMetadataKey: ns},
			Annotations: map[string]string{helpers.WlidMetadataKey: wlid},
		},
		Spec: storagev1.WorkloadConfigurationScanSummarySpec{Controls: controls},
	}
}

// excepted is a control that a posture exception covers in every framework
// it was scanned with: the scanner stores it as passed with subStatus
// w/exceptions (httphandler/storage/apiserver_test.go,
// TestGetControlsMapFrameworkScoped "single").
func excepted(id, severity string) storagev1.ScannedControlSummary {
	c := control(id, "passed", severity)
	c.Status.SubStatus = "w/exceptions"
	return c
}

// partlyExcepted is a control an exception covers in one framework while
// another still fails it: failed with subStatus w/exceptions (the same test,
// "dual").
func partlyExcepted(id, severity string) storagev1.ScannedControlSummary {
	c := control(id, "failed", severity)
	c.Status.SubStatus = "w/exceptions"
	return c
}

func control(id, status, severity string) storagev1.ScannedControlSummary {
	return storagev1.ScannedControlSummary{ControlID: id, Status: storagev1.ScannedControlStatus{Status: status}, Severity: storagev1.ControlSeverity{Severity: severity}}
}

func TestControlFindingsFromSummaries(t *testing.T) {
	items := []storagev1.WorkloadConfigurationScanSummary{
		configSummary("prod", "Deployment", "api", "wlid://cluster-test/namespace-prod/deployment-api", map[string]storagev1.ScannedControlSummary{
			"C-0016": control("C-0016", "failed", "High"),
			"C-0017": control("C-0017", "passed", "Critical"), // passed: not a finding
			"C-0002": control("C-0002", "failed", "Low"),      // below min_severity
			"C-0099": control("C-0099", "failed", ""),         // no known severity
			"C-0057": control("", "failed", "critical"),       // ID from the map key, severity case ignored
			"C-0270": control("C-0270", "skipped", "High"),    // skipped: not a finding
			"C-0034": control("C-0034", "FAILED", "Medium"),   // below min_severity, status case ignored
			"C-0046": control("C-0046", "Failed", "High"),     // status case ignored
			"C-0055": excepted("C-0055", "High"),              // a posture exception covers it: accepted
			"C-0056": excepted("C-0056", "Low"),               // accepted, but below min_severity
			"C-0058": control("C-0058", "excluded", "High"),   // deprecated status for an exception: accepted
			"C-0059": partlyExcepted("C-0059", "High"),        // another framework still fails it: ranked
			"C-0060": func() storagev1.ScannedControlSummary { // subStatus case ignored
				c := excepted("C-0060", "High")
				c.Status.SubStatus = "W/Exceptions"
				return c
			}(),
		}),
		// An RBAC summary carries its binding's WLID and the subject's kind.
		configSummary("kubescape", "ServiceAccount", "default", "wlid://cluster-test/namespace-prod/rolebinding-admin", map[string]storagev1.ScannedControlSummary{
			"C-0015": control("C-0015", "failed", "High"),
		}),
		// A WLID whose kind is not a workload.
		configSummary("prod", "ConfigMap", "cfg", "wlid://cluster-test/namespace-prod/configmap-cfg", map[string]storagev1.ScannedControlSummary{
			"C-0012": control("C-0012", "failed", "High"),
		}),
		// No WLID at all.
		configSummary("prod", "Deployment", "nowlid", "", map[string]storagev1.ScannedControlSummary{
			"C-0016": control("C-0016", "failed", "High"),
		}),
		// Another namespace.
		configSummary("dev", "Deployment", "web", "wlid://cluster-test/namespace-dev/deployment-web", map[string]storagev1.ScannedControlSummary{
			"C-0016": control("C-0016", "failed", "High"),
		}),
	}

	ev := controlFindingsFromSummaries(items, "prod", vulnexposure.SeverityHigh)
	got := ev.findings
	api := vulnexposure.Workload{Namespace: "prod", Kind: "Deployment", Name: "api"}
	require.Equal(t, map[vulnexposure.Workload]int{api: 3}, ev.accepted, "C-0055, C-0058 and C-0060 are accepted at min_severity High")
	require.Equal(t, map[vulnexposure.Workload]bool{api: true}, ev.known, "only prod/api is a workload in scope")
	require.Len(t, got, 1, "only prod/api is a workload in scope with findings")
	ids := map[string]prioritize.Finding{}
	for _, f := range got[api] {
		ids[f.ID] = f
	}
	require.Len(t, ids, 4, "%v", got[api])
	for _, id := range []string{"C-0016", "C-0057", "C-0046", "C-0059"} {
		f, ok := ids[id]
		require.True(t, ok, id)
		require.Equal(t, prioritize.FindingKindControl, f.Kind)
		require.Equal(t, prioritize.LoadedYes, f.Loaded)
		require.True(t, f.Fixable)
		require.Empty(t, f.Package)
	}
	require.Equal(t, "Critical", ids["C-0057"].Severity)

	all := controlFindingsFromSummaries(items, "", vulnexposure.SeverityLow)
	require.Equal(t, 4, all.totalAccepted())
	require.Len(t, all.findings, 2, "prod/api and dev/web")
	require.Len(t, all.findings[api], 6, "Low and Medium are in at min_severity Low")
}

// controlsFixture serves vulnerability reports, empty
// VulnerabilityManifestSummaries and the given configuration scan summaries;
// a nil list of summaries makes listing them fail. It counts the requests for
// configuration summaries and records their paths.
type controlsFixture struct {
	reports  []*storagev1.VulnerabilityManifest
	configs  []storagev1.WorkloadConfigurationScanSummary
	fail     bool
	requests atomic.Int32
	paths    []string
}

func (f *controlsFixture) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == vulnerabilityManifestsPath:
		page := &storagev1.VulnerabilityManifestList{}
		for _, m := range f.reports {
			page.Items = append(page.Items, *m)
		}
		writeExposureManifestPage(w, page)
	case r.URL.Path == manifestSummariesPath:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&storagev1.VulnerabilityManifestSummaryList{TypeMeta: metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "VulnerabilityManifestSummaryList"}})
	case strings.HasSuffix(r.URL.Path, "/"+configSummariesResource):
		f.requests.Add(1)
		f.paths = append(f.paths, r.URL.Path)
		// A plain list of summaries returns their metadata only, without
		// the controls.
		if r.URL.Query().Get("resourceVersion") != softwarecomposition.ResourceVersionFullSpec {
			http.Error(w, "expected resourceVersion=fullSpec", http.StatusBadRequest)
			return
		}
		if f.fail {
			http.Error(w, "storage unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&storagev1.WorkloadConfigurationScanSummaryList{
			TypeMeta: metav1.TypeMeta{APIVersion: "spdx.softwarecomposition.kubescape.io/v1beta1", Kind: "WorkloadConfigurationScanSummaryList"},
			Items:    f.configs,
		})
	default:
		http.Error(w, "unexpected request "+r.URL.Path, http.StatusBadRequest)
	}
}

func (f *controlsFixture) call(t *testing.T, tool string, objects []runtime.Object, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	ksServer := newHTTPStorageServer(t, f.serve, objects...)
	createWhatToFixFirstTool(ksServer)
	createExplainWorkloadRiskTool(ksServer)
	return registeredToolResult(t, dispatchRegisteredTool(t, ksServer, tool, args))
}

func newControlsFixture() (*controlsFixture, []runtime.Object) {
	f := &controlsFixture{
		reports: []*storagev1.VulnerabilityManifest{
			workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "High", "openssl", "")),
		},
		configs: []storagev1.WorkloadConfigurationScanSummary{
			configSummary("prod", "Deployment", "api", "wlid://cluster-test/namespace-prod/deployment-api", map[string]storagev1.ScannedControlSummary{
				"C-0016": control("C-0016", "failed", "High"),
				"C-0017": control("C-0017", "passed", "High"),
				"C-0055": excepted("C-0055", "Critical"),
			}),
		},
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
		unstructuredDeployment("prod", "api", map[string]any{"app": "api"}),
	}
	return f, objects
}

// Without include_controls the answer is what it was before: configuration
// summaries are not even read.
func TestWhatToFixFirstWithoutIncludeControlsIgnoresControls(t *testing.T) {
	f, objects := newControlsFixture()
	result := f.call(t, "what_to_fix_first", objects, map[string]any{})
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Len(t, out.Items, 1)
	require.Equal(t, "web", out.Items[0].Workload.Name)
	require.Zero(t, f.requests.Load())
	require.NotContains(t, toolResultText(t, result), "include_controls")
	require.NotContains(t, toolResultText(t, result), `"controls"`)
	require.NotContains(t, toolResultText(t, result), "accepted_controls")
}

// A failing control is a finding: severity points, loaded yes, fixable, and
// the workload's own exposure and blast radius. It outranks a vulnerability
// of the same severity whose package may not be loaded and has no fix.
func TestWhatToFixFirstIncludeControlsRanksFailingControls(t *testing.T) {
	f, objects := newControlsFixture()
	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
	require.False(t, result.IsError, toolResultText(t, result))
	var out struct {
		wtffOutput
		Scope            map[string]any `json:"scope"`
		AcceptedControls *int           `json:"accepted_controls"`
		Items            []struct {
			wtffItem
			TopFindings []prioritize.ScoredFinding `json:"top_findings"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Equal(t, true, out.Scope["include_controls"])
	require.NotNil(t, out.AcceptedControls)
	require.Equal(t, 1, *out.AcceptedControls, "C-0055 is covered by an exception: counted, not ranked")
	require.Equal(t, int32(1), f.requests.Load())
	require.Equal(t, []string{"/apis/spdx.softwarecomposition.kubescape.io/v1beta1/" + configSummariesResource}, f.paths)
	require.Len(t, out.Items, 2)

	api, web := out.Items[0], out.Items[1]
	require.Equal(t, "api", api.Workload.Name)
	require.Equal(t, "web", web.Workload.Name)
	require.Greater(t, api.Score, web.Score)
	require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1, Controls: 1}, api.Findings)
	require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1}, web.Findings)
	require.Len(t, api.TopFindings, 1)
	c := api.TopFindings[0]
	require.Equal(t, "C-0016", c.ID)
	require.Equal(t, prioritize.FindingKindControl, c.Kind)
	require.Equal(t, prioritize.LoadedYes, c.Loaded)
	require.True(t, c.Fixable)
	points := prioritize.ScorePoints(c.Finding, prioritize.Exposure(api.Exposure.Value), prioritize.BlastRadius(api.BlastRadius.Value), prioritize.DefaultWeights())
	require.Equal(t, points.Total, c.Score)
	require.Equal(t, 30, points.Severity)
	require.Equal(t, 30, points.Loaded)
	require.Equal(t, 10, points.Fixable)
}

// A workload with both kinds of finding keeps both, and its counts say how
// many are controls; loaded counts only vulnerabilities.
func TestWhatToFixFirstIncludeControlsMergesWithVulnerabilities(t *testing.T) {
	f, objects := newControlsFixture()
	f.configs = append(f.configs, configSummary("prod", "Deployment", "web", "wlid://cluster-test/namespace-prod/deployment-web", map[string]storagev1.ScannedControlSummary{
		"C-0046": control("C-0046", "failed", "Critical"),
	}))
	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true, "namespace": "prod"})
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Equal(t, []string{"/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/prod/" + configSummariesResource}, f.paths, "a namespaced question lists only that namespace's summaries")
	var web *wtffItem
	for i := range out.Items {
		if out.Items[i].Workload.Name == "web" {
			web = &out.Items[i]
		}
	}
	require.NotNil(t, web)
	require.Equal(t, prioritize.Counts{Total: 2, CriticalHigh: 2, Controls: 1}, web.Findings)
	require.Equal(t, "C-0046", web.TopFindings[0].ID)
	require.Equal(t, "CVE-1", web.TopFindings[1].ID)
}

// The finding filters keep controls (loaded, fixable), and min_severity
// applies to their severity.
func TestWhatToFixFirstIncludeControlsWithFilters(t *testing.T) {
	f, objects := newControlsFixture()
	f.configs[0].Spec.Controls["C-0002"] = control("C-0002", "failed", "Low")
	var out wtffOutput
	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true, "loaded_only": true, "fixable_only": true})
	require.False(t, result.IsError, toolResultText(t, result))
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Len(t, out.Items, 1, "web's vulnerability has no fix")
	require.Equal(t, "api", out.Items[0].Workload.Name)
	require.Equal(t, 1, out.Items[0].Findings.Total, "C-0002 is below the default min_severity High")

	result = f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true, "min_severity": "Low"})
	require.False(t, result.IsError, toolResultText(t, result))
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Equal(t, 2, out.Items[0].Findings.Total)
}

// Configuration summaries that cannot be read leave the vulnerability ranking
// as it is, with a warning that says controls are missing.
func TestWhatToFixFirstIncludeControlsSummariesUnreadable(t *testing.T) {
	f, objects := newControlsFixture()
	f.fail = true
	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Len(t, out.Items, 1)
	require.Equal(t, "web", out.Items[0].Workload.Name)
	require.NotEmpty(t, out.Warnings)
	require.Contains(t, strings.Join(out.Warnings, "\n"), "failing controls are not ranked")
}

func TestWhatToFixFirstIncludeControlsMustBeBoolean(t *testing.T) {
	f, objects := newControlsFixture()
	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": "yes"})
	require.True(t, result.IsError)
	require.Contains(t, toolResultText(t, result), "include_controls")
	require.Zero(t, f.requests.Load())
}

// explain_workload_risk finds a workload that has only failing controls when
// include_controls is set, and names the finding's kind in the breakdown.
func TestExplainWorkloadRiskIncludeControlsControlOnlyWorkload(t *testing.T) {
	f, objects := newControlsFixture()
	result := f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "deployment", "name": "api"})
	require.True(t, result.IsError, "without include_controls, api has no vulnerability report")
	require.Contains(t, toolResultText(t, result), "no stored vulnerability report")

	result = f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "deployment", "name": "api", "include_controls": true})
	require.False(t, result.IsError, toolResultText(t, result))
	var out struct {
		Rank           int `json:"rank"`
		ScoreBreakdown struct {
			Finding map[string]string `json:"finding"`
		} `json:"score_breakdown"`
		Evidence struct {
			Reports []any `json:"vulnerability_reports"`
		} `json:"evidence"`
		Findings struct {
			ByLoaded map[string]int    `json:"by_loaded"`
			Counts   prioritize.Counts `json:"counts"`
		} `json:"findings"`
		Items []prioritize.ScoredFinding `json:"items"`
	}
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Equal(t, 1, out.Rank)
	require.Equal(t, "control", out.ScoreBreakdown.Finding["kind"])
	require.Equal(t, "C-0016", out.ScoreBreakdown.Finding["id"])
	require.NotContains(t, out.ScoreBreakdown.Finding, "package", "a control has no package")
	require.Empty(t, out.Findings.ByLoaded, "by_loaded counts packages, not controls")
	require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1, Controls: 1}, out.Findings.Counts)
	require.NotNil(t, out.Evidence.Reports)
	require.Empty(t, out.Evidence.Reports)
	require.Len(t, out.Items, 1)
}

// A control-only workload that a filter leaves out is still found, with the
// filter's reason, rather than reported as unknown.
func TestExplainWorkloadRiskIncludeControlsFilteredOut(t *testing.T) {
	f, objects := newControlsFixture()
	result := f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": "api", "include_controls": true, "exposure": "external"})
	require.False(t, result.IsError, toolResultText(t, result))
	var out struct {
		Rank             *int   `json:"rank"`
		NotRankedBecause string `json:"not_ranked_because"`
		AcceptedControls *int   `json:"accepted_controls"`
	}
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Nil(t, out.Rank)
	require.Contains(t, out.NotRankedBecause, "exposure filter")
	require.NotNil(t, out.AcceptedControls)
	require.Equal(t, 1, *out.AcceptedControls)
}

// A workload with no failing control at min_severity is found from its
// summary, and the reason says so.
func TestExplainWorkloadRiskIncludeControlsNothingAtSeverity(t *testing.T) {
	f, objects := newControlsFixture()
	result := f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": "api", "include_controls": true, "min_severity": "Critical"})
	require.False(t, result.IsError, toolResultText(t, result))
	require.Contains(t, toolResultText(t, result), `"rank":null`)
	require.Contains(t, toolResultText(t, result), "none of its configuration controls fails at Critical or above")
}

// When configuration summaries cannot be listed, a workload known only
// through them is not reported as unknown: the error names the source.
func TestExplainWorkloadRiskIncludeControlsSummariesUnreadable(t *testing.T) {
	f, objects := newControlsFixture()
	f.fail = true
	result := f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": "api", "include_controls": true})
	require.True(t, result.IsError)
	text := toolResultText(t, result)
	require.NotContains(t, text, ErrCodeResourceNotFound)
	require.Contains(t, text, "WorkloadConfigurationScanSummary objects could not be listed")
	require.Contains(t, text, "storage unavailable")
}

// explain_workload_risk gives the workload's own accepted controls, not the
// scope's.
func TestExplainWorkloadRiskIncludeControlsAcceptedPerWorkload(t *testing.T) {
	f, objects := newControlsFixture()
	f.configs = append(f.configs, configSummary("prod", "Deployment", "web", "wlid://cluster-test/namespace-prod/deployment-web", map[string]storagev1.ScannedControlSummary{
		"C-0046": excepted("C-0046", "High"),
		"C-0047": excepted("C-0047", "High"),
	}))
	accepted := func(name string) int {
		result := f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": name, "include_controls": true})
		require.False(t, result.IsError, toolResultText(t, result))
		var out struct {
			AcceptedControls *int `json:"accepted_controls"`
		}
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
		require.NotNil(t, out.AcceptedControls)
		return *out.AcceptedControls
	}
	require.Equal(t, 1, accepted("api"))
	require.Equal(t, 2, accepted("web"))

	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
	require.Contains(t, toolResultText(t, result), `"accepted_controls":3`, "what_to_fix_first counts the whole scope")
}

// A summary written before the live workload was created describes an
// earlier workload of the same name: its controls are not ranked, and both
// tools say why. A summary written after it is used.
func TestIncludeControlsSummaryOlderThanTheWorkload(t *testing.T) {
	f, objects := newControlsFixture()
	f.configs[0].Annotations[reportCreatedAtAnnotation] = "2026-01-01T00:00:00.5Z"
	api := objects[1].(*unstructured.Unstructured)
	api.SetCreationTimestamp(metav1.NewTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)))

	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Len(t, out.Items, 1)
	require.Equal(t, "web", out.Items[0].Workload.Name)
	require.Contains(t, strings.Join(out.Warnings, "\n"), "written before the workload was created, so their controls are not ranked until a new scan: prod/api (Deployment)")
	require.Contains(t, toolResultText(t, result), `"accepted_controls":0`, "the old summary's exception is not counted either")

	result = f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": "api", "include_controls": true})
	require.False(t, result.IsError, toolResultText(t, result))
	require.Contains(t, toolResultText(t, result), `"rank":null`)
	require.Contains(t, toolResultText(t, result), "written at 2026-01-01T00:00:00Z, before the workload was created at 2026-06-01T00:00:00Z")

	f.configs[0].Annotations[reportCreatedAtAnnotation] = "2026-06-01T00:00:01Z"
	result = f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Len(t, out.Items, 2, "a summary from a scan after the workload was created is used")
}

// A control an exception covers in one framework while another still fails
// it is ranked; one exceptions cover in every framework is counted.
func TestWhatToFixFirstIncludeControlsExceptionStatuses(t *testing.T) {
	f, objects := newControlsFixture()
	f.configs[0].Spec.Controls = map[string]storagev1.ScannedControlSummary{
		"C-0059": partlyExcepted("C-0059", "High"),
		"C-0060": excepted("C-0060", "High"),
	}
	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
	text := toolResultText(t, result)
	require.Contains(t, text, `"C-0059"`, "a control another framework still fails is ranked")
	require.Contains(t, text, `"accepted_controls":1`, "the fully excepted control is counted")
}

func TestAcceptedOnlyControlFreshness(t *testing.T) {
	const before = "2026-01-01T00:00:00Z"
	const after = "2026-07-01T00:00:00Z"
	for _, tc := range []struct {
		name, scanned  string
		mixed, missing bool
		accepted       int
		warning        string
	}{
		{"stale alone", before, false, false, 0, "before the workload was created"},
		{"stale alongside ranked workload", before, true, false, 0, "before the workload was created"},
		{"fresh alone", after, false, false, 1, ""},
		{"fresh alongside ranked workload", after, true, false, 1, ""},
		{"missing workload", before, false, true, 1, "could not verify"},
		{"missing scan time", "", true, false, 1, "could not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, objects := newControlsFixture()
			f.configs[0].Spec.Controls = map[string]storagev1.ScannedControlSummary{"C-0055": excepted("C-0055", "Critical")}
			f.configs[0].Annotations[reportCreatedAtAnnotation] = tc.scanned
			objects[1].(*unstructured.Unstructured).SetCreationTimestamp(metav1.NewTime(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)))
			if tc.missing {
				objects = objects[:1]
			}
			if !tc.mixed {
				f.reports = nil
			}
			for _, tool := range []string{"what_to_fix_first", "explain_workload_risk"} {
				t.Run(tool, func(t *testing.T) {
					args := map[string]any{"namespace": "prod", "include_controls": true}
					if tool == "explain_workload_risk" {
						args["kind"] = "Deployment"
						args["name"] = "api"
					}
					result := f.call(t, tool, objects, args)
					text := toolResultText(t, result)
					t.Log(text)
					require.False(t, result.IsError, text)
					var out struct {
						wtffOutput
						Accepted *int   `json:"accepted_controls"`
						Reason   string `json:"not_ranked_because"`
					}
					require.NoError(t, json.Unmarshal([]byte(text), &out))
					require.NotNil(t, out.Accepted)
					require.Equal(t, tc.accepted, *out.Accepted)
					warnings := strings.Join(out.Warnings, "\n")
					if tc.warning != "" {
						require.Contains(t, warnings, tc.warning)
						require.Contains(t, warnings, "prod/api")
					} else {
						require.NotContains(t, warnings, "prod/api")
					}
					if tool == "explain_workload_risk" {
						require.Contains(t, text, `"rank":null`)
						if tc.accepted == 0 {
							require.Contains(t, out.Reason, "earlier workload")
						}
					} else if tc.mixed {
						require.Len(t, out.Items, 1)
						require.Equal(t, "web", out.Items[0].Workload.Name)
					} else {
						require.Empty(t, out.Items)
					}
				})
			}
		})
	}
}

// A failing-only summary whose scan time is missing or malformed, or whose
// live workload has no readable creation time, cannot be compared with the
// workload: its controls are still ranked, and both tools warn that their
// freshness could not be verified.
func TestFailingControlFreshnessUnverified(t *testing.T) {
	for _, tc := range []struct {
		name    string
		scanned string
	}{
		{"missing scan time", ""},
		{"malformed scan time", "not-a-timestamp"},
		{"unreadable creation time", "2026-01-01T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, objects := newControlsFixture()
			f.reports = nil
			f.configs[0].Spec.Controls = map[string]storagev1.ScannedControlSummary{
				"C-0016": control("C-0016", "failed", "High"),
			}
			f.configs[0].Annotations[reportCreatedAtAnnotation] = tc.scanned

			result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
			require.False(t, result.IsError, toolResultText(t, result))
			var out wtffOutput
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
			require.Len(t, out.Items, 1, "the failing control is still ranked")
			require.Equal(t, "api", out.Items[0].Workload.Name)
			warnings := strings.Join(out.Warnings, "\n")
			require.Contains(t, warnings, "could not verify configuration scan freshness")
			require.Contains(t, warnings, "prod/api (Deployment)")

			result = f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": "api", "include_controls": true})
			require.False(t, result.IsError, toolResultText(t, result))
			text := toolResultText(t, result)
			require.NotContains(t, text, `"rank":null`, "the workload is ranked")
			require.Contains(t, text, "could not verify configuration scan freshness")
			require.Contains(t, text, "prod/api (Deployment)")
		})
	}
}

// A workload whose live read failed is reported as unresolved and is not
// ranked, so its failing controls must not also be described as ranked with
// unverified freshness.
func TestFailingControlFreshnessFailedGet(t *testing.T) {
	f, objects := newControlsFixture()
	f.reports = nil
	f.configs[0].Spec.Controls = map[string]storagev1.ScannedControlSummary{
		"C-0016": control("C-0016", "failed", "High"),
	}
	f.configs[0].Annotations[reportCreatedAtAnnotation] = ""
	var resolvable []runtime.Object
	for _, o := range objects {
		if o.(*unstructured.Unstructured).GetName() != "api" {
			resolvable = append(resolvable, o)
		}
	}

	result := f.call(t, "what_to_fix_first", resolvable, map[string]any{"include_controls": true})
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	warnings := strings.Join(out.Warnings, "\n")
	require.Contains(t, warnings, "could not resolve its pod template live, so it is not ranked")
	require.Contains(t, warnings, "prod/Deployment (api)")
	require.NotContains(t, warnings, "could not verify configuration scan freshness")
	require.Empty(t, out.Items, "the unresolved workload is not ranked")
}

// An exposure filter can leave a workload with unverifiable failing controls
// out of the ranking; the freshness warning must not claim those controls are
// ranked in that case.
func TestFailingControlFreshnessExposureFiltered(t *testing.T) {
	f, objects := newControlsFixture()
	f.reports = nil
	f.configs[0].Spec.Controls = map[string]storagev1.ScannedControlSummary{
		"C-0016": control("C-0016", "failed", "High"),
	}
	f.configs[0].Annotations[reportCreatedAtAnnotation] = ""

	result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true, "exposure": "external"})
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	require.Empty(t, out.Items, "the exposure filter leaves the workload out of the ranking")
	warnings := strings.Join(out.Warnings, "\n")
	require.Contains(t, warnings, "could not verify configuration scan freshness")
	require.Contains(t, warnings, "their failing controls are retained as the summaries report them")
	require.NotContains(t, warnings, "are ranked as the summaries report them")
}

// A workload with accepted and failing controls whose freshness cannot be
// verified gets both warnings: the accepted counts are unverified, and the
// failing controls are retained as the summaries report them.
func TestFailingControlFreshnessMixedWorkloadUnverified(t *testing.T) {
	for _, tc := range []struct {
		name    string
		scanned string
	}{
		{"missing scan time", ""},
		{"malformed scan time", "not-a-timestamp"},
		{"unreadable creation time", "2026-01-01T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, objects := newControlsFixture()
			f.reports = nil
			// The default summary holds C-0016 failed and C-0055 excepted.
			f.configs[0].Annotations[reportCreatedAtAnnotation] = tc.scanned

			result := f.call(t, "what_to_fix_first", objects, map[string]any{"include_controls": true})
			require.False(t, result.IsError, toolResultText(t, result))
			var out wtffOutput
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
			require.Len(t, out.Items, 1, "the failing control is still ranked")
			require.Equal(t, "api", out.Items[0].Workload.Name)
			warnings := strings.Join(out.Warnings, "\n")
			require.Contains(t, warnings, "accepted_controls includes their unverified counts")
			require.Contains(t, warnings, "their failing controls are retained as the summaries report them")
			require.Contains(t, warnings, "prod/api (Deployment)")

			result = f.call(t, "explain_workload_risk", objects, map[string]any{"namespace": "prod", "kind": "Deployment", "name": "api", "include_controls": true})
			require.False(t, result.IsError, toolResultText(t, result))
			text := toolResultText(t, result)
			require.Contains(t, text, "accepted_controls includes their unverified counts")
			require.Contains(t, text, "their failing controls are retained as the summaries report them")
			require.Contains(t, text, "prod/api (Deployment)")
		})
	}
}
