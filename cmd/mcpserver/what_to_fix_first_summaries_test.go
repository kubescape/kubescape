package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// kubevulnImageReport is the report kubevuln stores for an image when
// relevancy is off (and before a container's runtime profile is ready): the
// image's annotations and the non-filtered label, and no WLID.
func kubevulnImageReport(name, imageID string, matches ...storagev1.Match) *storagev1.VulnerabilityManifest {
	return &storagev1.VulnerabilityManifest{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kubescape",
			Name:      name,
			Annotations: map[string]string{
				manifestImageIDAnnotation:   imageID,
				"kubescape.io/image-tag":    "registry.example.com/web:1.0",
				"kubescape.io/tool-version": "v1",
				"kubescape.io/scan-id":      "scan-1",
			},
			Labels: map[string]string{manifestContextLabel: "non-filtered"},
		},
		Spec: storagev1.VulnerabilityManifestSpec{Payload: storagev1.GrypeDocument{Matches: matches}},
	}
}

// manifestSummary is the VulnerabilityManifestSummary kubevuln stores for a
// workload container, in the workload's namespace: its WLID and container
// name, and the report names it covers.
func manifestSummary(ns, kind, name, container, allReport, relevantReport string) storagev1.VulnerabilityManifestSummary {
	s := storagev1.VulnerabilityManifestSummary{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      kind + "-" + name + "-" + container,
			Annotations: map[string]string{
				helpers.WlidMetadataKey:     "wlid://cluster-test/namespace-" + ns + "/" + kind + "-" + name,
				manifestContainerAnnotation: container,
			},
		},
	}
	s.Spec.Vulnerabilities.ImageVulnerabilitiesObj = storagev1.VulnerabilitiesObjScope{Namespace: "kubescape", Name: allReport, Kind: "vulnerabilitymanifestsummaries"}
	if relevantReport != "" {
		s.Spec.Vulnerabilities.WorkloadVulnerabilitiesObj = storagev1.VulnerabilitiesObjScope{Namespace: "kubescape", Name: relevantReport, Kind: "vulnerabilitymanifestsummaries"}
	}
	return s
}

func summaryList(items ...storagev1.VulnerabilityManifestSummary) *storagev1.VulnerabilityManifestSummaryList {
	return &storagev1.VulnerabilityManifestSummaryList{Items: items}
}

func whatToFixFirstWithSummaries(t *testing.T, reports []*storagev1.VulnerabilityManifest, summaries *storagev1.VulnerabilityManifestSummaryList, objects []runtime.Object, args map[string]any) wtffOutput {
	t.Helper()
	result := callWhatToFixFirstWithSummaries(t, reports, summaries, objects, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

// With relevancy off kubevuln stores only the image's report, which names no
// workload; the workload's summary links it to that report.
func TestWhatToFixFirstRanksWorkloadsThatHaveOnlyTheirImageReport(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", "3.0.1"))
	out := whatToFixFirstWithSummaries(t, []*storagev1.VulnerabilityManifest{image},
		summaryList(manifestSummary("prod", "deployment", "web", "app", image.Name, "")),
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Empty(t, out.Warnings)
	require.Equal(t, 1, out.Total)
	require.Len(t, out.Items, 1)
	require.Equal(t, "web", out.Items[0].Workload.Name)
	require.Equal(t, "prod", out.Items[0].Workload.Namespace)
	require.Len(t, out.Items[0].TopFindings, 1)
	require.Equal(t, "CVE-1", out.Items[0].TopFindings[0].ID)
	require.Equal(t, "unknown", out.Items[0].TopFindings[0].Loaded)
	require.Equal(t, loadedReasonImageOnly, out.Items[0].TopFindings[0].LoadedReason)
	require.True(t, out.Items[0].TopFindings[0].Fixable)
}

// One image report serves every workload that runs the image.
func TestWhatToFixFirstImageReportIsSharedByItsWorkloads(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", ""))
	out := whatToFixFirstWithSummaries(t, []*storagev1.VulnerabilityManifest{image},
		summaryList(
			manifestSummary("prod", "deployment", "web", "app", image.Name, ""),
			manifestSummary("staging", "deployment", "web", "app", image.Name, ""),
		),
		[]runtime.Object{
			unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
			unstructuredDeployment("staging", "web", map[string]any{"app": "web"}),
		}, map[string]any{})
	require.Empty(t, out.Warnings)
	require.Equal(t, 2, out.Total)
	namespaces := []string{out.Items[0].Workload.Namespace, out.Items[1].Workload.Namespace}
	require.ElementsMatch(t, []string{"prod", "staging"}, namespaces)

	scoped := whatToFixFirstWithSummaries(t, []*storagev1.VulnerabilityManifest{image},
		summaryList(
			manifestSummary("prod", "deployment", "web", "app", image.Name, ""),
			manifestSummary("staging", "deployment", "web", "app", image.Name, ""),
		),
		[]runtime.Object{
			unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
			unstructuredDeployment("staging", "web", map[string]any{"app": "web"}),
		}, map[string]any{"namespace": "staging"})
	require.Equal(t, 1, scoped.Total)
	require.Equal(t, "staging", scoped.Items[0].Workload.Namespace)
}

// A container that has its own filtered report is ranked from it, as before;
// its summary adds nothing.
func TestWhatToFixFirstSummaryDoesNotDuplicateAWorkloadReport(t *testing.T) {
	full := imageReport("sha-web", wtffMatch("CVE-1", "Critical", "openssl", ""), wtffMatch("CVE-2", "High", "curl", ""))
	filtered := workloadReport("prod", "web", "sha-web", true, "complete", wtffMatch("CVE-1", "Critical", "openssl", ""))
	summaries := summaryList(manifestSummary("prod", "deployment", "web", "app", full.Name, filtered.Name))
	objects := []runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}
	reports := []*storagev1.VulnerabilityManifest{full, filtered}

	without := callWhatToFixFirst(t, reports, objects, map[string]any{})
	with := whatToFixFirstWithSummaries(t, reports, summaries, objects, map[string]any{})
	require.Equal(t, without.Items, with.Items)
	require.Equal(t, 2, with.Items[0].Findings.Total)
	require.Equal(t, "yes", with.Items[0].TopFindings[0].Loaded)
}

// A summary whose image report is gone ranks nothing and says so.
func TestWhatToFixFirstWarnsWhenASummarysImageReportIsMissing(t *testing.T) {
	out := whatToFixFirstWithSummaries(t, nil,
		summaryList(manifestSummary("prod", "deployment", "web", "app", "gone", "")),
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Equal(t, 0, out.Total)
	require.Len(t, out.Warnings, 1)
	require.Contains(t, out.Warnings[0], "prod/web/app")
	require.True(t, out.Incomplete)
}

// If summaries cannot be listed, workloads with their own report are still
// ranked, and the answer says what may be missing.
func TestWhatToFixFirstUnlistableSummariesOnlyWarn(t *testing.T) {
	report := workloadReport("prod", "web", "sha-web", false, "complete", wtffMatch("CVE-1", "Critical", "openssl", ""))
	out := whatToFixFirstWithSummaries(t, []*storagev1.VulnerabilityManifest{report}, nil,
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Equal(t, 1, out.Total)
	require.Len(t, out.Warnings, 1)
	require.Contains(t, out.Warnings[0], "VulnerabilityManifestSummary")
	require.True(t, out.Incomplete)
}

// When a container's first summary names a report that is gone and a later
// one names a stored report, the container is ranked from that report and is
// not listed as missing.
func TestWhatToFixFirstUsesTheFirstSummaryWithAStoredReport(t *testing.T) {
	image := kubevulnImageReport("registry-example-com-web-1-0-abc", "sha-web", wtffMatch("CVE-1", "Critical", "openssl", ""))
	current := manifestSummary("prod", "deployment", "web", "app", image.Name, "")
	current.Name += "-2"
	out := whatToFixFirstWithSummaries(t, []*storagev1.VulnerabilityManifest{image},
		summaryList(manifestSummary("prod", "deployment", "web", "app", "gone", ""), current),
		[]runtime.Object{unstructuredDeployment("prod", "web", map[string]any{"app": "web"})}, map[string]any{})
	require.Equal(t, 1, out.Total)
	require.Empty(t, out.Warnings)
}

func TestWhatToFixFirstIncomplete(t *testing.T) {
	report := workloadReport("prod", "web", "sha-web", false, "complete", wtffMatch("CVE-1", "Critical", "openssl", ""))
	for _, tc := range []struct {
		name       string
		reports    []*storagev1.VulnerabilityManifest
		summaries  *storagev1.VulnerabilityManifestSummaryList
		incomplete bool
	}{
		{"summary list fails without direct reports", nil, nil, true},
		{"unresolved pod template", []*storagev1.VulnerabilityManifest{report}, summaryList(), true},
		{"empty inventory", nil, summaryList(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := whatToFixFirstWithSummaries(t, tc.reports, tc.summaries, nil, map[string]any{})
			t.Logf("total=%d incomplete=%t warnings=%v", out.Total, out.Incomplete, out.Warnings)
			require.Zero(t, out.Total)
			require.Equal(t, tc.incomplete, out.Incomplete)
		})
	}
}
