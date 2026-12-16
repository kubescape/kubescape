package mcpserver

import (
	"fmt"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
)

func sharedFullReportItems() (items []storagev1.VulnerabilityManifest, filtered []*storagev1.VulnerabilityManifest) {
	full := imageReport("sha-shared",
		mavenMatch("org.first"),
		mavenMatch("org.second"),
	)
	first := workloadReport("prod", "first", "sha-shared", true, "complete", mavenMatch("org.first"))
	second := workloadReport("prod", "second", "sha-shared", true, "complete", mavenMatch("org.second"))
	mismatch := workloadReport("prod", "mismatch", "sha-shared", true, "complete", mavenMatch("org.renamed"))
	items = []storagev1.VulnerabilityManifest{*full, *first, *second, *mismatch}
	return items, []*storagev1.VulnerabilityManifest{first, second, mismatch}
}

func findingStates(findings []prioritize.Finding) map[string]struct {
	loaded prioritize.Loaded
	reason string
} {
	states := map[string]struct {
		loaded prioritize.Loaded
		reason string
	}{}
	for _, f := range findings {
		states[f.PURL] = struct {
			loaded prioritize.Loaded
			reason string
		}{f.Loaded, f.LoadedReason}
	}
	return states
}

func TestFindingsFromManifestsSharesFullReportIndexAcrossWorkloads(t *testing.T) {
	items, filtered := sharedFullReportItems()
	got, notes := findingsFromManifests(items, nil, "", vulnexposure.SeverityUnknown)
	require.Empty(t, notes)
	require.Len(t, got, len(filtered))

	type state struct {
		loaded prioritize.Loaded
		reason string
	}
	expected := []map[string]state{
		{
			"pkg:maven/org.first/parser@1.0":  {prioritize.LoadedYes, ""},
			"pkg:maven/org.second/parser@1.0": {prioritize.LoadedNo, ""},
		},
		{
			"pkg:maven/org.first/parser@1.0":  {prioritize.LoadedNo, ""},
			"pkg:maven/org.second/parser@1.0": {prioritize.LoadedYes, ""},
		},
		{
			"pkg:maven/org.first/parser@1.0":   {prioritize.LoadedUnknown, loadedReasonPURL},
			"pkg:maven/org.second/parser@1.0":  {prioritize.LoadedUnknown, loadedReasonPURL},
			"pkg:maven/org.renamed/parser@1.0": {prioritize.LoadedYes, ""},
		},
	}
	for i, report := range filtered {
		w, ok := workloadFromManifest(report)
		require.True(t, ok)
		actual := map[string]state{}
		for purl, s := range findingStates(got[w]) {
			actual[purl] = state{s.loaded, s.reason}
		}
		require.Equal(t, expected[i], actual)
	}
}

func benchmarkSharedReportItems(workloads, fullMatchCount int) []storagev1.VulnerabilityManifest {
	fullMatches := make([]storagev1.Match, fullMatchCount)
	for i := range fullMatches {
		m := wtffMatch(fmt.Sprintf("CVE-%03d", i), "High", fmt.Sprintf("pkg-%03d", i), "1.0")
		m.Artifact.Type = "java-archive"
		m.Artifact.PURL = fmt.Sprintf("pkg:maven/org.example/pkg%03d@1.0", i)
		fullMatches[i] = m
	}
	items := []storagev1.VulnerabilityManifest{*imageReport("sha-bench", fullMatches...)}
	for i := 0; i < workloads; i++ {
		matches := []storagev1.Match{fullMatches[i%fullMatchCount], fullMatches[(i+1)%fullMatchCount]}
		items = append(items, *workloadReport("prod", fmt.Sprintf("workload-%02d", i), "sha-bench", true, "complete", matches...))
	}
	return items
}

var sharedReportBenchmarkSink map[vulnexposure.Workload][]prioritize.Finding

func BenchmarkFindingsFromManifestsSharedFullReport(b *testing.B) {
	items := benchmarkSharedReportItems(32, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sharedReportBenchmarkSink, _ = findingsFromManifests(items, nil, "", vulnexposure.SeverityUnknown)
	}
}
