package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
)

type wtffCounts struct {
	Workloads     int            `json:"workloads"`
	ByExposure    map[string]int `json:"by_exposure"`
	ByBlastRadius map[string]int `json:"by_blast_radius"`
}

type wtffFilteredOutput struct {
	wtffOutput
	Scope  map[string]any `json:"scope"`
	Counts *wtffCounts    `json:"counts"`
}

func callWhatToFixFirstFiltered(t *testing.T, reports []*storagev1.VulnerabilityManifest, objects []runtime.Object, args map[string]any) wtffFilteredOutput {
	t.Helper()
	result := callWhatToFixFirstRaw(t, reports, objects, args)
	require.False(t, result.IsError, toolResultText(t, result))
	var out wtffFilteredOutput
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
	return out
}

func wtffNames(out wtffOutput) []string {
	names := make([]string, 0, len(out.Items))
	for _, it := range out.Items {
		names = append(names, it.Workload.Name)
	}
	return names
}

// loaded_only drops the findings whose package is known not to be loaded and
// keeps "unknown", because a running profile is not proof the package is
// unused. A workload left without findings drops out of the ranking.
func TestWhatToFixFirstLoadedOnly(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "loaded", "sha-loaded", true, "complete", wtffMatch("CVE-loaded", "Critical", "openssl", "")),
		imageReport("sha-loaded", wtffMatch("CVE-loaded", "Critical", "openssl", "")),
		workloadReport("prod", "not-loaded", "sha-not", true, "complete"),
		imageReport("sha-not", wtffMatch("CVE-not", "Critical", "openssl", "")),
		workloadReport("prod", "profiling", "sha-prof", true, "partial"),
		imageReport("sha-prof", wtffMatch("CVE-prof", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "loaded", map[string]any{"app": "loaded"}),
		unstructuredDeployment("prod", "not-loaded", map[string]any{"app": "not-loaded"}),
		unstructuredDeployment("prod", "profiling", map[string]any{"app": "profiling"}),
	}

	all := callWhatToFixFirstFiltered(t, reports, objects, map[string]any{"min_severity": "Critical"})
	require.Equal(t, 3, all.Total)

	out := callWhatToFixFirstFiltered(t, reports, objects, map[string]any{"min_severity": "Critical", "loaded_only": true})
	require.Equal(t, 2, out.Total)
	require.ElementsMatch(t, []string{"loaded", "profiling"}, wtffNames(out.wtffOutput))
	require.Equal(t, true, out.Scope["loaded_only"])
}

// fixable_only drops findings without a fixed version, and a workload whose
// findings all lack a fix drops out.
func TestWhatToFixFirstFixableOnly(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "mixed", "sha-mixed", false, "",
			wtffMatch("CVE-fix", "Critical", "openssl", "3.0.8"),
			wtffMatch("CVE-nofix", "Critical", "curl", "")),
		workloadReport("prod", "nofix", "sha-nofix", false, "", wtffMatch("CVE-nofix2", "High", "curl", "")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "mixed", map[string]any{"app": "mixed"}),
		unstructuredDeployment("prod", "nofix", map[string]any{"app": "nofix"}),
	}

	out := callWhatToFixFirstFiltered(t, reports, objects, map[string]any{"min_severity": "High", "fixable_only": true})
	require.Equal(t, 1, out.Total)
	require.Equal(t, []string{"mixed"}, wtffNames(out.wtffOutput))
	require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1}, out.Items[0].Findings, "counts describe only the kept findings")
	require.Equal(t, true, out.Scope["fixable_only"])
}

// exposure keeps only workloads with one of the given values: external for
// what is reachable from outside the cluster, open for what other namespaces
// can reach, isolated for what a NetworkPolicy confines.
func TestWhatToFixFirstExposureFilter(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "internal", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
		workloadReport("prod", "public", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	base := []runtime.Object{
		unstructuredDeployment("prod", "internal", map[string]any{"app": "internal"}),
		unstructuredDeployment("prod", "public", map[string]any{"app": "public"}),
		unstructuredServiceWithSelector("prod", "public-lb", "LoadBalancer", map[string]any{"app": "public"}),
	}

	out := callWhatToFixFirstFiltered(t, reports, base, map[string]any{"exposure": "external"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, []string{"public"}, wtffNames(out.wtffOutput))
	require.Equal(t, []any{"external"}, out.Scope["exposure"])

	out = callWhatToFixFirstFiltered(t, reports, base, map[string]any{"exposure": "open"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, []string{"internal"}, wtffNames(out.wtffOutput))

	out = callWhatToFixFirstFiltered(t, reports, base, map[string]any{"exposure": "isolated"})
	require.Equal(t, 0, out.Total, "no NetworkPolicy confines the internal workload yet")

	isolating := append(append([]runtime.Object{}, base...), unstructuredNetworkPolicy("prod", "internal-isolated", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{"app": "internal"}},
		"policyTypes": []any{"Ingress"},
		"ingress":     []any{},
	}))
	out = callWhatToFixFirstFiltered(t, reports, isolating, map[string]any{"exposure": "isolated"})
	require.Equal(t, 1, out.Total)
	require.Equal(t, []string{"internal"}, wtffNames(out.wtffOutput))

	out = callWhatToFixFirstFiltered(t, reports, base, map[string]any{"exposure": "External, open"})
	require.Equal(t, 2, out.Total)
}

// The three filters combine: only externally reachable workloads are ranked,
// and only their loaded, fixable findings count.
func TestWhatToFixFirstFiltersCombine(t *testing.T) {
	fixableLoaded := wtffMatch("CVE-a", "Critical", "openssl", "3.0.8")
	unfixableLoaded := wtffMatch("CVE-b", "Critical", "curl", "")
	notLoadedFixable := wtffMatch("CVE-c", "Critical", "zlib", "1.3")
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "public", "sha-pub", true, "complete", fixableLoaded, unfixableLoaded),
		imageReport("sha-pub", fixableLoaded, unfixableLoaded, notLoadedFixable),
		workloadReport("prod", "edge", "sha-edge", true, "complete", wtffMatch("CVE-e", "Critical", "curl", "")),
		imageReport("sha-edge", wtffMatch("CVE-e", "Critical", "curl", "")),
		workloadReport("prod", "internal", "sha-int", true, "complete", wtffMatch("CVE-d", "Critical", "openssl", "3.0.8")),
		imageReport("sha-int", wtffMatch("CVE-d", "Critical", "openssl", "3.0.8")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "public", map[string]any{"app": "public"}),
		unstructuredDeployment("prod", "edge", map[string]any{"app": "edge"}),
		unstructuredDeployment("prod", "internal", map[string]any{"app": "internal"}),
		unstructuredServiceWithSelector("prod", "public-lb", "LoadBalancer", map[string]any{"app": "public"}),
		unstructuredServiceWithSelector("prod", "edge-lb", "LoadBalancer", map[string]any{"app": "edge"}),
	}

	out := callWhatToFixFirstFiltered(t, reports, objects, map[string]any{
		"min_severity": "Critical", "exposure": "external", "loaded_only": true, "fixable_only": true,
	})
	require.Equal(t, 1, out.Total, "edge has no fixable finding, internal is not external")
	require.Equal(t, []string{"public"}, wtffNames(out.wtffOutput))
	require.Equal(t, &wtffCounts{Workloads: 1, ByExposure: map[string]int{"external": 1}, ByBlastRadius: map[string]int{"unknown": 1}}, out.Counts)
	require.Equal(t, prioritize.Counts{Total: 1, CriticalHigh: 1, Loaded: 1, LoadedFixable: 1}, out.Items[0].Findings)
	require.Len(t, out.Items[0].TopFindings, 1)
	require.Equal(t, "CVE-a", out.Items[0].TopFindings[0].ID)
	require.Equal(t, map[string]any{
		"namespace":    "all namespaces",
		"min_severity": "Critical",
		"exposure":     []any{"external"},
		"loaded_only":  true,
		"fixable_only": true,
	}, out.Scope)
}

// A filter that removes every finding is an empty, successful answer, and
// every way of reaching it returns the same counts shape: zero workloads and
// no breakdown entries.
func TestWhatToFixFirstFiltersCanRemoveEverything(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		unstructuredDeployment("prod", "web", map[string]any{"app": "web"}),
	}
	emptyCounts := &wtffCounts{ByExposure: map[string]int{}, ByBlastRadius: map[string]int{}}

	out := callWhatToFixFirstFiltered(t, reports, objects, map[string]any{"fixable_only": true})
	require.Equal(t, 0, out.Total)
	require.Empty(t, out.Items)
	require.False(t, out.Truncated)
	require.Equal(t, true, out.Scope["fixable_only"])
	require.Equal(t, emptyCounts, out.Counts)

	notLoaded := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "web", "sha-web", true, "complete"),
		imageReport("sha-web", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	out = callWhatToFixFirstFiltered(t, notLoaded, objects, map[string]any{"loaded_only": true})
	require.Equal(t, 0, out.Total)
	require.Equal(t, emptyCounts, out.Counts)

	out = callWhatToFixFirstFiltered(t, reports, objects, map[string]any{"exposure": "external"})
	require.Equal(t, 0, out.Total)
	require.Equal(t, emptyCounts, out.Counts)
}

func TestWhatToFixFirstRejectsBadFilterArguments(t *testing.T) {
	for _, args := range []map[string]any{
		{"exposure": "urgent"},
		{"exposure": "external,,open"},
		{"exposure": "external,"},
		{"exposure": 3},
		{"loaded_only": "true"},
		{"fixable_only": 1},
	} {
		result := callWhatToFixFirstRaw(t, nil, nil, args)
		require.True(t, result.IsError, args)
		require.Equal(t, ErrCodeInvalidArgument, toolErrorOf(t, result).Code, args)
	}

	for _, args := range []map[string]any{
		{"exposure": ""},
		{"exposure": "External"},
		{"exposure": "external,external"},
		{"exposure": "external, unknown, isolated, open"},
		{"loaded_only": false},
		{"fixable_only": false},
	} {
		result := callWhatToFixFirstRaw(t, nil, nil, args)
		require.False(t, result.IsError, args)
	}
}
