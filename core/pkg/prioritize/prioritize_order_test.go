package prioritize

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRankFindingIdentityOrder(t *testing.T) {
	finding := func(container, version, packageType, purl string) Finding {
		return Finding{ID: "CVE-1", Package: "parser", Container: container, Version: version,
			Type: packageType, PURL: purl, Severity: "High", Loaded: LoadedYes}
	}
	input := WorkloadInput{Workload: wl("ns", "app"), Findings: []Finding{
		finding("app", "2.0", "maven", "pkg:maven/a/parser@2.0"),
		finding("app", "1.0", "npm", "pkg:npm/parser@1.0"),
		finding("app", "1.0", "maven", "pkg:maven/z/parser@1.0"),
		finding("sidecar", "0.5", "maven", "pkg:maven/a/parser@0.5"),
		finding("app", "1.0", "maven", "pkg:maven/a/parser@1.0"),
	}}
	want := []string{
		"app 1.0 maven pkg:maven/a/parser@1.0",
		"app 1.0 maven pkg:maven/z/parser@1.0",
		"app 1.0 npm pkg:npm/parser@1.0",
		"app 2.0 maven pkg:maven/a/parser@2.0",
		"sidecar 0.5 maven pkg:maven/a/parser@0.5",
	}
	for _, order := range []string{"original", "reversed"} {
		t.Run(order, func(t *testing.T) {
			for _, limit := range []int{len(want), 1, 2} {
				ranked := Rank([]WorkloadInput{input}, DefaultWeights(), limit)
				require.Len(t, ranked, 1)
				actual := make([]string, 0, len(ranked[0].TopFindings))
				for _, f := range ranked[0].TopFindings {
					actual = append(actual, f.Container+" "+f.Version+" "+f.Type+" "+f.PURL)
				}
				t.Logf("top_findings=%d: %q", limit, actual)
				assert.Equal(t, want[:limit], actual)
			}
		})
		slices.Reverse(input.Findings)
	}
}
