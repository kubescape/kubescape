package prioritize

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRankBoundedSelectionMatchesFullSort(t *testing.T) {
	var findings []Finding
	for i := range 40 {
		findings = append(findings, Finding{
			ID: fmt.Sprintf("CVE-%d", i%5), Package: "pkg", Version: fmt.Sprint(i),
			Severity: []string{"Low", "High", "Critical"}[i%3], Loaded: LoadedUnknown,
		})
	}
	duplicate := findings[0]
	duplicate.Loaded, duplicate.Fixable = LoadedYes, true
	findings = append(findings, duplicate)
	inputs := []WorkloadInput{
		{Workload: wl("default", "one"), Findings: findings},
		{Workload: wl("default", "two"), Findings: findings[:3]},
		{Workload: wl("default", "empty")},
	}
	for _, k := range []int{-3, 0, 1, 3, 40, 100, math.MaxInt} {
		t.Run(fmt.Sprint(k), func(t *testing.T) {
			want := Rank(inputs, DefaultWeights(), math.MaxInt)
			for i := range want {
				n := min(len(want[i].TopFindings), max(0, k))
				want[i].TopFindings = want[i].TopFindings[:n]
			}
			got := Rank(inputs, DefaultWeights(), k)
			require.Equal(t, want, got)
			if k > 0 && k < len(findings)/2 {
				require.LessOrEqual(t, cap(got[0].TopFindings), 2*k)
				retained := got[0].TopFindings[:cap(got[0].TopFindings)]
				for _, discarded := range retained[len(got[0].TopFindings):] {
					require.Zero(t, discarded)
				}
			}
		})
	}
	require.Empty(t, Rank(nil, DefaultWeights(), 3))
}

func TestRankBoundedSelectionRandomized(t *testing.T) {
	rng := rand.New(rand.NewPCG(6635, 6606)) //nolint:gosec // A fixed seed keeps this test fixture reproducible.
	weights := DefaultWeights()
	for trial := range 50 {
		inputs := []WorkloadInput{{Workload: wl("ns", "empty")}}
		for workload := range 3 {
			in := WorkloadInput{Workload: wl("ns", fmt.Sprint(workload))}
			for range 75 {
				if len(in.Findings) > 0 && rng.IntN(5) == 0 {
					duplicate := in.Findings[rng.IntN(len(in.Findings))]
					duplicate.Loaded, duplicate.Fixable = LoadedYes, true
					in.Findings = append(in.Findings, duplicate)
					continue
				}
				in.Findings = append(in.Findings, Finding{
					ID: "CVE-shared", Package: "pkg", Container: "app",
					Version: fmt.Sprint(rng.IntN(4)), Type: []string{"apk", "deb"}[rng.IntN(2)],
					PURL:     fmt.Sprintf("pkg:generic/pkg@%d", rng.IntN(20)),
					Severity: []string{"High", "Critical"}[rng.IntN(2)],
					Loaded:   []Loaded{LoadedUnknown, LoadedYes}[rng.IntN(2)],
				})
			}
			inputs = append(inputs, in)
		}
		for _, k := range []int{-1, 0, 1, 5, 19, 100} {
			want := Rank(inputs, weights, math.MaxInt)
			for i := range want {
				want[i].TopFindings = want[i].TopFindings[:min(len(want[i].TopFindings), max(k, 0))]
			}
			require.Equal(t, want, Rank(inputs, weights, k), "trial %d, limit %d", trial, k)
		}
	}
}

func TestRankSingleWinnerMatchesFullSort(t *testing.T) {
	findings := []Finding{
		{Version: "2", Type: "deb", PURL: "pkg:deb/example@2"},
		{Version: "2", Type: "apk", PURL: "pkg:apk/example@2"},
		{Version: "1", Type: "deb", PURL: "pkg:deb/example@1"},
		{Version: "1", Type: "apk", PURL: "pkg:apk/z@1"},
		{Version: "1", Type: "apk", PURL: "pkg:apk/a@1"},
	}
	for i := range findings {
		findings[i].ID = "CVE-shared"
		findings[i].Package = "example"
		findings[i].Container = "app"
		findings[i].Severity = "High"
	}
	inputs := []WorkloadInput{{Workload: wl("ns", "app"), Findings: findings}}
	weights := DefaultWeights()
	full := Rank(inputs, weights, math.MaxInt)
	require.Len(t, full, 1)
	require.Equal(t, findings[len(findings)-1].PURL, full[0].TopFindings[0].PURL)
	for _, limit := range []int{-1, 0, 1} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			want := full[0]
			want.TopFindings = want.TopFindings[:max(0, limit)]
			require.Equal(t, []RankedWorkload{want}, Rank(inputs, weights, limit))
		})
	}
}

func BenchmarkRankTopFindings(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		findings := make([]Finding, n)
		for i := range findings {
			findings[i] = Finding{ID: fmt.Sprintf("CVE-%06d", n-i), Package: "pkg", Version: "1",
				Severity: []string{"High", "Critical"}[i%2], Loaded: []Loaded{LoadedUnknown, LoadedYes}[i%2]}
		}
		inputs := []WorkloadInput{{Workload: wl("ns", "app"), Findings: findings}}
		b.Run(fmt.Sprintf("findings=%d/top=10", n), func(b *testing.B) {
			weights := DefaultWeights()
			b.ReportAllocs()
			for b.Loop() {
				got := Rank(inputs, weights, 10)
				if len(got) != 1 || len(got[0].TopFindings) != 10 || got[0].Counts.Total != n {
					b.Fatal("unexpected ranked output")
				}
			}
		})
	}
}
