package printer

import (
	"fmt"
	"slices"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
)

func TestAnnotatePathLinesSnapshotParity(t *testing.T) {
	displayed := []string{
		"spec.b=unresolved (current: contains=x)",
		"spec.ab (api)",
		"spec.a=left=right",
		"spec.a (current: value)",
		"spec.a",
		"spec.ab=untouched",
		"spec.c (current: spec.b=x)",
	}
	control := postureControl(
		armotypes.PosturePaths{FixPath: armotypes.FixPath{Path: "spec.a", Value: "left=right"}},
		armotypes.PosturePaths{FixPath: armotypes.FixPath{Path: "spec.b", Value: "unresolved"}},
		armotypes.PosturePaths{DeletePath: "spec.ab"},
		armotypes.PosturePaths{DeletePath: "spec.a"},
		armotypes.PosturePaths{ReviewPath: "spec.a"},
		armotypes.PosturePaths{ReviewPath: "spec.c"},
	)
	want := []string{
		displayed[0], displayed[1] + " (line 8)", displayed[2] + " (line 3)",
		displayed[3] + " (line 3)", displayed[4] + " (line 3)", displayed[5], displayed[6] + " (line 12)",
	}
	// Add unmatched entries so the same fixture also exercises large-list matching.
	for i := range 32 {
		value := fmt.Sprintf("spec.other.field%d", i)
		displayed = append(displayed, value)
		want = append(want, value)
	}
	var calls []string
	annotatePathLines(&displayed, control, func(p string) (int, bool) {
		calls = append(calls, p)
		line, ok := map[string]int{"spec.a": 3, "spec.ab": 8, "spec.c": 12}[p]
		return line, ok
	})
	if !slices.Equal(displayed, want) {
		t.Fatalf("displayed paths = %q, want %q", displayed, want)
	}
	if !slices.Equal(calls, []string{"spec.a", "spec.b", "spec.ab", "spec.c"}) {
		t.Fatalf("unexpected resolver calls or ordering: %q", calls)
	}
}

func BenchmarkEvidenceEntryAnnotation(b *testing.B) {
	for _, count := range []int{10, 100, 1000} {
		entries, expected := make([]string, count), make([]string, count)
		posture := make([]armotypes.PosturePaths, count)
		for i := range entries {
			path := fmt.Sprintf("spec.containers[%d].securityContext.runAsNonRoot", count-i-1)
			switch i % 3 {
			case 0:
				posture[i].FixPath = armotypes.FixPath{Path: path, Value: "true"}
				entries[i] = path + "=true"
			case 1:
				posture[i].DeletePath = path
				entries[i] = path
			case 2:
				posture[i].ReviewPath = path
				entries[i] = path + " (current: false)"
			}
			expected[i] = entries[i] + " (line 7)"
		}
		control := postureControl(posture...)
		b.Run(fmt.Sprintf("paths=%d", count), func(b *testing.B) {
			b.ReportAllocs()
			calls := 0
			for b.Loop() {
				displayed := slices.Clone(entries)
				annotatePathLines(&displayed, control, func(string) (int, bool) {
					calls++
					return 7, true
				})
				if !slices.Equal(displayed, expected) {
					b.Fatal("unexpected annotation")
				}
			}
			b.ReportMetric(float64(calls)/float64(b.N), "resolutions/op")
		})
	}
}
