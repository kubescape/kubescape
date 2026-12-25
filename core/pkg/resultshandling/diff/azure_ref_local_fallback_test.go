package diff

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureRefAmbiguityLocalFallback(t *testing.T) {
	const id0 = "path=1/api=/v1/default/Pod/demo"
	const id1 = "path=2/api=/v1/default/Pod/demo"
	report := func(id string, marker any, full bool) []byte {
		ctrl := makeControl("C-0017", "test", "failed")
		ctrl.Rules = []ruleEntry{{Name: "test", Status: "failed", Paths: []evidencePath{{ResourceID: id, FailedPath: "spec.test"}}}}
		body := map[string]any{
			"results":                   []resultEntry{makeResult(id, ctrl)},
			"azureManifestIDs":          map[string]string{id: "repo"},
			"azureRefManifestIDs":       map[string]string{id: "main"},
			"azureAmbiguousManifestIDs": []string{id},
			"summaryDetails":            map[string]any{"controls": map[string]any{}},
		}
		if marker != nil {
			body["azureAmbiguousRefManifestIDs"] = marker
		}
		if full {
			body["resources"] = []resourceEntry{{ResourceID: id, Source: &resourceSourceInfo{RelativePath: "pod.yaml"}}}
		}
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		return raw
	}
	for _, tc := range []struct {
		name      string
		marker    func(string) any
		unchanged int
	}{
		{"duplicate", func(id string) any { return []string{id} }, 0},
		{"older report", func(string) any { return nil }, 0},
		{"unique within ref", func(string) any { return []string{} }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, full := range []bool{false, true} {
				for _, g := range []Granularity{GranularityControl, GranularityEvidence} {
					for _, reverse := range []bool{false, true} {
						b, h := id0, id1
						if reverse {
							b, h = h, b
						}
						cs, err := ComputeFromJSON(report(b, tc.marker(b), full), report(h, tc.marker(h), full), Options{Granularity: g})
						require.NoError(t, err)
						require.Len(t, cs.Unchanged, tc.unchanged, "full=%t %s reverse=%t", full, g, reverse)
						if tc.unchanged == 0 {
							require.Len(t, cs.New, 1)
							require.Len(t, cs.Resolved, 1)
						}
					}
				}
			}
		})
	}
}

func TestAzureConcurrentRefsLocalFallback(t *testing.T) {
	const id0 = "path=1/api=/v1/default/Pod/demo"
	const id1 = "path=2/api=/v1/default/Pod/demo"
	report := func(id, ref string, concurrent, full bool) []byte {
		ctrl := makeControl("C-0017", "test", "failed")
		ctrl.Rules = []ruleEntry{{Name: "test", Status: "failed", Paths: []evidencePath{{ResourceID: id, FailedPath: "spec.test"}}}}
		body := map[string]any{
			"results":                      []resultEntry{makeResult(id, ctrl)},
			"azureManifestIDs":             map[string]string{id: "repo"},
			"azureRefManifestIDs":          map[string]string{id: ref},
			"azureAmbiguousRefManifestIDs": []string{},
			"summaryDetails":               map[string]any{"controls": map[string]any{}},
		}
		if concurrent {
			body["azureAmbiguousManifestIDs"] = []string{id}
		}
		if full {
			body["resources"] = []resourceEntry{{ResourceID: id, Source: &resourceSourceInfo{RelativePath: "pod.yaml"}}}
		}
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		return raw
	}
	for _, concurrent := range []bool{false, true} {
		for _, full := range []bool{false, true} {
			for _, g := range []Granularity{GranularityControl, GranularityEvidence} {
				for _, reverse := range []bool{false, true} {
					base, head := report(id0, "main", concurrent, full), report(id1, "release", concurrent, full)
					if reverse {
						base, head = head, base
					}
					cs, err := ComputeFromJSON(base, head, Options{Granularity: g})
					require.NoError(t, err)
					if concurrent {
						require.Empty(t, cs.Unchanged, "full=%t %s reverse=%t", full, g, reverse)
						require.Len(t, cs.New, 1)
						require.Len(t, cs.Resolved, 1)
					} else {
						require.Len(t, cs.Unchanged, 1, "full=%t %s reverse=%t", full, g, reverse)
					}
				}
			}
		}
	}
}
