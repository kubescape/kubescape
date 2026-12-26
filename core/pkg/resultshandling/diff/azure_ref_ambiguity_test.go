package diff

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureFilteredSameRefDocuments(t *testing.T) {
	report := func(id string, marker any) []byte {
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
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return data
	}
	for _, tc := range []struct {
		name      string
		marker    func(string) any
		unchanged int
	}{
		{"duplicate documents", func(id string) any { return []string{id} }, 0},
		{"older filtered report", func(string) any { return nil }, 0},
		{"unique within ref", func(string) any { return []string{} }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, granularity := range []Granularity{GranularityControl, GranularityEvidence} {
				for _, reverse := range []bool{false, true} {
					base, head := "doc0", "doc1"
					if reverse {
						base, head = head, base
					}
					cs, err := ComputeFromJSON(report(base, tc.marker(base)), report(head, tc.marker(head)), Options{Granularity: granularity})
					require.NoError(t, err)
					require.Len(t, cs.Unchanged, tc.unchanged, "%s reverse=%v", granularity, reverse)
					if tc.unchanged == 0 {
						require.Len(t, cs.New, 1)
						require.Len(t, cs.Resolved, 1)
					}
				}
			}
		})
	}
}
