package diff

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureConcurrentRefsDifferentFailures(t *testing.T) {
	report := func(failed string) []byte {
		ctrl := makeControl("C-0017", "test", "failed")
		ctrl.Rules = []ruleEntry{{Name: "test", Status: "failed", Paths: []evidencePath{{ResourceID: failed, FailedPath: "spec.test"}}}}
		body := map[string]any{
			"results":             []resultEntry{makeResult(failed, ctrl)},
			"azureManifestIDs":    map[string]string{"main": "repo", "release": "repo"},
			"azureRefManifestIDs": map[string]string{"main": "main-ref", "release": "release-ref"},
			"summaryDetails":      map[string]any{"controls": map[string]any{}},
		}
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return data
	}
	for _, g := range []Granularity{GranularityControl, GranularityEvidence} {
		t.Run(string(g), func(t *testing.T) {
			cs, err := ComputeFromJSON(report("main"), report("release"), Options{Granularity: g})
			require.NoError(t, err)
			require.Empty(t, cs.Unchanged)
			require.Len(t, cs.New, 1)
			require.Len(t, cs.Resolved, 1)
		})
	}
}

func TestAzureFilteredConcurrentRefsDifferentFailures(t *testing.T) {
	report := func(failed string) []byte {
		ctrl := makeControl("C-0017", "test", "failed")
		body := map[string]any{
			"results":                   []resultEntry{makeResult(failed, ctrl)},
			"azureManifestIDs":          map[string]string{failed: "repo"},
			"azureRefManifestIDs":       map[string]string{failed: failed},
			"azureAmbiguousManifestIDs": []string{failed},
			"summaryDetails":            map[string]any{"controls": map[string]any{}},
		}
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return data
	}
	cs, err := ComputeFromJSON(report("main"), report("release"), Options{})
	require.NoError(t, err)
	require.Empty(t, cs.Unchanged)
	require.Len(t, cs.New, 1)
	require.Len(t, cs.Resolved, 1)
}

func TestAzureFilteredLegacySplitIsAmbiguous(t *testing.T) {
	result := func(id string) resultEntry { return makeResult(id, makeControl("C-0017", "test", "failed")) }
	encode := func(body map[string]any) []byte {
		body["summaryDetails"] = map[string]any{"controls": map[string]any{}}
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return data
	}
	base := encode(map[string]any{"results": []resultEntry{result("old")}})
	head := encode(map[string]any{"results": []resultEntry{result("new")}, "legacyAzureResourceIDs": map[string]string{"new": "old"}, "azureAmbiguousLegacyIDs": []string{"new"}})
	cs, err := ComputeFromJSON(base, head, Options{})
	require.NoError(t, err)
	require.Empty(t, cs.Unchanged)
	require.Empty(t, cs.New)
	require.Empty(t, cs.Resolved)
	require.Len(t, cs.Incomparable, 2)
}
