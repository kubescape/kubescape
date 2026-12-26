package diff

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureResultsOnlyIdentity(t *testing.T) {
	const (
		a0   = "path=1/api=/v1/default/Pod/demo"
		a1   = "path=2/api=/v1/default/Pod/demo"
		q0   = "path=3/api=/v1/default/Pod/demo"
		q1   = "path=4/api=/v1/default/Pod/demo"
		peer = "path=5/api=/v1/default/Pod/demo"
	)
	report := func(stable, aliases map[string]string, ids ...string) []byte {
		var results []resultEntry
		for _, id := range ids {
			ctrl := makeControl("C-0017", "test", "failed")
			ctrl.Rules = []ruleEntry{{Name: "test", Status: "failed", Paths: []evidencePath{{ResourceID: id, FailedPath: "spec.test"}}}}
			results = append(results, makeResult(id, ctrl))
		}
		body := map[string]any{"results": results, "summaryDetails": map[string]any{"controls": map[string]any{}}}
		if stable != nil {
			body["azureManifestIDs"] = stable
		}
		if aliases != nil {
			body["legacyAzureResourceIDs"] = aliases
		}
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return data
	}
	azure := report(map[string]string{q0: "A"}, nil, q0)
	for _, tc := range []struct {
		name                  string
		base, head            []byte
		added, resolved, same int
	}{
		{"duplicate documents", report(map[string]string{a0: "A", a1: "A"}, nil, a0, a1),
			report(map[string]string{q0: "A", q1: "A", peer: "B"}, map[string]string{q0: a0, q1: a1, peer: a0}, q0, q1, peer), 1, 0, 2},
		{"known local", azure, report(map[string]string{}, nil, q0), 1, 1, 0},
		{"older report", azure, report(nil, nil, q0), 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, g := range []Granularity{GranularityControl, GranularityEvidence} {
				for _, reverse := range []bool{false, true} {
					base, head, added, resolved := tc.base, tc.head, tc.added, tc.resolved
					if reverse {
						base, head, added, resolved = head, base, resolved, added
					}
					cs, err := ComputeFromJSON(base, head, Options{Granularity: g})
					require.NoError(t, err)
					t.Logf("%s reverse=%t: %d new, %d resolved, %d unchanged", g, reverse, len(cs.New), len(cs.Resolved), len(cs.Unchanged))
					require.Len(t, cs.New, added)
					require.Len(t, cs.Resolved, resolved)
					require.Len(t, cs.Unchanged, tc.same)
					require.Empty(t, cs.Incomparable)
					if tc.same == 2 && !reverse {
						require.Equal(t, peer, cs.New[0].ResourceID)
					}
				}
			}
		})
	}
}

func TestAzureEvidenceReassignment(t *testing.T) {
	const id = "path=9/api=/v1/default/Pod/demo"
	report := func(stable map[string]string) []byte {
		ctrl := makeControl("C-0017", "test", "failed")
		ctrl.Rules = []ruleEntry{{Name: "test", Status: "failed", Paths: []evidencePath{{ResourceID: id, FailedPath: "spec.test"}}}}
		raw, err := json.Marshal(map[string]any{"results": []resultEntry{makeResult("parent", ctrl)}, "azureManifestIDs": stable, "summaryDetails": map[string]any{"controls": map[string]any{}}})
		require.NoError(t, err)
		return raw
	}
	base, head := report(map[string]string{id: "A"}), report(map[string]string{})
	cs, err := ComputeFromJSON(base, head, Options{Granularity: GranularityEvidence})
	require.NoError(t, err)
	require.Empty(t, cs.Unchanged)
	require.Len(t, cs.New, 1)
	require.Len(t, cs.Resolved, 1)
}
