package diff

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureIDReassignment(t *testing.T) {
	const (
		local         = "path=1/api=/v1/default/Pod/demo"
		projectA      = "path=2/api=/v1/default/Pod/demo"
		projectB      = "path=3/api=/v1/default/Pod/demo"
		movedA        = "path=4/api=/v1/default/Pod/demo"
		legacyFile    = "dev.azure.com/o/r@main/pod.yaml"
		qualifiedFile = "dev.azure.com/o~a/r@main/pod.yaml"
	)
	type pod struct{ id, file, project, status string }
	report := func(pods ...pod) []byte {
		var resources []resourceEntry
		var results []resultEntry
		stable, aliases := map[string]string{}, map[string]string{}
		for _, p := range pods {
			resources = append(resources, resourceEntry{ResourceID: p.id, Source: &resourceSourceInfo{RelativePath: p.file}})
			results = append(results, makeResult(p.id, makeControl("C-0017", "test", p.status)))
			if p.project != "" {
				stable[p.id] = p.project
				aliases[p.id] = local
			}
		}
		body := map[string]any{"resources": resources, "results": results, "summaryDetails": map[string]any{"controls": map[string]any{}}}
		if len(stable) > 0 {
			body["azureManifestIDs"] = stable
			body["legacyAzureResourceIDs"] = aliases
		}
		data, err := json.Marshal(body)
		require.NoError(t, err)
		return data
	}
	a := pod{projectA, "pod.yaml", "a", "failed"}
	b := pod{projectB, "pod.yaml", "b", "passed"}
	replacement := pod{projectA, qualifiedFile, "", "failed"}
	for _, tc := range []struct {
		name                string
		base, head          []byte
		newIDs, resolvedIDs []string
	}{
		{"moved Azure and removed local", report(a, b, pod{local, legacyFile, "", "failed"}), report(pod{movedA, "pod.yaml", "a", "passed"}, b, pod{projectA, qualifiedFile, "", "passed"}), nil, []string{projectA, local}},
		{"removed Azure with peer", report(a, b), report(replacement, b), []string{projectA}, []string{projectA}},
		{"removed last Azure", report(a), report(replacement), []string{projectA}, []string{projectA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids := func(changes []ControlChange) []string {
				var ids []string
				for _, c := range changes {
					ids = append(ids, c.ResourceID)
				}
				return ids
			}
			for _, g := range []Granularity{GranularityControl, GranularityEvidence} {
				for _, reverse := range []bool{false, true} {
					base, head, newIDs, resolvedIDs := tc.base, tc.head, tc.newIDs, tc.resolvedIDs
					if reverse {
						base, head, newIDs, resolvedIDs = head, base, resolvedIDs, newIDs
					}
					cs, err := ComputeFromJSON(base, head, Options{Granularity: g})
					require.NoError(t, err)
					t.Logf("%s reverse=%t: %d new, %d resolved, %d unchanged", g, reverse, len(cs.New), len(cs.Resolved), len(cs.Unchanged))
					require.ElementsMatch(t, newIDs, ids(cs.New))
					require.ElementsMatch(t, resolvedIDs, ids(cs.Resolved))
					require.Empty(t, cs.Unchanged)
					require.Empty(t, cs.Incomparable)
				}
			}
		})
	}
}
