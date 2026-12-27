package diff

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureManifestContinuity(t *testing.T) {
	const a = "path=11/api=/v1/default/Pod/demo"
	const b = "path=22/api=/v1/default/Pod/demo"
	const c = "path=33/api=/v1/default/Pod/demo"
	report := func(id, file, anchor, legacy, stable string) map[string]any {
		obj := map[string]any{"sourcePath": anchor}
		if id == subjectBaseID || id == subjectHeadID {
			obj = map[string]any{"kind": "User", "name": "alice", "relatedObjects": []any{
				map[string]any{"kind": "ClusterRoleBinding", "metadata": map[string]string{"name": "bind"}, "sourcePath": anchor},
				map[string]any{"kind": "ClusterRole", "metadata": map[string]string{"name": "admin"}},
			}}
		}
		r := map[string]any{
			"resources":      []any{map[string]any{"resourceID": id, "source": map[string]string{"relativePath": file}, "object": obj}},
			"results":        []resultEntry{makeResult(id, makeControl("C-0017", "test", "failed"))},
			"summaryDetails": map[string]any{"controls": map[string]any{}},
		}
		if legacy != "" {
			r["legacyAzureResourceIDs"] = map[string]string{id: legacy}
		}
		if stable != "" {
			r["azureManifestIDs"] = map[string]string{id: stable}
		}
		return r
	}
	check := func(t *testing.T, base, head map[string]any, newCount, resolved, unchanged int) {
		t.Helper()
		left, err := json.Marshal(base)
		require.NoError(t, err)
		right, err := json.Marshal(head)
		require.NoError(t, err)
		for _, g := range []Granularity{GranularityControl, GranularityEvidence} {
			cs, err := ComputeFromJSON(left, right, Options{Granularity: g})
			require.NoError(t, err)
			require.Len(t, cs.New, newCount)
			require.Len(t, cs.Resolved, resolved)
			require.Len(t, cs.Unchanged, unchanged)
			require.Empty(t, cs.Incomparable)
		}
	}
	t.Run("binding index", func(t *testing.T) {
		check(t, report(subjectBaseID, "rbac.yaml", "dev.azure.com/o~a/r/rbac.yaml:0", "old0", ""), report(subjectHeadID, "rbac.yaml", "dev.azure.com/o~a/r/rbac.yaml:1", "old1", ""), 0, 0, 1)
	})
	t.Run("Windows to Linux", func(t *testing.T) {
		check(t, report(a, "pod.yaml", `dev.azure.com\o~a\r@main\pod.yaml:0`, "old0", ""), report(b, "pod.yaml", "dev.azure.com/o~a/r@main/pod.yaml:1", "old1", ""), 0, 0, 1)
	})
	t.Run("only head records a legacy alias", func(t *testing.T) {
		check(t, report(a, "pod.yaml", "pod.yaml:0", "", ""), report(b, "pod.yaml", "pod.yaml:1", "old1", ""), 0, 0, 1)
	})
	t.Run("only head qualified", func(t *testing.T) {
		base := report(a, "pod.yaml", "pod.yaml:0", "", "A")
		head := report(b, "pod.yaml", "dev.azure.com/o~a/r@main/pod.yaml:1", "old1", "A")
		head["results"] = append(head["results"].([]resultEntry), makeResult(c, makeControl("C-0017", "test", "failed")))
		head["azureManifestIDs"].(map[string]string)[c] = "B"
		head["legacyAzureResourceIDs"].(map[string]string)[c] = "old1"
		check(t, base, head, 1, 0, 1)
		check(t, head, base, 0, 1, 1)
	})
	t.Run("local takes Azure ID", func(t *testing.T) {
		base := report(a, "pod.yaml", "dev.azure.com/o~a/r/pod.yaml:0", "old", "A")
		head := report(b, "pod.yaml", "~azure-1/dev.azure.com/o~a/r/pod.yaml:0", "old", "A")
		head["results"] = []resultEntry{makeResult(b, makeControl("C-0017", "test", "passed")), makeResult(a, makeControl("C-0017", "test", "failed"))}
		local := report(a, "dev.azure.com/o~a/r/pod.yaml", "dev.azure.com/o~a/r/pod.yaml:0", "", "")
		head["resources"] = append(head["resources"].([]any), local["resources"].([]any)...)
		check(t, base, head, 1, 1, 0)
		check(t, head, base, 1, 1, 0)
		delete(base, "azureManifestIDs")
		delete(head, "azureManifestIDs")
		check(t, base, head, 1, 1, 0)
		check(t, head, base, 1, 1, 0)
	})
}
