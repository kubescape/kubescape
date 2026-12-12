package attackpath

import (
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// escalatesEvidence builds the graph for items and returns the evidence of the
// web-sa -> cluster-admin edge on its single attack path.
func escalatesEvidence(t *testing.T, items []workloadinterface.IMetadata) string {
	t.Helper()
	_, r := fxBuild(items, BuildOptions{})
	require.Len(t, r.Paths, 1)
	for _, e := range r.Paths[0].Edges {
		if e.Kind == EdgeEscalates {
			t.Logf("evidence: %s", e.Evidence)
			return e.Evidence
		}
	}
	require.FailNow(t, "no escalates edge")
	return ""
}

// webExposed is an exposed Deployment running as shop/web-sa, plus extra.
func webExposed(extra ...workloadinterface.IMetadata) []workloadinterface.IMetadata {
	web := map[string]any{"app": "web"}
	return append([]workloadinterface.IMetadata{
		fxService("shop", "web", "ClusterIP", web, fxServicePort(80, 8080)),
		fxIngress("shop", "web-ing", "shop.example.com", "web", 80),
		fxDeploy("shop", "web", "web-sa", web),
		fxServiceAccount("shop", "web-sa"),
	}, extra...)
}

func bindWebSA(name string, rules []any) []workloadinterface.IMetadata {
	return []workloadinterface.IMetadata{
		resource(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
			"metadata": map[string]any{"name": name},
			"rules":    rules,
		}),
		resource(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "bind-" + name},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web-sa", "namespace": "shop"}},
		}),
	}
}

func TestEscalationEvidence_CitesWhatProvedClusterAdmin(t *testing.T) {
	// Impersonating any group reaches system:masters; rbacgraph counts that as
	// cluster-admin although web-sa holds no cluster-admin rule.
	t.Run("unbounded group impersonation", func(t *testing.T) {
		ev := escalatesEvidence(t, webExposed(bindWebSA("impersonator", []any{map[string]any{
			"apiGroups": []any{""}, "resources": []any{"users", "groups"}, "verbs": []any{"impersonate"},
		}})...))
		assert.Contains(t, ev, "impersonate")
		assert.NotContains(t, ev, "bound to cluster-admin-equivalent rules")
	})

	// Impersonating system:masters by name (with a user to impersonate, which
	// a group impersonation needs) reaches it through a concrete edge.
	t.Run("named system:masters impersonation", func(t *testing.T) {
		ev := escalatesEvidence(t, webExposed(bindWebSA("masters-impersonator", []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"users"}, "verbs": []any{"impersonate"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"groups"}, "verbs": []any{"impersonate"}, "resourceNames": []any{"system:masters"}},
		})...))
		assert.Contains(t, ev, `Group "system:masters"`)
		assert.NotContains(t, ev, "any User", "unbounded User impersonation proves nothing")
	})

	// web-sa can create pods in shop, so it can run as admin-sa or zz-sa. Only
	// admin-sa holds cluster-admin; zz-sa is reached last and holds nothing.
	t.Run("assign-serviceaccount names the admin SA", func(t *testing.T) {
		items := webExposed(
			fxServiceAccount("shop", "admin-sa"),
			fxServiceAccount("shop", "zz-sa"),
			fxClusterAdminRole(),
			fxAdminBinding("bind-admin-sa", "shop", "admin-sa"),
		)
		items = append(items, bindWebSA("pod-creator", []any{map[string]any{
			"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create"},
		}})...)
		ev := escalatesEvidence(t, items)
		assert.True(t, strings.Contains(ev, `"admin-sa"`), "evidence %q should name admin-sa", ev)
		assert.NotContains(t, ev, "zz-sa")
	})
}
