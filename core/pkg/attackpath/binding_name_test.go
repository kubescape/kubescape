package attackpath

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// web-sa may bind two roles but create a binding under few names, and only
// bridge-b leads on to cluster-admin. When the graph cannot tell whether
// bridge-b gets a name, it has to say so rather than show no edge at all.
func TestBuildGraph_UnconfirmedBindingNameIsAnUncertainEdge(t *testing.T) {
	rbacRule := func(group, resource string, verbs []any, names ...any) any {
		r := map[string]any{"apiGroups": []any{group}, "resources": []any{resource}, "verbs": verbs}
		if len(names) > 0 {
			r["resourceNames"] = names
		}
		return r
	}
	clusterRole := func(name string, rules ...any) workloadinterface.IMetadata {
		return resource(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
			"metadata": map[string]any{"name": name}, "rules": rules,
		})
	}
	const rbacGroup = "rbac.authorization.k8s.io"
	harmless := rbacRule("", "configmaps", []any{"get"})
	mintRoot := rbacRule("", "serviceaccounts/token", []any{"create"}, "root")

	for _, tc := range []struct {
		name        string
		bridgeB     any
		bindingVerb []any
		names       []any // nil for any name
		complete    bool
		wantEdge    bool
		wantCertain bool
	}{
		{name: "the refused role leads to admin", bridgeB: mintRoot, bindingVerb: []any{"create", "patch"}, names: []any{"ops"}, complete: true, wantEdge: true},
		{name: "the refused role leads nowhere", bridgeB: harmless, bindingVerb: []any{"create", "patch"}, names: []any{"ops"}, complete: true},
		{name: "a name for each role", bridgeB: mintRoot, bindingVerb: []any{"create", "patch"}, names: []any{"ops", "more"}, complete: true, wantEdge: true, wantCertain: true},
		{name: "a binding may be missing from the snapshot", bridgeB: mintRoot, bindingVerb: []any{"create", "patch"}, names: []any{"ops", "more"}, wantEdge: true},
		{name: "a plain create needs no particular name", bridgeB: mintRoot, bindingVerb: []any{"create"}, wantEdge: true, wantCertain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resources := makeResources(
				fxService("shop", "web", "", map[string]any{"app": "web"}, fxServicePort(80, 8080)),
				fxIngress("shop", "web-ing", "shop.example.com", "web", 80),
				fxDeploy("shop", "web", "web-sa", map[string]any{"app": "web"}),
				fxServiceAccount("shop", "web-sa"),
				fxServiceAccount("ops", "root"),
				fxClusterAdminRole(),
				fxAdminBinding("root-admin", "ops", "root"),
				clusterRole("grants",
					rbacRule(rbacGroup, "clusterroles", []any{"bind"}, "bridge-a", "bridge-b"),
					rbacRule(rbacGroup, "clusterrolebindings", tc.bindingVerb, tc.names...)),
				clusterRole("bridge-a", harmless),
				clusterRole("bridge-b", tc.bridgeB),
				resource(map[string]any{
					"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
					"metadata": map[string]any{"name": "grants"},
					"roleRef":  map[string]any{"apiGroup": rbacGroup, "kind": "ClusterRole", "name": "grants"},
					"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web-sa", "namespace": "shop"}},
				}),
			)
			inputs := CollectInputs(resources)
			inputs.BindingInventoryComplete = tc.complete
			g := BuildGraph(resources, inputs, BuildOptions{})
			edges := g.Edges["ServiceAccount:shop/web-sa"]
			paths := FindPaths(g, SearchOptions{}).Paths
			if !tc.wantEdge {
				assert.Empty(t, edges)
				assert.Empty(t, paths)
				return
			}
			require.Len(t, edges, 1)
			assert.Equal(t, fxAdmin, edges[0].To)
			assert.Equal(t, tc.wantCertain, edges[0].Certain, edges[0].Evidence)
			require.Len(t, paths, 1)
			assert.Equal(t, tc.wantCertain, paths[0].Certain)
			if !tc.wantCertain {
				assert.Contains(t, edges[0].Evidence, "binding name")
			}
		})
	}
}
