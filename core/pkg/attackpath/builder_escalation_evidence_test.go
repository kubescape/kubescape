package attackpath

import (
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

func TestBuildGraph_EscalationEvidenceSkipsPermissionsUnconfirmed(t *testing.T) {
	web := map[string]any{"app": "web"}
	rewriteClusterRole := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "clusterrole-rewriter"},
		"rules": []any{map[string]any{
			"apiGroups":     []any{"rbac.authorization.k8s.io"},
			"resources":     []any{"clusterroles"},
			"verbs":         []any{"escalate", "update"},
			"resourceNames": []any{"unbound-role"},
		}},
	})
	unboundClusterRole := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "unbound-role"},
		"rules": []any{map[string]any{
			"apiGroups": []any{""},
			"resources": []any{"pods"},
			"verbs":     []any{"get"},
		}},
	})
	rewriteBinding := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "bind-rewriter"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "clusterrole-rewriter"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web-sa", "namespace": "shop"}},
	})
	createPodRole := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"name": "pod-creator", "namespace": "shop"},
		"rules": []any{map[string]any{
			"apiGroups": []any{""},
			"resources": []any{"pods"},
			"verbs":     []any{"create"},
		}},
	})
	createPodBinding := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": "bind-pod-creator", "namespace": "shop"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-creator"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web-sa", "namespace": "shop"}},
	})
	adminSA := fxServiceAccount("shop", "admin-sa")
	adminSABinding := fxAdminBinding("bind-admin-sa", "shop", "admin-sa")
	impersonateMastersRole := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "masters-impersonator"},
		"rules": []any{
			map[string]any{
				"apiGroups":     []any{""},
				"resources":     []any{"users"},
				"verbs":         []any{"impersonate"},
				"resourceNames": []any{"alice"},
			},
			map[string]any{
				"apiGroups":     []any{""},
				"resources":     []any{"groups"},
				"verbs":         []any{"impersonate"},
				"resourceNames": []any{"system:masters"},
			},
		},
	})
	impersonateMastersBinding := resource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "bind-masters-impersonator"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "masters-impersonator"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "web-sa", "namespace": "shop"}},
	})

	baseItems := []workloadinterface.IMetadata{
		fxService("shop", "web", "ClusterIP", web, fxServicePort(80, 8080)),
		fxIngress("shop", "web-ing", "shop.example.com", "web", 80),
		fxDeploy("shop", "web", "web-sa", web),
		fxServiceAccount("shop", "web-sa"),
		fxClusterAdminRole(),
		rewriteClusterRole,
		unboundClusterRole,
		rewriteBinding,
	}

	t.Run("unconfirmed clusterrole rewrite alone does not prove cluster-admin", func(t *testing.T) {
		_, r := fxBuild(baseItems, BuildOptions{})
		if len(r.Paths) != 0 {
			t.Fatalf("expected no path when clusterrole rewrite has no usable binding, got %+v", r.Paths)
		}
	})

	cases := []struct {
		name             string
		confirmedObjects []workloadinterface.IMetadata
		wantEvidenceSub  string
	}{
		{
			name:             "unconfirmed rewrite alongside confirmed assign-serviceaccount cites pod SA escalation",
			confirmedObjects: []workloadinterface.IMetadata{createPodRole, createPodBinding, adminSA, adminSABinding},
			wantEvidenceSub:  "assign-serviceaccount",
		},
		{
			name:             "unconfirmed rewrite alongside confirmed impersonate system:masters cites impersonation",
			confirmedObjects: []workloadinterface.IMetadata{impersonateMastersRole, impersonateMastersBinding},
			wantEvidenceSub:  "impersonate",
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			items := append(append([]workloadinterface.IMetadata{}, baseItems...), tt.confirmedObjects...)
			_, r := fxBuild(items, BuildOptions{})
			if len(r.Paths) != 1 {
				t.Fatalf("expected 1 path, got %d (%+v)", len(r.Paths), r)
			}
			var escEdge *Edge
			for i := range r.Paths[0].Edges {
				if r.Paths[0].Edges[i].Kind == EdgeEscalates {
					escEdge = &r.Paths[0].Edges[i]
					break
				}
			}
			if escEdge == nil {
				t.Fatalf("expected EdgeEscalates in path edges: %+v", r.Paths[0].Edges)
			}
			if strings.Contains(escEdge.Evidence, "no usable binding to acquire the rewritten permissions was established") {
				t.Fatalf("escalation evidence cited unconfirmed rewrite: %q", escEdge.Evidence)
			}
			if !strings.Contains(escEdge.Evidence, tt.wantEvidenceSub) {
				t.Errorf("escalation evidence = %q, want substring %q", escEdge.Evidence, tt.wantEvidenceSub)
			}
		})
	}
}
