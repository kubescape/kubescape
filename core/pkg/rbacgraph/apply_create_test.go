package rbacgraph

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// Server-side apply creates a missing object with a patch request, and the API
// server authorizes that create with the object's own name. So create and patch
// narrowed to a common name create that Pod or Job, with any service account.
func TestAssignServiceAccount_ApplyCreatesNamedPodOrJob(t *testing.T) {
	core, pods := []string{""}, []string{"pods"}
	batch, jobs := []string{"batch"}, []string{"jobs"}
	for _, tt := range []struct {
		name  string
		rules []rbacv1.PolicyRule
		want  bool
	}{
		{
			name:  "create and patch one named pod in one rule",
			rules: []rbacv1.PolicyRule{rule(core, pods, []string{"create", "patch"}, []string{"debug-shell"})},
			want:  true,
		},
		{
			name: "named create with an unrestricted patch",
			rules: []rbacv1.PolicyRule{
				rule(core, pods, []string{"create"}, []string{"debug-shell"}),
				rule(core, pods, []string{"get", "patch"}, nil),
			},
			want: true,
		},
		{
			name: "named create and patch on jobs",
			rules: []rbacv1.PolicyRule{
				rule(batch, jobs, []string{"create"}, []string{"migrate"}),
				rule(batch, jobs, []string{"patch"}, []string{"migrate"}),
			},
			want: true,
		},
		{
			name:  "wildcard verb covers both",
			rules: []rbacv1.PolicyRule{rule(core, pods, []string{"*"}, []string{"debug-shell"})},
			want:  true,
		},
		{
			name: "create and patch on different names",
			rules: []rbacv1.PolicyRule{
				rule(core, pods, []string{"create"}, []string{"debug-shell"}),
				rule(core, pods, []string{"patch"}, []string{"other-pod"}),
			},
			want: false,
		},
		{
			name:  "named create alone",
			rules: []rbacv1.PolicyRule{rule(core, pods, []string{"create", "get"}, []string{"debug-shell"})},
			want:  false,
		},
		{
			name: "create narrowed to a literal star",
			rules: []rbacv1.PolicyRule{
				rule(core, pods, []string{"create"}, []string{"*"}),
				rule(core, pods, []string{"patch"}, nil),
			},
			want: false,
		},
		{
			name: "patch on another resource",
			rules: []rbacv1.PolicyRule{
				rule(core, pods, []string{"create"}, []string{"debug-shell"}),
				rule(core, []string{"configmaps"}, []string{"patch"}, []string{"debug-shell"}),
			},
			want: false,
		},
		{
			name: "jobs create paired with a pods patch",
			rules: []rbacv1.PolicyRule{
				rule(batch, jobs, []string{"create"}, []string{"migrate"}),
				rule(core, pods, []string{"patch"}, []string{"migrate"}),
			},
			want: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			targets := assignTargets(workloadFixture(tt.rules...), sa("prod", "attacker"))
			edge, got := targets["prod/privileged"]
			if got != tt.want {
				t.Fatalf("edge to prod/privileged = %v, want %v (targets %v)", got, tt.want, targets)
			}
			if got && !strings.Contains(edge.Detail, "through server-side apply (named objects only)") {
				t.Errorf("detail %q does not name the apply route", edge.Detail)
			}
			if _, leaked := targets["other/privileged"]; leaked {
				t.Errorf("a Role in prod produced an edge into namespace other: %v", targets)
			}
		})
	}
}

// A plain create already reaches every name, so the apply route is not listed
// next to it.
func TestAssignServiceAccount_PlainCreateIsNotAlsoReportedAsApply(t *testing.T) {
	idx := workloadFixture(rule([]string{""}, []string{"pods"}, []string{"create", "patch"}, nil))
	edge, ok := assignTargets(idx, sa("prod", "attacker"))["prod/privileged"]
	if !ok {
		t.Fatal("unrestricted create pods produced no edge")
	}
	if strings.Contains(edge.Detail, "server-side apply") {
		t.Errorf("detail %q lists the apply route next to a plain create", edge.Detail)
	}
}

// The create and the patch only pair up where both are in effect: a
// cluster-wide patch reaches the namespace of a namespaced create, but a patch
// held only in another namespace does not.
func TestAssignServiceAccount_ApplyPairsRulesOnlyWhereBothApply(t *testing.T) {
	create := rule([]string{""}, []string{"pods"}, []string{"create"}, []string{"debug-shell"})
	patch := rule([]string{""}, []string{"pods"}, []string{"patch"}, []string{"debug-shell"})
	attacker := saSubject("prod", "attacker")
	accounts := []corev1.ServiceAccount{saObj("prod", "attacker"), saObj("prod", "privileged"), saObj("other", "privileged")}

	t.Run("cluster-wide patch", func(t *testing.T) {
		idx := NewIndex(
			[]rbacv1.Role{role("prod", "creator", create)},
			[]rbacv1.ClusterRole{clusterRole("patcher", patch)},
			[]rbacv1.RoleBinding{roleBinding("prod", "creator", "Role", "creator", attacker)},
			[]rbacv1.ClusterRoleBinding{clusterRoleBinding("patcher", "patcher", attacker)},
			accounts,
		)
		targets := assignTargets(idx, sa("prod", "attacker"))
		if _, ok := targets["prod/privileged"]; !ok {
			t.Errorf("named create in prod with a cluster-wide patch produced no edge: %v", targets)
		}
		if _, leaked := targets["other/privileged"]; leaked {
			t.Errorf("create is only held in prod, but an edge reached namespace other: %v", targets)
		}
	})

	t.Run("patch in another namespace", func(t *testing.T) {
		idx := NewIndex(
			[]rbacv1.Role{role("prod", "creator", create), role("other", "patcher", patch)},
			nil,
			[]rbacv1.RoleBinding{
				roleBinding("prod", "creator", "Role", "creator", attacker),
				roleBinding("other", "patcher", "Role", "patcher", attacker),
			},
			nil,
			accounts,
		)
		if targets := assignTargets(idx, sa("prod", "attacker")); len(targets) != 0 {
			t.Errorf("create and patch held in different namespaces produced edges: %v", targets)
		}
	})
}

// The edge reaches the closure: a subject that can only apply one named pod in
// a namespace whose ServiceAccount is bound to cluster-admin becomes
// cluster-admin equivalent.
func TestAnalyzeEscalation_ApplyCreatedPodReachesPrivilegedServiceAccount(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "debugger", rule([]string{""}, []string{"pods"}, []string{"create", "patch"}, []string{"debug-shell"}))},
		[]rbacv1.ClusterRole{clusterRole("cluster-admin", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil))},
		[]rbacv1.RoleBinding{roleBinding("prod", "debugger", "Role", "debugger", saSubject("prod", "attacker"))},
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("admin", "cluster-admin", saSubject("prod", "privileged"))},
		[]corev1.ServiceAccount{saObj("prod", "attacker"), saObj("prod", "privileged")},
	)
	result := idx.AnalyzeEscalation(sa("prod", "attacker"))
	if !result.ClusterAdmin {
		t.Fatalf("ClusterAdmin = false, want true; Reached = %+v", result.Reached)
	}
	if len(result.Reached) != 1 || result.Reached[0].Edges[0].Primitive != PrimitiveAssignServiceAccount ||
		*result.Reached[0].Edges[0].ToSubject != sa("prod", "privileged") {
		t.Errorf("Reached = %+v, want one assign-serviceaccount path to prod/privileged", result.Reached)
	}
}
