package rbacgraph

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAnalyzeEscalation_FiniteBindGrantLeavesReachabilityEmptyAndRecordsProvenance(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("prod", "secret-reader", rule([]string{""}, []string{"secrets"}, []string{"get", "list"}, nil)),
			role("prod", "binder", rule([]string{"rbac.authorization.k8s.io"}, []string{"roles"}, []string{"bind"}, []string{"secret-reader"})),
			role("prod", "rb-creator", rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)),
		},
		nil,
		[]rbacv1.RoleBinding{
			roleBinding("prod", "rb1", "Role", "binder", saSubject("prod", "api")),
			roleBinding("prod", "rb2", "Role", "rb-creator", saSubject("prod", "api")),
		},
		nil,
		nil,
	)

	result := idx.AnalyzeEscalation(sa("prod", "api"))

	if len(result.Reached) != 0 || len(result.Unbounded) != 0 || result.ClusterAdmin || result.Truncated {
		t.Fatalf("Reached/Unbounded/ClusterAdmin/Truncated = %d/%d/%v/%v, want 0/0/false/false", len(result.Reached), len(result.Unbounded), result.ClusterAdmin, result.Truncated)
	}
	if len(result.Granted) != 1 {
		t.Fatalf("Granted = %+v, want exactly one grant", result.Granted)
	}
	g := result.Granted[0]
	if g.Subject != sa("prod", "api") || g.Edge.Primitive != PrimitiveBindVerb || g.Edge.Scope != "prod" ||
		g.Edge.Target == nil || *g.Edge.Target != (RoleTarget{Kind: "Role", Namespace: "prod", Name: "secret-reader"}) {
		t.Errorf("Granted[0] = %+v, want bind-verb of Role prod/secret-reader by prod/api", g)
	}
	if len(g.Edge.GrantedRules) != 1 || g.Edge.GrantedRules[0].Namespace != "prod" {
		t.Errorf("GrantedRules = %+v, want the secret-reader rule confined to prod", g.Edge.GrantedRules)
	}
}

func TestAnalyzeEscalation_DirectRulesAreNotReportedAsGranted(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "r", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "rb", "Role", "r", saSubject("prod", "api"))},
		nil,
		nil,
	)
	if got := idx.AnalyzeEscalation(sa("prod", "api")).Granted; len(got) != 0 {
		t.Errorf("Granted = %+v, want none: a direct rule is not a grant", got)
	}
}

func TestAnalyzeEscalation_GrantedIsSortedAndDeduplicated(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("prod", "zeta", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
			role("prod", "alpha", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
			role("prod", "binder", rule([]string{"rbac.authorization.k8s.io"}, []string{"roles"}, []string{"bind"}, []string{"zeta", "alpha"})),
			role("prod", "rb-creator", rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil)),
		},
		nil,
		[]rbacv1.RoleBinding{
			roleBinding("prod", "rb1", "Role", "binder", saSubject("prod", "api")),
			roleBinding("prod", "rb2", "Role", "rb-creator", saSubject("prod", "api")),
		},
		nil,
		nil,
	)

	var first []string
	for i := 0; i < 5; i++ {
		var names []string
		for _, g := range idx.AnalyzeEscalation(sa("prod", "api")).Granted {
			names = append(names, g.Edge.Target.Name)
		}
		if i == 0 {
			first = names
			continue
		}
		if len(names) != len(first) {
			t.Fatalf("run %d: %v, want %v", i, names, first)
		}
		for j := range names {
			if names[j] != first[j] {
				t.Fatalf("run %d: %v, want %v", i, names, first)
			}
		}
	}
	if len(first) != 2 || first[0] != "alpha" || first[1] != "zeta" {
		t.Errorf("Granted targets = %v, want [alpha zeta]", first)
	}
}

func TestHasServiceAccount(t *testing.T) {
	idx := NewIndex(nil, nil, nil, nil, []corev1.ServiceAccount{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "web"}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "api"}},
	})
	cases := []struct {
		ns, name string
		want     bool
	}{
		{"a", "web", true},
		{"a", "api", true},
		{"b", "web", false},
		{"a", "missing", false},
		{"", "web", false},
	}
	for _, c := range cases {
		if got := idx.HasServiceAccount(c.ns, c.name); got != c.want {
			t.Errorf("HasServiceAccount(%q, %q) = %v, want %v", c.ns, c.name, got, c.want)
		}
	}
}

func TestAnalyzeEscalation_ClusterAdminPathPreservesGrantProvenance(t *testing.T) {
	adminCR := clusterRole("cluster-admin", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil))
	bindAdminCR := clusterRole("bind-cluster-admin",
		rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"cluster-admin"}),
		rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"create"}, nil),
	)

	t.Run("reached identity acquires cluster-admin via finite bind grant", func(t *testing.T) {
		impCR := clusterRole("impersonate-helper",
			rule([]string{""}, []string{"serviceaccounts"}, []string{"impersonate"}, []string{"helper"}),
		)
		idx := NewIndex(
			nil,
			[]rbacv1.ClusterRole{adminCR, bindAdminCR, impCR},
			nil,
			[]rbacv1.ClusterRoleBinding{
				clusterRoleBinding("bind-imp", "impersonate-helper", saSubject("prod", "attacker")),
				clusterRoleBinding("bind-admin-binder", "bind-cluster-admin", saSubject("prod", "helper")),
			},
			nil,
		)

		res := idx.AnalyzeEscalation(sa("prod", "attacker"))
		if !res.ClusterAdmin {
			t.Fatalf("expected ClusterAdmin=true")
		}
		if len(res.Reached) != 1 || len(res.Reached[0].Edges) != 1 || res.Reached[0].Edges[0].Primitive != PrimitiveImpersonate {
			t.Fatalf("Reached = %+v, want single impersonate hop to helper", res.Reached)
		}
		if res.ClusterAdminPath == nil || len(res.ClusterAdminPath.Edges) != 2 {
			t.Fatalf("ClusterAdminPath = %+v, want 2 edges (impersonate -> bind-verb)", res.ClusterAdminPath)
		}
		if res.ClusterAdminPath.Edges[0].Primitive != PrimitiveImpersonate ||
			res.ClusterAdminPath.Edges[1].Primitive != PrimitiveBindVerb ||
			res.ClusterAdminPath.Edges[1].Target == nil ||
			*res.ClusterAdminPath.Edges[1].Target != (RoleTarget{Kind: "ClusterRole", Name: "cluster-admin"}) {
			t.Fatalf("ClusterAdminPath.Edges = %+v, want [impersonate -> bind-verb(ClusterRole/cluster-admin)]", res.ClusterAdminPath.Edges)
		}
	})

	t.Run("grant needed along path before reaching identity that binds cluster-admin", func(t *testing.T) {
		idx := NewIndex(
			[]rbacv1.Role{
				role("prod", "pod-creator", rule([]string{""}, []string{"pods"}, []string{"create"}, nil)),
				role("prod", "bind-pod-creator",
					rule([]string{"rbac.authorization.k8s.io"}, []string{"roles"}, []string{"bind"}, []string{"pod-creator"}),
					rule([]string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, nil),
				),
			},
			[]rbacv1.ClusterRole{adminCR, bindAdminCR},
			[]rbacv1.RoleBinding{
				roleBinding("prod", "rb-bind-pod-creator", "Role", "bind-pod-creator", saSubject("prod", "attacker")),
			},
			[]rbacv1.ClusterRoleBinding{
				clusterRoleBinding("bind-admin-binder", "bind-cluster-admin", saSubject("prod", "helper")),
			},
			[]corev1.ServiceAccount{
				{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "attacker"}},
				{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "helper"}},
			},
		)

		res := idx.AnalyzeEscalation(sa("prod", "attacker"))
		if !res.ClusterAdmin {
			t.Fatalf("expected ClusterAdmin=true")
		}
		if res.ClusterAdminPath == nil || len(res.ClusterAdminPath.Edges) != 3 {
			t.Fatalf("ClusterAdminPath = %+v, want 3 edges (bind-verb -> assign-serviceaccount -> bind-verb)", res.ClusterAdminPath)
		}
		got := []EscalationPrimitive{
			res.ClusterAdminPath.Edges[0].Primitive,
			res.ClusterAdminPath.Edges[1].Primitive,
			res.ClusterAdminPath.Edges[2].Primitive,
		}
		want := []EscalationPrimitive{PrimitiveBindVerb, PrimitiveAssignServiceAccount, PrimitiveBindVerb}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("ClusterAdminPath primitives = %v, want %v (edges: %+v)", got, want, res.ClusterAdminPath.Edges)
			}
		}
		if res.ClusterAdminPath.Edges[0].Target == nil || res.ClusterAdminPath.Edges[0].Target.Name != "pod-creator" {
			t.Errorf("first grant target = %+v, want pod-creator", res.ClusterAdminPath.Edges[0].Target)
		}
		if res.ClusterAdminPath.Edges[2].Target == nil || res.ClusterAdminPath.Edges[2].Target.Name != "cluster-admin" {
			t.Errorf("final grant target = %+v, want cluster-admin", res.ClusterAdminPath.Edges[2].Target)
		}
	})

	t.Run("direct finite bind grant records provenance without identity hops", func(t *testing.T) {
		idx := NewIndex(
			nil,
			[]rbacv1.ClusterRole{adminCR, bindAdminCR},
			nil,
			[]rbacv1.ClusterRoleBinding{
				clusterRoleBinding("bind-admin-binder", "bind-cluster-admin", saSubject("prod", "attacker")),
			},
			nil,
		)

		res := idx.AnalyzeEscalation(sa("prod", "attacker"))
		if !res.ClusterAdmin || len(res.Reached) != 0 {
			t.Fatalf("ClusterAdmin=%v Reached=%+v, want true / empty", res.ClusterAdmin, res.Reached)
		}
		if res.ClusterAdminPath == nil || len(res.ClusterAdminPath.Edges) != 1 ||
			res.ClusterAdminPath.Edges[0].Primitive != PrimitiveBindVerb {
			t.Fatalf("ClusterAdminPath = %+v, want single bind-verb edge", res.ClusterAdminPath)
		}
	})

	t.Run("shared rewrite propagates owner prerequisite provenance to acquiring identity", func(t *testing.T) {
		victimCR := clusterRole("victim",
			rule([]string{""}, []string{"pods"}, []string{"get"}, nil),
		)
		rewritePowerCR := clusterRole("rewrite-power",
			rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"escalate", "update"}, []string{"victim"}),
		)
		bindRewritePowerCR := clusterRole("bind-rewrite-power",
			rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, []string{"rewrite-power"}),
			rule([]string{"rbac.authorization.k8s.io"}, []string{"clusterrolebindings"}, []string{"update"}, []string{"existing-rewrite-power"}),
		)
		impAlphaBetaCR := clusterRole("impersonate-alpha-beta",
			rule([]string{""}, []string{"serviceaccounts"}, []string{"impersonate"}, []string{"alpha", "beta"}),
		)
		idx := NewIndex(
			nil,
			[]rbacv1.ClusterRole{victimCR, rewritePowerCR, bindRewritePowerCR, impAlphaBetaCR},
			nil,
			[]rbacv1.ClusterRoleBinding{
				clusterRoleBinding("bind-imp", "impersonate-alpha-beta", saSubject("prod", "attacker")),
				clusterRoleBinding("bind-alpha-power", "bind-rewrite-power", saSubject("prod", "alpha")),
				clusterRoleBinding("existing-rewrite-power", "rewrite-power", saSubject("prod", "nobody")),
				clusterRoleBinding("bind-beta-victim", "victim", saSubject("prod", "beta")),
			},
			[]corev1.ServiceAccount{
				{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "attacker"}},
				{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "alpha"}},
				{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "beta"}},
			},
		)

		res := idx.AnalyzeEscalation(sa("prod", "attacker"))
		if !res.ClusterAdmin {
			t.Fatalf("expected ClusterAdmin=true")
		}
		if res.ClusterAdminPath == nil || len(res.ClusterAdminPath.Edges) != 4 {
			t.Fatalf("ClusterAdminPath = %+v, want 4 edges (impersonate alpha -> bind rewrite-power -> impersonate beta -> escalate-verb victim)", res.ClusterAdminPath)
		}
		got := []EscalationPrimitive{
			res.ClusterAdminPath.Edges[0].Primitive,
			res.ClusterAdminPath.Edges[1].Primitive,
			res.ClusterAdminPath.Edges[2].Primitive,
			res.ClusterAdminPath.Edges[3].Primitive,
		}
		want := []EscalationPrimitive{PrimitiveImpersonate, PrimitiveBindVerb, PrimitiveImpersonate, PrimitiveEscalateVerb}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("ClusterAdminPath primitives = %v, want %v (edges: %+v)", got, want, res.ClusterAdminPath.Edges)
			}
		}
		if res.ClusterAdminPath.Edges[0].ToSubject == nil || res.ClusterAdminPath.Edges[0].ToSubject.Name != "alpha" {
			t.Errorf("step 0 target = %+v, want alpha", res.ClusterAdminPath.Edges[0].ToSubject)
		}
		if res.ClusterAdminPath.Edges[1].Target == nil || res.ClusterAdminPath.Edges[1].Target.Name != "rewrite-power" {
			t.Errorf("step 1 target = %+v, want rewrite-power", res.ClusterAdminPath.Edges[1].Target)
		}
		if res.ClusterAdminPath.Edges[2].ToSubject == nil || res.ClusterAdminPath.Edges[2].ToSubject.Name != "beta" {
			t.Errorf("step 2 target = %+v, want beta", res.ClusterAdminPath.Edges[2].ToSubject)
		}
		if res.ClusterAdminPath.Edges[3].Target == nil || res.ClusterAdminPath.Edges[3].Target.Name != "victim" {
			t.Errorf("step 3 target = %+v, want victim", res.ClusterAdminPath.Edges[3].Target)
		}
	})
}
