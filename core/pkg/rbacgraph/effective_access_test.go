package rbacgraph

import (
	"encoding/json"
	"slices"
	"sync"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestEffectiveAccess_RoleBindingToRole(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "pod-reader", rule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil))},
		nil,
		[]rbacv1.RoleBinding{roleBinding("prod", "read-pods", "Role", "pod-reader", saSubject("prod", "api"))},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(sa("prod", "api"))
	if res.UnresolvedCount != 0 {
		t.Fatalf("UnresolvedCount = %d, want 0", res.UnresolvedCount)
	}
	if len(res.Grants) != 1 {
		t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
	}
	g := res.Grants[0]
	if g.Binding != (ObjectRef{APIVersion: rbacv1.SchemeGroupVersion.String(), Kind: "RoleBinding", Namespace: "prod", Name: "read-pods"}) {
		t.Errorf("Binding = %+v", g.Binding)
	}
	if g.RoleRef != (RoleTarget{Kind: "Role", Namespace: "prod", Name: "pod-reader"}) {
		t.Errorf("RoleRef = %+v", g.RoleRef)
	}
	if g.ScopeKind != ScopeNamespace || g.Scope != "prod" {
		t.Errorf("Scope = %s/%q, want namespace/prod", g.ScopeKind, g.Scope)
	}
	if g.GrantSource != GrantSourceDirect {
		t.Errorf("GrantSource = %q, want direct", g.GrantSource)
	}
	if !g.Resolved || g.ResolutionStatus != ResolutionResolved {
		t.Errorf("Resolved/Status = %v/%q, want true/resolved", g.Resolved, g.ResolutionStatus)
	}
	if len(g.Rules) != 1 || !slices.Equal(g.Rules[0].Verbs, []string{"get", "list"}) {
		t.Errorf("Rules = %+v, want [get list] on pods", g.Rules)
	}
	if len(res.Permissions) != 1 || len(res.Permissions[0].Evidence) != 1 {
		t.Fatalf("Permissions = %+v, want 1 permission with 1 evidence entry", res.Permissions)
	}
}

func TestEffectiveAccess_RoleBindingToClusterRolePreservesNamespaceScope(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("edit", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil))},
		[]rbacv1.RoleBinding{roleBinding("staging", "edit-staging", "ClusterRole", "edit", saSubject("staging", "deployer"))},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(sa("staging", "deployer"))
	if len(res.Grants) != 1 {
		t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
	}
	g := res.Grants[0]
	if g.ScopeKind != ScopeNamespace || g.Scope != "staging" {
		t.Fatalf("RoleBinding->ClusterRole must stay namespace-scoped, got %s/%q", g.ScopeKind, g.Scope)
	}
	if g.RoleRef != (RoleTarget{Kind: "ClusterRole", Namespace: "", Name: "edit"}) {
		t.Errorf("RoleRef = %+v, want ClusterRole edit with empty namespace", g.RoleRef)
	}
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1", len(res.Permissions))
	}
	p := res.Permissions[0]
	if p.ScopeKind != ScopeNamespace || p.Scope != "staging" {
		t.Errorf("Permission Scope = %s/%q, want namespace/staging", p.ScopeKind, p.Scope)
	}
	if !p.WildcardAPIGroups || !p.WildcardResources || !p.WildcardVerbs {
		t.Errorf("wildcards = (%v, %v, %v), want all true", p.WildcardAPIGroups, p.WildcardResources, p.WildcardVerbs)
	}
}

func TestEffectiveAccess_ClusterRoleBindingToClusterRole(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{clusterRole("node-reader", rule([]string{""}, []string{"nodes"}, []string{"get"}, nil))},
		nil,
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("read-nodes", "node-reader", userSubject("alice"))},
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Grants) != 1 {
		t.Fatalf("len(Grants) = %d, want 1", len(res.Grants))
	}
	g := res.Grants[0]
	if g.ScopeKind != ScopeCluster || g.Scope != "" {
		t.Errorf("Scope = %s/%q, want cluster/\"\"", g.ScopeKind, g.Scope)
	}
	if g.Binding.Kind != "ClusterRoleBinding" || g.Binding.Namespace != "" || g.Binding.Name != "read-nodes" {
		t.Errorf("Binding = %+v", g.Binding)
	}
	if g.GrantSource != GrantSourceDirect {
		t.Errorf("GrantSource = %q, want direct", g.GrantSource)
	}
}

func TestEffectiveAccess_MultipleBindingsAndDeduplicationPreservesEvidence(t *testing.T) {
	duplicateRule := rule([]string{""}, []string{"pods"}, []string{"list", "get", "get"}, nil)
	idx := NewIndex(
		[]rbacv1.Role{
			role("prod", "r1", duplicateRule, rule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil)),
			role("prod", "r2", rule([]string{""}, []string{"pods"}, []string{"get", "list"}, nil)),
		},
		nil,
		[]rbacv1.RoleBinding{
			roleBinding("prod", "rb-direct", "Role", "r1", saSubject("prod", "api"), saSubject("prod", "api")),
			roleBinding("prod", "rb-group", "Role", "r2", groupSubject("system:serviceaccounts:prod")),
		},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(sa("prod", "api"))
	if len(res.Grants) != 2 {
		t.Fatalf("len(Grants) = %d, want 2", len(res.Grants))
	}
	// Sorted by binding name: rb-direct, rb-group.
	if res.Grants[0].Binding.Name != "rb-direct" || res.Grants[0].GrantSource != GrantSourceDirect {
		t.Errorf("Grants[0] = %s (%s), want rb-direct (direct)", res.Grants[0].Binding.Name, res.Grants[0].GrantSource)
	}
	if len(res.Grants[0].MatchedSubjects) != 1 {
		t.Errorf("MatchedSubjects = %+v, want deduplicated to 1", res.Grants[0].MatchedSubjects)
	}
	if len(res.Grants[0].Rules) != 1 || !slices.Equal(res.Grants[0].Rules[0].Verbs, []string{"get", "list"}) {
		t.Errorf("Grants[0].Rules = %+v, want 1 deduplicated canonical rule", res.Grants[0].Rules)
	}
	if res.Grants[1].Binding.Name != "rb-group" || res.Grants[1].GrantSource != GrantSourceGroup {
		t.Errorf("Grants[1] = %s (%s), want rb-group (group)", res.Grants[1].Binding.Name, res.Grants[1].GrantSource)
	}
	if !res.Grants[1].MatchedSubjects[0].ImplicitGroup {
		t.Errorf("expected ImplicitGroup=true for system:serviceaccounts:prod")
	}
	// Across both bindings, Permissions deduplicates to 1 entry with BOTH evidences.
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1 deduplicated permission", len(res.Permissions))
	}
	p := res.Permissions[0]
	if p.GrantSource != GrantSourceDirect {
		t.Errorf("merged GrantSource = %q, want direct", p.GrantSource)
	}
	if len(p.Evidence) != 2 {
		t.Fatalf("len(Evidence) = %d, want 2", len(p.Evidence))
	}
	if p.Evidence[0].Binding.Name != "rb-direct" || p.Evidence[1].Binding.Name != "rb-group" {
		t.Errorf("Evidence bindings = [%s, %s], want [rb-direct, rb-group]", p.Evidence[0].Binding.Name, p.Evidence[1].Binding.Name)
	}
}

func TestEffectiveAccess_SubjectsAndImplicitGroups(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("dev", "dev-role", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		},
		[]rbacv1.ClusterRole{
			clusterRole("auth-role", rule([]string{""}, []string{"namespaces"}, []string{"list"}, nil)),
			clusterRole("anon-role", rule([]string{""}, []string{"healthz"}, []string{"get"}, nil)),
			clusterRole("group-role", rule([]string{""}, []string{"deployments"}, []string{"get"}, nil)),
		},
		[]rbacv1.RoleBinding{
			// Unqualified SA subject defaults to binding namespace.
			roleBinding("dev", "rb-unqualified-sa", "Role", "dev-role", rbacv1.Subject{Kind: "ServiceAccount", Name: "worker"}),
			// User subject carrying SA username matches SA directly.
			roleBinding("dev", "rb-sa-username", "Role", "dev-role", userSubject("system:serviceaccount:dev:worker")),
		},
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding("crb-unqualified-sa", "auth-role", rbacv1.Subject{Kind: "ServiceAccount", Name: "worker"}),
			clusterRoleBinding("crb-auth", "auth-role", groupSubject("system:authenticated")),
			clusterRoleBinding("crb-anon", "anon-role", groupSubject("system:unauthenticated")),
			clusterRoleBinding("crb-devs", "group-role", groupSubject("developers")),
		},
		nil,
	)

	// ServiceAccount dev/worker gets unqualified SA binding (with EffectiveNamespace), username match, and system:authenticated.
	saRes := idx.EffectiveAccess(sa("dev", "worker"))
	if len(saRes.Grants) != 3 {
		t.Fatalf("SA grants = %d, want 3 (unqualified CRB must not match): %+v", len(saRes.Grants), saRes.Grants)
	}
	for _, g := range saRes.Grants {
		switch g.Binding.Name {
		case "crb-auth":
			if g.GrantSource != GrantSourceGroup || !g.MatchedSubjects[0].ImplicitGroup {
				t.Errorf("crb-auth should be implicit group grant: %+v", g)
			}
		case "rb-unqualified-sa":
			if g.GrantSource != GrantSourceDirect || g.MatchedSubjects[0].EffectiveNamespace != "dev" {
				t.Errorf("rb-unqualified-sa should default EffectiveNamespace to dev: %+v", g)
			}
		case "rb-sa-username":
			if g.GrantSource != GrantSourceDirect || g.MatchedSubjects[0].Kind != "User" {
				t.Errorf("rb-sa-username should record matched User subject directly: %+v", g)
			}
		default:
			t.Errorf("unexpected binding %s", g.Binding.Name)
		}
	}

	// system:anonymous gets system:unauthenticated only, NOT system:authenticated.
	anonRes := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "system:anonymous"})
	if len(anonRes.Grants) != 1 || anonRes.Grants[0].Binding.Name != "crb-anon" || anonRes.Grants[0].GrantSource != GrantSourceGroup {
		t.Fatalf("anonymous grants = %+v, want only crb-anon (group)", anonRes.Grants)
	}

	// Direct query for Group developers returns crb-devs as direct to that queried group.
	grpRes := idx.EffectiveAccess(Subject{Kind: KindGroup, Name: "developers"})
	if len(grpRes.Grants) != 1 || grpRes.Grants[0].Binding.Name != "crb-devs" || grpRes.Grants[0].GrantSource != GrantSourceDirect {
		t.Fatalf("group grants = %+v, want only crb-devs (direct)", grpRes.Grants)
	}
}

func TestEffectiveAccess_WildcardsAndLiteralResourceNames(t *testing.T) {
	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{
			clusterRole("wild-verb", rule([]string{""}, []string{"pods"}, []string{"*"}, nil)),
			clusterRole("wild-res", rule([]string{""}, []string{"*"}, []string{"get"}, nil)),
			clusterRole("wild-subres", rule([]string{""}, []string{"*/status"}, []string{"get"}, nil)),
			clusterRole("wild-group", rule([]string{"*"}, []string{"deployments"}, []string{"get"}, nil)),
			// ResourceNames ["*"] is literal in Kubernetes RBAC, NOT a wildcard.
			clusterRole("literal-name", rule([]string{""}, []string{"secrets"}, []string{"get"}, []string{"*"})),
		},
		nil,
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding("b1", "wild-verb", userSubject("alice")),
			clusterRoleBinding("b2", "wild-res", userSubject("alice")),
			clusterRoleBinding("b3", "wild-subres", userSubject("alice")),
			clusterRoleBinding("b4", "wild-group", userSubject("alice")),
			clusterRoleBinding("b5", "literal-name", userSubject("alice")),
		},
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Permissions) != 5 {
		t.Fatalf("len(Permissions) = %d, want 5", len(res.Permissions))
	}
	byBinding := map[string]EffectivePermission{}
	for _, p := range res.Permissions {
		byBinding[p.Evidence[0].Binding.Name] = p
	}
	if !byBinding["b1"].WildcardVerbs || byBinding["b1"].WildcardResources || byBinding["b1"].WildcardAPIGroups {
		t.Errorf("b1 wildcards mismatch: %+v", byBinding["b1"])
	}
	if !byBinding["b2"].WildcardResources || byBinding["b2"].WildcardVerbs || byBinding["b2"].WildcardAPIGroups {
		t.Errorf("b2 wildcards mismatch: %+v", byBinding["b2"])
	}
	if !byBinding["b3"].WildcardResources {
		t.Errorf("b3 (*/status) should flag WildcardResources: %+v", byBinding["b3"])
	}
	if !byBinding["b4"].WildcardAPIGroups || byBinding["b4"].WildcardResources || byBinding["b4"].WildcardVerbs {
		t.Errorf("b4 wildcards mismatch: %+v", byBinding["b4"])
	}
	if byBinding["b5"].WildcardAPIGroups || byBinding["b5"].WildcardResources || byBinding["b5"].WildcardVerbs {
		t.Errorf("b5 resourceNames=['*'] must not be treated as wildcard: %+v", byBinding["b5"])
	}
}

func TestEffectiveAccess_UnresolvedEmptyAndInvalidData(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("ns-a", "empty-role")}, // empty rule list
		[]rbacv1.ClusterRole{clusterRole("secret-role", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))},
		[]rbacv1.RoleBinding{
			roleBinding("ns-a", "rb-empty", "Role", "empty-role", userSubject("alice")),
			roleBinding("ns-a", "rb-missing-role", "Role", "does-not-exist", userSubject("alice")),
			roleBinding("ns-a", "rb-missing-cr", "ClusterRole", "missing-cr", userSubject("alice")),
			roleBinding("ns-a", "rb-wrong-ns", "Role", "secret-role", userSubject("alice")),
			roleBinding("ns-a", "rb-bad-apigroup", "Role", "empty-role", userSubject("alice")),
			{
				ObjectMeta: metav1.ObjectMeta{Name: "rb-no-ns"},
				RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "secret-role", APIGroup: rbacv1.GroupName},
				Subjects:   []rbacv1.Subject{userSubject("alice")},
			},
			roleBinding("ns-b", "rb-other-ns", "Role", "empty-role", userSubject("alice")),
		},
		[]rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "crb-bad-kind"},
				RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "secret-role", APIGroup: rbacv1.GroupName},
				Subjects:   []rbacv1.Subject{userSubject("alice")},
			},
			clusterRoleBinding("crb-missing", "missing-cr", userSubject("alice")),
			clusterRoleBinding("crb-empty-ref", "", userSubject("alice")),
		},
		nil,
	)
	// Override apigroup on rb-bad-apigroup to test invalid roleRef APIGroup.
	for i := range idx.roleBindings {
		if idx.roleBindings[i].Name == "rb-bad-apigroup" {
			idx.roleBindings[i].RoleRef.APIGroup = "example.com"
		}
	}

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Permissions) != 0 {
		t.Fatalf("Permissions = %+v, want none", res.Permissions)
	}
	wantStatus := map[string]ResolutionStatus{
		"crb-bad-kind":    ResolutionInvalidRoleRef,
		"crb-empty-ref":   ResolutionInvalidRoleRef,
		"crb-missing":     ResolutionUnresolved,
		"rb-bad-apigroup": ResolutionInvalidRoleRef,
		"rb-empty":        ResolutionResolved,
		"rb-missing-cr":   ResolutionUnresolved,
		"rb-missing-role": ResolutionUnresolved,
		"rb-no-ns":        ResolutionMissingNamespace,
		"rb-other-ns":     ResolutionUnresolved,
		"rb-wrong-ns":     ResolutionUnresolved,
	}
	if len(res.Grants) != len(wantStatus) {
		t.Fatalf("len(Grants) = %d, want %d", len(res.Grants), len(wantStatus))
	}
	if res.UnresolvedCount != len(wantStatus)-1 {
		t.Errorf("UnresolvedCount = %d, want %d", res.UnresolvedCount, len(wantStatus)-1)
	}
	for _, g := range res.Grants {
		if g.ResolutionStatus != wantStatus[g.Binding.Name] {
			t.Errorf("%s status = %q, want %q", g.Binding.Name, g.ResolutionStatus, wantStatus[g.Binding.Name])
		}
		if g.Binding.Name == "rb-no-ns" && g.ScopeKind != ScopeUnknown {
			t.Errorf("namespace-less RoleBinding must have ScopeUnknown, got %q", g.ScopeKind)
		}
	}

	// Nil index and invalid subjects must return empty results safely.
	var nilIdx *Index
	if got := nilIdx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"}); len(got.Grants) != 0 || len(got.Permissions) != 0 {
		t.Errorf("nil index returned %+v", got)
	}
	for _, bad := range []Subject{
		{Kind: KindUser, Name: ""},
		{Kind: KindServiceAccount, Namespace: "", Name: "api"},
		{Kind: "Unknown", Name: "x"},
	} {
		if got := idx.EffectiveAccess(bad); len(got.Grants) != 0 || len(got.Permissions) != 0 {
			t.Errorf("invalid subject %+v returned %+v", bad, got)
		}
	}
}

func TestEffectiveAccess_NamespaceSeparation(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{
			role("ns-a", "reader", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
			role("ns-b", "reader", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		},
		nil,
		[]rbacv1.RoleBinding{
			roleBinding("ns-a", "rb-a", "Role", "reader", userSubject("alice")),
		},
		nil,
		nil,
	)

	res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"})
	if len(res.Permissions) != 1 {
		t.Fatalf("len(Permissions) = %d, want 1", len(res.Permissions))
	}
	p := res.Permissions[0]
	if p.ScopeKind != ScopeNamespace || p.Scope != "ns-a" || !slices.Equal(p.Rule.Resources, []string{"secrets"}) {
		t.Errorf("got %+v, want secrets scoped strictly to ns-a", p)
	}
}

func TestEffectiveAccess_DeterministicAndDoesNotMutateInput(t *testing.T) {
	verbs := []string{"watch", "get", "list"}
	r1 := role("prod", "r1", rule([]string{""}, []string{"pods"}, verbs, nil))
	r2 := role("prod", "r2", rule([]string{""}, []string{"services"}, []string{"get"}, nil))
	rb1 := roleBinding("prod", "rb1", "Role", "r1", userSubject("alice"))
	rb2 := roleBinding("prod", "rb2", "Role", "r2", userSubject("alice"))

	idxA := NewIndex([]rbacv1.Role{r1, r2}, nil, []rbacv1.RoleBinding{rb1, rb2}, nil, nil)
	idxB := NewIndex([]rbacv1.Role{r2, r1}, nil, []rbacv1.RoleBinding{rb2, rb1}, nil, nil)

	outA, err := json.Marshal(idxA.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"}))
	if err != nil {
		t.Fatalf("marshal A: %v", err)
	}
	outB, err := json.Marshal(idxB.EffectiveAccess(Subject{Kind: KindUser, Name: "alice"}))
	if err != nil {
		t.Fatalf("marshal B: %v", err)
	}
	if string(outA) != string(outB) {
		t.Fatalf("non-deterministic output:\nA=%s\nB=%s", outA, outB)
	}
	if !slices.Equal(verbs, []string{"watch", "get", "list"}) {
		t.Fatalf("input slice mutated: %v", verbs)
	}
}

func TestEffectiveAccess_ConcurrentReadsAreRaceFree(t *testing.T) {
	idx := NewIndex(
		[]rbacv1.Role{role("prod", "r", rule([]string{""}, []string{"pods"}, []string{"list", "get"}, nil))},
		[]rbacv1.ClusterRole{clusterRole("cr", rule([]string{""}, []string{"nodes"}, []string{"get"}, nil))},
		[]rbacv1.RoleBinding{roleBinding("prod", "rb", "Role", "r", saSubject("prod", "a"))},
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("crb", "cr", userSubject("bob"))},
		nil,
	)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if n%2 == 0 {
				res := idx.EffectiveAccess(sa("prod", "a"))
				if len(res.Permissions) != 1 || res.Permissions[0].Scope != "prod" {
					t.Errorf("unexpected SA result: %+v", res)
				}
			} else {
				res := idx.EffectiveAccess(Subject{Kind: KindUser, Name: "bob"})
				if len(res.Permissions) != 1 || res.Permissions[0].ScopeKind != ScopeCluster {
					t.Errorf("unexpected User result: %+v", res)
				}
			}
		}(i)
	}
	wg.Wait()
}
