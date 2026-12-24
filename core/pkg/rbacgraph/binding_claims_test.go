package rbacgraph

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// A named create gives one binding per name, and a roleRef is immutable, so a
// chain that needs two bindings needs two names.
func TestAnalyzeEscalation_ChainCannotUseOneBindingNameTwice(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	bindOn := func(name string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{name})
	}
	create := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	apply := []string{"create", "patch"}
	everything := rule([]string{"*"}, []string{"*"}, []string{"*"}, nil)

	for _, tc := range []struct {
		name      string
		grants    []rbacv1.PolicyRule
		wantAdmin bool
	}{
		{name: "bridge then admin with one name", grants: []rbacv1.PolicyRule{bindOn("bridge"), create("clusterrolebindings", apply, "ops")}},
		{name: "bridge then admin with two names", grants: []rbacv1.PolicyRule{bindOn("bridge"), create("clusterrolebindings", apply, "ops", "more")}, wantAdmin: true},
		{name: "bridge then admin with a plain create", grants: []rbacv1.PolicyRule{bindOn("bridge"), create("clusterrolebindings", []string{"create"})}, wantAdmin: true},
		{name: "one step to admin with one name", grants: []rbacv1.PolicyRule{bindOn("zz-admin"), create("clusterrolebindings", apply, "ops")}, wantAdmin: true},
		{name: "admin is preferred for the only name", grants: []rbacv1.PolicyRule{bindOn("bridge"), bindOn("zz-admin"), create("clusterrolebindings", apply, "ops")}, wantAdmin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := NewIndex(nil, []rbacv1.ClusterRole{
				clusterRole("grants", tc.grants...),
				clusterRole("bridge", bindOn("zz-admin")),
				clusterRole("zz-admin", everything),
			}, nil, []rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, nil)
			result := idx.AnalyzeEscalation(sa("dev", "attacker"))
			if result.ClusterAdmin != tc.wantAdmin {
				t.Fatalf("ClusterAdmin = %v, want %v\ngranted: %+v\nunbounded: %+v", result.ClusterAdmin, tc.wantAdmin, result.Granted, result.Unbounded)
			}
			if tc.wantAdmin {
				return
			}
			if len(result.Unbounded) != 1 || !result.Unbounded[0].Edge.PermissionsUnconfirmed {
				t.Errorf("Unbounded = %+v, want the second binding reported as unconfirmed", result.Unbounded)
			}
		})
	}
}

// The same holds for RoleBindings, and for a rewrite that needs a new binding.
func TestAnalyzeEscalation_OneBindingNameInANamespaceAndThroughRewrite(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	rbacRule := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	apply := []string{"create", "patch"}

	t.Run("RoleBinding", func(t *testing.T) {
		for _, names := range [][]string{{"ops"}, {"ops", "more"}} {
			idx := NewIndex(
				[]rbacv1.Role{role("prod", "apply", rbacRule("rolebindings", apply, names...))},
				[]rbacv1.ClusterRole{
					clusterRole("grants", rbacRule("clusterroles", []string{"bind"}, "bridge")),
					clusterRole("bridge", rbacRule("clusterroles", []string{"bind"}, "secrets")),
					clusterRole("secrets", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
				},
				[]rbacv1.RoleBinding{
					roleBinding("prod", "apply", "Role", "apply", attacker),
					roleBinding("prod", "grants", "ClusterRole", "grants", attacker),
				}, nil, nil)
			got := map[string]bool{}
			for _, g := range idx.AnalyzeEscalation(sa("dev", "attacker")).Granted {
				got[g.Edge.Target.Name] = true
			}
			if !got["bridge"] || got["secrets"] != (len(names) == 2) {
				t.Errorf("names %v: granted = %v", names, got)
			}
		}
	})

	t.Run("rewrite", func(t *testing.T) {
		for _, names := range [][]string{{"ops"}, {"ops", "more"}} {
			idx := NewIndex(nil, []rbacv1.ClusterRole{
				clusterRole("grants",
					rbacRule("clusterroles", []string{"bind"}, "bridge"),
					rbacRule("clusterrolebindings", apply, names...)),
				clusterRole("bridge",
					rbacRule("clusterroles", []string{"escalate", "update", "bind"}, "spare")),
				clusterRole("spare"),
			}, nil, []rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, nil)
			if got := idx.AnalyzeEscalation(sa("dev", "attacker")).ClusterAdmin; got != (len(names) == 2) {
				t.Errorf("names %v: ClusterAdmin = %v", names, got)
			}
		}
	})
}

// Named create and patch lists are walked once per namespace, so that work
// counts against the expansion budget even when it produces no edge.
func TestBoundedExpansionChargesNamedBindingScans(t *testing.T) {
	var create, patch []string
	for i := range 500 {
		create = append(create, fmt.Sprintf("create-%d", i))
		patch = append(patch, fmt.Sprintf("patch-%d", i))
	}
	var bindings []rbacv1.RoleBinding
	for i := range 50 {
		bindings = append(bindings, roleBinding(fmt.Sprintf("ns-%d", i), "b", "ClusterRole", "unrelated", saSubject("dev", "other")))
	}
	idx := NewIndex(nil, []rbacv1.ClusterRole{clusterRole("target")}, bindings, nil, nil)
	for _, tc := range []struct {
		primitive EscalationPrimitive
		verbs     []string
	}{
		{PrimitiveBindVerb, []string{"bind"}},
		{PrimitiveEscalateVerb, []string{"escalate", "update"}},
	} {
		rules := scopeRules([]rbacv1.PolicyRule{
			rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, tc.verbs, []string{"target"}),
			rule([]string{rbacv1.GroupName}, []string{"rolebindings"}, []string{"create"}, create),
			rule([]string{rbacv1.GroupName}, []string{"rolebindings"}, []string{"patch"}, patch),
		}, "")
		if _, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(sa("dev", "actor"), rules, tc.primitive, 20_000); !truncated {
			t.Errorf("%s: truncated = false, want the name scans to exceed the budget", tc.primitive)
		}
	}
}

// An unrestricted create settles the question without walking any names, wherever
// it is in the rule list, so nothing is charged for them. A create that lists ""
// is only found by walking the names, so it is.
func TestBindingCreation_UnrestrictedCreateSkipsNameScans(t *testing.T) {
	var names []string
	for i := range 2000 {
		names = append(names, fmt.Sprintf("name-%d", i))
	}
	createRule := func(names ...string) ScopedRule {
		return ScopedRule{Rule: rule([]string{rbacv1.GroupName}, []string{"rolebindings"}, []string{"create"}, names)}
	}
	named, unrestricted := createRule(names...), createRule()
	listsEmpty := createRule(append(names[:len(names):len(names)], "")...)
	idx := NewIndex(nil, nil, nil, nil, nil)
	for _, tc := range []struct {
		name     string
		rules    []ScopedRule
		wantCost int
	}{
		{name: "unrestricted first", rules: []ScopedRule{unrestricted, named}},
		{name: "unrestricted last", rules: []ScopedRule{named, unrestricted}},
		{name: "empty name listed", rules: []ScopedRule{named, listsEmpty}, wantCost: 4001},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := newNamedCreateScanCost(tc.rules, "rolebindings").in("prod"); got != tc.wantCost {
				t.Errorf("charged %d, want %d", got, tc.wantCost)
			}
			if ok, claimed := idx.bindingCreation(tc.rules, "rolebindings", "prod"); !ok || claimed != nil {
				t.Errorf("bindingCreation = %v, %d names, want a plain create", ok, len(claimed))
			}
			if tc.wantCost != 0 {
				return
			}
			// Collecting the names allocates, so no allocation means no scan.
			if allocs := testing.AllocsPerRun(10, func() { idx.bindingCreation(tc.rules, "rolebindings", "prod") }); allocs != 0 {
				t.Errorf("bindingCreation allocated %v times, want the names left alone", allocs)
			}
		})
	}
}

// One binding serves a bind and a rewrite of the same role. A binding the
// analysis acquired is not in the Index, but the rewrite can rely on it.
func TestAnalyzeEscalation_RewriteReusesTheBindingItAcquired(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	rbacRule := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	selfRewrite := rbacRule("clusterroles", []string{"escalate", "update"}, "bridge")
	apply := []string{"create", "patch"}

	t.Run("ClusterRoleBinding", func(t *testing.T) {
		idx := NewIndex(nil, []rbacv1.ClusterRole{
			clusterRole("grants", rbacRule("clusterroles", []string{"bind"}, "bridge"), rbacRule("clusterrolebindings", apply, "ops")),
			clusterRole("bridge", selfRewrite),
		}, nil, []rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, nil)
		result := idx.AnalyzeEscalation(sa("dev", "attacker"))
		if !result.ClusterAdmin {
			t.Fatalf("ClusterAdmin = false, want true: binding bridge through ops is enough to rewrite it\nunbounded: %+v", result.Unbounded)
		}
	})

	t.Run("RoleBinding", func(t *testing.T) {
		idx := NewIndex(
			[]rbacv1.Role{
				role("prod", "grants", rbacRule("roles", []string{"bind"}, "bridge"), rbacRule("rolebindings", apply, "ops")),
				role("prod", "bridge", rbacRule("roles", []string{"escalate", "update"}, "bridge")),
			},
			nil,
			[]rbacv1.RoleBinding{roleBinding("prod", "grants", "Role", "grants", attacker)}, nil, nil)
		result := idx.AnalyzeEscalation(sa("dev", "attacker"))
		var confirmed, warned bool
		for _, u := range result.Unbounded {
			if u.Edge.Primitive != PrimitiveEscalateVerb || u.Edge.Target == nil || u.Edge.Target.Name != "bridge" {
				continue
			}
			confirmed = confirmed || (u.Edge.Scope == "prod" && !u.Edge.PermissionsUnconfirmed)
			warned = warned || u.Edge.PermissionsUnconfirmed
		}
		if !confirmed || warned {
			t.Errorf("rewrite of bridge in prod: confirmed = %v, unconfirmed warning = %v, want confirmed and no warning\nunbounded: %+v", confirmed, warned, result.Unbounded)
		}
	})
}

// A step blocked on a name is only a warning until a name turns up. When one
// does, the warning goes.
func TestAnalyzeEscalation_BlockedWarningGoesWhenANameTurnsUp(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	rbacRule := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	grants := []rbacv1.PolicyRule{
		rbacRule("clusterroles", []string{"bind"}, "bridge", "reader"),
		rbacRule("clusterrolebindings", []string{"create", "patch"}, "ops"),
	}
	for _, extra := range []bool{false, true} {
		bridge := clusterRole("bridge")
		if extra {
			bridge = clusterRole("bridge", rbacRule("clusterrolebindings", []string{"create", "patch"}, "more"))
		}
		idx := NewIndex(nil, []rbacv1.ClusterRole{
			clusterRole("grants", grants...), bridge,
			clusterRole("reader", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
		}, nil, []rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, nil)
		result := idx.AnalyzeEscalation(sa("dev", "attacker"))

		adopted := map[string]bool{}
		for _, g := range result.Granted {
			adopted[g.Edge.Target.Name] = true
		}
		warned := 0
		for _, u := range result.Unbounded {
			if u.Edge.PermissionsUnconfirmed {
				warned++
			}
		}
		if !adopted["bridge"] || adopted["reader"] != extra || (warned == 1) == extra {
			t.Errorf("another name from bridge = %v: adopted %v, %d unconfirmed warnings; want reader adopted and no warning only with the extra name", extra, adopted, warned)
		}
	}
}

// When bindings may be missing from the input, a name cannot be assumed free,
// but a plain create and an edit of a collected binding do not need one.
func TestAnalyzeEscalation_PartialBindingInventory(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	bind := rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{"power"})
	power := clusterRole("power", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil))
	crbRule := func(verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, verbs, names)
	}
	for _, tc := range []struct {
		name      string
		grants    []rbacv1.PolicyRule
		existing  []rbacv1.ClusterRoleBinding
		wantAdmin bool
	}{
		{name: "named create and patch", grants: []rbacv1.PolicyRule{bind, crbRule([]string{"create", "patch"}, "ops")}},
		{name: "plain create", grants: []rbacv1.PolicyRule{bind, crbRule([]string{"create"})}, wantAdmin: true},
		{name: "edit of a collected binding", grants: []rbacv1.PolicyRule{bind, crbRule([]string{"patch"}, "to-power")},
			existing: []rbacv1.ClusterRoleBinding{clusterRoleBinding("to-power", "power", saSubject("dev", "other"))}, wantAdmin: true},
	} {
		for _, partial := range []bool{false, true} {
			idx := NewIndex(nil, []rbacv1.ClusterRole{clusterRole("grants", tc.grants...), power}, nil,
				append([]rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, tc.existing...), nil)
			if partial {
				idx.MarkBindingInventoryPartial()
			}
			result := idx.AnalyzeEscalation(sa("dev", "attacker"))
			want := tc.wantAdmin || (!partial && tc.name == "named create and patch")
			if result.ClusterAdmin != want {
				t.Errorf("%s, partial = %v: ClusterAdmin = %v, want %v", tc.name, partial, result.ClusterAdmin, want)
			}
			if partial && tc.name == "named create and patch" &&
				(len(result.Unbounded) != 1 || !result.Unbounded[0].Edge.PermissionsUnconfirmed) {
				t.Errorf("partial: Unbounded = %+v, want one unconfirmed warning", result.Unbounded)
			}
		}
	}
}

// Two grants may want the same only name while just one of them leads on. The
// analysis keeps one and must say that the answer hangs on that choice, but not
// when no choice reaches cluster-admin.
func TestAnalyzeEscalation_RefusedAlternativeLeavesTheVerdictUndecided(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	rbacRule := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	mint := rule([]string{""}, []string{"serviceaccounts/token"}, []string{"create"}, []string{"root"})
	harmless := rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)
	for _, tc := range []struct {
		name                     string
		bridgeB                  rbacv1.PolicyRule
		names                    []string
		partial                  bool
		wantAdmin, wantUndecided bool
	}{
		{name: "the refused grant leads to admin", bridgeB: mint, names: []string{"ops"}, wantUndecided: true},
		{name: "the refused grant leads nowhere", bridgeB: harmless, names: []string{"ops"}},
		{name: "a name for each", bridgeB: mint, names: []string{"ops", "more"}, wantAdmin: true},
		{name: "partial inventory", bridgeB: mint, names: []string{"ops", "more"}, partial: true, wantUndecided: true},
		{name: "partial inventory that leads nowhere", bridgeB: harmless, names: []string{"ops", "more"}, partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := NewIndex(nil, []rbacv1.ClusterRole{
				clusterRole("grants",
					rbacRule("clusterroles", []string{"bind"}, "bridge-a", "bridge-b"),
					rbacRule("clusterrolebindings", []string{"create", "patch"}, tc.names...)),
				clusterRole("bridge-a", harmless),
				clusterRole("bridge-b", tc.bridgeB),
				clusterRole("power", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil)),
			}, nil, []rbacv1.ClusterRoleBinding{
				clusterRoleBinding("grants", "grants", attacker),
				clusterRoleBinding("power", "power", saSubject("ops", "root")),
			}, []corev1.ServiceAccount{saObj("ops", "root")})
			if tc.partial {
				idx.MarkBindingInventoryPartial()
			}
			result := idx.AnalyzeEscalation(sa("dev", "attacker"))
			if result.ClusterAdmin != tc.wantAdmin || result.Undecided != tc.wantUndecided || result.Truncated {
				t.Errorf("ClusterAdmin = %v, Undecided = %v, Truncated = %v, want %v, %v, false\nunbounded: %+v",
					result.ClusterAdmin, result.Undecided, result.Truncated, tc.wantAdmin, tc.wantUndecided, result.Unbounded)
			}
		})
	}
}

// A rewrite is first reported as unconfirmed because the subject has no way to
// bind the role at all. Once bridge lets it create one binding, the rewrite is
// blocked on whether that name is free. Both share a warning, and the second
// must still count.
func TestAnalyzeEscalation_BlockedAfterAnEarlierWarningIsUndecided(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	rbacRule := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	for _, tc := range []struct {
		name                     string
		rootNamespace            string
		partial                  bool
		wantAdmin, wantUndecided bool
	}{
		{name: "partial inventory", rootNamespace: "prod", partial: true, wantUndecided: true},
		{name: "partial inventory that leads nowhere", rootNamespace: "ops", partial: true},
		{name: "complete inventory", rootNamespace: "prod", wantAdmin: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := NewIndex([]rbacv1.Role{role("prod", "spare")}, []rbacv1.ClusterRole{
				clusterRole("grants",
					rbacRule("roles", []string{"escalate", "update"}, "spare"),
					rbacRule("clusterroles", []string{"bind"}, "bridge"),
					rbacRule("rolebindings", []string{"patch"}, "to-bridge")),
				clusterRole("bridge", rbacRule("rolebindings", []string{"create", "patch"}, "ops")),
				clusterRole("power", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil)),
			}, []rbacv1.RoleBinding{
				roleBinding("prod", "grants", "ClusterRole", "grants", attacker),
				roleBinding("prod", "to-bridge", "ClusterRole", "bridge", saSubject("dev", "other")),
			}, []rbacv1.ClusterRoleBinding{
				clusterRoleBinding("power", "power", saSubject(tc.rootNamespace, "root")),
			}, []corev1.ServiceAccount{saObj(tc.rootNamespace, "root")})
			if tc.partial {
				idx.MarkBindingInventoryPartial()
			}
			result := idx.AnalyzeEscalation(sa("dev", "attacker"))
			if result.ClusterAdmin != tc.wantAdmin || result.Undecided != tc.wantUndecided || result.Truncated {
				t.Errorf("ClusterAdmin = %v, Undecided = %v, Truncated = %v, want %v, %v, false\nunbounded: %+v",
					result.ClusterAdmin, result.Undecided, result.Truncated, tc.wantAdmin, tc.wantUndecided, result.Unbounded)
			}
			if !tc.wantAdmin && len(result.Unbounded) != 1 {
				t.Errorf("Unbounded = %+v, want the one shared warning", result.Unbounded)
			}
		})
	}
}

// A warning also goes when the role is acquired without a name of its own: here
// bridge lets the subject edit a binding that already carries reader.
func TestAnalyzeEscalation_BlockedWarningGoesWhenAnotherWayInWorks(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	rbacRule := func(resource string, verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{resource}, verbs, names)
	}
	apply := []string{"create", "patch"}
	reader := clusterRole("reader", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil))
	for _, tc := range []struct {
		name   string
		bridge rbacv1.PolicyRule
		inProd bool // bridge and reader are first bound in prod only
	}{
		{name: "same scope", bridge: rbacRule("clusterrolebindings", []string{"patch"}, "readers")},
		{name: "one namespace", bridge: rbacRule("rolebindings", []string{"patch"}, "readers"), inProd: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bind := rbacRule("clusterroles", []string{"bind"}, "bridge", "reader")
			var idx *Index
			if tc.inProd {
				idx = NewIndex(nil, []rbacv1.ClusterRole{
					clusterRole("grants", bind, rbacRule("rolebindings", apply, "ops")), clusterRole("bridge", tc.bridge), reader,
				}, []rbacv1.RoleBinding{
					roleBinding("prod", "grants", "ClusterRole", "grants", attacker),
					roleBinding("prod", "readers", "ClusterRole", "reader", saSubject("dev", "other")),
				}, nil, nil)
			} else {
				idx = NewIndex(nil, []rbacv1.ClusterRole{
					clusterRole("grants", bind, rbacRule("clusterrolebindings", apply, "ops")), clusterRole("bridge", tc.bridge), reader,
				}, nil, []rbacv1.ClusterRoleBinding{
					clusterRoleBinding("grants", "grants", attacker),
					clusterRoleBinding("readers", "reader", saSubject("dev", "other")),
				}, nil)
			}
			result := idx.AnalyzeEscalation(sa("dev", "attacker"))
			adopted := map[string]bool{}
			for _, g := range result.Granted {
				adopted[g.Edge.Target.Name] = true
			}
			if !adopted["bridge"] || !adopted["reader"] || len(result.Unbounded) != 0 || result.Undecided {
				t.Errorf("adopted %v, Undecided = %v, want bridge and reader and no warning left\nunbounded: %+v", adopted, result.Undecided, result.Unbounded)
			}
		})
	}
}

// The one-hop queries honour a partial inventory too, for a bind and for a
// rewrite, and still confirm the ways in that need no unused name.
func TestDirectEscalationEdges_PartialBindingInventory(t *testing.T) {
	crbRule := func(verbs []string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, verbs, names)
	}
	for _, primitive := range []struct {
		name  EscalationPrimitive
		verbs []string
	}{{PrimitiveBindVerb, []string{"bind"}}, {PrimitiveEscalateVerb, []string{"escalate", "update"}}} {
		for _, tc := range []struct {
			name      string
			binding   rbacv1.PolicyRule
			needsName bool
		}{
			{name: "named create and patch", binding: crbRule([]string{"create", "patch"}, "ops"), needsName: true},
			{name: "plain create", binding: crbRule([]string{"create"})},
			{name: "edit of a collected binding", binding: crbRule([]string{"patch"}, "to-power")},
		} {
			for _, partial := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/partial=%v", primitive.name, tc.name, partial), func(t *testing.T) {
					idx := NewIndex(nil, []rbacv1.ClusterRole{clusterRole("power", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil))}, nil,
						[]rbacv1.ClusterRoleBinding{clusterRoleBinding("to-power", "power", saSubject("dev", "other"))}, nil)
					if partial {
						idx.MarkBindingInventoryPartial()
					}
					actor := sa("dev", "actor")
					rules := scopeRules([]rbacv1.PolicyRule{
						rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, primitive.verbs, []string{"power"}), tc.binding,
					}, "")
					bounded, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(actor, rules, primitive.name, 1000)
					if truncated {
						t.Fatal("unexpected truncation")
					}
					for api, edges := range map[string][]EscalationEdge{
						"DirectEscalationEdges":                    idx.DirectEscalationEdges(actor, rules),
						"DirectEscalationEdgesForPrimitive":        idx.DirectEscalationEdgesForPrimitive(actor, rules, primitive.name),
						"DirectEscalationEdgesForPrimitiveBounded": bounded,
					} {
						if len(edges) == 0 {
							t.Fatalf("%s: no edges, want the capability to stay visible", api)
						}
						for _, e := range edges {
							want := partial && tc.needsName
							if e.PermissionsUnconfirmed != want || (want && len(e.GrantedRules) != 0) {
								t.Errorf("%s: unconfirmed = %v with %d granted rules, want unconfirmed = %v: %s", api, e.PermissionsUnconfirmed, len(e.GrantedRules), want, e.Detail)
							}
						}
					}
				})
			}
		}
	}
}
