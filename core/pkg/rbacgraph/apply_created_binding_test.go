package rbacgraph

import (
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

// A plain create of a binding is authorized with an empty name, so a create
// rule narrowed to real names cannot be used for one. Server-side apply can:
// applying a binding that does not exist yet is a patch the API server turns
// into a create, authorized as create and as patch with the binding's name.
// The bind check on the new binding is the same as for a plain create.
func TestAnalyzeEscalation_BindingCreatedThroughServerSideApply(t *testing.T) {
	bindPower := rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{"power"})
	power := clusterRole("power", rule([]string{"*"}, []string{"*"}, []string{"*"}, nil))
	reader := clusterRole("reader", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil))
	attacker := saSubject("dev", "attacker")

	crb := func(verb string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, []string{verb}, names)
	}
	rb := func(verb string, names ...string) rbacv1.PolicyRule {
		return rule([]string{rbacv1.GroupName}, []string{"rolebindings"}, []string{verb}, names)
	}

	for _, tc := range []struct {
		name          string
		clusterGrants []rbacv1.PolicyRule
		prodGrants    []rbacv1.PolicyRule
		stagingGrants []rbacv1.PolicyRule
		wantAdmin     bool
		wantScope     string
		wantDetail    string
	}{
		{
			name:          "ClusterRoleBinding created and patched under the same name",
			clusterGrants: []rbacv1.PolicyRule{bindPower, crb("create", "ops-admin"), crb("patch", "ops-admin")},
			wantAdmin:     true,
			wantDetail:    `can bind ClusterRole "power" cluster-wide via a new ClusterRoleBinding`,
		},
		{
			name:          "named create with an unrestricted patch",
			clusterGrants: []rbacv1.PolicyRule{bindPower, crb("create", "ops-admin"), crb("patch")},
			wantAdmin:     true,
		},
		{
			name:          "create and patch granted by one rule",
			clusterGrants: []rbacv1.PolicyRule{bindPower, rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, []string{"create", "patch"}, []string{"ops-admin"})},
			wantAdmin:     true,
		},
		{
			name:          "a binding may be named *, which RBAC matches literally",
			clusterGrants: []rbacv1.PolicyRule{bindPower, crb("create", "*"), crb("patch", "*")},
			wantAdmin:     true,
		},
		{
			name:          "create and patch name different bindings",
			clusterGrants: []rbacv1.PolicyRule{bindPower, crb("create", "ops-admin"), crb("patch", "other")},
		},
		{
			name:          "named create without patch",
			clusterGrants: []rbacv1.PolicyRule{bindPower, crb("create", "ops-admin")},
		},
		{
			name:          "named patch without create",
			clusterGrants: []rbacv1.PolicyRule{bindPower, crb("patch", "ops-admin")},
		},
		{
			name:          "an applied binding still needs bind on the role",
			clusterGrants: []rbacv1.PolicyRule{crb("create", "ops-admin"), crb("patch", "ops-admin")},
		},
		{
			name: "RoleBinding applied in the namespace that grants create and patch",
			clusterGrants: []rbacv1.PolicyRule{
				rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{"reader"}),
			},
			prodGrants: []rbacv1.PolicyRule{rb("create", "ops-reader"), rb("patch", "ops-reader")},
			wantScope:  "prod",
			wantDetail: `can bind ClusterRole "reader" within namespace "prod" via a new RoleBinding`,
		},
		{
			name: "cluster-wide patch pairs with a create held in the namespace",
			clusterGrants: []rbacv1.PolicyRule{
				rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{"reader"}),
				rb("patch"),
			},
			prodGrants: []rbacv1.PolicyRule{rb("create", "ops-reader")},
			wantScope:  "prod",
		},
		{
			name: "create in one namespace and patch in another do not pair",
			clusterGrants: []rbacv1.PolicyRule{
				rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{"reader"}),
			},
			prodGrants:    []rbacv1.PolicyRule{rb("create", "ops-reader")},
			stagingGrants: []rbacv1.PolicyRule{rb("patch", "ops-reader")},
		},
		{
			name:          "a namespaced create cannot make a ClusterRoleBinding",
			clusterGrants: []rbacv1.PolicyRule{bindPower},
			prodGrants:    []rbacv1.PolicyRule{crb("create", "ops-admin"), crb("patch", "ops-admin")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var roles []rbacv1.Role
			var roleBindings []rbacv1.RoleBinding
			for ns, grants := range map[string][]rbacv1.PolicyRule{"prod": tc.prodGrants, "staging": tc.stagingGrants} {
				if len(grants) == 0 {
					continue
				}
				roles = append(roles, role(ns, "grants", grants...))
				roleBindings = append(roleBindings, roleBinding(ns, "grants", "Role", "grants", attacker))
			}
			idx := NewIndex(roles, []rbacv1.ClusterRole{power, reader, clusterRole("grants", tc.clusterGrants...)}, roleBindings,
				[]rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, nil)

			result := idx.AnalyzeEscalation(sa("dev", "attacker"))

			if result.ClusterAdmin != tc.wantAdmin {
				t.Errorf("ClusterAdmin = %v, want %v\nGranted: %+v", result.ClusterAdmin, tc.wantAdmin, result.Granted)
			}
			var binds []EscalationEdge
			for _, g := range result.Granted {
				if g.Edge.Primitive == PrimitiveBindVerb {
					binds = append(binds, g.Edge)
				}
			}
			if !tc.wantAdmin && tc.wantScope == "" {
				if len(binds) != 0 {
					t.Errorf("bind-verb grants = %+v, want none", binds)
				}
				return
			}
			if len(binds) != 1 {
				t.Fatalf("bind-verb grants = %+v, want exactly one", binds)
			}
			if binds[0].Scope != tc.wantScope {
				t.Errorf("Scope = %q, want %q", binds[0].Scope, tc.wantScope)
			}
			if tc.wantDetail != "" && !strings.Contains(binds[0].Detail, tc.wantDetail) {
				t.Errorf("Detail = %q, want it to contain %q", binds[0].Detail, tc.wantDetail)
			}
		})
	}
}

// The binding-rewrite path (clear a role, then bind it) creates its binding
// the same way, so it accepts the same apply pairing.
func TestAnalyzeEscalation_RewriteUsesBindingCreatedThroughServerSideApply(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	grants := clusterRole("grants",
		rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"escalate", "update"}, []string{"spare"}),
		rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, []string{"spare"}),
		rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, []string{"create", "patch"}, []string{"spare-binding"}),
	)
	spare := clusterRole("spare", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil))
	idx := NewIndex(nil, []rbacv1.ClusterRole{spare, grants}, nil,
		[]rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, nil)

	if !idx.AnalyzeEscalation(sa("dev", "attacker")).ClusterAdmin {
		t.Error("ClusterAdmin = false, want true: the subject can rewrite spare to * and apply a ClusterRoleBinding named spare-binding to it")
	}
}

// Names a binding can never carry are not paired: "" is the name of a plain
// create, which these rules do not grant, and "a/b" is not a valid path
// segment.
func TestBindingCreation_IgnoresNamesNoBindingCanCarry(t *testing.T) {
	for _, name := range []string{"a/b", "..", "50%"} {
		rules := scopeRules([]rbacv1.PolicyRule{
			rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, []string{"create", "patch"}, []string{name}),
		}, "")
		if ok, _ := NewIndex(nil, nil, nil, nil, nil).bindingCreation(rules, "clusterrolebindings", ""); ok {
			t.Errorf("bindingCreation with resourceNames [%q] = true, want false", name)
		}
	}
}

// Applying over a binding that already exists updates it, and its roleRef is
// immutable, so a taken name gives no new binding. It only helps when the
// binding already refers to the role, which is the existing edit path. The same
// holds when the role is rewritten first and then bound.
func TestAnalyzeEscalation_AppliedBindingNameAlreadyTaken(t *testing.T) {
	attacker := saSubject("dev", "attacker")
	other := saSubject("dev", "other")
	crb := func(roleName string, subjects ...rbacv1.Subject) []rbacv1.ClusterRoleBinding {
		return []rbacv1.ClusterRoleBinding{clusterRoleBinding("ops", roleName, subjects...)}
	}
	rb := func(ns, roleName string, subjects ...rbacv1.Subject) []rbacv1.RoleBinding {
		return []rbacv1.RoleBinding{roleBinding(ns, "ops", "ClusterRole", roleName, subjects...)}
	}

	for _, tc := range []struct {
		name         string
		resource     string
		names        []string
		clusterBinds []rbacv1.ClusterRoleBinding
		roleBinds    []rbacv1.RoleBinding
		wantBind     string // "" when no path is expected
		wantRewrite  string
	}{
		{name: "ClusterRoleBinding to another role", resource: "clusterrolebindings", clusterBinds: crb("reader", other)},
		{name: "ClusterRoleBinding to another role, without subjects", resource: "clusterrolebindings", clusterBinds: crb("reader")},
		{name: "ClusterRoleBinding to the same role is edited", resource: "clusterrolebindings", clusterBinds: crb("target", other),
			wantBind: "cluster-wide via an update to ClusterRoleBinding ops", wantRewrite: "an editable ClusterRoleBinding ops"},
		{name: "ClusterRoleBinding with a second, free name", resource: "clusterrolebindings", names: []string{"ops", "free"}, clusterBinds: crb("reader", other),
			wantBind: "cluster-wide via a new ClusterRoleBinding", wantRewrite: "a new ClusterRoleBinding"},
		{name: "a RoleBinding does not take a ClusterRoleBinding's name", resource: "clusterrolebindings", roleBinds: rb("prod", "reader", other),
			wantBind: "cluster-wide via a new ClusterRoleBinding", wantRewrite: "a new ClusterRoleBinding"},
		{name: "RoleBinding to another role", resource: "rolebindings", roleBinds: rb("prod", "reader", other)},
		{name: "RoleBinding to the same role is edited", resource: "rolebindings", roleBinds: rb("prod", "target", other),
			wantBind: `within namespace "prod" via an update to RoleBinding ops`, wantRewrite: "an editable RoleBinding prod/ops"},
		{name: "a name taken in another namespace is free here", resource: "rolebindings", roleBinds: rb("staging", "reader", other),
			wantBind: `within namespace "prod" via a new RoleBinding`, wantRewrite: "a new RoleBinding in prod"},
		{name: "a ClusterRoleBinding does not take a RoleBinding's name", resource: "rolebindings", clusterBinds: crb("reader", other),
			wantBind: `within namespace "prod" via a new RoleBinding`, wantRewrite: "a new RoleBinding in prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names := tc.names
			if names == nil {
				names = []string{"ops"}
			}
			apply := rule([]string{rbacv1.GroupName}, []string{tc.resource}, []string{"create", "patch"}, names)
			onTarget := func(verbs ...string) rbacv1.PolicyRule {
				return rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, verbs, []string{"target"})
			}
			details := func(primitive EscalationPrimitive, roleRule rbacv1.PolicyRule) []string {
				clusterRules := []rbacv1.PolicyRule{roleRule}
				roleBinds := append([]rbacv1.RoleBinding{}, tc.roleBinds...)
				var roles []rbacv1.Role
				if tc.resource == "rolebindings" {
					// Held in prod only, so staging can only matter by its names.
					roles = append(roles, role("prod", "applier", apply))
					roleBinds = append(roleBinds, roleBinding("prod", "applier", "Role", "applier", attacker))
				} else {
					clusterRules = append(clusterRules, apply)
				}
				idx := NewIndex(roles, []rbacv1.ClusterRole{
					clusterRole("target", rule([]string{""}, []string{"secrets"}, []string{"get"}, nil)),
					clusterRole("reader", rule([]string{""}, []string{"configmaps"}, []string{"get"}, nil)),
					clusterRole("grants", clusterRules...),
				}, roleBinds, append([]rbacv1.ClusterRoleBinding{clusterRoleBinding("grants", "grants", attacker)}, tc.clusterBinds...), nil)

				// Rewriting target can open further paths to other roles.
				about := func(e EscalationEdge) bool {
					return e.Primitive == primitive && e.Target != nil && e.Target.Name == "target"
				}
				var out []string
				result := idx.AnalyzeEscalation(sa("dev", "attacker"))
				for _, g := range result.Granted {
					if about(g.Edge) {
						out = append(out, g.Edge.Detail)
					}
				}
				for _, u := range result.Unbounded {
					if about(u.Edge) && !u.Edge.PermissionsUnconfirmed {
						out = append(out, u.Edge.Detail)
					}
				}
				return out
			}
			check := func(path string, got []string, want string) {
				if want == "" {
					if len(got) != 0 {
						t.Errorf("%s paths = %q, want none", path, got)
					}
					return
				}
				if len(got) != 1 || !strings.Contains(got[0], want) {
					t.Errorf("%s paths = %q, want exactly one containing %q", path, got, want)
				}
			}
			check("bind", details(PrimitiveBindVerb, onTarget("bind")), tc.wantBind)
			check("rewrite", details(PrimitiveEscalateVerb, onTarget("bind", "escalate", "update")), tc.wantRewrite)
		})
	}
}
