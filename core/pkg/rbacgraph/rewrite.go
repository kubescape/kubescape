package rbacgraph

import (
	"fmt"
	"maps"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
)

// roleRewrite records a reachable identity's ability to rewrite a role. It is
// shared only within one analysis: changing the role can benefit another
// reachable identity, but must not mutate the Index used by later queries.
type roleRewrite struct {
	subject    Subject
	edge       EscalationEdge
	provenance []EscalationEdge
}

// rewriteEdges separates authority to edit a role from authority obtained
// through a binding. Rewriting an unbound role is a risk finding, not a grant.
func (idx *Index) rewriteEdges(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string) []escalationCandidate {
	return idx.rewriteEdgesInScope(subject, rules, rewrites, additionalNamespaces, bindingNamespaceRestriction{})
}

func (idx *Index) rewriteEdgesInScope(subject Subject, rules []ScopedRule, rewrites []roleRewrite, additionalNamespaces []string, scope bindingNamespaceRestriction) []escalationCandidate {
	if len(rewrites) == 0 {
		return nil
	}
	var candidates []escalationCandidate
	namespaces := idx.bindingNamespacesInScope(subject, rules, additionalNamespaces, scope)
	createAccess := newRewriteBindingCreateAccess(rules)
	for _, rewrite := range rewrites {
		e := rewrite.edge
		if e.Target != nil && e.Target.Kind == "Role" && e.Target.Namespace != "" && !scope.allows(e.Target.Namespace) {
			continue
		}
		var ownerProv []EscalationEdge
		if rewrite.subject != subject {
			ownerProv = rewrite.provenance
		}
		acquired := false
		add := func(target RoleTarget) {
			for _, bindingScope := range idx.rewriteBindingScopesInNamespaces(subject, rules, target, namespaces, createAccess, scope) {
				acquired = true
				candidates = append(candidates, escalationCandidate{
					edge: EscalationEdge{
						Primitive: PrimitiveEscalateVerb,
						Detail:    fmt.Sprintf("%s can rewrite %s %s/%s; %s can acquire its rules through %s", rewrite.subject, target.Kind, target.Namespace, target.Name, subject, bindingScope.via),
						Unbounded: true,
						Scope:     bindingScope.namespace,
						Target:    &target,
					},
					ownerProvenance: ownerProv,
				})
			}
		}
		if e.Target != nil {
			switch e.Target.Kind {
			case "ClusterRole":
				if e.Target.Name != "" {
					if _, ok := idx.clusterRoles[e.Target.Name]; ok {
						add(RoleTarget{Kind: "ClusterRole", Name: e.Target.Name})
					}
					break
				}
				for _, name := range slices.Sorted(maps.Keys(idx.clusterRoles)) {
					if e.Target.Covers("ClusterRole", "", name) {
						add(RoleTarget{Kind: "ClusterRole", Name: name})
					}
				}
			case "Role":
				if e.Target.Namespace != "" && e.Target.Name != "" {
					if !scope.allows(e.Target.Namespace) {
						break
					}
					if role, ok := idx.roles[roleKey(e.Target.Namespace, e.Target.Name)]; ok {
						add(RoleTarget{Kind: "Role", Namespace: role.Namespace, Name: role.Name})
					}
					break
				}
				roleKeys := make([]string, 0, len(idx.roles))
				for key, role := range idx.roles {
					if scope.allows(role.Namespace) {
						roleKeys = append(roleKeys, key)
					}
				}
				slices.Sort(roleKeys)
				for _, key := range roleKeys {
					role := idx.roles[key]
					if e.Target.Covers("Role", role.Namespace, role.Name) {
						add(RoleTarget{Kind: "Role", Namespace: role.Namespace, Name: role.Name})
					}
				}
			}
		}
		// An unrestricted rewrite still covers targets outside the collected
		// binding paths, even when some concrete roles granted permissions.
		if rewrite.subject == subject && (!acquired || (e.Target != nil && e.Target.Name == "")) {
			e.PermissionsUnconfirmed = true
			e.Detail += "; no usable binding to acquire the rewritten permissions was established"
			candidates = append(candidates, escalationCandidate{edge: e})
		}
	}
	return candidates
}

type bindingScope struct {
	namespace string
	via       string
}

type rewriteBindingCreateAccess struct {
	clusterRoleBindings bool
	roleBindingsAll     bool
	roleBindingScopes   map[string]bool
}

func newRewriteBindingCreateAccess(rules []ScopedRule) rewriteBindingCreateAccess {
	access := rewriteBindingCreateAccess{roleBindingScopes: map[string]bool{}}
	for _, scoped := range rules {
		if scoped.Namespace == "" && ruleGrantsUnnamedCreate(scoped.Rule, rbacv1.GroupName, "clusterrolebindings") {
			access.clusterRoleBindings = true
		}
		if !ruleGrantsUnnamedCreate(scoped.Rule, rbacv1.GroupName, "rolebindings") {
			continue
		}
		if scoped.Namespace == "" {
			access.roleBindingsAll = true
		} else {
			access.roleBindingScopes[scoped.Namespace] = true
		}
	}
	return access
}

func (a rewriteBindingCreateAccess) canCreateRoleBinding(namespace string) bool {
	return a.roleBindingsAll || a.roleBindingScopes[namespace]
}

func (idx *Index) rewriteBindingScopesInNamespaces(subject Subject, rules []ScopedRule, target RoleTarget, namespaces []string, createAccess rewriteBindingCreateAccess, scope bindingNamespaceRestriction) []bindingScope {
	scopes := map[string]string{}
	record := func(namespace, via string) {
		if previous, ok := scopes[namespace]; !ok || via < previous {
			scopes[namespace] = via
		}
	}
	if target.Kind == "ClusterRole" {
		for _, binding := range idx.clusterRoleBindingsByRole[target.Name] {
			if binding.RoleRef.Kind != "ClusterRole" || binding.RoleRef.Name != target.Name {
				continue
			}
			if bindingNamesSubject(binding.Subjects, "", subject) {
				record("", "existing ClusterRoleBinding "+binding.Name)
			} else if canEditBinding(rules, "clusterrolebindings", "", binding.Name) {
				record("", "an editable ClusterRoleBinding "+binding.Name)
			}
		}
		if createAccess.clusterRoleBindings {
			record("", "a new ClusterRoleBinding after clearing the role")
		}
	}
	for _, binding := range idx.roleBindingsByRole[target] {
		if binding.RoleRef.Kind != target.Kind || binding.RoleRef.Name != target.Name ||
			(target.Kind == "Role" && binding.Namespace != target.Namespace) || !scope.allows(binding.Namespace) {
			continue
		}
		if bindingNamesSubject(binding.Subjects, binding.Namespace, subject) {
			record(binding.Namespace, "existing RoleBinding "+binding.Namespace+"/"+binding.Name)
		} else if canEditBinding(rules, "rolebindings", binding.Namespace, binding.Name) {
			record(binding.Namespace, "an editable RoleBinding "+binding.Namespace+"/"+binding.Name)
		}
	}
	for _, namespace := range namespaces {
		if target.Kind == "Role" && namespace != target.Namespace {
			continue
		}
		if createAccess.canCreateRoleBinding(namespace) {
			record(namespace, "a new RoleBinding in "+namespace+" after clearing the role")
		}
	}
	// Cluster-wide acquisition subsumes the namespaced grants for this target.
	if via, ok := scopes[""]; ok {
		return []bindingScope{{via: via}}
	}
	var out []bindingScope
	for _, namespace := range slices.Sorted(maps.Keys(scopes)) {
		out = append(out, bindingScope{namespace: namespace, via: scopes[namespace]})
	}
	return out
}

func canEditBinding(rules []ScopedRule, resource, namespace, name string) bool {
	for _, sr := range rules {
		if sr.Namespace != "" && sr.Namespace != namespace {
			continue
		}
		if len(sr.Rule.ResourceNames) != 0 && !resourceNameMatches(sr.Rule.ResourceNames, name) {
			continue
		}
		if ruleGrants(sr.Rule, rbacv1.GroupName, resource, "update") || ruleGrants(sr.Rule, rbacv1.GroupName, resource, "patch") {
			return true
		}
	}
	return false
}
