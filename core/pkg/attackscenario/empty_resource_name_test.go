package attackscenario

import (
	"reflect"
	"testing"
)

// These tests pin how a resourceNames entry of "" is matched. The RBAC
// authorizer compares resourceNames literally with the request's name, and
// requests that carry no name (a top-level create, a deletecollection, an
// unfiltered list or watch) have the empty name, so a rule listing "" grants
// them. No object is named "", so the same entry grants nothing to a request
// that names an object. rbacgraph follows the same rule (#4117).

func TestPolicyRuleAllowsEmptyResourceNameAsTheAuthorizerDoes(t *testing.T) {
	tests := []struct {
		name          string
		verb          string
		group         string
		resource      string
		ruleResource  string
		resourceNames []string
		resourceName  string
		wantBase      bool
		wantName      bool
	}{
		{name: "create with only the empty name", verb: "create", resource: "pods", resourceNames: []string{""}, wantBase: true, wantName: true},
		{name: "create ignores the desired name", verb: "create", resource: "pods", resourceNames: []string{""}, resourceName: "web", wantBase: true, wantName: true},
		{name: "create with the empty name among real names", verb: "create", group: "apps", resource: "daemonsets", resourceNames: []string{"agent", ""}, wantBase: true, wantName: true},
		{name: "create restricted to real names", verb: "create", resource: "pods", resourceNames: []string{"web"}},
		{name: "deletecollection with only the empty name", verb: "deletecollection", resource: "pods", resourceNames: []string{""}, wantBase: true, wantName: true},
		{name: "deletecollection restricted to real names", verb: "deletecollection", resource: "pods", resourceNames: []string{"web"}},
		{name: "unfiltered list with the empty name", verb: "list", resource: "secrets", resourceNames: []string{""}, wantBase: true, wantName: true},
		{name: "unfiltered watch with the empty name", verb: "watch", resource: "secrets", resourceNames: []string{""}, wantBase: true, wantName: true},
		{name: "unfiltered list restricted to real names", verb: "list", resource: "secrets", resourceNames: []string{"db-password"}, wantBase: true},
		{name: "list filtered to a listed name", verb: "list", resource: "secrets", resourceNames: []string{"db-password"}, resourceName: "db-password", wantBase: true, wantName: true},
		{name: "list filtered to a name the empty entry does not cover", verb: "list", resource: "secrets", resourceNames: []string{""}, resourceName: "db-password", wantBase: true},
		{name: "get of an unspecified object with only the empty name", verb: "get", resource: "secrets", resourceNames: []string{""}, wantBase: true},
		{name: "get of a named object with only the empty name", verb: "get", resource: "secrets", resourceNames: []string{""}, resourceName: "db-password", wantBase: true},
		{name: "delete with only the empty name", verb: "delete", group: "apps", resource: "deployments", resourceNames: []string{""}, wantBase: true},
		{name: "subresource create with only the empty name", verb: "create", resource: "pods/eviction", resourceNames: []string{""}, resourceName: "web", wantBase: true},
		{name: "subresource create with a listed name", verb: "create", resource: "serviceaccounts/token", resourceNames: []string{"", "builder"}, resourceName: "builder", wantBase: true, wantName: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ruleResource := tt.ruleResource
			if ruleResource == "" {
				ruleResource = tt.resource
			}
			base, name := policyRuleAllows(
				[]string{tt.verb}, []string{tt.group}, []string{ruleResource}, tt.resourceNames,
				tt.verb, tt.group, tt.resource, tt.resourceName,
			)
			if base != tt.wantBase || name != tt.wantName {
				t.Fatalf("policyRuleAllows(%s %s, resourceNames %q, name %q) = base %v name %v, want base %v name %v",
					tt.verb, tt.resource, tt.resourceNames, tt.resourceName, base, name, tt.wantBase, tt.wantName)
			}
		})
	}
}

func TestObjectResourceNamesDropsTheEmptyName(t *testing.T) {
	for _, tt := range []struct {
		names []string
		want  []string
	}{
		{names: nil, want: nil},
		{names: []string{"a", "b"}, want: []string{"a", "b"}},
		{names: []string{""}, want: []string{}},
		{names: []string{"", "a", "", "b"}, want: []string{"a", "b"}},
		{names: []string{"*"}, want: []string{"*"}},
	} {
		if got := objectResourceNames(tt.names); !reflect.DeepEqual(got, tt.want) {
			t.Fatalf("objectResourceNames(%q) = %q, want %q", tt.names, got, tt.want)
		}
	}
}

func emptyNameDirectlyAllows(t *testing.T, rule map[string]any, query map[string]any) FactResult {
	t.Helper()
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("limited", []any{rule})),
		testResource(clusterRoleBindingObject("limited", "limited", "dev", "actor")),
	)
	markListed(session, rbacRequirements...)
	args := map[string]any{"subject": map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"}}
	for key, value := range query {
		args[key] = value
	}
	return newFullRuntime(session).Evaluate("rbac.directlyAllows", args)
}

func TestDirectlyAllowsCreateGrantedByTheEmptyResourceName(t *testing.T) {
	rule := policyRule([]any{"apps"}, []any{"daemonsets"}, []any{"create"}, []any{""})
	result := emptyNameDirectlyAllows(t, rule, map[string]any{
		"verb": "create", "resource": map[string]any{"group": "apps", "resource": "daemonsets"},
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_rule_allows")

	rule = policyRule([]any{"apps"}, []any{"daemonsets"}, []any{"create"}, []any{"agent"})
	result = emptyNameDirectlyAllows(t, rule, map[string]any{
		"verb": "create", "resource": map[string]any{"group": "apps", "resource": "daemonsets"},
	})
	assertFactResult(t, result, False, StatusEvaluated, "rbac_rule_not_found")
}

func TestDirectlyAllowsUnfilteredListGrantedByTheEmptyResourceName(t *testing.T) {
	rule := policyRule([]any{""}, []any{"secrets"}, []any{"list"}, []any{""})
	result := emptyNameDirectlyAllows(t, rule, map[string]any{"verb": "list", "resource": "secrets", "namespace": "dev"})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_rule_allows")
}

func TestDirectlyAllowsNamedVerbNotGrantedByOnlyTheEmptyResourceName(t *testing.T) {
	rule := policyRule([]any{"apps"}, []any{"deployments"}, []any{"delete"}, []any{""})
	result := emptyNameDirectlyAllows(t, rule, map[string]any{
		"verb": "delete", "resource": map[string]any{"group": "apps", "resource": "deployments"},
	})
	assertFactResult(t, result, False, StatusEvaluated, "rbac_rule_not_found")
}

func TestDirectlyAllowsNameLimitedEvidenceOmitsTheEmptyResourceName(t *testing.T) {
	rule := policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"", "db-password"})
	result := emptyNameDirectlyAllows(t, rule, map[string]any{"verb": "get", "resource": "secrets", "namespace": "dev"})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")
	if len(result.Evidence) != 1 {
		t.Fatalf("evidence = %#v, want one name-limited rule", result.Evidence)
	}
	names := result.Evidence[0].(map[string]any)["resourceNames"]
	if !reflect.DeepEqual(names, []any{"db-password"}) {
		t.Fatalf("resourceNames = %#v, want only the name an object can carry", names)
	}
}

func TestAnySubjectAllowsCreateGrantedByTheEmptyResourceName(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("team", "deployer")),
		testResource(clusterRoleObject("pod-creator", []any{policyRule([]any{""}, []any{"pods"}, []any{"create"}, []any{""})})),
		testResource(clusterRoleBindingObject("pod-creator", "pod-creator", "team", "deployer")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.anySubjectAllows", map[string]any{"verb": "create", "resource": "pods"})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_subject_rule_allows")
}

func TestDirectEscalationGrantedRuleCreateByTheEmptyResourceName(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("pod-creator", []any{policyRule([]any{""}, []any{"pods"}, []any{"create"}, []any{""})})),
		testResource(clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"pod-creator"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("binder", "binder", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "bind-verb", "verb": "create", "resource": "pods",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_permission")
}

func TestWorkloadTemplateServiceAccountNotGrantedGetByOnlyTheEmptyResourceName(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{""})}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := workloadIdentityResource("CronJob", "team", "backup", "reader")
	session := testSession(reader, role, binding, cronJob)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, cronJobRequirement}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	if result.Value != False {
		t.Fatalf("result = %#v, want FALSE: no Secret is named \"\"", result)
	}
}

func TestScheduledSecretReaderNotGrantedByOnlyTheEmptyResourceName(t *testing.T) {
	cronJob := testResource(map[string]any{
		"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"namespace": "team", "name": "backup"},
		"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "reader", "containers": []any{map[string]any{"name": "job", "image": "example.invalid/job"}}, "restartPolicy": "Never",
		}}}}},
	})
	role := testResource(clusterRoleObject("empty-name", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{""})}))
	binding := testResource(clusterRoleBindingObject("empty-name", "empty-name", "team", "reader"))
	session := testSession(cronJob, testResource(serviceAccountObject("team", "reader")), role, binding)
	markListed(session, append([]gvrRequirement{cronJobRequirement, serviceAccountRequirement}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "scheduled-secret-reader"})
	if result.Value != False {
		t.Fatalf("result = %#v, want FALSE: no Secret is named \"\"", result)
	}
}
