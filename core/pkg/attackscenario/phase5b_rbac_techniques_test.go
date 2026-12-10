package attackscenario

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

type phase5BProvider struct {
	value  Value
	direct bool
}

func (p phase5BProvider) Evaluate(name string, _ map[string]any) FactResult {
	switch name {
	case "rbac.directEscalationAllows":
		if p.value == Unknown {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "fixture_escalation_incomplete"}
		}
		return FactResult{Value: p.value, Status: StatusEvaluated, Reason: "fixture_escalation"}
	case "rbac.directlyAllows":
		value := False
		if p.direct {
			value = True
		}
		return FactResult{Value: value, Status: StatusEvaluated, Reason: "fixture_direct_permission"}
	default:
		return FactResult{Value: Unknown, Status: StatusInputInvalid, Reason: "fixture_fact_unexpected"}
	}
}

func TestPhase5BScenariosExcludeExistingDirectPermission(t *testing.T) {
	for _, name := range []string{
		"role-rules-mutation-to-secret-read",
		"high-privilege-binding-to-secret-read",
		"constrained-impersonation-to-workload-execution",
		"service-account-token-mint-to-secret-read",
	} {
		report := Evaluate([]Definition{builtInDefinition(t, name)}, phase5BProvider{value: True, direct: true}, fixtureBinder{}, Options{}, "", "")
		if len(report.Results) != 1 || report.Results[0].Verdict != False.String() || report.Results[0].Reason != "excluded" {
			t.Fatalf("%s report = %#v, want excluded FALSE", name, report)
		}
	}
}

func TestPhase5BScenarioVerdicts(t *testing.T) {
	for _, name := range []string{
		"role-rules-mutation-to-secret-read",
		"high-privilege-binding-to-secret-read",
		"constrained-impersonation-to-workload-execution",
		"service-account-token-mint-to-secret-read",
	} {
		for _, want := range []Value{True, False, Unknown} {
			t.Run(name+"/"+want.String(), func(t *testing.T) {
				report := Evaluate([]Definition{builtInDefinition(t, name)}, phase5BProvider{value: want}, fixtureBinder{}, Options{}, "", "")
				if len(report.Results) != 1 || report.Results[0].Verdict != want.String() {
					t.Fatalf("report = %#v, want one %s result", report, want)
				}
				if report.Results[0].ExecutionVerified {
					t.Fatalf("static scenario claimed execution verification: %#v", report.Results[0])
				}
			})
		}
	}
}

func TestDirectEscalationFactThroughKubescapeRBACGraph(t *testing.T) {
	tests := []struct {
		name      string
		primitive string
		verb      string
		resource  string
		objects   []map[string]any
	}{
		{
			name: "role rewrite", primitive: "escalate-verb", verb: "get", resource: "secrets",
			objects: []map[string]any{
				serviceAccountObject("dev", "actor"),
				clusterRoleObject("rewriter", []any{policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"update", "escalate"}, nil)}),
				clusterRoleBindingObject("rewriter", "rewriter", "dev", "actor"),
			},
		},
		{
			name: "high privilege bind", primitive: "bind-verb", verb: "get", resource: "secrets",
			objects: []map[string]any{
				serviceAccountObject("dev", "actor"),
				clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}),
				clusterRoleObject("binder", []any{
					policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"secret-reader"}),
					policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
				}),
				clusterRoleBindingObject("binder", "binder", "dev", "actor"),
			},
		},
		{
			name: "constrained impersonation", primitive: "impersonate", verb: "create", resource: "pods",
			objects: []map[string]any{
				serviceAccountObject("dev", "actor"), serviceAccountObject("dev", "runner"),
				clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, []any{"runner"})}),
				clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor"),
				roleObject("dev", "pod-creator", []any{policyRule([]any{""}, []any{"pods"}, []any{"create"}, nil)}),
				roleBindingObject("pod-creator", "dev", "Role", "pod-creator", "dev", "runner"),
			},
		},
		{
			name: "service account token mint", primitive: "mint-serviceaccount-token", verb: "get", resource: "secrets",
			objects: []map[string]any{
				serviceAccountObject("dev", "actor"), serviceAccountObject("dev", "reader"),
				roleObject("dev", "token-minter", []any{policyRule([]any{""}, []any{"serviceaccounts/token"}, []any{"create"}, nil)}),
				roleBindingObject("token-minter", "dev", "Role", "token-minter", "dev", "actor"),
				clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}),
				clusterRoleBindingObject("secret-reader", "secret-reader", "dev", "reader"),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resources := make([]workloadinterface.IMetadata, 0, len(tc.objects))
			for _, object := range tc.objects {
				resources = append(resources, testResource(object))
			}
			session := testSession(resources...)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
			runtime := newFullRuntime(session)
			result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
				"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
				"primitive": tc.primitive, "verb": tc.verb, "resource": tc.resource,
			})
			if result.Value != True || result.Status != StatusEvaluated {
				t.Fatalf("result = %#v, want TRUE", result)
			}
		})
	}
}

func TestDirectEscalationFactRequiresCompleteServiceAccountInventory(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(roleObject("dev", "token-minter", []any{policyRule([]any{""}, []any{"serviceaccounts/token"}, []any{"create"}, nil)})),
		testResource(roleBindingObject("token-minter", "dev", "Role", "token-minter", "dev", "actor")),
	)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "mint-serviceaccount-token", "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Status != StatusInputMissing || result.Reason != "collection_not_listed:serviceaccounts" {
		t.Fatalf("result = %#v, want incomplete ServiceAccount inventory UNKNOWN", result)
	}
}

func TestDirectEscalationFactKeepsUnboundedIdentityTargetsUnknown(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"users"}, []any{"impersonate"}, nil)})),
		testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Status != StatusInputMissing || result.Reason != "rbac_escalation_target_incomplete" {
		t.Fatalf("result = %#v, want unbounded identity target UNKNOWN", result)
	}
}

func TestDirectEscalationFactDoesNotInventTargetPermission(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")), testResource(serviceAccountObject("dev", "runner")),
		testResource(clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, []any{"runner"})})),
		testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "create", "resource": "pods",
	})
	if result.Value != False || result.Status != StatusEvaluated {
		t.Fatalf("result = %#v, want complete negative FALSE", result)
	}
}

func TestDirectEscalationFactRejectsWideRulesBeforeEdgeExpansion(t *testing.T) {
	names := make([]any, maxAttackScenarioRBACEscalationNodes+1)
	for i := range names {
		names[i] = "target"
	}
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("wide-impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, names)})),
		testResource(clusterRoleBindingObject("wide-impersonator", "wide-impersonator", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "get", "resource": "secrets",
	})
	if result.Value != Unknown || result.Status != StatusInputMissing || result.Reason != "rbac_escalation_input_too_wide" {
		t.Fatalf("result = %#v, want bounded-input UNKNOWN", result)
	}
}

func serviceAccountObject(namespace, name string) map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": namespace, "name": name}}
}

func policyRule(groups, resources, verbs, names []any) map[string]any {
	rule := map[string]any{"apiGroups": groups, "resources": resources, "verbs": verbs}
	if names != nil {
		rule["resourceNames"] = names
	}
	return rule
}

func clusterRoleObject(name string, rules []any) map[string]any {
	return map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": name}, "rules": rules}
}

func roleObject(namespace, name string, rules []any) map[string]any {
	return map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": map[string]any{"namespace": namespace, "name": name}, "rules": rules}
}

func clusterRoleBindingObject(name, role, subjectNamespace, subjectName string) map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": name},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": subjectNamespace, "name": subjectName}},
	}
}

func roleBindingObject(name, namespace, roleKind, role, subjectNamespace, subjectName string) map[string]any {
	return map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": map[string]any{"namespace": namespace, "name": name},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": roleKind, "name": role},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": subjectNamespace, "name": subjectName}},
	}
}
