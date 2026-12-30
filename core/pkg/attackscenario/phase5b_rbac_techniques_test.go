package attackscenario

import (
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

type phase5BProvider struct {
	value  Value
	direct bool
}

type phase5BScopeProvider struct{}

func (phase5BScopeProvider) Evaluate(name string, args map[string]any) FactResult {
	namespace, _ := args["namespace"].(string)
	switch name {
	case "rbac.directEscalationAllows":
		return FactResult{Value: True, Status: StatusEvaluated, Reason: "fixture_scoped_escalation"}
	case "rbac.directlyAllows":
		value := False
		if namespace == "tenant-a" {
			value = True
		}
		return FactResult{Value: value, Status: StatusEvaluated, Reason: "fixture_scoped_direct"}
	default:
		return FactResult{Value: Unknown, Status: StatusInputInvalid, Reason: "fixture_fact_unexpected"}
	}
}

type phase5BScopeBinder struct{}

func (phase5BScopeBinder) Domain(source string, limit int) Domain {
	values := map[string][]any{
		"rbac.subjectIdentities": {
			map[string]any{"subject": map[string]any{"kind": "ServiceAccount", "namespace": "builders", "name": "actor"}},
		},
		"rbac.subjects": {
			map[string]any{"subject": map[string]any{"kind": "ServiceAccount", "namespace": "builders", "name": "actor"}},
		},
		"rbac.namespaces": {
			map[string]any{"namespace": "tenant-a"},
			map[string]any{"namespace": "tenant-b"},
		},
	}[source]
	if limit > 0 && len(values) > limit {
		return Domain{Values: values[:limit], Complete: true, Truncated: true, Total: len(values)}
	}
	return Domain{Values: values, Complete: true, Total: len(values)}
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

func TestPhase5BScenariosCorrelateEscalationAndExclusionNamespace(t *testing.T) {
	for _, name := range []string{
		"role-rules-mutation-to-secret-read",
		"high-privilege-binding-to-secret-read",
		"constrained-impersonation-to-workload-execution",
		"service-account-token-mint-to-secret-read",
	} {
		t.Run(name, func(t *testing.T) {
			report := Evaluate([]Definition{builtInDefinition(t, name)}, phase5BScopeProvider{}, phase5BScopeBinder{}, Options{}, "", "")
			if report.Summary.True != 1 || report.Summary.False != 1 || report.Summary.Total != 2 {
				t.Fatalf("summary = %#v, want one TRUE and one FALSE", report.Summary)
			}
			for _, result := range report.Results {
				scope, _ := result.Bindings["scope"].(map[string]any)
				namespace, _ := scope["namespace"].(string)
				switch namespace {
				case "tenant-a":
					if result.Verdict != False.String() || result.Reason != "excluded" {
						t.Fatalf("tenant-a result = %#v, want excluded FALSE", result)
					}
				case "tenant-b":
					if result.Verdict != True.String() || result.Reason != "requirements_satisfied" {
						t.Fatalf("tenant-b result = %#v, want requirements_satisfied TRUE", result)
					}
				default:
					t.Fatalf("unexpected namespace result: %#v", result)
				}
			}
		})
	}
}

func TestRBACNamespaceDomainUsesOnlyCollectedCoreNamespaces(t *testing.T) {
	session := testSession(
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "tenant-a"}}),
		testResource(map[string]any{"apiVersion": "example.io/v1", "kind": "Namespace", "metadata": map[string]any{"name": "shadow"}}),
	)
	markListed(session, namespaceRequirement)
	domain := newFullRuntime(session).Domain("rbac.namespaces", 10)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("domain = %#v, want one collected core Namespace", domain)
	}
	if namespace := domain.Values[0].(map[string]any)["namespace"]; namespace != "tenant-a" {
		t.Fatalf("domain = %#v, want tenant-a", domain)
	}
}

func TestRBACSubjectIdentityDomainDeduplicatesBindingScopes(t *testing.T) {
	objects := []map[string]any{serviceAccountObject("builders", "actor")}
	for i := 0; i < 33; i++ {
		namespace := fmt.Sprintf("tenant-%02d", i)
		objects = append(objects, roleBindingObject("reader", namespace, "Role", "reader", "builders", "actor"))
	}
	resources := make([]workloadinterface.IMetadata, 0, len(objects))
	for _, object := range objects {
		resources = append(resources, testResource(object))
	}
	session := testSession(resources...)
	markListed(session, rbacRequirements...)

	domain := newFullRuntime(session).Domain("rbac.subjectIdentities", 512)
	if !domain.Complete || domain.Truncated || domain.Total != 1 || len(domain.Values) != 1 {
		t.Fatalf("identity domain = %#v, want one actor independent of 33 binding scopes", domain)
	}
}

func TestRBACSubjectDomainsRejectWideInputBeforeMaterialization(t *testing.T) {
	subjects := make([]any, maxAttackScenarioRBACDomainSubjects+1)
	for i := range subjects {
		subjects[i] = map[string]any{"kind": "User", "name": fmt.Sprintf("user-%05d", i)}
	}
	session := testSession(testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "wide"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "reader"},
		"subjects": subjects,
	}))
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	for _, source := range []string{"rbac.subjects", "rbac.subjectIdentities"} {
		domain := runtime.Domain(source, 1)
		if domain.Complete || !domain.Truncated || domain.Reason != "rbac_subject_domain_budget_reached" || len(domain.Values) != 0 {
			t.Fatalf("%s domain = %#v, want bounded incomplete result", source, domain)
		}
	}
}

func TestRBACSubjectDomainsBoundDuplicateEntryWorkAtBoundary(t *testing.T) {
	binding := func(count int) workloadinterface.IMetadata {
		subjects := make([]any, count)
		for i := range subjects {
			subjects[i] = map[string]any{"kind": "User", "name": "duplicate"}
		}
		return testResource(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "duplicates"},
			"roleRef": map[string]any{
				"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "reader",
			},
			"subjects": subjects,
		})
	}
	for _, test := range []struct {
		name     string
		count    int
		complete bool
	}{
		{name: "exact boundary", count: maxAttackScenarioRBACDomainSubjects, complete: true},
		{name: "one over boundary", count: maxAttackScenarioRBACDomainSubjects + 1, complete: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := testSession(binding(test.count))
			markListed(session, rbacRequirements...)
			runtime := newFullRuntime(session)
			for _, source := range []string{"rbac.subjects", "rbac.subjectIdentities"} {
				domain := runtime.Domain(source, 1)
				wantValues := 1
				if !test.complete {
					wantValues = 0
				}
				if domain.Complete != test.complete || len(domain.Values) != wantValues {
					t.Fatalf("%s domain = %#v, want complete=%t and %d values", source, domain, test.complete, wantValues)
				}
				if !test.complete && (!domain.Truncated || domain.Reason != "rbac_subject_domain_budget_reached") {
					t.Fatalf("%s wide domain = %#v, want bounded truncation", source, domain)
				}
			}
		})
	}
}

func TestPhase5BScenariosThroughKubescapeRuntime(t *testing.T) {
	namespace := func() map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "dev"}}
	}
	tests := []struct {
		name    string
		objects []map[string]any
	}{
		{
			name: "role-rules-mutation-to-secret-read",
			objects: []map[string]any{
				namespace(), serviceAccountObject("dev", "actor"),
				clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}),
				clusterRoleObject("rewriter", []any{
					policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"update", "escalate"}, []any{"secret-reader"}),
					policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
				}),
				clusterRoleBindingObject("rewriter", "rewriter", "dev", "actor"),
			},
		},
		{
			name: "high-privilege-binding-to-secret-read",
			objects: []map[string]any{
				namespace(), serviceAccountObject("dev", "actor"),
				clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}),
				clusterRoleObject("binder", []any{
					policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"secret-reader"}),
					policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
				}),
				clusterRoleBindingObject("binder", "binder", "dev", "actor"),
			},
		},
		{
			name: "constrained-impersonation-to-workload-execution",
			objects: []map[string]any{
				namespace(), serviceAccountObject("dev", "actor"), serviceAccountObject("dev", "runner"),
				clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, []any{"runner"})}),
				clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor"),
				roleObject("dev", "pod-creator", []any{policyRule([]any{""}, []any{"pods"}, []any{"create"}, nil)}),
				roleBindingObject("pod-creator", "dev", "Role", "pod-creator", "dev", "runner"),
			},
		},
		{
			name: "service-account-token-mint-to-secret-read",
			objects: []map[string]any{
				namespace(), serviceAccountObject("dev", "actor"), serviceAccountObject("dev", "reader"),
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
			markListed(session, append([]gvrRequirement{serviceAccountRequirement, namespaceRequirement}, rbacRequirements...)...)
			runtime := newFullRuntime(session)
			report := Evaluate([]Definition{builtInDefinition(t, tc.name)}, runtime, runtime, Options{}, "", "")

			var actorResult *Result
			for i := range report.Results {
				actor, _ := report.Results[i].Bindings["actor"].(map[string]any)
				subject, _ := actor["subject"].(map[string]any)
				if subject["name"] == "actor" {
					actorResult = &report.Results[i]
					break
				}
			}
			if actorResult == nil || actorResult.Verdict != True.String() || actorResult.Reason != "requirements_satisfied" {
				t.Fatalf("actor result = %#v; summary = %#v, want runtime-backed TRUE", actorResult, report.Summary)
			}
			if actorResult.ExecutionVerified {
				t.Fatalf("static runtime claimed execution verification: %#v", actorResult)
			}
		})
	}
}

func TestDirectEscalationFactUsesOnlyCollectedQueryNamespaceForNewBinding(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "target"}}),
		testResource(clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"secret-reader"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("binder", "binder", "dev", "actor")),
	)
	markListed(session, append(append([]gvrRequirement{}, rbacRequirements...), namespaceRequirement)...)
	runtime := newFullRuntime(session)
	query := map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets", "namespace": "target",
	}
	assertFactResult(t, runtime.Evaluate("rbac.directEscalationAllows", query), True, StatusEvaluated, "rbac_direct_escalation_grants_permission")

	query["namespace"] = "not-collected"
	assertFactResult(t, runtime.Evaluate("rbac.directEscalationAllows", query), False, StatusEvaluated, "rbac_direct_escalation_not_found")
}

func TestDirectEscalationFactKeepsMissingNamespaceInventoryInconclusive(t *testing.T) {
	objects := []workloadinterface.IMetadata{
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"secret-reader"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("binder", "binder", "dev", "actor")),
	}
	query := map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets", "namespace": "target",
	}

	incomplete := testSession(objects...)
	markListed(incomplete, rbacRequirements...)
	assertFactResult(t, newFullRuntime(incomplete).Evaluate("rbac.directEscalationAllows", query),
		Unknown, StatusInputMissing, "collection_not_listed:namespaces")

	complete := testSession(objects...)
	markListed(complete, append(append([]gvrRequirement{}, rbacRequirements...), namespaceRequirement)...)
	assertFactResult(t, newFullRuntime(complete).Evaluate("rbac.directEscalationAllows", query),
		False, StatusEvaluated, "rbac_direct_escalation_not_found")
}

func TestDirectEscalationFactLetsPositiveRBACPathWinWithMissingNamespaceInventory(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(roleObject("target", "secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"roles"}, []any{"bind"}, []any{"secret-reader"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("binder", "binder", "dev", "actor")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets", "namespace": "target",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_permission")
}

func TestDirectEscalationFactUsesCollectedQueryNamespaceForRoleRewrite(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "target"}}),
		testResource(clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleObject("rewriter", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"update", "escalate"}, []any{"secret-reader"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("rewriter", "rewriter", "dev", "actor")),
	)
	markListed(session, append(append([]gvrRequirement{}, rbacRequirements...), namespaceRequirement)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "escalate-verb", "verb": "get", "resource": "secrets", "namespace": "target",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_unbounded_permission")
}

func TestDirectEscalationFactTreatsUnrestrictedGroupsAsSystemMasters(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("impersonator", []any{
			policyRule([]any{""}, []any{"users"}, []any{"impersonate"}, []any{"alice"}),
			policyRule([]any{""}, []any{"groups"}, []any{"impersonate"}, nil),
		})),
		testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "delete", "resource": "nodes", "scope": "cluster",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_reaches_superuser")
}

func TestDirectRBACNameLimitedEvidenceIsBounded(t *testing.T) {
	rules := make([]any, 20)
	for i := range rules {
		names := make([]any, 20)
		for j := range names {
			names[j] = fmt.Sprintf("secret-%02d-%02d", i, j)
		}
		rules[i] = policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)
	}
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("limited-reader", rules)),
		testResource(clusterRoleBindingObject("limited-reader", "limited-reader", "dev", "actor")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"verb":    "get", "resource": "secrets", "namespace": "dev",
	})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")
	if len(result.Evidence) != maxRBACNameLimitedEvidence || result.Details["nameLimitedEvidenceTruncated"] != true {
		t.Fatalf("result = %#v, want bounded and marked name-limited evidence", result)
	}
	for _, raw := range result.Evidence {
		names, ok := raw.(map[string]any)["resourceNames"].([]any)
		if !ok || len(names) != maxRBACResourceNamesPerEvidenceItem {
			t.Fatalf("evidence item = %#v, want %d resource names", raw, maxRBACResourceNamesPerEvidenceItem)
		}
	}
}

func TestDirectRBACRejectsWideRuleInputBeforeNameScan(t *testing.T) {
	names := make([]any, maxAttackScenarioRBACEscalationNodes+1)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("wide-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)})),
		testResource(clusterRoleBindingObject("wide-reader", "wide-reader", "dev", "actor")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"verb":    "get", "resource": "secrets", "namespace": "dev",
	})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_direct_rule_budget_reached")
}

func TestDirectRBACIgnoresUnrelatedWideRoleInventory(t *testing.T) {
	objects := []map[string]any{
		serviceAccountObject("dev", "actor"),
		clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}),
		clusterRoleBindingObject("reader", "reader", "dev", "actor"),
	}
	for i := 0; i < 16_384; i++ {
		objects = append(objects, roleObject("unrelated", fmt.Sprintf("unused-%05d", i), nil))
	}
	resources := make([]workloadinterface.IMetadata, 0, len(objects))
	for _, object := range objects {
		resources = append(resources, testResource(object))
	}
	session := testSession(resources...)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"verb":    "get", "resource": "secrets", "namespace": "dev",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_rule_allows")
	result = newFullRuntime(session).Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "unbound"},
		"verb":    "get", "resource": "secrets", "namespace": "dev",
	})
	assertFactResult(t, result, False, StatusEvaluated, "rbac_rule_not_found")
}

func TestDirectEscalationContinuesAfterOneWideTarget(t *testing.T) {
	for _, tc := range []struct{ name, wideName, readerName string }{
		{name: "truncated target first", wideName: "a-wide", readerName: "z-reader"},
		{name: "confirmed target first", wideName: "z-wide", readerName: "a-reader"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wideRules := make([]any, maxAttackScenarioRBACEscalationNodes+1)
			for i := range wideRules {
				wideRules[i] = policyRule([]any{""}, []any{"configmaps"}, []any{"get"}, nil)
			}
			session := testSession(
				testResource(serviceAccountObject("dev", "actor")),
				testResource(serviceAccountObject("dev", tc.wideName)),
				testResource(serviceAccountObject("dev", tc.readerName)),
				testResource(clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, []any{tc.wideName, tc.readerName})})),
				testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
				testResource(clusterRoleObject("wide", wideRules)),
				testResource(clusterRoleBindingObject("wide", "wide", "dev", tc.wideName)),
				testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
				testResource(clusterRoleBindingObject("reader", "reader", "dev", tc.readerName)),
			)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
			result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
				"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
				"primitive": "impersonate", "verb": "get", "resource": "secrets", "namespace": "dev",
			})
			assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_permission")
		})
	}
}

func TestDirectEscalationUsesSharedTargetRuleBudgetInEitherOrder(t *testing.T) {
	readerRules := make([]any, 2_050)
	for i := range readerRules {
		readerRules[i] = policyRule([]any{""}, []any{"configmaps"}, []any{"get"}, nil)
	}
	readerRules[len(readerRules)-1] = policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)

	for _, tc := range []struct{ name, readerName, emptyName string }{
		{name: "matching target sorts first", readerName: "a-reader", emptyName: "z-empty"},
		{name: "matching target sorts last", readerName: "z-reader", emptyName: "a-empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := testSession(
				testResource(serviceAccountObject("dev", "actor")),
				testResource(serviceAccountObject("dev", tc.readerName)),
				testResource(serviceAccountObject("dev", tc.emptyName)),
				testResource(clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, []any{tc.readerName, tc.emptyName})})),
				testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
				testResource(clusterRoleObject("reader", readerRules)),
				testResource(clusterRoleBindingObject("reader", "reader", "dev", tc.readerName)),
				testResource(clusterRoleObject("empty", nil)),
				testResource(clusterRoleBindingObject("empty", "empty", "dev", tc.emptyName)),
			)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)

			result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
				"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
				"primitive": "impersonate", "verb": "get", "resource": "secrets", "namespace": "dev",
			})
			assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_permission")
		})
	}
}

func TestDirectEscalationSharesTargetRuleBudgetAcrossQuery(t *testing.T) {
	// Each target costs about 10,000 work units: individually below the
	// 16,384-node query limit, but over it in aggregate.
	rules := make([]any, 2_500)
	for i := range rules {
		rules[i] = policyRule([]any{""}, []any{"configmaps"}, []any{"get"}, nil)
	}
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(serviceAccountObject("dev", "target-a")),
		testResource(serviceAccountObject("dev", "target-b")),
		testResource(clusterRoleObject("impersonator", []any{policyRule([]any{""}, []any{"serviceaccounts"}, []any{"impersonate"}, []any{"target-a", "target-b"})})),
		testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
		testResource(clusterRoleObject("target-a", rules)),
		testResource(clusterRoleBindingObject("target-a", "target-a", "dev", "target-a")),
		testResource(clusterRoleObject("target-b", rules)),
		testResource(clusterRoleBindingObject("target-b", "target-b", "dev", "target-b")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "get", "resource": "secrets", "namespace": "dev",
	})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_escalation_target_rule_budget_reached")
}

func TestTokenMintNegativeDoesNotRequireNamespaceInventory(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("minter", []any{policyRule([]any{""}, []any{"serviceaccounts/token"}, []any{"create"}, []any{"absent"})})),
		testResource(clusterRoleBindingObject("minter", "minter", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "mint-serviceaccount-token", "verb": "get", "resource": "secrets", "namespace": "missing",
	})
	assertFactResult(t, result, False, StatusEvaluated, "rbac_direct_escalation_not_found")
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

func TestDirectEscalationFactSkipsKnownOutOfScopeUncertainty(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("builders", "actor")),
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "tenant-b"}}),
		testResource(roleObject("tenant-a", "rewriter", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"roles"}, []any{"update", "escalate"}, nil),
		})),
		testResource(roleBindingObject("rewriter", "tenant-a", "Role", "rewriter", "builders", "actor")),
	)
	markListed(session, append(append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...), namespaceRequirement)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "builders", "name": "actor"},
		"primitive": "escalate-verb", "verb": "get", "resource": "secrets", "namespace": "tenant-b",
	})
	assertFactResult(t, result, False, StatusEvaluated, "rbac_direct_escalation_not_found")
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
	if result.Value != Unknown || result.Status != StatusInputMissing || result.Reason != "rbac_direct_rule_budget_reached" {
		t.Fatalf("result = %#v, want bounded-input UNKNOWN", result)
	}
}

func TestDirectEscalationFactDeduplicatesRulesFromRepeatedBindings(t *testing.T) {
	objects := []map[string]any{
		serviceAccountObject("dev", "actor"),
		clusterRoleObject("impersonator", []any{policyRule(
			[]any{""}, []any{"users"}, []any{"impersonate"}, []any{"one", "two", "three", "four", "five"},
		)}),
	}
	for i := 0; i < 1000; i++ {
		objects = append(objects, clusterRoleBindingObject(fmt.Sprintf("impersonator-%04d", i), "impersonator", "dev", "actor"))
	}
	resources := make([]workloadinterface.IMetadata, 0, len(objects))
	for _, object := range objects {
		resources = append(resources, testResource(object))
	}
	session := testSession(resources...)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, result, False, StatusEvaluated, "rbac_direct_escalation_not_found")
}

func TestDirectEscalationFactKeepsNameLimitedTargetPermissionUnresolved(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")), testResource(serviceAccountObject("dev", "reader")),
		testResource(roleObject("dev", "token-minter", []any{policyRule([]any{""}, []any{"serviceaccounts/token"}, []any{"create"}, nil)})),
		testResource(roleBindingObject("token-minter", "dev", "Role", "token-minter", "dev", "actor")),
		testResource(clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"db-password"})})),
		testResource(clusterRoleBindingObject("secret-reader", "secret-reader", "dev", "reader")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	query := map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "mint-serviceaccount-token", "verb": "get", "resource": "secrets",
	}

	result := runtime.Evaluate("rbac.directEscalationAllows", query)
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")

	query["resource_name"] = "db-password"
	result = runtime.Evaluate("rbac.directEscalationAllows", query)
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_permission")

	query["resource_name"] = "another-secret"
	result = runtime.Evaluate("rbac.directEscalationAllows", query)
	assertFactResult(t, result, False, StatusEvaluated, "rbac_direct_escalation_not_found")
}

func TestDirectEscalationFactKeepsNameLimitedGrantedRuleUnresolved(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("secret-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"db-password"})})),
		testResource(clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"secret-reader"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("binder", "binder", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	query := map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets",
	}

	result := runtime.Evaluate("rbac.directEscalationAllows", query)
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")
	query["resource_name"] = "db-password"
	assertFactResult(t, runtime.Evaluate("rbac.directEscalationAllows", query), True, StatusEvaluated, "rbac_direct_escalation_grants_permission")
	query["resource_name"] = "another-secret"
	assertFactResult(t, runtime.Evaluate("rbac.directEscalationAllows", query), False, StatusEvaluated, "rbac_direct_escalation_not_found")
}

func TestDirectEscalationFactRecognizesSystemMastersTarget(t *testing.T) {
	session := testSession(
		testResource(serviceAccountObject("dev", "actor")),
		testResource(clusterRoleObject("impersonator", []any{policyRule(
			[]any{""}, []any{"users", "groups"}, []any{"impersonate"}, []any{"system:masters"},
		)})),
		testResource(clusterRoleBindingObject("impersonator", "impersonator", "dev", "actor")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"primitive": "impersonate", "verb": "create", "resource": "pods",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_reaches_superuser")
	direct := runtime.Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "dev", "name": "actor"},
		"verb":    "create", "resource": "pods",
	})
	assertFactResult(t, direct, False, StatusEvaluated, "rbac_rule_not_found")
}

func TestDirectRBACRecognizesSystemMastersAsSuperuser(t *testing.T) {
	session := testSession()
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "Group", "name": "system:masters"},
		"verb":    "get", "resource": "secrets", "namespace": "target",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_superuser_allows")
}

func TestRoleRulesMutationExcludesSystemMastersActor(t *testing.T) {
	session := testSession(
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "target"}}),
		testResource(clusterRoleObject("rewriter", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"update", "escalate"}, nil),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": "masters-rewriter"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "rewriter"},
			"subjects": []any{map[string]any{"kind": "Group", "name": "system:masters"}},
		}),
	)
	markListed(session, append(append([]gvrRequirement{}, rbacRequirements...), namespaceRequirement)...)
	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{builtInDefinition(t, "role-rules-mutation-to-secret-read")}, runtime, runtime, Options{}, "", "")
	for _, result := range report.Results {
		actor, _ := result.Bindings["actor"].(map[string]any)
		subject, _ := actor["subject"].(map[string]any)
		if subject["kind"] == "Group" && subject["name"] == "system:masters" {
			if result.Verdict != False.String() || result.Reason != "excluded" {
				t.Fatalf("system:masters result = %#v, want excluded FALSE", result)
			}
			return
		}
	}
	t.Fatal("system:masters actor result not found")
}

func assertFactResult(t *testing.T, result FactResult, value Value, status, reason string) {
	t.Helper()
	if result.Value != value || result.Status != status || result.Reason != reason {
		t.Fatalf("result = %#v, want value=%s status=%s reason=%s", result, value, status, reason)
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
