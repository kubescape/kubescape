package attackscenario

import (
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestAdmissionWebhookRecognizesWorkloadControllersAndWildcard(t *testing.T) {
	tests := []struct {
		name      string
		groups    []string
		resources []string
	}{
		{name: "deployment", groups: []string{"apps"}, resources: []string{"deployments"}},
		{name: "all resources and subresources", groups: []string{"*"}, resources: []string{"*/*"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if !admissionRuleTargetsWorkload([]string{"CREATE"}, test.groups, test.resources) {
				t.Fatalf("%s target was not recognized as a workload", test.name)
			}
		})
	}
}

func TestNativeMutationRequiresWorkloadTarget(t *testing.T) {
	policy := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicy",
		"metadata": map[string]any{"name": "configmaps-only"},
		"spec": map[string]any{
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration"}},
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
				"operations": []any{"CREATE", "UPDATE"}, "apiGroups": []any{""}, "resources": []any{"configmaps"},
			}}},
		},
	})
	binding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "configmaps-only"}, "spec": map[string]any{"policyName": "configmaps-only"},
	})
	session := testSession(policy, binding)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)

	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	if result.Value != False {
		t.Fatalf("ConfigMap-only mutation = %#v, want FALSE", result)
	}
}

func TestNativeMutationRequiresOneCommonRequest(t *testing.T) {
	policy := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicy",
		"metadata": map[string]any{"name": "pod-create"},
		"spec": map[string]any{
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration"}},
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
				"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			}}},
		},
	})
	binding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "pod-update"},
		"spec": map[string]any{
			"policyName": "pod-create",
			"matchResources": map[string]any{"resourceRules": []any{map[string]any{
				"operations": []any{"UPDATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			}}},
		},
	})
	session := testSession(policy, binding)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)

	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	if result.Value != False {
		t.Fatalf("disjoint policy and binding requests = %#v, want FALSE", result)
	}

	binding.GetObject()["spec"].(map[string]any)["matchResources"].(map[string]any)["resourceRules"].([]any)[0].(map[string]any)["operations"] = []any{"CREATE"}
	result = newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	if result.Value != True {
		t.Fatalf("common Pod CREATE request = %#v, want TRUE", result)
	}
}

func TestNativeMutationAppliesBindingExclusions(t *testing.T) {
	policy := testResource(nativeMutationPolicyObject("pod-create", map[string]any{
		"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
	}))
	binding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "exclude-pods"},
		"spec": map[string]any{
			"policyName": "pod-create",
			"matchResources": map[string]any{"excludeResourceRules": []any{map[string]any{
				"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			}}},
		},
	})
	session := testSession(policy, binding)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)

	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	if result.Value != False {
		t.Fatalf("Pods excluded from unrestricted binding = %#v, want FALSE", result)
	}
}

func TestNativeMutationRejectsNonMutatingWorkloadRequests(t *testing.T) {
	for _, test := range []struct {
		name string
		rule map[string]any
	}{
		{name: "cluster scoped Pod rule", rule: map[string]any{
			"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}, "scope": "Cluster",
		}},
		{name: "Deployment status subresource", rule: map[string]any{
			"operations": []any{"UPDATE"}, "apiGroups": []any{"apps"}, "apiVersions": []any{"v1"}, "resources": []any{"deployments/status"},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := testResource(nativeMutationPolicyObject("policy", test.rule))
			binding := testResource(map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
				"metadata": map[string]any{"name": "binding"}, "spec": map[string]any{"policyName": "policy"},
			})
			session := testSession(policy, binding)
			markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)
			result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
			if result.Value != False {
				t.Fatalf("non-mutating request = %#v, want FALSE", result)
			}
		})
	}
}

func TestNativeMutationAccountsForMatchConditions(t *testing.T) {
	for _, test := range []struct {
		name       string
		expression string
		want       Value
	}{
		{name: "literal false is inactive", expression: "false", want: False},
		{name: "dynamic expression is unresolved", expression: "object.metadata.name.startsWith('prod-')", want: Unknown},
		{name: "literal true remains active", expression: "true", want: True},
	} {
		t.Run(test.name, func(t *testing.T) {
			policyObject := nativeMutationPolicyObject("policy", map[string]any{
				"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			})
			policyObject["spec"].(map[string]any)["matchConditions"] = []any{map[string]any{"name": "condition", "expression": test.expression}}
			policy := testResource(policyObject)
			binding := testResource(map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
				"metadata": map[string]any{"name": "binding"}, "spec": map[string]any{"policyName": "policy"},
			})
			session := testSession(policy, binding)
			markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)
			result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
			if result.Value != test.want {
				t.Fatalf("match condition result = %#v, want %s", result, test.want)
			}
		})
	}
}

func nativeMutationPolicyObject(name string, rule map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicy",
		"metadata": map[string]any{"name": name},
		"spec": map[string]any{
			"mutations":        []any{map[string]any{"patchType": "ApplyConfiguration"}},
			"matchConstraints": map[string]any{"resourceRules": []any{rule}},
		},
	}
}

func TestAdmissionWorkloadRuleOverlapUsesAllRequestDimensions(t *testing.T) {
	rule := func(operation, group, version, resource string) admissionWorkloadRule {
		return admissionWorkloadRule{
			operations: []string{operation}, groups: []string{group},
			versions: []string{version}, resources: []string{resource},
		}
	}
	for _, test := range []struct {
		name        string
		left, right admissionWorkloadRule
		want        bool
	}{
		{name: "same request", left: rule("CREATE", "", "v1", "pods"), right: rule("CREATE", "", "v1", "pods"), want: true},
		{name: "operation differs", left: rule("CREATE", "", "v1", "pods"), right: rule("UPDATE", "", "v1", "pods")},
		{name: "group and resource differ", left: rule("CREATE", "", "v1", "pods"), right: rule("CREATE", "apps", "v1", "deployments")},
		{name: "version differs", left: rule("CREATE", "", "v1", "pods"), right: rule("CREATE", "", "v2", "pods")},
		{name: "wildcards overlap", left: rule("*", "*", "*", "*"), right: rule("UPDATE", "batch", "v1", "jobs"), want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			remaining := 128
			got, complete := admissionWorkloadRulesOverlap([]admissionWorkloadRule{test.left}, []admissionWorkloadRule{test.right}, &remaining)
			if !complete || got != test.want {
				t.Fatalf("overlap = %t, want %t", got, test.want)
			}
		})
	}
}

func TestNativeMutationCorrelatesSelectorsAndResourceNames(t *testing.T) {
	tests := []struct {
		name            string
		operation       string
		selectorField   string
		policySelector  map[string]any
		bindingSelector map[string]any
		policyNames     []any
		bindingNames    []any
		want            Value
	}{
		{
			name:            "object selector label transition on update",
			operation:       "UPDATE",
			policySelector:  map[string]any{"matchLabels": map[string]any{"app": "worker"}},
			bindingSelector: map[string]any{"matchLabels": map[string]any{"app": "web"}},
			want:            True,
		},
		{
			name:            "disjoint object selectors on create",
			operation:       "CREATE",
			policySelector:  map[string]any{"matchLabels": map[string]any{"app": "worker"}},
			bindingSelector: map[string]any{"matchLabels": map[string]any{"app": "web"}},
			want:            False,
		},
		{
			name:            "disjoint namespace selectors on update",
			operation:       "UPDATE",
			selectorField:   "namespaceSelector",
			policySelector:  map[string]any{"matchLabels": map[string]any{"team": "blue"}},
			bindingSelector: map[string]any{"matchLabels": map[string]any{"team": "green"}},
			want:            False,
		},
		{
			name: "disjoint resource names", operation: "UPDATE", policyNames: []any{"worker"}, bindingNames: []any{"web"}, want: False,
		},
		{
			name:            "same selector and name",
			operation:       "UPDATE",
			policySelector:  map[string]any{"matchLabels": map[string]any{"app": "worker"}},
			bindingSelector: map[string]any{"matchLabels": map[string]any{"app": "worker"}},
			policyNames:     []any{"worker"}, bindingNames: []any{"worker"}, want: True,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			selectorField := test.selectorField
			if selectorField == "" {
				selectorField = "objectSelector"
			}
			policyRule := map[string]any{
				"operations": []any{test.operation}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			}
			if test.policyNames != nil {
				policyRule["resourceNames"] = test.policyNames
			}
			policyObject := nativeMutationPolicyObject("policy", policyRule)
			if test.policySelector != nil {
				policyObject["spec"].(map[string]any)["matchConstraints"].(map[string]any)[selectorField] = test.policySelector
			}
			bindingRule := map[string]any{
				"operations": []any{test.operation}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			}
			if test.bindingNames != nil {
				bindingRule["resourceNames"] = test.bindingNames
			}
			matchResources := map[string]any{"resourceRules": []any{bindingRule}}
			if test.bindingSelector != nil {
				matchResources[selectorField] = test.bindingSelector
			}
			binding := testResource(map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
				"metadata": map[string]any{"name": "binding"},
				"spec":     map[string]any{"policyName": "policy", "matchResources": matchResources},
			})
			session := testSession(testResource(policyObject), binding)
			markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)
			result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
			if result.Value != test.want {
				t.Fatalf("result = %#v, want %s", result, test.want)
			}
		})
	}
}

func TestNativeMutationNamedExclusionDoesNotExcludeOtherNames(t *testing.T) {
	policy := testResource(nativeMutationPolicyObject("policy", map[string]any{
		"operations": []any{"UPDATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
	}))
	binding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "binding"},
		"spec": map[string]any{
			"policyName": "policy",
			"matchResources": map[string]any{"excludeResourceRules": []any{map[string]any{
				"operations": []any{"UPDATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"}, "resourceNames": []any{"skip-me"},
			}}},
		},
	})
	session := testSession(policy, binding)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)
	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	if result.Value != True {
		t.Fatalf("named exclusion result = %#v, want TRUE for another Pod name", result)
	}
}

func TestNativeMutationParameterCoverageIsRequired(t *testing.T) {
	policyObject := nativeMutationPolicyObject("policy", map[string]any{
		"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
	})
	policyObject["spec"].(map[string]any)["paramKind"] = map[string]any{"apiVersion": "example.test/v1", "kind": "PolicyParam"}
	binding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "binding"},
		"spec": map[string]any{
			"policyName": "policy", "paramRef": map[string]any{"name": "missing", "parameterNotFoundAction": "Allow"},
		},
	})
	session := testSession(testResource(policyObject), binding)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement)
	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	if result.Value != Unknown {
		t.Fatalf("missing parameter result = %#v, want UNKNOWN", result)
	}
}

func TestAdmissionOverlapBudgetRejectsPairwiseExplosion(t *testing.T) {
	left := make([]admissionWorkloadRule, 200)
	right := make([]admissionWorkloadRule, 200)
	for i := range left {
		left[i] = admissionWorkloadRule{operations: []string{"CREATE"}, groups: []string{""}, versions: []string{"v1"}, resources: []string{"pods"}}
		right[i] = admissionWorkloadRule{operations: []string{"UPDATE"}, groups: []string{""}, versions: []string{"v1"}, resources: []string{"pods"}}
	}
	remaining := 32
	if overlap, complete := admissionWorkloadRulesOverlap(left, right, &remaining); overlap || complete {
		t.Fatalf("wide disjoint overlap = (%t, %t), want bounded incomplete", overlap, complete)
	}
}

func TestWebhookMutationHonorsConditionsScopeAndSubresources(t *testing.T) {
	tests := []struct {
		name      string
		condition string
		scope     string
		resource  string
		want      Value
	}{
		{name: "literal false", condition: "false", resource: "pods", want: False},
		{name: "dynamic condition", condition: "object.metadata.name == 'api'", resource: "pods", want: Unknown},
		{name: "cluster scope", scope: "Cluster", resource: "pods", want: False},
		{name: "status subresource", resource: "deployments/status", want: False},
		{name: "active namespaced rule", condition: "true", scope: "Namespaced", resource: "deployments", want: True},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := map[string]any{"operations": []any{"UPDATE"}, "apiGroups": []any{"apps"}, "apiVersions": []any{"v1"}, "resources": []any{test.resource}}
			if test.resource == "pods" {
				rule["apiGroups"] = []any{""}
			}
			if test.scope != "" {
				rule["scope"] = test.scope
			}
			webhook := map[string]any{"rules": []any{rule}}
			if test.condition != "" {
				webhook["matchConditions"] = []any{map[string]any{"name": "condition", "expression": test.condition}}
			}
			configuration := testResource(map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
				"metadata": map[string]any{"name": "test"}, "webhooks": []any{webhook},
			})
			session := testSession(configuration)
			markListed(session, mutatingWebhookRequirement)
			if test.resource == "pods" {
				markListed(session, podRequirement)
			} else {
				markListed(session, deploymentRequirement)
			}
			result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "webhook"})
			if result.Value != test.want {
				t.Fatalf("result = %#v, want %s", result, test.want)
			}
		})
	}
}

func TestWebhookMutationRequiresServedRuleVersion(t *testing.T) {
	configuration := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
		"metadata": map[string]any{"name": "legacy"}, "webhooks": []any{map[string]any{
			"name": "legacy.example.test", "matchPolicy": "Exact", "rules": []any{map[string]any{
				"operations": []any{"CREATE"}, "apiGroups": []any{"extensions"},
				"apiVersions": []any{"v1beta1"}, "resources": []any{"deployments"},
			}},
		}},
	})
	session := testSession(configuration)
	markListed(session, mutatingWebhookRequirement, deploymentRequirement)
	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "webhook"})
	if result.Value != Unknown || result.Reason != "admission_workload_target_unverified" {
		t.Fatalf("unserved exact webhook version = %#v, want UNKNOWN", result)
	}
}

func TestWebhookMutationRecognizesPodEphemeralContainerUpdates(t *testing.T) {
	for _, resourcePattern := range []string{"pods/ephemeralcontainers", "pods/*"} {
		t.Run(resourcePattern, func(t *testing.T) {
			configuration := testResource(map[string]any{
				"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
				"metadata": map[string]any{"name": "ephemeral"}, "webhooks": []any{map[string]any{
					"name": "ephemeral.example.test", "matchPolicy": "Exact", "rules": []any{map[string]any{
						"operations": []any{"UPDATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"},
						"resources": []any{resourcePattern},
					}},
				}},
			})
			session := testSession(configuration)
			markListed(session, mutatingWebhookRequirement, podRequirement)
			result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "webhook"})
			if result.Value != True {
				t.Fatalf("Pod subresource webhook = %#v, want TRUE", result)
			}
		})
	}
}

func TestNativeMutationParameterNamespaceFollowsMatchedRequest(t *testing.T) {
	policyObject := nativeMutationPolicyObject("policy", map[string]any{
		"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
	})
	policyObject["spec"].(map[string]any)["paramKind"] = map[string]any{"apiVersion": "example.test/v1", "kind": "PolicyParam"}
	policyObject["spec"].(map[string]any)["matchConstraints"].(map[string]any)["namespaceSelector"] = map[string]any{
		"matchLabels": map[string]any{"team": "alpha"},
	}
	bindingObject := map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "binding"}, "spec": map[string]any{
			"policyName": "policy", "paramRef": map[string]any{"name": "settings"},
		},
	}
	alpha := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "alpha", "labels": map[string]any{"team": "alpha"}},
	})
	beta := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "beta", "labels": map[string]any{"team": "beta"}},
	})
	betaParameter := testResource(map[string]any{
		"apiVersion": "example.test/v1", "kind": "PolicyParam", "metadata": map[string]any{"namespace": "beta", "name": "settings"},
	})

	evaluate := func(binding map[string]any, resources ...workloadinterface.IMetadata) FactResult {
		all := append([]workloadinterface.IMetadata{testResource(policyObject), testResource(binding), alpha, beta}, resources...)
		session := testSession(all...)
		markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement, namespaceRequirement)
		return newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "native-policy"})
	}
	if result := evaluate(bindingObject, betaParameter); result.Value != Unknown {
		t.Fatalf("parameter in unmatched namespace = %#v, want UNKNOWN", result)
	}
	alphaParameter := testResource(map[string]any{
		"apiVersion": "example.test/v1", "kind": "PolicyParam", "metadata": map[string]any{"namespace": "alpha", "name": "settings"},
	})
	if result := evaluate(bindingObject, betaParameter, alphaParameter); result.Value != True {
		t.Fatalf("parameter in matched namespace = %#v, want TRUE", result)
	}
	policyObject["spec"].(map[string]any)["matchConstraints"].(map[string]any)["namespaceSelector"] = map[string]any{
		"matchLabels": map[string]any{"track": ""},
	}
	if result := evaluate(bindingObject, betaParameter); result.Value != Unknown {
		t.Fatalf("parameter namespace missing an empty-valued selector key = %#v, want UNKNOWN", result)
	}
	explicit := bindingObject["spec"].(map[string]any)["paramRef"].(map[string]any)
	explicit["namespace"] = "beta"
	if result := evaluate(bindingObject, betaParameter); result.Value != True {
		t.Fatalf("explicit parameter namespace = %#v, want TRUE", result)
	}
}

func TestAdmissionParameterLookupIsSharedAndBudgeted(t *testing.T) {
	policyObject := nativeMutationPolicyObject("policy", map[string]any{
		"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
	})
	policyObject["spec"].(map[string]any)["paramKind"] = map[string]any{"apiVersion": "example.test/v1", "kind": "PolicyParam"}
	binding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "binding"}, "spec": map[string]any{
			"policyName": "policy", "paramRef": map[string]any{"name": "missing"},
		},
	})
	session := testSession(testResource(policyObject), binding)
	runtime := newFullRuntime(session)
	lookup := admissionParameterLookup{}
	remaining := 1
	if _, _, complete := runtime.admissionParametersAvailable(testResource(policyObject), binding, admissionSelectorConstraints{}, &lookup, &remaining); complete {
		t.Fatal("parameter index exceeded the remaining budget without reporting incompleteness")
	}
	remaining = len(runtime.resources)
	matched, conclusive, complete := runtime.admissionParametersAvailable(testResource(policyObject), binding, admissionSelectorConstraints{}, &lookup, &remaining)
	if !complete || matched || conclusive {
		t.Fatalf("missing indexed parameter = (%t, %t, %t), want (false, false, true)", matched, conclusive, complete)
	}
	after := remaining
	_, _, complete = runtime.admissionParametersAvailable(testResource(policyObject), binding, admissionSelectorConstraints{}, &lookup, &remaining)
	if !complete || remaining != after {
		t.Fatalf("shared missing-key lookup consumed repeated inventory work: before=%d after=%d", after, remaining)
	}
}

func TestAdmissionWorkloadOverlapOrderIsDeterministic(t *testing.T) {
	rule := admissionWorkloadRule{
		operations: []string{"CREATE"}, groups: []string{"apps"}, versions: []string{"v1"}, resources: []string{"deployments"},
	}
	for i := 0; i < 100; i++ {
		remaining := 41
		matched, complete := admissionWorkloadRulesOverlap([]admissionWorkloadRule{rule}, []admissionWorkloadRule{rule}, &remaining)
		if !complete || !matched || remaining != 0 {
			t.Fatalf("iteration %d overlap = (%t, %t), remaining=%d; want deterministic TRUE", i, matched, complete, remaining)
		}
	}
}

func TestAdmissionWorkloadMatcherChargesRuleWidths(t *testing.T) {
	versions := make([]string, 128)
	for i := range versions {
		versions[i] = fmt.Sprintf("v%d", i+2)
	}
	rule := admissionWorkloadRule{
		operations: []string{"CREATE"}, groups: []string{"apps"}, versions: versions, resources: []string{"deployments"},
	}
	remaining := 32
	if matched, complete := admissionWorkloadRulesOverlap([]admissionWorkloadRule{rule}, []admissionWorkloadRule{rule}, &remaining); matched || complete {
		t.Fatalf("wide admission matcher = (%t, %t), want bounded incomplete", matched, complete)
	}
}

func TestScheduledCapabilitySkipsSuspendedCronJobs(t *testing.T) {
	cronJob := testResource(map[string]any{
		"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"namespace": "team", "name": "paused"},
		"spec": map[string]any{"suspend": true, "jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "reader", "containers": []any{map[string]any{"name": "job", "image": "example.invalid/job"}}, "restartPolicy": "Never",
		}}}}},
	})
	account := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	session := testSession(cronJob, account, role, binding)
	markListed(session, append([]gvrRequirement{cronJobRequirement, serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)
	for _, mode := range []string{"scheduled", "scheduled-secret-reader"} {
		result := runtime.Evaluate("workload.templateCapability", map[string]any{"mode": mode})
		if result.Value != False {
			t.Fatalf("suspended CronJob mode %s = %#v, want FALSE", mode, result)
		}
	}
	cronJob.GetObject()["spec"].(map[string]any)["suspend"] = "invalid"
	result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "scheduled"})
	if result.Value != Unknown || result.Reason != "workload_schedule_state_invalid" {
		t.Fatalf("malformed CronJob suspension = %#v, want UNKNOWN", result)
	}
}

func TestControllerSecretReaderNegativePreservesReplicaSetUncertainty(t *testing.T) {
	deployment := testResource(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"namespace": "team", "name": "api"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "default", "containers": []any{map[string]any{"name": "api", "image": "example.invalid/api"}},
		}}},
	})
	account := testResource(serviceAccountObject("team", "default"))
	session := testSession(deployment, account)
	requirements := append([]gvrRequirement{deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, serviceAccountRequirement}, rbacRequirements...)
	markListed(session, requirements...)
	result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "controller-secret-reader"})
	if result.Value != Unknown || result.Reason != "replicaset_inventory_may_be_filtered" {
		t.Fatalf("negative controller Secret reader = %#v, want filtered-inventory UNKNOWN", result)
	}

	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "default"))
	session = testSession(deployment, account, role, binding)
	markListed(session, requirements...)
	result = newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "controller-secret-reader"})
	if result.Value != True {
		t.Fatalf("retained positive controller Secret reader = %#v, want TRUE", result)
	}
}

func TestTemplateSecretReaderRequiresExistingAccountAndAcceptsNamedGrant(t *testing.T) {
	cronJob := testResource(map[string]any{
		"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"namespace": "team", "name": "backup"},
		"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "reader", "containers": []any{map[string]any{"name": "job", "image": "example.invalid/job"}}, "restartPolicy": "Never",
		}}}}},
	})
	role := testResource(clusterRoleObject("named-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"db-password"})}))
	binding := testResource(clusterRoleBindingObject("named-reader", "named-reader", "team", "reader"))

	withoutAccount := testSession(cronJob, role, binding)
	markListed(withoutAccount, append([]gvrRequirement{cronJobRequirement, serviceAccountRequirement}, rbacRequirements...)...)
	result := newFullRuntime(withoutAccount).Evaluate("workload.templateCapability", map[string]any{"mode": "scheduled-secret-reader"})
	if result.Value != False {
		t.Fatalf("deleted ServiceAccount result = %#v, want FALSE", result)
	}

	withAccount := testSession(cronJob, testResource(serviceAccountObject("team", "reader")), role, binding)
	markListed(withAccount, append([]gvrRequirement{cronJobRequirement, serviceAccountRequirement}, rbacRequirements...)...)
	result = newFullRuntime(withAccount).Evaluate("workload.templateCapability", map[string]any{"mode": "scheduled-secret-reader"})
	if result.Value != True {
		t.Fatalf("named Secret grant result = %#v, want TRUE", result)
	}
}

func TestAPIServiceBackendRequiresConfiguredServicePort(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "extension"},
		"spec": map[string]any{"ports": []any{map[string]any{"port": int64(8443)}}, "selector": map[string]any{"app": "extension"}},
	})
	apiServiceObject := map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": map[string]any{"name": "v1.example.test"},
		"spec": map[string]any{"service": map[string]any{"namespace": "team", "name": "extension"}},
	}
	evaluate := func() FactResult {
		session := testSession(service, testResource(apiServiceObject))
		markListed(session, serviceRequirement, apiServiceRequirement)
		return newFullRuntime(session).Evaluate("apiregistration.serviceBackend", map[string]any{})
	}
	if result := evaluate(); result.Value != False {
		t.Fatalf("default 443 against 8443-only Service = %#v, want FALSE", result)
	}
	apiServiceObject["spec"].(map[string]any)["service"].(map[string]any)["port"] = int64(8443)
	if result := evaluate(); result.Value != True {
		t.Fatalf("explicit 8443 backend = %#v, want TRUE", result)
	}
	service.GetObject()["spec"].(map[string]any)["ports"] = []any{map[string]any{"port": int64(8443), "protocol": "UDP"}}
	if result := evaluate(); result.Value != False {
		t.Fatalf("UDP aggregator backend = %#v, want FALSE", result)
	}
	service.GetObject()["spec"].(map[string]any)["ports"] = []any{map[string]any{"port": int64(8443)}}
	service.GetObject()["spec"].(map[string]any)["clusterIP"] = corev1.ClusterIPNone
	if result := evaluate(); result.Value != Unknown || result.Reason != "aggregated_api_service_backend_port_unverified" {
		t.Fatalf("headless aggregator backend = %#v, want UNKNOWN", result)
	}
}

func TestAPIServiceBackendReusesServicePortLookup(t *testing.T) {
	ports := make([]any, 128)
	for i := range ports {
		ports[i] = map[string]any{"port": int64(1000 + i), "protocol": "TCP"}
	}
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "extension"},
		"spec": map[string]any{"ports": ports},
	})
	resources := []workloadinterface.IMetadata{service}
	for i := 0; i < 128; i++ {
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": map[string]any{"name": fmt.Sprintf("v1.%03d.example.test", i)},
			"spec": map[string]any{"service": map[string]any{"namespace": "team", "name": "extension", "port": int64(443)}},
		}))
	}
	session := testSession(resources...)
	markListed(session, serviceRequirement, apiServiceRequirement)
	result := newFullRuntime(session).Evaluate("apiregistration.serviceBackend", map[string]any{})
	if result.Value != False {
		t.Fatalf("shared Service port lookup = %#v, want bounded FALSE", result)
	}
}

func TestReferenceAbsenceRequiresSourceCollectionCoverage(t *testing.T) {
	safe := testResource(map[string]any{
		"apiVersion": "example.test/v1", "kind": "Widget", "metadata": map[string]any{"namespace": "team", "name": "safe"},
		"spec": map[string]any{"mode": "safe"},
	})
	result := newFullRuntime(testSession(safe)).Evaluate("controller.localResourceReference", map[string]any{})
	if result.Value != Unknown {
		t.Fatalf("unverified safe source inventory = %#v, want UNKNOWN", result)
	}

	risky := testResource(map[string]any{
		"apiVersion": "example.test/v1", "kind": "Widget", "metadata": map[string]any{"namespace": "team", "name": "risky"},
		"spec": map[string]any{"path": "../etc/config"},
	})
	result = newFullRuntime(testSession(risky)).Evaluate("controller.localResourceReference", map[string]any{})
	if result.Value != True {
		t.Fatalf("observed risky reference = %#v, want TRUE", result)
	}
}

func TestReferenceAbsenceRequiresGatewayAndClusterScopedCoverage(t *testing.T) {
	t.Run("gateway route list failure", func(t *testing.T) {
		session := testSession()
		markListed(session, crdRequirement, grpcRouteRequirement)
		session.ScanCoverage.FailedGVRPulls = []cautils.FailedGVRPull{{GVR: "gateway.networking.k8s.io/v1/httproutes", Error: "forbidden"}}
		result := newFullRuntime(session).Evaluate("controller.localResourceReference", map[string]any{})
		if result.Value != Unknown || result.Reason != "gateway_route_collection_not_verified:httproutes" {
			t.Fatalf("missing HTTPRoute coverage = %#v, want UNKNOWN", result)
		}
	})

	t.Run("cluster scoped CR instances", func(t *testing.T) {
		crd := testResource(map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": map[string]any{"name": "widgets.example.test"},
			"spec": map[string]any{"group": "example.test", "scope": "Cluster", "names": map[string]any{"plural": "widgets", "kind": "Widget"}},
		})
		session := testSession(crd)
		markListed(session, crdRequirement, httpRouteRequirement, grpcRouteRequirement)
		session.ScanCoverage.FailedGVRPulls = []cautils.FailedGVRPull{{GVR: "example.test/v1/widgets", Error: "forbidden"}}
		result := newFullRuntime(session).Evaluate("controller.localResourceReference", map[string]any{})
		if result.Value != Unknown || result.Reason != "collection_failed:widgets" {
			t.Fatalf("missing cluster-scoped source coverage = %#v, want UNKNOWN", result)
		}
	})
}

func TestServiceExposureCompositionBoundsServiceRouteProduct(t *testing.T) {
	resources := make([]workloadinterface.IMetadata, 0, 258)
	for i := 0; i < 129; i++ {
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("service-%03d", i)},
			"spec": map[string]any{"selector": map[string]any{"app": "backend"}, "ports": []any{map[string]any{"port": int64(80)}}, "type": "ClusterIP"},
		}))
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("route-%03d", i)},
			"spec": map[string]any{"rules": []any{map[string]any{"backendRefs": []any{map[string]any{"name": "missing"}}}}},
		}))
	}
	session := testSession(resources...)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement)
	result := newFullRuntime(session).Evaluate("exposure.serviceWithBackend", map[string]any{})
	if result.Value != Unknown || result.Reason != "service_exposure_inventory_too_wide" {
		t.Fatalf("wide service/route product = %#v, want bounded UNKNOWN", result)
	}
}

func TestServiceExposureCompositionBoundsRedirectOnlyRouteVisits(t *testing.T) {
	resources := make([]workloadinterface.IMetadata, 0, 258)
	for i := 0; i < 129; i++ {
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("service-%03d", i)},
			"spec": map[string]any{"selector": map[string]any{"app": "backend"}, "ports": []any{map[string]any{"port": int64(80)}}, "type": "ClusterIP"},
		}))
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("redirect-%03d", i)},
			"spec": map[string]any{"rules": []any{map[string]any{"filters": []any{map[string]any{"type": "RequestRedirect", "requestRedirect": map[string]any{}}}}}},
		}))
	}
	session := testSession(resources...)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement)
	result := newFullRuntime(session).Evaluate("exposure.serviceWithBackend", map[string]any{})
	if result.Value != Unknown || result.Reason != "service_exposure_inventory_too_wide" {
		t.Fatalf("wide service/redirect-only-route product = %#v, want bounded UNKNOWN", result)
	}
}

func TestServiceExposureSkipsIneligibleServicesBeforeBackendBudget(t *testing.T) {
	resources := make([]workloadinterface.IMetadata, 0, 258)
	for i := 0; i < 129; i++ {
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("external-%03d", i)},
			"spec": map[string]any{"type": "ExternalName", "externalName": "example.test", "selector": map[string]any{"app": "ignored"}},
		}))
		resources = append(resources, testResource(map[string]any{
			"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("ingress-%03d", i)},
			"spec": map[string]any{"defaultBackend": map[string]any{"service": map[string]any{"name": "missing", "port": map[string]any{"number": int64(80)}}}},
		}))
	}
	session := testSession(resources...)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement)
	result := newFullRuntime(session).Evaluate("exposure.serviceWithBackend", map[string]any{})
	if result.Value != False {
		t.Fatalf("ExternalName-only exposure inventory = %#v, want FALSE", result)
	}
}

func TestDirectServiceExposureWinsBeforeWideRouteInventory(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{"type": "LoadBalancer", "selector": map[string]any{"app": "api"}, "ports": []any{map[string]any{"port": int64(443)}}},
	})
	pod := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "api", "labels": map[string]any{"app": "api"}},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": "example.invalid/api"}}},
	})
	refs := make([]any, maxAttackScenarioCatalogNodes+1)
	for i := range refs {
		refs[i] = map[string]any{"name": fmt.Sprintf("missing-%05d", i)}
	}
	route := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": map[string]any{"namespace": "team", "name": "wide"},
		"spec": map[string]any{"rules": []any{map[string]any{"backendRefs": refs}}},
	})
	session := testSession(service, pod, route)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement)
	result := newFullRuntime(session).Evaluate("exposure.serviceWithBackend", map[string]any{})
	if result.Value != True {
		t.Fatalf("direct exposure with selected backend = %#v, want TRUE", result)
	}
}

func TestAdmissionStringListRejectsWidthBeforeConversion(t *testing.T) {
	wide := make([]any, maxAttackScenarioCatalogNodes+1)
	rule := map[string]any{"operations": wide}
	remaining := maxAttackScenarioCatalogNodes
	values, complete, valid := admissionStringList(rule, "operations", &remaining)
	if values != nil || complete || valid || remaining != maxAttackScenarioCatalogNodes {
		t.Fatalf("wide list = values:%v complete:%t valid:%t remaining:%d, want early bounded rejection", values, complete, valid, remaining)
	}
}

func TestLabelsContainRequiresSelectorKeyPresence(t *testing.T) {
	if labelsContain(map[string]string{}, map[string]string{"track": ""}) {
		t.Fatal("missing selector key matched an explicit empty selector value")
	}
	if !labelsContain(map[string]string{"track": ""}, map[string]string{"track": ""}) {
		t.Fatal("explicit empty label value should match")
	}
}

func TestAdmissionResourcePatternsKeepBaseAndSubresourcesDistinct(t *testing.T) {
	if admissionResourcePatternMatches("*", "pods/ephemeralcontainers") {
		t.Fatal("base-resource wildcard unexpectedly matched a Pod subresource")
	}
	if !admissionResourcePatternMatches("pods/*", "pods/ephemeralcontainers") {
		t.Fatal("pods/* did not match the Pod ephemeralcontainers subresource")
	}
	if admissionResourcePatternMatches("pods/*", "pods") {
		t.Fatal("pods/* unexpectedly matched the base Pod resource")
	}
	if !admissionResourcePatternMatches("*/*", "pods") || !admissionResourcePatternMatches("*/*", "pods/ephemeralcontainers") {
		t.Fatal("*/* must match both base resources and subresources")
	}
}

func TestExposedServiceBackendIgnoresExternalNameSelectors(t *testing.T) {
	for _, test := range []struct {
		name        string
		serviceType string
		want        Value
	}{
		{name: "ClusterIP selector", serviceType: "ClusterIP", want: True},
		{name: "ExternalName selector", serviceType: "ExternalName", want: False},
	} {
		t.Run(test.name, func(t *testing.T) {
			serviceSpec := map[string]any{"type": test.serviceType, "selector": map[string]any{"app": "backend"}}
			if test.serviceType == "ExternalName" {
				serviceSpec["externalName"] = "backend.example.test"
			}
			service := testResource(map[string]any{
				"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "api"}, "spec": serviceSpec,
			})
			pod := testResource(map[string]any{
				"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "backend", "labels": map[string]any{"app": "backend"}},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "example.invalid/app"}}},
			})
			ingress := testResource(map[string]any{
				"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": map[string]any{"namespace": "team", "name": "public"},
				"spec": map[string]any{"rules": []any{map[string]any{"http": map[string]any{"paths": []any{map[string]any{
					"path": "/", "pathType": "Prefix", "backend": map[string]any{"service": map[string]any{"name": "api", "port": map[string]any{"number": int64(80)}}},
				}}}}}},
			})
			namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
			session := testSession(service, pod, ingress, namespace)
			markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, podRequirement)
			result := newFullRuntime(session).Evaluate("exposure.serviceWithBackend", map[string]any{})
			if result.Value != test.want {
				t.Fatalf("service backend result = %#v, want %s", result, test.want)
			}
		})
	}
}

func TestStaticManifestWriterIncludesWritableAncestor(t *testing.T) {
	if !pathContainsStaticManifestDirectory("/etc/kubernetes") {
		t.Fatal("writable /etc/kubernetes hostPath should cover the manifests directory")
	}
	if pathContainsStaticManifestDirectory("/var/lib") {
		t.Fatal("unrelated hostPath was treated as the static manifest directory")
	}
}

func TestStaticManifestWriterUsesEffectiveHostPath(t *testing.T) {
	hostPath := "/etc/kubernetes"
	base := corev1.PodSpec{Volumes: []corev1.Volume{{
		Name: "kubernetes", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: hostPath}},
	}}}

	spec := base.DeepCopy()
	spec.Containers = []corev1.Container{{VolumeMounts: []corev1.VolumeMount{{Name: "kubernetes", SubPath: "pki"}}}}
	if matched, unresolved := templateWritesStaticManifest(spec); matched || unresolved {
		t.Fatalf("pki-only mount = matched:%t unresolved:%t, want definite non-match", matched, unresolved)
	}

	spec = base.DeepCopy()
	spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
		VolumeMounts: []corev1.VolumeMount{{Name: "kubernetes", SubPath: "manifests"}},
	}}}
	if matched, unresolved := templateWritesStaticManifest(spec); !matched || unresolved {
		t.Fatalf("ephemeral manifest mount = matched:%t unresolved:%t, want definite match", matched, unresolved)
	}

	spec = base.DeepCopy()
	spec.InitContainers = []corev1.Container{{VolumeMounts: []corev1.VolumeMount{{Name: "kubernetes", SubPathExpr: "$(TARGET)"}}}}
	if matched, unresolved := templateWritesStaticManifest(spec); matched || !unresolved {
		t.Fatalf("dynamic subPathExpr = matched:%t unresolved:%t, want unresolved non-match", matched, unresolved)
	}
}

func TestStaticManifestWriterProviderPreservesDynamicSubPathUncertainty(t *testing.T) {
	pod := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "team", "name": "dynamic-mount"},
		"spec": map[string]any{
			"volumes": []any{map[string]any{"name": "kubernetes", "hostPath": map[string]any{"path": "/etc/kubernetes"}}},
			"containers": []any{map[string]any{
				"name": "app", "image": "example.invalid/app",
				"volumeMounts": []any{map[string]any{"name": "kubernetes", "mountPath": "/host", "subPathExpr": "$(TARGET)"}},
			}},
		},
	})
	session := testSession(pod)
	markListed(session, podRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement, jobRequirement)

	result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "static-manifest-writer"})
	if result.Value != Unknown || result.Reason != "static_manifest_mount_subpath_unresolved" {
		t.Fatalf("dynamic static-manifest mount = %#v, want bounded UNKNOWN", result)
	}
}

func TestGatewayBackendReferenceUsesServiceDefaults(t *testing.T) {
	spec := map[string]any{"rules": []any{map[string]any{"backendRefs": []any{map[string]any{
		"namespace": "backend", "name": "api",
	}}}}}
	remaining := 64
	references, complete := crossNamespaceReferencesForSource(spec, "frontend", &remaining, true)
	if !complete || len(references) != 1 {
		t.Fatalf("references=%#v complete=%v, want one complete reference", references, complete)
	}
	if references[0].group != "" || references[0].kind != "Service" || !references[0].typed {
		t.Fatalf("Gateway backend defaults not applied: %#v", references[0])
	}
	grant := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
		"metadata": map[string]any{"namespace": "backend", "name": "secret-only"},
		"spec": map[string]any{
			"from": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "frontend"}},
			"to":   []any{map[string]any{"group": "", "kind": "Secret", "name": "api"}},
		},
	})
	source := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"namespace": "frontend", "name": "route"},
	})
	remaining = 64
	granted, complete := referenceGranted([]workloadinterface.IMetadata{grant}, source, references[0], &remaining)
	if !complete || granted {
		t.Fatalf("Secret grant satisfied default Service reference: granted=%v complete=%v", granted, complete)
	}
}

func TestPodPairDomainPreservesInternalCapTruncation(t *testing.T) {
	resources := make(map[string]workloadinterface.IMetadata, 129)
	for i := 0; i < 129; i++ {
		resource := testResource(map[string]any{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"namespace": "team", "name": fmt.Sprintf("pod-%03d", i)},
		})
		resources[resource.GetID()] = resource
	}
	runtime := &KubescapeRuntime{
		resources: resources,
		readiness: map[string]ProviderReadiness{
			"network.reaches": {Provider: "network.reaches", Status: ProviderReady},
		},
	}
	domain := runtime.Domain("network.podPairs", 0)
	if domain.Complete || !domain.Truncated || domain.Total != 129*128 {
		t.Fatalf("pod pair domain = %#v, want explicit internal-cap truncation", domain)
	}
}
