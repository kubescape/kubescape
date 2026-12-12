package attackscenario

import (
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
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
			if got := admissionWorkloadRulesOverlap([]admissionWorkloadRule{test.left}, []admissionWorkloadRule{test.right}); got != test.want {
				t.Fatalf("overlap = %t, want %t", got, test.want)
			}
		})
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
