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

func TestLabelsContainRequiresSelectorKeyPresence(t *testing.T) {
	if labelsContain(map[string]string{}, map[string]string{"track": ""}) {
		t.Fatal("missing selector key matched an explicit empty selector value")
	}
	if !labelsContain(map[string]string{"track": ""}, map[string]string{"track": ""}) {
		t.Fatal("explicit empty label value should match")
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
