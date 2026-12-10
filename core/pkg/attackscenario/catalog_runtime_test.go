package attackscenario

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestCatalogRBACAndAdmissionProviders(t *testing.T) {
	actor := testResource(serviceAccountObject("team", "actor"))
	reader := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "actor"))
	policy := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicy",
		"metadata": map[string]any{"name": "add-label"}, "spec": map[string]any{"mutations": []any{map[string]any{"patchType": "ApplyConfiguration"}}},
	})
	policyBinding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "add-label"}, "spec": map[string]any{"policyName": "add-label"},
	})
	webhook := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
		"metadata": map[string]any{"name": "workloads"},
		"webhooks": []any{map[string]any{"name": "workloads.example.test", "rules": []any{map[string]any{
			"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiResources": []any{"pods"},
		}}}},
	})
	session := testSession(actor, reader, binding, policy, policyBinding, webhook)
	markListed(session, rbacRequirements...)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement, mutatingWebhookRequirement)
	runtime := newFullRuntime(session)

	for name, args := range map[string]map[string]any{
		"rbac.anySubjectAllows":     {"verb": "get", "resource": "secrets"},
		"native mutation":           {"mechanism": "native-policy"},
		"workload mutating webhook": {"mechanism": "webhook"},
	} {
		provider := name
		if name != "rbac.anySubjectAllows" {
			provider = "admission.mutationConfigured"
		}
		result := runtime.Evaluate(provider, args)
		if result.Value != True {
			t.Fatalf("%s = %#v, want TRUE", name, result)
		}
	}
}

func TestCatalogWorkloadCapabilities(t *testing.T) {
	reader := testResource(serviceAccountObject("team", "reader"))
	role := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "reader"))
	cronJob := testResource(map[string]any{
		"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"namespace": "team", "name": "backup"},
		"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "reader", "containers": []any{map[string]any{"name": "job", "image": "example.invalid/job"}}, "restartPolicy": "Never",
		}}}}},
	})
	daemonSet := testResource(map[string]any{
		"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": map[string]any{"namespace": "team", "name": "agent"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"serviceAccountName": "reader", "hostPID": true,
			"containers": []any{map[string]any{"name": "agent", "image": "example.invalid/agent"}},
		}}},
	})
	pod := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "manifest-writer"},
		"spec": map[string]any{
			"volumes":    []any{map[string]any{"name": "manifests", "hostPath": map[string]any{"path": "/etc/kubernetes/manifests"}}},
			"containers": []any{map[string]any{"name": "writer", "image": "example.invalid/writer", "volumeMounts": []any{map[string]any{"name": "manifests", "mountPath": "/host-manifests"}}}},
		},
	})
	session := testSession(reader, role, binding, cronJob, daemonSet, pod)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	markListed(session, podRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement, jobRequirement)
	runtime := newFullRuntime(session)
	for _, mode := range []string{"scheduled-secret-reader", "multinode", "multinode-secret-reader", "static-manifest-writer", "host-control"} {
		result := runtime.Evaluate("workload.templateCapability", map[string]any{"mode": mode})
		if result.Value != True {
			t.Fatalf("mode %s = %#v, want TRUE", mode, result)
		}
	}
}

func TestCatalogWorkloadCapabilitiesAcceptTypedScanContainers(t *testing.T) {
	pod := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "host"},
		"spec": map[string]any{},
	})
	privileged := true
	pod.GetObject()["spec"].(map[string]any)["containers"] = []corev1.Container{{
		Name: "host", Image: "example.invalid/host", SecurityContext: &corev1.SecurityContext{Privileged: &privileged},
	}}
	session := testSession(pod)
	markListed(session, podRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement, jobRequirement)
	result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "host-control"})
	if result.Value != True {
		t.Fatalf("typed scan containers = %#v, want TRUE", result)
	}
}

func TestCatalogInfrastructureAndControllerProviders(t *testing.T) {
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "api"},
		"spec": map[string]any{"type": "LoadBalancer", "selector": map[string]any{"app": "api"}, "ports": []any{map[string]any{"port": int64(443), "targetPort": int64(8443)}}},
	},
	)
	pod := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "api", "labels": map[string]any{"app": "api"}},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": "example.invalid/api", "ports": []any{map[string]any{"containerPort": int64(8443)}}}}},
	},
	)
	apiService := testResource(map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": map[string]any{"name": "v1.example.io"},
		"spec": map[string]any{"group": "example.io", "version": "v1", "service": map[string]any{"namespace": "team", "name": "api"}},
	})
	custom := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "team", "name": "sample"},
		"spec": map[string]any{
			"secretRef":  map[string]any{"namespace": "other", "name": "credentials", "kind": "Secret", "group": ""},
			"configPath": "../etc/config",
		},
	})
	ownedReader := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
			"namespace": "team", "name": "generated", "ownerReferences": []any{map[string]any{
				"apiVersion": "example.io/v1", "kind": "Example", "name": "sample", "uid": "test", "controller": true,
			}},
		},
	})
	readerRole := testResource(clusterRoleObject("generated-reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	readerBinding := testResource(clusterRoleBindingObject("generated-reader", "generated-reader", "team", "generated"))
	session := testSession(namespace, service, pod, apiService, custom, ownedReader, readerRole, readerBinding)
	markListed(session, serviceRequirement, namespaceRequirement, ingressRequirement, podRequirement, apiServiceRequirement, referenceGrantRequirement, serviceAccountRequirement)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	for provider, args := range map[string]map[string]any{
		"exposure.serviceWithBackend":          {},
		"apiregistration.serviceBackend":       {},
		"reference.crossNamespaceWithoutGrant": {},
		"controller.generatedIdentity":         {},
		"controller.localResourceReference":    {},
	} {
		result := runtime.Evaluate(provider, args)
		if result.Value != True {
			t.Fatalf("%s = %#v, want TRUE", provider, result)
		}
	}
}

func TestCatalogProvidersPreserveMissingCollectionAsUnknown(t *testing.T) {
	runtime := newFullRuntime(testSession())
	for provider, args := range map[string]map[string]any{
		"admission.mutationConfigured":         {"mechanism": "webhook"},
		"workload.templateCapability":          {"mode": "multinode"},
		"apiregistration.serviceBackend":       {},
		"reference.crossNamespaceWithoutGrant": {},
	} {
		result := runtime.Evaluate(provider, args)
		if result.Value != Unknown || result.Status != StatusInputMissing {
			t.Fatalf("%s = %#v, want missing-input UNKNOWN", provider, result)
		}
	}
}

func TestCatalogTraversalRejectsWideContainersBeforeKeyCollection(t *testing.T) {
	wideMap := make(map[string]any, maxAttackScenarioCatalogNodes+1)
	for i := 0; i <= maxAttackScenarioCatalogNodes; i++ {
		wideMap[fmt.Sprintf("field-%05d", i)] = "value"
	}
	wideSlice := make([]any, maxAttackScenarioCatalogNodes+1)

	for name, value := range map[string]any{"map": wideMap, "slice": wideSlice} {
		t.Run(name, func(t *testing.T) {
			remaining := maxAttackScenarioCatalogNodes
			if _, complete := crossNamespaceReferences(value, "source", &remaining); complete {
				t.Fatal("cross-namespace traversal accepted a container wider than its remaining node budget")
			}
			remaining = maxAttackScenarioCatalogNodes
			if _, _, complete := localReferencePath(value, "spec", &remaining); complete {
				t.Fatal("local-reference traversal accepted a container wider than its remaining node budget")
			}
		})
	}
}
