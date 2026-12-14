package attackscenario

import (
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	corev1 "k8s.io/api/core/v1"
)

type panicIDMetadata struct {
	workloadinterface.IMetadata
}

func (panicIDMetadata) GetID() string {
	panic("GetID called after the outer inventory exceeded its budget")
}

type countingKindMetadata struct {
	workloadinterface.IMetadata
	calls *int
}

func (m countingKindMetadata) GetKind() string {
	(*m.calls)++
	return m.IMetadata.GetKind()
}

func TestCatalogRBACAndAdmissionProviders(t *testing.T) {
	actor := testResource(serviceAccountObject("team", "actor"))
	reader := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	binding := testResource(clusterRoleBindingObject("reader", "reader", "team", "actor"))
	policy := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicy",
		"metadata": map[string]any{"name": "add-label"}, "spec": map[string]any{
			"mutations": []any{map[string]any{"patchType": "ApplyConfiguration"}},
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
				"operations": []any{"CREATE", "UPDATE"}, "apiGroups": []any{""}, "resources": []any{"pods"},
			}}},
		},
	})
	policyBinding := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1alpha1", "kind": "MutatingAdmissionPolicyBinding",
		"metadata": map[string]any{"name": "add-label"}, "spec": map[string]any{"policyName": "add-label"},
	})
	webhook := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
		"metadata": map[string]any{"name": "workloads"},
		"webhooks": []any{map[string]any{"name": "workloads.example.test", "rules": []any{map[string]any{
			"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
		}}}},
	})
	session := testSession(actor, reader, binding, policy, policyBinding, webhook)
	markListed(session, rbacRequirements...)
	markListed(session, mutatingPolicyRequirement, mutatingPolicyBindingRequirement, mutatingWebhookRequirement, podRequirement)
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

func TestCatalogWorkloadCapabilitiesPreservePodSpecUncertainty(t *testing.T) {
	malformed := testResource(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"namespace": "team", "name": "a-malformed"},
		"spec":     map[string]any{"template": "invalid"},
	})
	hostControlled := testResource(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"namespace": "team", "name": "z-host"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"hostPID":    true,
			"containers": []any{map[string]any{"name": "host", "image": "example.invalid/host"}},
		}}},
	})
	requirements := []gvrRequirement{podRequirement, deploymentRequirement, statefulSetRequirement, daemonSetRequirement, replicaSetRequirement, cronJobRequirement, jobRequirement}

	t.Run("later definite match", func(t *testing.T) {
		session := testSession(malformed, hostControlled)
		markListed(session, requirements...)
		result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "host-control"})
		assertFactResult(t, result, True, StatusEvaluated, "workload_template_capability_present")
	})

	t.Run("malformed only remains unknown", func(t *testing.T) {
		session := testSession(malformed)
		markListed(session, requirements...)
		result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "host-control"})
		assertFactResult(t, result, Unknown, StatusInputMissing, "workload_pod_spec_unavailable")
	})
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
		"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "team", "name": "sample", "uid": "test"},
		"spec": map[string]any{
			"secretRef":  map[string]any{"namespace": "other", "name": "credentials", "kind": "Secret", "group": ""},
			"configPath": "../etc/config",
		},
	})
	targetSecret := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"namespace": "other", "name": "credentials"},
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
	ownerCRD := testCustomOwnerCRD()
	session := testSession(namespace, service, pod, apiService, ownerCRD, custom, targetSecret, ownedReader, readerRole, readerBinding)
	markListed(session, serviceRequirement, namespaceRequirement, ingressRequirement, podRequirement, apiServiceRequirement, referenceGrantRequirement, secretRequirement, serviceAccountRequirement)
	markListed(session, crdRequirement, gvrRequirement{group: "example.io", resource: "examples"})
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	for provider, args := range map[string]map[string]any{
		"exposure.serviceWithBackend":       {},
		"apiregistration.serviceBackend":    {},
		"controller.generatedIdentity":      {},
		"controller.localResourceReference": {},
	} {
		result := runtime.Evaluate(provider, args)
		if result.Value != True {
			t.Fatalf("%s = %#v, want TRUE", provider, result)
		}
	}
}

func TestCrossNamespaceReferenceTraversalOnlyAcceptsDelegationGrantReferences(t *testing.T) {
	value := map[string]any{
		"profile":     map[string]any{"namespace": "other", "name": "not-a-reference"},
		"parentRefs":  []any{map[string]any{"namespace": "gateway-system", "name": "shared", "kind": "Gateway"}},
		"secretRef":   map[string]any{"namespace": "secrets", "name": "tls"},
		"backendRefs": []any{map[string]any{"namespace": "backends", "name": "api"}},
	}
	remaining := maxAttackScenarioCatalogNodes
	references, complete := crossNamespaceReferences(value, "source", &remaining)
	if !complete {
		t.Fatal("bounded reference fixture was reported incomplete")
	}
	if len(references) != 2 {
		t.Fatalf("references = %#v, want only secretRef and backendRefs", references)
	}
	byNamespace := map[string]crossNamespaceReference{}
	for _, reference := range references {
		byNamespace[reference.namespace] = reference
	}
	if got := byNamespace["secrets"]; got.kind != "Secret" || got.group != "" {
		t.Fatalf("secret reference = %#v", got)
	}
	if got := byNamespace["backends"]; got.kind != "Service" || got.group != "" {
		t.Fatalf("backend reference = %#v", got)
	}
}

func TestCrossNamespaceReferenceRequiresCollectedTarget(t *testing.T) {
	custom := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "source", "name": "sample"},
		"spec": map[string]any{"secretRef": map[string]any{"namespace": "target", "name": "credentials"}},
	})
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "examples.example.io"},
		"spec": map[string]any{
			"group": "example.io", "scope": "Namespaced", "names": map[string]any{"plural": "examples", "kind": "Example"},
		},
	})
	sourceRequirement := gvrRequirement{group: "example.io", resource: "examples"}

	incompleteSession := testSession(custom, crd)
	markListed(incompleteSession, referenceGrantRequirement, crdRequirement, sourceRequirement, httpRouteRequirement, grpcRouteRequirement)
	incomplete := newFullRuntime(incompleteSession).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
	if incomplete.Value != Unknown || incomplete.Reason != "collection_not_listed:secrets" {
		t.Fatalf("incomplete target inventory = %#v, want UNKNOWN", incomplete)
	}

	completeSession := testSession(custom, crd)
	markListed(completeSession, referenceGrantRequirement, secretRequirement, crdRequirement, sourceRequirement, httpRouteRequirement, grpcRouteRequirement)
	missing := newFullRuntime(completeSession).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
	if missing.Value != False {
		t.Fatalf("missing referenced target = %#v, want FALSE", missing)
	}

	target := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"namespace": "target", "name": "credentials"},
	})
	grantIncompleteSession := testSession(custom, crd, target)
	markListed(grantIncompleteSession, secretRequirement, crdRequirement, sourceRequirement, httpRouteRequirement, grpcRouteRequirement)
	grantIncomplete := newFullRuntime(grantIncompleteSession).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
	if grantIncomplete.Value != Unknown || grantIncomplete.Reason != "collection_not_listed:referencegrants" {
		t.Fatalf("incomplete grant inventory = %#v, want UNKNOWN", grantIncomplete)
	}
}

func TestCrossNamespaceReferenceNegativeRequiresSourceCoverage(t *testing.T) {
	custom := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "source", "name": "sample"},
		"spec": map[string]any{},
	})
	session := testSession(custom)
	markListed(session, httpRouteRequirement, grpcRouteRequirement)
	result := newFullRuntime(session).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
	if result.Value != Unknown || result.Reason != "collection_not_listed:customresourcedefinitions" {
		t.Fatalf("result = %#v, want missing source coverage UNKNOWN", result)
	}
}

func TestCrossNamespaceReferenceLaterDefiniteMatchWinsTargetUncertainty(t *testing.T) {
	unknownReferences := []struct {
		name      string
		reference map[string]any
	}{
		{name: "incomplete target inventory", reference: map[string]any{
			"namespace": "target", "name": "settings", "kind": "ConfigMap",
		}},
		{name: "unsupported target kind", reference: map[string]any{
			"namespace": "target", "name": "external", "kind": "Widget", "group": "example.io",
		}},
	}
	for _, unknownReference := range unknownReferences {
		for _, order := range []struct {
			name         string
			unknownField string
			secretField  string
		}{
			{name: "unknown first", unknownField: "aRef", secretField: "zRef"},
			{name: "definite match first", unknownField: "zRef", secretField: "aRef"},
		} {
			t.Run(unknownReference.name+"/"+order.name, func(t *testing.T) {
				custom := testResource(map[string]any{
					"apiVersion": "example.io/v1", "kind": "Example",
					"metadata": map[string]any{"namespace": "source", "name": "sample"},
					"spec": map[string]any{
						order.unknownField: unknownReference.reference,
						order.secretField: map[string]any{
							"namespace": "target", "name": "credentials", "kind": "Secret",
						},
					},
				})
				target := testResource(map[string]any{
					"apiVersion": "v1", "kind": "Secret",
					"metadata": map[string]any{"namespace": "target", "name": "credentials"},
				})
				session := testSession(custom, target)
				markListed(session, referenceGrantRequirement, secretRequirement)

				result := newFullRuntime(session).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
				if result.Value != True || result.Reason != "cross_namespace_reference_has_no_grant" {
					t.Fatalf("cross-namespace reference = %#v, want confirmed TRUE to win", result)
				}
			})
		}
	}

	t.Run("unsupported only preserves unknown", func(t *testing.T) {
		custom := testResource(map[string]any{
			"apiVersion": "example.io/v1", "kind": "Example",
			"metadata": map[string]any{"namespace": "source", "name": "sample"},
			"spec": map[string]any{"externalRef": map[string]any{
				"namespace": "target", "name": "external", "kind": "Widget", "group": "example.io",
			}},
		})
		result := newFullRuntime(testSession(custom)).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
		if result.Value != Unknown || result.Reason != "reference_target_inventory_unsupported" {
			t.Fatalf("unsupported-only reference = %#v, want original UNKNOWN", result)
		}
	})
}

func TestCrossNamespaceReferencePreservesUntypedReferenceUncertainty(t *testing.T) {
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "examples.example.io"},
		"spec": map[string]any{
			"group": "example.io", "scope": "Namespaced",
			"names": map[string]any{"plural": "examples", "kind": "Example"},
		},
	})
	custom := func(spec map[string]any) workloadinterface.IMetadata {
		return testResource(map[string]any{
			"apiVersion": "example.io/v1", "kind": "Example",
			"metadata": map[string]any{"namespace": "source", "name": "sample"},
			"spec":     spec,
		})
	}
	completeSession := func(resources ...workloadinterface.IMetadata) *cautils.OPASessionObj {
		session := testSession(append(resources, crd)...)
		markListed(session, referenceGrantRequirement, secretRequirement, crdRequirement,
			gvrRequirement{group: "example.io", resource: "examples"}, httpRouteRequirement, grpcRouteRequirement)
		return session
	}

	t.Run("untyped targetRef is unknown", func(t *testing.T) {
		source := custom(map[string]any{"targetRef": map[string]any{
			"namespace": "other", "name": "credentials",
		}})
		result := newFullRuntime(completeSession(source)).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
		if result.Value != Unknown || result.Reason != "reference_target_type_unknown" {
			t.Fatalf("result = %#v, want untyped target UNKNOWN", result)
		}
	})

	t.Run("later definite witness wins", func(t *testing.T) {
		source := custom(map[string]any{
			"a": map[string]any{"targetRef": map[string]any{
				"namespace": "other", "name": "untyped",
			}},
			"z": map[string]any{"secretRef": map[string]any{
				"namespace": "other", "name": "credentials",
			}},
		})
		target := testResource(map[string]any{
			"apiVersion": "v1", "kind": "Secret",
			"metadata": map[string]any{"namespace": "other", "name": "credentials"},
		})
		result := newFullRuntime(completeSession(source, target)).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
		if result.Value != True || result.Reason != "cross_namespace_reference_has_no_grant" {
			t.Fatalf("result = %#v, want later definite TRUE", result)
		}
	})

	t.Run("complete source without reference is false", func(t *testing.T) {
		result := newFullRuntime(completeSession(custom(map[string]any{}))).Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
		if result.Value != False || result.Reason != "cross_namespace_reference_without_grant_not_found" {
			t.Fatalf("result = %#v, want complete negative FALSE", result)
		}
	})
}

func TestCatalogProvidersPreserveMissingCollectionAsUnknown(t *testing.T) {
	runtime := newFullRuntime(testSession())
	for provider, args := range map[string]map[string]any{
		"admission.mutationConfigured":   {"mechanism": "webhook"},
		"workload.templateCapability":    {"mode": "multinode"},
		"apiregistration.serviceBackend": {},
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

func TestCatalogAnySubjectAllowsLaterMatchAfterWideRules(t *testing.T) {
	names := make([]any, maxAttackScenarioCatalogNodes+1)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	session := testSession(
		testResource(serviceAccountObject("team", "a-wide")),
		testResource(serviceAccountObject("team", "z-reader")),
		testResource(clusterRoleObject("wide", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)})),
		testResource(clusterRoleBindingObject("wide", "wide", "team", "a-wide")),
		testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleBindingObject("reader", "reader", "team", "z-reader")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.anySubjectAllows", map[string]any{"verb": "get", "resource": "secrets"})
	if result.Value != True || result.Reason != "rbac_subject_rule_allows" {
		t.Fatalf("later bounded subject = %#v, want TRUE", result)
	}
}

func TestCatalogAnySubjectAllowsReportsWideRulesWithoutMatch(t *testing.T) {
	names := make([]any, maxAttackScenarioCatalogNodes+1)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	session := testSession(
		testResource(serviceAccountObject("team", "wide")),
		testResource(clusterRoleObject("wide", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)})),
		testResource(clusterRoleBindingObject("wide", "wide", "team", "wide")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.anySubjectAllows", map[string]any{"verb": "get", "resource": "secrets"})
	if result.Value != Unknown || result.Reason != "rbac_rule_inventory_too_wide" {
		t.Fatalf("wide subject rules = %#v, want bounded UNKNOWN", result)
	}
}

func TestCatalogAnySubjectAllowsBoundsDuplicateSubjectEntryWork(t *testing.T) {
	binding := func(count int) workloadinterface.IMetadata {
		subjects := make([]any, count)
		for i := range subjects {
			subjects[i] = map[string]any{"kind": "User", "name": "duplicate"}
		}
		return testResource(map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "duplicates"},
			"roleRef": map[string]any{
				"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "empty",
			},
			"subjects": subjects,
		})
	}
	for _, test := range []struct {
		name   string
		count  int
		value  Value
		reason string
	}{
		{name: "exact boundary", count: maxAttackScenarioCatalogNodes, value: False, reason: "rbac_subject_rule_not_found"},
		{name: "one over boundary", count: maxAttackScenarioCatalogNodes + 1, value: Unknown, reason: "rbac_subject_inventory_too_wide"},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := testSession(binding(test.count))
			markListed(session, rbacRequirements...)
			result := newFullRuntime(session).Evaluate("rbac.anySubjectAllows", map[string]any{"verb": "get", "resource": "secrets"})
			if result.Value != test.value || result.Reason != test.reason {
				t.Fatalf("duplicate entry result = %#v, want %s/%s", result, test.value, test.reason)
			}
		})
	}
}

func TestCatalogAnySubjectAllowsWideDuplicatesDoNotHideLaterMatch(t *testing.T) {
	subjects := make([]any, maxAttackScenarioCatalogNodes+1)
	for i := range subjects {
		subjects[i] = map[string]any{"kind": "User", "name": "duplicate"}
	}
	wide := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "a-wide"},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "empty",
		},
		"subjects": subjects,
	})
	reader := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	match := testResource(clusterRoleBindingObject("z-reader", "reader", "team", "reader"))
	serviceAccount := testResource(serviceAccountObject("team", "reader"))

	orders := [][]workloadinterface.IMetadata{
		{wide, reader, match, serviceAccount},
		{serviceAccount, match, reader, wide},
	}
	for i, resources := range orders {
		session := testSession(resources...)
		markListed(session, rbacRequirements...)
		result := newFullRuntime(session).Evaluate("rbac.anySubjectAllows", map[string]any{"verb": "get", "resource": "secrets"})
		if result.Value != True || result.Reason != "rbac_subject_rule_allows" {
			t.Fatalf("order %d result = %#v, want later TRUE", i, result)
		}
	}
}

func TestCatalogGeneratedIdentityLaterMatchWinsWideOwner(t *testing.T) {
	names := make([]any, maxAttackScenarioCatalogNodes+1)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	owned := func(name string) workloadinterface.IMetadata {
		return testResource(map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
				"namespace": "team", "name": name, "ownerReferences": []any{map[string]any{
					"apiVersion": "example.io/v1", "kind": "Example", "name": "owner-" + name, "uid": name, "controller": true,
				}},
			},
		})
	}
	session := testSession(
		testCustomOwnerCRD(), testCustomOwner("owner-a-wide", "a-wide"), testCustomOwner("owner-z-reader", "z-reader"),
		owned("a-wide"), owned("z-reader"),
		testResource(clusterRoleObject("wide", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)})),
		testResource(clusterRoleBindingObject("wide", "wide", "team", "a-wide")),
		testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleBindingObject("reader", "reader", "team", "z-reader")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, crdRequirement, {group: "example.io", resource: "examples"}}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("controller.generatedIdentity", map[string]any{})
	if result.Value != True || result.Reason != "controller_owned_identity_reads_secrets" {
		t.Fatalf("later generated identity = %#v, want TRUE", result)
	}
}

func TestCatalogGeneratedIdentityAcceptsNamedSecretRead(t *testing.T) {
	owned := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
			"namespace": "team", "name": "generated", "ownerReferences": []any{map[string]any{
				"apiVersion": "example.io/v1", "kind": "Example", "name": "owner", "uid": "owner", "controller": true,
			}},
		},
	})
	role := testResource(clusterRoleObject("named-reader", []any{
		policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{"credential"}),
	}))
	binding := testResource(clusterRoleBindingObject("named-reader", "named-reader", "team", "generated"))
	session := testSession(testCustomOwnerCRD(), testCustomOwner("owner", "owner"), owned, role, binding)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement, crdRequirement, {group: "example.io", resource: "examples"}}, rbacRequirements...)...)

	result := newFullRuntime(session).Evaluate("controller.generatedIdentity", map[string]any{})
	if result.Value != True || result.Reason != "controller_owned_identity_reads_secrets" {
		t.Fatalf("result = %#v, want named Secret read TRUE", result)
	}
}

func TestCatalogGeneratedIdentityResolvesCustomControllerOwner(t *testing.T) {
	readerRole := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	readerBinding := testResource(clusterRoleBindingObject("reader", "reader", "team", "generated"))
	serviceAccount := func(uid string) workloadinterface.IMetadata {
		return testResource(map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
				"namespace": "team", "name": "generated", "ownerReferences": []any{map[string]any{
					"apiVersion": "example.io/v1", "kind": "Example", "name": "owner", "uid": uid, "controller": true,
				}},
			},
		})
	}
	tests := []struct {
		name         string
		owner        workloadinterface.IMetadata
		ownerUID     string
		listOwnerGVR bool
		wantValue    Value
		wantReason   string
	}{
		{name: "matching owner", owner: testCustomOwner("owner", "owner-uid"), ownerUID: "owner-uid", listOwnerGVR: true, wantValue: True, wantReason: "controller_owned_identity_reads_secrets"},
		{name: "matching owner in partial owner collection", owner: testCustomOwner("owner", "owner-uid"), ownerUID: "owner-uid", wantValue: True, wantReason: "controller_owned_identity_reads_secrets"},
		{name: "same name stale uid", owner: testCustomOwner("owner", "new-uid"), ownerUID: "old-uid", listOwnerGVR: true, wantValue: False, wantReason: "controller_generated_privileged_identity_not_found"},
		{name: "same identity different namespace", owner: testCustomOwnerInNamespace("other", "owner", "owner-uid"), ownerUID: "owner-uid", listOwnerGVR: true, wantValue: False, wantReason: "controller_generated_privileged_identity_not_found"},
		{name: "missing owner", ownerUID: "missing-uid", listOwnerGVR: true, wantValue: False, wantReason: "controller_generated_privileged_identity_not_found"},
		{name: "owner collection unavailable", ownerUID: "owner-uid", wantValue: Unknown, wantReason: "collection_not_listed:examples"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resources := []workloadinterface.IMetadata{testCustomOwnerCRD(), serviceAccount(test.ownerUID), readerRole, readerBinding}
			if test.owner != nil {
				resources = append(resources, test.owner)
			}
			session := testSession(resources...)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement, crdRequirement}, rbacRequirements...)...)
			if test.listOwnerGVR {
				markListed(session, gvrRequirement{group: "example.io", resource: "examples"})
			}
			result := newFullRuntime(session).Evaluate("controller.generatedIdentity", map[string]any{})
			if result.Value != test.wantValue || result.Reason != test.wantReason {
				t.Fatalf("result = %#v, want %s/%s", result, test.wantValue, test.wantReason)
			}
		})
	}
}

func TestCatalogGeneratedIdentityResolvesClusterScopedCustomControllerOwner(t *testing.T) {
	readerRole := testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)}))
	readerBinding := testResource(clusterRoleBindingObject("reader", "reader", "team", "generated"))
	serviceAccount := func(uid string) workloadinterface.IMetadata {
		return testResource(map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
				"namespace": "team", "name": "generated", "ownerReferences": []any{map[string]any{
					"apiVersion": "example.io/v1", "kind": "Example", "name": "owner", "uid": uid, "controller": true,
				}},
			},
		})
	}
	clusterOwnerCRD := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "examples.example.io"},
		"spec": map[string]any{
			"group": "example.io", "scope": "Cluster",
			"names": map[string]any{"kind": "Example", "plural": "examples"},
		},
	})
	clusterOwner := func(uid string) workloadinterface.IMetadata {
		return testResource(map[string]any{
			"apiVersion": "example.io/v1", "kind": "Example",
			"metadata": map[string]any{"name": "owner", "uid": uid},
		})
	}
	tests := []struct {
		name         string
		owner        workloadinterface.IMetadata
		ownerUID     string
		listOwnerGVR bool
		wantValue    Value
		wantReason   string
	}{
		{name: "matching cluster-scoped owner", owner: clusterOwner("owner-uid"), ownerUID: "owner-uid", listOwnerGVR: true, wantValue: True, wantReason: "controller_owned_identity_reads_secrets"},
		{name: "cluster-scoped owner stale uid", owner: clusterOwner("new-uid"), ownerUID: "old-uid", listOwnerGVR: true, wantValue: False, wantReason: "controller_generated_privileged_identity_not_found"},
		{name: "cluster-scoped owner collection unavailable", ownerUID: "owner-uid", wantValue: Unknown, wantReason: "collection_not_listed:examples"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resources := []workloadinterface.IMetadata{clusterOwnerCRD, serviceAccount(test.ownerUID), readerRole, readerBinding}
			if test.owner != nil {
				resources = append(resources, test.owner)
			}
			session := testSession(resources...)
			markListed(session, append([]gvrRequirement{serviceAccountRequirement, crdRequirement}, rbacRequirements...)...)
			if test.listOwnerGVR {
				markListed(session, gvrRequirement{group: "example.io", resource: "examples"})
			}
			result := newFullRuntime(session).Evaluate("controller.generatedIdentity", map[string]any{})
			if result.Value != test.wantValue || result.Reason != test.wantReason {
				t.Fatalf("result = %#v, want %s/%s", result, test.wantValue, test.wantReason)
			}
		})
	}
}

func testCustomOwnerCRD() workloadinterface.IMetadata {
	return testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "examples.example.io"},
		"spec": map[string]any{
			"group": "example.io", "scope": "Namespaced",
			"names": map[string]any{"kind": "Example", "plural": "examples"},
		},
	})
}

func testCustomOwner(name, uid string) workloadinterface.IMetadata {
	return testCustomOwnerInNamespace("team", name, uid)
}

func testCustomOwnerInNamespace(namespace, name, uid string) workloadinterface.IMetadata {
	return testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Example",
		"metadata": map[string]any{"namespace": namespace, "name": name, "uid": uid},
	})
}

func TestCatalogWorkloadLaterReaderWinsWideEarlierIdentity(t *testing.T) {
	names := make([]any, maxAttackScenarioCatalogNodes+1)
	for i := range names {
		names[i] = fmt.Sprintf("secret-%05d", i)
	}
	cronJob := func(name, serviceAccount string) workloadinterface.IMetadata {
		return testResource(map[string]any{
			"apiVersion": "batch/v1", "kind": "CronJob", "metadata": map[string]any{"namespace": "team", "name": name},
			"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
				"serviceAccountName": serviceAccount, "containers": []any{map[string]any{"name": "job", "image": "example.invalid/job"}}, "restartPolicy": "Never",
			}}}}},
		})
	}
	session := testSession(
		testResource(serviceAccountObject("team", "a-wide")), testResource(serviceAccountObject("team", "z-reader")),
		cronJob("a-wide", "a-wide"), cronJob("z-reader", "z-reader"),
		testResource(clusterRoleObject("wide", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, names)})),
		testResource(clusterRoleBindingObject("wide", "wide", "team", "a-wide")),
		testResource(clusterRoleObject("reader", []any{policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)})),
		testResource(clusterRoleBindingObject("reader", "reader", "team", "z-reader")),
	)
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	markListed(session, cronJobRequirement)
	result := newFullRuntime(session).Evaluate("workload.templateCapability", map[string]any{"mode": "scheduled-secret-reader"})
	if result.Value != True || result.Reason != "workload_template_capability_present" {
		t.Fatalf("later workload identity = %#v, want TRUE", result)
	}
}

func TestCatalogNoCopyHelpersRejectWideContainersBeforeMaterialization(t *testing.T) {
	wideSlice := make([]any, maxAttackScenarioCatalogNodes+1)
	wideMap := make(map[string]any, maxAttackScenarioCatalogNodes+1)
	for i := 0; i <= maxAttackScenarioCatalogNodes; i++ {
		wideMap[fmt.Sprintf("label-%05d", i)] = "value"
	}
	object := map[string]any{"slice": wideSlice, "labels": wideMap}

	remaining := maxAttackScenarioCatalogNodes
	if _, found, complete := nestedSliceNoCopyBounded(object, &remaining, "slice"); !found || complete || remaining != maxAttackScenarioCatalogNodes {
		t.Fatalf("wide slice = found:%t complete:%t remaining:%d, want early rejection", found, complete, remaining)
	}
	remaining = maxAttackScenarioCatalogNodes
	if _, found, complete := nestedStringMapNoCopyBounded(object, &remaining, "labels"); !found || complete || remaining != maxAttackScenarioCatalogNodes {
		t.Fatalf("wide string map = found:%t complete:%t remaining:%d, want early rejection", found, complete, remaining)
	}
}

func TestCatalogWebhookLaterMatchWinsWideEarlierConfiguration(t *testing.T) {
	wideWebhooks := make([]any, maxAttackScenarioCatalogNodes+1)
	wide := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
		"metadata": map[string]any{"name": "a-wide"}, "webhooks": wideWebhooks,
	})
	matching := testResource(map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
		"metadata": map[string]any{"name": "z-match"}, "webhooks": []any{map[string]any{
			"name": "match.example.test", "rules": []any{map[string]any{
				"operations": []any{"CREATE"}, "apiGroups": []any{""}, "apiVersions": []any{"v1"}, "resources": []any{"pods"},
			}},
		}},
	})
	session := testSession(wide, matching)
	markListed(session, mutatingWebhookRequirement, podRequirement)
	result := newFullRuntime(session).Evaluate("admission.mutationConfigured", map[string]any{"mechanism": "webhook"})
	if result.Value != True || result.Reason != "mutating_webhook_targets_workloads" {
		t.Fatalf("later webhook = %#v, want TRUE", result)
	}
}

func TestCatalogLocalReferenceLaterMatchWinsWideEarlierSpec(t *testing.T) {
	wideSpec := make(map[string]any, maxAttackScenarioCatalogNodes+1)
	for i := 0; i <= maxAttackScenarioCatalogNodes; i++ {
		wideSpec[fmt.Sprintf("field-%05d", i)] = "safe"
	}
	session := testSession(
		testResource(map[string]any{"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "team", "name": "a-wide"}, "spec": wideSpec}),
		testResource(map[string]any{"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "team", "name": "z-risky"}, "spec": map[string]any{"path": "../etc/config"}}),
	)
	result := newFullRuntime(session).Evaluate("controller.localResourceReference", map[string]any{})
	if result.Value != True || result.Reason != "controller_input_contains_local_resource_reference" {
		t.Fatalf("later local reference = %#v, want TRUE", result)
	}
}

func TestCatalogOuterInventoryRejectsBeforeAllocationAndSorting(t *testing.T) {
	first := panicIDMetadata{IMetadata: testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "first"},
	})}
	second := panicIDMetadata{IMetadata: testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "second"},
	})}
	runtime := &KubescapeRuntime{resources: map[string]workloadinterface.IMetadata{"first": first, "second": second}}

	remaining := 1
	resources, complete := runtime.catalogResourcesBounded("Service", "", &remaining)
	if complete || resources != nil || remaining != 1 {
		t.Fatalf("matching inventory = resources:%v complete:%t remaining:%d, want early rejection without budget consumption", resources, complete, remaining)
	}

	remaining = 1
	resources, complete = runtime.sortedResourcesBounded(&remaining)
	if complete || resources != nil || remaining != 1 {
		t.Fatalf("full inventory = resources:%v complete:%t remaining:%d, want early rejection without budget consumption", resources, complete, remaining)
	}
}

func TestCrossNamespaceReferenceBuildsTargetIndexOncePerQuery(t *testing.T) {
	backendRefs := make([]any, 128)
	for i := range backendRefs {
		backendRefs[i] = map[string]any{"namespace": "target", "name": fmt.Sprintf("missing-%03d", i)}
	}
	source := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Example", "metadata": map[string]any{"namespace": "source", "name": "many-references"},
		"spec": map[string]any{"backendRefs": backendRefs},
	})
	target := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "target", "name": "unrelated"},
	})
	malformedTarget := testResource(map[string]any{
		"apiVersion": "not a group/version", "kind": "Service", "metadata": map[string]any{"namespace": "target", "name": "missing-000"},
	})
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "examples.example.io"},
		"spec": map[string]any{
			"group": "example.io", "scope": "Namespaced", "names": map[string]any{"plural": "examples", "kind": "Example"},
		},
	})
	session := testSession(source, target, malformedTarget, crd)
	markListed(session, serviceRequirement, crdRequirement, httpRouteRequirement, grpcRouteRequirement, gvrRequirement{group: "example.io", resource: "examples"})
	runtime := newFullRuntime(session)

	kindCalls := 0
	targetID := target.GetID()
	runtime.resources[targetID] = countingKindMetadata{IMetadata: runtime.resources[targetID], calls: &kindCalls}
	result := runtime.Evaluate("reference.crossNamespaceWithoutGrant", map[string]any{})
	if result.Value != False || result.Reason != "cross_namespace_reference_without_grant_not_found" {
		t.Fatalf("many absent targets = %#v, want deterministic FALSE", result)
	}
	if kindCalls > 8 {
		t.Fatalf("target kind inspected %d times for %d references, want one query-wide inventory pass", kindCalls, len(backendRefs))
	}
}
