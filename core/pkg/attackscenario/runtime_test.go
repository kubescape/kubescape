package attackscenario

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	corev1 "k8s.io/api/core/v1"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
)

func TestKubescapeRuntimeFailsClosedWithoutSession(t *testing.T) {
	runtime := NewKubescapeRuntime(nil)
	got := runtime.Evaluate("rbac.directlyAllows", map[string]any{})
	if got.Value != Unknown || got.Status != StatusInputMissing {
		t.Fatalf("nil session result = %+v, want UNKNOWN/INPUT_MISSING", got)
	}
	if domain := runtime.Domain("network.podPairs", 100); domain.Complete {
		t.Fatalf("nil session domain unexpectedly complete: %+v", domain)
	}
}

func TestKubescapeRuntimeRejectsWideResourceInventoryBeforeAdapters(t *testing.T) {
	resources := make(map[string]workloadinterface.IMetadata, maxAttackScenarioResources+1)
	for i := 0; i <= maxAttackScenarioResources; i++ {
		resources[fmt.Sprintf("resource-%05d", i)] = nil
	}

	runtime := NewKubescapeRuntime(&cautils.OPASessionObj{AllResources: resources})
	if len(runtime.resources) != 0 {
		t.Fatalf("runtime retained %d oversized resources", len(runtime.resources))
	}
	if runtime.rbac != nil || runtime.network != nil || runtime.inputs.ExposureIndex != nil || len(runtime.tokenBindings) != 0 {
		t.Fatalf("oversized snapshot initialized adapters: rbac=%v network=%v exposure=%v tokenBindings=%d", runtime.rbac != nil, runtime.network != nil, runtime.inputs.ExposureIndex != nil, len(runtime.tokenBindings))
	}
	for provider, readiness := range runtime.readiness {
		if readiness.Status != ProviderUnavailable || readiness.Reason != "resource_inventory_too_wide" {
			t.Fatalf("readiness[%q] = %+v, want unavailable oversized-inventory reason", provider, readiness)
		}
	}
	got := runtime.Evaluate("rbac.directlyAllows", nil)
	if got.Value != Unknown || got.Status != StatusInputMissing || got.Reason != "resource_inventory_too_wide" {
		t.Fatalf("oversized snapshot result = %+v, want bounded UNKNOWN", got)
	}
}

func TestKubescapeRuntimeRejectedInventoryCannotBecomeFalseNegative(t *testing.T) {
	resources := make(map[string]workloadinterface.IMetadata, maxAttackScenarioResources+1)
	for i := 0; i <= maxAttackScenarioResources; i++ {
		resources[fmt.Sprintf("resource-%05d", i)] = nil
	}
	session := &cautils.OPASessionObj{AllResources: resources, ListedGVRs: map[string]bool{}}
	assertRejectedInventoryDomainsAndScenario(t, session, "resource_inventory_too_wide")
}

func TestKubescapeRuntimeRejectedObjectInventoryCannotBecomeFalseNegative(t *testing.T) {
	wide := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace",
		"metadata": map[string]any{"name": "wide"},
		"payload":  make([]any, maxAttackScenarioResourceObjectNodes+1),
	})
	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{"wide": wide},
		ListedGVRs:   map[string]bool{},
	}
	assertRejectedInventoryDomainsAndScenario(t, session, "resource_object_inventory_too_wide")
}

func assertRejectedInventoryDomainsAndScenario(t *testing.T, session *cautils.OPASessionObj, reason string) {
	t.Helper()
	markListed(session, append([]gvrRequirement{serviceAccountRequirement}, rbacRequirements...)...)
	runtime := newFullRuntime(session)

	for _, source := range []string{"rbac.subjects", "rbac.serviceAccounts", "rbac.namespaces"} {
		domain := runtime.Domain(source, 10)
		if domain.Complete || !domain.Truncated || domain.Reason != reason || len(domain.Values) != 0 {
			t.Fatalf("%s rejected-inventory domain = %#v, want bounded incomplete domain", source, domain)
		}
	}

	definitions, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var scenario *Definition
	for i := range definitions {
		if definitions[i].Name == "workload-creation-through-secret-reader" {
			scenario = &definitions[i]
			break
		}
	}
	if scenario == nil {
		t.Fatal("workload-creation-through-secret-reader scenario not found")
	}
	report := Evaluate([]Definition{*scenario}, runtime, runtime, Options{}, "", "")
	if len(report.Results) != 1 || report.Results[0].Verdict != Unknown.String() || report.Results[0].Reason != "binding_domain_incomplete" {
		t.Fatalf("rejected-inventory scenario results = %#v, want one UNKNOWN binding-domain result", report.Results)
	}
}

func TestKubescapeRuntimeAcceptsResourceInventoryAtBoundary(t *testing.T) {
	resources := make(map[string]workloadinterface.IMetadata, maxAttackScenarioResources)
	for i := 0; i < maxAttackScenarioResources; i++ {
		resources[fmt.Sprintf("resource-%05d", i)] = nil
	}

	runtime := NewKubescapeRuntime(&cautils.OPASessionObj{AllResources: resources})
	if len(runtime.resources) != maxAttackScenarioResources {
		t.Fatalf("runtime retained %d resources at boundary, want %d", len(runtime.resources), maxAttackScenarioResources)
	}
	for provider, readiness := range runtime.readiness {
		if readiness.Reason == "resource_inventory_too_wide" {
			t.Fatalf("readiness[%q] rejected boundary-sized inventory: %+v", provider, readiness)
		}
	}
}

func TestKubescapeRuntimeRejectsWideNamespaceLabelsBeforeAdapters(t *testing.T) {
	labels := make(map[string]any, maxAttackScenarioResourceObjectNodes+1)
	for i := 0; i <= maxAttackScenarioResourceObjectNodes; i++ {
		labels[fmt.Sprintf("label-%05d", i)] = "value"
	}
	resource := testResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name":   "wide-labels",
			"labels": labels,
		},
	})
	assertWideResourceObjectRejected(t, resource)
}

func TestKubescapeRuntimeRejectsWideSpecSliceBeforeAdapters(t *testing.T) {
	containers := make([]any, maxAttackScenarioResourceObjectNodes+1)
	resource := testResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"namespace": "default", "name": "wide-spec"},
		"spec":       map[string]any{"containers": containers},
	})
	assertWideResourceObjectRejected(t, resource)
}

func TestResourceObjectBudgetCountsNestedTypedStructsLikeMaps(t *testing.T) {
	type typedSpec struct {
		Containers []any `json:"containers"`
		Ignored    []any `json:"ignored,omitempty"`
		hidden     []any
	}

	wide := make([]any, maxAttackScenarioResourceObjectNodes+1)
	typed := map[string]any{"spec": typedSpec{Containers: wide, hidden: wide}}
	unstructured := map[string]any{"spec": map[string]any{"containers": wide}}
	if resourceObjectWithinBudget(typed) || resourceObjectWithinBudget(unstructured) {
		t.Fatal("typed and map forms must both reject the same wide nested slice")
	}

	smallTyped := map[string]any{"spec": typedSpec{Containers: []any{"one", "two"}}}
	smallMap := map[string]any{"spec": map[string]any{"containers": []any{"one", "two"}}}
	if !resourceObjectWithinBudget(smallTyped) || !resourceObjectWithinBudget(smallMap) {
		t.Fatal("typed and map forms must both accept the same small nested slice")
	}
}

func TestResourceObjectBudgetTraversesTypedKubernetesStructWithoutPanic(t *testing.T) {
	typed := map[string]any{
		"spec": corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "app",
				Env:  make([]corev1.EnvVar, maxAttackScenarioResourceObjectNodes+1),
			}},
		},
	}
	if resourceObjectWithinBudget(typed) {
		t.Fatal("typed PodSpec hid an oversized nested Env slice")
	}
}

func TestKubescapeRuntimeAcceptsResourceObjectAtNodeBoundary(t *testing.T) {
	resource := testResource(map[string]any{
		"payload": make([]any, maxAttackScenarioResourceObjectNodes-1),
	})
	session := &cautils.OPASessionObj{AllResources: map[string]workloadinterface.IMetadata{"boundary": resource}}

	runtime := NewKubescapeRuntime(session)
	if len(runtime.resources) != 1 {
		t.Fatalf("runtime retained %d boundary-sized objects, want 1", len(runtime.resources))
	}
	for provider, readiness := range runtime.readiness {
		if readiness.Reason == "resource_object_inventory_too_wide" {
			t.Fatalf("readiness[%q] rejected boundary-sized object: %+v", provider, readiness)
		}
	}
}

func TestResourceObjectBudgetRejectsCycleAndAcceptsSharedValue(t *testing.T) {
	cycle := map[string]any{}
	cycle["self"] = cycle
	if resourceObjectWithinBudget(cycle) {
		t.Fatal("cyclic resource object unexpectedly passed the depth bound")
	}

	shared := map[string]any{"value": "same"}
	if !resourceObjectWithinBudget(map[string]any{"first": shared, "second": shared}) {
		t.Fatal("small shared resource value unexpectedly exhausted the node budget")
	}
}

func TestResourceObjectAggregateAcceptsMaximumMinimalInventory(t *testing.T) {
	minimal := testResource(map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata":   map[string]any{"name": "minimal"},
	})
	resources := make(map[string]workloadinterface.IMetadata, maxAttackScenarioResources)
	for i := 0; i < maxAttackScenarioResources; i++ {
		resources[fmt.Sprintf("resource-%05d", i)] = minimal
	}
	if !resourceObjectsWithinBudget(resources) {
		t.Fatal("maximum-count minimal resource inventory unexpectedly exhausted the aggregate budget")
	}
}

func TestKubescapeRuntimeRejectsTwoIndividuallyValidObjectsOneOverAggregate(t *testing.T) {
	half := maxAttackScenarioResourceObjectTotalNodes / 2
	first := testResource(map[string]any{"payload": make([]any, half-1)})
	second := testResource(map[string]any{"payload": make([]any, half)})
	if !resourceObjectWithinBudget(first.GetObject()) || !resourceObjectWithinBudget(second.GetObject()) {
		t.Fatal("test objects must each fit the per-object budget")
	}
	assertWideResourceObjectsRejected(t, map[string]workloadinterface.IMetadata{"first": first, "second": second})
}

func TestResourceObjectAggregateCountsSharedValueAcrossResources(t *testing.T) {
	shared := testResource(map[string]any{
		"payload": make([]any, maxAttackScenarioResourceObjectTotalNodes/2),
	})
	resources := map[string]workloadinterface.IMetadata{"first": shared, "second": shared}
	if resourceObjectsWithinBudget(resources) {
		t.Fatal("shared resource object was not charged for each resource entry")
	}
}

func assertWideResourceObjectRejected(t *testing.T, resource workloadinterface.IMetadata) {
	t.Helper()
	assertWideResourceObjectsRejected(t, map[string]workloadinterface.IMetadata{"wide": resource})
}

func assertWideResourceObjectsRejected(t *testing.T, resources map[string]workloadinterface.IMetadata) {
	t.Helper()
	runtime := NewKubescapeRuntime(&cautils.OPASessionObj{AllResources: resources})
	if len(runtime.resources) != 0 {
		t.Fatalf("runtime retained %d resources after oversized object", len(runtime.resources))
	}
	if runtime.rbac != nil || runtime.network != nil || runtime.inputs.ExposureIndex != nil || len(runtime.tokenBindings) != 0 {
		t.Fatalf("oversized object initialized adapters: rbac=%v network=%v exposure=%v tokenBindings=%d", runtime.rbac != nil, runtime.network != nil, runtime.inputs.ExposureIndex != nil, len(runtime.tokenBindings))
	}
	for provider, readiness := range runtime.readiness {
		if readiness.Status != ProviderUnavailable || readiness.Reason != "resource_object_inventory_too_wide" {
			t.Fatalf("readiness[%q] = %+v, want unavailable oversized-object reason", provider, readiness)
		}
	}
	got := runtime.Evaluate("rbac.directlyAllows", nil)
	if got.Value != Unknown || got.Status != StatusInputMissing || got.Reason != "resource_object_inventory_too_wide" {
		t.Fatalf("oversized object result = %+v, want bounded UNKNOWN", got)
	}
}

func TestKubescapeRuntimeRBACCanUsesCollectedRules(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "widget-writer"},
		"rules": []any{map[string]any{
			"apiGroups": []any{"apps.example.io"}, "resources": []any{"widgets"}, "verbs": []any{"create"},
		}},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "actor-writes"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "widget-writer"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "actor", "namespace": "team"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("rbac.subjects", 100)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("rbac subject domain = %+v", domain)
	}
	got := runtime.Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"verb":    "create", "resource": map[string]any{"group": "apps.example.io", "resource": "widgets"}, "namespace": "team",
	})
	if got.Value != True {
		t.Fatalf("rbac.directlyAllows = %+v, want TRUE", got)
	}
}

func TestBuiltInSecretScenarioUsesRealKubescapeRuntime(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	operator := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "operators", "name": "controller"},
	})
	writer := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "widget-writer"},
		"rules": []any{map[string]any{
			"apiGroups": []any{"apps.example.io"}, "resources": []any{"widgets"}, "verbs": []any{"create"},
		}},
	})
	writerBinding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "actor-writes-widgets"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "widget-writer"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"}},
	})
	operatorRole := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
		"metadata": map[string]any{"name": "widget-operator"},
		"rules": []any{
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}},
			map[string]any{"apiGroups": []any{"apps.example.io"}, "resources": []any{"widgets"}, "verbs": []any{"watch"}},
		},
	})
	operatorBinding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "widget-operator"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "widget-operator"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "operators", "name": "controller"}},
	})
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "widgets.apps.example.io"},
		"spec": map[string]any{
			"group": "apps.example.io", "scope": "Namespaced",
			"names": map[string]any{"kind": "Widget", "plural": "widgets"},
			"versions": []any{map[string]any{
				"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object", "properties": map[string]any{
						"spec": map[string]any{"type": "object", "properties": map[string]any{
							"secretRef": map[string]any{"type": "object", "properties": map[string]any{
								"namespace": map[string]any{"type": "string"},
							}},
							"baseUrl": map[string]any{"type": "string"},
						}},
					},
				}},
			}},
		},
	})
	session := testSession(actor, operator, writer, writerBinding, operatorRole, operatorBinding, crd)
	markListed(session, rbacRequirements...)
	markListed(session, serviceAccountRequirement, crdRequirement)
	runtime := newFullRuntime(session)
	definitions, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	report := Evaluate(definitions, runtime, runtime, Options{}, "fixture-input", "fixture-context")
	for _, result := range report.Results {
		steps := make(map[string]string, len(result.Steps))
		for _, step := range result.Steps {
			steps[step.ID] = step.Verdict
		}
		if steps["actor-creates-cr"] != True.String() ||
			steps["operator-can-read-secrets"] != True.String() ||
			steps["operator-can-watch-kind"] != True.String() ||
			steps["operator-schema-capabilities"] != True.String() ||
			steps["exclude:001"] != False.String() {
			continue
		}
		if steps["controller-follows-reference"] != Unknown.String() || result.Verdict != Unknown.String() {
			t.Fatalf("matched runtime row = %+v, want external step and scenario UNKNOWN", result)
		}
		return
	}
	t.Fatalf("no runtime row preserved the real RBAC subject and CRD resource shapes: %+v", report.Results)
}

func TestKubescapeRuntimeNetworkAndTokenUseCollectedPods(t *testing.T) {
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "app"},
	})
	source := testPod("source", "10.0.0.10")
	target := testPod("target", "10.0.0.11")
	session := testSession(namespace, serviceAccount, source, target)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("network.podPairs", 100)
	if !domain.Complete || len(domain.Values) != 2 {
		t.Fatalf("pod-pair domain = %+v", domain)
	}
	flow := domain.Values[0].(map[string]any)
	network := runtime.Evaluate("network.reaches", map[string]any{
		"source": flow["source"], "target": flow["target"], "port": 443, "protocol": "TCP",
	})
	if network.Value != True {
		t.Fatalf("network.reaches = %+v, want TRUE", network)
	}
	token := runtime.Evaluate("identity.token", map[string]any{"workload": resourceValue(target)})
	if token.Value != True {
		t.Fatalf("identity.token = %+v, want TRUE", token)
	}
}

func TestNetworkPodPairDomainHonorsLimitBeforeAllocation(t *testing.T) {
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "app"},
	})
	session := testSession(namespace, serviceAccount, testPod("a", "10.0.0.1"), testPod("b", "10.0.0.2"), testPod("c", "10.0.0.3"))
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement, serviceAccountRequirement)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("network.podPairs", 2)
	if len(domain.Values) != 2 || !domain.Truncated || !domain.Complete {
		t.Fatalf("pod-pair domain = %+v, want two known values plus truncation", domain)
	}
}

func TestKubescapeRuntimeStaticMirrorPodHasNoServiceAccountToken(t *testing.T) {
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "kube-system", "name": "default"},
	})
	mirror := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{
			"namespace": "kube-system", "name": "kube-apiserver-node",
			"annotations": map[string]any{"kubernetes.io/config.mirror": "sha256:fixture"},
		},
		"spec": map[string]any{
			"containers": []any{map[string]any{"name": "kube-apiserver", "image": "example.invalid/apiserver"}},
		},
	})
	session := testSession(serviceAccount, mirror)
	markListed(session, podRequirement, serviceAccountRequirement)
	runtime := newFullRuntime(session)

	got := runtime.Evaluate("identity.token", map[string]any{"workload": resourceValue(mirror)})
	if got.Value != False || got.Status != StatusEvaluated || got.Reason != "static_pod_has_no_service_account" {
		t.Fatalf("identity.token = %+v, want FALSE/EVALUATED/static_pod_has_no_service_account", got)
	}
	if len(got.Evidence) != 1 {
		t.Fatalf("identity.token evidence = %#v, want one workload reference", got.Evidence)
	}
}

func TestStaticMirrorPodDetectionRequiresPodKind(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{
			"namespace": "team", "name": "not-a-pod",
			"annotations": map[string]any{"kubernetes.io/config.mirror": "fixture"},
		},
	})
	if isStaticMirrorPod(service) {
		t.Fatal("mirror annotation on a non-Pod must not imply static Pod semantics")
	}
}

func TestKubescapeRuntimeCRDSchemaField(t *testing.T) {
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "widgets.apps.example.io"},
		"spec": map[string]any{
			"group": "apps.example.io", "scope": "Namespaced",
			"names": map[string]any{"kind": "Widget", "plural": "widgets"},
			"versions": []any{map[string]any{
				"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object", "properties": map[string]any{
						"spec": map[string]any{"type": "object", "properties": map[string]any{
							"secretRef": map[string]any{"type": "object", "properties": map[string]any{
								"namespace": map[string]any{"type": "string"},
							}},
						}},
					},
				}},
			}},
		},
	})
	session := testSession(crd)
	markListed(session, crdRequirement)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("crd.namespacedKinds", 100)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("CRD domain = %+v", domain)
	}
	got := runtime.Evaluate("crd.schemaField", map[string]any{"kind": domain.Values[0], "match": "secretRef.namespace"})
	if got.Value != True {
		t.Fatalf("crd.schemaField = %+v, want TRUE", got)
	}
}

func TestCRDOpenSchemaKeepsAbsentFieldUnknown(t *testing.T) {
	crd := testResource(map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "widgets.apps.example.io"},
		"spec": map[string]any{
			"group": "apps.example.io", "scope": "Namespaced",
			"names": map[string]any{"kind": "Widget", "plural": "widgets"},
			"versions": []any{map[string]any{
				"name": "v1", "served": true, "storage": true,
				"schema": map[string]any{"openAPIV3Schema": map[string]any{
					"type": "object", "x-kubernetes-preserve-unknown-fields": true,
				}},
			}},
		},
	})
	session := testSession(crd)
	markListed(session, crdRequirement)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("crd.namespacedKinds", 100)
	got := runtime.Evaluate("crd.schemaField", map[string]any{"kind": domain.Values[0], "match": "secretRef.namespace"})
	if got.Value != Unknown || got.Reason != "crd_schema_permits_unknown_fields" {
		t.Fatalf("crd.schemaField = %+v, want UNKNOWN for an open schema", got)
	}
}

func TestCRDSchemaFieldsMustShareAServedVersion(t *testing.T) {
	fieldSchema := func(properties map[string]any) map[string]any {
		return map[string]any{
			"type": "object", "properties": map[string]any{
				"spec": map[string]any{"type": "object", "properties": properties},
			},
		}
	}
	secretReference := map[string]any{
		"secretRef": map[string]any{"type": "object", "properties": map[string]any{
			"namespace": map[string]any{"type": "string"},
		}},
	}
	destination := map[string]any{"baseUrl": map[string]any{"type": "string"}}
	build := func(secondProperties map[string]any) *KubescapeRuntime {
		crd := testResource(map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
			"metadata": map[string]any{"name": "widgets.apps.example.io"},
			"spec": map[string]any{
				"group": "apps.example.io", "scope": "Namespaced",
				"names": map[string]any{"kind": "Widget", "plural": "widgets"},
				"versions": []any{
					map[string]any{"name": "v1alpha1", "served": true, "schema": map[string]any{"openAPIV3Schema": fieldSchema(secretReference)}},
					map[string]any{"name": "v1", "served": true, "schema": map[string]any{"openAPIV3Schema": fieldSchema(secondProperties)}},
				},
			},
		})
		session := testSession(crd)
		markListed(session, crdRequirement)
		return newFullRuntime(session)
	}
	args := func(runtime *KubescapeRuntime) map[string]any {
		return map[string]any{
			"kind":    runtime.Domain("crd.namespacedKinds", 1).Values[0],
			"matches": []any{"secretRef.namespace", "baseUrl"},
		}
	}

	split := build(destination)
	if got := split.Evaluate("crd.schemaField", args(split)); got.Value != False {
		t.Fatalf("split served-version fields = %+v, want FALSE", got)
	}

	combinedProperties := map[string]any{
		"secretRef": secretReference["secretRef"],
		"baseUrl":   destination["baseUrl"],
	}
	combined := build(combinedProperties)
	got := combined.Evaluate("crd.schemaField", args(combined))
	if got.Value != True || len(got.Evidence) != 1 {
		t.Fatalf("same served-version fields = %+v, want TRUE", got)
	}
	evidence, ok := got.Evidence[0].(map[string]any)
	if !ok || evidence["servedVersion"] != "v1" {
		t.Fatalf("schema evidence = %#v, want servedVersion v1", got.Evidence)
	}
}

func TestPolicyRuleAllowsNamedResourcesWithoutOverclaiming(t *testing.T) {
	verbs, groups, resources, names := []string{"get"}, []string{""}, []string{"secrets"}, []string{"operator-token"}
	base, allowed := policyRuleAllows(verbs, groups, resources, names, "get", "", "secrets", "")
	if !base || allowed {
		t.Fatalf("unnamed query = base %v allowed %v, want matching but unresolved resourceName", base, allowed)
	}
	base, allowed = policyRuleAllows(verbs, groups, resources, names, "get", "", "secrets", "operator-token")
	if !base || !allowed {
		t.Fatalf("named query = base %v allowed %v, want allowed", base, allowed)
	}
	base, allowed = policyRuleAllows(verbs, groups, resources, []string{"*"}, "get", "", "secrets", "operator-token")
	if !base || allowed {
		t.Fatalf("literal resourceNames wildcard = base %v allowed %v, want base match without name match", base, allowed)
	}
}

func TestPolicyRuleDoesNotUseResourceNamesForTopLevelCreate(t *testing.T) {
	for _, resourceName := range []string{"", "example"} {
		base, allowed := policyRuleAllows(
			[]string{"create"}, []string{"apps.example.io"}, []string{"widgets"}, []string{"example"},
			"create", "apps.example.io", "widgets", resourceName,
		)
		if base || allowed {
			t.Fatalf("top-level create with resourceName %q = base %v allowed %v, want ignored name-restricted rule", resourceName, base, allowed)
		}
	}
	base, allowed := policyRuleAllows(
		[]string{"create"}, []string{""}, []string{"pods/eviction"}, []string{"example"},
		"create", "", "pods/eviction", "example",
	)
	if !base || !allowed {
		t.Fatalf("named subresource create = base %v allowed %v, want exact-name match", base, allowed)
	}
}

func TestPolicyRuleDoesNotUseResourceNamesForDeleteCollection(t *testing.T) {
	for _, resourceName := range []string{"", "example"} {
		base, allowed := policyRuleAllows(
			[]string{"deletecollection"}, []string{"apps.example.io"}, []string{"widgets"}, []string{"example"},
			"deletecollection", "apps.example.io", "widgets", resourceName,
		)
		if base || allowed {
			t.Fatalf("top-level deletecollection with resourceName %q = base %v allowed %v, want ignored name-restricted rule", resourceName, base, allowed)
		}
	}
}

func TestRBACRejectsMalformedOptionalArguments(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "reader"},
		"rules":    []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "reader"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	base := map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"verb":    "get", "resource": "secrets", "namespace": "team",
	}
	for name, mutate := range map[string]func(map[string]any){
		"numeric-namespace":      func(args map[string]any) { args["namespace"] = 7 },
		"unsupported-scope":      func(args map[string]any) { args["scope"] = "namespaced" },
		"numeric-scope":          func(args map[string]any) { args["scope"] = 7 },
		"numeric-resource-name":  func(args map[string]any) { args["resource_name"] = 7 },
		"cluster-with-namespace": func(args map[string]any) { args["scope"] = "cluster" },
	} {
		t.Run(name, func(t *testing.T) {
			args := make(map[string]any, len(base))
			for key, value := range base {
				args[key] = value
			}
			mutate(args)
			got := runtime.Evaluate("rbac.directlyAllows", args)
			if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "invalid_rbac_query" {
				t.Fatalf("malformed optional RBAC args = %+v", got)
			}
		})
	}
}

func TestRBACCreateSkipsNameRestrictedTopLevelRule(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "creator"},
		"rules": []any{map[string]any{
			"apiGroups": []any{"apps.example.io"}, "resources": []any{"widgets"},
			"resourceNames": []any{"example"}, "verbs": []any{"create"},
		}},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "creator"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "creator"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	for _, args := range []map[string]any{
		{
			"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
			"verb":    "create", "resource": map[string]any{"group": "apps.example.io", "resource": "widgets"}, "namespace": "team",
		},
		{
			"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
			"verb":    "create", "resource": map[string]any{"group": "apps.example.io", "resource": "widgets"}, "namespace": "team", "resource_name": "example",
		},
	} {
		got := runtime.Evaluate("rbac.directlyAllows", args)
		if got.Value != False || got.Reason != "rbac_rule_not_found" {
			t.Fatalf("name-restricted top-level create = %+v, want FALSE", got)
		}
	}
}

func TestRBACNameLimitedEvidenceIsJSONShaped(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "secret-reader"},
		"rules": []any{map[string]any{
			"apiGroups": []any{""}, "resources": []any{"secrets"}, "resourceNames": []any{"operator-token"}, "verbs": []any{"get"},
		}},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "secret-reader"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "secret-reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"}},
	})
	session := testSession(actor, role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	got := runtime.Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"verb":    "get", "resource": "secrets", "namespace": "team",
	})
	normalized := normalizeFactResult(got)
	if normalized.Value != Unknown || normalized.Reason != "rbac_resource_name_required" || normalized.Status != StatusInputMissing {
		t.Fatalf("normalized name-limited RBAC result = %+v", normalized)
	}
	if len(normalized.Evidence) != 1 {
		t.Fatalf("name-limited RBAC evidence = %#v", normalized.Evidence)
	}
}

func TestKubescapeRuntimeExposedServiceWithFailedControl(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{
			"type": "LoadBalancer", "clusterIP": "10.96.0.10",
			"ports": []any{map[string]any{"port": 443, "protocol": "TCP"}},
		},
	})
	namespace := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"},
	})
	session := testSession(service, namespace)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-test", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)
	domain := runtime.Domain("posture.serviceControls", 100)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("service-control domain = %+v", domain)
	}
	finding := domain.Values[0].(map[string]any)
	posture := runtime.Evaluate("posture.controlFailed", map[string]any{
		"control_id": finding["control_id"], "resource_id": finding["resource_id"],
	})
	if posture.Value != True {
		t.Fatalf("posture.controlFailed = %+v, want TRUE", posture)
	}
	exposed := runtime.Evaluate("exposure.service", map[string]any{"service": finding["service"]})
	if exposed.Value != True {
		t.Fatalf("exposure.service = %+v, want TRUE", exposed)
	}
}

func TestUnrelatedNotEvaluatedControlDoesNotPoisonKnownServiceFailure(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
	})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-known-failure", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	session.ResourceToControlsMap = map[string][]string{"/v1/pods": {"C-missing"}}
	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{ControlID: "C-missing"}}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)

	domain := runtime.Domain("posture.serviceControls", 100)
	if !domain.Complete || domain.Reason != "" || len(domain.Values) != 1 {
		t.Fatalf("posture domain = %+v, want one known service failure", domain)
	}
}

func TestKubescapeRuntimeFilteredScopesFailClosed(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	session := testSession(actor)
	markListed(session, rbacRequirements...)
	for name, scanInfo := range map[string]*cautils.ScanInfo{
		"unknown":           nil,
		"namespace":         {IncludeNamespaces: "team"},
		"label":             {LabelSelector: "app=api"},
		"kind":              {IncludeKinds: "ServiceAccount"},
		"no-cluster-access": {NoClusterAccess: true},
		"local-manifest":    {InMemoryManifest: true},
	} {
		t.Run(name, func(t *testing.T) {
			runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: scanInfo})
			got := runtime.Evaluate("rbac.directlyAllows", map[string]any{})
			if got.Value != Unknown || got.Status != StatusInputMissing || !strings.HasPrefix(got.Reason, "collection_scope_") {
				t.Fatalf("filtered scope result = %+v", got)
			}
		})
	}
}

func TestBlankNamespaceSelectorsAreEffectivelyUnfiltered(t *testing.T) {
	actor := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"namespace": "team", "name": "actor"},
	})
	session := testSession(actor)
	markListed(session, rbacRequirements...)
	markListed(session, serviceAccountRequirement)
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: &cautils.ScanInfo{
		IncludeNamespaces: " , ", ExcludedNamespaces: "  ,",
	}})
	if domain := runtime.Domain("rbac.serviceAccounts", 10); !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("blank namespace selectors changed collection scope: %+v", domain)
	}
}

func TestPolicyRuleAllowsSubresourcePatterns(t *testing.T) {
	base, allowed := policyRuleAllows([]string{"get"}, []string{""}, []string{"*/log"}, nil, "get", "", "pods/log", "")
	if !base || !allowed {
		t.Fatalf("*/log did not match pods/log: base=%v allowed=%v", base, allowed)
	}
	base, allowed = policyRuleAllows([]string{"get"}, []string{""}, []string{"pods/*"}, nil, "get", "", "pods/log", "")
	if base || allowed {
		t.Fatalf("pods/* unexpectedly matched pods/log: base=%v allowed=%v", base, allowed)
	}
	for resource, want := range map[string]bool{
		"deployments/status": true,
		"deployments":        false,
		"foo/bar/status":     false,
	} {
		base, allowed = policyRuleAllows([]string{"get"}, []string{"apps"}, []string{"*/status"}, nil, "get", "apps", resource, "")
		if base != want || allowed != want {
			t.Fatalf("*/status vs %q = base %v allowed %v, want %v", resource, base, allowed, want)
		}
	}
}

func TestKubescapeRuntimeHonorsLiveCNISourceCoverage(t *testing.T) {
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	source, target := testPod("source", "10.0.0.1"), testPod("target", "10.0.0.2")
	build := func(state networkpolicy.SourceState) *KubescapeRuntime {
		session := testSession(namespace, source, target)
		session.UnsupportedPolicies.Sources = []networkpolicy.SourceStatus{{
			Source: networkpolicy.PolicySource{Provider: networkpolicy.ProviderCilium, Group: "cilium.io", Kind: "CiliumNetworkPolicy"},
			State:  state,
		}}
		markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
		return newFullRuntime(session)
	}
	args := map[string]any{"source": resourceValue(source), "target": resourceValue(target), "port": 443, "protocol": "TCP"}
	if got := build(networkpolicy.SourceForbidden).Evaluate("network.reaches", args); got.Value != Unknown {
		t.Fatalf("forbidden CNI source = %+v, want UNKNOWN", got)
	}
	if got := build(networkpolicy.SourceAbsent).Evaluate("network.reaches", args); got.Value != True {
		t.Fatalf("absent CNI source = %+v, want TRUE", got)
	}
}

func TestNetworkDomainsRequireCompletePodInventoryEvidence(t *testing.T) {
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	// This retained standalone Pod can coexist with controller-owned Pods that
	// the legacy collector filtered before AllResources. Non-empty is therefore
	// not evidence that the inventory is complete.
	standalone := testPod("standalone", "10.0.0.1")
	replicaSet := testResource(map[string]any{
		"apiVersion": "apps/v1", "kind": "ReplicaSet",
		"metadata": map[string]any{"namespace": "team", "name": "owned-pods"},
		"spec": map[string]any{
			"replicas": int64(2),
			"selector": map[string]any{"matchLabels": map[string]any{"app": "owned"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": "owned"}},
				"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "example.invalid/app"}}},
			},
		},
	})
	// The ReplicaSet is retained but its two owned Pods are intentionally absent,
	// mirroring the legacy filtering boundary reported by the reviewer.
	session := testSession(namespace, standalone, replicaSet)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: &cautils.ScanInfo{}})
	for _, source := range []string{"network.podPairs", "network.podDeclaredPortFlows"} {
		domain := runtime.Domain(source, 10)
		if domain.Complete || domain.Reason != "pod_inventory_completeness_unverified" {
			t.Fatalf("%s domain = %+v, want incomplete Pod-inventory evidence", source, domain)
		}
	}

	complete := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{
		ScanInfo: &cautils.ScanInfo{}, PodInventoryComplete: true,
	})
	if domain := complete.Domain("network.podPairs", 10); !domain.Complete || domain.Total != 0 {
		t.Fatalf("explicitly complete one-Pod inventory = %+v, want complete empty pair domain", domain)
	}
}

func TestKubescapeRuntimeRejectsAmbiguousRBAC(t *testing.T) {
	actor := testResource(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "actor"}})
	roleA := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": map[string]any{"namespace": "team", "name": "writer"},
		"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"get"}}},
	})
	roleB := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": map[string]any{"namespace": "team", "name": "writer"},
		"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
	})
	session := testSession(actor)
	session.AllResources["role-a"] = roleA
	session.AllResources["role-b"] = roleB
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	if got := runtime.Evaluate("rbac.directlyAllows", map[string]any{}); got.Value != Unknown || got.Reason != "rbac_analysis_unavailable" {
		t.Fatalf("ambiguous RBAC evaluation = %+v", got)
	}
	if domain := runtime.Domain("rbac.subjects", 10); domain.Complete || domain.Reason != "rbac_analysis_unavailable" {
		t.Fatalf("ambiguous RBAC domain = %+v", domain)
	}
}

func TestServiceAccountDomainRequiresInventory(t *testing.T) {
	session := &cautils.OPASessionObj{ListedGVRs: map[string]bool{"/v1/serviceaccounts": true}}
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: &cautils.ScanInfo{}})
	if domain := runtime.Domain("rbac.serviceAccounts", 10); domain.Complete || domain.Reason != "resource_inventory_unavailable" {
		t.Fatalf("nil inventory domain = %+v", domain)
	}

	session.AllResources = map[string]workloadinterface.IMetadata{}
	runtime = NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: &cautils.ScanInfo{}})
	if domain := runtime.Domain("rbac.serviceAccounts", 10); !domain.Complete || len(domain.Values) != 0 {
		t.Fatalf("empty collected inventory domain = %+v", domain)
	}

	session.InfoMap = map[string]apis.StatusInfo{
		"/v1/default/Pod/serviceaccounts": {InnerStatus: apis.StatusSkipped, InnerInfo: "evaluation error"},
	}
	runtime = NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: &cautils.ScanInfo{}})
	if domain := runtime.Domain("rbac.serviceAccounts", 10); !domain.Complete || len(domain.Values) != 0 {
		t.Fatalf("per-resource skip domain = %+v, want complete empty collection", domain)
	}

	session.InfoMap = map[string]apis.StatusInfo{
		"/v1/serviceaccounts": {InnerStatus: apis.StatusSkipped, InnerInfo: "forbidden"},
	}
	runtime = NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: &cautils.ScanInfo{}})
	if domain := runtime.Domain("rbac.serviceAccounts", 10); domain.Complete || domain.Reason != "collection_failed:serviceaccounts" {
		t.Fatalf("failed ServiceAccount LIST domain = %+v, want incomplete collection", domain)
	}
	session.InfoMap = nil

	first := testResource(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "a"}})
	second := testResource(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "b"}})
	session = testSession(first, second)
	markListed(session, serviceAccountRequirement)
	domain := newFullRuntime(session).Domain("rbac.serviceAccounts", 1)
	if len(domain.Values) != 1 || domain.Total != 2 || !domain.Truncated || !domain.Complete {
		t.Fatalf("limited ServiceAccount domain = %+v", domain)
	}
}

func TestServiceAccountDomainUsesCollectedIdentityWhenRBACDecodeDropsObject(t *testing.T) {
	// #nosec G101 -- this deliberately invalid boolean is schema test data, not a credential.
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata":                     map[string]any{"namespace": "team", "name": "app"},
		"automountServiceAccountToken": "not-a-boolean",
	})
	session := testSession(serviceAccount)
	markListed(session, serviceAccountRequirement)
	domain := newFullRuntime(session).Domain("rbac.serviceAccounts", 10)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("identity-only ServiceAccount domain = %+v, want one complete identity", domain)
	}
	row, ok := domain.Values[0].(map[string]any)
	if !ok || row["namespace"] != "team" || row["name"] != "app" {
		t.Fatalf("ServiceAccount identity = %#v, want team/app", domain.Values[0])
	}
}

func TestRuntimeCopiesScanScopeInput(t *testing.T) {
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "app"},
	})
	session := testSession(serviceAccount)
	markListed(session, serviceAccountRequirement)
	scanInfo := &cautils.ScanInfo{}
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{ScanInfo: scanInfo})
	scanInfo.LabelSelector = "app=mutated-after-construction"
	if domain := runtime.Domain("rbac.serviceAccounts", 10); !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("caller mutation changed runtime scope: %+v", domain)
	}
}

func TestDeclaredPortFlowLimitIgnoresSelfFlow(t *testing.T) {
	a, b := testPod("a", "10.0.0.1"), testPod("b", "10.0.0.2")
	b.GetObject()["spec"].(map[string]any)["containers"] = []any{map[string]any{
		"name": "app", "image": "example.invalid/app", "ports": []any{map[string]any{"containerPort": int64(8080)}},
	}}
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(namespace, a, b)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
	domain := newFullRuntime(session).Domain("network.podDeclaredPortFlows", 1)
	if len(domain.Values) != 1 || domain.Truncated || domain.Total != 1 {
		t.Fatalf("declared-port domain = %+v, want one complete eligible flow", domain)
	}
}

func TestDeclaredPortFlowRejectsWideNestedInventoryBeforeAllocation(t *testing.T) {
	a, b := testPod("a", "10.0.0.1"), testPod("b", "10.0.0.2")
	ports := make([]any, maxAttackScenarioDomainEntries+1)
	for i := range ports {
		ports[i] = map[string]any{"containerPort": int64(1 + i%65535)}
	}
	b.GetObject()["spec"].(map[string]any)["containers"] = []any{map[string]any{
		"name": "app", "image": "example.invalid/app", "ports": ports,
	}}
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(namespace, a, b)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
	domain := newFullRuntime(session).Domain("network.podDeclaredPortFlows", 1)
	if domain.Complete || !domain.Truncated || domain.Reason != "pod_declared_port_inventory_too_wide" || len(domain.Values) != 0 {
		t.Fatalf("wide declared-port domain = %+v, want bounded incomplete result", domain)
	}
}

func TestNamespaceDomainKeepsCanonicalLimitAndExactTotal(t *testing.T) {
	session := testSession(
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "c"}}),
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "a"}}),
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "b"}}),
	)
	markListed(session, namespaceRequirement)
	runtime := newFullRuntime(session)
	first := runtime.Domain("rbac.namespaces", 1)
	if !first.Complete || !first.Truncated || first.Total != 3 || len(first.Values) != 1 {
		t.Fatalf("limited namespace domain = %+v", first)
	}
	for i := 0; i < 20; i++ {
		next := runtime.Domain("rbac.namespaces", 1)
		if digest(next.Values) != digest(first.Values) || next.Total != first.Total || next.Truncated != first.Truncated {
			t.Fatalf("namespace domain changed across map iteration: first=%+v next=%+v", first, next)
		}
	}
}

func TestPodDeclaredPortsAcceptsGoIntWithoutDeepCopy(t *testing.T) {
	pod := testPod("app", "10.0.0.1")
	pod.GetObject()["spec"].(map[string]any)["containers"] = []any{map[string]any{
		"name": "app", "image": "example.invalid/app",
		"ports": []any{map[string]any{"containerPort": int(8443), "protocol": "TCP"}},
	}}
	ports := podDeclaredPorts(pod)
	if len(ports) != 1 || ports[0] != (declaredPort{port: 8443, protocol: "TCP"}) {
		t.Fatalf("declared ports = %+v, want TCP/8443", ports)
	}
}

func TestNotEvaluatedServiceControlMakesPostureDomainIncomplete(t *testing.T) {
	service := testResource(map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{}
	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{ControlID: "C-service", MissingGVRs: []string{"/v1/services"}}}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 10)
	if domain.Complete || domain.Reason != "posture_service_control_not_evaluated" {
		t.Fatalf("posture domain = %+v, want service control gap", domain)
	}
}

func TestMissingPostureResultsMakesServiceControlDomainIncomplete(t *testing.T) {
	service := testResource(map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 10)
	if domain.Complete || domain.Reason != "posture_results_unavailable" {
		t.Fatalf("posture domain = %+v, want unavailable result-map gap", domain)
	}

	session.ResourcesResult = map[string]resourcesresults.Result{}
	domain = newFullRuntime(session).Domain("posture.serviceControls", 10)
	if !domain.Complete || domain.Reason != "" || len(domain.Values) != 0 {
		t.Fatalf("available empty posture domain = %+v, want complete empty domain", domain)
	}
}

func TestPostureServiceControlDomainRejectsWideResultInventory(t *testing.T) {
	service := testResource(map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = make(map[string]resourcesresults.Result, maxAttackScenarioDomainEntries+1)
	for i := 0; i <= maxAttackScenarioDomainEntries; i++ {
		session.ResourcesResult[strconv.Itoa(i)] = resourcesresults.Result{}
	}
	markListed(session, serviceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 1)
	if domain.Complete || !domain.Truncated || domain.Reason != "posture_control_domain_budget_reached" || len(domain.Values) != 0 {
		t.Fatalf("wide posture result domain = %+v, want bounded incomplete result", domain)
	}
}

func TestPostureServiceControlDomainRejectsWideControlInventory(t *testing.T) {
	service := testResource(map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {AssociatedControls: make([]resourcesresults.ResourceAssociatedControl, maxAttackScenarioDomainEntries+1)},
	}
	markListed(session, serviceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 1)
	if domain.Complete || !domain.Truncated || domain.Reason != "posture_control_domain_budget_reached" || len(domain.Values) != 0 {
		t.Fatalf("wide posture control domain = %+v, want bounded incomplete result", domain)
	}
}

func TestTimedOutServiceControlUsesResourceDependencyMap(t *testing.T) {
	service := testResource(map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{}
	session.ResourceToControlsMap = map[string][]string{"/v1/services": {"C-timeout"}, "/v1/pods": {"C-unrelated"}}
	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{ControlID: "C-timeout"}}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 10)
	if domain.Complete || domain.Reason != "posture_service_control_not_evaluated" {
		t.Fatalf("timed-out Service control domain = %+v", domain)
	}

	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{ControlID: "C-unrelated"}}
	domain = newFullRuntime(session).Domain("posture.serviceControls", 10)
	if !domain.Complete || domain.Reason != "" {
		t.Fatalf("unrelated timeout poisoned Service domain: %+v", domain)
	}
}

func TestMatcherlessNotEvaluatedControlKeepsPostureDomainIncomplete(t *testing.T) {
	service := testResource(map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"}})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{}
	session.ResourceToControlsMap = map[string][]string{"/v1/pods": {"C-proven-unrelated"}}
	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{
		ControlID: "C-matcherless", Reason: "rule_evaluation_failed",
	}}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 10)
	if domain.Complete || domain.Reason != "posture_service_control_not_evaluated" {
		t.Fatalf("matcher-less control domain = %+v, want incomplete applicability", domain)
	}
}

func TestCustomResourceNamedPodIsNotANetworkPod(t *testing.T) {
	corePod := testPod("core", "10.0.0.1")
	customPod := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "custom"},
		"spec": map[string]any{"containers": []any{map[string]any{"ports": []any{map[string]any{"containerPort": int64(80)}}}}},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(namespace, corePod, customPod)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
	runtime := newFullRuntime(session)
	if domain := runtime.Domain("network.podPairs", 10); len(domain.Values) != 0 || domain.Total != 0 {
		t.Fatalf("custom Pod entered pair domain: %+v", domain)
	}
	if got := runtime.Evaluate("network.reaches", map[string]any{"source": resourceValue(corePod), "target": resourceValue(customPod), "port": 80, "protocol": "TCP"}); got.Status != StatusInputInvalid {
		t.Fatalf("custom Pod network result = %+v, want INVALID", got)
	}
	if ports := podDeclaredPorts(customPod); len(ports) != 0 {
		t.Fatalf("custom Pod declared ports = %+v", ports)
	}
}

func TestForeignPodCannotReuseCoreTokenBinding(t *testing.T) {
	serviceAccount := testResource(map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"namespace": "team", "name": "app"},
	})
	corePod := testPod("app", "10.0.0.1")
	foreignPod := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Pod", "metadata": map[string]any{"namespace": "team", "name": "app"},
		"spec": map[string]any{"serviceAccountName": "app", "containers": []any{map[string]any{"name": "app"}}},
	})
	session := testSession(corePod, foreignPod, serviceAccount)
	markListed(session, podRequirement, serviceAccountRequirement)
	runtime := newFullRuntime(session)
	if got := runtime.Evaluate("identity.token", map[string]any{"workload": resourceValue(corePod)}); got.Value != True {
		t.Fatalf("core Pod token = %+v, want TRUE", got)
	}
	if got := runtime.Evaluate("identity.token", map[string]any{"workload": resourceValue(foreignPod)}); got.Status != StatusInputInvalid {
		t.Fatalf("foreign Pod token = %+v, want INPUT_INVALID", got)
	}
}

func TestCRDSchemaUsesOnlyServedVersions(t *testing.T) {
	fieldSchema := map[string]any{"type": "object", "properties": map[string]any{"spec": map[string]any{"type": "object", "properties": map[string]any{"secretRef": map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}}}}}}
	emptySchema := map[string]any{"type": "object", "properties": map[string]any{"spec": map[string]any{"type": "object", "properties": map[string]any{}}}}
	object := map[string]any{"spec": map[string]any{"versions": []any{
		map[string]any{"name": "v1alpha1", "served": false, "schema": map[string]any{"openAPIV3Schema": fieldSchema}},
		map[string]any{"name": "v1", "served": true, "schema": map[string]any{"openAPIV3Schema": emptySchema}},
	}}}
	if present, open := schemaFieldState(object, []string{"secretRef", "namespace"}); present || open {
		t.Fatalf("unserved field state = present %v open %v, want conclusive absence", present, open)
	}
	object["spec"].(map[string]any)["versions"] = []any{map[string]any{"name": "v1", "served": true}}
	if present, open := schemaFieldState(object, []string{"secretRef", "namespace"}); present || !open {
		t.Fatalf("missing served schema state = present %v open %v, want unknown", present, open)
	}
}

func TestCRDArrayItemOpenSchemaIsUnknown(t *testing.T) {
	schema := map[string]any{"type": "array", "items": map[string]any{"type": "object", "x-kubernetes-preserve-unknown-fields": true}}
	if !schemaHasOpenFields(schema) {
		t.Fatal("open array item schema was not detected")
	}
}

func TestForeignCRDKindIsExcludedFromBinderAndProvider(t *testing.T) {
	foreign := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "CustomResourceDefinition",
		"metadata": map[string]any{"name": "fake"},
		"spec": map[string]any{
			"scope": "Namespaced", "group": "apps.example.io", "names": map[string]any{"plural": "widgets", "kind": "Widget"},
			"versions": []any{map[string]any{"served": true, "schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object"}}}},
		},
	})
	session := testSession(foreign)
	markListed(session, crdRequirement)
	runtime := newFullRuntime(session)
	if domain := runtime.Domain("crd.namespacedKinds", 10); !domain.Complete || len(domain.Values) != 0 {
		t.Fatalf("foreign CRD entered binder domain: %+v", domain)
	}
	if got := runtime.Evaluate("crd.schemaField", map[string]any{"kind": resourceValue(foreign), "match": "spec.secretRef"}); got.Status != StatusInputInvalid {
		t.Fatalf("foreign CRD query = %+v, want INPUT_INVALID", got)
	}
}

func TestForeignServiceDoesNotJoinCoreServiceExposure(t *testing.T) {
	coreService := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "web"},
		"spec": map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": int64(443)}}},
	})
	foreignService := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "web"},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(coreService, foreignService, namespace)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		foreignService.GetID(): {ResourceID: foreignService.GetID(), AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
			ControlID: "C-foreign", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
		}}},
	}
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)
	if domain := runtime.Domain("posture.serviceControls", 10); len(domain.Values) != 0 {
		t.Fatalf("foreign Service entered posture binder: %+v", domain)
	}
	if got := runtime.Evaluate("exposure.service", map[string]any{"service": resourceValue(foreignService)}); got.Status != StatusInputInvalid {
		t.Fatalf("foreign Service exposure = %+v, want INPUT_INVALID", got)
	}
	if got := runtime.Evaluate("exposure.service", map[string]any{"service": resourceValue(coreService)}); got.Value != True {
		t.Fatalf("core Service exposure = %+v, want TRUE", got)
	}
}

func TestConfirmedExposureEvidenceSurvivesPublicEvaluation(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec":     map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": int64(443)}}},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(service, namespace)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)
	report := Evaluate([]Definition{{
		Name: "load-balancer-exposure", Impact: "exposure", Ceiling: True,
		Bind: map[string]Binding{"service": {Values: []any{resourceValue(service)}}},
		Steps: []Step{{ID: "exposed", Require: map[string]any{
			"fact": "exposure.service", "service": "$bindings.service",
		}}},
	}}, runtime, runtime, Options{}, "fixture", "fixture")
	if len(report.Results) != 1 || report.Results[0].Verdict != True.String() {
		t.Fatalf("public exposure evaluation = %+v, want TRUE", report.Results)
	}
	evidence := report.Results[0].Steps[0].Evidence
	if len(evidence) != 1 {
		t.Fatalf("exposure evidence = %#v, want one JSON-shaped path", evidence)
	}
	path, ok := evidence[0].(map[string]any)
	if !ok {
		t.Fatalf("exposure evidence type = %T, want map[string]any", evidence[0])
	}
	if _, ok := path["kind"].(int); !ok {
		t.Fatalf("exposure kind type = %T, want int", path["kind"])
	}
}

func TestGatewayExposurePathUncertainty(t *testing.T) {
	const valid = "app.example.com"
	const unresolved = "app.${CLUSTER_DOMAIN}"
	for _, tc := range []struct {
		name       string
		hosts      []any
		verdict    Value
		incomplete bool
	}{
		{"mixed", []any{valid, unresolved}, True, true},
		{"confirmed only", []any{valid}, True, false},
		{"uncertain only", []any{unresolved}, Unknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := testResource(map[string]any{
				"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"},
				"spec": map[string]any{"type": "ClusterIP", "clusterIP": "10.96.0.10", "ports": []any{map[string]any{"port": int64(80)}}},
			})
			namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
			gateway := testResource(map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": map[string]any{"namespace": "team", "name": "public"},
				"spec": map[string]any{"listeners": []any{map[string]any{"name": "http", "protocol": "HTTP", "port": int64(80)}}},
			})
			route := testResource(map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": map[string]any{"namespace": "team", "name": "web"},
				"spec": map[string]any{
					"hostnames":  tc.hosts,
					"parentRefs": []any{map[string]any{"name": "public"}},
					"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app", "port": int64(80)}}}},
				},
			})
			session := testSession(service, namespace, route, gateway)
			markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, httpRouteRequirement, grpcRouteRequirement)
			runtime := newFullRuntime(session)
			report := Evaluate([]Definition{{
				Name: "gateway-exposure", Impact: "exposure", Ceiling: True,
				Bind: map[string]Binding{"service": {Values: []any{resourceValue(service)}}},
				Steps: []Step{{ID: "exposed", Require: map[string]any{
					"fact": "exposure.service", "service": "$bindings.service",
				}}},
			}}, runtime, runtime, Options{}, "fixture", "fixture")
			if len(report.Results) != 1 || report.Results[0].Verdict != tc.verdict.String() || len(report.Results[0].Steps) != 1 {
				t.Fatalf("exposure results = %+v, want one step with verdict %s", report.Results, tc.verdict.String())
			}
			step := report.Results[0].Steps[0]
			if tc.verdict == Unknown {
				if step.Reason != "service_exposure_uncertain" || len(step.Evidence) != 0 {
					t.Fatalf("uncertain exposure = %+v", step)
				}
				return
			}
			if step.Reason != "service_exposed" || len(step.Evidence) != 1 {
				t.Fatalf("expected one confirmed path, got %+v", step)
			}
			if path, ok := step.Evidence[0].(map[string]any); !ok || path["host"] != valid {
				t.Fatalf("expected confirmed host %q, got %v", valid, step.Evidence)
			}
			if flag, present := step.Details["exposurePathsIncomplete"]; present != tc.incomplete || (present && flag != true) {
				t.Fatalf("details = %v, want exposurePathsIncomplete=true only for mixed hostnames", step.Details)
			}
		})
	}
}

func TestExposureNegativeRequiresGatewayRouteCoverage(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "internal"},
		"spec": map[string]any{"type": "ClusterIP", "clusterIP": "10.96.0.10", "ports": []any{map[string]any{"port": int64(80)}}},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(service, namespace)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)
	args := map[string]any{"service": resourceValue(service)}
	if got := runtime.Evaluate("exposure.service", args); got.Value != Unknown || got.Reason != "gateway_route_collection_not_verified:httproutes" {
		t.Fatalf("unverified Gateway API result = %+v", got)
	}
	markListed(session, httpRouteRequirement, grpcRouteRequirement)
	runtime = newFullRuntime(session)
	if got := runtime.Evaluate("exposure.service", args); got.Value != False || got.Reason != "service_not_exposed" {
		t.Fatalf("fully checked Gateway API result = %+v", got)
	}

	loadBalancer := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": int64(443)}}},
	})
	positive := testSession(loadBalancer, namespace)
	markListed(positive, serviceRequirement, ingressRequirement, namespaceRequirement)
	if got := newFullRuntime(positive).Evaluate("exposure.service", map[string]any{"service": resourceValue(loadBalancer)}); got.Value != True {
		t.Fatalf("positive exposure was blocked by route coverage: %+v", got)
	}
}

func TestGatewayRouteWithoutCollectedParentIsOnlyPossibleExposure(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "app"},
		"spec": map[string]any{"type": "ClusterIP", "clusterIP": "10.96.0.10", "ports": []any{map[string]any{"port": int64(80)}}},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	route := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": map[string]any{"namespace": "team", "name": "web"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "public"}},
			"rules":      []any{map[string]any{"backendRefs": []any{map[string]any{"name": "app", "port": int64(80)}}}},
		},
	})
	session := testSession(service, namespace, route)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, httpRouteRequirement, grpcRouteRequirement)
	args := map[string]any{"service": resourceValue(service)}
	if got := newFullRuntime(session).Evaluate("exposure.service", args); got.Value != Unknown || got.Reason != "service_exposure_unverified_gateway" {
		t.Fatalf("route without parent Gateway = %+v, want UNKNOWN", got)
	}

	gateway := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{"listeners": []any{map[string]any{"name": "http", "protocol": "HTTP", "port": int64(80)}}},
	})
	session = testSession(service, namespace, route, gateway)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, httpRouteRequirement, grpcRouteRequirement)
	if got := newFullRuntime(session).Evaluate("exposure.service", args); got.Value != True {
		t.Fatalf("route with confirmed parent Gateway = %+v, want TRUE", got)
	}
}

func TestRuntimeUsesCompletelyCollectedReferenceGrants(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "prod", "name": "app"},
		"spec":     map[string]any{"type": "ClusterIP", "clusterIP": "10.96.0.10", "ports": []any{map[string]any{"port": int64(80)}}},
	})
	namespaces := []workloadinterface.IMetadata{
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "edge"}}),
		testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "prod"}}),
	}
	route := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"namespace": "edge", "name": "web"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "public"}},
			"rules": []any{map[string]any{"backendRefs": []any{map[string]any{
				"name": "app", "namespace": "prod", "port": int64(80),
			}}}},
		},
	})
	gateway := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
		"metadata": map[string]any{"namespace": "edge", "name": "public"},
		"spec": map[string]any{
			"listeners": []any{map[string]any{"name": "http", "protocol": "HTTP", "port": int64(80)}},
		},
	})
	grant := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
		"metadata": map[string]any{"namespace": "prod", "name": "allow-edge"},
		"spec": map[string]any{
			"from": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "edge"}},
			"to":   []any{map[string]any{"group": "", "kind": "Service", "name": "app"}},
		},
	})
	resources := append([]workloadinterface.IMetadata{service, route, gateway, grant}, namespaces...)
	session := testSession(resources...)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, httpRouteRequirement)
	args := map[string]any{"service": resourceValue(service)}
	if got := newFullRuntime(session).Evaluate("exposure.service", args); got.Value != Unknown {
		t.Fatalf("unverified ReferenceGrant listing = %+v, want UNKNOWN", got)
	}
	markListed(session, referenceGrantRequirement)
	if got := newFullRuntime(session).Evaluate("exposure.service", args); got.Value != True {
		t.Fatalf("complete authorized ReferenceGrant listing = %+v, want TRUE", got)
	}
}

func TestMalformedReferenceGrantKeepsIndependentExposure(t *testing.T) {
	loadBalancer := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "prod", "name": "public"},
		"spec":     map[string]any{"type": "LoadBalancer"},
	})
	target := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "prod", "name": "app"},
		"spec":     map[string]any{"type": "ClusterIP", "clusterIP": "10.96.0.10", "ports": []any{map[string]any{"port": int64(80)}}},
	})
	route := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"namespace": "edge", "name": "web"},
		"spec": map[string]any{
			"parentRefs": []any{map[string]any{"name": "public"}},
			"rules": []any{map[string]any{"backendRefs": []any{map[string]any{
				"name": "app", "namespace": "prod", "port": int64(80),
			}}}},
		},
	})
	gateway := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
		"metadata": map[string]any{"namespace": "edge", "name": "public"},
		"spec": map[string]any{
			"listeners": []any{map[string]any{"name": "http", "protocol": "HTTP", "port": int64(80)}},
		},
	})
	malformedGrant := testResource(map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "ReferenceGrant",
		"metadata": map[string]any{"namespace": "prod", "name": "malformed"},
		"spec":     map[string]any{},
	})
	edgeNamespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "edge"}})
	prodNamespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "prod"}})
	session := testSession(loadBalancer, target, route, gateway, malformedGrant, edgeNamespace, prodNamespace)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement, httpRouteRequirement, grpcRouteRequirement, referenceGrantRequirement)
	runtime := newFullRuntime(session)
	got := runtime.Evaluate("exposure.service", map[string]any{"service": resourceValue(loadBalancer)})
	if got.Value != True {
		t.Fatalf("independent LoadBalancer exposure = %+v, want TRUE", got)
	}
	got = runtime.Evaluate("exposure.service", map[string]any{"service": resourceValue(target)})
	if got.Value != Unknown {
		t.Fatalf("cross-namespace route with malformed ReferenceGrant = %+v, want UNKNOWN", got)
	}
	if len(runtime.inputs.Warnings) == 0 || !strings.Contains(runtime.inputs.Warnings[0], "exposure/referencegrant") {
		t.Fatalf("ReferenceGrant decode warnings = %v, want surfaced warning", runtime.inputs.Warnings)
	}
}

func TestSchemaPathContinuesThroughArrayItems(t *testing.T) {
	properties := map[string]any{
		"spec": map[string]any{"properties": map[string]any{
			"endpoints": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}},
			}},
		}},
	}
	if !schemaPath(properties, []string{"spec", "endpoints", "url"}) {
		t.Fatal("schemaPath did not continue through array items")
	}
	if schemaPath(properties, []string{"spec", "endpoints", "missing"}) {
		t.Fatal("schemaPath accepted a missing array-item field")
	}
}

func TestNetworkRejectsUnsupportedProtocol(t *testing.T) {
	source, target := testPod("source", "10.0.0.1"), testPod("target", "10.0.0.2")
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(namespace, source, target)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
	got := newFullRuntime(session).Evaluate("network.reaches", map[string]any{
		"source": resourceValue(source), "target": resourceValue(target), "port": 443, "protocol": "TCPP",
	})
	if got.Status != StatusInputInvalid || got.Reason != "invalid_network_query" {
		t.Fatalf("unsupported protocol = %+v, want INPUT_INVALID", got)
	}
}

func TestNetworkAcceptsIntegralJSONNumberPort(t *testing.T) {
	source, target := testPod("source", "10.0.0.1"), testPod("target", "10.0.0.2")
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(namespace, source, target)
	markListed(session, podRequirement, namespaceRequirement, networkPolicyRequirement)
	runtime := newFullRuntime(session)
	got := runtime.Evaluate("network.reaches", map[string]any{
		"source": resourceValue(source), "target": resourceValue(target), "port": json.Number("8443"), "protocol": "TCP",
	})
	if got.Value != True {
		t.Fatalf("integral json.Number port = %+v, want TRUE", got)
	}
	for _, port := range []json.Number{"8443.5", "8443.0000000000000001", "9223372036854775808", "65536"} {
		got = runtime.Evaluate("network.reaches", map[string]any{
			"source": resourceValue(source), "target": resourceValue(target), "port": port, "protocol": "TCP",
		})
		if got.Status != StatusInputInvalid || got.Reason != "invalid_network_query" {
			t.Fatalf("invalid json.Number port %q = %+v", port, got)
		}
	}
}

func TestExplicitResourceIDDoesNotFallBackToContradictoryName(t *testing.T) {
	internal := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "internal"},
		"spec": map[string]any{"type": "ClusterIP", "ports": []any{map[string]any{"port": 80}}},
	})
	public := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": 80}}},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(internal, public, namespace)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	got := newFullRuntime(session).Evaluate("exposure.service", map[string]any{"service": map[string]any{
		"id": internal.GetID(), "apiVersion": "v1", "kind": "Service", "namespace": "team", "name": "public",
	}})
	if got.Status != StatusInputInvalid || got.Reason != "invalid_service" {
		t.Fatalf("contradictory resource reference = %+v, want invalid_service", got)
	}
}

func TestMalformedResourceIdentityDoesNotFallBackByName(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "public"},
		"spec": map[string]any{"type": "LoadBalancer", "ports": []any{map[string]any{"port": 80}}},
	})
	namespace := testResource(map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team"}})
	session := testSession(service, namespace)
	markListed(session, serviceRequirement, ingressRequirement, namespaceRequirement)
	runtime := newFullRuntime(session)
	base := map[string]any{"apiVersion": "v1", "kind": "Service", "namespace": "team", "name": "public"}
	for name, mutate := range map[string]func(map[string]any){
		"numeric-id":             func(ref map[string]any) { ref["id"] = 7 },
		"empty-id":               func(ref map[string]any) { ref["id"] = "" },
		"numeric-kind":           func(ref map[string]any) { ref["kind"] = 7 },
		"numeric-api-version":    func(ref map[string]any) { ref["apiVersion"] = 7 },
		"malformed-resource-ref": func(ref map[string]any) { ref["resource_ref"] = "not-an-object" },
	} {
		t.Run(name, func(t *testing.T) {
			ref := make(map[string]any, len(base)+1)
			for key, value := range base {
				ref[key] = value
			}
			mutate(ref)
			got := runtime.Evaluate("exposure.service", map[string]any{"service": ref})
			if got.Value != Unknown || got.Status != StatusInputInvalid || got.Reason != "invalid_service" {
				t.Fatalf("malformed resource identity = %+v", got)
			}
		})
	}
}

func TestIntArgMatchesEvaluatorIntegerContract(t *testing.T) {
	valid := []any{
		int8(1), int16(2), int32(3), int64(4), int(5),
		uint8(6), uint16(7), uint32(8), uint64(9), uint(10),
		float32(11), float64(12), json.Number("13"), json.Number("14.0"), json.Number("1e3"),
	}
	for _, value := range valid {
		if _, ok := intArg(value); !ok {
			t.Errorf("intArg rejected %T(%v)", value, value)
		}
	}
	invalid := []any{
		float32(1.5), float64(2.5), json.Number("3.5"), json.Number("8443.0000000000000001"),
		json.Number("9223372036854775808"), json.Number("01"), json.Number("+1"), json.Number("1/1"),
		json.Number("1_000"), json.Number("1e1000000000"), json.Number("1e-1000000000"),
		json.Number(strings.Repeat("0", maxJSONIntegerLiteralBytes+1)), json.Number("not-a-number"),
		math.Inf(1), math.NaN(),
	}
	for _, value := range invalid {
		if _, ok := intArg(value); ok {
			t.Errorf("intArg accepted %T(%v)", value, value)
		}
	}
}

func TestPostureNonEvaluatedAndUnassociatedAreUnknown(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "public"},
	})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-skipped", Status: apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusNotEvaluated},
			}},
		},
	}
	markListed(session, serviceRequirement)
	runtime := newFullRuntime(session)
	for _, controlID := range []string{"C-skipped", "C-not-associated"} {
		got := runtime.Evaluate("posture.controlFailed", map[string]any{"control_id": controlID, "resource_id": service.GetID()})
		if got.Value != Unknown || got.Status != StatusInputMissing {
			t.Fatalf("%s = %+v, want UNKNOWN/INPUT_MISSING", controlID, got)
		}
	}
}

func TestSkippedServiceControlKeepsPostureDomainIncomplete(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"namespace": "team", "name": "public"},
	})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-cel-unknown", Status: apis.StatusInfo{InnerStatus: apis.StatusSkipped},
			}},
		},
	}
	markListed(session, serviceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 10)
	if domain.Complete || domain.Reason != "posture_control_status_incomplete" {
		t.Fatalf("skipped Service control domain = %+v, want incomplete", domain)
	}
}

func TestPostureServiceDomainDoesNotDependOnExposureReadiness(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "internal"},
	})
	session := testSession(service)
	session.Report = &reporthandlingv2.PostureReport{}
	session.ResourcesResult = map[string]resourcesresults.Result{
		service.GetID(): {
			ResourceID: service.GetID(),
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-failed", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		},
	}
	markListed(session, serviceRequirement)
	domain := newFullRuntime(session).Domain("posture.serviceControls", 10)
	if !domain.Complete || len(domain.Values) != 1 {
		t.Fatalf("posture-only domain = %+v, want one failed Service control", domain)
	}
}

func TestPosturePassIsUnknownWithDegradedPolicyInputs(t *testing.T) {
	service := testResource(map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"namespace": "team", "name": "internal"},
	})
	build := func() *cautils.OPASessionObj {
		session := testSession(service)
		session.Report = &reporthandlingv2.PostureReport{}
		session.ResourcesResult = map[string]resourcesresults.Result{
			service.GetID(): {
				ResourceID: service.GetID(),
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: "C-passed", Status: apis.StatusInfo{InnerStatus: apis.StatusPassed},
				}},
			},
		}
		markListed(session, serviceRequirement)
		return session
	}
	for name, degrade := range map[string]func(*cautils.OPASessionObj){
		"coverage": func(session *cautils.OPASessionObj) {
			session.ScanCoverage.PolicyDegradations = []cautils.PolicyDegradation{{Component: "controlInputs", Reason: "fallback"}}
		},
		"legacy-session": func(session *cautils.OPASessionObj) {
			session.PolicyDegradations = []cautils.PolicyDegradation{{Component: "controlInputs", Reason: "fallback"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			session := build()
			degrade(session)
			got := newFullRuntime(session).Evaluate("posture.controlFailed", map[string]any{
				"control_id": "C-passed", "resource_id": service.GetID(),
			})
			if got.Value != Unknown || got.Reason != "posture_policy_input_degraded" {
				t.Fatalf("degraded posture pass = %+v, want UNKNOWN", got)
			}
		})
	}
}

func TestKubescapeRuntimeRejectsWideRBACSubjectInventoryBeforeIndexing(t *testing.T) {
	subjects := func(count int) []any {
		values := make([]any, count)
		for i := range values {
			values[i] = map[string]any{"kind": "User", "name": "duplicate"}
		}
		return values
	}
	binding := func(kind, name string, entries []any) workloadinterface.IMetadata {
		object := map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind,
			"metadata": map[string]any{"name": name},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "reader"},
			"subjects": entries,
		}
		if kind == "RoleBinding" {
			object["metadata"].(map[string]any)["namespace"] = "team"
		}
		return testResource(object)
	}

	tests := []struct {
		name      string
		resources func() []workloadinterface.IMetadata
	}{
		{
			name: "single binding duplicate subjects",
			resources: func() []workloadinterface.IMetadata {
				return []workloadinterface.IMetadata{binding("RoleBinding", "wide", subjects(maxAttackScenarioRBACBindingSubjectEntries+1))}
			},
		},
		{
			name: "many bindings aggregate subjects",
			resources: func() []workloadinterface.IMetadata {
				const subjectsPerBinding = 64
				bindingCount := maxAttackScenarioRBACBindingSubjectEntries/subjectsPerBinding + 1
				resources := make([]workloadinterface.IMetadata, 0, bindingCount)
				for i := 0; i < bindingCount; i++ {
					resources = append(resources, binding("ClusterRoleBinding", fmt.Sprintf("wide-%03d", i), subjects(subjectsPerBinding)))
				}
				return resources
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			session := testSession(test.resources()...)
			markListed(session, rbacRequirements...)
			runtime := newFullRuntime(session)

			if runtime.rbac != nil {
				t.Fatal("wide RBAC subject inventory constructed an index")
			}
			if runtime.rbacUnavailableReason != "rbac_subject_inventory_too_wide" {
				t.Fatalf("RBAC unavailable reason = %q", runtime.rbacUnavailableReason)
			}
			result := runtime.Evaluate("rbac.directlyAllows", map[string]any{
				"subject": map[string]any{"kind": "User", "name": "duplicate"},
				"verb":    "get", "resource": "secrets",
			})
			if result.Value != Unknown || result.Status != StatusInputMissing || result.Reason != "rbac_subject_inventory_too_wide" {
				t.Fatalf("wide RBAC fact = %#v, want bounded UNKNOWN", result)
			}
			directEscalation := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
				"subject":   map[string]any{"kind": "User", "name": "duplicate"},
				"primitive": "bind-verb", "verb": "get", "resource": "secrets",
			})
			if directEscalation.Value != Unknown || directEscalation.Status != StatusInputMissing || directEscalation.Reason != "rbac_subject_inventory_too_wide" {
				t.Fatalf("wide RBAC direct-escalation fact = %#v, want inherited bounded UNKNOWN", directEscalation)
			}
			if readiness := runtime.readiness["rbac.directEscalationAllows"]; readiness.Status != ProviderUnavailable || readiness.Reason != "rbac_subject_inventory_too_wide" {
				t.Fatalf("direct-escalation readiness = %#v, want inherited RBAC-index reason", readiness)
			}
			domain := runtime.Domain("rbac.subjects", 10)
			if domain.Complete || !domain.Truncated || domain.Reason != "rbac_subject_domain_budget_reached" || len(domain.Values) != 0 {
				t.Fatalf("wide RBAC domain = %#v, want bounded domain truncation", domain)
			}
		})
	}
}

func TestKubescapeRuntimeRBACSubjectPreflightPreservesSmallSnapshot(t *testing.T) {
	role := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"namespace": "team", "name": "reader"},
		"rules":    []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}}},
	})
	binding := testResource(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"namespace": "team", "name": "reader"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
		"subjects": []any{map[string]any{"kind": "User", "name": "reader"}},
	})
	session := testSession(role, binding)
	markListed(session, rbacRequirements...)
	runtime := newFullRuntime(session)
	if runtime.rbac == nil || runtime.rbacUnavailableReason != "" {
		t.Fatalf("small RBAC snapshot rejected: index=%v reason=%q", runtime.rbac, runtime.rbacUnavailableReason)
	}
	result := runtime.Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "User", "name": "reader"},
		"verb":    "get", "resource": "secrets", "namespace": "team",
	})
	if result.Value != True {
		t.Fatalf("small RBAC snapshot = %#v, want TRUE", result)
	}
}

func testPod(name, ip string) workloadinterface.IMetadata {
	return testResource(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "team", "name": name, "labels": map[string]any{"app": name}},
		"spec": map[string]any{
			"serviceAccountName": "app", "automountServiceAccountToken": true,
			"containers": []any{map[string]any{"name": "app", "image": "example.invalid/app"}},
		},
		"status": map[string]any{"podIP": ip, "podIPs": []any{map[string]any{"ip": ip}}},
	})
}

func testResource(object map[string]any) workloadinterface.IMetadata {
	return workloadinterface.NewWorkloadObj(object)
}

func testSession(resources ...workloadinterface.IMetadata) *cautils.OPASessionObj {
	all := make(map[string]workloadinterface.IMetadata, len(resources))
	for _, resource := range resources {
		all[resource.GetID()] = resource
	}
	return &cautils.OPASessionObj{AllResources: all, ListedGVRs: map[string]bool{}}
}

func newFullRuntime(session *cautils.OPASessionObj) *KubescapeRuntime {
	return NewKubescapeRuntimeWithInputs(session, RuntimeInputs{
		ScanInfo: &cautils.ScanInfo{}, PodInventoryComplete: true,
	})
}

func TestKubescapeRuntimeVulnerabilityProviderIsInjectedNotCollected(t *testing.T) {
	pod := testPod("target", "10.0.0.11")
	session := testSession(pod)
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{Vulnerabilities: fixtureVulnerabilitySource{
		kind: "Pod", namespace: "team", name: "target",
		observation: VulnerabilityObservation{
			Findings: []VulnerabilityFinding{{ID: "CVE-TEST-3", Severity: "Critical"}}, Complete: true,
		},
	}})
	got := runtime.Evaluate("vulnerability.workload", map[string]any{
		"workload": resourceValue(pod), "min_severity": "Critical",
	})
	if got.Value != True {
		t.Fatalf("vulnerability.workload = %+v, want TRUE", got)
	}
	alias := runtime.Evaluate("vulnerability.workloadAtOrAbove", map[string]any{
		"workload": resourceValue(pod), "min_severity": "High",
	})
	if alias.Value != True {
		t.Fatalf("vulnerability.workloadAtOrAbove = %+v, want TRUE", alias)
	}
}

func TestVulnerabilityProviderRejectsForeignWorkloadKindCollision(t *testing.T) {
	foreignPod := testResource(map[string]any{
		"apiVersion": "example.io/v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": "team", "name": "target"},
	})
	session := testSession(foreignPod)
	runtime := NewKubescapeRuntimeWithInputs(session, RuntimeInputs{Vulnerabilities: fixtureVulnerabilitySource{
		kind: "Pod", namespace: "team", name: "target",
		observation: VulnerabilityObservation{
			Findings: []VulnerabilityFinding{{ID: "CVE-TEST-FOREIGN", Severity: "Critical"}}, Complete: true,
		},
	}})
	got := runtime.Evaluate("vulnerability.workload", map[string]any{
		"workload": resourceValue(foreignPod), "min_severity": "Critical",
	})
	if got.Status != StatusInputInvalid || got.Reason != "invalid_vulnerability_query" {
		t.Fatalf("foreign workload vulnerability = %+v, want INPUT_INVALID", got)
	}
}

func markListed(session *cautils.OPASessionObj, requirements ...gvrRequirement) {
	for _, requirement := range requirements {
		prefix := requirement.group
		if prefix == "" {
			prefix = ""
		}
		session.ListedGVRs[prefix+"/v1/"+requirement.resource] = true
	}
}
