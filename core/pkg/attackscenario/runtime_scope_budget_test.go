package attackscenario

import (
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
)

func TestDirectEscalationAppliesRequestedScopeBeforeExpansionBudget(t *testing.T) {
	const targetNamespace = "tenant-255"
	objects := []map[string]any{
		serviceAccountObject("team", "actor"),
	}
	for i := 0; i < 256; i++ {
		namespace := fmt.Sprintf("tenant-%03d", i)
		objects = append(objects, map[string]any{
			"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": namespace},
		}, serviceAccountObject(namespace, "inventory-marker"))
	}
	granted := make([]any, 64)
	for i := range granted {
		granted[i] = policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)
	}
	objects = append(objects,
		clusterRoleObject("wide", granted),
		clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"wide"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		}),
		clusterRoleBindingObject("binder", "binder", "team", "actor"),
	)
	resources := make([]workloadinterface.IMetadata, 0, len(objects))
	for _, object := range objects {
		resources = append(resources, testResource(object))
	}
	session := testSession(resources...)
	markListed(session, append(append(append([]gvrRequirement{}, rbacRequirements...), namespaceRequirement), serviceAccountRequirement)...)
	runtime := newFullRuntime(session)
	result := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets", "namespace": targetNamespace,
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_direct_escalation_grants_permission")

	unscoped := runtime.Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, unscoped, Unknown, StatusInputMissing, "rbac_escalation_edge_budget_reached")
}

func TestDirectEscalationMarksDroppedEvidence(t *testing.T) {
	granted := make([]any, maxRBACNameLimitedEvidence+1)
	for i := range granted {
		granted[i] = policyRule([]any{""}, []any{"secrets"}, []any{"get"}, []any{fmt.Sprintf("secret-%02d", i)})
	}
	session := testSession(
		testResource(serviceAccountObject("team", "actor")),
		testResource(clusterRoleObject("limited", granted)),
		testResource(clusterRoleObject("binder", []any{
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"clusterroles"}, []any{"bind"}, []any{"limited"}),
			policyRule([]any{"rbac.authorization.k8s.io"}, []any{"rolebindings"}, []any{"create"}, nil),
		})),
		testResource(clusterRoleBindingObject("binder", "binder", "team", "actor")),
	)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directEscalationAllows", map[string]any{
		"subject":   map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "actor"},
		"primitive": "bind-verb", "verb": "get", "resource": "secrets", "namespace": "team",
	})
	assertFactResult(t, result, Unknown, StatusInputMissing, "rbac_resource_name_required")
	if len(result.Evidence) != maxRBACNameLimitedEvidence || result.Details["providerEvidenceTruncated"] != true {
		t.Fatalf("result = %#v, want %d evidence items and truncation marker", result, maxRBACNameLimitedEvidence)
	}
}

func TestDirectRBACFiltersUnrelatedGrantsBeforeRuleCap(t *testing.T) {
	resources := repeatedNamespacedGrantResources(t, false)
	session := testSession(resources...)
	markListed(session, rbacRequirements...)
	result := newFullRuntime(session).Evaluate("rbac.directlyAllows", map[string]any{
		"subject": map[string]any{"kind": "ServiceAccount", "namespace": "team", "name": "reader"},
		"verb":    "get", "resource": "secrets", "namespace": "team",
	})
	assertFactResult(t, result, True, StatusEvaluated, "rbac_rule_allows")
}

func TestWorkloadIdentityFiltersUnrelatedGrantsBeforeRuleCap(t *testing.T) {
	resources := repeatedNamespacedGrantResources(t, true)
	session := testSession(resources...)
	markListed(session, append([]gvrRequirement{
		serviceAccountRequirement, {group: "batch", resource: "cronjobs"},
	}, rbacRequirements...)...)
	result := newFullRuntime(session).Evaluate("workload.templateServiceAccountAllows", map[string]any{
		"kind": "CronJob", "verb": "get", "resource": "secrets",
	})
	assertFactResult(t, result, True, StatusEvaluated, "workload_service_account_rule_allows")
}

func repeatedNamespacedGrantResources(t *testing.T, includeWorkload bool) []workloadinterface.IMetadata {
	t.Helper()
	rules := make([]any, 64)
	for i := range rules {
		rules[i] = policyRule([]any{""}, []any{"secrets"}, []any{"get"}, nil)
	}
	objects := []map[string]any{
		serviceAccountObject("team", "reader"),
		clusterRoleObject("reader", rules),
	}
	for i := 0; i < 256; i++ {
		objects = append(objects, roleBindingObject(
			fmt.Sprintf("reader-%03d", i), fmt.Sprintf("tenant-%03d", i), "ClusterRole", "reader", "team", "reader",
		))
	}
	objects = append(objects, roleBindingObject("reader-team", "team", "ClusterRole", "reader", "team", "reader"))
	resources := make([]workloadinterface.IMetadata, 0, len(objects)+1)
	for _, object := range objects {
		resources = append(resources, testResource(object))
	}
	if includeWorkload {
		resources = append(resources, workloadIdentityResource("CronJob", "team", "backup", "reader"))
	}
	return resources
}
