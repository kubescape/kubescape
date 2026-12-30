package mcpserver

import (
	"encoding/json"
	"testing"

	storagev1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// deploymentWithServiceAccount is deploymentWithContainer running as sa.
func deploymentWithServiceAccount(ns, name, sa string) *unstructured.Unstructured {
	d := deploymentWithContainer(ns, name)
	_ = unstructured.SetNestedField(d.Object, sa, "spec", "template", "spec", "serviceAccountName")
	return d
}

func unstructuredRole(namespace, name string, rules ...map[string]any) *unstructured.Unstructured {
	role := unstructuredClusterRole(name, rules...)
	role.SetKind("Role")
	role.SetNamespace(namespace)
	return role
}

func unstructuredRoleBinding(namespace, name, roleName, subjectName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"roleRef": map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "Role",
			"name":     roleName,
		},
		"subjects": []any{
			map[string]any{"kind": "ServiceAccount", "namespace": namespace, "name": subjectName},
		},
	}}
}

// A rule can grant a subresource on every resource with "*/<subresource>".
// Bound cluster-wide, "*/exec" lets the workload exec into any pod. Bound in
// one namespace, "*/proxy" does not reach nodes/proxy, because nodes have no
// namespace.
func TestWhatToFixFirstBlastRadiusSubresourceWildcards(t *testing.T) {
	reports := []*storagev1.VulnerabilityManifest{
		workloadReport("prod", "exec-anywhere", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
		workloadReport("prod", "proxy-in-namespace", "sha-2", false, "", wtffMatch("CVE-1", "Critical", "openssl", "")),
	}
	objects := []runtime.Object{
		deploymentWithServiceAccount("prod", "exec-anywhere", "exec-anywhere"),
		unstructuredServiceAccount("prod", "exec-anywhere"),
		unstructuredClusterRole("exec-anywhere", unstructuredPolicyRule([]string{""}, []string{"*/exec"}, []string{"create"}, nil)),
		unstructuredClusterRoleBinding("exec-anywhere", "exec-anywhere", "prod", "exec-anywhere"),

		deploymentWithServiceAccount("prod", "proxy-in-namespace", "proxy-in-namespace"),
		unstructuredServiceAccount("prod", "proxy-in-namespace"),
		unstructuredRole("prod", "proxy-in-namespace", unstructuredPolicyRule([]string{""}, []string{"*/proxy"}, []string{"get"}, nil)),
		unstructuredRoleBinding("prod", "proxy-in-namespace", "proxy-in-namespace", "proxy-in-namespace"),
	}

	out := callWhatToFixFirst(t, reports, objects, map[string]any{})
	require.Len(t, out.Items, 2)
	byName := map[string]wtffItem{}
	for _, item := range out.Items {
		byName[item.Workload.Name] = item
		blast, err := json.Marshal(item.BlastRadius)
		require.NoError(t, err)
		t.Logf("%s: rank=%d score=%d blast_radius=%s", item.Workload.Name, item.Rank, item.Score, blast)
	}

	exec := byName["exec-anywhere"]
	require.Equal(t, "cluster", exec.BlastRadius.Value)
	require.Contains(t, exec.BlastRadius.Via, "can create pods/exec in every namespace")

	proxy := byName["proxy-in-namespace"]
	require.Equal(t, "none", proxy.BlastRadius.Value)
	require.Greater(t, exec.Score, proxy.Score, "the cluster-wide exec grant ranks first")
}
