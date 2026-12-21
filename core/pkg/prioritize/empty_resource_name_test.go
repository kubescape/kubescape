package prioritize

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubescape/kubescape/v4/core/pkg/attackpath"
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
)

// The RBAC authorizer compares resourceNames literally with the request's
// name. A top-level create and an unfiltered list or watch carry the empty
// name, so a rule listing "" grants them on every object; every other request
// names an object, and no object is named "", so the same entry grants
// nothing there. rbacgraph follows the same rule (#4117).

func TestBlastRadiusSignalEmptyResourceName(t *testing.T) {
	sa := &rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "shop", Name: "web"}
	cases := []struct {
		name  string
		rules []rbacgraph.ScopedRule
		want  BlastRadius
		via   string
	}{
		{"create pods with the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"pods"}, []string{"create"}, "")}, BlastNamespace, "can create pods in namespace shop"},
		{"create daemonsets with the empty name everywhere", []rbacgraph.ScopedRule{rule("", []string{"apps"}, []string{"daemonsets"}, []string{"create"}, "")}, BlastCluster, "can create daemonsets in every namespace"},
		{"create rolebindings with the empty name among real names", []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"rolebindings"}, []string{"create"}, "audit", "")}, BlastNamespace, "can create rolebindings in namespace shop"},
		{"create restricted to real names", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"pods"}, []string{"create"}, "web")}, BlastNone, ""},
		{"list secrets with the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"list"}, "")}, BlastNamespace, "can list secrets in namespace shop"},
		{"get and list secrets with the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get", "list"}, "")}, BlastNamespace, "can list secrets in namespace shop"},
		{"get secrets with only the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "")}, BlastNone, ""},
		{"get a named secret alongside the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "", "db-password")}, BlastNamespace, "can get secrets in namespace shop"},
		{"patch deployments with only the empty name", []rbacgraph.ScopedRule{rule("shop", []string{"apps"}, []string{"deployments"}, []string{"patch"}, "")}, BlastNone, ""},
		{"exec with only the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"pods/exec"}, []string{"create", "get"}, "")}, BlastNone, ""},
		{"mint a token with only the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"serviceaccounts/token"}, []string{"create"}, "")}, BlastNone, ""},
		{"bind clusterroles with only the empty name", []rbacgraph.ScopedRule{rule("shop", []string{"rbac.authorization.k8s.io"}, []string{"clusterroles"}, []string{"bind"}, "")}, BlastNone, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, via, _ := BlastRadiusSignal(attackpath.IdentityContext{
				Status: attackpath.IdentityAnalyzed, ServiceAccount: sa,
				Permissions: &attackpath.PermissionSummary{DirectRules: c.rules},
			})
			assert.Equal(t, c.want, got)
			if c.via != "" {
				assert.Contains(t, via, c.via)
			}
		})
	}
}

func TestNamesGrantSignal(t *testing.T) {
	cases := []struct {
		names          []string
		resource, verb string
		want           bool
		why            string
	}{
		{nil, "pods", "create", true, "no restriction"},
		{[]string{""}, "pods", "create", true, "a create carries the empty name"},
		{[]string{"web"}, "pods", "create", false, "a create never carries a real name"},
		{[]string{""}, "secrets", "list", true, "an unfiltered list carries the empty name"},
		{[]string{""}, "secrets", "watch", true, "an unfiltered watch carries the empty name"},
		{[]string{"db-password"}, "secrets", "list", true, "a list filtered to a named Secret reads it"},
		{[]string{""}, "secrets", "get", false, "no Secret is named \"\""},
		{[]string{"db-password"}, "secrets", "get", true, "one named Secret still counts"},
		{[]string{"*"}, "secrets", "get", false, "\"*\" is compared literally and no Secret is named \"*\""},
		{[]string{"*"}, "secrets", "list", false, "a list filtered to \"*\" reads no Secret"},
		{[]string{""}, "deployments", "patch", false, "no Deployment is named \"\""},
		{[]string{"web"}, "deployments", "patch", false, "one named Deployment is narrower than the signal"},
		{[]string{""}, "pods/exec", "create", false, "a subresource create names its pod"},
		{[]string{""}, "serviceaccounts", "impersonate", false, "impersonation names its target"},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, namesGrantSignal(c.names, c.resource, c.verb), "%s %s with resourceNames %q: %s", c.verb, c.resource, c.names, c.why)
	}
}

// TestBlastRadiusFromRBACObjectsWithEmptyResourceName runs the path the
// what_to_fix_first tool uses, from RBAC objects through rbacgraph and
// attackpath.CorrelateIdentity to BlastRadiusSignal, for the three
// ServiceAccounts whose requests were checked against a kube-apiserver: the
// create and the list are allowed, the get is forbidden.
func TestBlastRadiusFromRBACObjectsWithEmptyResourceName(t *testing.T) {
	sa := func(name string) corev1.ServiceAccount {
		return corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: name}}
	}
	subject := func(name string) []rbacv1.Subject {
		return []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: "dev", Name: name}}
	}
	clusterRoles := []rbacv1.ClusterRole{{
		ObjectMeta: metav1.ObjectMeta{Name: "daemonset-creator"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"apps"}, Resources: []string{"daemonsets"}, Verbs: []string{"create"}, ResourceNames: []string{""}}},
	}}
	roles := []rbacv1.Role{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "secret-lister"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}, ResourceNames: []string{""}}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "secret-getter"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{""}}},
		},
	}
	clusterRoleBindings := []rbacv1.ClusterRoleBinding{{
		ObjectMeta: metav1.ObjectMeta{Name: "daemonset-creator"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "daemonset-creator"},
		Subjects:   subject("deployer"),
	}}
	roleBindings := []rbacv1.RoleBinding{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "secret-lister"},
			RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "secret-lister"},
			Subjects:   subject("lister"),
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "dev", Name: "secret-getter"},
			RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "secret-getter"},
			Subjects:   subject("getter"),
		},
	}
	index := rbacgraph.NewIndex(roles, clusterRoles, roleBindings, clusterRoleBindings,
		[]corev1.ServiceAccount{sa("deployer"), sa("lister"), sa("getter")})

	workload := func(name string) vulnexposure.Workload {
		return vulnexposure.Workload{Namespace: "dev", Kind: "Deployment", Name: name}
	}
	in := attackpath.IdentityInput{
		Identities: map[vulnexposure.Workload]attackpath.WorkloadIdentity{},
		RBAC:       attackpath.RBACInput{Index: index, State: attackpath.RBACComplete},
	}
	for _, name := range []string{"deployer", "lister", "getter"} {
		in.Workloads = append(in.Workloads, attackpath.WorkloadVulns{
			Workload:        workload(name),
			Vulnerabilities: []attackpath.VulnerabilityRef{{ID: "CVE-0000-0000", Severity: "Critical"}},
		})
		in.Identities[workload(name)] = attackpath.WorkloadIdentity{
			Namespace: "dev", ServiceAccountName: name, Origin: attackpath.OriginExplicit, Token: attackpath.TokenMounted,
		}
	}

	got := map[string]BlastRadius{}
	gotVia := map[string][]string{}
	for _, ctx := range attackpath.CorrelateIdentity(in) {
		require.Equal(t, attackpath.IdentityAnalyzed, ctx.Status, "workload %s", ctx.Workload.Name)
		got[ctx.Workload.Name], gotVia[ctx.Workload.Name], _ = BlastRadiusSignal(ctx)
	}
	assert.Equal(t, BlastCluster, got["deployer"], "create daemonsets with resourceNames [\"\"] is allowed in every namespace")
	assert.Contains(t, gotVia["deployer"], "can create daemonsets in every namespace")
	assert.Equal(t, BlastNamespace, got["lister"], "an unfiltered list of secrets with resourceNames [\"\"] is allowed")
	assert.Contains(t, gotVia["lister"], "can list secrets in namespace dev")
	assert.Equal(t, BlastNone, got["getter"], "get secrets with resourceNames [\"\"] is forbidden for every Secret")
}
