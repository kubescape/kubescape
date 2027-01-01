package prioritize

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/kubescape/kubescape/v4/core/pkg/attackpath"
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
)

// RBAC compares resourceNames literally, and the API server only accepts
// Secret names that are DNS subdomains. A rule restricted to names no Secret
// can have reads nothing, so it must not count as a Secret read (#7171).
func TestBlastRadiusSignalSecretNames(t *testing.T) {
	sa := &rbacgraph.Subject{Kind: rbacgraph.KindServiceAccount, Namespace: "shop", Name: "web"}
	cases := []struct {
		name  string
		rules []rbacgraph.ScopedRule
		want  BlastRadius
		via   string
	}{
		{"get a secret named a/b", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "a/b")}, BlastNone, ""},
		{"list secrets filtered to a/b", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"list", "watch"}, "a/b")}, BlastNone, ""},
		{"get a secret with an uppercase name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "DB-Password")}, BlastNone, ""},
		{"get a secret with a valid name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "db-password")}, BlastNamespace, "can get secrets in namespace shop"},
		{"get a valid name alongside an impossible one", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"get"}, "a/b", "db-password")}, BlastNamespace, "can get secrets in namespace shop"},
		{"get every secret", []rbacgraph.ScopedRule{rule("", []string{""}, []string{"secrets"}, []string{"get"})}, BlastCluster, "can get secrets in every namespace"},
		{"list secrets with the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"list"}, "")}, BlastNamespace, "can list secrets in namespace shop"},
		{"watch secrets with the empty name", []rbacgraph.ScopedRule{rule("shop", []string{""}, []string{"secrets"}, []string{"watch"}, "")}, BlastNamespace, "can watch secrets in namespace shop"},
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
