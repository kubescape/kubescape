package rbacgraph

import (
	"testing"

	"github.com/stretchr/testify/assert"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
)

func TestServiceAccountImpersonationTargets(t *testing.T) {
	t.Run("collects inventory with deterministic sort and deduplication", func(t *testing.T) {
		idx := &Index{
			serviceAccountsByNS: map[string][]string{
				"prod":    {"zeta", "alpha", "alpha"},
				"default": {"beta"},
			},
		}

		got := idx.serviceAccountImpersonationTargets("", nil)
		assert.Equal(t, []Subject{
			{Kind: KindServiceAccount, Namespace: "default", Name: "beta"},
			{Kind: KindServiceAccount, Namespace: "prod", Name: "alpha"},
			{Kind: KindServiceAccount, Namespace: "prod", Name: "zeta"},
		}, got)

		scoped := idx.serviceAccountImpersonationTargets("prod", nil)
		assert.Equal(t, []Subject{
			{Kind: KindServiceAccount, Namespace: "prod", Name: "alpha"},
			{Kind: KindServiceAccount, Namespace: "prod", Name: "zeta"},
		}, scoped)
	})

	t.Run("extracts ServiceAccount and SA-formatted User subjects from bindings", func(t *testing.T) {
		idx := &Index{
			roleBindings: []*rbacv1.RoleBinding{{
				ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "rb"},
				Subjects: []rbacv1.Subject{
					{Kind: "ServiceAccount", Name: "runner"},
					{Kind: "User", Name: "system:serviceaccount:team-b:deployer"},
					{Kind: "User", Name: "alice"},
				},
			}},
			clusterRoleBindings: []*rbacv1.ClusterRoleBinding{{
				ObjectMeta: metav1.ObjectMeta{Name: "crb"},
				Subjects: []rbacv1.Subject{
					{Kind: "ServiceAccount", Namespace: "kube-system", Name: "controller"},
					{Kind: "ServiceAccount", Name: "missing-ns"},
				},
			}},
		}

		got := idx.serviceAccountImpersonationTargets("", nil)
		assert.Equal(t, []Subject{
			{Kind: KindServiceAccount, Namespace: "kube-system", Name: "controller"},
			{Kind: KindServiceAccount, Namespace: "team-a", Name: "runner"},
			{Kind: KindServiceAccount, Namespace: "team-b", Name: "deployer"},
		}, got)
	})

	t.Run("expands namespace and global group bindings using representative or restricted names", func(t *testing.T) {
		idx := &Index{
			clusterRoleBindings: []*rbacv1.ClusterRoleBinding{{
				ObjectMeta: metav1.ObjectMeta{Name: "group-crb"},
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: serviceaccount.ServiceAccountGroupPrefix + "staging"},
					{Kind: "Group", Name: serviceaccount.AllServiceAccountsGroup},
				},
			}},
		}

		// Unscoped with no restricted names uses default representative name.
		gotDefault := idx.serviceAccountImpersonationTargets("", nil)
		assert.Equal(t, []Subject{
			{Kind: KindServiceAccount, Namespace: "default", Name: "impersonation-target"},
			{Kind: KindServiceAccount, Namespace: "staging", Name: "impersonation-target"},
		}, gotDefault)

		// Scoped with restricted names uses only valid permitted names in scope.
		gotRestricted := idx.serviceAccountImpersonationTargets("staging", []string{"app", "invalid:name"})
		assert.Equal(t, []Subject{
			{Kind: KindServiceAccount, Namespace: "staging", Name: "app"},
		}, gotRestricted)
	})

	t.Run("system:authenticated group applies to requested scope", func(t *testing.T) {
		idx := &Index{
			clusterRoleBindings: []*rbacv1.ClusterRoleBinding{{
				ObjectMeta: metav1.ObjectMeta{Name: "auth-crb"},
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: "system:authenticated"},
				},
			}},
		}

		got := idx.serviceAccountImpersonationTargets("custom-ns", []string{"worker"})
		assert.Equal(t, []Subject{
			{Kind: KindServiceAccount, Namespace: "custom-ns", Name: "worker"},
		}, got)
	})
}
