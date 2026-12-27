package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
)

// conflictingAuthSecret is a pull secret whose entry for key holds one login in
// auth and another in the username and password fields.
func conflictingAuthSecret(t *testing.T, name, key, encodedUser, explicitUser, explicitPassword string) runtime.Object {
	t.Helper()
	config, err := json.Marshal(map[string]map[string]map[string]string{"auths": {key: {
		"username": explicitUser,
		"password": explicitPassword,
		"auth":     base64.StdEncoding.EncodeToString([]byte(encodedUser + ":" + containerTypesPlaceholderPassword)),
	}}})
	require.NoError(t, err)
	return pullSecretObject(name, "default", corev1.SecretTypeDockerConfigJson, map[string][]byte{corev1.DockerConfigJsonKey: config})
}

// The kubelet only uses auth when an entry also has a username and password. The
// scan tries that login first, and the explicit one only after every login the
// kubelet would use has been refused.
func TestImageScanFallsBackToConflictingExplicitCredentials(t *testing.T) {
	const host = "registry.example.com"
	conflicting := conflictingAuthSecret(t, "conflicting", host, "encoded", "explicit", containerTypesPlaceholderPassword)
	pod := func(pullSecrets ...string) workloadinterface.IMetadata {
		return podPullingImage("app", "default", pullSecretTestImage, pullSecrets...)
	}
	tests := []struct {
		name         string
		secrets      []runtime.Object
		workload     workloadinterface.IMetadata
		cliAuthority string
		registryUser string
		wantAttempts []string
		wantErr      bool
	}{
		{
			name:         "encoded login accepted",
			secrets:      []runtime.Object{conflicting},
			workload:     pod("conflicting"),
			registryUser: "encoded",
			wantAttempts: []string{"encoded"},
		},
		{
			name:         "encoded login refused",
			secrets:      []runtime.Object{conflicting},
			workload:     pod("conflicting"),
			registryUser: "explicit",
			wantAttempts: []string{"encoded", "explicit"},
		},
		{
			name:         "a later pull secret for the same key comes before the explicit login",
			secrets:      []runtime.Object{conflicting, dockerConfigSecret(t, "later", registryAuth{host, "later"})},
			workload:     pod("conflicting", "later"),
			registryUser: "explicit",
			wantAttempts: []string{"encoded", "later", "explicit"},
		},
		{
			name: "a less specific key comes before the explicit login",
			secrets: []runtime.Object{
				conflictingAuthSecret(t, "team", host+"/team-a", "encoded", "explicit", containerTypesPlaceholderPassword),
				dockerConfigSecret(t, "org", registryAuth{host, "org"}),
			},
			workload:     pod("team", "org"),
			registryUser: "explicit",
			wantAttempts: []string{"encoded", "org", "explicit"},
		},
		{
			name:         "an explicit login that another pull secret also holds is tried once",
			secrets:      []runtime.Object{conflicting, dockerConfigSecret(t, "later", registryAuth{host, "explicit"})},
			workload:     pod("conflicting", "later"),
			registryUser: "nobody",
			wantAttempts: []string{"encoded", "explicit"},
			wantErr:      true,
		},
		{
			name:         "matching fields are tried once",
			secrets:      []runtime.Object{conflictingAuthSecret(t, "same", host, "encoded", "encoded", containerTypesPlaceholderPassword)},
			workload:     pod("same"),
			registryUser: "nobody",
			wantAttempts: []string{"encoded"},
			wantErr:      true,
		},
		{
			name:         "a blank explicit password is not offered",
			secrets:      []runtime.Object{conflictingAuthSecret(t, "blank", host, "encoded", "explicit", " ")},
			workload:     pod("blank"),
			registryUser: "explicit",
			wantAttempts: []string{"encoded"},
			wantErr:      true,
		},
		{
			name:         "an entry for another registry is not offered",
			secrets:      []runtime.Object{conflicting, conflictingAuthSecret(t, "other", "other.example.com", "other-encoded", "other-explicit", containerTypesPlaceholderPassword)},
			workload:     pod("conflicting", "other"),
			registryUser: "other-explicit",
			wantAttempts: []string{"encoded", "explicit"},
			wantErr:      true,
		},
		{
			name:         "the workload's own pull secret still keeps the CLI login out",
			secrets:      []runtime.Object{conflicting},
			workload:     pod("conflicting"),
			cliAuthority: host,
			registryUser: "cli-user",
			wantAttempts: []string{"encoded", "explicit"},
			wantErr:      true,
		},
		{
			name:         "the CLI login still follows a service account's pull secret",
			secrets:      []runtime.Object{conflicting},
			workload:     deploymentPullingImage("builder", pullSecretTestImage),
			cliAuthority: host,
			registryUser: "cli-user",
			wantAttempts: []string{"encoded", "explicit", "cli-user"},
		},
		{
			name:         "the keychain still follows a service account's pull secret",
			secrets:      []runtime.Object{conflicting},
			workload:     deploymentPullingImage("builder", pullSecretTestImage),
			registryUser: "",
			wantAttempts: []string{"encoded", "explicit", ""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objects := append([]runtime.Object{&corev1.ServiceAccount{
				ObjectMeta:       metav1.ObjectMeta{Name: "builder", Namespace: "default"},
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: "conflicting"}},
			}}, tt.secrets...)
			k8sAPI := &k8sinterface.KubernetesApi{KubernetesClient: fake.NewClientset(objects...)}
			scanData := cautils.NewOPASessionObjMock()
			scanData.AllResources[tt.workload.GetID()] = tt.workload
			targets, credentials, containerErrors := collectImageScanTargets(
				cautils.ScanTypeCluster, scanData, context.Background(), cautils.ContextCluster, k8sAPI, "")
			require.Empty(t, containerErrors)
			var cliCreds imagescan.RegistryCredentials
			if tt.cliAuthority != "" {
				cliCreds = imagescan.RegistryCredentials{Authority: tt.cliAuthority, Username: "cli-user", Password: containerTypesPlaceholderPassword}
			}
			jobs := buildWorkloadImageScanJobs(targets, credentials, cliCreds, nil)
			require.Len(t, jobs, 1)

			svc := &acceptingImageScanService{username: tt.registryUser}
			_, err := scanWithRegistryMapping(context.Background(), svc, jobs[0].Image, jobs[0].RegistryCredentials, nil, nil, nil, "")

			assert.Equal(t, tt.wantErr, err != nil)
			assert.Equal(t, tt.wantAttempts, svc.attempts)
		})
	}
}
