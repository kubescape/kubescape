package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"testing"

	stereoscopeimage "github.com/anchore/stereoscope/pkg/image"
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

// conflictingExplicitPassword differs from the password in auth, so a mix-up of
// the two logins is refused.
const conflictingExplicitPassword = containerTypesPlaceholderPassword + "-explicit"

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
// scan tries that login first, and the explicit one only after every other login
// has been refused.
func TestImageScanFallsBackToConflictingExplicitCredentials(t *testing.T) {
	const host = "registry.example.com"
	conflicting := conflictingAuthSecret(t, "conflicting", host, "encoded", "explicit", conflictingExplicitPassword)
	passwords := map[string]string{
		"encoded":        containerTypesPlaceholderPassword,
		"explicit":       conflictingExplicitPassword,
		"other-explicit": conflictingExplicitPassword,
		"cli-user":       containerTypesPlaceholderPassword,
	}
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
				conflictingAuthSecret(t, "team", host+"/team-a", "encoded", "explicit", conflictingExplicitPassword),
				dockerConfigSecret(t, "org", registryAuth{host, "org"}),
			},
			workload:     pod("team", "org"),
			registryUser: "explicit",
			wantAttempts: []string{"encoded", "org", "explicit"},
		},
		{
			name:         "an explicit login that another pull secret also holds is tried once",
			secrets:      []runtime.Object{conflictingAuthSecret(t, "conflicting", host, "encoded", "explicit", containerTypesPlaceholderPassword), dockerConfigSecret(t, "later", registryAuth{host, "explicit"})},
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
			secrets:      []runtime.Object{conflicting, conflictingAuthSecret(t, "other", "other.example.com", "other-encoded", "other-explicit", conflictingExplicitPassword)},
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
			name:         "the CLI login comes before a service account's explicit login",
			secrets:      []runtime.Object{conflicting},
			workload:     deploymentPullingImage("builder", pullSecretTestImage),
			cliAuthority: host,
			registryUser: "cli-user",
			wantAttempts: []string{"encoded", "cli-user"},
		},
		{
			name:         "the keychain comes before a service account's explicit login",
			secrets:      []runtime.Object{conflicting},
			workload:     deploymentPullingImage("builder", pullSecretTestImage),
			registryUser: "",
			wantAttempts: []string{"encoded", ""},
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

			svc := &acceptingImageScanService{username: tt.registryUser, password: passwords[tt.registryUser]}
			_, err := scanWithRegistryMapping(context.Background(), svc, jobs[0].Image, jobs[0].RegistryCredentials, nil, nil, nil, "")

			assert.Equal(t, tt.wantErr, err != nil)
			assert.Equal(t, tt.wantAttempts, svc.attempts)
		})
	}
}

// The explicit login is an extra attempt, so its failure must not change the
// result the scan has without it: neither keep a later login from being tried,
// nor report an image that lacks the platform as a failed pull.
func TestFailedExplicitCredentialsKeepScanResult(t *testing.T) {
	const (
		host        = "registry.example.com"
		mirrorImage = "mirror.example.com/team-a/app:1.0"
	)
	refused := errors.New("UNAUTHORIZED: authentication required")
	unreachable := &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	mismatch := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}
	mapping := map[string]string{host: "mirror.example.com"}
	serviceAccountWorkload := deploymentPullingImage("builder", pullSecretTestImage)
	podWorkload := podPullingImage("app", "default", pullSecretTestImage, "conflicting")

	tests := []struct {
		name     string
		workload workloadinterface.IMetadata
		cliCreds imagescan.RegistryCredentials
		mapping  map[string]string
		// svc maps "image user" to the error of that attempt. Others succeed.
		svc      refusingImageScanService
		wantSkip bool
	}{
		{
			name:     "the CLI login is tried when the explicit login cannot reach the registry and the mirror fails",
			workload: serviceAccountWorkload,
			cliCreds: imagescan.RegistryCredentials{Authority: host, Username: "cli-user", Password: containerTypesPlaceholderPassword},
			mapping:  mapping,
			svc: refusingImageScanService{
				pullSecretTestImage + " encoded":  refused,
				pullSecretTestImage + " explicit": unreachable,
				mirrorImage + " ":                 refused,
			},
		},
		{
			name:     "the keychain is tried when the explicit login cannot reach the registry and the mirror fails",
			workload: serviceAccountWorkload,
			mapping:  mapping,
			svc: refusingImageScanService{
				pullSecretTestImage + " encoded":  refused,
				pullSecretTestImage + " explicit": unreachable,
				mirrorImage + " ":                 refused,
			},
		},
		{
			name:     "a missing platform is still skipped when the explicit login is refused",
			workload: podWorkload,
			svc: refusingImageScanService{
				pullSecretTestImage + " encoded":  mismatch,
				pullSecretTestImage + " explicit": refused,
			},
			wantSkip: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8sAPI := &k8sinterface.KubernetesApi{KubernetesClient: fake.NewClientset(
				&corev1.ServiceAccount{
					ObjectMeta:       metav1.ObjectMeta{Name: "builder", Namespace: "default"},
					ImagePullSecrets: []corev1.LocalObjectReference{{Name: "conflicting"}},
				},
				conflictingAuthSecret(t, "conflicting", host, "encoded", "explicit", conflictingExplicitPassword),
			)}
			scanData := cautils.NewOPASessionObjMock()
			scanData.AllResources[tt.workload.GetID()] = tt.workload
			targets, credentials, containerErrors := collectImageScanTargets(
				cautils.ScanTypeCluster, scanData, context.Background(), cautils.ContextCluster, k8sAPI, "")
			require.Empty(t, containerErrors)
			jobs := buildWorkloadImageScanJobs(targets, credentials, tt.cliCreds, tt.mapping)
			require.Len(t, jobs, 1)
			jobs[0].Platform = "linux/arm64"
			jobs[0].SkipUnavailablePlatform = true

			results := NewImageScanOrchestrator(tt.svc, 1).ScanImages(context.Background(), jobs)

			require.Len(t, results, 1)
			assert.NoError(t, results[0].Error)
			assert.Equal(t, tt.wantSkip, results[0].SkipReason != nil, "skipped")
			assert.Equal(t, !tt.wantSkip, results[0].ScanData != nil, "scanned")
		})
	}
}
