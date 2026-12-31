package core

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	containerTypesRegularImage   = "alpine:3.20"
	containerTypesInitImage      = "busybox:1.36"
	containerTypesEphemeralImage = "ubuntu:24.04"

	// containerTypesPlaceholderPassword and containerTypesPlaceholderToken are
	// dummy values used only to tell credentials apart in tests; neither is a
	// real credential.
	containerTypesPlaceholderPassword = "placeholder-not-a-secret"
	containerTypesPlaceholderToken    = "placeholder-value"
)

type containerTypesPodSpec struct {
	name       string
	namespace  string
	pullSecret string
	regular    []string
	init       []string
	ephemeral  []string
}

func containerTypesList(prefix string, images []string) []interface{} {
	list := make([]interface{}, 0, len(images))
	for i, image := range images {
		list = append(list, map[string]interface{}{
			"name":  prefix + string(rune('a'+i)),
			"image": image,
		})
	}
	return list
}

func newContainerTypesPod(p containerTypesPodSpec) *workloadinterface.Workload {
	if p.namespace == "" {
		p.namespace = "default"
	}
	spec := map[string]interface{}{}
	if len(p.regular) > 0 {
		spec["containers"] = containerTypesList("c", p.regular)
	}
	if len(p.init) > 0 {
		spec["initContainers"] = containerTypesList("i", p.init)
	}
	if len(p.ephemeral) > 0 {
		spec["ephemeralContainers"] = containerTypesList("e", p.ephemeral)
	}
	if p.pullSecret != "" {
		spec["imagePullSecrets"] = []interface{}{map[string]interface{}{"name": p.pullSecret}}
	}
	return workloadinterface.NewWorkloadObj(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]interface{}{
			"name":      p.name,
			"namespace": p.namespace,
		},
		"spec": spec,
	})
}

func containerTypesAuth(registry, user string) string {
	return `"` + registry + `":{"username":"` + user + `","password":"` + containerTypesPlaceholderPassword + `"}`
}

func newContainerTypesSecret(name, auths string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Type:       corev1.SecretTypeDockerConfigJson,
		Data:       map[string][]byte{corev1.DockerConfigJsonKey: []byte(`{"auths":{` + auths + `}}`)},
	}
}

// collectContainerTypesTargets runs collectImageScanTargets over the given pods
// through either the single-workload path or the all-resources path.
func collectContainerTypesTargets(t *testing.T, singleWorkload bool, scanningContext cautils.ScanningContext, k8sAPI *k8sinterface.KubernetesApi, pods ...*workloadinterface.Workload) ([]ImageScanTarget, map[string][]imagescan.RegistryCredentials, []error) {
	t.Helper()
	scanData := cautils.NewOPASessionObjMock()
	scanType := cautils.ScanTypeCluster
	if singleWorkload {
		require.Len(t, pods, 1, "the single-workload path scans exactly one resource")
		scanType = cautils.ScanTypeWorkload
		scanData.SingleResourceScan = pods[0]
	} else {
		for _, pod := range pods {
			scanData.AllResources[pod.GetID()] = pod
		}
	}
	targets, creds, errs := collectImageScanTargets(scanType, scanData, context.Background(), scanningContext, k8sAPI, "")
	return targets.ToSlice(), creds, errs
}

func TestCollectImageScanTargetsIncludesAllContainerTypes(t *testing.T) {
	for _, singleWorkload := range []bool{true, false} {
		name := "all resources"
		if singleWorkload {
			name = "single workload"
		}
		t.Run(name, func(t *testing.T) {
			pod := newContainerTypesPod(containerTypesPodSpec{
				name:      "all-container-types",
				regular:   []string{containerTypesRegularImage},
				init:      []string{containerTypesInitImage},
				ephemeral: []string{containerTypesEphemeralImage},
			})

			targets, creds, errs := collectContainerTypesTargets(t, singleWorkload, cautils.ContextFile, nil, pod)

			assert.Empty(t, errs)
			assert.Empty(t, creds)
			assert.ElementsMatch(t, []ImageScanTarget{
				{Image: containerTypesRegularImage},
				{Image: containerTypesInitImage},
				{Image: containerTypesEphemeralImage},
			}, targets)
		})
	}
}

func TestCollectImageScanTargetsDeduplicatesImagesAcrossContainerTypes(t *testing.T) {
	tests := []struct {
		name string
		pods []*workloadinterface.Workload
		want []ImageScanTarget
	}{
		{
			name: "regular and init container share an image",
			pods: []*workloadinterface.Workload{newContainerTypesPod(containerTypesPodSpec{
				name:    "shared",
				regular: []string{containerTypesRegularImage},
				init:    []string{containerTypesRegularImage},
			})},
			want: []ImageScanTarget{{Image: containerTypesRegularImage}},
		},
		{
			name: "multiple containers of one workload share an image",
			pods: []*workloadinterface.Workload{newContainerTypesPod(containerTypesPodSpec{
				name:      "repeated",
				regular:   []string{containerTypesRegularImage, containerTypesRegularImage},
				init:      []string{containerTypesInitImage, containerTypesInitImage},
				ephemeral: []string{containerTypesEphemeralImage, containerTypesEphemeralImage},
			})},
			want: []ImageScanTarget{
				{Image: containerTypesRegularImage},
				{Image: containerTypesInitImage},
				{Image: containerTypesEphemeralImage},
			},
		},
		{
			name: "two workloads share images across container types",
			pods: []*workloadinterface.Workload{
				newContainerTypesPod(containerTypesPodSpec{
					name:    "first",
					regular: []string{containerTypesRegularImage},
					init:    []string{containerTypesInitImage},
				}),
				newContainerTypesPod(containerTypesPodSpec{
					name:      "second",
					regular:   []string{containerTypesInitImage},
					init:      []string{containerTypesRegularImage},
					ephemeral: []string{containerTypesEphemeralImage},
				}),
			},
			want: []ImageScanTarget{
				{Image: containerTypesRegularImage},
				{Image: containerTypesInitImage},
				{Image: containerTypesEphemeralImage},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			targets, _, errs := collectContainerTypesTargets(t, false, cautils.ContextFile, nil, tt.pods...)

			assert.Empty(t, errs)
			assert.ElementsMatch(t, tt.want, targets)
		})
	}
}

func TestCollectImageScanTargetsResolvesPullSecretsForEveryContainerType(t *testing.T) {
	const (
		regularImage   = "reg-a.example.com/team/app:1"
		initImage      = "reg-b.example.com/team/init:1"
		ephemeralImage = "reg-c.example.com/team/debug:1"
		unmatchedImage = "reg-d.example.com/team/other:1"
	)
	credsFor := func(authority, user string) imagescan.RegistryCredentials {
		return imagescan.RegistryCredentials{Authority: authority, Username: user, Password: containerTypesPlaceholderPassword}
	}

	t.Run("single workload", func(t *testing.T) {
		client := fake.NewClientset(newContainerTypesSecret("pull",
			containerTypesAuth("reg-a.example.com", "user-a")+","+
				containerTypesAuth("reg-b.example.com", "user-b")+","+
				containerTypesAuth("reg-c.example.com", "user-c")))
		pod := newContainerTypesPod(containerTypesPodSpec{
			name:       "app",
			pullSecret: "pull",
			regular:    []string{regularImage},
			init:       []string{initImage},
			ephemeral:  []string{ephemeralImage, unmatchedImage},
		})

		targets, creds, errs := collectContainerTypesTargets(t, true, cautils.ContextCluster,
			&k8sinterface.KubernetesApi{KubernetesClient: client}, pod)

		assert.Empty(t, errs)
		assert.ElementsMatch(t, []ImageScanTarget{
			{Image: regularImage}, {Image: initImage}, {Image: ephemeralImage}, {Image: unmatchedImage},
		}, targets)
		// Each image receives the credential of its own registry, whichever
		// container type references it; an image with no matching entry gets none.
		assert.Equal(t, map[string][]imagescan.RegistryCredentials{
			regularImage:   {credsFor("reg-a.example.com", "user-a")},
			initImage:      {credsFor("reg-b.example.com", "user-b")},
			ephemeralImage: {credsFor("reg-c.example.com", "user-c")},
		}, creds)
	})

	t.Run("all resources merges credentials per image", func(t *testing.T) {
		client := fake.NewClientset(
			newContainerTypesSecret("pull-one", containerTypesAuth("reg-a.example.com", "user-a1")),
			newContainerTypesSecret("pull-two", containerTypesAuth("reg-a.example.com", "user-a2")),
			newContainerTypesSecret("pull-dup", containerTypesAuth("reg-a.example.com", "user-a1")),
		)
		// All three workloads reference regularImage, each through a different
		// container type and a different pull secret.
		one := newContainerTypesPod(containerTypesPodSpec{name: "one", pullSecret: "pull-one", regular: []string{regularImage}})
		two := newContainerTypesPod(containerTypesPodSpec{name: "two", pullSecret: "pull-two", init: []string{regularImage}})
		dup := newContainerTypesPod(containerTypesPodSpec{name: "dup", pullSecret: "pull-dup", ephemeral: []string{regularImage}})

		targets, creds, errs := collectContainerTypesTargets(t, false, cautils.ContextCluster,
			&k8sinterface.KubernetesApi{KubernetesClient: client}, one, two, dup)

		assert.Empty(t, errs)
		assert.Equal(t, []ImageScanTarget{{Image: regularImage}}, targets)
		// Distinct credentials are all kept; an identical credential coming from
		// a second workload is not repeated.
		require.Len(t, creds, 1)
		assert.ElementsMatch(t, []imagescan.RegistryCredentials{
			credsFor("reg-a.example.com", "user-a1"),
			credsFor("reg-a.example.com", "user-a2"),
		}, creds[regularImage])
	})

	t.Run("workload without pull secrets resolves nothing", func(t *testing.T) {
		client := fake.NewClientset(newContainerTypesSecret("pull", containerTypesAuth("reg-a.example.com", "user-a")))
		pod := newContainerTypesPod(containerTypesPodSpec{
			name:      "no-secrets",
			regular:   []string{regularImage},
			init:      []string{initImage},
			ephemeral: []string{ephemeralImage},
		})

		_, creds, errs := collectContainerTypesTargets(t, false, cautils.ContextCluster,
			&k8sinterface.KubernetesApi{KubernetesClient: client}, pod)

		assert.Empty(t, errs)
		assert.Empty(t, creds)
		assert.Empty(t, client.Actions())
	})
}

func TestCollectImageScanTargetsDoesNotReadSecretsOutsideClusterContext(t *testing.T) {
	const image = "reg-a.example.com/team/app:1"
	contexts := map[string]cautils.ScanningContext{
		"file":       cautils.ContextFile,
		"directory":  cautils.ContextDir,
		"git local":  cautils.ContextGitLocal,
		"git remote": cautils.ContextGitRemote,
	}

	for contextName, scanningContext := range contexts {
		for _, singleWorkload := range []bool{true, false} {
			name := contextName + "/all resources"
			if singleWorkload {
				name = contextName + "/single workload"
			}
			t.Run(name, func(t *testing.T) {
				client := fake.NewClientset(newContainerTypesSecret("pull", containerTypesAuth("reg-a.example.com", "user-a")))
				pod := newContainerTypesPod(containerTypesPodSpec{
					name:       "app",
					pullSecret: "pull",
					regular:    []string{image},
					init:       []string{"reg-a.example.com/team/init:1"},
					ephemeral:  []string{"reg-a.example.com/team/debug:1"},
				})

				targets, creds, errs := collectContainerTypesTargets(t, singleWorkload, scanningContext,
					&k8sinterface.KubernetesApi{KubernetesClient: client}, pod)

				assert.Empty(t, errs)
				assert.Len(t, targets, 3)
				assert.Empty(t, creds)
				assert.Empty(t, client.Actions(), "offline image scans must not read imagePullSecrets from the current cluster")
			})
		}
	}
}

func TestBuildWorkloadImageScanJobsCoversAllContainerTypes(t *testing.T) {
	registryMapping := map[string]string{"docker.io": "mirror.example.com"}
	pod := newContainerTypesPod(containerTypesPodSpec{
		name:      "all-container-types",
		regular:   []string{containerTypesRegularImage},
		init:      []string{containerTypesInitImage},
		ephemeral: []string{containerTypesEphemeralImage},
	})
	scanData := cautils.NewOPASessionObjMock()
	scanData.AllResources[pod.GetID()] = pod
	targets, creds, errs := collectImageScanTargets(cautils.ScanTypeCluster, scanData, context.Background(), cautils.ContextFile, nil, "")
	require.Empty(t, errs)

	jobs := buildWorkloadImageScanJobs(targets, creds, imagescan.RegistryCredentials{}, registryMapping)

	// One job per image, ordered by image reference.
	assert.Equal(t, []ImageScanJob{
		{Image: containerTypesRegularImage, LiteralImageRef: true, RegistryCredentials: []imagescan.RegistryCredentials{}, RegistryMapping: registryMapping},
		{Image: containerTypesInitImage, LiteralImageRef: true, RegistryCredentials: []imagescan.RegistryCredentials{}, RegistryMapping: registryMapping},
		{Image: containerTypesEphemeralImage, LiteralImageRef: true, RegistryCredentials: []imagescan.RegistryCredentials{}, RegistryMapping: registryMapping},
	}, jobs)
}

func TestBuildWorkloadImageScanJobsCredentialSelection(t *testing.T) {
	const (
		resolvedImage   = "reg-a.example.com/team/app:1"
		unresolvedImage = "reg-b.example.com/team/init:1"
	)
	workloadCreds := func(user string) imagescan.RegistryCredentials {
		return imagescan.RegistryCredentials{Authority: "reg-a.example.com", Username: user, Password: containerTypesPlaceholderPassword}
	}
	cliCreds := imagescan.RegistryCredentials{Authority: "cli.example.com", Username: "cli", Password: containerTypesPlaceholderPassword}
	targets := mapset.NewSet(ImageScanTarget{Image: resolvedImage}, ImageScanTarget{Image: unresolvedImage})
	imageToCreds := map[string][]imagescan.RegistryCredentials{
		// collectImageScanTargets orders them the way the kubelet tries them;
		// jobs must keep that order rather than re-sort it.
		resolvedImage: {workloadCreds("user-b"), workloadCreds("user-a")},
	}

	jobs := buildWorkloadImageScanJobs(targets, imageToCreds, cliCreds, nil)

	require.Len(t, jobs, 2)
	assert.Equal(t, resolvedImage, jobs[0].Image)
	assert.Equal(t, []imagescan.RegistryCredentials{workloadCreds("user-b"), workloadCreds("user-a")}, jobs[0].RegistryCredentials,
		"workload credentials win over the CLI credentials and keep the order they were resolved in")
	assert.Equal(t, unresolvedImage, jobs[1].Image)
	assert.Equal(t, []imagescan.RegistryCredentials{cliCreds}, jobs[1].RegistryCredentials,
		"the CLI credentials are the fallback when no workload credential resolved")

	t.Run("no credentials anywhere", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, nil, imagescan.RegistryCredentials{}, nil)

		require.Len(t, jobs, 2)
		assert.Empty(t, jobs[0].RegistryCredentials)
		assert.Empty(t, jobs[1].RegistryCredentials)
	})

	for name, creds := range map[string]imagescan.RegistryCredentials{
		"token only":    {Token: "tok"},
		"username only": {Username: "cli"},
		"password only": {Password: containerTypesPlaceholderPassword},
	} {
		t.Run("CLI fallback with "+name, func(t *testing.T) {
			jobs := buildWorkloadImageScanJobs(targets, nil, creds, nil)

			require.Len(t, jobs, 2)
			assert.Equal(t, []imagescan.RegistryCredentials{creds}, jobs[0].RegistryCredentials)
			assert.Equal(t, []imagescan.RegistryCredentials{creds}, jobs[1].RegistryCredentials)
		})
	}

	t.Run("an authority alone is not a credential", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, nil, imagescan.RegistryCredentials{Authority: "cli.example.com"}, nil)

		require.Len(t, jobs, 2)
		assert.Empty(t, jobs[0].RegistryCredentials)
	})
}

func TestBuildWorkloadImageScanJobsOrdersAndKeepsPlatformVariants(t *testing.T) {
	targets := mapset.NewSet(
		ImageScanTarget{Image: containerTypesInitImage, Platform: "linux/arm64", SkipUnavailable: true},
		ImageScanTarget{Image: containerTypesInitImage, Platform: "linux/amd64", SkipUnavailable: true},
		ImageScanTarget{Image: containerTypesEphemeralImage},
		ImageScanTarget{Image: containerTypesRegularImage},
	)

	jobs := buildWorkloadImageScanJobs(targets, nil, imagescan.RegistryCredentials{}, nil)

	type key struct {
		image, platform string
		skip            bool
	}
	got := make([]key, 0, len(jobs))
	for _, job := range jobs {
		got = append(got, key{job.Image, job.Platform, job.SkipUnavailablePlatform})
	}
	assert.Equal(t, []key{
		{containerTypesRegularImage, "", false},
		{containerTypesInitImage, "linux/amd64", true},
		{containerTypesInitImage, "linux/arm64", true},
		{containerTypesEphemeralImage, "", false},
	}, got)
}

func TestCollectImageScanTargets_NilSingleResourceScanDoesNotPanic(t *testing.T) {
	scanData := &cautils.OPASessionObj{}
	scanData.SingleResourceScan = nil

	targets, creds, errs := collectImageScanTargets(cautils.ScanTypeWorkload, scanData, context.Background(), cautils.ContextFile, nil, "")
	assert.Empty(t, targets.ToSlice())
	assert.Empty(t, creds)
	assert.Empty(t, errs)
}

func TestCollectImageScanTargets_NilScanDataDoesNotPanic(t *testing.T) {
	targets, creds, errs := collectImageScanTargets(cautils.ScanTypeWorkload, nil, context.Background(), cautils.ContextFile, nil, "")
	assert.Empty(t, targets.ToSlice())
	assert.Empty(t, creds)
	assert.Empty(t, errs)
}

func TestBuildWorkloadImageScanJobsRegistryMappingCredentials(t *testing.T) {
	const mappedTarget = "internal.registry.svc:5000/team/app:1"
	origCreds := imagescan.RegistryCredentials{
		Authority: "internal.registry.svc:5000",
		Username:  "orig-user",
		Password:  containerTypesPlaceholderPassword,
	}
	mirrorPullSecretCreds := imagescan.RegistryCredentials{
		Authority: "mirror.example.com",
		Username:  "secret-mirror-user",
		Password:  containerTypesPlaceholderPassword,
	}
	cliMirrorCreds := imagescan.RegistryCredentials{
		Authority: "mirror.example.com",
		Token:     containerTypesPlaceholderToken,
	}
	cliOrigCreds := imagescan.RegistryCredentials{
		Authority: "internal.registry.svc:5000",
		Token:     containerTypesPlaceholderToken,
	}
	mapping := map[string]string{"internal.registry.svc:5000": "mirror.example.com"}
	targets := mapset.NewSet(ImageScanTarget{Image: mappedTarget})

	t.Run("CLI credentials targeting mapped host are kept alongside original pull secret", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds},
		}, cliMirrorCreds, mapping)

		require.Len(t, jobs, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{origCreds, cliMirrorCreds}, jobs[0].RegistryCredentials)
	})

	t.Run("CLI credentials targeting original host are kept alongside mirror-only pull secret", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {mirrorPullSecretCreds},
		}, cliOrigCreds, mapping)

		require.Len(t, jobs, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{mirrorPullSecretCreds, cliOrigCreds}, jobs[0].RegistryCredentials)
	})

	t.Run("workload pull secret for mapped host still takes precedence over CLI credentials", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds, mirrorPullSecretCreds},
		}, cliMirrorCreds, mapping)

		require.Len(t, jobs, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{origCreds, mirrorPullSecretCreds}, jobs[0].RegistryCredentials)
	})

	t.Run("workload pull secret for original host takes precedence over original CLI credentials", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds, mirrorPullSecretCreds},
		}, cliOrigCreds, mapping)

		require.Len(t, jobs, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{origCreds, mirrorPullSecretCreds}, jobs[0].RegistryCredentials)
	})

	t.Run("mirror-only pull secret takes precedence over CLI credentials for mirror host", func(t *testing.T) {
		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {mirrorPullSecretCreds},
		}, cliMirrorCreds, mapping)

		require.Len(t, jobs, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{mirrorPullSecretCreds}, jobs[0].RegistryCredentials)
	})

	t.Run("CLI credentials targeting unrelated host are not appended when original or mirror secret exists", func(t *testing.T) {
		unrelatedCLICreds := imagescan.RegistryCredentials{
			Authority: "other.example.com",
			Token:     containerTypesPlaceholderToken,
		}
		jobsOrig := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds},
		}, unrelatedCLICreds, mapping)
		require.Len(t, jobsOrig, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{origCreds}, jobsOrig[0].RegistryCredentials)

		jobsMirror := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {mirrorPullSecretCreds},
		}, unrelatedCLICreds, mapping)
		require.Len(t, jobsMirror, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{mirrorPullSecretCreds}, jobsMirror[0].RegistryCredentials)
	})

	t.Run("unscoped CLI credentials append when no workload secret covers mapped host", func(t *testing.T) {
		unscopedCLI := imagescan.RegistryCredentials{
			Username: "cli-user",
			Password: containerTypesPlaceholderPassword,
		}
		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds},
		}, unscopedCLI, mapping)

		require.Len(t, jobs, 1)
		const mirror = "mirror.example.com/team/app:1"
		unscopedCLI.TargetImage = mirror
		assert.Equal(t, []imagescan.RegistryCredentials{origCreds, unscopedCLI}, jobs[0].RegistryCredentials)
		assert.Equal(t, []string{"orig-user"}, registryUsers(credentialsForImage(mappedTarget, jobs[0].RegistryCredentials)))
		assert.Equal(t, []string{"cli-user"}, registryUsers(credentialsForImage(mirror, jobs[0].RegistryCredentials)))
	})

	t.Run("Docker Hub authority aliases are recognized on mapped hosts", func(t *testing.T) {
		dockerMapping := map[string]string{"internal.registry.svc:5000": "docker.io"}
		cliIndexDocker := imagescan.RegistryCredentials{
			Authority: "index.docker.io",
			Token:     containerTypesPlaceholderToken,
		}

		jobs := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds},
		}, cliIndexDocker, dockerMapping)
		require.Len(t, jobs, 1)
		assert.Equal(t, []imagescan.RegistryCredentials{origCreds, cliIndexDocker}, jobs[0].RegistryCredentials)

		jobsWithDockerSecret := buildWorkloadImageScanJobs(targets, map[string][]imagescan.RegistryCredentials{
			mappedTarget: {origCreds, {Authority: "docker.io", Username: "hub-secret", Password: containerTypesPlaceholderPassword}},
		}, cliIndexDocker, dockerMapping)
		require.Len(t, jobsWithDockerSecret, 1)
		assert.Len(t, jobsWithDockerSecret[0].RegistryCredentials, 2)
	})
}

func TestWorkloadRegistryMappingAndSecrets_SelectorNamedImages(t *testing.T) {
	const mirrorHost = "mirror.example.com"
	mapping := map[string]string{"docker.io": mirrorHost}

	pod := newContainerTypesPod(containerTypesPodSpec{
		name:       "ci-runner",
		pullSecret: "mirror-pull",
		regular:    []string{"registry:2", "docker:27-dind", "dir:1.0"},
	})
	secret := newContainerTypesSecret("mirror-pull",
		containerTypesAuth(mirrorHost+"/library/registry", "registry-secret-user")+","+
			containerTypesAuth(mirrorHost+"/library/docker", "docker-secret-user"),
	)
	k8sAPI := &k8sinterface.KubernetesApi{KubernetesClient: fake.NewClientset(secret)}
	scanData := cautils.NewOPASessionObjMock()
	scanData.AllResources[pod.GetID()] = pod

	targets, imageToCreds, errs := collectImageScanTargetsWithMapping(
		cautils.ScanTypeCluster, scanData, context.Background(), cautils.ContextCluster, k8sAPI, "", mapping,
	)
	require.Empty(t, errs)
	assert.Equal(t, []imagescan.RegistryCredentials{{
		Authority:      mirrorHost,
		RepositoryPath: "/library/registry",
		Username:       "registry-secret-user",
		Password:       containerTypesPlaceholderPassword,
	}}, imageToCreds["registry:2"])
	assert.Equal(t, []imagescan.RegistryCredentials{{
		Authority:      mirrorHost,
		RepositoryPath: "/library/docker",
		Username:       "docker-secret-user",
		Password:       containerTypesPlaceholderPassword,
	}}, imageToCreds["docker:27-dind"])

	cliMirrorCreds := imagescan.RegistryCredentials{
		Authority: mirrorHost,
		Username:  "cli-dir-user",
		Password:  containerTypesPlaceholderPassword,
	}
	jobs := buildWorkloadImageScanJobs(targets, imageToCreds, cliMirrorCreds, mapping)
	require.Len(t, jobs, 3)

	dnsErr := &net.DNSError{Err: "no such host", Name: "docker.io"}
	svc := &workloadSelectorMirrorScanService{
		resolutionErr: map[string]error{
			"registry:2":     dnsErr,
			"docker:27-dind": dnsErr,
			"dir:1.0":        dnsErr,
		},
		expectedCreds: map[string]string{
			mirrorHost + "/library/registry:2":     "registry-secret-user",
			mirrorHost + "/library/docker:27-dind": "docker-secret-user",
			mirrorHost + "/library/dir:1.0":        "cli-dir-user",
		},
	}

	orchestrator := NewImageScanOrchestrator(svc, 1)
	results := orchestrator.ScanImages(context.Background(), jobs)
	require.Len(t, results, 3)
	for _, res := range results {
		require.NoError(t, res.Error, "workload image %q should fall back cleanly to mirror", res.Image)
		require.NotNil(t, res.ScanData)
		assert.Equal(t, res.Image, res.ScanData.RequestedImage)
		assert.Contains(t, res.ScanData.Image, mirrorHost+"/library/")
	}
}

type workloadSelectorMirrorScanService struct {
	resolutionErr map[string]error
	expectedCreds map[string]string
}

func (s *workloadSelectorMirrorScanService) Scan(_ context.Context, img string, creds imagescan.RegistryCredentials, _, _ []string) (*cautils.ImageScanData, error) {
	if err, ok := s.resolutionErr[img]; ok {
		return nil, err
	}
	wantUser, ok := s.expectedCreds[img]
	if !ok {
		return nil, assert.AnError
	}
	if creds.Authority != "mirror.example.com" || creds.Username != wantUser {
		return nil, assert.AnError
	}
	return &cautils.ImageScanData{Image: img}, nil
}

type stubCoreVulnProvider struct{}

func (stubCoreVulnProvider) PackageSearchNames(grypepkg.Package) []string { return nil }
func (stubCoreVulnProvider) FindVulnerabilities(...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	return nil, nil
}
func (stubCoreVulnProvider) VulnerabilityMetadata(vulnerability.Reference) (*vulnerability.Metadata, error) {
	return nil, nil
}
func (stubCoreVulnProvider) Close() error { return nil }

type recordingLiteralOptionsScanService struct {
	recorded []imagescan.ScanOptions
}

func (s *recordingLiteralOptionsScanService) Scan(context.Context, string, imagescan.RegistryCredentials, []string, []string) (*cautils.ImageScanData, error) {
	return nil, assert.AnError
}

func (s *recordingLiteralOptionsScanService) ScanWithOptions(_ context.Context, img string, _ imagescan.RegistryCredentials, _, _ []string, options imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	s.recorded = append(s.recorded, options)
	return &cautils.ImageScanData{Image: img}, nil
}

func TestWorkloadLiteralImageRefThroughRealScanner(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())

	t.Run("ImageScanOrchestrator propagates LiteralImageRef=true to ScanWithOptions even without Platform", func(t *testing.T) {
		for _, img := range []string{"sbom:1.0", "dir:1.0"} {
			targets := mapset.NewSet(ImageScanTarget{Image: img})
			jobs := buildWorkloadImageScanJobs(targets, nil, imagescan.RegistryCredentials{}, nil)
			require.Len(t, jobs, 1)
			assert.True(t, jobs[0].LiteralImageRef)

			recSvc := &recordingLiteralOptionsScanService{}
			orchestrator := NewImageScanOrchestrator(recSvc, 1)
			results := orchestrator.ScanImages(context.Background(), jobs)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			require.Equal(t, []imagescan.ScanOptions{{Platform: "", LiteralImageRef: true}}, recSvc.recorded)
		}
	})

	// Test the core/core -> imagescan.Service -> Grype boundary directly with a real
	// *imagescan.Service for both missing and existing local SBOM files.
	realSvc := imagescan.NewScanServiceWithVulnerabilityProvider(stubCoreVulnProvider{}, true)
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("missing local file reaches Grype when selectors enabled but bypasses Grype when LiteralImageRef=true", func(t *testing.T) {
		tmpDir := t.TempDir()
		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(tmpDir))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		_, cliErr := scanTargetForPlatform(cancelledCtx, realSvc, "sbom:1.0", imagescan.RegistryCredentials{}, nil, nil, "", true)
		require.Error(t, cliErr)
		assert.ErrorIs(t, cliErr, os.ErrNotExist, "CLI selector mode should reach Grype syftSBOMProvider and fail opening missing 1.0")

		_, workloadErr := scanTargetForPlatform(cancelledCtx, realSvc, "sbom:1.0", imagescan.RegistryCredentials{}, nil, nil, "", false)
		require.Error(t, workloadErr)
		assert.ErrorIs(t, workloadErr, context.Canceled, "workload literal mode must bypass Grype syftSBOMProvider and hit registry provider")
		assert.NotErrorIs(t, workloadErr, os.ErrNotExist)
	})

	t.Run("existing local SBOM file is read when selectors enabled but never read when LiteralImageRef=true", func(t *testing.T) {
		tmpDir := t.TempDir()
		sbomFile := filepath.Join(tmpDir, "1.0")
		localSBOM := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "type": "library",
      "name": "local-sbom-package",
      "version": "9.9.9",
      "purl": "pkg:golang/example.com/local-sbom-package@9.9.9"
    }
  ]
}`
		require.NoError(t, os.WriteFile(sbomFile, []byte(localSBOM), 0o600))
		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(tmpDir))
		// Registered after t.TempDir() so LIFO cleanup restores WD and collects any
		// unclosed *os.File opened by Grype's syftSBOMProvider before TempDir RemoveAll (Windows).
		t.Cleanup(func() {
			_ = os.Chdir(origWD)
			for i := 0; i < 10; i++ {
				runtime.GC()
				if err := os.Remove(sbomFile); err == nil || errors.Is(err, os.ErrNotExist) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		})

		func() {
			cliData, cliErr := scanTargetForPlatform(cancelledCtx, realSvc, "sbom:1.0", imagescan.RegistryCredentials{}, nil, nil, "", true)
			require.NoError(t, cliErr)
			require.NotNil(t, cliData)
			require.Len(t, cliData.Packages, 1)
			assert.Equal(t, "local-sbom-package", cliData.Packages[0].Name)
		}()
		runtime.GC()

		workloadData, workloadErr := scanTargetForPlatform(cancelledCtx, realSvc, "sbom:1.0", imagescan.RegistryCredentials{}, nil, nil, "", false)
		assert.Nil(t, workloadData)
		require.ErrorIs(t, workloadErr, context.Canceled, "workload literal mode must ignore existing local file 1.0 and hit registry provider")
	})

	t.Run("imageHasImmutableDigestWithSelectorMode treats selector-named digest refs literally when false", func(t *testing.T) {
		const digest = "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		for _, img := range []string{"dir:1.0" + digest, "sbom:1.0" + digest} {
			assert.False(t, imageHasImmutableDigestWithSelectorMode(context.Background(), img, true))
			assert.True(t, imageHasImmutableDigestWithSelectorMode(context.Background(), img, false))
		}
		assert.True(t, imageHasImmutableDigestWithSelectorMode(context.Background(), "registry:2"+digest, false))
	})
}
