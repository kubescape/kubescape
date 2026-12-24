package core

import (
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes/fake"
)

// podTemplateTestWorkload is a core/v1 PodTemplate, which keeps its pod spec
// at template.spec rather than spec.template.spec.
func podTemplateTestWorkload(name string, podSpec map[string]any) *workloadinterface.Workload {
	return workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "PodTemplate",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "platform-tests",
		},
		"template": map[string]any{
			"metadata": map[string]any{"labels": map[string]any{"app": name}},
			"spec":     podSpec,
		},
	})
}

func TestCollectImageScanTargetsScansPodTemplateImages(t *testing.T) {
	template := podTemplateTestWorkload("worker", map[string]any{
		"initContainers": []any{map[string]any{"name": "setup", "image": "example/setup:1.0"}},
		"containers":     []any{map[string]any{"name": "app", "image": "example/app:2.0"}},
	})
	scanData := cautils.NewOPASessionObjMock()
	scanData.AllResources[template.GetID()] = template

	targets, _, errs := collectImageScanTargets(
		cautils.ScanTypeFramework, scanData, context.Background(), cautils.ContextFile, nil, "",
	)

	require.Empty(t, errs)
	assert.Equal(t, targetSet(
		ImageScanTarget{Image: "example/setup:1.0"},
		ImageScanTarget{Image: "example/app:2.0"},
	), collectedTargetSet(targets))
}

func TestCollectImageScanTargetsResolvesPodTemplatePullSecrets(t *testing.T) {
	const image = "reg-a.example.com/team/app:1"
	client := fake.NewClientset(newContainerTypesSecret("pull", containerTypesAuth("reg-a.example.com", "user-a")))
	template := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "PodTemplate",
		"metadata":   map[string]any{"name": "worker", "namespace": "default"},
		"template": map[string]any{"spec": map[string]any{
			"containers":       []any{map[string]any{"name": "app", "image": image}},
			"imagePullSecrets": []any{map[string]any{"name": "pull"}},
		}},
	})

	targets, creds, errs := collectContainerTypesTargets(t, false, cautils.ContextCluster,
		&k8sinterface.KubernetesApi{KubernetesClient: client}, template)

	assert.Empty(t, errs)
	assert.Equal(t, []ImageScanTarget{{Image: image}}, targets)
	assert.Equal(t, map[string][]imagescan.RegistryCredentials{
		image: {{Authority: "reg-a.example.com", Username: "user-a", Password: containerTypesPlaceholderPassword}},
	}, creds)
}

func TestCollectImageScanTargetsUsesPodTemplatePlatform(t *testing.T) {
	template := podTemplateTestWorkload("worker", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "example/app:2.0"}},
		"nodeSelector": map[string]any{
			stableOSLabel: "linux", stableArchLabel: "arm64",
		},
	})
	scanData := cautils.NewOPASessionObjMock()
	scanData.AllResources[template.GetID()] = template

	targets, _, errs := collectImageScanTargets(
		cautils.ScanTypeFramework, scanData, context.Background(), cautils.ContextFile, nil, "",
	)

	require.Empty(t, errs)
	assert.Equal(t, targetSet(
		ImageScanTarget{Image: "example/app:2.0", Platform: "linux/arm64"},
	), collectedTargetSet(targets))
	assert.Equal(t, []string{"linux/arm64"}, scanData.ImageScanPlatforms[template.GetID()],
		"the platform is recorded under the PodTemplate itself")
}
