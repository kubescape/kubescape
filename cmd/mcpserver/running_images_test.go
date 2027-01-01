package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	storagefake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var (
	imageDigestA = "sha256:" + strings.Repeat("a", 64)
	imageDigestB = "sha256:" + strings.Repeat("b", 64)
)

func imagePod(name, image, imageID string, phase corev1.PodPhase) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "prod", Labels: map[string]string{"app": "web", "job-name": "web-1"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: image}}},
		Status: corev1.PodStatus{
			Phase:             phase,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Image: image, ImageID: imageID}},
		},
	}
}

func imageDeployment(image string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: image}}}},
		},
	}
}

// get_configuration_drift must not suggest hardening from a profile that was
// recorded for another image than the workload runs.
func TestGetConfigurationDrift_ProfileImage(t *testing.T) {
	const tag = "docker.io/library/nginx:1.27"
	tests := []struct {
		name            string
		imageTag        string
		imageID         string
		live            string
		pods            []runtime.Object
		podsUnavailable bool
		wantError       []string
	}{
		{name: "same image", imageTag: tag, live: "nginx:1.27"},
		{name: "another image", imageTag: tag, live: "nginx:1.21", wantError: []string{tag, "nginx:1.21"}},
		{name: "no image recorded", live: "nginx:1.27", wantError: []string{"does not record the image"}},
		{name: "pinned to the recorded digest", imageTag: tag, imageID: "nginx@" + imageDigestA, live: "nginx@" + imageDigestA},
		{
			name: "running pod has the recorded digest", imageTag: tag, imageID: "nginx@" + imageDigestA, live: "nginx:1.27",
			pods: []runtime.Object{imagePod("new", "nginx:1.27", "nginx@"+imageDigestA, corev1.PodRunning)},
		},
		{
			name: "tag was pushed again", imageTag: tag, imageID: "nginx@" + imageDigestA, live: "nginx:1.27",
			pods:      []runtime.Object{imagePod("new", "nginx:1.27", "nginx@"+imageDigestB, corev1.PodRunning)},
			wantError: []string{tag, "nginx:1.27", imageDigestA, imageDigestB},
		},
		{
			name: "pods of an earlier template and finished pods do not count", imageTag: tag, imageID: "nginx@" + imageDigestA, live: "nginx:1.27",
			pods: []runtime.Object{
				imagePod("old", "nginx:1.21", "nginx@"+imageDigestB, corev1.PodRunning),
				imagePod("done", "nginx:1.27", "nginx@"+imageDigestB, corev1.PodSucceeded),
			},
		},
		{name: "pods cannot be listed", imageTag: tag, imageID: "nginx@" + imageDigestA, live: "nginx:1.27", podsUnavailable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := &storagev1beta1.ContainerProfile{
				ObjectMeta: metav1.ObjectMeta{Name: "web-app", Namespace: "prod", Labels: map[string]string{helpersv1.ContainerNameMetadataKey: "app"}},
				Spec:       storagev1beta1.ContainerProfileSpec{ImageTag: tt.imageTag, ImageID: tt.imageID},
			}
			client := fake.NewClientset(append([]runtime.Object{imageDeployment(tt.live)}, tt.pods...)...)
			if tt.podsUnavailable {
				client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("forbidden")
				})
			}
			ksServer := &KubescapeMcpserver{
				ksClient:  storagefake.NewClientset(profile).SpdxV1beta1(),
				k8sClient: &k8sinterface.KubernetesApi{KubernetesClient: client},
			}
			result, err := ksServer.CallTool(context.Background(), "get_configuration_drift", map[string]any{
				"namespace": "prod", "profile_name": "web-app", "workload_name": "web", "workload_kind": "Deployment",
			})
			require.NoError(t, err)
			text := toolResultText(t, result)
			if tt.wantError == nil {
				require.False(t, result.IsError, text)
				require.Contains(t, text, "readOnlyRootFilesystem")
				return
			}
			require.True(t, result.IsError, text)
			var toolErr ToolError
			require.NoError(t, json.Unmarshal([]byte(text), &toolErr))
			require.Equal(t, ErrCodeInvalidArgument, toolErr.Code)
			for _, want := range tt.wantError {
				require.Contains(t, toolErr.Message, want)
			}
		})
	}
}

func TestRunningImageIDs_Selectors(t *testing.T) {
	pod := imagePod("web-0", "nginx", "nginx@"+imageDigestA, corev1.PodRunning)
	cronJob := &batchv1.CronJob{Status: batchv1.CronJobStatus{Active: []corev1.ObjectReference{{Name: "web-1"}, {Name: "web-2"}}}}
	noSelector := imageDeployment("nginx")
	noSelector.Spec.Selector = &metav1.LabelSelector{}

	for name, tt := range map[string]struct {
		obj      any
		kind     string
		selector string // "" when no pods must be listed
		want     []string
	}{
		"Pod":                        {obj: pod, kind: "pod", want: []string{"nginx@" + imageDigestA}},
		"Deployment":                 {obj: imageDeployment("nginx"), kind: "Deployment", selector: "app=web", want: []string{"nginx@" + imageDigestA}},
		"CronJob":                    {obj: cronJob, kind: "CronJob", selector: "job-name in (web-1,web-2)", want: []string{"nginx@" + imageDigestA}},
		"CronJob with no active Job": {obj: &batchv1.CronJob{}, kind: "CronJob"},
		"empty selector":             {obj: noSelector, kind: "Deployment"},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(tt.obj)
			require.NoError(t, err)
			var obj map[string]any
			require.NoError(t, json.Unmarshal(raw, &obj))
			var listed string
			ids, err := runningImageIDs(obj, tt.kind, "", "nginx", func(selector string) ([]corev1.Pod, error) {
				listed = selector
				return []corev1.Pod{*pod}, nil
			})
			require.NoError(t, err)
			require.Equal(t, tt.selector, listed)
			require.Equal(t, tt.want, ids)
		})
	}
}

// explain_workload_risk decides the same way, also for a pinned image and a
// tag that was pushed again.
func TestExplainWorkloadRiskComparesDigests(t *testing.T) {
	reports := []*storagev1beta1.VulnerabilityManifest{workloadReport("prod", "web", "sha-1", false, "", wtffMatch("CVE-1", "Critical", "p", ""))}
	explain := func(live string, pods ...runtime.Object) explainProfileHardening {
		d := deploymentWithContainer("prod", "web")
		_ = unstructured.SetNestedSlice(d.Object, []any{map[string]any{"name": "app", "image": live}}, "spec", "template", "spec", "containers")
		_ = unstructured.SetNestedStringMap(d.Object, map[string]string{"app": "web"}, "spec", "selector", "matchLabels")
		p := containerProfile("prod", "web", helpersv1.Completed, helpersv1.Full)
		p.Spec.ImageID = "docker.io/library/nginx@" + imageDigestA
		out := callExplain(t, &explainFixture{reports: reports, profiles: []*storagev1beta1.ContainerProfile{p}}, append([]runtime.Object{d}, pods...), explainArgs("prod", "web", nil))
		require.Len(t, out.Hardening.Profiles, 1)
		return out.Hardening.Profiles[0]
	}
	pod := func(digest string) runtime.Object {
		raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(imagePod("web-0", "nginx", "nginx@"+digest, corev1.PodRunning))
		require.NoError(t, err)
		u := &unstructured.Unstructured{Object: raw}
		u.SetAPIVersion("v1")
		u.SetKind("Pod")
		return u
	}

	require.Len(t, explain("nginx@"+imageDigestA).Suggestions, 2)
	require.Contains(t, explain("nginx@"+imageDigestB).Note, "may have been learned from another image")
	require.Len(t, explain("nginx", pod(imageDigestA)).Suggestions, 2)
	moved := explain("nginx", pod(imageDigestB))
	require.Empty(t, moved.Suggestions)
	require.Contains(t, moved.Note, "the tag was pushed again")
}
