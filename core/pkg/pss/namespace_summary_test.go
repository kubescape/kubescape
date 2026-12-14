package pss

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func summaryPod(name, namespace string, spec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       spec,
	}}
}

func restrictedPodSpec() map[string]any {
	return map[string]any{
		"securityContext": map[string]any{
			"runAsNonRoot":   true,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"containers": []any{map[string]any{
			"name":  "app",
			"image": "app:v1",
			"securityContext": map[string]any{
				"allowPrivilegeEscalation": false,
				"capabilities":             map[string]any{"drop": []any{"ALL"}},
			},
		}},
	}
}

func TestAggregateNamespaceSummaries(t *testing.T) {
	workloads := []unstructured.Unstructured{
		summaryPod("web", "team-b", map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx"}}}),
		summaryPod("api", "team-a", restrictedPodSpec()),
		summaryPod("node-agent", "team-b", map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "agent", "image": "agent"}}}),
		summaryPod("broken", "team-c", nil),
		summaryPod("worker", "team-a", restrictedPodSpec()),
	}
	workloads[3].Object["spec"] = "not-a-map"

	res := Aggregate("", workloads, Restricted)

	require.Len(t, res.Namespaces, 3)
	assert.Equal(t, NamespaceSummary{Namespace: "team-a", TotalWorkloads: 2, PassingWorkloads: 2, EffectiveLevel: Restricted}, res.Namespaces[0])
	assert.Equal(t, NamespaceSummary{Namespace: "team-b", TotalWorkloads: 2, FailingWorkloads: 2, EffectiveLevel: Privileged}, res.Namespaces[1])
	assert.Equal(t, NamespaceSummary{Namespace: "team-c", TotalWorkloads: 1, UnevaluatedWorkloads: 1, EffectiveLevel: Restricted}, res.Namespaces[2])

	assert.True(t, res.Namespaces[0].ReadyForTarget())
	assert.False(t, res.Namespaces[1].ReadyForTarget())
	assert.False(t, res.Namespaces[2].ReadyForTarget())
	assert.Equal(t, Privileged, res.CurrentEffectiveLevel)
}

func TestAggregateNamespaceSummariesUseScanNamespaceFallback(t *testing.T) {
	res := Aggregate("prod", []unstructured.Unstructured{summaryPod("api", "", restrictedPodSpec())}, Baseline)

	require.Len(t, res.Namespaces, 1)
	assert.Equal(t, "prod", res.Namespaces[0].Namespace)
	assert.Equal(t, 1, res.Namespaces[0].PassingWorkloads)
}

func TestAggregateNamespaceSummariesEmpty(t *testing.T) {
	res := Aggregate("prod", nil, Baseline)
	assert.Empty(t, res.Namespaces)
	assert.NotNil(t, res.Namespaces)
}

func TestApplyEnforceLevels(t *testing.T) {
	res := NamespaceResult{Namespaces: []NamespaceSummary{{Namespace: "a"}, {Namespace: "b"}, {Namespace: "c"}}}

	res.ApplyEnforceLevels(map[string]Level{"a": Baseline, "c": Restricted, "unknown": Privileged})

	require.NotNil(t, res.Namespaces[0].EnforceLevel)
	assert.Equal(t, Baseline, *res.Namespaces[0].EnforceLevel)
	assert.Nil(t, res.Namespaces[1].EnforceLevel)
	require.NotNil(t, res.Namespaces[2].EnforceLevel)
	assert.Equal(t, Restricted, *res.Namespaces[2].EnforceLevel)
}

func namespaceObject(name string, labels map[string]any) *unstructured.Unstructured {
	metadata := map[string]any{"name": name}
	if labels != nil {
		metadata["labels"] = labels
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata":   metadata,
	}}
}

func TestFetchNamespaceEnforceLevels(t *testing.T) {
	const label = "pod-security.kubernetes.io/enforce"
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{namespaceTarget.GVR: "NamespaceList"},
		namespaceObject("privileged", map[string]any{label: "privileged"}),
		namespaceObject("baseline", map[string]any{label: "baseline"}),
		namespaceObject("restricted", map[string]any{label: "restricted"}),
		namespaceObject("invalid", map[string]any{label: "Baseline"}),
		namespaceObject("warn-only", map[string]any{"pod-security.kubernetes.io/warn": "restricted"}),
		namespaceObject("unlabeled", nil),
	)

	levels, err := FetchNamespaceEnforceLevels(context.Background(), client)

	require.NoError(t, err)
	assert.Equal(t, map[string]Level{
		"privileged": Privileged,
		"baseline":   Baseline,
		"restricted": Restricted,
		"invalid":    Restricted,
	}, levels)
}

func TestFetchNamespaceEnforceLevelsWithWarnings(t *testing.T) {
	const label = "pod-security.kubernetes.io/enforce"
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{namespaceTarget.GVR: "NamespaceList"},
		namespaceObject("baseline", map[string]any{label: "baseline"}),
		namespaceObject("invalid-case", map[string]any{label: "Baseline"}),
		namespaceObject("invalid-empty", map[string]any{label: ""}),
		namespaceObject("invalid-typo", map[string]any{label: "restrcited"}),
	)

	levels, warnings, err := FetchNamespaceEnforceLevelsWithWarnings(context.Background(), client)

	require.NoError(t, err)
	assert.Equal(t, map[string]Level{
		"baseline":      Baseline,
		"invalid-case":  Restricted,
		"invalid-empty": Restricted,
		"invalid-typo":  Restricted,
	}, levels)
	require.Len(t, warnings, 3)
	assert.Contains(t, warnings[0], `namespace "invalid-case"`)
	assert.Contains(t, warnings[1], `namespace "invalid-empty"`)
	assert.Contains(t, warnings[2], `namespace "invalid-typo"`)
}

func TestFetchNamespaceEnforceLevelsListError(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{namespaceTarget.GVR: "NamespaceList"},
	)
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "", errors.New("rbac"))
	client.PrependReactor("list", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, forbidden
	})

	_, err := FetchNamespaceEnforceLevels(context.Background(), client)

	var listErr *ListResourceError
	require.ErrorAs(t, err, &listErr)
	assert.Equal(t, "Namespace", listErr.Kind)
	assert.True(t, apierrors.IsForbidden(err))
}
