package predict

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestFetchClusterWorkloads_NamespaceValidation(t *testing.T) {
	namespaceGVR := schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "namespaces",
	}

	listKinds := map[schema.GroupVersionResource]string{
		namespaceGVR: "NamespaceList",
	}

	for _, target := range pss.DefaultWorkloadTargets {
		listKinds[target.GVR] = target.Kind + "List"
	}

	namespace := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Namespace",
			"metadata": map[string]any{
				"name": "production",
			},
		},
	}

	t.Run("nonexistent namespace returns error", func(t *testing.T) {
		client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(), listKinds, namespace.DeepCopy(),
		)

		workloads, err := fetchClusterWorkloadsWithClient(
			context.Background(), client, "prodution", "", io.Discard,
		)

		require.ErrorContains(t, err, `namespace "prodution" does not exist`)
		require.True(t, apierrors.IsNotFound(err))
		require.Empty(t, workloads)
	})

	t.Run("existing empty namespace succeeds", func(t *testing.T) {
		client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(), listKinds, namespace.DeepCopy(),
		)

		workloads, err := fetchClusterWorkloadsWithClient(
			context.Background(), client, "production", "", io.Discard,
		)

		require.NoError(t, err)
		require.Empty(t, workloads)
	})

	t.Run("existing namespace with workloads succeeds", func(t *testing.T) {
		pod := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]any{
					"name":      "test-pod",
					"namespace": "production",
				},
			},
		}

		client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(), listKinds, namespace.DeepCopy(), pod,
		)

		workloads, err := fetchClusterWorkloadsWithClient(
			context.Background(), client, "production", "", io.Discard,
		)

		require.NoError(t, err)
		require.Len(t, workloads, 1)
		require.Equal(t, "test-pod", workloads[0].GetName())
	})

	t.Run("all namespaces mode remains unchanged", func(t *testing.T) {
		client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(), listKinds,
		)

		workloads, err := fetchClusterWorkloadsWithClient(
			context.Background(), client, "", "", io.Discard,
		)

		require.NoError(t, err)
		require.Empty(t, workloads)

		for _, action := range client.Actions() {
			require.NotEqual(t, namespaceGVR, action.GetResource())
		}
	})

	t.Run("forbidden namespace GET preserves success", func(t *testing.T) {
		client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(), listKinds, namespace.DeepCopy(),
		)

		client.PrependReactor("get", "namespaces",
			func(action ktesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(
					schema.GroupResource{Resource: "namespaces"},
					"production",
					errors.New("permission denied"),
				)
			},
		)

		var stderr bytes.Buffer

		workloads, err := fetchClusterWorkloadsWithClient(
			context.Background(), client, "production", "", &stderr,
		)

		require.NoError(t, err)
		require.Empty(t, workloads)
		require.Contains(t, stderr.String(),
			`Warning: cannot verify namespace "production"`)
	})
}
