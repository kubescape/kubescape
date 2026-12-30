package resourcehandler

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
)

func TestHasEmbeddedPodSpec(t *testing.T) {
	assert.True(t, hasEmbeddedPodSpec(map[string]interface{}{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Rollout",
		"spec": map[string]interface{}{
			"template": map[string]interface{}{
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{"name": "app", "image": "nginx:1.27"},
					},
				},
			},
		},
	}))

	assert.True(t, hasEmbeddedPodSpec(map[string]interface{}{
		"apiVersion": "keda.sh/v1alpha1",
		"kind":       "ScaledJob",
		"spec": map[string]interface{}{
			"jobTargetRef": map[string]interface{}{
				"template": map[string]interface{}{
					"spec": map[string]interface{}{
						"initContainers": []interface{}{
							map[string]interface{}{"name": "init", "image": "busybox:1.37"},
						},
					},
				},
			},
		},
	}))

	assert.False(t, hasEmbeddedPodSpec(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"data":       map[string]interface{}{"k": "v"},
	}))
	assert.False(t, hasEmbeddedPodSpec(nil))

	assert.True(t, isKindInScopeForSkip("Rollout", nil))
	assert.False(t, isKindInScopeForSkip("Rollout", &cautils.ScanInfo{IncludeKinds: "Deployment"}))
	assert.True(t, isKindInScopeForSkip("Rollout", &cautils.ScanInfo{IncludeKinds: "Deployment,Rollout"}))
	assert.False(t, isKindInScopeForSkip("Rollout", &cautils.ScanInfo{ExcludeKinds: "Rollout"}))

	assert.True(t, isNamespaceInScopeForSkip("web", nil))
	assert.True(t, isNamespaceInScopeForSkip("", &cautils.ScanInfo{IncludeNamespaces: "web"}))
	assert.False(t, isNamespaceInScopeForSkip("other", &cautils.ScanInfo{IncludeNamespaces: "web"}))
	assert.True(t, isNamespaceInScopeForSkip("web", &cautils.ScanInfo{IncludeNamespaces: "web,prod"}))
	assert.False(t, isNamespaceInScopeForSkip("other", &cautils.ScanInfo{ExcludedNamespaces: "other"}))
}
