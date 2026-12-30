package opaprocessor

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
)

// The PolicyReport printer sees a Namespace after its cleanup, and must still be
// able to tell that it is terminating.
func TestRemoveData_KeepsNamespaceTerminating(t *testing.T) {
	namespace := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1", "kind": "Namespace",
		"metadata": map[string]any{"name": "stuck", "deletionTimestamp": "2026-01-02T03:04:05Z"},
		"status":   map[string]any{"phase": "Terminating"},
	})
	removeData(namespace)
	assert.False(t, cautils.NamespaceAcceptsObjects(namespace.GetObject()))
}
