package opaprocessor

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// policyWithoutParams has no paramKind, so it never looks up a param object.
const policyWithoutParams = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: no-host-ipc
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
  validations:
    - expression: "!has(object.spec.hostIPC) || !object.spec.hostIPC"
`

// countedObject counts how often its apiVersion is read. Indexing the scanned
// objects for param lookups reads it once.
type countedObject struct {
	workloadinterface.IMetadata
	reads *atomic.Int64
}

func (o countedObject) GetApiVersion() string {
	o.reads.Add(1)
	return o.IMetadata.GetApiVersion()
}

// scanPodPerNamespace evaluates policyWithoutParams one namespace at a time. It
// returns how often the objects were indexed, and the results.
func scanPodPerNamespace(t *testing.T, namespaces int) (int64, *OPAProcessor) {
	t.Helper()
	var pods []map[string]any
	for i := range namespaces {
		pods = append(pods, map[string]any{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": "app", "namespace": fmt.Sprintf("ns-%d", i)},
			"spec":     map[string]any{"hostIPC": true},
		})
	}
	opap := newParityScanner(t, pods, nil)
	reads := &atomic.Int64{}
	// Only in the catalog: an evaluated object is replaced there by a copy.
	config := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "config", "namespace": "ns-0"},
	})
	opap.AllResources[config.GetID()] = countedObject{IMetadata: config, reads: reads}

	control := reporthandling.Control{ControlID: "no-host-ipc", Rules: []reporthandling.PolicyRule{{
		PortalBase:   armotypes.PortalBase{Name: "no-host-ipc"},
		RuleLanguage: reporthandling.CELLanguage,
		Rule:         policyWithoutParams,
		Match:        []reporthandling.RuleMatchObjects{{APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: []string{"*"}}},
	}}}
	policies := cautils.NewPolicies()
	policies.Controls[control.ControlID] = control
	opap.AllPolicies = policies
	opap.initialResourceCount = namespaces
	opap.largeClusterSizeThreshold = 1
	require.NoError(t, opap.Process(context.Background(), policies, nil))
	return reads.Load(), opap
}

func TestPolicyWithoutParamsDoesNotIndexTheScannedObjects(t *testing.T) {
	indexed, opap := scanPodPerNamespace(t, 10)
	assert.Zero(t, indexed, "times the scanned objects were indexed in a scan of ten namespaces")

	require.Len(t, opap.ResourcesResult, 10)
	for id, result := range opap.ResourcesResult {
		require.Len(t, result.AssociatedControls, 1, id)
		assert.True(t, result.AssociatedControls[0].GetStatus(nil).IsFailed(), id)
	}
}
