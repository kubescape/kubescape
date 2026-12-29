package opaprocessor

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/require"
)

func TestGeneratedManifestAttribution(t *testing.T) {
	const policy = `package armo_builtins
deny contains alert if {
    job := input[_]
    job.spec.privileged
    partial := {"apiVersion": job.apiVersion, "kind": job.kind, "metadata": {"namespace": job.metadata.namespace, "generateName": job.metadata.generateName}}
    alert := {"alertMessage": "privileged", "alertObject": {"k8sApiObjects": [partial]}}
}`
	job := func(prefix string, privileged bool) map[string]any {
		return map[string]any{"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{"namespace": "dev", "generateName": prefix}, "spec": map[string]any{"privileged": privileged}}
	}
	const selectFirst = `package armo_builtins
deny contains alert if {
    job := input[_]
    job.metadata.generateName == "migrate-"
    alert := {"alertMessage": "selected", "alertObject": {"k8sApiObjects": [job]}}
}`
	for _, tc := range []struct {
		name, prefix, enumerator string
		lastFails                bool
		firstStatus, lastStatus  apis.ScanningStatus
	}{
		{"distinct", "seed-", "", false, apis.StatusFailed, apis.StatusPassed},
		{"ambiguous", "migrate-", "", false, apis.StatusSkipped, apis.StatusSkipped},
		{"omitted label", "seed-", "", true, apis.StatusPassed, apis.StatusFailed},
		{"enumerated first fails", "seed-", selectFirst, false, apis.StatusFailed, ""},
		{"non-enumerated last fails", "seed-", selectFirst, true, apis.StatusPassed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := localworkload.NewLocalWorkload(job("migrate-", !tc.lastFails))
			first.SetPath("manifest.yaml:0")
			obj := job(tc.prefix, tc.lastFails)
			if tc.lastFails {
				obj["metadata"].(map[string]any)["labels"] = map[string]any{"app": "backend"}
			}
			last := workloadinterface.NewWorkloadObj(obj)
			s := cautils.NewOPASessionObjMock()
			s.K8SResources = cautils.K8SResources{"batch/v1/jobs": {first.GetID(), last.GetID()}}
			s.AllResources[first.GetID()] = first
			s.AllResources[last.GetID()] = last
			s.ResourceSource = map[string]reporthandling.Source{first.GetID(): {Path: "manifest.yaml"}, last.GetID(): {Path: "manifest.yaml"}}
			op := NewOPAProcessor(s, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
			rule := enumeratorRule("generated-job", policy, tc.enumerator, []reporthandling.RuleMatchObjects{{APIGroups: []string{"batch"}, APIVersions: []string{"v1"}, Resources: []string{"Job"}}})
			got, err := op.processRule(t.Context(), rule, nil, evaluationScope{}, &reporthandling.Control{})
			require.NoError(t, err)
			require.NotNil(t, got[first.GetID()])
			var lastStatus apis.ScanningStatus
			if result := got[last.GetID()]; result != nil {
				lastStatus = result.Status
			}
			t.Logf("first=%s last=%q", got[first.GetID()].Status, lastStatus)
			require.Equal(t, tc.firstStatus, got[first.GetID()].Status)
			require.Equal(t, tc.lastStatus, lastStatus)
		})
	}
}
