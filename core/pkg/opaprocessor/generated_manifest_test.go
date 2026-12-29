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
    partial := {"apiVersion": job.apiVersion, "kind": job.kind, "metadata": job.metadata}
    alert := {"alertMessage": "privileged", "alertObject": {"k8sApiObjects": [partial]}}
}`
	job := func(prefix string, privileged bool) map[string]any {
		return map[string]any{"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{"namespace": "dev", "generateName": prefix}, "spec": map[string]any{"privileged": privileged}}
	}
	for _, prefix := range []string{"seed-", "migrate-"} {
		t.Run(prefix, func(t *testing.T) {
			first := localworkload.NewLocalWorkload(job("migrate-", true))
			first.SetPath("manifest.yaml:0")
			last := workloadinterface.NewWorkloadObj(job(prefix, false))
			s := cautils.NewOPASessionObjMock()
			s.K8SResources = cautils.K8SResources{"batch/v1/jobs": {first.GetID(), last.GetID()}}
			s.AllResources[first.GetID()] = first
			s.AllResources[last.GetID()] = last
			s.ResourceSource = map[string]reporthandling.Source{first.GetID(): {Path: "manifest.yaml"}, last.GetID(): {Path: "manifest.yaml"}}
			op := NewOPAProcessor(s, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
			rule := enumeratorRule("generated-job", policy, "", []reporthandling.RuleMatchObjects{{APIGroups: []string{"batch"}, APIVersions: []string{"v1"}, Resources: []string{"Job"}}})
			got, err := op.processRule(t.Context(), rule, nil, evaluationScope{}, &reporthandling.Control{})
			require.NoError(t, err)
			require.NotNil(t, got[first.GetID()])
			require.NotNil(t, got[last.GetID()])
			a, b := got[first.GetID()].Status, got[last.GetID()].Status
			t.Logf("first=%s last=%s", a, b)
			if prefix == "seed-" {
				require.Equal(t, apis.StatusFailed, a)
				require.Equal(t, apis.StatusPassed, b)
			} else {
				require.Equal(t, apis.StatusSkipped, a)
				require.Equal(t, apis.StatusSkipped, b)
			}
		})
	}
}
