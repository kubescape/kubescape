package opaprocessor

import (
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/scancache"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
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
		return map[string]any{"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{"namespace": "dev", "generateName": prefix}, "spec": map[string]any{"privileged": privileged, "parallelism": 1, "values": []any{1, 2}}}
	}
	const selectFirst = `package armo_builtins
deny contains alert if {
    job := input[_]
    job.metadata.generateName == "migrate-"
    alert := {"alertMessage": "selected", "alertObject": {"k8sApiObjects": [job]}}
}`
	projected := strings.Replace(selectFirst, "[job]", `[{"apiVersion": job.apiVersion, "kind": job.kind, "metadata": job.metadata}]`, 1)
	for _, tc := range []struct {
		name, prefix, enumerator    string
		field                       string
		bothPass, lastFails, cached bool
		firstStatus, lastStatus     apis.ScanningStatus
	}{
		{name: "definite and ambiguous selections", prefix: "migrate-", enumerator: selectFirst, bothPass: true, firstStatus: apis.StatusPassed, lastStatus: apis.StatusSkipped},
		{name: "definite selection ambiguous failure", prefix: "migrate-", enumerator: selectFirst, firstStatus: apis.StatusSkipped, lastStatus: apis.StatusSkipped},
		{name: "ambiguous enumerator", prefix: "migrate-", enumerator: projected, firstStatus: apis.StatusSkipped, lastStatus: apis.StatusSkipped},
		{name: "projected enumerator", prefix: "seed-", enumerator: projected, firstStatus: apis.StatusFailed},
		{name: "numeric projection", prefix: "seed-", field: "parallelism", firstStatus: apis.StatusFailed, lastStatus: apis.StatusPassed},
		{name: "numeric array", prefix: "seed-", field: "values", firstStatus: apis.StatusFailed, lastStatus: apis.StatusPassed},
		{name: "cached last", prefix: "seed-", cached: true, firstStatus: apis.StatusFailed, lastStatus: apis.StatusPassed},
		{name: "distinct", prefix: "seed-", firstStatus: apis.StatusFailed, lastStatus: apis.StatusPassed},
		{name: "ambiguous", prefix: "migrate-", firstStatus: apis.StatusSkipped, lastStatus: apis.StatusSkipped},
		{name: "omitted label", prefix: "seed-", lastFails: true, firstStatus: apis.StatusPassed, lastStatus: apis.StatusFailed},
		{name: "enumerated first fails", prefix: "seed-", enumerator: selectFirst, firstStatus: apis.StatusFailed},
		{name: "non-enumerated last fails", prefix: "seed-", enumerator: selectFirst, lastFails: true, firstStatus: apis.StatusPassed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := localworkload.NewLocalWorkload(job("migrate-", !tc.bothPass && !tc.lastFails))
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
			rego := policy
			if field := tc.field; field != "" {
				rego = strings.Replace(policy, `"metadata":`, `"spec": {"`+field+`": job.spec.`+field+`}, "metadata":`, 1)
			}
			rule := enumeratorRule("generated-job", rego, tc.enumerator, []reporthandling.RuleMatchObjects{{APIGroups: []string{"batch"}, APIVersions: []string{"v1"}, Resources: []string{"Job"}}})
			control := &reporthandling.Control{ControlID: "C-JOB"}
			if tc.cached {
				store, err := scancache.Load(t.TempDir(), "generated")
				require.NoError(t, err)
				store.Put(control.ControlID, last.GetID(), scancache.ResourceHash(last.GetObject()), resourcesresults.ResourceAssociatedControl{ControlID: control.ControlID, ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{Name: rule.Name, Status: apis.StatusPassed}}})
				op.SetIncrementalCache(store)
				require.True(t, ruleCacheEligible(control, rule))
				_, a, err := op.evaluateRuleOnScope(t.Context(), rule, nil, op.evaluationScopes()[0], control, true)
				require.NoError(t, err)
				t.Logf("cache hits=%d unsafe=%t", a.cacheHits, a.unsafe)
				require.Equal(t, 1, a.cacheHits)
				require.True(t, a.unsafe)
			}
			got, err := op.processRule(t.Context(), rule, nil, evaluationScope{}, control)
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
