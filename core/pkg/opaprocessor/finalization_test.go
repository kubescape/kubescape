package opaprocessor

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/require"
)

// TestFinalizationIsIdempotent verifies that calling finalizeResults a second
// time on an already-finalized session leaves the report, coverage, and
// namespace summaries unchanged. The session contains both a failing scored
// control and a broken (not-evaluated) control so updateResults, score
// calculation, namespace summaries, and score reweighting all operate on
// non-empty state; disabling the finalized guard must cause this test to fail.
func TestFinalizationIsIdempotent(t *testing.T) {
	newScoredSession := func() (*cautils.OPASessionObj, workloadinterface.IMetadata) {
		broken := ruleErrorTestControl(
			"C-BROKEN",
			"broken-rego",
			reporthandling.PolicyRule{
				Rule:         "package armo_builtins\nthis is not valid rego {{{",
				RuleLanguage: reporthandling.RegoLanguage,
			},
		)
		return ruleErrorTestSession(broken), ruleErrorTestPod("pod-a", "default")
	}

	assertIdempotent := func(t *testing.T, session *cautils.OPASessionObj, p *OPAProcessor) {
		t.Helper()
		requireGoodControlFailed(t, session, 1)
		requireNotEvaluated(t, session, "C-BROKEN", "rego_parse_error")
		require.NotEmpty(t, session.NamespaceSummaries)

		before, err := json.Marshal(struct {
			Report     any
			Coverage   any
			Namespaces any
		}{session.Report, session.ScanCoverage, session.NamespaceSummaries})
		require.NoError(t, err)

		p.finalizeResults(context.Background())

		requireGoodControlFailed(t, session, 1)
		after, err := json.Marshal(struct {
			Report     any
			Coverage   any
			Namespaces any
		}{session.Report, session.ScanCoverage, session.NamespaceSummaries})
		require.NoError(t, err)
		require.JSONEq(t, string(before), string(after))
	}

	t.Run("eager", func(t *testing.T) {
		session, pod := newScoredSession()
		session.K8SResources["/v1/pods"] = []string{pod.GetID()}
		session.AllResources[pod.GetID()] = pod

		p := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
		require.NoError(t, p.ProcessRulesListener(context.Background(), nil))
		assertIdempotent(t, session, p)
	})

	t.Run("streaming", func(t *testing.T) {
		session, pod := newScoredSession()
		batchChan := make(chan *cautils.ResourceBatch, 2)
		batchChan <- cautils.NewResourceBatch(cautils.ClusterScope)
		nsBatch := cautils.NewResourceBatch("default")
		nsBatch.K8SResources["/v1/pods"] = []string{pod.GetID()}
		nsBatch.AllResources[pod.GetID()] = pod
		batchChan <- nsBatch
		close(batchChan)

		errChan := make(chan error)
		close(errChan)

		p := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
		require.NoError(t, p.ProcessWithStreaming(context.Background(), batchChan, errChan, nil, 1))
		assertIdempotent(t, session, p)
	})
}
