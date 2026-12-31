package scan

import (
	"context"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A control whose rule returned an error has no failed resources, so the
// severity gate used to pass without the check having run.
func TestEnforceSeverityThresholds_FailedEvaluation(t *testing.T) {
	summary := &reportsummary.SummaryDetails{Controls: map[string]reportsummary.ControlSummary{
		"C-HIGH":    {ControlID: "C-HIGH", ScoreFactor: 8},
		"C-LOW":     {ControlID: "C-LOW", ScoreFactor: 2},
		"C-UNKNOWN": {ControlID: "C-UNKNOWN"},
	}}
	failed := func(ids ...string) cautils.ScanCoverage {
		var coverage cautils.ScanCoverage
		for _, id := range ids {
			coverage.NotEvaluatedControls = append(coverage.NotEvaluatedControls, cautils.NotEvaluatedControl{ControlID: id, EvaluationFailed: true})
		}
		return coverage
	}
	tests := map[string]struct {
		coverage  cautils.ScanCoverage
		threshold string
		message   string
	}{
		"at the threshold": {
			coverage: failed("C-HIGH", "C-LOW"), threshold: "high",
			message: "severity threshold high cannot be verified: 1 control(s) at or above it failed to evaluate: C-HIGH",
		},
		"every control above the threshold is named": {
			coverage: failed("C-HIGH", "C-LOW"), threshold: "low",
			message: "severity threshold low cannot be verified: 2 control(s) at or above it failed to evaluate: C-HIGH, C-LOW",
		},
		"below the threshold": {coverage: failed("C-HIGH", "C-LOW"), threshold: "critical"},
		"unknown severity counts as above any threshold": {
			coverage: failed("C-UNKNOWN"), threshold: "critical",
			message: "severity threshold critical cannot be verified: 1 control(s) at or above it failed to evaluate: C-UNKNOWN",
		},
		"no threshold": {coverage: failed("C-HIGH")},
		"control skipped for another reason": {
			coverage:  cautils.ScanCoverage{NotEvaluatedControls: []cautils.NotEvaluatedControl{{ControlID: "C-HIGH", Reason: "requires the operator"}}},
			threshold: "low",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := enforceSeverityThresholds(summary, tc.coverage, &cautils.ScanInfo{FailThresholdSeverity: tc.threshold})
			if tc.message == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.message)
			assert.True(t, isGateFailure(err))
		})
	}
}

// Every runner has to hand the coverage of its own scan to the gate.
func TestFailedEvaluationFailsTheGateInEachRunner(t *testing.T) {
	ks := &scoredWorkloadKubescape{complianceScore: 100, coverage: cautils.ScanCoverage{
		NotEvaluatedControls: []cautils.NotEvaluatedControl{{ControlID: "C-0001", EvaluationFailed: true}},
	}}
	for name, run := range map[string]fleetRunner{"framework": runFrameworkScan, "control": runControlScan, "workload": runWorkloadScan} {
		t.Run(name, func(t *testing.T) {
			_, err := run(context.Background(), &cautils.ScanInfo{FailThresholdSeverity: "high"}, ks, nil)

			require.ErrorContains(t, err, "failed to evaluate: C-0001")
			assert.True(t, isGateFailure(err))
		})
	}
}
