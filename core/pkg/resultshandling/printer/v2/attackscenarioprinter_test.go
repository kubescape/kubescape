package printer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func attackScenarioReportFixture() attackscenario.Report {
	return attackscenario.Report{
		Format:            attackscenario.Format,
		ExecutionVerified: false,
		Complete:          true,
		Results: []attackscenario.Result{
			{
				Scenario: "exposed-workload", Verdict: attackscenario.True.String(),
				Status: attackscenario.StatusEvaluated, Reason: "all_steps_true",
				Bindings: map[string]any{"workload": map[string]any{"kind": "Deployment", "name": "api"}},
				Steps: []attackscenario.StepResult{{
					ID: "exposed", Verdict: attackscenario.True.String(), Status: attackscenario.StatusEvaluated,
					Reason: "service_exposed", Evidence: []any{map[string]any{"name": "api"}}, Details: map[string]any{},
				}},
			},
			{
				Scenario: "token-pivot", Verdict: attackscenario.Unknown.String(),
				Status: attackscenario.StatusInputMissing, Reason: "required_input_missing",
				Bindings: map[string]any{},
				Steps: []attackscenario.StepResult{{
					ID: "binding:subject", Verdict: attackscenario.Unknown.String(), Status: attackscenario.StatusInputMissing,
					Reason: "rbac_collection_incomplete", Missing: []string{"rbac.subjects"}, Evidence: []any{}, Details: map[string]any{},
				}},
			},
		},
		Summary: attackscenario.Summary{True: 1, Unknown: 1, Total: 2},
	}
}

func TestWriteAttackScenarioPrettySummaryAndVerbose(t *testing.T) {
	report := attackScenarioReportFixture()

	var concise bytes.Buffer
	require.NoError(t, WriteAttackScenarioPretty(&concise, report, false))
	assert.Contains(t, concise.String(), "exposed-workload")
	assert.Contains(t, concise.String(), "token-pivot")
	assert.Contains(t, concise.String(), "execution verified: false")
	assert.NotContains(t, concise.String(), "service_exposed")

	var verbose bytes.Buffer
	require.NoError(t, WriteAttackScenarioPretty(&verbose, report, true))
	assert.Contains(t, verbose.String(), "service_exposed")
	assert.Contains(t, verbose.String(), "missing=rbac.subjects")
	assert.Contains(t, verbose.String(), `workload={"kind":"Deployment","name":"api"}`)
}

func TestWriteAttackScenarioPrettyFailsClosedOnIncompleteCoverage(t *testing.T) {
	report := attackscenario.Report{
		Complete:         false,
		Results:          []attackscenario.Result{{Scenario: "partially-observed", Verdict: attackscenario.False.String()}},
		CoverageGaps:     []attackscenario.CoverageGap{{Scenario: "partially-observed", Reason: "binding_search_truncated", Truncated: true}},
		OmittedScenarios: []string{"not-evaluated"},
		Summary:          attackscenario.Summary{False: 1, Total: 1},
	}

	var output bytes.Buffer
	require.NoError(t, WriteAttackScenarioPretty(&output, report, false))
	text := output.String()
	assert.Contains(t, text, "partially-observed  UNKNOWN")
	assert.Contains(t, text, "not-evaluated       UNKNOWN")
	assert.NotContains(t, text, "partially-observed  FALSE")
}

func TestWriteAttackScenarioPrettyBoundsVerbosePresentation(t *testing.T) {
	report := attackscenario.Report{Complete: true}
	for i := 0; i < maxAttackScenarioPrettyResults+1; i++ {
		report.Results = append(report.Results, attackscenario.Result{
			Scenario: fmt.Sprintf("scenario-%03d", i), Verdict: attackscenario.False.String(),
			Bindings: map[string]any{"value": strings.Repeat("x", maxAttackScenarioBindingBytes+100)},
		})
	}
	report.Summary = attackscenario.Summary{False: len(report.Results), Total: len(report.Results)}

	var output bytes.Buffer
	require.NoError(t, WriteAttackScenarioPretty(&output, report, true))
	assert.Contains(t, output.String(), "first 100 of 101 result(s)")
	assert.NotContains(t, output.String(), "Scenario: scenario-100")
	assert.Contains(t, output.String(), "…")
}

func TestWriteAttackScenarioJSONPreservesReportContract(t *testing.T) {
	report := attackScenarioReportFixture()
	var output bytes.Buffer
	require.NoError(t, WriteAttackScenarioJSON(&output, report))

	var decoded attackscenario.Report
	require.NoError(t, json.Unmarshal(output.Bytes(), &decoded))
	assert.Equal(t, attackscenario.Format, decoded.Format)
	assert.Equal(t, report.Summary, decoded.Summary)
	assert.False(t, decoded.ExecutionVerified)
}

func TestRedactAttackScenarioReportDoesNotMutateSource(t *testing.T) {
	report := attackScenarioReportFixture()
	report.Results[0].Steps[0].Details = map[string]any{"path": "secret-path"}
	redacted := redactAttackScenarioReport(report)

	encoded, err := json.Marshal(redacted)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "secret-path")
	assert.NotContains(t, string(encoded), `\"name\":\"api\"`)
	assert.Contains(t, string(encoded), "redacted")
	assert.Equal(t, "api", report.Results[0].Bindings["workload"].(map[string]any)["name"])
}
