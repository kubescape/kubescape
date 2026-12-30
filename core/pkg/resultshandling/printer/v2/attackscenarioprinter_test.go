package printer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttackScenarioPrinterDevNullUsesExplicitNoFallbackWriter(t *testing.T) {
	printer := NewAttackScenarioPrinter("json", nil)
	require.NoError(t, printer.SetWriter(context.Background(), os.DevNull))
	require.NotNil(t, printer.writer)
	assert.Equal(t, os.DevNull, printer.writer.Name())
	require.NoError(t, printer.CloseWriter())
}

type attackScenarioFailWriter struct {
	err error
}

func (w attackScenarioFailWriter) Write([]byte) (int, error) {
	return 0, w.err
}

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

func TestWriteAttackScenarioPrettyPropagatesWriteErrors(t *testing.T) {
	want := errors.New("write failed")
	err := WriteAttackScenarioPretty(attackScenarioFailWriter{err: want}, attackScenarioReportFixture(), true)
	require.ErrorIs(t, err, want)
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

func TestWriteAttackScenarioPrettyShowsCoverageForUnknownOnlyReport(t *testing.T) {
	report := attackscenario.Report{
		Complete: true,
		Results:  []attackscenario.Result{{Scenario: "unresolved", Verdict: attackscenario.Unknown.String()}},
		Summary:  attackscenario.Summary{Unknown: 1, Total: 1},
	}

	var output bytes.Buffer
	require.NoError(t, WriteAttackScenarioPretty(&output, report, false))
	assert.Contains(t, output.String(), "Coverage: incomplete (1 unknown result(s)")
}

func TestAttackScenarioPresentationGlobalGapAffectsEveryRow(t *testing.T) {
	report := attackscenario.Report{
		Results: []attackscenario.Result{
			{Scenario: "already-true", Verdict: attackscenario.True.String()},
			{Scenario: "otherwise-false", Verdict: attackscenario.False.String()},
			{Scenario: "unrelated-false", Verdict: attackscenario.False.String()},
		},
		CoverageGaps: []attackscenario.CoverageGap{
			{Reason: "collector_incomplete"},
			{Scenario: "otherwise-false", Reason: "scenario_specific_gap"},
		},
	}

	summaries := attackScenarioPresentationSummaries(report)
	byName := make(map[string]attackScenarioPresentationSummary, len(summaries))
	for _, summary := range summaries {
		byName[summary.Scenario] = summary
	}
	require.NotContains(t, byName, "<unattributed>")
	assert.Equal(t, attackscenario.True.String(), byName["already-true"].State)
	assert.Equal(t, 1, byName["already-true"].Gaps, "TRUE remains TRUE but visibly carries the global gap")
	assert.Equal(t, attackscenario.Unknown.String(), byName["otherwise-false"].State)
	assert.Equal(t, 2, byName["otherwise-false"].Gaps)
	assert.Equal(t, attackscenario.Unknown.String(), byName["unrelated-false"].State)
	assert.Equal(t, 1, byName["unrelated-false"].Gaps, "another scenario's named gap must not leak into this row")
}

func TestAttackScenarioPresentationNamedGapIsScenarioScoped(t *testing.T) {
	report := attackscenario.Report{
		Results: []attackscenario.Result{
			{Scenario: "complete", Verdict: attackscenario.False.String()},
			{Scenario: "incomplete", Verdict: attackscenario.False.String()},
		},
		CoverageGaps: []attackscenario.CoverageGap{{Scenario: "incomplete", Reason: "provider_unavailable"}},
	}

	summaries := attackScenarioPresentationSummaries(report)
	byName := make(map[string]attackScenarioPresentationSummary, len(summaries))
	for _, summary := range summaries {
		byName[summary.Scenario] = summary
	}
	assert.Equal(t, attackscenario.False.String(), byName["complete"].State)
	assert.Zero(t, byName["complete"].Gaps)
	assert.Equal(t, attackscenario.Unknown.String(), byName["incomplete"].State)
	assert.Equal(t, 1, byName["incomplete"].Gaps)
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

func TestTruncateUTF8RespectsByteBudget(t *testing.T) {
	value := "日本語αβγ"
	for _, maxBytes := range []int{0, 1, 2, 3, 4, 5, 6, 7, 10, 20} {
		got := truncateUTF8(value, maxBytes)
		assert.LessOrEqual(t, len(got), maxBytes, "maxBytes=%d got=%q", maxBytes, got)
		assert.True(t, utf8.ValidString(got), "maxBytes=%d got=%q", maxBytes, got)
		if len(value) <= maxBytes {
			assert.Equal(t, value, got, "maxBytes=%d", maxBytes)
		}
	}
	assert.Equal(t, "…", truncateUTF8("日本語αβγ", 3))
	assert.Equal(t, "日…", truncateUTF8("日本語αβγ", 6))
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
	report.InputDigest = "input-secret"
	report.ContextDigest = "context-secret"
	report.Results[0].Steps[0].Details = map[string]any{"path": "secret-path"}
	redacted := redactAttackScenarioReport(report)

	encoded, err := json.Marshal(redacted)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "secret-path")
	assert.NotContains(t, string(encoded), `"name":"api"`)
	assert.NotContains(t, string(encoded), "input-secret")
	assert.NotContains(t, string(encoded), "context-secret")
	assert.Contains(t, string(encoded), "redacted")
	assert.Equal(t, "input-secret", report.InputDigest)
	assert.Equal(t, "context-secret", report.ContextDigest)
	assert.Equal(t, "api", report.Results[0].Bindings["workload"].(map[string]any)["name"])
}
