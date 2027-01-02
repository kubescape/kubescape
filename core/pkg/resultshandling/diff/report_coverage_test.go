package diff

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/assert"
)

func TestBuildSeverityMap(t *testing.T) {
	report := &scanReport{
		SummaryDetails: summaryDetails{
			Controls: map[string]controlSummary{
				"C-0001": {Severity: "Critical", ScoreFactor: 3.0},
				"C-0002": {Severity: "", ScoreFactor: 7.0},
				"C-0003": {Severity: "", ScoreFactor: 0.0},
			},
		},
	}

	got := buildSeverityMap(report)
	assert.Equal(t, map[string]string{
		"C-0001": "Critical",
		"C-0002": apis.ControlSeverityToString(7.0),
		"C-0003": apis.ControlSeverityToString(0.0),
	}, got)
}

func TestControlDefinitelyOutOfScope(t *testing.T) {
	emptySummary := &scanReport{}
	assert.False(t, controlDefinitelyOutOfScope(emptySummary, "C-0001"), "empty summary cannot prove a control is out of scope")

	scoped := &scanReport{
		SummaryDetails: summaryDetails{
			Controls: map[string]controlSummary{
				"C-0001": {Severity: "High"},
			},
		},
	}
	assert.False(t, controlDefinitelyOutOfScope(scoped, "C-0001"))
	assert.True(t, controlDefinitelyOutOfScope(scoped, "C-9999"))
}

func TestCoverageGapAffects(t *testing.T) {
	tests := []struct {
		name      string
		coverage  scanCoverage
		controlID string
		want      bool
	}{
		{
			name:      "clean coverage affects no control",
			coverage:  scanCoverage{},
			controlID: "C-0001",
			want:      false,
		},
		{
			name: "partial GVR pulls affect any control",
			coverage: scanCoverage{
				PartialGVRPulls: []json.RawMessage{json.RawMessage(`{"gvr":"v1/pods"}`)},
			},
			controlID: "C-0001",
			want:      true,
		},
		{
			name: "policy degradations affect any control",
			coverage: scanCoverage{
				PolicyDegradations: []json.RawMessage{json.RawMessage(`{"reason":"fallback"}`)},
			},
			controlID: "C-0001",
			want:      true,
		},
		{
			name: "skipped manifests affect any control",
			coverage: scanCoverage{
				SkippedManifests: []json.RawMessage{json.RawMessage(`{"path":"bad.yaml"}`)},
			},
			controlID: "C-0001",
			want:      true,
		},
		{
			name: "failed GVR pull without control list affects any control",
			coverage: scanCoverage{
				FailedGVRPulls: []failedGVRPull{{GVR: "v1/secrets"}},
			},
			controlID: "C-0001",
			want:      true,
		},
		{
			name: "targeted failed GVR pull affects only named controls",
			coverage: scanCoverage{
				FailedGVRPulls: []failedGVRPull{{GVR: "v1/secrets", Controls: []string{"C-0012"}}},
			},
			controlID: "C-0012",
			want:      true,
		},
		{
			name: "targeted failed GVR pull does not affect unrelated controls",
			coverage: scanCoverage{
				FailedGVRPulls: []failedGVRPull{{GVR: "v1/secrets", Controls: []string{"C-0012"}}},
			},
			controlID: "C-0001",
			want:      false,
		},
		{
			name:      "missing namespace only affects the named control",
			coverage:  scanCoverage{Degraded: true, MissingNamespaceControls: []string{"C-0012"}},
			controlID: "C-0001",
			want:      false,
		},
		{
			name:      "bare degraded flag without specific records affects any control",
			coverage:  scanCoverage{Degraded: true},
			controlID: "C-0001",
			want:      true,
		},
		{
			name: "degraded flag explained by another not-evaluated control does not affect unrelated controls",
			coverage: scanCoverage{
				Degraded:             true,
				NotEvaluatedControls: []notEvaluatedControl{{ControlID: "C-0099"}},
			},
			controlID: "C-0001",
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, coverageGapAffects(tt.coverage, tt.controlID))
		})
	}
}

func TestAbsentNewFailureRisk(t *testing.T) {
	t.Run("returns empty string when base coverage is clean", func(t *testing.T) {
		assert.Empty(t, absentNewFailureRisk(&scanReport{}, "C-0001"))
	})

	t.Run("reports when control was not evaluated in base", func(t *testing.T) {
		report := &scanReport{
			ScanCoverage: scanCoverage{
				NotEvaluatedControls: []notEvaluatedControl{{ControlID: "C-0001"}},
			},
		}
		assert.Contains(t, absentNewFailureRisk(report, "C-0001"), "not evaluated in the base report")
	})

	t.Run("reports degraded base coverage when gap affects control", func(t *testing.T) {
		report := &scanReport{
			ScanCoverage: scanCoverage{Degraded: true},
		}
		assert.Equal(t, ReasonBaseCoverageDegraded, absentNewFailureRisk(report, "C-0001"))
	})
}

func TestAbsentResolutionRisk(t *testing.T) {
	t.Run("returns empty string when control is in scope and coverage is clean", func(t *testing.T) {
		report := &scanReport{
			SummaryDetails: summaryDetails{
				Controls: map[string]controlSummary{"C-0001": {Severity: "High"}},
			},
		}
		assert.Empty(t, absentResolutionRisk(report, "C-0001"))
	})

	t.Run("reports when control is out of head scope", func(t *testing.T) {
		report := &scanReport{
			SummaryDetails: summaryDetails{
				Controls: map[string]controlSummary{"C-0002": {Severity: "High"}},
			},
		}
		assert.Contains(t, absentResolutionRisk(report, "C-0001"), "not present in the head report's declared control scope")
	})

	t.Run("reports when control was not evaluated in head", func(t *testing.T) {
		report := &scanReport{
			ScanCoverage: scanCoverage{
				NotEvaluatedControls: []notEvaluatedControl{{ControlID: "C-0001"}},
			},
		}
		assert.Contains(t, absentResolutionRisk(report, "C-0001"), "not evaluated in the head report")
	})

	t.Run("reports degraded head coverage when gap affects control", func(t *testing.T) {
		report := &scanReport{
			ScanCoverage: scanCoverage{Degraded: true},
		}
		assert.Equal(t, ReasonHeadCoverageDegraded, absentResolutionRisk(report, "C-0001"))
	})
}

func TestCompute_ScopeEmptiedBySeverityFilterIsIncomparable(t *testing.T) {
	failing := makeReport(makeResult("res1", makeControl("C-001", "Control 1", "failed")))
	failing.SummaryDetails.Controls["C-001"] = controlSummary{Severity: "High"}
	framework := makeReport()
	framework.SummaryDetails.Frameworks = []frameworkSummary{{Name: "NSA"}}
	// A scan of single controls names no framework; its results stay, emptied.
	control := makeReport(makeResult("res1"))

	for name, reports := range map[string][2]scanReport{
		"filtered framework head": {failing, framework},
		"filtered framework base": {framework, failing},
		"filtered control head":   {failing, control},
		"filtered control base":   {control, failing},
	} {
		t.Run(name, func(t *testing.T) {
			changes, err := Compute(writeTempReport(t, reports[0]), writeTempReport(t, reports[1]))
			assert.NoError(t, err)
			assert.Empty(t, changes.New)
			assert.Empty(t, changes.Resolved)
			assert.Len(t, changes.Incomparable, 1)
		})
	}
}
