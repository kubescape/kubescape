package fleet

import (
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
)

func TestControlDescriptionLosesTo(t *testing.T) {
	base := controlDescription{scoreFactor: 7.0, name: "Host PID"}

	assert.True(t, base.losesTo(9.0, "Zebra"), "higher score factor wins regardless of name")
	assert.False(t, base.losesTo(4.0, "Alpha"), "lower score factor loses regardless of name")
	assert.True(t, base.losesTo(7.0, "Allow privilege escalation"), "alphabetically earlier name wins on equal score factor")
	assert.False(t, base.losesTo(7.0, "Privileged container"), "alphabetically later name loses on equal score factor")
	assert.False(t, base.losesTo(7.0, "Host PID"), "identical description does not replace existing")
}

func TestOutcomeRank(t *testing.T) {
	assert.Equal(t, 3, outcomeRank(CellFailed))
	assert.Equal(t, 2, outcomeRank(CellNotEvaluated))
	assert.Equal(t, 1, outcomeRank(CellSkipped))
	assert.Equal(t, 0, outcomeRank(CellPassed))
	assert.Equal(t, 0, outcomeRank(CellStatus("unknown")))
}

func TestCellLosesTo(t *testing.T) {
	tests := []struct {
		name      string
		existing  ControlStatusCell
		candidate ControlStatusCell
		want      bool
	}{
		{
			name:      "worse status wins",
			existing:  ControlStatusCell{Status: CellPassed, ComplianceScore: 100},
			candidate: ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: 80},
			want:      true,
		},
		{
			name:      "better status does not replace worse status",
			existing:  ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: 80},
			candidate: ControlStatusCell{Status: CellSkipped, ComplianceScore: -1},
			want:      false,
		},
		{
			name:      "more failed resources wins on equal status",
			existing:  ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: 50},
			candidate: ControlStatusCell{Status: CellFailed, FailedResources: 3, ComplianceScore: 90},
			want:      true,
		},
		{
			name:      "scored cell beats unscored negative compliance score",
			existing:  ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: -1},
			candidate: ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: 95},
			want:      true,
		},
		{
			name:      "unscored cell does not replace scored cell",
			existing:  ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: 95},
			candidate: ControlStatusCell{Status: CellFailed, FailedResources: 1, ComplianceScore: -1},
			want:      false,
		},
		{
			name:      "lower compliance score wins when both are scored",
			existing:  ControlStatusCell{Status: CellFailed, FailedResources: 2, ComplianceScore: 75},
			candidate: ControlStatusCell{Status: CellFailed, FailedResources: 2, ComplianceScore: 40},
			want:      true,
		},
		{
			name:      "equal cells do not replace",
			existing:  ControlStatusCell{Status: CellPassed, ComplianceScore: 100},
			candidate: ControlStatusCell{Status: CellPassed, ComplianceScore: 100},
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, cellLosesTo(tt.existing, tt.candidate))
		})
	}
}

func TestCellStatus(t *testing.T) {
	tests := []struct {
		name      string
		status    apis.ScanningStatus
		subStatus apis.ScanningSubStatus
		want      CellStatus
	}{
		{name: "passed", status: apis.StatusPassed, want: CellPassed},
		{name: "failed", status: apis.StatusFailed, want: CellFailed},
		{name: "deliberate skipped", status: apis.StatusSkipped, want: CellSkipped},
		{name: "skipped with notEvaluated subStatus maps to notEvaluated", status: apis.StatusSkipped, subStatus: apis.SubStatusNotEvaluated, want: CellNotEvaluated},
		{name: "legacy excluded maps to skipped", status: apis.StatusExcluded, want: CellSkipped},
		{name: "legacy irrelevant maps to skipped", status: apis.StatusIrrelevant, want: CellSkipped},
		{name: "legacy error maps to notEvaluated", status: apis.StatusError, want: CellNotEvaluated},
		{name: "empty status maps to notEvaluated", status: "", want: CellNotEvaluated},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summary := reportsummary.ControlSummary{
				StatusInfo: apis.StatusInfo{
					InnerStatus: tt.status,
					SubStatus:   tt.subStatus,
				},
			}
			assert.Equal(t, tt.want, cellStatus(&summary))
		})
	}
}
