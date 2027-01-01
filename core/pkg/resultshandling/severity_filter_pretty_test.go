package resultshandling

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prettyAfterSeverityFilter filters a session with two scanned resources and a
// High and a Medium control, as HandleResults does, and prints it with the
// pretty printer NewPrinter builds for scanInfo.
func prettyAfterSeverityFilter(t *testing.T, scanInfo *cautils.ScanInfo) string {
	t.Helper()
	session := cautils.NewOPASessionObjMock()
	high := makeFailedControl("C-0057", scoreHigh)
	high.Name = "Privileged container"
	medium := makeFailedControl("C-0016", scoreMedium)
	medium.Name = "Allow privilege escalation"
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{"C-0057": high, "C-0016": medium}
	session.ResourcesResult["apps/v1/dev/Deployment/web"] = makeResult("apps/v1/dev/Deployment/web", "C-0016")
	session.ResourcesResult["/v1/dev/Pod/tool"] = makeResult("/v1/dev/Pod/tool", "C-0057", "C-0016")

	ApplySeverityFilters(session, scanInfo.MinSeverity, scanInfo.MaxSeverity)

	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "out.txt")
	p := NewPrinter(ctx, printer.PrettyFormat, scanInfo, "")
	require.NoError(t, p.SetWriter(ctx, path))
	require.NoError(t, p.ActionPrint(ctx, session, nil))
	require.NoError(t, ClosePrinter(p))

	out, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(out)
}

// TestPrettyOutputOfASeverityFilterThatLeavesNoControl is #7282 end to end:
// the real filter leaves the resources and no control, and the pretty report
// must say the filter hid them instead of "did not scan any resources".
func TestPrettyOutputOfASeverityFilterThatLeavesNoControl(t *testing.T) {
	tests := []struct {
		name     string
		scanInfo cautils.ScanInfo
		note     string
	}{
		{
			name:     "min-severity above every control",
			scanInfo: cautils.ScanInfo{ScanType: cautils.ScanTypeFramework, MinSeverity: "critical"},
			note:     "Kubescape scanned the resources, but no control is in the severity range set by --min-severity critical, so there are no results to show.",
		},
		{
			name:     "max-severity below every control",
			scanInfo: cautils.ScanInfo{ScanType: cautils.ScanTypeControl, MaxSeverity: "low"},
			note:     "Kubescape scanned the resources, but no control is in the severity range set by --max-severity low, so there are no results to show.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := prettyAfterSeverityFilter(t, &tt.scanInfo)
			assert.Contains(t, out, tt.note)
			assert.NotContains(t, out, "did not scan any resources")
		})
	}
}

// TestPrettyOutputOfASeverityFilterThatKeepsAControl guards the ordinary case:
// a filter that keeps a control prints the summary table and no note.
func TestPrettyOutputOfASeverityFilterThatKeepsAControl(t *testing.T) {
	out := prettyAfterSeverityFilter(t, &cautils.ScanInfo{ScanType: cautils.ScanTypeFramework, MinSeverity: "high"})
	assert.Contains(t, out, "Privileged container")
	assert.NotContains(t, out, "Allow privilege escalation")
	assert.NotContains(t, out, "no control is in the severity range")
	assert.NotContains(t, out, "did not scan any resources")
}
