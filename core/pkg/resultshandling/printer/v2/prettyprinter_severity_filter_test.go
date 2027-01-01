package printer

import (
	"context"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	noResourcesMessage = "Kubescape did not scan any resources"
	allPassedMessage   = "All controls passed"
	filterNoteStart    = "Kubescape scanned the resources, but no control is in the severity range set by "
)

// newSeverityFilterPrettyPrinter builds a printer for scanType with its real
// main printer, writing to a temp file.
func newSeverityFilterPrettyPrinter(t *testing.T, scanType cautils.ScanTypes, minSeverity, maxSeverity string) (*PrettyPrinter, func() string) {
	t.Helper()
	pp, read := newTestPrettyPrinterFile(t)
	pp.scanType = scanType
	pp.SetMainPrinter()
	pp.SetSeverityFilter(minSeverity, maxSeverity)
	return pp, read
}

// severityFilteredSession is controlViewMixedStatusSession after a severity
// filter removed its only control: the three resources and their results stay,
// with no associated control left. controls is what the filter leaves in
// SummaryDetails.Controls: an empty map, or nil.
func severityFilteredSession(controls reportsummary.ControlSummaries) *cautils.OPASessionObj {
	session := controlViewMixedStatusSession()
	session.Report.SummaryDetails.Controls = controls
	for id, result := range session.ResourcesResult {
		result.AssociatedControls = []resourcesresults.ResourceAssociatedControl{}
		session.ResourcesResult[id] = result
	}
	return session
}

// TestActionPrint_SeverityFilterThatLeavesNoControl is #7282: a report whose
// controls were all removed by --min-severity was summarized as "Kubescape did
// not scan any resources" (framework and control scans) or "All controls
// passed" (repository, cluster and workload scans).
func TestActionPrint_SeverityFilterThatLeavesNoControl(t *testing.T) {
	scanTypes := []cautils.ScanTypes{
		cautils.ScanTypeFramework,
		cautils.ScanTypeControl,
		cautils.ScanTypeRepo,
		cautils.ScanTypeCluster,
		cautils.ScanTypeWorkload,
	}
	for _, scanType := range scanTypes {
		for name, controls := range map[string]reportsummary.ControlSummaries{
			"empty controls": {},
			"nil controls":   nil,
		} {
			t.Run(string(scanType)+"/"+name, func(t *testing.T) {
				pp, read := newSeverityFilterPrettyPrinter(t, scanType, "critical", "")
				require.NoError(t, pp.ActionPrint(context.Background(), severityFilteredSession(controls), nil))

				out := read()
				assert.Contains(t, out, filterNoteStart+"--min-severity critical, so there are no results to show.")
				assert.NotContains(t, out, noResourcesMessage)
				assert.NotContains(t, out, allPassedMessage)
			})
		}
	}
}

// TestSetSeverityFilter_NamesTheFlagsThatWereSet checks the note names only the
// flags that were given.
func TestSetSeverityFilter_NamesTheFlagsThatWereSet(t *testing.T) {
	tests := []struct {
		name, minSeverity, maxSeverity, want string
	}{
		{name: "min only", minSeverity: "critical", want: "--min-severity critical"},
		{name: "max only", maxSeverity: "low", want: "--max-severity low"},
		{name: "both", minSeverity: "medium", maxSeverity: "high", want: "--min-severity medium --max-severity high"},
		{name: "neither", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pp := &PrettyPrinter{}
			pp.SetSeverityFilter(tt.minSeverity, tt.maxSeverity)
			assert.Equal(t, tt.want, pp.severityFilter)
		})
	}

	var nilPrinter *PrettyPrinter
	assert.NotPanics(t, func() { nilPrinter.SetSeverityFilter("critical", "") })
}

// TestActionPrint_SeverityFilterNoteOnlyWhenTheFilterLeftNoControl guards the
// cases that must keep their old output.
func TestActionPrint_SeverityFilterNoteOnlyWhenTheFilterLeftNoControl(t *testing.T) {
	t.Run("no filter, no control: still did not scan", func(t *testing.T) {
		pp, read := newSeverityFilterPrettyPrinter(t, cautils.ScanTypeFramework, "", "")
		require.NoError(t, pp.ActionPrint(context.Background(), severityFilteredSession(reportsummary.ControlSummaries{}), nil))

		out := read()
		assert.Contains(t, out, noResourcesMessage)
		assert.NotContains(t, out, filterNoteStart)
	})

	t.Run("filter, no resource either: still did not scan", func(t *testing.T) {
		pp, read := newSeverityFilterPrettyPrinter(t, cautils.ScanTypeFramework, "critical", "")
		session := cautils.NewOPASessionObjMock()
		require.NoError(t, pp.ActionPrint(context.Background(), session, nil))

		out := read()
		assert.Contains(t, out, noResourcesMessage)
		assert.NotContains(t, out, filterNoteStart)
	})

	t.Run("filter kept a control: summary table", func(t *testing.T) {
		pp, read := newSeverityFilterPrettyPrinter(t, cautils.ScanTypeFramework, "medium", "")
		require.NoError(t, pp.ActionPrint(context.Background(), controlViewMixedStatusSession(), nil))

		out := read()
		assert.Contains(t, out, "Resource Summary")
		assert.NotContains(t, out, noResourcesMessage)
		assert.NotContains(t, out, filterNoteStart)
	})

	t.Run("nil report: nothing printed", func(t *testing.T) {
		pp, read := newSeverityFilterPrettyPrinter(t, cautils.ScanTypeFramework, "critical", "")
		session := severityFilteredSession(nil)
		session.Report = nil
		require.NoError(t, pp.ActionPrint(context.Background(), session, nil))

		assert.NotContains(t, read(), filterNoteStart)
	})
}
