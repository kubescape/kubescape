package printer_test

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --hide and --encrypt replace the control IDs in the summary, but not in the
// policies. Each framework must still count its own controls once, and keep an
// unevaluated control that a severity filter removed from the summary.
func TestJUnitPrinter_ProtectedScanCoverageIsPerFramework(t *testing.T) {
	tests := []struct {
		name    string
		protect func(t *testing.T, handler *resultshandling.ResultsHandler)
	}{
		{
			name:    "no protection",
			protect: func(*testing.T, *resultshandling.ResultsHandler) {},
		},
		{
			name: "--hide",
			protect: func(t *testing.T, handler *resultshandling.ResultsHandler) {
				require.NoError(t, anonymizer.Apply(handler))
			},
		},
		{
			name: "--encrypt",
			protect: func(t *testing.T, handler *resultshandling.ResultsHandler) {
				dek, err := reportcrypto.GenerateDEK()
				require.NoError(t, err)
				masterKey, err := reportcrypto.GenerateDEK()
				require.NoError(t, err)
				require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, masterKey))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := &resultshandling.ResultsHandler{ScanData: twoFrameworkSession()}
			tt.protect(t, handler)
			resultshandling.ApplySeverityFilters(handler.ScanData, "high", "")
			require.Len(t, handler.ScanData.Report.SummaryDetails.Frameworks[1].Controls, 1, "the filter must remove C-0004")

			suites := printJUnit(t, handler.ScanData).Suites
			require.Len(t, suites, 2)

			assert.Equal(t, "NSA", suites[0].Name)
			assert.Equal(t, 2, suites[0].Tests)
			assert.Equal(t, 0, suites[0].Skipped)
			assert.Subset(t, suites[0].Properties, []printerv2.JUnitProperty{
				{Name: "coverageScore", Value: "100.00"},
				{Name: "evaluatedControls", Value: "2"},
				{Name: "totalControls", Value: "2"},
				{Name: "degraded", Value: "false"},
			})

			assert.Equal(t, "MITRE", suites[1].Name)
			assert.Equal(t, 2, suites[1].Tests)
			assert.Equal(t, 1, suites[1].Skipped, "the unevaluated control belongs to MITRE")
			assert.Subset(t, suites[1].Properties, []printerv2.JUnitProperty{
				{Name: "coverageScore", Value: "50.00"},
				{Name: "evaluatedControls", Value: "1"},
				{Name: "totalControls", Value: "2"},
				{Name: "degraded", Value: "true"},
			})
		})
	}
}

// twoFrameworkSession returns a scan of NSA (C-0001, C-0002) and MITRE (C-0003,
// C-0004), in which the low-severity C-0004 could not be evaluated.
func twoFrameworkSession() *cautils.OPASessionObj {
	controls := reportsummary.ControlSummaries{}
	policies := &cautils.Policies{Controls: map[string]reporthandling.Control{}}
	for _, id := range []string{"C-0001", "C-0002", "C-0003", "C-0004"} {
		summary := reportsummary.ControlSummary{ControlID: id, Name: id, ScoreFactor: 8, StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusPassed}}
		if id == "C-0004" {
			summary.ScoreFactor = 2
			summary.StatusInfo.InnerStatus = apis.StatusSkipped
		}
		controls[id] = summary
		policies.Controls[id] = reporthandling.Control{ControlID: id}
	}

	session := cautils.NewOPASessionObjMock()
	session.AllPolicies = policies
	session.Report = &reporthandlingv2.PostureReport{SummaryDetails: reportsummary.SummaryDetails{Controls: controls}}
	for _, framework := range []struct {
		name string
		ids  []string
	}{{"NSA", []string{"C-0001", "C-0002"}}, {"MITRE", []string{"C-0003", "C-0004"}}} {
		policy := reporthandling.Framework{}
		policy.Name = framework.name
		summary := reportsummary.FrameworkSummary{Name: framework.name, Controls: reportsummary.ControlSummaries{}}
		for _, id := range framework.ids {
			policy.Controls = append(policy.Controls, policies.Controls[id])
			summary.Controls[id] = controls[id]
		}
		session.Policies = append(session.Policies, policy)
		session.Report.SummaryDetails.Frameworks = append(session.Report.SummaryDetails.Frameworks, summary)
	}

	session.ScanCoverage.NotEvaluatedControls = []cautils.NotEvaluatedControl{{ControlID: "C-0004", Reason: "timed out"}}
	session.ScanCoverage.ComputeCoverageScore(len(controls))
	session.ScanCoverage.FrameworkControls = cautils.FrameworkControlIDs(session.Report.SummaryDetails.Frameworks)
	return session
}

func printJUnit(t *testing.T, session *cautils.OPASessionObj) printerv2.JUnitTestSuites {
	t.Helper()
	output := filepath.Join(t.TempDir(), "report.xml")
	jp := printerv2.NewJunitPrinter(false)
	require.NoError(t, jp.SetWriter(context.Background(), output))
	require.NoError(t, jp.ActionPrint(context.Background(), session, nil))
	require.NoError(t, jp.CloseWriter())

	report, err := os.ReadFile(output)
	require.NoError(t, err)
	var suites printerv2.JUnitTestSuites
	require.NoError(t, xml.Unmarshal(report, &suites))
	return suites
}
