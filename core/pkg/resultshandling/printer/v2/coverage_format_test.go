package printer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/fleet"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRenderCoverageScore(t *testing.T) {
	for _, tc := range []struct {
		name        string
		total       int
		unevaluated int
		want        int
	}{
		{name: "fractional", total: 3, unevaluated: 1, want: 66},
		{name: "whole", total: 4, unevaluated: 1, want: 75},
		{name: "zero", total: 1, unevaluated: 1, want: 0},
		{name: "float32_precision", total: 100, unevaluated: 47, want: 53},
		{name: "just_below_100", total: 2_000_000, unevaluated: 1, want: 99},
		{name: "exactly_100", total: 3, want: 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			// Even at 100%, a failed pull can keep the coverage warning visible.
			coverage := cautils.ScanCoverage{
				FailedGVRPulls: []cautils.FailedGVRPull{{GVR: "v1/configmaps", Error: "forbidden"}},
			}
			for i := range tc.unevaluated {
				coverage.NotEvaluatedControls = append(coverage.NotEvaluatedControls, cautils.NotEvaluatedControl{
					ControlID: fmt.Sprintf("C-%04d", i+1),
					Reason:    "control could not be evaluated",
				})
			}
			coverage.ComputeCoverageScore(tc.total)
			session.ScanCoverage = coverage
			session.Report.SummaryDetails.ComplianceScore = 66.6667

			html := renderCoverageReport(t, session, NewHtmlPrinter(false), printer.HtmlFormat)
			markdown := renderCoverageReport(t, session, NewMarkdownPrinter(), printer.MarkdownFormat)
			pretty := renderCoverageReport(t, session,
				&PrettyPrinter{viewType: cautils.ControlViewType}, printer.PrettyFormat)
			prometheus := renderCoverageReport(t, session, NewPrometheusPrinter(false), printer.PrometheusFormat)
			clusters := []fleet.ClusterResult{{
				ClusterID: "fixture-cluster", Status: fleet.ClusterScanned, Coverage: &coverage,
				ComplianceScore: &session.Report.SummaryDetails.ComplianceScore, Report: session.Report,
			}}
			fleetReport := renderFleet(&fleet.FleetReport{
				Clusters:   clusters,
				Compliance: fleet.BuildComplianceRollup(clusters, 70),
			})

			for _, report := range []struct {
				name, output, marker, want string
			}{
				{"HTML", html, "Coverage Score:</strong>", fmt.Sprintf("<p><strong>Coverage Score:</strong> %d%% ⚠️ Degraded</p>", tc.want)},
				{"Markdown", markdown, "**Coverage Score:**", fmt.Sprintf("**Coverage Score:** %d%% ⚠️ Degraded", tc.want)},
				{"Pretty Printer", pretty, "Scan coverage score:", fmt.Sprintf("Scan coverage score: %d%% (%d/%d controls evaluated)", tc.want, coverage.EvaluatedControls, tc.total)},
				{"Prometheus", prometheus, "kubescape_cluster_coverage_score{}", fmt.Sprintf("kubescape_cluster_coverage_score{} %d", tc.want)},
			} {
				line := coverageReportLine(report.output, report.marker)
				if tc.name == "fractional" {
					t.Logf("%s | %s", report.name, line)
				}
				if line != report.want {
					t.Errorf("%s coverage line = %q, want %q", report.name, line, report.want)
				}
			}

			fleetRow := coverageReportLine(fleetReport, "fixture-cluster")
			assert.Contains(t, fleetRow, fmt.Sprintf("%d%% degraded", tc.want))
			assert.Contains(t, pretty, "Scan Coverage Warning")
			assert.Contains(t, pretty, "v1/configmaps: forbidden")
			assert.Equal(t, "kubescape_cluster_complianceScore{} 67",
				coverageReportLine(prometheus, "kubescape_cluster_complianceScore{}"))
			assert.Equal(t, coverage, session.ScanCoverage)

			if tc.name == "fractional" {
				t.Logf("Fleet summary | %s", fleetRow)
				fleetExclusion := coverageReportLine(fleetReport, "fixture-cluster was not counted")
				t.Logf("Fleet exclusion | %s", fleetExclusion)
				assert.Equal(t, "fixture-cluster was not counted: coverage was 66.66667%, below the 70% floor, and it scored 67%", fleetExclusion)
				junit := renderCoverageReport(t, session, NewJunitPrinter(false), printer.JunitResultFormat)
				junitLine := coverageReportLine(junit, `name="coverageScore"`)
				t.Logf("JUnit | %s", junitLine)
				assert.Equal(t, `<property name="coverageScore" value="66.67"></property>`, junitLine)
				assert.Contains(t, junit, `name="degraded" value="true"`)

				var raw struct {
					ScanCoverage cautils.ScanCoverage `json:"scanCoverage"`
				}
				report := renderCoverageReport(t, session, NewJsonPrinter(), printer.JsonFormat)
				require.NoError(t, json.Unmarshal([]byte(report), &raw))
				assert.Equal(t, coverage, raw.ScanCoverage)
			}
		})
	}
}

func renderCoverageReport(t *testing.T, session *cautils.OPASessionObj, renderer interface {
	printer.IPrinter
	CloseWriter() error
}, format string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report"+printer.FormatOutputExt[format])
	require.NoError(t, renderer.SetWriter(t.Context(), path))
	err := renderer.ActionPrint(t.Context(), session, nil)
	require.NoError(t, renderer.CloseWriter())
	require.NoError(t, err)
	report, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(report)
}

func coverageReportLine(report, marker string) string {
	for line := range strings.Lines(report) {
		if strings.Contains(line, marker) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}
