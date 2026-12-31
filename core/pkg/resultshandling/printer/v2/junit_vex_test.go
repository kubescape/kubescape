package printer

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func TestJunitActionPrintImageScanVEXStatus(t *testing.T) {
	const cveID = "CVE-2026-0002"

	tests := []struct {
		name        string
		vex         cautils.VexStatus
		wantSkipped string // empty when the finding must stay a failure
	}{
		{name: "no statement"},
		{name: "affected", vex: cautils.VexStatus{Status: "affected"}},
		{name: "under investigation", vex: cautils.VexStatus{Status: "under_investigation"}},
		{
			name:        "not affected with justification",
			vex:         cautils.VexStatus{Status: "not_affected", Justification: "component_not_present"},
			wantSkipped: "VEX status not_affected: component_not_present",
		},
		{name: "fixed without justification", vex: cautils.VexStatus{Status: "fixed"}, wantSkipped: "VEX status fixed"},
		{name: "mixed case and spaces", vex: cautils.VexStatus{Status: " Not_Affected "}, wantSkipped: "VEX status not_affected"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scan := cautils.ImageScanData{
				Image: "registry.example.com/team/app:1.0",
				Matches: match.NewMatches(
					policyReportImageMatch("CVE-2026-0001", "Critical", "openssl"),
					policyReportImageMatch(cveID, "High", "curl"),
				),
			}
			if tt.vex.Status != "" {
				scan.VexStatuses = map[string]cautils.VexStatus{cveID: tt.vex}
			}

			got := printJunitImageReport(t, scan)
			require.Len(t, got.Suites, 1)
			suite := got.Suites[0]
			require.Len(t, suite.TestCases, 2)

			wantFailures, wantSkips := 2, 0
			if tt.wantSkipped != "" {
				wantFailures, wantSkips = 1, 1
			}
			assert.Equal(t, []int{2, wantFailures, wantSkips}, []int{suite.Tests, suite.Failures, suite.Skipped}, "suite tests, failures, skipped")
			assert.Equal(t, []int{2, wantFailures, wantSkips}, []int{got.Tests, got.Failures, got.Skipped}, "report tests, failures, skipped")

			for _, tc := range suite.TestCases {
				if tc.Name != cveID+" (curl) [1.0.0]" || tt.wantSkipped == "" {
					assert.NotNil(t, tc.Failure, tc.Name)
					assert.Nil(t, tc.SkipMessage, tc.Name)
					continue
				}
				assert.Nil(t, tc.Failure, tc.Name)
				require.NotNil(t, tc.SkipMessage, tc.Name)
				assert.Equal(t, tt.wantSkipped, tc.SkipMessage.Message)
			}
		})
	}
}

func TestJunitActionPrintImageScanVEXMixedCaseID(t *testing.T) {
	scan := cautils.ImageScanData{
		Image:       "registry.example.com/team/app:1.0",
		Matches:     match.NewMatches(policyReportImageMatch("cve-2024-1", "High", "curl")),
		VexStatuses: map[string]cautils.VexStatus{"CVE-2024-1": {Status: "fixed"}},
	}
	report := printJunitImageReport(t, scan)
	require.Len(t, report.Suites, 1)
	require.Len(t, report.Suites[0].TestCases, 1)
	tc := report.Suites[0].TestCases[0]
	assert.Equal(t, "cve-2024-1 (curl) [1.0.0]", tc.Name)
	assert.Nil(t, tc.Failure)
	require.NotNil(t, tc.SkipMessage)
	assert.Equal(t, "VEX status fixed", tc.SkipMessage.Message)
}

func printJunitImageReport(t *testing.T, scans ...cautils.ImageScanData) JUnitTestSuites {
	t.Helper()
	outputPath := filepath.Join(t.TempDir(), "images.xml")
	jp := NewJunitPrinter(false)
	require.NoError(t, jp.SetWriter(context.Background(), outputPath))
	require.NoError(t, jp.ActionPrint(context.Background(), nil, scans))
	require.NoError(t, jp.CloseWriter())

	raw, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	var report JUnitTestSuites
	require.NoError(t, xml.Unmarshal(raw, &report))
	return report
}
