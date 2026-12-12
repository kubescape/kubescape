package prettyprinter

import (
	"bytes"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFilterComplianceFrameworks(t *testing.T) {
	tests := []struct {
		name                   string
		summaryDetails         *reportsummary.SummaryDetails
		expectedSummaryDetails *reportsummary.SummaryDetails
	}{
		{
			name: "check compliance frameworks are filtered",
			summaryDetails: &reportsummary.SummaryDetails{
				Frameworks: []reportsummary.FrameworkSummary{
					{
						Name: "CIS Kubernetes Benchmark",
					},
					{
						Name: "nsa",
					},
					{
						Name: "mitre",
					},
				},
			},
			expectedSummaryDetails: &reportsummary.SummaryDetails{
				Frameworks: []reportsummary.FrameworkSummary{
					{
						Name: "nsa",
					},
					{
						Name: "mitre",
					},
				},
			},
		},
		{
			name: "check compliance frameworks with whitespace padding are normalized and matched",
			summaryDetails: &reportsummary.SummaryDetails{
				Frameworks: []reportsummary.FrameworkSummary{
					{
						Name: "  CIS Kubernetes Benchmark  ",
					},
					{
						Name: "  nsa  ",
					},
					{
						Name: " mitre\t",
					},
				},
			},
			expectedSummaryDetails: &reportsummary.SummaryDetails{
				Frameworks: []reportsummary.FrameworkSummary{
					{
						Name: "  nsa  ",
					},
					{
						Name: " mitre\t",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			complianceFws := filterComplianceFrameworks(tt.summaryDetails.ListFrameworks())
			assert.True(t, reflect.DeepEqual(complianceFws, tt.expectedSummaryDetails.ListFrameworks()))
		})
	}
}

func TestPrintImagesCommandsUsesFullImageReference(t *testing.T) {
	tests := []struct {
		name        string
		images      []string
		wantGeneric bool
	}{
		{
			name:   "tagged short names remain distinct",
			images: []string{"nginx:1.25", "nginx:1.27"},
		},
		{
			name:   "registry port is preserved",
			images: []string{"localhost:5000/team/api:v1"},
		},
		{
			name: "digest is preserved",
			images: []string{
				"registry.example.com/team/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		},
		{
			name:        "large image sets keep the generic hint",
			images:      []string{"one:v1", "two:v2", "three:v3", "four:v4"},
			wantGeneric: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := capturePrintImagesCommands(t, tt.images)
			if tt.wantGeneric {
				assert.Contains(t, output, "Receive a full report by running: kubescape scan image <image>")
				for _, image := range tt.images {
					assert.NotContains(t, output, image)
				}
				return
			}

			for _, image := range tt.images {
				assert.Equal(t, 1, strings.Count(output, image),
					"the command should contain the full image reference exactly once")
			}
			assert.NotContains(t, output, "Receive a full report for ")
		})
	}
}

func capturePrintImagesCommands(t *testing.T, images []string) string {
	t.Helper()

	output, err := os.CreateTemp(t.TempDir(), "image-commands-*.txt")
	require.NoError(t, err)
	defer output.Close()

	printImagesCommands(output, imageprinter.ImageScanSummary{Images: images})
	require.NoError(t, output.Sync())
	_, err = output.Seek(0, io.SeekStart)
	require.NoError(t, err)
	contents, err := io.ReadAll(output)
	require.NoError(t, err)
	return string(contents)
}

func capturePrintTopComponents(t *testing.T, summary imageprinter.ImageScanSummary) string {
	t.Helper()

	output, err := os.CreateTemp(t.TempDir(), "top-components-*.txt")
	require.NoError(t, err)
	defer output.Close()

	printTopComponents(output, summary)
	require.NoError(t, output.Sync())
	_, err = output.Seek(0, io.SeekStart)
	require.NoError(t, err)
	contents, err := io.ReadAll(output)
	require.NoError(t, err)
	return string(contents)
}

// TestPrintTopComponents_EmptySeverityMapKeepsTrailingDash is a regression
// test for #3450: the function assumed its output always ended in the
// trailing comma appended by the per-severity loop, and stripped the last
// character unconditionally. With no recorded severities that loop never
// runs, so it stripped the seed string's own trailing "-" instead, leaving
// a dangling space ("* pkg (1.0.0) " instead of "* pkg (1.0.0) -").
func TestPrintTopComponents_EmptySeverityMapKeepsTrailingDash(t *testing.T) {
	summary := imageprinter.ImageScanSummary{
		PackageScores: map[string]*imageprinter.PackageScore{
			"pkg": {Name: "pkg", Version: "1.0.0"}, // no MapSeverityToCVEsNumber entries
		},
	}

	got := capturePrintTopComponents(t, summary)

	assert.Contains(t, got, "pkg (1.0.0) -")
}

func TestPrintTopComponents_WithSeveritiesStripsTrailingComma(t *testing.T) {
	summary := imageprinter.ImageScanSummary{
		PackageScores: map[string]*imageprinter.PackageScore{
			"pkg": {
				Name:                    "pkg",
				Version:                 "1.0.0",
				MapSeverityToCVEsNumber: map[string]int{"Critical": 2},
			},
		},
	}

	got := capturePrintTopComponents(t, summary)

	assert.Contains(t, got, "pkg (1.0.0) - 2 Critical")
	assert.NotContains(t, got, "Critical,\n", "trailing comma before the newline must still be stripped when severities are present")
}

func TestGetWorkloadPrefixForCmd(t *testing.T) {
	tests := []struct {
		name      string
		namespace string
		kind      string
		name1     string
		want      string
	}{
		{
			name:      "non-empty namespace",
			namespace: "default",
			kind:      "pod",
			name1:     "test",
			want:      "namespace: default, name: test, kind: pod",
		},
		{
			name:      "empty namespace",
			namespace: "",
			kind:      "pod",
			name1:     "test",
			want:      "name: test, kind: pod",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getWorkloadPrefixForCmd(tt.namespace, tt.kind, tt.name1); got != tt.want {
				t.Errorf("getWorkloadPrefixForCmd() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetTopWorkloadsTitle(t *testing.T) {
	title := getTopWorkloadsTitle(0)
	assert.Equal(t, "", title)

	title = getTopWorkloadsTitle(1)
	assert.Equal(t, "Highest-stake workloads", title)

	title = getTopWorkloadsTitle(2)
	assert.Equal(t, "Highest-stake workloads", title)

	title = getTopWorkloadsTitle(10)
	assert.Equal(t, "Highest-stake workloads", title)
}

func TestGetSeverityToSummaryMap(t *testing.T) {
	tests := []struct {
		name           string
		summaryDetails imageprinter.ImageScanSummary
		expected       map[string]imageprinter.SeveritySummary
		verboseMode    bool
	}{
		{
			name: "without merging",
			summaryDetails: imageprinter.ImageScanSummary{
				MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{
					"High": {
						NumberOfCVEs:        10,
						NumberOfFixableCVEs: 2,
					},
					"Low": {
						NumberOfCVEs:        5,
						NumberOfFixableCVEs: 1,
					},
					"Negligible": {
						NumberOfCVEs:        3,
						NumberOfFixableCVEs: 0,
					},
				},
			},
			verboseMode: true,
			expected: map[string]imageprinter.SeveritySummary{
				"High": {
					NumberOfCVEs:        10,
					NumberOfFixableCVEs: 2,
				},
				"Low": {
					NumberOfCVEs:        5,
					NumberOfFixableCVEs: 1,
				},
				"Negligible": {
					NumberOfCVEs:        3,
					NumberOfFixableCVEs: 0,
				},
			},
		},
		{
			name: "with merging",
			summaryDetails: imageprinter.ImageScanSummary{
				MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{
					"Critical": {
						NumberOfCVEs:        15,
						NumberOfFixableCVEs: 2,
					},
					"High": {
						NumberOfCVEs:        10,
						NumberOfFixableCVEs: 2,
					},
					"Medium": {
						NumberOfCVEs:        5,
						NumberOfFixableCVEs: 1,
					},
					"Low": {
						NumberOfCVEs:        5,
						NumberOfFixableCVEs: 1,
					},
					"Negligible": {
						NumberOfCVEs:        3,
						NumberOfFixableCVEs: 0,
					},
				},
			},
			verboseMode: false,
			expected: map[string]imageprinter.SeveritySummary{
				"Critical": {
					NumberOfCVEs:        15,
					NumberOfFixableCVEs: 2,
				},
				"High": {
					NumberOfCVEs:        10,
					NumberOfFixableCVEs: 2,
				},
				"Medium": {
					NumberOfCVEs:        5,
					NumberOfFixableCVEs: 1,
				},
				"Other": {
					NumberOfCVEs:        8,
					NumberOfFixableCVEs: 1,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sevToSummaryMap := getSeverityToSummaryMap(tt.summaryDetails, tt.verboseMode)

			for k, v := range sevToSummaryMap {
				if v.NumberOfCVEs != tt.expected[k].NumberOfCVEs || v.NumberOfFixableCVEs != tt.expected[k].NumberOfFixableCVEs {
					t.Errorf("in test: %v, error for key %v, want: %v, have :%v", tt.name, k, tt.expected[k], v)
				}
			}
		})
	}
}

func TestFilterCVEsBySeverities(t *testing.T) {
	test := []struct {
		name         string
		cves         []imageprinter.CVE
		severities   []string
		expectedCVEs []imageprinter.CVE
	}{
		{
			name: "empty severities list",
			cves: []imageprinter.CVE{
				{
					Severity: "High",
					ID:       "CVE-2020-1234",
				},
			},
			severities:   []string{},
			expectedCVEs: []imageprinter.CVE{},
		},
		{
			name: "one severity",
			cves: []imageprinter.CVE{
				{
					Severity: "High",
					ID:       "CVE-2020-1234",
				},
				{
					Severity: "Medium",
					ID:       "CVE-2020-1235",
				},
			},
			severities: []string{"High"},
			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "High",
					ID:       "CVE-2020-1234",
				},
			},
		},
		{
			name: "multiple severities",
			cves: []imageprinter.CVE{
				{
					Severity: "High",
					ID:       "CVE-2020-1234",
				},
				{
					Severity: "Medium",
					ID:       "CVE-2020-1235",
				},
				{
					Severity: "Low",
					ID:       "CVE-2020-1236",
				},
			},
			severities: []string{"High", "Low"},
			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "High",
					ID:       "CVE-2020-1234",
				},
				{
					Severity: "Low",
					ID:       "CVE-2020-1236",
				},
			},
		},
		{
			name: "case insensitive and whitespace trimming",
			cves: []imageprinter.CVE{
				{
					Severity: " high ",
					ID:       "CVE-2020-1234",
				},
				{
					Severity: "MEDIUM",
					ID:       "CVE-2020-1235",
				},
				{
					Severity: "Low",
					ID:       "CVE-2020-1236",
				},
			},
			severities: []string{" HIGH", "medium "},
			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "High",
					ID:       "CVE-2020-1234",
				},
				{
					Severity: "Medium",
					ID:       "CVE-2020-1235",
				},
			},
		},
	}

	for _, tt := range test {
		t.Run(tt.name, func(t *testing.T) {
			filteredCVEs := filterCVEsBySeverities(tt.cves, tt.severities)

			for i := range filteredCVEs {
				if filteredCVEs[i].Severity != tt.expectedCVEs[i].Severity || filteredCVEs[i].ID != tt.expectedCVEs[i].ID {
					t.Errorf("filterCVEsBySeverities() = %v, want %v", filteredCVEs, tt.expectedCVEs)
				}
			}

		})
	}

}

func TestGetSortPackageScores(t *testing.T) {
	tests := []struct {
		name           string
		pkgScores      map[string]*imageprinter.PackageScore
		expectedResult []string
	}{
		{
			name: "Non-empty input",
			pkgScores: map[string]*imageprinter.PackageScore{
				"packageA": {
					Name:                    "packageA",
					Version:                 "1.0",
					Score:                   10,
					MapSeverityToCVEsNumber: map[string]int{},
				},
				"packageB": {
					Name:                    "packageB",
					Version:                 "2.0",
					Score:                   5,
					MapSeverityToCVEsNumber: map[string]int{},
				},
				"packageC": {
					Name:                    "packageC",
					Version:                 "3.0",
					Score:                   8,
					MapSeverityToCVEsNumber: map[string]int{},
				},
			},
			expectedResult: []string{"packageA", "packageC", "packageB"},
		},
		{
			name:           "Empty input",
			pkgScores:      map[string]*imageprinter.PackageScore{},
			expectedResult: []string{},
		},
		{
			name: "Non-empty input, same score",
			pkgScores: map[string]*imageprinter.PackageScore{
				"packageA": {
					Name:                    "packageA",
					Version:                 "1.0",
					Score:                   10,
					MapSeverityToCVEsNumber: map[string]int{},
				},
				"packageB": {
					Name:                    "packageB",
					Version:                 "2.0",
					Score:                   10,
					MapSeverityToCVEsNumber: map[string]int{},
				},
			},
			expectedResult: []string{"packageA", "packageB"},
		},
		{
			name: "Non-empty input, same score and same name tie-broken by map key",
			pkgScores: map[string]*imageprinter.PackageScore{
				"pkg:b": {
					Name:                    "openssl",
					Version:                 "2.0",
					Score:                   10,
					MapSeverityToCVEsNumber: map[string]int{},
				},
				"pkg:a": {
					Name:                    "openssl",
					Version:                 "1.0",
					Score:                   10,
					MapSeverityToCVEsNumber: map[string]int{},
				},
			},
			expectedResult: []string{"pkg:a", "pkg:b"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sortedNames := getSortPackageScores(tc.pkgScores)

			for i := range sortedNames {
				if sortedNames[i] != tc.expectedResult[i] {
					t.Errorf("Expected: %v, Got: %v", tc.expectedResult, sortedNames)
				}
			}
		})
	}
}

func TestAddEmptySeverities(t *testing.T) {
	tests := []struct {
		name           string
		summaryDetails map[string]*imageprinter.SeveritySummary
		expectedResult map[string]*imageprinter.SeveritySummary
		verboseMode    bool
	}{
		{
			name:        "Non-empty input",
			verboseMode: true,
			summaryDetails: map[string]*imageprinter.SeveritySummary{
				"High": {
					NumberOfCVEs:        10,
					NumberOfFixableCVEs: 2,
				},
				"Low": {
					NumberOfCVEs:        5,
					NumberOfFixableCVEs: 1,
				},
			},
			expectedResult: map[string]*imageprinter.SeveritySummary{
				"Critical": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"High": {
					NumberOfCVEs:        10,
					NumberOfFixableCVEs: 2,
				},
				"Medium": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Low": {
					NumberOfCVEs:        5,
					NumberOfFixableCVEs: 1,
				},
				"Negligible": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Unknown": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
			},
		},
		{
			name:           "Empty input",
			verboseMode:    true,
			summaryDetails: map[string]*imageprinter.SeveritySummary{},
			expectedResult: map[string]*imageprinter.SeveritySummary{
				"Critical": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"High": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Medium": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Low": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Negligible": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Unknown": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
			},
		},
		{
			name:        "Non-empty input, non-verbose mode",
			verboseMode: false,
			summaryDetails: map[string]*imageprinter.SeveritySummary{
				"Critical": {
					NumberOfCVEs:        1,
					NumberOfFixableCVEs: 2,
				},
			},
			expectedResult: map[string]*imageprinter.SeveritySummary{
				"Critical": {
					NumberOfCVEs:        1,
					NumberOfFixableCVEs: 2,
				},
				"High": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Medium": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Other": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
			},
		},
		{
			name:           "Empty input, non-verbose mode",
			verboseMode:    false,
			summaryDetails: map[string]*imageprinter.SeveritySummary{},
			expectedResult: map[string]*imageprinter.SeveritySummary{
				"Critical": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"High": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Medium": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
				"Other": {
					NumberOfCVEs:        0,
					NumberOfFixableCVEs: 0,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addEmptySeverities(tc.summaryDetails, tc.verboseMode)

			for k, v := range tc.summaryDetails {
				if v.NumberOfCVEs != tc.expectedResult[k].NumberOfCVEs || v.NumberOfFixableCVEs != tc.expectedResult[k].NumberOfFixableCVEs {
					t.Errorf("in test: %v, error for key %v, want: %v, have :%v", tc.name, k, tc.expectedResult[k], v)
				}
			}
		})
	}
}

func TestGetSortedCVEsBySeverity(t *testing.T) {
	tests := []struct {
		name           string
		severityToCVEs map[string]int
		expectedResult []string
	}{
		{
			name: "Unsorted input",
			severityToCVEs: map[string]int{
				"Critical": 2,
				"Medium":   2,
				"High":     2,
				"Unknown":  2,
				"Low":      2,
			},
			expectedResult: []string{"Critical", "High", "Medium", "Low", "Unknown"},
		},
		{
			name: "Sorted input",
			severityToCVEs: map[string]int{
				"Critical": 1,
				"High":     2,
				"Medium":   3,
				"Low":      4,
			},
			expectedResult: []string{"Critical", "High", "Medium", "Low"},
		},
		{
			name:           "Empty input",
			severityToCVEs: map[string]int{},
			expectedResult: []string{},
		},
		{
			name: "Severities with same rank are tie-broken alphabetically",
			severityToCVEs: map[string]int{
				"Unknown": 1,
				"Other":   2,
			},
			expectedResult: []string{"Other", "Unknown"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sortedCVEs := getSortedCVEsBySeverity(tc.severityToCVEs)

			for i := range sortedCVEs {
				if sortedCVEs[i] != tc.expectedResult[i] {
					t.Errorf("Expected: %v, Got: %v", tc.expectedResult, sortedCVEs)
				}
			}
		})
	}
}

func TestGetSortedSeverityKeys(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string]*imageprinter.SeveritySummary
		expected []string
	}{
		{
			name: "Standard severities ordered descending by rank",
			input: map[string]*imageprinter.SeveritySummary{
				"Low":      {NumberOfCVEs: 1},
				"Critical": {NumberOfCVEs: 5},
				"High":     {NumberOfCVEs: 3},
				"Medium":   {NumberOfCVEs: 2},
			},
			expected: []string{"Critical", "High", "Medium", "Low"},
		},
		{
			name: "Equal rank severities tie-broken alphabetically",
			input: map[string]*imageprinter.SeveritySummary{
				"Unknown": {NumberOfCVEs: 1},
				"Other":   {NumberOfCVEs: 2},
			},
			expected: []string{"Other", "Unknown"},
		},
		{
			name:     "Empty map",
			input:    map[string]*imageprinter.SeveritySummary{},
			expected: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := getSortedSeverityKeys(tc.input)
			assert.Equal(t, tc.expected, got)
		})
	}
}

func TestGetFilteredCVEs(t *testing.T) {
	tests := []struct {
		name         string
		cves         []imageprinter.CVE
		expectedCVEs []imageprinter.CVE
	}{
		{
			name: "High and Critical",
			cves: []imageprinter.CVE{
				{
					Severity: "High",
				},
				{
					Severity: "Critical",
				},
				{
					Severity: "Medium",
				},
				{
					Severity: "Low",
				},
				{
					Severity: "Negligible",
				},
			},
			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "High",
				},
				{
					Severity: "Critical",
				},
			},
		},
		{
			name: "Only High",
			cves: []imageprinter.CVE{
				{
					Severity: "High",
				},
				{
					Severity: "Medium",
				}},
			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "High",
				},
			},
		},
		{
			name: "Only Critical",
			cves: []imageprinter.CVE{
				{
					Severity: "Critical",
				},
				{
					Severity: "Medium",
				}},
			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "Critical",
				},
			},
		},
		{
			name: "No High or Critical",
			cves: []imageprinter.CVE{
				{
					Severity: "Low",
				},
				{
					Severity: "Medium",
				}},

			expectedCVEs: []imageprinter.CVE{
				{
					Severity: "Medium",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			filteredCVEs := getFilteredCVEs(tc.cves)
			for _, cve := range filteredCVEs {
				found := false
				for _, expectedCVE := range tc.expectedCVEs {
					if cve.Severity == expectedCVE.Severity {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("Expected: %v, Got: %v", tc.expectedCVEs, filteredCVEs)
				}
			}
		})
	}
}

func TestGetFilteredCVEsKeepsKEV(t *testing.T) {
	tests := []struct {
		name string
		cves []imageprinter.CVE
		want []imageprinter.CVE
	}{
		{
			name: "KEV below High is kept alongside Critical and High",
			cves: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Critical"},
				{ID: "CVE-2", Severity: "Medium", KEV: true},
				{ID: "CVE-3", Severity: "Medium"},
				{ID: "CVE-4", Severity: "Low", KEV: true},
				{ID: "CVE-5", Severity: "High"},
			},
			want: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Critical"},
				{ID: "CVE-2", Severity: "Medium", KEV: true},
				{ID: "CVE-4", Severity: "Low", KEV: true},
				{ID: "CVE-5", Severity: "High"},
			},
		},
		{
			name: "a low KEV does not hide the Medium fallback",
			cves: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Medium"},
				{ID: "CVE-2", Severity: "Low", KEV: true},
				{ID: "CVE-3", Severity: "Low"},
			},
			want: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Medium"},
				{ID: "CVE-2", Severity: "Low", KEV: true},
			},
		},
		{
			name: "without KEV the filter is unchanged",
			cves: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "High"},
				{ID: "CVE-2", Severity: "Medium"},
			},
			want: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "High"},
			},
		},
		{
			name: "case insensitive and whitespace-padded severities in getFilteredCVEs",
			cves: []imageprinter.CVE{
				{ID: "CVE-1", Severity: " critical "},
				{ID: "CVE-2", Severity: "HIGH"},
				{ID: "CVE-3", Severity: "low"},
			},
			want: []imageprinter.CVE{
				{ID: "CVE-1", Severity: "Critical"},
				{ID: "CVE-2", Severity: "High"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, getFilteredCVEs(tt.cves))
		})
	}
}

func TestCanonicalSeverity(t *testing.T) {
	assert.Equal(t, "Critical", canonicalSeverity(" critical "))
	assert.Equal(t, "High", canonicalSeverity("HIGH"))
	assert.Equal(t, "Medium", canonicalSeverity("medium"))
	assert.Equal(t, "Low", canonicalSeverity("  low  "))
	assert.Equal(t, "Negligible", canonicalSeverity("NEGLIGIBLE"))
	assert.Equal(t, "Unknown", canonicalSeverity("  unknown  "))
	assert.Equal(t, "Custom", canonicalSeverity("Custom"))
}

// TestPrintTopComponents_PackageNameWithPercentVerbs guards against a
// regression where a pre-built package summary line was passed as the format
// argument to cautils.StarDisplay instead of as a %s value: a package name
// containing %-verbs (reachable from scanned image metadata) was silently
// corrupted by fmt's format-string interpretation instead of being printed
// literally.
func TestPrintTopComponents_PackageNameWithPercentVerbs(t *testing.T) {
	f, err := os.CreateTemp("", "print-top-components")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	name := "left-pad-%s-%d-leaked"
	summary := imageprinter.ImageScanSummary{
		PackageScores: map[string]*imageprinter.PackageScore{
			name: {
				Name:    name,
				Version: "1.0.0",
			},
		},
	}

	printTopComponents(f, summary)

	f.Seek(0, 0)
	got, err := io.ReadAll(f)
	if err != nil {
		panic(err)
	}

	assert.Contains(t, string(got), name, "package name must be printed literally, not interpreted as a format string")
}

func TestPrintComplianceScore(t *testing.T) {
	tests := []struct {
		name       string
		frameworks []reportsummary.IFrameworkSummary
		wantSub    []string
		notWantSub []string
	}{
		{
			name: "valid framework scores",
			frameworks: []reportsummary.IFrameworkSummary{
				&reportsummary.FrameworkSummary{Name: "nsa", ComplianceScore: 85.4},
				&reportsummary.FrameworkSummary{Name: "mitre", ComplianceScore: 100.0},
			},
			wantSub: []string{
				"nsa: 85.40%",
				"mitre: 100.00%",
			},
			notWantSub: []string{
				"N/A",
				"-1",
			},
		},
		{
			name: "uncalculated sentinel score -1.0",
			frameworks: []reportsummary.IFrameworkSummary{
				&reportsummary.FrameworkSummary{Name: "nsa", ComplianceScore: -1.0},
				&reportsummary.FrameworkSummary{Name: "mitre", ComplianceScore: 80.0},
			},
			wantSub: []string{
				"nsa: N/A",
				"mitre: 80.00%",
			},
			notWantSub: []string{
				"-1.00%",
				"-1%",
			},
		},
		{
			name: "fractional negative sentinel scores",
			frameworks: []reportsummary.IFrameworkSummary{
				&reportsummary.FrameworkSummary{Name: "nsa", ComplianceScore: -0.25},
				&reportsummary.FrameworkSummary{Name: "mitre", ComplianceScore: -0.5},
			},
			wantSub: []string{
				"nsa: N/A",
				"mitre: N/A",
			},
			notWantSub: []string{
				"-0.25%",
				"-0.50%",
				"-1%",
				"0.00%",
			},
		},
		{
			name: "genuine zero score",
			frameworks: []reportsummary.IFrameworkSummary{
				&reportsummary.FrameworkSummary{Name: "nsa", ComplianceScore: 0.0},
			},
			wantSub: []string{
				"nsa: 0.00%",
			},
			notWantSub: []string{
				"N/A",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			printComplianceScore(&buf, tt.frameworks)
			got := buf.String()
			for _, want := range tt.wantSub {
				assert.Contains(t, got, want)
			}
			for _, notWant := range tt.notWantSub {
				assert.NotContains(t, got, notWant)
			}
		})
	}
}

func TestPrintNextSteps_PercentVerbsPreserved(t *testing.T) {
	f, err := os.CreateTemp("", "print-next-steps")
	require.NoError(t, err)
	defer f.Close()

	nextStep := "Increase memory request to at least 80% of limit (%s-%d)"
	printNextSteps(f, []string{nextStep}, false)

	_, err = f.Seek(0, 0)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	require.NoError(t, err)

	assert.Contains(t, string(got), nextStep, "next step text must be printed literally, not evaluated as format string")
}

func TestPrintImagesCommands_PercentVerbsPreserved(t *testing.T) {
	f, err := os.CreateTemp("", "print-images-commands")
	require.NoError(t, err)
	defer f.Close()

	img := "registry.example.com/repo:tag-100%cpu-%s"
	summary := imageprinter.ImageScanSummary{
		Images: []string{img},
	}
	printImagesCommands(f, summary)

	_, err = f.Seek(0, 0)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	require.NoError(t, err)

	assert.Contains(t, string(got), img, "image name must be printed literally, not evaluated as format string")
}

func TestGetSeverityToSummaryMap_NilAndCaseInsensitive(t *testing.T) {
	summary := imageprinter.ImageScanSummary{
		MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{
			"high":    {NumberOfCVEs: 2, NumberOfFixableCVEs: 1},
			"High":    {NumberOfCVEs: 3, NumberOfFixableCVEs: 2},
			"low":     {NumberOfCVEs: 4, NumberOfFixableCVEs: 1},
			"unknown": {NumberOfCVEs: 1, NumberOfFixableCVEs: 0},
			"Medium":  nil,
		},
	}

	nonVerbose := getSeverityToSummaryMap(summary, false)
	require.Contains(t, nonVerbose, "High")
	assert.Equal(t, 5, nonVerbose["High"].NumberOfCVEs)
	assert.Equal(t, 3, nonVerbose["High"].NumberOfFixableCVEs)
	require.Contains(t, nonVerbose, "Other")
	assert.Equal(t, 5, nonVerbose["Other"].NumberOfCVEs)
	assert.NotContains(t, nonVerbose, "low")
	assert.NotContains(t, nonVerbose, "unknown")
	assert.NotContains(t, nonVerbose, "high")

	verbose := getSeverityToSummaryMap(summary, true)
	require.Contains(t, verbose, "High")
	assert.Equal(t, 5, verbose["High"].NumberOfCVEs)
	require.Contains(t, verbose, "Low")
	assert.Equal(t, 4, verbose["Low"].NumberOfCVEs)
	require.Contains(t, verbose, "Unknown")
	assert.Equal(t, 1, verbose["Unknown"].NumberOfCVEs)
	require.Contains(t, verbose, "Medium")
	assert.Equal(t, 0, verbose["Medium"].NumberOfCVEs)
}

func TestPrintImageScanningSummary_NoImagesHeader(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "image-scanning-summary-*.txt")
	require.NoError(t, err)
	defer f.Close()

	summary := imageprinter.ImageScanSummary{
		CVEs: []imageprinter.CVE{{ID: "CVE-2024-0001", Severity: "High"}},
		MapsSeverityToSummary: map[string]*imageprinter.SeveritySummary{
			"High": {NumberOfCVEs: 1},
		},
	}
	printImageScanningSummary(f, summary, false)

	_, err = f.Seek(0, io.SeekStart)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	require.NoError(t, err)

	assert.NotContains(t, string(got), "Images:")
	assert.NotContains(t, string(got), "Image:")
}
