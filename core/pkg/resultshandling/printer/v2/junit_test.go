package printer

import (
	"bytes"
	"context"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/match"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var updateGolden = flag.Bool("update-golden", false, "regenerate JUnit golden fixture under testdata/")

func TestJunitPrinter(t *testing.T) {
	// Verbose mode off
	jp := NewJunitPrinter(false)
	assert.NotNil(t, jp)
	assert.Equal(t, false, jp.verbose)

	// Verbose mode on
	jp = NewJunitPrinter(true)
	assert.NotNil(t, jp)
	assert.Equal(t, true, jp.verbose)
}

func TestScore_Junit(t *testing.T) {
	tests := []struct {
		name  string
		score float32
		want  string
	}{
		{
			name:  "Score not an integer",
			score: 20.7,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 21\n",
		},
		{
			name:  "Fractional score below perfect",
			score: 99.5,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 99\n",
		},
		{
			name:  "Score less than 0",
			score: -20.0,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 0\n",
		},
		{
			name:  "Score greater than 100",
			score: 120.0,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 100\n",
		},
		{
			name:  "Score 50",
			score: 50.0,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 50\n",
		},
		{
			name:  "Zero Score",
			score: 0.0,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 0\n",
		},
		{
			name:  "Perfect Score",
			score: 100,
			want:  "\nOverall compliance-score (100- Excellent, 0- All failed): 100\n",
		},
	}

	jp := NewJunitPrinter(false)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a temporary file to capture output
			f, err := os.CreateTemp("", "score-output")
			if err != nil {
				panic(err)
			}
			defer f.Close()

			// Redirect stderr to the temporary file
			oldStderr := os.Stderr
			defer func() {
				os.Stderr = oldStderr
			}()
			os.Stderr = f

			// Print the score using the `Score` function
			jp.Score(tt.score)

			// Read the contents of the temporary file
			f.Seek(0, 0)
			got, err := io.ReadAll(f)
			if err != nil {
				panic(err)
			}
			assert.Equal(t, tt.want, string(got))
		})
	}
}

func TestTestSuites(t *testing.T) {
	results := cautils.NewOPASessionObjMock()
	junitTestSuites := testsSuites(results)

	assert.NotNil(t, junitTestSuites)
	assert.Equal(t, listTestsSuite(results), junitTestSuites.Suites)
	assert.Equal(t, results.Report.SummaryDetails.NumberOfControls().All(), junitTestSuites.Tests)
	assert.Equal(t, "Kubescape Scanning", junitTestSuites.Name)
}

func TestJunitExceptionActionsPreserveFailureSemantics(t *testing.T) {
	type finding struct {
		resourceID  string
		controlID   string
		controlName string
		action      *armotypes.PostureExceptionPolicyActions
	}

	disable := armotypes.Disable
	alertOnly := armotypes.AlertOnly
	findings := []finding{
		{resourceID: "disabled", controlID: "C-DISABLE", controlName: "Disabled finding", action: &disable},
		{resourceID: "acknowledged", controlID: "C-ALERT", controlName: "Acknowledged finding", action: &alertOnly},
		{resourceID: "unrelated", controlID: "C-OTHER", controlName: "Unrelated finding"},
	}

	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{Controls: reportsummary.ControlSummaries{}},
		},
		AllResources: map[string]workloadinterface.IMetadata{},
	}

	for _, finding := range findings {
		workload := exceptionsWorkload(t, "Pod", "default", finding.resourceID)
		result := resourcesresults.Result{
			ResourceID: finding.resourceID,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{
					ControlID: finding.controlID,
					Name:      finding.controlName,
					Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
						{Name: "failed-rule", Status: apis.StatusFailed},
					},
				},
			},
		}

		if finding.action != nil {
			policy := armotypes.PostureExceptionPolicy{
				PortalBase: armotypes.PortalBase{Name: "exception-" + finding.resourceID},
				Actions:    []armotypes.PostureExceptionPolicyActions{*finding.action},
				Resources: []identifiers.PortalDesignator{
					{
						DesignatorType: identifiers.DesignatorAttributes,
						Attributes: map[string]string{
							identifiers.AttributeKind:      "Pod",
							identifiers.AttributeNamespace: "default",
							identifiers.AttributeName:      finding.resourceID,
						},
					},
				},
				PosturePolicies: []armotypes.PosturePolicy{{ControlID: finding.controlID}},
			}
			result.SetExceptions(workload, []armotypes.PostureExceptionPolicy{policy}, "", map[string]reporthandling.Control{finding.controlID: {}})
		}

		session.AllResources[finding.resourceID] = workload
		session.Report.Results = append(session.Report.Results, result)
		session.Report.SummaryDetails.Controls[finding.controlID] = reportsummary.ControlSummary{
			ControlID: finding.controlID,
			Name:      finding.controlName,
		}
	}

	session.Report.InitializeSummary()
	suites := testsSuites(session)
	require.Len(t, suites.Suites, 1)
	assert.Equal(t, 3, suites.Suites[0].Tests)
	assert.Equal(t, 2, suites.Suites[0].Failures)

	testCases := map[string]JUnitTestCase{}
	for _, testCase := range suites.Suites[0].TestCases {
		testCases[testCase.Name] = testCase
	}
	require.Contains(t, testCases, "Disabled finding")
	require.Contains(t, testCases, "Acknowledged finding")
	require.Contains(t, testCases, "Unrelated finding")
	assert.Nil(t, testCases["Disabled finding"].Failure, "disable must remove the JUnit failure")
	assert.NotNil(t, testCases["Acknowledged finding"].Failure, "alertOnly must remain a JUnit failure")
	assert.NotNil(t, testCases["Unrelated finding"].Failure, "unrelated findings must remain JUnit failures")
}

func TestJunitActionPrintCombinedScanIncludesPostureAndImages(t *testing.T) {
	postureControlID := "C-COMBINED"
	postureSession := cautils.NewOPASessionObjMock()
	postureSession.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				postureControlID: {
					ControlID:  postureControlID,
					Name:       "Combined posture control",
					Status:     apis.StatusFailed,
					StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed},
				},
			},
		},
	}

	imageMatch := func(id, severity string) match.Match {
		return match.Match{
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: id, Namespace: "nvd"},
				Metadata:  &vulnerability.Metadata{ID: id, Severity: severity},
			},
			Package: grypepkg.Package{
				ID:      grypepkg.ID("pkg-" + id),
				Name:    "pkg-" + id,
				Version: "1.0.0",
			},
		}
	}
	imageScanData := []cautils.ImageScanData{
		{
			Image:   "combined:first",
			Matches: match.NewMatches(imageMatch("CVE-COMBINED", "High")),
		},
		{
			Image:    "combined:second",
			Platform: "linux/arm64",
			Matches:  match.NewMatches(imageMatch("CVE-COMBINED-SECOND", "Critical")),
		},
	}

	outputPath := filepath.Join(t.TempDir(), "combined.xml")
	jp := NewJunitPrinter(false)
	require.NoError(t, jp.SetWriter(context.Background(), outputPath))
	require.NoError(t, jp.ActionPrint(context.Background(), postureSession, imageScanData))
	require.NoError(t, jp.writer.Close())

	raw, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	var got JUnitTestSuites
	require.NoError(t, xml.Unmarshal(raw, &got))
	require.Len(t, got.Suites, 3)
	assert.Equal(t, "Kubescape Scanning", got.Name)
	assert.Equal(t, []string{"kubescape", "combined:first", "combined:second [linux/arm64]"}, []string{
		got.Suites[0].Name,
		got.Suites[1].Name,
		got.Suites[2].Name,
	})
	require.Len(t, got.Suites[2].Properties, 2)
	assert.Equal(t, JUnitProperty{Name: "image", Value: "combined:second"}, got.Suites[2].Properties[0])
	assert.Equal(t, JUnitProperty{Name: "platform", Value: "linux/arm64"}, got.Suites[2].Properties[1])
	require.Len(t, got.Suites[2].TestCases, 1)
	assert.Equal(t, "combined:second [linux/arm64]", got.Suites[2].TestCases[0].Classname)
	require.NotNil(t, got.Suites[2].TestCases[0].Failure)
	assert.Contains(t, got.Suites[2].TestCases[0].Failure.Contents, "Platform: linux/arm64")
	assert.Equal(t, []int{0, 1, 2}, []int{got.Suites[0].ID, got.Suites[1].ID, got.Suites[2].ID})
	assert.Equal(t, 1, got.Suites[0].Tests)
	assert.Equal(t, 1, got.Suites[0].Failures)
	assert.Equal(t, 3, got.Tests)
	assert.Equal(t, 3, got.Failures)
	var sumSkipped int
	for _, suite := range got.Suites {
		sumSkipped += suite.Skipped
	}
	assert.Equal(t, sumSkipped, got.Skipped)
	assert.Zero(t, got.Errors)
	assert.Contains(t, string(raw), "Combined posture control")
	assert.Contains(t, string(raw), "CVE-COMBINED")
	assert.Contains(t, string(raw), "CVE-COMBINED-SECOND")
}

func TestImageTestsSuitesUsesPlatformAwareTargets(t *testing.T) {
	imageMatch := func(id, severity, packageName string) match.Match {
		return match.Match{
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: id, Namespace: "nvd"},
				Metadata:  &vulnerability.Metadata{ID: id, Severity: severity},
				Fix: vulnerability.Fix{
					Versions: []string{"2.0.0"},
					State:    vulnerability.FixStateFixed,
				},
			},
			Package: grypepkg.Package{
				ID:      grypepkg.ID(packageName),
				Name:    packageName,
				Version: "1.0.0",
			},
		}
	}

	imageScanData := []cautils.ImageScanData{
		{
			Image:    "registry.example.com/app:v1",
			Platform: "linux/amd64",
			Matches:  match.NewMatches(imageMatch("CVE-PLATFORM-AMD64", "High", "openssl")),
		},
		{
			Image:    "registry.example.com/app:v1",
			Platform: "linux/arm64",
			Matches:  match.NewMatches(imageMatch("CVE-PLATFORM-ARM64", "Critical", "glibc")),
		},
		{
			Image:   "registry.example.com/sidecar:v1",
			Matches: match.NewMatches(imageMatch("CVE-SIDECAR", "Low", "busybox")),
		},
	}

	got := imageTestsSuites(imageScanData)

	require.Len(t, got.Suites, 3)
	assert.Equal(t, "Kubescape Image Scanning", got.Name)
	assert.Equal(t, 3, got.Tests)
	assert.Equal(t, 3, got.Failures)
	assert.Zero(t, got.Errors)

	assert.Equal(t, []string{
		"registry.example.com/app:v1 [linux/amd64]",
		"registry.example.com/app:v1 [linux/arm64]",
		"registry.example.com/sidecar:v1",
	}, []string{
		got.Suites[0].Name,
		got.Suites[1].Name,
		got.Suites[2].Name,
	})
	assert.Equal(t, []int{0, 1, 2}, []int{got.Suites[0].ID, got.Suites[1].ID, got.Suites[2].ID})

	require.Len(t, got.Suites[0].Properties, 2)
	assert.Equal(t, JUnitProperty{Name: "image", Value: "registry.example.com/app:v1"}, got.Suites[0].Properties[0])
	assert.Equal(t, JUnitProperty{Name: "platform", Value: "linux/amd64"}, got.Suites[0].Properties[1])
	require.Len(t, got.Suites[1].Properties, 2)
	assert.Equal(t, JUnitProperty{Name: "image", Value: "registry.example.com/app:v1"}, got.Suites[1].Properties[0])
	assert.Equal(t, JUnitProperty{Name: "platform", Value: "linux/arm64"}, got.Suites[1].Properties[1])
	require.Len(t, got.Suites[2].Properties, 1)
	assert.Equal(t, JUnitProperty{Name: "image", Value: "registry.example.com/sidecar:v1"}, got.Suites[2].Properties[0])

	for i, suite := range got.Suites {
		require.Len(t, suite.TestCases, 1, "suite %d", i)
		assert.Equal(t, suite.Name, suite.TestCases[0].Classname)
		require.NotNil(t, suite.TestCases[0].Failure)
	}
	assert.Contains(t, got.Suites[0].TestCases[0].Failure.Contents, "Platform: linux/amd64")
	assert.Contains(t, got.Suites[1].TestCases[0].Failure.Contents, "Platform: linux/arm64")
	assert.NotContains(t, got.Suites[2].TestCases[0].Failure.Contents, "Platform:")
}

func TestJunitActionPrintImageScanKeepsMultiArchSuitesDistinct(t *testing.T) {
	imageMatch := func(id, packageName string) match.Match {
		return match.Match{
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: id, Namespace: "nvd"},
				Metadata:  &vulnerability.Metadata{ID: id, Severity: "High"},
			},
			Package: grypepkg.Package{
				ID:      grypepkg.ID(packageName),
				Name:    packageName,
				Version: "1.0.0",
			},
		}
	}

	imageScanData := []cautils.ImageScanData{
		{
			Image:    "registry.example.com/app:v1",
			Platform: "linux/amd64",
			Matches:  match.NewMatches(imageMatch("CVE-A", "openssl")),
		},
		{
			Image:    "registry.example.com/app:v1",
			Platform: "linux/arm64",
			Matches:  match.NewMatches(imageMatch("CVE-B", "glibc")),
		},
	}

	outputPath := filepath.Join(t.TempDir(), "images.xml")
	jp := NewJunitPrinter(false)
	require.NoError(t, jp.SetWriter(context.Background(), outputPath))
	require.NoError(t, jp.ActionPrint(context.Background(), nil, imageScanData))
	require.NoError(t, jp.writer.Close())

	raw, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	var got JUnitTestSuites
	require.NoError(t, xml.Unmarshal(raw, &got))
	require.Len(t, got.Suites, 2)
	assert.Equal(t, "Kubescape Image Scanning", got.Name)
	assert.Equal(t, 2, got.Tests)
	assert.Equal(t, 2, got.Failures)
	var sumSkipped int
	for _, suite := range got.Suites {
		sumSkipped += suite.Skipped
	}
	assert.Equal(t, sumSkipped, got.Skipped)
	assert.Equal(t, "registry.example.com/app:v1 [linux/amd64]", got.Suites[0].Name)
	assert.Equal(t, "registry.example.com/app:v1 [linux/arm64]", got.Suites[1].Name)
	assert.NotEqual(t, got.Suites[0].Name, got.Suites[1].Name)
	assert.Contains(t, string(raw), `name="image" value="registry.example.com/app:v1"`)
	assert.Contains(t, string(raw), `name="platform" value="linux/amd64"`)
	assert.Contains(t, string(raw), `name="platform" value="linux/arm64"`)
}

func TestJunitActionPrintImageScanDistinguishesPackageVersions(t *testing.T) {
	const advisory = "CVE-TEST"
	const image = "registry.example.com/app:v1"
	matches := match.NewMatches()
	for _, version := range []string{"1.0.0", "1.1.0", ""} {
		matches.Add(match.Match{
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: advisory, Namespace: "nvd"},
			},
			Package: grypepkg.Package{ID: grypepkg.ID("pkg-" + version), Name: "pkg", Version: version},
		})
	}

	ctx := context.Background()
	outputPath := filepath.Join(t.TempDir(), "images.xml")
	jp := NewJunitPrinter(false)
	require.NoError(t, jp.SetWriter(ctx, outputPath))
	require.NoError(t, jp.ActionPrint(ctx, nil, []cautils.ImageScanData{{Image: image, Matches: matches}}))
	require.NoError(t, jp.CloseWriter())

	raw, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	var got JUnitTestSuites
	require.NoError(t, xml.Unmarshal(raw, &got))
	require.Len(t, got.Suites, 1)
	assert.Equal(t, 3, got.Failures)
	var names []string
	for _, testCase := range got.Suites[0].TestCases {
		assert.Equal(t, image, testCase.Classname)
		assert.NotNil(t, testCase.Failure)
		names = append(names, testCase.Name)
	}
	assert.ElementsMatch(t, []string{
		advisory + " (pkg) [1.0.0]",
		advisory + " (pkg) [1.1.0]",
		advisory + " (pkg)",
	}, names)
}

func TestImageTestCasesIncludesVEXDetails(t *testing.T) {
	cases := imageTestCases([]imageprinter.CVE{
		{
			ID:               "CVE-2026-1234",
			Severity:         "High",
			Package:          "openssl",
			Version:          "1.0.0",
			FixedState:       "not-fixed",
			Image:            "registry.example.com/app:v1",
			VexStatus:        "not_affected",
			VexJustification: "component_not_present",
		},
	}, "")

	require.Len(t, cases, 1)
	require.NotNil(t, cases[0].Failure)
	assert.Contains(t, cases[0].Failure.Contents, "VEX Status: not_affected")
	assert.Contains(t, cases[0].Failure.Contents, "VEX Justification: component_not_present")
}

func TestImageTestCasesIncludesKEVAndEPSS(t *testing.T) {
	cases := imageTestCases([]imageprinter.CVE{
		{
			ID:       "CVE-2020-15999",
			Severity: "Medium",
			Package:  "freetype",
			Version:  "2.9.1",
			Image:    "nginx:1.17.0",
			KEV:      true,
			KEVKnown: true,
			EPSS:     &imageprinter.EPSS{Score: 0.639, Percentile: 0.99},
		},
		{
			ID:       "CVE-2026-0003",
			Severity: "Critical",
			Package:  "openssl",
			Version:  "1.0.0",
			Image:    "nginx:1.17.0",
			KEVKnown: true,
		},
		{
			ID:      "CVE-2026-0004",
			Package: "zlib",
			Version: "1.2.11",
			Image:   "nginx:1.17.0",
		},
	}, "")

	require.Len(t, cases, 3)
	assert.Equal(t, "CVE: CVE-2020-15999\nPackage: freetype\nVersion: 2.9.1\nSeverity: Medium\nKEV: yes\nEPSS: 63.9% (99th)\nno fix available",
		cases[0].Failure.Contents)
	assert.Contains(t, cases[1].Failure.Contents, "\nKEV: no\nEPSS: N/A\n")
	assert.Contains(t, cases[2].Failure.Contents, "\nKEV: unknown\nEPSS: N/A\n")
}

// TestImageTestsSuitesReadsKEVAndEPSSFromMatches pins that the JUnit report
// takes the exploitability data from the scan's matches.
func TestImageTestsSuitesReadsKEVAndEPSSFromMatches(t *testing.T) {
	suites := imageTestsSuites([]cautils.ImageScanData{{
		Image: "nginx:1.17.0",
		Matches: match.NewMatches(match.Match{
			Package: grypepkg.Package{ID: "pkg-1", Name: "freetype", Version: "2.9.1"},
			Vulnerability: vulnerability.Vulnerability{Metadata: &vulnerability.Metadata{
				ID:             "CVE-2020-15999",
				Severity:       "Medium",
				KnownExploited: []vulnerability.KnownExploited{{CVE: "CVE-2020-15999"}},
				EPSS:           []vulnerability.EPSS{{CVE: "CVE-2020-15999", EPSS: 0.639, Percentile: 0.99}},
			}},
		}),
	}})

	require.Len(t, suites.Suites, 1)
	require.Len(t, suites.Suites[0].TestCases, 1)
	assert.Contains(t, suites.Suites[0].TestCases[0].Failure.Contents, "\nKEV: yes\nEPSS: 63.9% (99th)\n")
}

func TestListTestSuites(t *testing.T) {
	// Non empty OPASessionObj
	results := cautils.NewOPASessionObjMock()
	testsSuites := listTestsSuite(results)

	if assert.Len(t, testsSuites, 1) {
		// Timestamp is generated from time.Now() when the report has no
		// generation time set, so just assert it parses as ISO 8601 and zero it
		// out before comparing the rest of the struct.
		_, err := time.Parse("2006-01-02T15:04:05Z", testsSuites[0].Timestamp)
		assert.NoError(t, err, "timestamp should be ISO 8601")
		testsSuites[0].Timestamp = ""
	}

	expectedTestSuites := []JUnitTestSuite{
		{
			XMLName:  xml.Name{Space: "", Local: ""},
			Tests:    0,
			Name:     "kubescape",
			Errors:   0,
			Failures: 0,
			Hostname: "",
			ID:       0,
			Skipped:  0,
			Time:     "",
			Properties: []JUnitProperty{
				{Name: "complianceScore", Value: "0.00"},
			},
			TestCases: []JUnitTestCase(nil),
		},
	}

	assert.Equal(t, expectedTestSuites, testsSuites)
}

func TestProperties(t *testing.T) {
	tests := []struct {
		name             string
		score            float32
		expectedProperty []JUnitProperty
	}{
		{
			name:  "Score not an integer",
			score: 20.7,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: fmt.Sprintf("%.2f", 20.7),
				},
			},
		},
		{
			name:  "Score less than 0",
			score: -20.0,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: fmt.Sprintf("%.2f", -20.0),
				},
			},
		},
		{
			name:  "Score greater than 100",
			score: 120.0,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: fmt.Sprintf("%.2f", 120.0),
				},
			},
		},
		{
			name:  "Score 50",
			score: 50.0,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: fmt.Sprintf("%.2f", 50.0),
				},
			},
		},
		{
			name:  "Zero Score",
			score: 0.0,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: fmt.Sprintf("%.2f", 0.0),
				},
			},
		},
		{
			name:  "Perfect Score",
			score: 100,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: fmt.Sprintf("%.2f", 100.0),
				},
			},
		},
		{
			name:  "Score near 100 does not round to 100.00",
			score: 99.996,
			expectedProperty: []JUnitProperty{
				{
					Name:  "complianceScore",
					Value: "99.99",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expectedProperty, properties(tt.score))
		})
	}
}

func TestTestCases_SkipMessage(t *testing.T) {
	tests := []struct {
		name      string
		subStatus apis.ScanningSubStatus
		innerInfo string
		wantMsg   string
	}{
		{
			name:      "not evaluated",
			subStatus: apis.SubStatusNotEvaluated,
			innerInfo: string(apis.SubStatusNotEvaluatedInfo),
			wantMsg:   "notEvaluated: " + string(apis.SubStatusNotEvaluatedInfo),
		},
		{
			name:      "not evaluated with missing GVRs reason",
			subStatus: apis.SubStatusNotEvaluated,
			innerInfo: "missing: apps/v1/deployments",
			wantMsg:   "notEvaluated: missing: apps/v1/deployments",
		},
		{
			name:      "not evaluated with policy skip reason",
			subStatus: apis.SubStatusNotEvaluated,
			innerInfo: "whole-cluster control C-0261 skipped by execution policy (policy: skip)",
			wantMsg:   "notEvaluated: whole-cluster control C-0261 skipped by execution policy (policy: skip)",
		},
		{
			name:      "configuration",
			subStatus: apis.SubStatusConfiguration,
			innerInfo: string(apis.SubStatusConfigurationInfo),
			wantMsg:   "configuration: " + string(apis.SubStatusConfigurationInfo),
		},
		{
			name:      "manual review",
			subStatus: apis.SubStatusManualReview,
			innerInfo: string(apis.SubStatusManualReviewInfo),
			wantMsg:   "manual review: " + string(apis.SubStatusManualReviewInfo),
		},
		{
			name:      "requires review",
			subStatus: apis.SubStatusRequiresReview,
			innerInfo: string(apis.SubStatusRequiresReviewInfo),
			wantMsg:   "requires review: " + string(apis.SubStatusRequiresReviewInfo),
		},
		{
			name:      "unknown substatus no info",
			subStatus: apis.SubStatusUnknown,
			innerInfo: "",
			wantMsg:   "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := cautils.NewOPASessionObjMock()
			results.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
				"C-0001": reportsummary.ControlSummary{
					ControlID: "C-0001",
					Name:      "test-control",
					StatusInfo: apis.StatusInfo{
						InnerStatus: apis.StatusSkipped,
						SubStatus:   tt.subStatus,
						InnerInfo:   tt.innerInfo,
					},
				},
			}

			cases := testsCases(results, &results.Report.SummaryDetails.Controls, "TestSuite")

			if assert.Len(t, cases, 1) {
				if tt.wantMsg == "" {
					if cases[0].SkipMessage != nil {
						assert.Equal(t, tt.wantMsg, cases[0].SkipMessage.Message)
					}
				} else {
					if assert.NotNil(t, cases[0].SkipMessage) {
						assert.Equal(t, tt.wantMsg, cases[0].SkipMessage.Message)
					}
				}
				assert.Nil(t, cases[0].Failure)
			}
		})
	}
}

func TestSetWriter_Junit(t *testing.T) {
	tests := []struct {
		name       string
		outputFile string
		expected   string
	}{
		{
			name:       "Output file name contains doesn't contain any extension",
			outputFile: "customFilename",
			expected:   "customFilename.xml",
		},
		{
			name:       "Output file name contains .xml",
			outputFile: "customFilename.xml",
			expected:   "customFilename.xml",
		},
		{
			name:       "Output file name is empty",
			outputFile: "",
			expected:   "/dev/stdout",
		},
	}

	jp := NewJunitPrinter(false)
	ctx := context.Background()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			jp.SetWriter(ctx, tt.outputFile)
			assert.Equal(t, tt.expected, jp.writer.Name())
		})
	}
}

func TestBuildSkipMessage(t *testing.T) {
	tests := []struct {
		name     string
		status   apis.IStatus
		expected string
	}{
		{
			name:     "nil status returns empty string",
			status:   nil,
			expected: "",
		},
		{
			name:     "configuration substatus with InnerInfo",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusConfiguration, InnerInfo: "control not configured"},
			expected: "configuration: control not configured",
		},
		{
			name:     "irrelevant substatus no InnerInfo",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusIrrelevant},
			expected: "irrelevant",
		},
		{
			name:     "manual review substatus with InnerInfo",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusManualReview, InnerInfo: "requires manual check"},
			expected: "manual review: requires manual check",
		},
		{
			name:     "notEvaluated substatus with InnerInfo",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusNotEvaluated, InnerInfo: "not evaluated"},
			expected: "notEvaluated: not evaluated",
		},
		{
			name:     "notEvaluated substatus with missing GVRs",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusNotEvaluated, InnerInfo: "missing: apps/v1/deployments"},
			expected: "notEvaluated: missing: apps/v1/deployments",
		},
		{
			name:     "notEvaluated substatus with policy skip reason",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusNotEvaluated, InnerInfo: "whole-cluster control C-0261 skipped by execution policy (policy: skip)"},
			expected: "notEvaluated: whole-cluster control C-0261 skipped by execution policy (policy: skip)",
		},
		{
			name:     "requires review substatus no InnerInfo",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: apis.SubStatusRequiresReview},
			expected: "requires review",
		},
		{
			name:     "empty subStatus with InnerInfo returns only InnerInfo",
			status:   &apis.StatusInfo{InnerStatus: apis.StatusSkipped, SubStatus: "", InnerInfo: "some detail"},
			expected: "some detail",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildSkipMessage(tt.status)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestCoverageProperties(t *testing.T) {
	tests := []struct {
		name     string
		coverage cautils.ScanCoverage
		expected []JUnitProperty
	}{
		{
			name:     "Zero total controls returns nil",
			coverage: cautils.ScanCoverage{TotalControls: 0},
			expected: nil,
		},
		{
			name: "Full coverage not degraded",
			coverage: cautils.ScanCoverage{
				CoverageScore:     100.0,
				EvaluatedControls: 10,
				TotalControls:     10,
				Degraded:          false,
			},
			expected: []JUnitProperty{
				{Name: "coverageScore", Value: "100.00"},
				{Name: "evaluatedControls", Value: "10"},
				{Name: "totalControls", Value: "10"},
				{Name: "degraded", Value: "false"},
			},
		},
		{
			name: "Degraded coverage with skipped controls",
			coverage: cautils.ScanCoverage{
				CoverageScore:     85.5,
				EvaluatedControls: 17,
				TotalControls:     20,
				Degraded:          true,
			},
			expected: []JUnitProperty{
				{Name: "coverageScore", Value: "85.50"},
				{Name: "evaluatedControls", Value: "17"},
				{Name: "totalControls", Value: "20"},
				{Name: "degraded", Value: "true"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := coverageProperties(tt.coverage)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestListTestsSuite_IncludesCoverageProperties(t *testing.T) {
	results := cautils.NewOPASessionObjMock()
	results.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.0,
		EvaluatedControls: 17,
		TotalControls:     20,
		Degraded:          true,
	}

	suites := listTestsSuite(results)
	require.NotEmpty(t, suites)
	suite := suites[0]

	propertyMap := make(map[string]string)
	for _, prop := range suite.Properties {
		propertyMap[prop.Name] = prop.Value
	}

	assert.Equal(t, "85.00", propertyMap["coverageScore"])
	assert.Equal(t, "17", propertyMap["evaluatedControls"])
	assert.Equal(t, "20", propertyMap["totalControls"])
	assert.Equal(t, "true", propertyMap["degraded"])
	assert.Contains(t, propertyMap, "complianceScore")
}

// TestListTestsSuite_IncludesNotEvaluatedControls verifies that unevaluated controls
// from ScanCoverage.NotEvaluatedControls are emitted as skipped testcases in control scans.
func TestListTestsSuite_IncludesNotEvaluatedControls(t *testing.T) {
	results := cautils.NewOPASessionObjMock()
	results.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.0,
		EvaluatedControls: 17,
		TotalControls:     20,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "C-0172",
				Reason:    "missing: rbac.authorization.k8s.io/clusterroles",
			},
		},
	}

	suites := listTestsSuite(results)
	require.NotEmpty(t, suites)
	suite := suites[0]

	// Find the testcase for C-0172
	var found bool
	for _, tc := range suite.TestCases {
		if tc.Classname == "Kubescape/C-0172" {
			found = true
			require.NotNil(t, tc.SkipMessage)
			assert.Equal(t, "missing: rbac.authorization.k8s.io/clusterroles", tc.SkipMessage.Message)
		}
	}
	assert.True(t, found, "unevaluated control C-0172 must be emitted as a skipped testcase")
	assert.Equal(t, len(suite.TestCases), suite.Tests, "suite.Tests must equal len(suite.TestCases)")

	var skippedCount int
	for _, tc := range suite.TestCases {
		if tc.SkipMessage != nil {
			skippedCount++
		}
	}
	assert.Equal(t, skippedCount, suite.Skipped, "suite.Skipped must match testcases with SkipMessage")
}

// TestListTestsSuite_FrameworkScanWithNotEvaluatedControls verifies that unevaluated
// controls are associated with their framework and emitted with their diagnostic reason.
func TestListTestsSuite_FrameworkScanWithNotEvaluatedControls(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Policies = []reporthandling.Framework{
		{
			PortalBase: armotypes.PortalBase{Name: "NSA"},
			Controls: []reporthandling.Control{
				{
					PortalBase: armotypes.PortalBase{Name: "Anonymous auth"},
					ControlID:  "C-0001",
				},
				{
					PortalBase: armotypes.PortalBase{Name: "Cluster roles binding"},
					ControlID:  "C-0172",
				},
			},
		},
	}
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Frameworks: []reportsummary.FrameworkSummary{
				{
					Name: "NSA",
					Controls: reportsummary.ControlSummaries{
						"C-0001": reportsummary.ControlSummary{
							ControlID: "C-0001",
							Name:      "Anonymous auth",
							Status:    apis.StatusPassed,
						},
					},
				},
			},
		},
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 1,
		TotalControls:     2,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "C-0172",
				Reason:    "missing: rbac.authorization.k8s.io/clusterroles",
			},
		},
	}

	suites := listTestsSuite(session)
	require.Len(t, suites, 1)
	suite := suites[0]
	assert.Equal(t, "NSA", suite.Name)
	assert.Equal(t, 2, suite.Tests)
	assert.Equal(t, 1, suite.Skipped)
	assert.Equal(t, 0, suite.Failures)

	var foundSkipped bool
	for _, tc := range suite.TestCases {
		if tc.Classname == "NSA/C-0172" {
			foundSkipped = true
			assert.Equal(t, "Cluster roles binding", tc.Name)
			require.NotNil(t, tc.SkipMessage)
			assert.Equal(t, "missing: rbac.authorization.k8s.io/clusterroles", tc.SkipMessage.Message)
		}
	}
	assert.True(t, foundSkipped, "C-0172 must be emitted in NSA suite with skip reason")
}

// TestListTestsSuite_MultiFrameworkWithoutPoliciesNoDuplicateFallback verifies that
// in multi-framework scans where Policies metadata is absent, controls already present
// in framework cases (e.g. passed in Framework A, skipped in Framework B) are marked
// as assigned so the suite-0 unassigned fallback does not duplicate them into Framework A.
func TestListTestsSuite_MultiFrameworkWithoutPoliciesNoDuplicateFallback(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Policies = nil
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Frameworks: []reportsummary.FrameworkSummary{
				{
					Name: "Framework-A",
					Controls: reportsummary.ControlSummaries{
						"C-0001": reportsummary.ControlSummary{
							ControlID: "C-0001",
							Name:      "Control 1",
							Status:    apis.StatusPassed,
						},
					},
				},
				{
					Name: "Framework-B",
					Controls: reportsummary.ControlSummaries{
						"C-0002": reportsummary.ControlSummary{
							ControlID: "C-0002",
							Name:      "Control 2",
							Status:    apis.StatusSkipped,
							StatusInfo: apis.StatusInfo{
								InnerStatus: apis.StatusSkipped,
							},
						},
					},
				},
			},
		},
	}

	root := testsSuites(session)
	require.Len(t, root.Suites, 2)
	assert.Equal(t, 2, root.Tests, "total root tests must be 2, without duplicating C-0002 into Framework-A")
	assert.Equal(t, 1, root.Skipped, "total root skipped must be 1")
	assert.Equal(t, 0, root.Failures)

	suiteA := root.Suites[0]
	assert.Equal(t, "Framework-A", suiteA.Name)
	assert.Equal(t, 1, suiteA.Tests)
	assert.Equal(t, 0, suiteA.Skipped)
	require.Len(t, suiteA.TestCases, 1)
	assert.Equal(t, "Framework-A/C-0001", suiteA.TestCases[0].Classname)

	suiteB := root.Suites[1]
	assert.Equal(t, "Framework-B", suiteB.Name)
	assert.Equal(t, 1, suiteB.Tests)
	assert.Equal(t, 1, suiteB.Skipped)
	require.Len(t, suiteB.TestCases, 1)
	assert.Equal(t, "Framework-B/C-0002", suiteB.TestCases[0].Classname)
}

// TestListTestsSuite_MultiFrameworkPassedControlsWithUnmatchedCoverageControl verifies that
// when frameworks contain passed controls and ScanCoverage contains an unmatched unevaluated
// control (with absent Policies metadata), the unevaluated control is still retained by the
// suite-0 fallback rather than dropped due to map-size comparisons.
func TestListTestsSuite_MultiFrameworkPassedControlsWithUnmatchedCoverageControl(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Policies = nil
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Frameworks: []reportsummary.FrameworkSummary{
				{
					Name: "Framework-A",
					Controls: reportsummary.ControlSummaries{
						"C-0001": reportsummary.ControlSummary{
							ControlID: "C-0001",
							Name:      "Control 1",
							Status:    apis.StatusPassed,
						},
					},
				},
				{
					Name: "Framework-B",
					Controls: reportsummary.ControlSummaries{
						"C-0002": reportsummary.ControlSummary{
							ControlID: "C-0002",
							Name:      "Control 2",
							Status:    apis.StatusPassed,
						},
					},
				},
			},
		},
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     66.7,
		EvaluatedControls: 2,
		TotalControls:     3,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "C-0172",
				Reason:    "missing: rbac.authorization.k8s.io/clusterroles",
			},
		},
	}

	root := testsSuites(session)
	require.Len(t, root.Suites, 2)
	assert.Equal(t, 3, root.Tests, "total root tests must be 3 (2 passed + 1 unevaluated)")
	assert.Equal(t, 1, root.Skipped, "total root skipped must be 1")
	assert.Equal(t, 0, root.Failures)

	suiteA := root.Suites[0]
	assert.Equal(t, "Framework-A", suiteA.Name)
	assert.Equal(t, 2, suiteA.Tests)
	assert.Equal(t, 1, suiteA.Skipped)
	require.Len(t, suiteA.TestCases, 2)
	assert.Equal(t, "Framework-A/C-0001", suiteA.TestCases[0].Classname)
	assert.Equal(t, "Framework-A/C-0172", suiteA.TestCases[1].Classname)
	require.NotNil(t, suiteA.TestCases[1].SkipMessage)
	assert.Equal(t, "missing: rbac.authorization.k8s.io/clusterroles", suiteA.TestCases[1].SkipMessage.Message)
	assert.Equal(t, map[string]string{
		"coverageScore": "50.00", "evaluatedControls": "1", "totalControls": "2", "degraded": "true",
	}, coverageOf(suiteA), "the suite that reports the unevaluated control must count it")

	suiteB := root.Suites[1]
	assert.Equal(t, "Framework-B", suiteB.Name)
	assert.Equal(t, 1, suiteB.Tests)
	assert.Equal(t, 0, suiteB.Skipped)
	assert.Equal(t, map[string]string{
		"coverageScore": "100.00", "evaluatedControls": "1", "totalControls": "1", "degraded": "false",
	}, coverageOf(suiteB))
	require.Len(t, suiteB.TestCases, 1)
	assert.Equal(t, "Framework-B/C-0002", suiteB.TestCases[0].Classname)
}

// TestJunitOutputInvariants is a regression test for the bugs reported in
// issue #2099: counts mismatch, zero-time timestamps, missing XML prolog,
// string-typed Skipped attribute, multi-line failure messages, and empty
// attributes. It exercises the full ActionPrint path against a mock session
// populated from the shared mock_summaryDetails.json fixture and asserts the
// invariants standard JUnit parsers depend on.
func TestJunitOutputInvariants(t *testing.T) {
	mockSummary, err := mockSummaryDetails()
	require.NoError(t, err)

	session := cautils.NewOPASessionObjMock()
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: *mockSummary,
	}

	tmp, err := os.CreateTemp("", "junit-regression-*.xml")
	require.NoError(t, err)
	defer os.Remove(tmp.Name())

	jp := NewJunitPrinter(false)
	jp.writer = tmp
	jp.ActionPrint(context.Background(), session, nil)
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	// 4c — XML prolog present.
	assert.True(t, bytes.HasPrefix(raw, []byte("<?xml")), "output must start with XML prolog")

	// Round-trip through encoding/xml to ensure the document is well-formed.
	var got JUnitXML
	dec := xml.NewDecoder(bytes.NewReader(raw))
	require.NoError(t, dec.Decode(&got.TestSuites), "output must round-trip through encoding/xml")
	require.NotEmpty(t, got.TestSuites.Suites, "expected at least one <testsuite>")

	// 4a — Σ(children) == parent for tests, failures, errors. This is a
	// structural invariant any conformant JUnit document must satisfy; on the
	// single-framework fixture used here it is trivially true even under the
	// pre-fix code, so the *regression* of the deduplicated-parent bug is
	// covered by TestJunitMultiFrameworkSharedControl below, which fabricates
	// two frameworks sharing a control and asserts parent counts are derived
	// from the child suites rather than SummaryDetails.NumberOfControls().
	var sumTests, sumFailures, sumErrors int
	for _, s := range got.TestSuites.Suites {
		sumTests += s.Tests
		sumFailures += s.Failures
		sumErrors += s.Errors
	}
	assert.Equal(t, sumTests, got.TestSuites.Tests, "parent tests must equal sum of child tests")
	assert.Equal(t, sumFailures, got.TestSuites.Failures, "parent failures must equal sum of child failures")
	assert.Equal(t, sumErrors, got.TestSuites.Errors, "parent errors must equal sum of child errors")

	// 4b — Timestamp is ISO 8601, not Go's default zero time.
	for _, s := range got.TestSuites.Suites {
		assert.NotContains(t, s.Timestamp, "0001-01-01", "timestamp must not be Go zero time")
		_, perr := time.Parse("2006-01-02T15:04:05Z", s.Timestamp)
		assert.NoError(t, perr, "timestamp %q must be ISO 8601", s.Timestamp)
	}

	// 4d — Skipped is now typed as int; the marshaller no longer emits skipped="".
	assert.NotContains(t, string(raw), `skipped=""`, "skipped attribute must not be an empty string")

	// 4e — Failure body lives in chardata, not in a multi-line message attribute.
	for _, s := range got.TestSuites.Suites {
		for _, tc := range s.TestCases {
			if tc.Failure == nil {
				continue
			}
			assert.NotContains(t, tc.Failure.Message, "\n", "failure message attribute must not contain newlines")
			if strings.Contains(tc.Failure.Contents, "Remediation:") {
				// remediation detail must live in element body, not the attribute
				assert.NotContains(t, tc.Failure.Message, "Remediation:", "remediation belongs in the element body")
			}
		}
	}

	// 4f — Optional attributes are omitted when empty.
	assert.NotContains(t, string(raw), `hostname=""`, "empty hostname attribute should be omitted")
	assert.NotContains(t, string(raw), `time=""`, "empty time attribute should be omitted")

	// Sanity check: golden testdata fixture still exists alongside this test.
	_, statErr := os.Stat(filepath.Join("testdata", "mock_summaryDetails.json"))
	assert.NoError(t, statErr)
}

// TestJunitGoldenFile pins the marshalled JUnit output byte-for-byte against
// testdata/junit_golden.xml so future regressions of the issue #2099 fixes are
// caught at review time. A fixed ReportGenerationTime keeps the output
// deterministic; run with `go test -update-golden` to regenerate the fixture.
func TestJunitGoldenFile(t *testing.T) {
	mockSummary, err := mockSummaryDetails()
	require.NoError(t, err)

	session := cautils.NewOPASessionObjMock()
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails:       *mockSummary,
		ReportGenerationTime: time.Date(2024, 3, 14, 9, 15, 26, 0, time.UTC),
	}

	tmp, err := os.CreateTemp("", "junit-golden-*.xml")
	require.NoError(t, err)
	defer os.Remove(tmp.Name())

	jp := NewJunitPrinter(false)
	jp.writer = tmp
	jp.ActionPrint(context.Background(), session, nil)
	require.NoError(t, tmp.Close())

	got, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	goldenPath := filepath.Join("testdata", "junit_golden.xml")
	if *updateGolden {
		//nolint:gosec // this is a test file writing a golden file
		require.NoError(t, os.WriteFile(goldenPath, got, 0o600))
	}

	want, err := os.ReadFile(goldenPath)
	require.NoError(t, err, "golden fixture missing — run `go test -update-golden`")
	wantStr := strings.ReplaceAll(string(want), "\r\n", "\n")
	assert.Equal(t, wantStr, string(got), "marshalled JUnit output diverged from testdata/junit_golden.xml")

	// Also round-trip the golden file through encoding/xml and re-check the
	// invariants on the *stored* fixture so a hand-edited golden that breaks
	// JUnit semantics still fails the test.
	var doc JUnitXML
	require.NoError(t, xml.NewDecoder(bytes.NewReader(want)).Decode(&doc.TestSuites))
	require.True(t, bytes.HasPrefix(want, []byte("<?xml")), "golden must include XML prolog")
	var sumTests, sumFailures, sumErrors, sumSkipped int
	for _, s := range doc.TestSuites.Suites {
		sumTests += s.Tests
		sumFailures += s.Failures
		sumErrors += s.Errors
		sumSkipped += s.Skipped
		assert.NotContains(t, s.Timestamp, "0001-01-01", "golden timestamp must not be Go zero time")
	}
	assert.Equal(t, sumTests, doc.TestSuites.Tests, "golden: Σ child tests must equal parent")
	assert.Equal(t, sumFailures, doc.TestSuites.Failures, "golden: Σ child failures must equal parent")
	assert.Equal(t, sumErrors, doc.TestSuites.Errors, "golden: Σ child errors must equal parent")
	assert.Equal(t, sumSkipped, doc.TestSuites.Skipped, "golden: Σ child skipped must equal parent")
}

// TestIso8601Timestamp covers the small helper that powers the timestamp fix
// in 4b — including the fallback when ReportGenerationTime is the zero value.
func TestIso8601Timestamp(t *testing.T) {
	fixed := time.Date(2024, 3, 14, 9, 15, 26, 0, time.UTC)
	assert.Equal(t, "2024-03-14T09:15:26Z", iso8601Timestamp(fixed))

	got := iso8601Timestamp(time.Time{})
	_, err := time.Parse("2006-01-02T15:04:05Z", got)
	assert.NoError(t, err, "zero time must fall back to a valid ISO 8601 timestamp, got %q", got)
}

// TestJunitMultiFrameworkSharedControl directly targets the issue #2099/4a
// regression: when 2+ frameworks share a control, the parent <testsuites>
// totals must equal Σ(children), not the deduplicated control count.
//
// The single-framework fixture used elsewhere cannot exercise this because the
// deduplicated SummaryDetails count and the per-framework count happen to be
// equal. Here we build a synthetic posture with two frameworks that both
// reference the same failed control, then assert:
//
//   - Σ child Tests == 2 (each framework contributes one testcase)
//   - parent.Tests == Σ child Tests (would be 1 under the old, regressed code)
//   - parent.Tests != SummaryDetails.NumberOfControls().All() (would be 1)
//
// If testsSuites ever regresses to sourcing parent counts from
// SummaryDetails.NumberOfControls() this test fails.
func TestJunitMultiFrameworkSharedControl(t *testing.T) {
	sharedID := "C-9999"
	failed := apis.StatusInfo{InnerStatus: apis.StatusFailed}
	sharedCtrl := reportsummary.ControlSummary{
		ControlID:  sharedID,
		Name:       "Shared failing control",
		StatusInfo: failed,
		Status:     apis.StatusFailed,
	}

	session := cautils.NewOPASessionObjMock()
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			// Top-level Controls map is deduplicated — the shared control
			// appears here exactly once. SummaryDetails.NumberOfControls().All()
			// will therefore return 1.
			Controls: reportsummary.ControlSummaries{sharedID: sharedCtrl},
			Frameworks: []reportsummary.FrameworkSummary{
				{
					Name:     "F1",
					Controls: reportsummary.ControlSummaries{sharedID: sharedCtrl},
				},
				{
					Name:     "F2",
					Controls: reportsummary.ControlSummaries{sharedID: sharedCtrl},
				},
			},
		},
	}

	// Sanity-check the assumption that drives the regression: the
	// deduplicated parent counter and Σ(per-framework counters) disagree.
	require.Equal(t, 1, session.Report.SummaryDetails.NumberOfControls().All(),
		"precondition: dedup'd SummaryDetails counts the shared control once")
	require.Equal(t, 2,
		session.Report.SummaryDetails.Frameworks[0].NumberOfControls().All()+
			session.Report.SummaryDetails.Frameworks[1].NumberOfControls().All(),
		"precondition: per-framework counts double-count the shared control")

	suites := testsSuites(session)

	// Σ(children) must equal 2 — each framework yields a <testsuite> with one
	// <testcase>. This is the value parsers will see when summing children.
	var sumTests, sumFailures, sumSkipped int
	for _, s := range suites.Suites {
		sumTests += s.Tests
		sumFailures += s.Failures
		sumSkipped += s.Skipped
	}
	require.Equal(t, 2, sumTests, "Σ child tests should be 2 across the two frameworks")
	require.Equal(t, 2, sumFailures, "Σ child failures should be 2 across the two frameworks")
	require.Equal(t, 0, sumSkipped, "Σ child skipped should be 0 across the two frameworks")

	// The fix: parent equals Σ(children). The regression: parent would equal
	// SummaryDetails.NumberOfControls().All() == 1.
	assert.Equal(t, sumTests, suites.Tests,
		"parent Tests must equal Σ child Tests (regressed code returns 1)")
	assert.Equal(t, sumFailures, suites.Failures,
		"parent Failures must equal Σ child Failures (regressed code returns 1)")
	assert.Equal(t, sumSkipped, suites.Skipped,
		"parent Skipped must equal Σ child Skipped")
	assert.NotEqual(t, session.Report.SummaryDetails.NumberOfControls().All(), suites.Tests,
		"parent Tests must NOT be the deduplicated SummaryDetails count")
}

// TestAggregateSuiteCounts covers the Tests/Failures/Errors/Skipped aggregator
// directly. The production code path in junit.go never populates child
// Errors (the printer only emits <failure> and <skipped>), so the multi-
// framework regression test above cannot exercise the errors branch via
// testsSuites. This unit test pins the loop itself.
func TestAggregateSuiteCounts(t *testing.T) {
	cases := []struct {
		name                                             string
		in                                               []JUnitTestSuite
		wantTests, wantFailures, wantErrors, wantSkipped int
	}{
		{
			name: "empty slice yields zeros",
		},
		{
			name: "errors and skipped aggregate across suites independently of failures",
			in: []JUnitTestSuite{
				{Tests: 5, Failures: 1, Errors: 2, Skipped: 1},
				{Tests: 3, Failures: 0, Errors: 4, Skipped: 2},
			},
			wantTests: 8, wantFailures: 1, wantErrors: 6, wantSkipped: 3,
		},
		{
			name: "mixed: errors-only, failures-only, skipped-only, and a clean suite",
			in: []JUnitTestSuite{
				{Tests: 4, Errors: 4},
				{Tests: 2, Failures: 2},
				{Tests: 3, Skipped: 3},
				{Tests: 7},
			},
			wantTests: 16, wantFailures: 2, wantErrors: 4, wantSkipped: 3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotTests, gotFailures, gotErrors, gotSkipped := aggregateSuiteCounts(tc.in)
			assert.Equal(t, tc.wantTests, gotTests, "tests")
			assert.Equal(t, tc.wantFailures, gotFailures, "failures")
			assert.Equal(t, tc.wantErrors, gotErrors, "errors")
			assert.Equal(t, tc.wantSkipped, gotSkipped, "skipped")
		})
	}
}

func TestTestCases_UniqueClassnameForDuplicateNames(t *testing.T) {
	session := cautils.NewOPASessionObjMock()

	const sharedName = "Minimize the admission of containers wishing to share the host process ID namespace"
	controls := reportsummary.ControlSummaries{
		"C-0194": {
			ControlID:  "C-0194",
			Name:       sharedName,
			StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusPassed},
		},
		"C-0214": {
			ControlID:  "C-0214",
			Name:       sharedName,
			StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed},
		},
	}

	cases := testsCases(session, &controls, "AllControls")
	require.Len(t, cases, 2)

	seen := make(map[string]struct{}, len(cases))
	for _, tc := range cases {
		// JUnit consumers key a test by (classname, name); two same-named
		// controls must not produce the same identity.
		key := tc.Classname + "\x00" + tc.Name
		require.NotContains(t, seen, key, "duplicate (classname, name) identity %q / %q", tc.Classname, tc.Name)
		seen[key] = struct{}{}
		assert.Equal(t, sharedName, tc.Name, "name must stay untouched")
		assert.Contains(t, tc.Classname, "/C-", "classname must embed the control ID")
	}
}

func TestTestCases_MissingControl(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{},
		},
	}

	externalControls := reportsummary.ControlSummaries{
		"C-MISSING": {
			ControlID:  "C-MISSING",
			Name:       "missing",
			StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusPassed},
		},
	}

	assert.NotPanics(t, func() {
		cases := testsCases(session, &externalControls, "TestSuite")
		if assert.Len(t, cases, 1) {
			assert.Equal(t, "missing", cases[0].Name)
			assert.Nil(t, cases[0].Failure)
		}
	})
}

// TestJunitActionPrintComplianceScore is an integration-level regression test
// for issue #2540. Unlike the unit-level TestListTestsSuiteUsesComplianceScores
// in junit_compliance_score_test.go, this test exercises the full ActionPrint
// path and decodes the real marshalled XML to verify the complianceScore
// property is correct end-to-end.
func TestJunitActionPrintComplianceScore(t *testing.T) {
	tests := []struct {
		name       string
		frameworks []reportsummary.FrameworkSummary
		want       string
	}{
		{
			name:       "no frameworks uses summary compliance score",
			frameworks: []reportsummary.FrameworkSummary{},
			want:       "87.75",
		},
		{
			name: "frameworks use per-framework compliance score",
			frameworks: []reportsummary.FrameworkSummary{
				{Name: "NSA", Score: 10, ComplianceScore: 90},
			},
			want: "90.00",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Report = &reporthandlingv2.PostureReport{
				SummaryDetails: reportsummary.SummaryDetails{
					Score:           12.25,
					ComplianceScore: 87.75,
					Frameworks:      tt.frameworks,
				},
			}

			tmp, err := os.CreateTemp("", "junit-integration-*.xml")
			require.NoError(t, err)
			defer os.Remove(tmp.Name())

			jp := NewJunitPrinter(false)
			jp.writer = tmp
			jp.ActionPrint(context.Background(), session, nil)
			require.NoError(t, tmp.Close())

			raw, err := os.ReadFile(tmp.Name())
			require.NoError(t, err)

			var got JUnitXML
			dec := xml.NewDecoder(bytes.NewReader(raw))
			require.NoError(t, dec.Decode(&got.TestSuites))
			require.Len(t, got.TestSuites.Suites, 1)
			require.GreaterOrEqual(t, len(got.TestSuites.Suites[0].Properties), 1)

			prop := got.TestSuites.Suites[0].Properties[0]
			assert.Equal(t, "complianceScore", prop.Name)
			assert.Equal(t, tt.want, prop.Value,
				"complianceScore must come from ComplianceScore (%s), not Score", tt.want)
		})
	}
}

func TestJunitActionPrintNilReport(t *testing.T) {
	jp := NewJunitPrinter(false)
	tmp, err := os.CreateTemp("", "junit-nil-*.xml")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	})
	jp.writer = tmp

	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := jp.ActionPrint(context.Background(), session, nil)
		assert.Error(t, err)
		assert.Equal(t, "failed to print results, missing data", err.Error())
	})
}

func TestJunitActionPrint_NilReport_FallbackToImageScan(t *testing.T) {
	jp := NewJunitPrinter(false)
	tmp, err := os.CreateTemp(t.TempDir(), "junit-image-fallback-*.xml")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tmp.Close()
	})
	jp.writer = tmp

	session := &cautils.OPASessionObj{Report: nil}
	imageScanData := []cautils.ImageScanData{buildSeverityExceptionImageScanData()}

	require.NoError(t, jp.ActionPrint(context.Background(), session, imageScanData))
	require.NoError(t, tmp.Close())

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var got JUnitTestSuites
	require.NoError(t, xml.Unmarshal(raw, &got))
	assert.Equal(t, "Kubescape Image Scanning", got.Name)
	require.Len(t, got.Suites, 1)
	assert.Equal(t, "test-image:latest", got.Suites[0].Name)
	assert.Greater(t, len(got.Suites[0].TestCases), 0)

	var caseNames []string
	for _, tc := range got.Suites[0].TestCases {
		caseNames = append(caseNames, tc.Name)
	}
	assert.Contains(t, caseNames, "CVE-KEPT (pkg-CVE-KEPT) [1.0.0]")
}

func TestJunitActionPrintMissingResourceNoPanic(t *testing.T) {
	session := cautils.NewOPASessionObjMock()

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Append(apis.StatusFailed, "r-1")

	control := reportsummary.ControlSummary{
		ControlID: "C-0001",
		Name:      "Test Control",
		Status:    apis.StatusFailed,
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusFailed,
		},
		ResourceIDs: resourceIDs,
	}

	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				"C-0001": control,
			},
		},
	}

	tmp, err := os.CreateTemp("", "junit-test-*.xml")
	require.NoError(t, err)
	defer os.Remove(tmp.Name())

	jp := NewJunitPrinter(false)
	jp.writer = tmp

	assert.NotPanics(t, func() {
		jp.ActionPrint(context.Background(), session, nil)
	})

	require.NoError(t, tmp.Close())
}

// TestTestsCases_SourcePathFallback verifies that when a control fails on resources,
// JUnit failure details format the source path using BestSourcePath: preferring
// RelativePath, falling back to Path when RelativePath is empty, and omitting
// sourcePath when neither is set.
func TestTestsCases_SourcePathFallback(t *testing.T) {
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{Controls: reportsummary.ControlSummaries{}},
		},
		AllResources:   map[string]workloadinterface.IMetadata{},
		ResourceSource: map[string]reporthandling.Source{},
	}

	workload1 := exceptionsWorkload(t, "Deployment", "prod", "workload-rel")
	workload2 := exceptionsWorkload(t, "Pod", "staging", "workload-abs")
	workload3 := exceptionsWorkload(t, "Service", "default", "workload-none")

	session.AllResources["r-rel"] = workload1
	session.AllResources["r-abs"] = workload2
	session.AllResources["r-none"] = workload3

	session.ResourceSource["r-rel"] = reporthandling.Source{
		RelativePath: "manifests/deploy.yaml",
		Path:         "/workspace/manifests/deploy.yaml",
	}
	session.ResourceSource["r-abs"] = reporthandling.Source{
		RelativePath: "",
		Path:         "/var/manifests/pod.yaml",
	}
	session.ResourceSource["r-none"] = reporthandling.Source{
		RelativePath: "",
		Path:         "",
	}

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Append(apis.StatusFailed, "r-rel")
	resourceIDs.Append(apis.StatusFailed, "r-abs")
	resourceIDs.Append(apis.StatusFailed, "r-none")

	control := reportsummary.ControlSummary{
		ControlID: "C-0001",
		Name:      "Test Source Path Control",
		Status:    apis.StatusFailed,
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusFailed,
		},
		ResourceIDs: resourceIDs,
	}

	controls := reportsummary.ControlSummaries{
		"C-0001": control,
	}

	cases := testsCases(session, &controls, "TestSuite")
	require.Len(t, cases, 1)
	require.NotNil(t, cases[0].Failure)

	contents := cases[0].Failure.Contents
	assert.Contains(t, contents, "sourcePath: manifests/deploy.yaml", "should prefer RelativePath")
	assert.Contains(t, contents, "sourcePath: /var/manifests/pod.yaml", "should fallback to Path when RelativePath is empty")
	assert.Contains(t, contents, "name: workload-none", "should include resource without source path")
	assert.NotContains(t, contents, "name: workload-none; sourcePath:", "should not include sourcePath when both are empty")
}

// TestXmlSanitizeID verifies that custom control IDs with illegal XML characters
// are escaped rather than stripped, preserving identifier uniqueness across classnames.
func TestXmlSanitizeID(t *testing.T) {
	assert.Equal(t, "", xmlSanitizeID(""))
	assert.Equal(t, "C-0001", xmlSanitizeID("C-0001"))
	assert.Equal(t, "rule%01name", xmlSanitizeID("rule\x01name"))
	assert.Equal(t, "rule%25name", xmlSanitizeID("rule%name"))
	assert.NotEqual(t, xmlSanitizeID("rule"), xmlSanitizeID("rule\x01"))
	assert.NotEqual(t, xmlSanitizeID("rule%01"), xmlSanitizeID("rule\x01"))
}

// TestTestsCases_ResourceDeduplication_PreservesDistinctWithControls verifies that
// resource entries differing only by control characters do not collapse during map deduplication.
func TestTestsCases_ResourceDeduplication_PreservesDistinctWithControls(t *testing.T) {
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{Controls: reportsummary.ControlSummaries{}},
		},
		AllResources:   map[string]workloadinterface.IMetadata{},
		ResourceSource: map[string]reporthandling.Source{},
	}

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Append(apis.StatusFailed, "pod-a")
	resourceIDs.Append(apis.StatusFailed, "pod-\x01a")

	control := reportsummary.ControlSummary{
		ControlID:   "C-0001",
		Name:        "Test Deduplication",
		Status:      apis.StatusFailed,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceIDs: resourceIDs,
	}

	controls := reportsummary.ControlSummaries{"C-0001": control}
	cases := testsCases(session, &controls, "TestSuite")
	require.Len(t, cases, 1)
	require.NotNil(t, cases[0].Failure)
	assert.Contains(t, cases[0].Failure.Message, "failed on 2 resource(s)")
}

// TestTestsCases_CountsResourcesWithSameIdentity verifies that failed resources
// sharing a kind, namespace, name and file are each counted and listed, so the
// report agrees with the failed resource count in the JSON output.
func TestTestsCases_CountsResourcesWithSameIdentity(t *testing.T) {
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{Controls: reportsummary.ControlSummaries{}},
		},
		AllResources:   map[string]workloadinterface.IMetadata{},
		ResourceSource: map[string]reporthandling.Source{},
	}

	// Two documents of one file have distinct resource IDs but the same identity.
	resourceIDs := helpersv1.AllLists{}
	for _, id := range []string{"path=1/api=/v1/shop/Pod/web", "path=2/api=/v1/shop/Pod/web"} {
		session.AllResources[id] = workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   map[string]any{"name": "web", "namespace": "shop"},
		})
		session.ResourceSource[id] = reporthandling.Source{RelativePath: "pods.yaml"}
		resourceIDs.Append(apis.StatusFailed, id)
	}

	controls := reportsummary.ControlSummaries{"C-0270": {
		ControlID:   "C-0270",
		Name:        "Ensure CPU limits are set",
		Status:      apis.StatusFailed,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceIDs: resourceIDs,
	}}

	cases := testsCases(session, &controls, "TestSuite")
	require.Len(t, cases, 1)
	require.NotNil(t, cases[0].Failure)
	assert.Equal(t, "Ensure CPU limits are set failed on 2 resource(s)", cases[0].Failure.Message)
	assert.Equal(t, 2, strings.Count(cases[0].Failure.Contents, "apiVersion: v1; kind: Pod; namespace: shop; name: web; sourcePath: pods.yaml"))
}

// TestJunitActionPrint_SanitizesControlCharacters verifies that findings and image scans
// containing non-printable ASCII control characters produce valid XML 1.0 that unmarshals cleanly
// and preserves sanitized findings.
func TestJunitActionPrint_SanitizesControlCharacters(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "junit-sanitize-*.xml")
	require.NoError(t, err)
	defer os.Remove(tmpFile.Name())
	require.NoError(t, tmpFile.Close())

	jp := NewJunitPrinter(false)
	ctx := context.Background()
	require.NoError(t, jp.SetWriter(ctx, tmpFile.Name()))

	imageMatch := func(id, severity, packageName string) match.Match {
		return match.Match{
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: id, Namespace: "nvd"},
				Metadata:  &vulnerability.Metadata{ID: id, Severity: severity},
				Fix: vulnerability.Fix{
					Versions: []string{"2.0\x1f.0"},
					State:    vulnerability.FixStateFixed,
				},
			},
			Package: grypepkg.Package{
				ID:      grypepkg.ID(packageName),
				Name:    packageName,
				Version: "1.0\x03.0",
			},
		}
	}

	imageScan := []cautils.ImageScanData{
		{
			Image:    "malicious\x00image\x1b:v1.0",
			Platform: "linux/\x01amd64",
			Matches:  match.NewMatches(imageMatch("CVE-2026-\x020001", "High", "bad\x08pkg")),
		},
	}

	session := cautils.NewOPASessionObjMock()
	if session.Report.SummaryDetails.Controls == nil {
		session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{}
	}
	if session.AllResources == nil {
		session.AllResources = map[string]workloadinterface.IMetadata{}
	}
	if session.ResourceSource == nil {
		session.ResourceSource = map[string]reporthandling.Source{}
	}

	workload := exceptionsWorkload(t, "Pod", "default", "pod-control\x01")
	session.AllResources["r-failed-1"] = workload
	session.ResourceSource["r-failed-1"] = reporthandling.Source{
		RelativePath: "manifests/pod\x01.yaml",
	}

	resourceIDs := helpersv1.AllLists{}
	resourceIDs.Append(apis.StatusFailed, "r-failed-1")

	session.Report.SummaryDetails.Controls["C-0001"] = reportsummary.ControlSummary{
		ControlID:   "C-0001",
		Name:        "Control with \x05control chars",
		Description: "Desc",
		Remediation: "Remediation with \x06special chars",
		Status:      apis.StatusFailed,
		StatusInfo: apis.StatusInfo{
			InnerStatus: apis.StatusFailed,
		},
		ResourceIDs: resourceIDs,
	}

	err = jp.ActionPrint(ctx, session, imageScan)
	require.NoError(t, err)
	require.NoError(t, jp.CloseWriter())

	data, err := os.ReadFile(tmpFile.Name())
	require.NoError(t, err)

	// Output must parse cleanly as XML 1.0 without syntax or token errors.
	var parsed JUnitTestSuites
	err = xml.Unmarshal(data, &parsed)
	require.NoError(t, err, "JUnit output with control characters must parse cleanly as XML 1.0")

	// Assert decoded image suite name and vulnerability testcase name
	var foundImageSuite bool
	var foundVulnCase bool
	for _, suite := range parsed.Suites {
		if suite.Name == "maliciousimage:v1.0 [linux/amd64]" {
			foundImageSuite = true
			for _, tc := range suite.TestCases {
				if tc.Name == "CVE-2026-0001 (badpkg) [1.0%03.0]" {
					foundVulnCase = true
				}
			}
		}
	}
	assert.True(t, foundImageSuite, "should find sanitized image suite name")
	assert.True(t, foundVulnCase, "should find sanitized vulnerability testcase name")

	// Assert control finding failure contents includes sanitized sourcePath and remediation
	var foundControlCase bool
	for _, suite := range parsed.Suites {
		for _, tc := range suite.TestCases {
			if tc.Name == "Control with control chars" && tc.Failure != nil {
				foundControlCase = true
				assert.Contains(t, tc.Failure.Contents, "sourcePath: manifests/pod.yaml")
				assert.Contains(t, tc.Failure.Contents, "Remediation: Remediation with special chars")
			}
		}
	}
	assert.True(t, foundControlCase, "should find control testcase with sanitized failure contents")

	// Ensure no forbidden control characters exist in the serialized XML.
	for _, b := range data {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			t.Fatalf("Found illegal XML 1.0 byte 0x%02x in output: %s", b, string(data))
		}
	}
}

// TestXmlUnsanitizeID verifies that percent-encoded identifiers produced by xmlSanitizeID
// are accurately decoded back to their original raw identifiers.
func TestXmlUnsanitizeID(t *testing.T) {
	assert.Equal(t, "", xmlUnsanitizeID(""))
	assert.Equal(t, "C-0001", xmlUnsanitizeID("C-0001"))
	assert.Equal(t, "rule%blue", xmlUnsanitizeID(xmlSanitizeID("rule%blue")))
	assert.Equal(t, "rule\x01name", xmlUnsanitizeID(xmlSanitizeID("rule\x01name")))
	assert.Equal(t, "rule\uffffname", xmlUnsanitizeID(xmlSanitizeID("rule\uffffname")))
}

// TestAppendSkippedControls_DeduplicatesByRawControlID verifies that raw control IDs
// are used for deduplication, avoiding duplicate skipped cases and preventing distinct
// controls with percent-encoded names from colliding.
func TestAppendSkippedControls_DeduplicatesByRawControlID(t *testing.T) {
	// Case 1: Existing control with ID "rule%blue" produces Classname ending in "rule%25blue".
	// A skipped control with raw ID "rule%blue" must be recognized as already emitted and not duplicated.
	existingCases := []JUnitTestCase{
		{
			Classname: "Framework/rule%25blue",
			Name:      "Rule Percent Blue",
			controlID: "rule%blue",
		},
	}
	skipped := []skippedControlInfo{
		{
			controlID: "rule%blue",
			name:      "Rule Percent Blue",
			reason:    "not evaluated",
		},
	}
	result := appendSkippedControls(nil, existingCases, skipped, "Framework", nil)
	require.Len(t, result, 1, "rule%blue should not be duplicated when already present in the suite")

	// Case 2: Existing control with ID "rule\x01" produces Classname ending in "rule%01".
	// A distinct skipped control with literal raw ID "rule%01" must NOT be suppressed.
	existingCases2 := []JUnitTestCase{
		{
			Classname: "Framework/rule%01",
			Name:      "Rule with Control Byte",
			controlID: "rule\x01",
		},
	}
	skipped2 := []skippedControlInfo{
		{
			controlID: "rule%01",
			name:      "Literal Rule Percent Zero One",
			reason:    "not evaluated",
		},
	}
	result2 := appendSkippedControls(nil, existingCases2, skipped2, "Framework", nil)
	require.Len(t, result2, 2, "distinct skipped control with raw ID rule%01 must not be suppressed by rule\\x01")
}

// TestListTestsSuite_TracksFrameworkAssignmentByRawControlID verifies that controls assigned
// to a framework are tracked by their raw control ID, preventing unassigned fallbacks from
// duplicating them into the first framework when policy metadata is missing.
func TestListTestsSuite_TracksFrameworkAssignmentByRawControlID(t *testing.T) {
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Frameworks: []reportsummary.FrameworkSummary{
					{
						Name:     "Framework1",
						Controls: reportsummary.ControlSummaries{},
					},
					{
						Name: "Framework2",
						Controls: reportsummary.ControlSummaries{
							"rule%blue": reportsummary.ControlSummary{
								ControlID:  "rule%blue",
								Name:       "Rule Percent Blue",
								Status:     apis.StatusSkipped,
								StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusSkipped},
							},
						},
					},
				},
			},
		},
	}

	suites := listTestsSuite(session)
	require.Len(t, suites, 2)

	// Framework 1 should not have rule%blue
	for _, tc := range suites[0].TestCases {
		assert.NotEqual(t, "Framework1/rule%25blue", tc.Classname, "Framework 1 should not receive rule%blue via unassigned fallback")
	}

	// Framework 2 should have rule%blue
	var foundInF2 bool
	for _, tc := range suites[1].TestCases {
		if tc.Classname == "Framework2/rule%25blue" {
			foundInF2 = true
		}
	}
	assert.True(t, foundInF2, "Framework 2 should contain rule%blue")
}

// TestListTestsSuite_KeepsDistinctFrameworkNamesDistinct verifies that frameworks
// with names differing only by control characters produce distinct testcase classnames.
func TestListTestsSuite_KeepsDistinctFrameworkNamesDistinct(t *testing.T) {
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Frameworks: []reportsummary.FrameworkSummary{
					{
						Name: "TeamA",
						Controls: reportsummary.ControlSummaries{
							"C-0001": reportsummary.ControlSummary{
								ControlID:  "C-0001",
								Name:       "Same Name",
								Status:     apis.StatusPassed,
								StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusPassed},
							},
						},
					},
					{
						Name: "Team\x01A",
						Controls: reportsummary.ControlSummaries{
							"C-0001": reportsummary.ControlSummary{
								ControlID:  "C-0001",
								Name:       "Same Name",
								Status:     apis.StatusPassed,
								StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusPassed},
							},
						},
					},
				},
			},
		},
	}

	suites := listTestsSuite(session)
	require.Len(t, suites, 2)
	require.Len(t, suites[0].TestCases, 1)
	require.Len(t, suites[1].TestCases, 1)

	assert.Equal(t, "TeamA/C-0001", suites[0].TestCases[0].Classname)
	assert.Equal(t, "Team%01A/C-0001", suites[1].TestCases[0].Classname)
	assert.NotEqual(t, suites[0].TestCases[0].Classname, suites[1].TestCases[0].Classname, "frameworks differing by control characters must have distinct classnames")
}

func TestJunitActionPrint_NilWriterReturnsError(t *testing.T) {
	jp := NewJunitPrinter(false)
	session := cautils.NewOPASessionObjMock()

	require.NotPanics(t, func() {
		err := jp.ActionPrint(context.Background(), session, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "output writer is nil")
	})
}

func TestTestsCases_NilSafety(t *testing.T) {
	t.Run("nil controls returns nil without panic", func(t *testing.T) {
		require.NotPanics(t, func() {
			cases := testsCases(nil, nil, "Kubescape")
			assert.Nil(t, cases)
		})
	})

	t.Run("nil control status does not panic", func(t *testing.T) {
		controls := reportsummary.ControlSummaries{
			"C-0001": reportsummary.ControlSummary{
				ControlID: "C-0001",
				Name:      "Test Control",
			},
		}
		require.NotPanics(t, func() {
			cases := testsCases(nil, &controls, "Kubescape")
			require.Len(t, cases, 1)
			assert.Equal(t, "Kubescape/C-0001", cases[0].Classname)
			assert.Nil(t, cases[0].Failure)
			assert.Nil(t, cases[0].SkipMessage)
		})
	})

	t.Run("nil results with failed status does not panic", func(t *testing.T) {
		ctrl := &reportsummary.ControlSummary{
			ControlID:  "C-0001",
			Name:       "Failed Control",
			StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed},
		}
		ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, "res-1")
		controls := reportsummary.ControlSummaries{
			"C-0001": *ctrl,
		}
		require.NotPanics(t, func() {
			cases := testsCases(nil, &controls, "Kubescape")
			require.Len(t, cases, 1)
			assert.NotNil(t, cases[0].Failure)
		})
	})
}

func TestResourceToString_NilResourceDoesNotPanic(t *testing.T) {
	assert.Empty(t, resourceToString(nil, "path/to/file"))
}

func TestTestsSuites_NilSafety(t *testing.T) {
	t.Run("nil session does not panic", func(t *testing.T) {
		require.NotPanics(t, func() {
			res := testsSuites(nil)
			require.NotNil(t, res)
			assert.Empty(t, res.Suites)
		})
	})

	t.Run("session with nil report does not panic", func(t *testing.T) {
		require.NotPanics(t, func() {
			res := testsSuites(&cautils.OPASessionObj{})
			require.NotNil(t, res)
			assert.Empty(t, res.Suites)
		})
	})
}

func TestFrameworkContainsControl_NilSafety(t *testing.T) {
	assert.False(t, frameworkContainsControl(nil, "fw", "C-0001"))
	assert.False(t, frameworkContainsControl(&cautils.OPASessionObj{}, "fw", "C-0001"))
}

func TestJunit_NilReceiverSafety(t *testing.T) {
	var jp *JunitPrinter

	assert.NotPanics(t, func() {
		err := jp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		err := jp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := jp.SetWriter(context.Background(), "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		jp.Score(100)
		jp.PrintNextSteps()
	})
}

// coverageOf returns the coverage properties of a suite.
func coverageOf(suite JUnitTestSuite) map[string]string {
	coverage := map[string]string{}
	for _, prop := range suite.Properties {
		if prop.Name != "complianceScore" {
			coverage[prop.Name] = prop.Value
		}
	}
	return coverage
}

// TestListTestsSuite_CoverageIsPerFramework verifies that each framework's suite
// carries the coverage of its own controls, not of every control in the scan.
func TestListTestsSuite_CoverageIsPerFramework(t *testing.T) {
	passed := func(ids ...string) reportsummary.ControlSummaries {
		controls := reportsummary.ControlSummaries{}
		for _, id := range ids {
			controls[id] = reportsummary.ControlSummary{ControlID: id, Name: id, Status: apis.StatusPassed}
		}
		return controls
	}
	policy := func(name string, ids ...string) reporthandling.Framework {
		framework := reporthandling.Framework{}
		framework.Name = name
		for _, id := range ids {
			framework.Controls = append(framework.Controls, reporthandling.Control{ControlID: id})
		}
		return framework
	}
	failedPull := cautils.BuildScanCoverage(
		map[string]apis.StatusInfo{"/v1/secrets": {InnerStatus: apis.StatusSkipped, InnerInfo: "forbidden"}},
		map[string][]string{"/v1/secrets": {"C-0005"}, "/v1/pods": {"C-0001", "C-0004", "C-0005"}},
		nil, nil, nil, nil)

	tests := []struct {
		name       string
		policies   []reporthandling.Framework
		frameworks []reportsummary.FrameworkSummary
		controls   [][]string
		coverage   cautils.ScanCoverage
		total      int
		want       []map[string]string
	}{
		{
			// A severity filter removed C-0002, which was still evaluated.
			name:     "shared control and severity filter",
			policies: []reporthandling.Framework{policy("NSA", "C-0001", "C-0002", "C-0003"), policy("MITRE", "C-0003", "C-0004")},
			frameworks: []reportsummary.FrameworkSummary{
				{Name: "NSA", Controls: passed("C-0001", "C-0003")},
				{Name: "MITRE", Controls: passed("C-0003", "C-0004")},
			},
			controls: [][]string{{"C-0001", "C-0002", "C-0003"}, {"C-0003", "C-0004"}},
			coverage: cautils.ScanCoverage{NotEvaluatedControls: []cautils.NotEvaluatedControl{{ControlID: "C-0001", Reason: "timed out"}}},
			total:    4,
			want: []map[string]string{
				{"coverageScore": "66.67", "evaluatedControls": "2", "totalControls": "3", "degraded": "true"},
				{"coverageScore": "100.00", "evaluatedControls": "2", "totalControls": "2", "degraded": "false"},
			},
		},
		{
			// --custom-rules adds a framework that a local one can share its name
			// with. The filter removed C-0002, which was not evaluated.
			name:     "two frameworks with the same name",
			policies: []reporthandling.Framework{policy("custom-rules", "C-0001", "C-0002"), policy("custom-rules", "rule")},
			frameworks: []reportsummary.FrameworkSummary{
				{Name: "custom-rules", Controls: passed("C-0001")},
				{Name: "custom-rules", Controls: passed("rule")},
			},
			controls: [][]string{{"C-0001", "C-0002"}, {"rule"}},
			coverage: cautils.ScanCoverage{NotEvaluatedControls: []cautils.NotEvaluatedControl{{ControlID: "C-0002", Reason: "timed out"}}},
			total:    3,
			want: []map[string]string{
				{"coverageScore": "50.00", "evaluatedControls": "1", "totalControls": "2", "degraded": "true"},
				{"coverageScore": "100.00", "evaluatedControls": "1", "totalControls": "1", "degraded": "false"},
			},
		},
		{
			// "scan framework all" also scans controls that no framework contains.
			// C-0005 is one, and its failed pull still degrades the scan.
			name:     "failed pull outside every framework",
			policies: []reporthandling.Framework{policy("NSA", "C-0001"), policy("MITRE", "C-0004"), policy("", "C-0005")},
			frameworks: []reportsummary.FrameworkSummary{
				{Name: "NSA", Controls: passed("C-0001")},
				{Name: "MITRE", Controls: passed("C-0004")},
			},
			controls: [][]string{{"C-0001"}, {"C-0004"}},
			coverage: failedPull,
			total:    3,
			want: []map[string]string{
				{"coverageScore": "97.00", "evaluatedControls": "1", "totalControls": "1", "degraded": "true"},
				{"coverageScore": "97.00", "evaluatedControls": "1", "totalControls": "1", "degraded": "true"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Policies = tt.policies
			session.Report = &reporthandlingv2.PostureReport{SummaryDetails: reportsummary.SummaryDetails{Frameworks: tt.frameworks}}
			session.ScanCoverage = tt.coverage
			session.ScanCoverage.FrameworkControls = tt.controls
			session.ScanCoverage.ComputeCoverageScore(tt.total)
			require.True(t, session.ScanCoverage.Degraded)

			suites := listTestsSuite(session)
			require.Len(t, suites, len(tt.want))
			for i, want := range tt.want {
				assert.Equal(t, want, coverageOf(suites[i]), "suite %d", i)
			}
		})
	}
}
