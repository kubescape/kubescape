package printer

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

func TestNewHtmlPrinter(t *testing.T) {
	hp := NewHtmlPrinter(false)
	assert.NotNil(t, hp)
	assert.Nil(t, hp.writer)
}

func TestSetWriter_Html(t *testing.T) {
	tests := []struct {
		name       string
		outputFile string
		expected   string
	}{
		{
			name:       "Output file name doesn't contain any extension",
			outputFile: "customFilename",
			expected:   "customFilename.html",
		},
		{
			name:       "Output file name already contains .html",
			outputFile: "customFilename.html",
			expected:   "customFilename.html",
		},
		{
			// Regression for issue-6: empty --output must NOT fall through to
			// stdout — default to ./report.html instead.
			name:       "Output file name is empty defaults to report.html",
			outputFile: "",
			expected:   "report.html",
		},
		{
			name:       "Whitespace-only output file is treated as empty",
			outputFile: "   ",
			expected:   "report.html",
		},
		{
			name:       "Surrounding whitespace is trimmed",
			outputFile: "  myfile  ",
			expected:   "myfile.html",
		},
	}

	ctx := context.Background()

	tmp := t.TempDir()
	origWd, err := os.Getwd()
	assert.NoError(t, err)
	assert.NoError(t, os.Chdir(tmp))
	t.Cleanup(func() { _ = os.Chdir(origWd) })

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hp := NewHtmlPrinter(false)
			hp.SetWriter(ctx, tt.outputFile)
			t.Cleanup(func() {
				_ = hp.writer.Close()
			})
			assert.Equal(t, tt.expected, hp.writer.Name())
			assert.NotEqual(t, "/dev/stdout", hp.writer.Name(),
				"HTML printer must never write to stdout")
		})
	}
}

func TestBuildResourceControlResult_AnnotatesInitAndEphemeralContainerNames(t *testing.T) {
	control := &reportsummary.ControlSummary{
		ControlID:   "C-0057",
		Name:        "Privileged container",
		ScoreFactor: 8.0,
	}
	ac := makeControlWithPaths(privilegedInitAndEphemeralPaths(), nil)
	ac.ControlID = "C-0057"
	ac.Name = "Privileged container"

	got := buildResourceControlResult(*ac, control, privilegedInitAndEphemeralPod(), false)
	require.Equal(t, privilegedInitAndEphemeralNamedPaths(), got.FailedPaths)
}

// TestBuildResourceControlResult_RedactsSecretFixPathValueUnlessShowSecrets
// is a regression test: the HTML report's resource table must redact a
// Secret's plaintext fix-path value by default, matching the terminal
// pretty-printer, and only reveal it when the caller explicitly opts in via
// --show-secrets.
func TestBuildResourceControlResult_RedactsSecretFixPathValueUnlessShowSecrets(t *testing.T) {
	control := &reportsummary.ControlSummary{
		ControlID:   "C-0012",
		Name:        "Credentials in env var",
		ScoreFactor: 8.0,
	}
	resource := &mockResource{kind: "Secret", obj: map[string]any{}}
	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-0012",
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{
				{FixPath: armotypes.FixPath{Path: "data.password", Value: "s3cr3t-plaintext-password"}},
			}},
		},
	}

	redacted := buildResourceControlResult(ac, control, resource, false)
	redactedJoined := strings.Join(redacted.FailedPaths, " ")
	assert.NotContains(t, redactedJoined, "s3cr3t-plaintext-password")
	assert.Contains(t, redactedJoined, "[redacted]")

	revealed := buildResourceControlResult(ac, control, resource, true)
	assert.Contains(t, strings.Join(revealed.FailedPaths, " "), "s3cr3t-plaintext-password")
}

func TestBuildResourceControlResultTable_MissingControl(t *testing.T) {
	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: "C-MISSING",
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}

	summaryDetails := &reportsummary.SummaryDetails{
		Controls: reportsummary.ControlSummaries{},
	}

	assert.NotPanics(t, func() {
		results := buildResourceControlResultTable([]resourcesresults.ResourceAssociatedControl{ac}, summaryDetails, nil, false)
		assert.Empty(t, results)
	})
}

func TestBuildResourceTableView_SkipsMissingResource(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	session.ResourcesResult = map[string]resourcesresults.Result{
		"r-1": {
			ResourceID: "r-1",
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{
					ControlID: "C-0001",
					Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				},
			},
		},
	}
	// Do not populate session.AllResources["r-1"]

	view := buildResourceTableView(session, false)
	assert.Empty(t, view, "missing resource should be skipped, not included with nil")
}

// Regression for issue-3328: the HTML report's logo previously loaded from
// raw.githubusercontent.com at view time, so it silently broke for anyone
// viewing an offline scan report without network access, and leaked the
// viewer's IP/UA to GitHub on every view. The logo must be embedded and
// inlined as a data URI instead.
func TestHtmlPrinter_ActionPrint_LogoIsEmbeddedNotFetchedFromNetwork(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	assert.NoError(t, hp.SetWriter(ctx, out))

	session := cautils.NewOPASessionObjMock()
	assert.NoError(t, hp.ActionPrint(ctx, session, nil))
	assert.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	assert.NotContains(t, htmlContent, "raw.githubusercontent.com",
		"HTML report must not depend on fetching the logo from GitHub at view time")
	assert.Contains(t, htmlContent, `<img class="logo" src="data:image/png;base64,`,
		"HTML report must inline the logo as an embedded data URI")
}

func TestHtmlPrinter_ActionPrint_RiskScoreRounding(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	hp.SetWriter(ctx, out)

	// Fixture counters (FailedResources: 2, AllResources: 100) are intentionally
	// distinct from the expected risk score (1) so no other numeric cell renders 0 or 1.
	session := cautils.NewOPASessionObjMock()
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0001": reportsummary.ControlSummary{
			ControlID:   "C-0001",
			Name:        "Test Fractional Risk Control",
			Score:       0.4,
			ScoreFactor: 1.0,
			StatusCounters: reportsummary.StatusCounters{
				FailedResources: 2,
				PassedResources: 98,
			},
		},
	}

	hp.ActionPrint(ctx, session, nil)
	hp.CloseWriter()

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	// Fractional risk score 0.4% must round to 1% display, not 0%
	assert.Contains(t, htmlContent, `<td class="controlRiskCell numericCell">1</td>`)
	assert.NotContains(t, htmlContent, `<td class="controlRiskCell numericCell">0</td>`)
}

func TestHtmlPrinter_ActionPrint_CombinedPostureAndImageScan(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	hp.SetWriter(ctx, out)

	session := cautils.NewOPASessionObjMock()
	imageScanData := []cautils.ImageScanData{
		{
			Image: "registry.example.com/combined-html:v1",
		},
	}

	assert.NoError(t, hp.ActionPrint(ctx, session, imageScanData))
	assert.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	assert.Contains(t, htmlContent, "<h1>Kubescape Scan Report</h1>")
	assert.Contains(t, htmlContent, `<h2 id="images-scanned" tabindex="-1">Images scanned:</h2>`)
	assert.Contains(t, htmlContent, "registry.example.com/combined-html:v1")
	assertHTMLReportContents(t, htmlContent, "summary", "details", "failed-resources", "images-scanned", "vulnerabilities")
}

func TestHtmlPrinter_ActionPrint_ImageScanShowsKEVAndEPSS(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	require.NoError(t, hp.SetWriter(ctx, out))

	imageScanData := []cautils.ImageScanData{
		{
			Image: "nginx:1.17.0",
			Matches: match.NewMatches(
				mdImageMatch("CVE-2019-0001", "Critical", "openssl", "1.0.0", vulnerability.FixStateNotFixed),
				mdWithExploitData(mdImageMatch("CVE-2020-15999", "Medium", "zlib1g", "1.2.11", vulnerability.FixStateNotFixed), true, 0.63894, 0.99215),
			),
		},
	}

	require.NoError(t, hp.ActionPrint(ctx, nil, imageScanData))
	require.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	require.NoError(t, err)
	htmlContent := string(content)

	assert.Contains(t, htmlContent, `<th class="imageKEVCell">KEV</th>`)
	assert.Contains(t, htmlContent, `<th class="imageEPSSCell numericCell">EPSS</th>`)
	assert.Contains(t, htmlContent, `<td class="imageKEVCell">yes</td>`)
	assert.Contains(t, htmlContent, `<td class="imageEPSSCell numericCell">63.9% (99th)</td>`)
	assert.Contains(t, htmlContent, `<td class="imageEPSSCell numericCell">N/A</td>`)

	kev := strings.Index(htmlContent, "CVE-2020-15999")
	critical := strings.Index(htmlContent, "CVE-2019-0001")
	require.NotEqual(t, -1, kev)
	require.NotEqual(t, -1, critical)
	assert.Less(t, kev, critical, "KEV findings must be listed before higher-severity ones")
}

// The report table uses table-layout: fixed, so a column without a width, or
// widths summing past 100%, collapses to zero width in the browser.
func TestHtmlReportTemplate_ImageTableColumnWidths(t *testing.T) {
	head := reportTemplate[strings.Index(reportTemplate, `<table class="imageTable">`):]
	head = head[:strings.Index(head, "</thead>")]
	headers := regexp.MustCompile(`<th class="(image\w+Cell)[^"]*">`).FindAllStringSubmatch(head, -1)
	require.Len(t, headers, strings.Count(head, "<th>")+strings.Count(head, "<th "), "every image table header needs an image*Cell width class")
	require.Len(t, headers, 7)

	total := 0
	for _, h := range headers {
		width := regexp.MustCompile(`\.` + h[1] + ` \{\s*width: (\d+)%;`).FindStringSubmatch(reportTemplate)
		require.NotNil(t, width, "no width rule for .%s", h[1])
		w, err := strconv.Atoi(width[1])
		require.NoError(t, err)
		assert.Positive(t, w, ".%s", h[1])
		total += w
	}
	assert.Equal(t, 100, total, "image table column widths must sum to 100%%")
}

func TestHtmlPrinter_ActionPrint_CoverageSectionPresent(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	hp.SetWriter(ctx, out)

	session := cautils.NewOPASessionObjMock()
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.0,
		EvaluatedControls: 17,
		TotalControls:     20,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID:   "C-0099",
				MissingGVRs: []string{"apps/v1/daemonsets"},
			},
		},
	}

	assert.NoError(t, hp.ActionPrint(ctx, session, nil))
	assert.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	assert.Contains(t, htmlContent, `<h2 id="scan-coverage" tabindex="-1">Scan Coverage</h2>`)
	assert.Contains(t, htmlContent, "Coverage Score:</strong> 85% ⚠️ Degraded")
	assert.Contains(t, htmlContent, "Evaluated 17 of 20 controls")
	assert.Contains(t, htmlContent, "<td>C-0099</td>")
	assert.Contains(t, htmlContent, "<td>missing: apps/v1/daemonsets</td>")
	assertHTMLReportContents(t, htmlContent, "summary", "details", "scan-coverage", "failed-resources")
}

func TestHtmlPrinter_ActionPrint_CoverageSectionOmittedWhenPerfect(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	hp.SetWriter(ctx, out)

	session := cautils.NewOPASessionObjMock()
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     100.0,
		EvaluatedControls: 20,
		TotalControls:     20,
		Degraded:          false,
	}

	assert.NoError(t, hp.ActionPrint(ctx, session, nil))
	assert.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	assert.NotContains(t, htmlContent, "Scan Coverage")
	assertHTMLReportContents(t, htmlContent, "summary", "details", "failed-resources")
}

func TestHtmlPrinter_ActionPrint_CoverageSkippedControlTable(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	hp.SetWriter(ctx, out)

	session := cautils.NewOPASessionObjMock()
	skippedStatus := &apis.StatusInfo{
		InnerStatus: apis.StatusSkipped,
		SubStatus:   apis.SubStatusIrrelevant,
		InnerInfo:   "no matching resources in cluster",
	}
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0070": reportsummary.ControlSummary{
			ControlID:   "C-0070",
			Name:        "Host IPC",
			ScoreFactor: 6.0,
			StatusInfo:  *skippedStatus,
		},
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     90.0,
		EvaluatedControls: 9,
		TotalControls:     10,
		Degraded:          true,
	}

	assert.NoError(t, hp.ActionPrint(ctx, session, nil))
	assert.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	assert.Contains(t, htmlContent, `<h2 id="scan-coverage" tabindex="-1">Scan Coverage</h2>`)
	assert.Contains(t, htmlContent, "<td>C-0070</td>")
	assert.Contains(t, htmlContent, "<td>Host IPC</td>")
	assert.Contains(t, htmlContent, "<td>irrelevant: no matching resources in cluster</td>")
}

// TestSortHTMLResourceTableView_DeterministicOrdering verifies that sortHTMLResourceTableView
// sorts resources deterministically across multiple levels: namespace ascending, kind ascending,
// name ascending, and ID ascending.
func TestSortHTMLResourceTableView_DeterministicOrdering(t *testing.T) {
	r1 := ResourceResult{Resource: &mockResource{namespace: "kube-system", kind: "Pod", name: "coredns", id: "id-3"}}
	r2 := ResourceResult{Resource: &mockResource{namespace: "default", kind: "Deployment", name: "api", id: "id-1"}}
	r3 := ResourceResult{Resource: &mockResource{namespace: "default", kind: "Deployment", name: "worker", id: "id-2"}}
	r4 := ResourceResult{Resource: &mockResource{namespace: "default", kind: "ConfigMap", name: "config", id: "id-0"}}
	r5 := ResourceResult{Resource: &mockResource{namespace: "", kind: "ClusterRole", name: "admin", id: "id-a"}}
	r6 := ResourceResult{Resource: &mockResource{namespace: "", kind: "ClusterRole", name: "admin", id: "id-b"}}

	input := ResourceTableView{r1, r2, r3, r4, r5, r6}
	sorted := sortHTMLResourceTableView(input)

	require.Len(t, sorted, 6)
	// Cluster-scoped (empty namespace) first, same kind and name sorted by ID
	assert.Equal(t, "id-a", sorted[0].Resource.GetID())
	assert.Equal(t, "id-b", sorted[1].Resource.GetID())
	// Namespace "default": ConfigMap before Deployment
	assert.Equal(t, "config", sorted[2].Resource.GetName())
	// Namespace "default", Deployment: "api" before "worker"
	assert.Equal(t, "api", sorted[3].Resource.GetName())
	assert.Equal(t, "worker", sorted[4].Resource.GetName())
	// Namespace "kube-system"
	assert.Equal(t, "coredns", sorted[5].Resource.GetName())

	// Reverse input order produces the identical deterministic result
	reversedInput := ResourceTableView{r6, r5, r4, r3, r2, r1}
	sortedReversed := sortHTMLResourceTableView(reversedInput)
	assert.Equal(t, sorted, sortedReversed)
}

// TestSortHTMLControlsBySeverityName_DeterministicOrdering verifies that control summaries
// are sorted primarily by severity descending, then name ascending, and finally control ID ascending.
func TestSortHTMLControlsBySeverityName_DeterministicOrdering(t *testing.T) {
	controls := map[string]reportsummary.ControlSummary{
		"C-0001": {ControlID: "C-0001", Name: "Beta High", ScoreFactor: 7.0},
		"C-0002": {ControlID: "C-0002", Name: "Alpha High", ScoreFactor: 7.0},
		"C-0003": {ControlID: "C-0003", Name: "Alpha High", ScoreFactor: 7.0},
		"C-0004": {ControlID: "C-0004", Name: "Alpha Low", ScoreFactor: 2.0},
		"C-0005": {ControlID: "C-0005", Name: "Zeta Critical", ScoreFactor: 9.0},
	}

	sorted := sortHTMLControlsBySeverityName(controls)
	require.Len(t, sorted, 5)

	// Highest severity (Critical, ScoreFactor 9.0) first
	assert.Equal(t, "C-0005", sorted[0].GetID())
	// Next severity (High, ScoreFactor 7.0): Alpha before Beta; tied name broken by ID (C-0002 before C-0003)
	assert.Equal(t, "C-0002", sorted[1].GetID())
	assert.Equal(t, "C-0003", sorted[2].GetID())
	assert.Equal(t, "C-0001", sorted[3].GetID())
	// Lowest severity (Low, ScoreFactor 2.0)
	assert.Equal(t, "C-0004", sorted[4].GetID())
}

func TestHtmlPrinter_ActionPrint_NilReport(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	require.NoError(t, hp.SetWriter(ctx, out))
	t.Cleanup(func() { _ = hp.CloseWriter() })

	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := hp.ActionPrint(ctx, session, nil)
		assert.Error(t, err)
		assert.Equal(t, "failed to print results, missing data", err.Error())
	})
}

func TestHtmlPrinter_ActionPrint_NilReport_FallbackToImageScan(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "image-fallback.html")

	hp := NewHtmlPrinter(false)
	require.NoError(t, hp.SetWriter(ctx, out))
	t.Cleanup(func() { _ = hp.CloseWriter() })

	session := &cautils.OPASessionObj{Report: nil}
	imageScanData := []cautils.ImageScanData{buildSeverityExceptionImageScanData()}

	require.NoError(t, hp.ActionPrint(ctx, session, imageScanData))
	require.NoError(t, hp.CloseWriter())

	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	htmlContent := string(raw)
	assert.NotEmpty(t, htmlContent)
	assert.Contains(t, htmlContent, "Images scanned:")
	assert.Contains(t, htmlContent, "test-image:latest")
	assert.Contains(t, htmlContent, "Vulnerabilities:")
	assert.Contains(t, htmlContent, "CVE-KEPT")
	assert.NotContains(t, htmlContent, "Summary:")
	assertHTMLReportContents(t, htmlContent, "images-scanned", "vulnerabilities")
}

// TestHtmlPrinter_ActionPrint_ValidHTMLTableStructure ensures that rendered HTML reports
// have balanced table tags (<tbody> matching </tbody>, <table> matching </table>, <tr> matching </tr>)
// and contain no duplicate </tr> tags or stray </div> tags.
func TestHtmlPrinter_ActionPrint_ValidHTMLTableStructure(t *testing.T) {
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "report.html")

	hp := NewHtmlPrinter(false)
	assert.NoError(t, hp.SetWriter(ctx, out))

	session := cautils.NewOPASessionObjMock()
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0001": reportsummary.ControlSummary{
			ControlID:   "C-0001",
			Name:        "Test Control 1",
			Score:       50.0,
			ScoreFactor: 8.0,
			StatusCounters: reportsummary.StatusCounters{
				FailedResources: 1,
				PassedResources: 1,
			},
		},
	}
	session.AllResources = map[string]workloadinterface.IMetadata{
		"res-1": &mockResource{kind: "Pod", name: "test-pod", namespace: "default", id: "res-1"},
	}
	session.ResourcesResult = map[string]resourcesresults.Result{
		"res-1": {
			ResourceID: "res-1",
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{
				{
					ControlID: "C-0001",
					Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				},
			},
		},
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     80.0,
		EvaluatedControls: 8,
		TotalControls:     10,
		Degraded:          true,
	}

	imageScanData := []cautils.ImageScanData{
		{
			Image: "example.com/app:v1",
		},
	}

	assert.NoError(t, hp.ActionPrint(ctx, session, imageScanData))
	assert.NoError(t, hp.CloseWriter())

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	htmlContent := string(content)

	// Verify all table and body tags are balanced
	assert.Equal(t, strings.Count(htmlContent, "<table>")+strings.Count(htmlContent, "<table "), strings.Count(htmlContent, "</table>"),
		"table start and end tags must match")
	assert.Equal(t, strings.Count(htmlContent, "<tbody>"), strings.Count(htmlContent, "</tbody>"),
		"tbody start and end tags must match")
	assert.Equal(t, strings.Count(htmlContent, "<tr>"), strings.Count(htmlContent, "</tr>"),
		"tr start and end tags must match")

	// Ensure no duplicate </tr> (two adjacent closing tr tags)
	assert.NotContains(t, htmlContent, "</tr>\n      </tr>")
	assert.NotContains(t, htmlContent, "</tr>\r\n      </tr>")

	// Ensure no stray </div> in failed resources section
	assert.NotContains(t, htmlContent, "</div>")
	assert.Contains(t, htmlContent, `<td class="controlNameCell">Test Control 1</td>`)
	assert.Contains(t, htmlContent, "<h3>Name: test-pod</h3>")
	assertHTMLReportContents(t, htmlContent, "summary", "details", "scan-coverage", "failed-resources", "images-scanned", "vulnerabilities")
}

func assertHTMLReportContents(t *testing.T, report string, sections ...string) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(report))
	require.NoError(t, err)

	var nav *html.Node
	var headingIDs []string
	targets := make(map[string]*html.Node)
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		if id := htmlReportAttr(node, "id"); id != "" {
			require.NotContains(t, targets, id, "duplicate ID")
			targets[id] = node
		}
		switch node.Data {
		case "nav":
			require.Nil(t, nav, "only one navigation landmark is expected")
			nav = node
		case "h2":
			require.NotNil(t, nav, "navigation should precede the report sections")
			headingIDs = append(headingIDs, htmlReportAttr(node, "id"))
		}
	}
	assert.Equal(t, sections, headingIDs, "section order")
	require.NotNil(t, nav)
	assert.Equal(t, "Report contents", htmlReportAttr(nav, "aria-label"))

	var hrefs []string
	for node := range nav.Descendants() {
		if node.Type != html.ElementNode || node.Data != "a" {
			continue
		}
		href := htmlReportAttr(node, "href")
		id, ok := strings.CutPrefix(href, "#")
		require.True(t, ok, "expected an in-page link, got %q", href)
		hrefs = append(hrefs, id)
		target := targets[id]
		require.NotNil(t, target, "missing target for %q", href)
		require.Equal(t, "h2", target.Data)
		assert.Equal(t, "-1", htmlReportAttr(target, "tabindex"))
		require.NotNil(t, node.FirstChild, "missing link text for %q", href)
		require.NotNil(t, target.FirstChild, "missing heading text for %q", href)
		assert.Equal(t, strings.TrimSuffix(target.FirstChild.Data, ":"), node.FirstChild.Data)
	}
	assert.Equal(t, sections, hrefs, "navigation order")
}

func htmlReportAttr(node *html.Node, key string) string {
	for _, attr := range node.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func TestHtmlPrinter_Render_EmptyReportAndPrintStyles(t *testing.T) {
	var buf strings.Builder
	require.NoError(t, newHTMLReportTemplate().Execute(&buf, HTMLReportingCtx{}))
	doc, err := html.Parse(strings.NewReader(buf.String()))
	require.NoError(t, err)

	var printStyles *html.Node
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		assert.NotEqual(t, "nav", node.Data, "an empty report should have no contents")
		assert.NotEqual(t, "h2", node.Data, "an empty report should have no sections")
		if node.Data == "style" && htmlReportAttr(node, "media") == "print" {
			require.Nil(t, printStyles)
			assert.Equal(t, "head", node.Parent.Data)
			printStyles = node
		}
	}
	require.NotNil(t, printStyles)
	require.NotNil(t, printStyles.FirstChild)
	css := printStyles.FirstChild.Data
	assert.Regexp(t, `nav[^{}]*\{\s*display:\s*none;`, css)
	assert.Regexp(t, `thead\s*\{\s*display:\s*table-header-group;`, css)
	assert.Contains(t, css, "overflow-wrap: anywhere")
}

func TestHtmlPrinter_ResourceTable_NilSafety(t *testing.T) {
	assert.NotPanics(t, func() {
		assert.Nil(t, buildResourceTableView(nil, false))
	})

	sessionNilReport := &cautils.OPASessionObj{
		ResourcesResult: map[string]resourcesresults.Result{
			"res-1": {
				ResourceID: "res-1",
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: "C-0001",
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
					},
				},
			},
		},
	}
	assert.NotPanics(t, func() {
		tv := buildResourceTableView(sessionNilReport, false)
		assert.Empty(t, tv)
	})

	assert.NotPanics(t, func() {
		ctlResult := buildResourceControlResult(resourcesresults.ResourceAssociatedControl{}, nil, nil, false)
		assert.Equal(t, "", ctlResult.Severity)
	})

	assert.NotPanics(t, func() {
		ctlResults := buildResourceControlResultTable([]resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0001",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			},
		}, nil, nil, false)
		assert.Empty(t, ctlResults)
	})

	assert.NotPanics(t, func() {
		sorted := sortHTMLResourceTableView([]ResourceResult{
			{Resource: nil},
		})
		assert.Len(t, sorted, 1)
	})
}

func TestActionPrint_Html_NilWriterReturnsError(t *testing.T) {
	hp := NewHtmlPrinter(false)

	// Posture scan path
	require.NotPanics(t, func() {
		err := hp.ActionPrint(context.Background(), cautils.NewOPASessionObjMock(), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "output writer is nil")
	})

	// Image scan fallback path
	require.NotPanics(t, func() {
		err := hp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{{Image: "nginx:1.23"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "output writer is nil")
	})

	// No data path
	require.NotPanics(t, func() {
		err := hp.ActionPrint(context.Background(), nil, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "output writer is nil")
	})
}

func TestSortHTMLControlsBySeverityName_NilDoesNotPanic(t *testing.T) {
	require.NotPanics(t, func() {
		sorted := sortHTMLControlsBySeverityName(nil)
		assert.Nil(t, sorted)
	})
}

func TestHtml_NilReceiverSafety(t *testing.T) {
	var hp *HtmlPrinter

	assert.NotPanics(t, func() {
		err := hp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		err := hp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := hp.SetWriter(context.Background(), "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		hp.Score(100)
		hp.PrintNextSteps()
	})
}

func TestHtmlPrinter_Render_NilResourceRow(t *testing.T) {
	tpl := newHTMLReportTemplate()

	ctx := HTMLReportingCtx{
		OPASessionObj: cautils.NewOPASessionObjMock(),
		ResourceTableView: ResourceTableView{
			{
				Resource: nil,
				ControlsResult: []ResourceControlResult{
					{
						Severity: "High",
						Name:     "Run as non-root user",
						ID:       "C-0013",
						URL:      "https://kubescape.io/docs/controls/c-0013",
					},
				},
			},
		},
	}

	var buf strings.Builder
	require.NotPanics(t, func() {
		err := tpl.Execute(&buf, ctx)
		require.NoError(t, err)
	})
	rendered := buf.String()
	assert.Contains(t, rendered, "Run as non-root user")
	assert.Contains(t, rendered, "C-0013")
}

func TestHtmlPrinter_ValidStructureAndFixedInFormatting(t *testing.T) {
	tpl := newHTMLReportTemplate()

	t.Run("posture report keeps style inside head and avoids closing br tags", func(t *testing.T) {
		var buf strings.Builder
		require.NoError(t, tpl.Execute(&buf, HTMLReportingCtx{
			OPASessionObj: cautils.NewOPASessionObjMock(),
		}))
		rendered := buf.String()
		styleIdx := strings.Index(rendered, "<style>")
		headEndIdx := strings.Index(rendered, "</head>")
		bodyIdx := strings.Index(rendered, "<body>")
		require.NotEqual(t, -1, styleIdx)
		require.NotEqual(t, -1, headEndIdx)
		require.NotEqual(t, -1, bodyIdx)
		assert.Less(t, styleIdx, headEndIdx, "<style> must appear before </head>")
		assert.Less(t, headEndIdx, bodyIdx, "</head> must precede <body>")
		assert.NotContains(t, rendered, "</br>")
	})

	t.Run("image report renders fix versions and FixedState consistently", func(t *testing.T) {
		var buf strings.Builder
		require.NoError(t, tpl.Execute(&buf, HTMLReportingCtx{
			ImageScanSummary: &imageprinter.ImageScanSummary{
				Images: []string{"nginx:1.25"},
				CVEs: []imageprinter.CVE{
					{ID: "CVE-2026-0001", Severity: "High", Package: "openssl", Version: "3.0.0", FixedState: "fixed", FixVersions: []string{"3.0.1", "3.1.0"}},
					{ID: "CVE-2026-0002", Severity: "Medium", Package: "curl", Version: "8.0.0", FixedState: "Fixed"},
					{ID: "CVE-2026-0003", Severity: "Low", Package: "zlib", Version: "1.2.1", FixedState: "wont-fix"},
					{ID: "CVE-2026-0004", Severity: "Low", Package: "musl", Version: "1.2.4", FixedState: "not-fixed"},
				},
			},
		}))
		rendered := buf.String()
		assert.NotContains(t, rendered, "</br>")
		assert.Contains(t, rendered, `<td class="imageFixedInCell">3.0.1, 3.1.0</td>`)
		assert.Contains(t, rendered, `<td class="imageFixedInCell">fixed</td>`)
		assert.Contains(t, rendered, `<td class="imageFixedInCell">wont-fix</td>`)
		assert.Contains(t, rendered, `<td class="imageFixedInCell"></td>`)
	})
}
