package resultshandling

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/anchore/grype/grype/match"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/notification"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

type DummyReporter struct{}

type attackScenarioReceiver struct {
	report *attackscenario.Report
}

func (r *attackScenarioReceiver) SetAttackScenarioReport(report attackscenario.Report) {
	copy := report
	r.report = &copy
}
func (*attackScenarioReceiver) PrintNextSteps() {}
func (*attackScenarioReceiver) ActionPrint(context.Context, *cautils.OPASessionObj, []cautils.ImageScanData) error {
	return nil
}
func (*attackScenarioReceiver) SetWriter(context.Context, string) error { return nil }
func (*attackScenarioReceiver) Score(float32)                           {}

func (dr *DummyReporter) Submit(_ context.Context, _ *cautils.OPASessionObj) error {
	return nil
}
func (dr *DummyReporter) SetTenantConfig(_ cautils.ITenantConfig) {}
func (dr *DummyReporter) DisplayMessage()                         {}
func (dr *DummyReporter) GetURL() string                          { return "" }

type capturingReporter struct {
	cves      []reportsummary.CVESummary
	images    []string
	submitted bool
}

func (r *capturingReporter) Submit(_ context.Context, data *cautils.OPASessionObj) error {
	r.submitted = true
	r.cves = append([]reportsummary.CVESummary(nil), data.Report.SummaryDetails.Vulnerabilities.CVESummary...)
	r.images = append([]string(nil), data.Report.SummaryDetails.Vulnerabilities.Images...)
	return nil
}
func (r *capturingReporter) SetTenantConfig(_ cautils.ITenantConfig) {}
func (r *capturingReporter) DisplayMessage()                         {}
func (r *capturingReporter) GetURL() string                          { return "" }

type combinedScanVulnerabilityProvider struct{}

func (combinedScanVulnerabilityProvider) PackageSearchNames(grypepkg.Package) []string {
	return nil
}
func (combinedScanVulnerabilityProvider) FindVulnerabilities(...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	return nil, nil
}
func (combinedScanVulnerabilityProvider) VulnerabilityMetadata(ref vulnerability.Reference) (*vulnerability.Metadata, error) {
	if ref.ID != "CVE-COMBINED" {
		return nil, errors.New("metadata not found")
	}
	return &vulnerability.Metadata{ID: ref.ID, Severity: "High"}, nil
}
func (combinedScanVulnerabilityProvider) Close() error { return nil }

type SpyPrinter struct {
	ActionPrintCalls     int
	ScoreCalls           int
	CloseCalls           int
	ActionPrintErr       error
	CloseErr             error
	PrintedImageScanData []cautils.ImageScanData
}

func (sp *SpyPrinter) SetWriter(_ context.Context, _ string) error { return nil }
func (sp *SpyPrinter) PrintNextSteps()                             {}
func (sp *SpyPrinter) ActionPrint(_ context.Context, _ *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	sp.ActionPrintCalls += 1
	sp.PrintedImageScanData = append([]cautils.ImageScanData(nil), imageScanData...)
	return sp.ActionPrintErr
}
func (sp *SpyPrinter) Score(_ float32) {
	sp.ScoreCalls += 1
}
func (sp *SpyPrinter) CloseWriter() error {
	sp.CloseCalls++
	return sp.CloseErr
}

func TestResultsHandlerHandleResultsPrintsResultsToUI(t *testing.T) {
	reporter := &DummyReporter{}
	var printers []printer.IPrinter
	uiPrinter := &SpyPrinter{}
	fakeScanData := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Score: 0.0,
			},
		},
	}

	rh := NewResultsHandler(reporter, printers, uiPrinter)
	rh.SetData(fakeScanData)

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{})
	assert.NoError(t, err)

	want := 1
	got := uiPrinter.ActionPrintCalls
	if got != want {
		t.Errorf("UI Printer was not called to print. Got calls: %d, want calls: %d", got, want)
	}
}

// TestResultsHandlerHandleResultsImageScanNilScanData reproduces issue #2430:
// image scans construct the handler with a nil ScanData (only ImageScanData is
// set), so HandleResults must not dereference ScanData. Before the fix this
// panicked with a nil pointer dereference in the VAP-reconcile block.
func TestResultsHandlerHandleResultsImageScanNilScanData(t *testing.T) {
	uiPrinter := &SpyPrinter{}
	outputPrinter := &SpyPrinter{}

	// Mirror core.ScanImage: nil reporter, nil ScanData, only ImageScanData.
	rh := NewResultsHandler(nil, []printer.IPrinter{outputPrinter}, uiPrinter)
	rh.ImageScanData = []cautils.ImageScanData{{}}

	assert.Nil(t, rh.ScanData)

	var err error
	assert.NotPanics(t, func() {
		err = rh.HandleResults(context.Background(), &cautils.ScanInfo{})
	})
	assert.NoError(t, err)

	// Results are still printed even though ScanData is nil...
	assert.Equal(t, 1, uiPrinter.ActionPrintCalls)
	assert.Equal(t, 1, outputPrinter.ActionPrintCalls)
	// ...but the compliance score is skipped, as it requires ScanData.
	assert.Equal(t, 0, outputPrinter.ScoreCalls)
}

// Partial results have no agreed artifact representation. HandleResults must
// not publish them through printers (which would write an ordinary report and
// scores with no completion marker), notify or submit as if the scan completed.
func TestResultsHandlerPartialResultsAreNotPublished(t *testing.T) {
	notifications := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		notifications++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	reporter := &capturingReporter{}
	uiPrinter := &SpyPrinter{}
	outputPrinter := &SpyPrinter{}
	jsonOut := filepath.Join(t.TempDir(), "report.json")
	jsonPrinter := printerv2.NewJsonPrinter()
	require.NoError(t, jsonPrinter.SetWriter(context.Background(), jsonOut))
	handler := NewResultsHandler(reporter, []printer.IPrinter{outputPrinter, jsonPrinter}, uiPrinter)
	handler.SetData(cautils.NewOPASessionObjMock())
	partialErr := errors.New("evaluation interrupted")
	handler.MarkPartial(partialErr)
	require.True(t, handler.IsPartial())
	require.ErrorIs(t, handler.GetScanError(), partialErr)

	scanInfo := &cautils.ScanInfo{NotifyURLs: []string{server.URL}}
	scanInfo.Submit.SetBool(true)
	err := handler.HandleResults(context.Background(), scanInfo)

	require.ErrorIs(t, err, partialErr)
	assert.Contains(t, err.Error(), "scan results are partial; output was not written")
	assert.Equal(t, 0, uiPrinter.ActionPrintCalls, "partial results must not be rendered")
	assert.Equal(t, 0, outputPrinter.ActionPrintCalls, "partial results must not be rendered")
	assert.Equal(t, 0, outputPrinter.ScoreCalls)
	contents, readErr := os.ReadFile(jsonOut)
	if readErr == nil {
		assert.Empty(t, contents, "the rendered JSON artifact must not contain a complete-looking report")
		assert.NotContains(t, string(contents), "complianceScore")
		assert.NotContains(t, string(contents), "summaryDetails")
	} else {
		require.ErrorIs(t, readErr, os.ErrNotExist, "a partial scan must not leave a rendered JSON artifact")
	}
	assert.Equal(t, 0, notifications, "a partial summary must not be delivered as complete")
	assert.False(t, reporter.submitted, "partial results must not be submitted as a complete report")
}

func TestResultsHandlerNotifyIsBestEffortAndDeliversOnlySummary(t *testing.T) {
	var received []byte
	success := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		var err error
		received, err = io.ReadAll(r.Body)
		require.NoError(t, err)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer success.Close()

	failure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failure.Close()

	scanData := cautils.NewOPASessionObjMock()
	want, err := json.Marshal(scanData.Report.SummaryDetails)
	require.NoError(t, err)
	handler := NewResultsHandler(nil, nil, &SpyPrinter{})
	handler.SetData(scanData)

	require.NoError(t, handler.HandleResults(context.Background(), &cautils.ScanInfo{
		NotifyURLs: []string{failure.URL + "/first?token=secret", success.URL + "/second?token=secret"},
	}))
	assert.JSONEq(t, string(want), string(received))
	var payload map[string]any
	require.NoError(t, json.Unmarshal(received, &payload))
	assert.NotContains(t, payload, "results")
	assert.NotContains(t, payload, "rawResources")
}

func TestResultsHandlerNotifyDeliversImageScanSummary(t *testing.T) {
	var received []byte
	success := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		var err error
		received, err = io.ReadAll(r.Body)
		require.NoError(t, err)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer success.Close()

	failure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failure.Close()

	handler := NewResultsHandler(nil, nil, &SpyPrinter{})
	handler.ImageScanData = []cautils.ImageScanData{
		{
			Image: "nginx:latest",
		},
	}

	require.NoError(t, handler.HandleResults(context.Background(), &cautils.ScanInfo{
		NotifyURLs: []string{failure.URL + "/first?token=secret", success.URL + "/second?token=secret"},
	}))

	var payload notification.ImageNotificationSummary
	require.NoError(t, json.Unmarshal(received, &payload))
	assert.Equal(t, []string{"nginx:latest"}, payload.Images)
}

func TestResultsHandlerNotifyHonorsImageSeverityFilters(t *testing.T) {
	var received []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		received, err = io.ReadAll(r.Body)
		require.NoError(t, err)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	highMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-HIGH", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-HIGH", Severity: "High"},
		},
		Package: grypepkg.Package{Name: "pkg-high", Version: "1.0"},
	}
	lowMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-LOW", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-LOW", Severity: "Low"},
		},
		Package: grypepkg.Package{Name: "pkg-low", Version: "1.0"},
	}

	handler := NewResultsHandler(nil, nil, &SpyPrinter{})
	originalMatches := match.NewMatches(highMatch, lowMatch)
	handler.ImageScanData = []cautils.ImageScanData{
		{
			Image:   "filtered:latest",
			Matches: originalMatches,
		},
	}

	require.NoError(t, handler.HandleResults(context.Background(), &cautils.ScanInfo{
		MinSeverity: "high",
		NotifyURLs:  []string{server.URL},
	}))

	var payload notification.ImageNotificationSummary
	require.NoError(t, json.Unmarshal(received, &payload))
	assert.Equal(t, 1, payload.TotalVulnerabilities)
	assert.Equal(t, 1, payload.SeverityCounts["High"])
	assert.Equal(t, 0, payload.SeverityCounts["Low"])
	require.Len(t, payload.TopVulnerabilities, 1)
	assert.Equal(t, "CVE-HIGH", payload.TopVulnerabilities[0].ID)

	// Ensure rh.ImageScanData remains unmutated for thresholds
	assert.Equal(t, 2, handler.ImageScanData[0].Matches.Count())
}

func TestResultsHandlerImageOutputHonorsMaxSeverityAndExcludesUnknown(t *testing.T) {
	lowMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-LOW", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-LOW", Severity: "Low"},
		},
	}
	mediumMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-MEDIUM", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-MEDIUM", Severity: "Medium"},
		},
	}
	highMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-HIGH", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-HIGH", Severity: "High"},
		},
	}
	negligibleMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-NEGLIGIBLE", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-NEGLIGIBLE", Severity: "Negligible"},
		},
	}
	unknownMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-UNKNOWN", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-UNKNOWN", Severity: "Unknown"},
		},
	}
	missingMetadataMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-NO-METADATA", Namespace: "nvd"},
		},
	}

	uiPrinter := &SpyPrinter{}
	handler := NewResultsHandler(nil, nil, uiPrinter)
	handler.ImageScanData = []cautils.ImageScanData{{
		Image:   "filtered:latest",
		Matches: match.NewMatches(lowMatch, mediumMatch, highMatch, negligibleMatch, unknownMatch, missingMetadataMatch),
	}}

	require.NoError(t, handler.HandleResults(context.Background(), &cautils.ScanInfo{MaxSeverity: "medium"}))

	require.Len(t, uiPrinter.PrintedImageScanData, 1)
	filteredMatches := uiPrinter.PrintedImageScanData[0].Matches
	assert.Equal(t, 3, filteredMatches.Count())
	assert.Equal(t, 6, handler.ImageScanData[0].Matches.Count(), "filtering output must not mutate findings used by thresholds")

	gotIDs := make([]string, 0, filteredMatches.Count())
	for _, finding := range filteredMatches.Sorted() {
		gotIDs = append(gotIDs, finding.Vulnerability.ID)
	}
	assert.ElementsMatch(t, []string{"CVE-LOW", "CVE-MEDIUM", "CVE-NEGLIGIBLE"}, gotIDs)
}

func TestResultsHandlerImageOutputResolvesSeverityFromProvider(t *testing.T) {
	providerMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-COMBINED", Namespace: "nvd"},
		},
	}

	uiPrinter := &SpyPrinter{}
	handler := NewResultsHandler(nil, nil, uiPrinter)
	handler.ImageScanData = []cautils.ImageScanData{{
		Image:                 "provider-severity:latest",
		Matches:               match.NewMatches(providerMatch),
		VulnerabilityProvider: combinedScanVulnerabilityProvider{},
	}}

	require.NoError(t, handler.HandleResults(context.Background(), &cautils.ScanInfo{MaxSeverity: "critical"}))

	require.Len(t, uiPrinter.PrintedImageScanData, 1)
	require.Equal(t, 1, uiPrinter.PrintedImageScanData[0].Matches.Count())
	assert.Equal(t, "CVE-COMBINED", uiPrinter.PrintedImageScanData[0].Matches.Sorted()[0].Vulnerability.ID)
	assert.Equal(t, 1, handler.ImageScanData[0].Matches.Count(), "filtering output must preserve original matches")
}

func TestResultsHandlerHandleResultsReturnsPrinterErrors(t *testing.T) {
	uiErr := errors.New("ui print failed")
	outputErr := errors.New("output print failed")
	closeErr := errors.New("output close failed")
	uiPrinter := &SpyPrinter{ActionPrintErr: uiErr}
	failedPrinter := &SpyPrinter{ActionPrintErr: outputErr, CloseErr: closeErr}
	successfulPrinter := &SpyPrinter{}
	rh := NewResultsHandler(nil, []printer.IPrinter{failedPrinter, successfulPrinter}, uiPrinter)
	rh.SetData(cautils.NewOPASessionObjMock())

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{})

	require.Error(t, err)
	assert.ErrorIs(t, err, uiErr)
	assert.ErrorIs(t, err, outputErr)
	assert.ErrorIs(t, err, closeErr)
	assert.Equal(t, 1, uiPrinter.ActionPrintCalls)
	assert.Equal(t, 1, failedPrinter.ActionPrintCalls)
	assert.Zero(t, failedPrinter.ScoreCalls, "a failed printer must not emit a score")
	assert.Equal(t, 1, failedPrinter.CloseCalls)
	assert.Equal(t, 1, successfulPrinter.ActionPrintCalls)
	assert.Equal(t, 1, successfulPrinter.ScoreCalls)
	assert.Equal(t, 1, successfulPrinter.CloseCalls)
}

func TestResultsHandlerHandleResultsPrintsBeforeReturningScanError(t *testing.T) {
	scanErr := errors.New("image scan failed")
	uiPrinter := &SpyPrinter{}
	outputPrinter := &SpyPrinter{}
	rh := NewResultsHandler(nil, []printer.IPrinter{outputPrinter}, uiPrinter)
	rh.SetData(cautils.NewOPASessionObjMock())
	rh.SetScanError(scanErr)

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{})

	require.ErrorIs(t, err, scanErr)
	assert.Equal(t, 1, uiPrinter.ActionPrintCalls)
	assert.Equal(t, 1, outputPrinter.ActionPrintCalls)
}

func TestCombinedJSONAndYAMLOutputDoesNotMutateSubmittedSession(t *testing.T) {
	imageMatch := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-COMBINED", Namespace: "nvd"},
			Metadata:  &vulnerability.Metadata{ID: "CVE-COMBINED", Severity: "High"},
		},
		Package: grypepkg.Package{
			ID:      grypepkg.ID("pkg-combined"),
			Name:    "pkg-combined",
			Version: "1.0.0",
		},
	}
	imageData := []cautils.ImageScanData{{
		Image:                 "combined:latest",
		Matches:               match.NewMatches(imageMatch),
		VulnerabilityProvider: combinedScanVulnerabilityProvider{},
	}}

	tests := []struct {
		name      string
		extension string
		printer   func() printer.IPrinter
	}{
		{name: "json", extension: ".json", printer: func() printer.IPrinter { return printerv2.NewJsonPrinter() }},
		{name: "yaml", extension: ".yaml", printer: func() printer.IPrinter { return printerv2.NewYamlPrinter() }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanData := &cautils.OPASessionObj{
				Report:   &reporthandlingv2.PostureReport{},
				Metadata: &reporthandlingv2.Metadata{},
			}
			reporter := &capturingReporter{}
			outputPrinter := tt.printer()
			outputPath := filepath.Join(t.TempDir(), "combined"+tt.extension)
			outputPrinter.SetWriter(context.Background(), outputPath)

			handler := NewResultsHandler(reporter, []printer.IPrinter{outputPrinter}, &SpyPrinter{})
			handler.SetData(scanData)
			handler.ImageScanData = imageData
			scanInfo := &cautils.ScanInfo{}
			scanInfo.Submit.SetBool(true)

			require.NoError(t, handler.HandleResults(context.Background(), scanInfo))

			output, err := os.ReadFile(outputPath)
			require.NoError(t, err)
			assert.Contains(t, string(output), "CVE-COMBINED", "combined local output lost image findings")
			assert.Empty(t, reporter.cves, "local output changed the submitted posture summary")
			assert.Empty(t, reporter.images, "local output changed the submitted posture summary")
			assert.Empty(t, handler.GetData().Report.SummaryDetails.Vulnerabilities.CVESummary)
			assert.Empty(t, handler.GetData().Report.SummaryDetails.Vulnerabilities.Images)
		})
	}
}

func TestValidatePrinter(t *testing.T) {
	tests := []struct {
		name        string
		scanType    cautils.ScanTypes
		scanContext cautils.ScanningContext
		format      string
		scanImages  bool
		expectErr   error
	}{
		{
			name:      "json format for cluster scan should not return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.JsonFormat,
			expectErr: nil,
		},
		{
			name:      "junit format for cluster scan should return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.JunitResultFormat,
			expectErr: nil,
		},
		{
			name:        "sarif format for cluster scan and git url context should not return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextGitLocal,
			format:      printer.SARIFFormat,
			expectErr:   nil,
		},
		{
			name:      "pretty format for cluster scan should not return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.PrettyFormat,
			expectErr: nil,
		},
		{
			name:      "github-actions format for cluster scan should return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.GitHubActionsFormat,
			expectErr: errors.New("format \"github-actions\" is only supported when scanning local files"),
		},
		{
			name:        "github-actions format for local dir scan should not return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextDir,
			format:      printer.GitHubActionsFormat,
			expectErr:   nil,
		},
		{
			name:      "html format for cluster scan should not return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.HtmlFormat,
			expectErr: nil,
		},
		{
			name:      "prometheus format for cluster scan should not return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.PrometheusFormat,
			expectErr: nil,
		},

		{
			name:      "json format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.JsonFormat,
			expectErr: nil,
		},
		{
			name:      "junit format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.JunitResultFormat,
			expectErr: nil,
		},
		{
			name:      "pretty format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.PrettyFormat,
			expectErr: nil,
		},
		{
			name:      "html format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.HtmlFormat,
			expectErr: nil,
		},
		{
			name:      "prometheus format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.PrometheusFormat,
			expectErr: nil,
		},
		{
			name:        "sarif format for cluster context should not return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextCluster,
			format:      printer.SARIFFormat,
			expectErr:   nil,
		},
		{
			name:        "sarif format for cluster context with image scanning should not return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextCluster,
			format:      printer.SARIFFormat,
			scanImages:  true,
			expectErr:   nil,
		},
		{
			name:      "sarif format without a scanning context should return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.SARIFFormat,
			expectErr: errors.New("format \"sarif\" is only supported when scanning local files"),
		},
		{
			name:        "github-actions format for cluster context should return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextCluster,
			format:      printer.GitHubActionsFormat,
			expectErr:   errors.New("format \"github-actions\" is only supported when scanning local files"),
		},
		{
			name:        "sarif format for local dir context should not return error",
			scanContext: cautils.ContextDir,
			format:      printer.SARIFFormat,
			expectErr:   nil,
		},
		{
			name:        "sarif format for local file context should not return error",
			scanContext: cautils.ContextFile,
			format:      printer.SARIFFormat,
			expectErr:   nil,
		},
		{
			name:        "sarif format for local git context should not return error",
			scanContext: cautils.ContextGitLocal,
			format:      printer.SARIFFormat,
			expectErr:   nil,
		},
		{
			name:        "gitlab-sast format for cluster context should return error",
			scanContext: cautils.ContextCluster,
			format:      printer.GitLabSASTFormat,
			expectErr:   errors.New("format \"gitlab-sast\" is only supported when scanning local files"),
		},
		{
			name:        "gitlab-sast format for local dir context should not return error",
			scanContext: cautils.ContextDir,
			format:      printer.GitLabSASTFormat,
			expectErr:   nil,
		},
		{
			name:        "gitlab-sast format for local file context should not return error",
			scanContext: cautils.ContextFile,
			format:      printer.GitLabSASTFormat,
			expectErr:   nil,
		},
		{
			name:        "gitlab-sast format for local git context should not return error",
			scanContext: cautils.ContextGitLocal,
			format:      printer.GitLabSASTFormat,
			expectErr:   nil,
		},
		{
			name:        "gitlab-codequality format for cluster context should return error",
			scanContext: cautils.ContextCluster,
			format:      printer.GitLabCodeQualityFormat,
			expectErr:   errors.New("format \"gitlab-codequality\" is only supported when scanning local files"),
		},
		{
			name:        "gitlab-codequality format for local dir context should not return error",
			scanContext: cautils.ContextDir,
			format:      printer.GitLabCodeQualityFormat,
			expectErr:   nil,
		},
		{
			name:        "gitlab-codequality format for remote git context should not return error",
			scanContext: cautils.ContextGitRemote,
			format:      printer.GitLabCodeQualityFormat,
			expectErr:   nil,
		},
		{
			name:      "gitlab-codequality format for image scan should return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.GitLabCodeQualityFormat,
			expectErr: errors.New("format \"gitlab-codequality\" is not supported for image scanning"),
		},
		{
			name:      "gitlab-sast format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.GitLabSASTFormat,
			expectErr: nil,
		},
		{
			name:      "pdf format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.PdfFormat,
			expectErr: nil,
		},
		{
			name:      "csv format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.CsvFormat,
			expectErr: nil,
		},
		{
			name:      "policyreport format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.PolicyReportFormat,
			expectErr: nil,
		},
		{
			name:      "gitlab-container-scanning format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.GitLabContainerScanningFormat,
			expectErr: nil,
		},
		{
			name:        "gitlab-container-scanning format for posture scan without images should return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextCluster,
			format:      printer.GitLabContainerScanningFormat,
			expectErr:   errors.New("format \"gitlab-container-scanning\" is only supported for image scanning"),
		},
		{
			name:        "gitlab-container-scanning format for posture scan with images should not return error",
			scanType:    cautils.ScanTypeCluster,
			scanContext: cautils.ContextCluster,
			format:      printer.GitLabContainerScanningFormat,
			scanImages:  true,
			expectErr:   nil,
		},
		{
			name:      "github-actions format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.GitHubActionsFormat,
			expectErr: nil,
		},
		{
			name:      "gitlab-codequality format for image scan should return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.GitLabCodeQualityFormat,
			expectErr: errors.New("format \"gitlab-codequality\" is not supported for image scanning"),
		},
		{
			name:      "pdf format for cluster scan should not return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.PdfFormat,
			expectErr: nil,
		},
		{
			name:      "cyclonedx-json format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.CycloneDXFormat,
			expectErr: nil,
		},
		{
			name:      "spdx-json format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.SPDXFormat,
			expectErr: nil,
		},
		{
			name:      "cyclonedx-json format for cluster scan without image scanning should return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.CycloneDXFormat,
			expectErr: errors.New("format \"cyclonedx-json\" is only supported for image scanning"),
		},
		{
			name:      "spdx-json format for cluster scan without image scanning should return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.SPDXFormat,
			expectErr: errors.New("format \"spdx-json\" is only supported for image scanning"),
		},
		{
			name:       "cyclonedx-json format for cluster scan with image scanning should not return error",
			scanType:   cautils.ScanTypeCluster,
			format:     printer.CycloneDXFormat,
			scanImages: true,
			expectErr:  nil,
		},
		{
			name:       "spdx-json format for cluster scan with image scanning should not return error",
			scanType:   cautils.ScanTypeCluster,
			format:     printer.SPDXFormat,
			scanImages: true,
			expectErr:  nil,
		},
		{
			name:      "markdown format for cluster scan should not return error",
			scanType:  cautils.ScanTypeCluster,
			format:    printer.MarkdownFormat,
			expectErr: nil,
		},
		{
			name:      "markdown format for image scan should not return error",
			scanType:  cautils.ScanTypeImage,
			format:    printer.MarkdownFormat,
			expectErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := ValidatePrinter(tt.scanType, tt.scanContext, tt.format, tt.scanImages)

			assert.Equal(t, tt.expectErr, got)
		})
	}
}

func TestNewPrinter_MarkdownFormat(t *testing.T) {
	scanInfo := &cautils.ScanInfo{Format: printer.MarkdownFormat}
	p := NewPrinter(context.TODO(), printer.MarkdownFormat, scanInfo, "")
	require.NotNil(t, p)
	_, ok := p.(*printerv2.MarkdownPrinter)
	assert.True(t, ok, "NewPrinter(MarkdownFormat) must return a *MarkdownPrinter")
}

// TestNewPrinter_PolicyReportFormat asserts that the printer learns about --label-selector. The
// selector also filters Namespaces, so a missing one does not prove that it was deleted.
func TestNewPrinter_PolicyReportFormat(t *testing.T) {
	tests := []struct {
		name          string
		labelSelector string
		wantKind      string
	}{
		{name: "no label selector", wantKind: "ClusterPolicyReport"},
		{name: "label selector", labelSelector: "app=web", wantKind: "PolicyReport"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Cluster
			session.ListedGVRs = map[string]bool{"/v1/namespaces": true}
			session.AllResources["subject"] = objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
				"kind": "ServiceAccount", "name": "deployer", "namespace": "team-b",
				"relatedObjects": []any{map[string]any{
					"apiVersion": "rbac.authorization.k8s.io/v1",
					"kind":       "ClusterRoleBinding",
					"metadata":   map[string]any{"name": "deployer"},
				}},
			})
			session.ResourcesResult["subject"] = resourcesresults.Result{
				ResourceID: "subject",
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-0035", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
			}

			output := filepath.Join(t.TempDir(), "report.yaml")
			p := NewPrinter(context.TODO(), printer.PolicyReportFormat, &cautils.ScanInfo{LabelSelector: tt.labelSelector}, "")
			require.NoError(t, p.SetWriter(context.TODO(), output))
			require.NoError(t, p.ActionPrint(context.TODO(), session, nil))
			require.NoError(t, ClosePrinter(p))
			content, err := os.ReadFile(output)
			require.NoError(t, err)
			var report struct {
				Kind string `json:"kind"`
			}
			require.NoError(t, yaml.Unmarshal(content, &report))
			assert.Equal(t, tt.wantKind, report.Kind)
		})
	}
}

func TestNewPrinter_GitLabCodeQualityFormat(t *testing.T) {
	scanInfo := &cautils.ScanInfo{Format: printer.GitLabCodeQualityFormat}
	p := NewPrinter(context.TODO(), printer.GitLabCodeQualityFormat, scanInfo, "")
	require.NotNil(t, p)
	_, ok := p.(*printerv2.GitLabCodeQualityPrinter)
	assert.True(t, ok, "NewPrinter(GitLabCodeQualityFormat) must return a *GitLabCodeQualityPrinter")
}

func TestNewPrinter_AttackScenarioView(t *testing.T) {
	scanInfo := &cautils.ScanInfo{Format: printer.JsonFormat, View: string(cautils.AttackScenarioViewType)}
	p := NewPrinter(context.TODO(), printer.JsonFormat, scanInfo, "")
	require.IsType(t, &printerv2.AttackScenarioPrinter{}, p)
}

func TestPrepareAttackScenarioReportSharesOneReportAcrossRenderers(t *testing.T) {
	ui := &attackScenarioReceiver{}
	prettyFile := &attackScenarioReceiver{}
	jsonFile := &attackScenarioReceiver{}
	rh := NewResultsHandler(nil, []printer.IPrinter{prettyFile, jsonFile}, ui)
	rh.ScanData = &cautils.OPASessionObj{}
	scanInfo := &cautils.ScanInfo{View: string(cautils.AttackScenarioViewType)}

	require.NoError(t, rh.PrepareAttackScenarioReport(scanInfo))
	assert.Nil(t, ui.report, "pre-render evaluation must not touch a renderer")
	assert.Nil(t, prettyFile.report, "pre-render evaluation must not touch a renderer")
	assert.Nil(t, jsonFile.report, "pre-render evaluation must not touch a renderer")
	require.NoError(t, rh.attachAttackScenarioReport(scanInfo))
	require.NotNil(t, ui.report)
	require.NotNil(t, prettyFile.report)
	require.NotNil(t, jsonFile.report)
	assert.Equal(t, ui.report, prettyFile.report)
	assert.Equal(t, ui.report, jsonFile.report)
	assert.Equal(t, attackscenario.Format, ui.report.Format)
	assert.NotEmpty(t, ui.report.Results)
	assert.False(t, ui.report.ExecutionVerified)
}

func TestHandleResultsClosesPrintersWhenAttackScenarioRendererIsMissing(t *testing.T) {
	ui := &SpyPrinter{}
	output := &SpyPrinter{}
	rh := NewResultsHandler(nil, []printer.IPrinter{output}, ui)
	rh.ScanData = &cautils.OPASessionObj{}
	rh.attackScenarioReport = &attackscenario.Report{Format: attackscenario.Format}

	err := rh.HandleResults(t.Context(), &cautils.ScanInfo{View: string(cautils.AttackScenarioViewType)})
	require.ErrorContains(t, err, "no attack-scenario renderer is configured")
	assert.Zero(t, ui.ActionPrintCalls)
	assert.Zero(t, output.ActionPrintCalls)
	assert.Equal(t, 1, ui.CloseCalls)
	assert.Equal(t, 1, output.CloseCalls)
}

func TestAttackScenarioVerdictsDoNotChangeHandleResultsExitStatus(t *testing.T) {
	ui := &attackScenarioReceiver{}
	rh := NewResultsHandler(nil, nil, ui)
	rh.ScanData = &cautils.OPASessionObj{}
	rh.attackScenarioReport = &attackscenario.Report{
		Format: attackscenario.Format,
		Results: []attackscenario.Result{
			{Scenario: "true-scenario", Verdict: attackscenario.True.String()},
			{Scenario: "unknown-scenario", Verdict: attackscenario.Unknown.String()},
		},
		Summary: attackscenario.Summary{True: 1, Unknown: 1, Total: 2},
	}

	require.NoError(t, rh.HandleResults(t.Context(), &cautils.ScanInfo{View: string(cautils.AttackScenarioViewType)}))
}

func TestNewPrinter(t *testing.T) {
	defaultVersion := "v2"
	ctx := context.Background()
	tests := []struct {
		name     string
		format   string
		viewType string
		version  string
	}{
		{
			name:     "JSON printer v1",
			format:   "json",
			viewType: "resource",
			version:  "v1",
		},
		{
			name:     "JSON printer v2",
			format:   "json",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "JSON printer unknown v3",
			format:   "json",
			viewType: "resource",
			version:  "v3",
		},
		{
			name:     "JUNIT printer",
			format:   "junit",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "Prometheus printer",
			format:   "prometheus",
			viewType: "control",
			version:  defaultVersion,
		},
		{
			name:     "Pdf printer",
			format:   "pdf",
			viewType: "security",
			version:  defaultVersion,
		},
		{
			name:     "HTML printer",
			format:   "html",
			viewType: "control",
			version:  defaultVersion,
		},
		{
			name:     "Sarif printer",
			format:   "sarif",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "GitLab SAST printer",
			format:   "gitlab-sast",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "GitLab Code Quality printer",
			format:   "gitlab-codequality",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "CycloneDX printer",
			format:   "cyclonedx-json",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "SPDX printer",
			format:   "spdx-json",
			viewType: "resource",
			version:  defaultVersion,
		},
		{
			name:     "Pretty printer",
			format:   "pretty-printer",
			viewType: "control",
			version:  defaultVersion,
		},
		{
			name:     "Invalid format printer",
			format:   "pretty",
			viewType: "security",
			version:  defaultVersion,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				Format:        tt.format,
				FormatVersion: tt.version,
				View:          tt.viewType,
			}
			p := NewPrinter(ctx, tt.format, scanInfo, "my-cluster")
			assert.NotNil(t, p)
		})
	}
}

func makeResultsHandler(complianceScore, riskScore float32) *ResultsHandler {
	fakeScanData := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Score:           riskScore,
				ComplianceScore: complianceScore,
			},
		},
		Metadata: &reporthandlingv2.Metadata{},
	}
	rh := NewResultsHandler(&DummyReporter{}, nil, &SpyPrinter{})
	rh.SetData(fakeScanData)
	return rh
}

func TestGetComplianceScore(t *testing.T) {
	tests := []struct {
		name            string
		complianceScore float32
		want            float32
	}{
		{name: "zero score", complianceScore: 0, want: 0},
		{name: "full score", complianceScore: 100, want: 100},
		{name: "partial score", complianceScore: 67.5, want: 67.5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rh := makeResultsHandler(tt.complianceScore, 0)
			assert.Equal(t, tt.want, rh.GetComplianceScore())
		})
	}
}

func TestGetRiskScore(t *testing.T) {
	tests := []struct {
		name      string
		riskScore float32
		want      float32
	}{
		{name: "zero risk", riskScore: 0, want: 0},
		{name: "full risk", riskScore: 100, want: 100},
		{name: "partial risk", riskScore: 42.0, want: 42.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rh := makeResultsHandler(0, tt.riskScore)
			assert.Equal(t, tt.want, rh.GetRiskScore())
		})
	}
}

func TestSetDataGetData(t *testing.T) {
	rh := NewResultsHandler(&DummyReporter{}, nil, &SpyPrinter{})
	assert.Nil(t, rh.GetData())

	data := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				ComplianceScore: 55.0,
			},
		},
	}
	rh.SetData(data)
	assert.Equal(t, data, rh.GetData())
	assert.Equal(t, float32(55.0), rh.GetComplianceScore())
}

func TestSetDataInvalidatesPreparedAttackScenarioReportOnlyForNewSession(t *testing.T) {
	first := &cautils.OPASessionObj{}
	second := &cautils.OPASessionObj{}
	rh := NewResultsHandler(nil, nil, &SpyPrinter{})
	rh.SetData(first)
	prepared := &attackscenario.Report{Format: attackscenario.Format}
	rh.attackScenarioReport = prepared

	rh.SetData(first)
	assert.Same(t, prepared, rh.attackScenarioReport, "same scan session should reuse its prepared report")
	rh.SetData(second)
	assert.Nil(t, rh.attackScenarioReport, "a different scan session must not reuse a stale report")
}

func TestToJson(t *testing.T) {
	rh := makeResultsHandler(75.0, 50.0)
	data, err := rh.ToJson()
	assert.NoError(t, err)
	assert.NotEmpty(t, data)

	// verify it is valid JSON
	var out map[string]any
	assert.NoError(t, json.Unmarshal(data, &out))
	assert.NotContains(t, out, "exceptionAudit")
}

func TestToJsonIncludesExceptionAuditWhenSet(t *testing.T) {
	rh := makeResultsHandler(75.0, 50.0)
	rh.ScanData.ExceptionAudit = &cautils.ExceptionAudit{
		Generated: true,
		Summary: cautils.ExceptionAuditSummary{
			Total:   1,
			Active:  1,
			Matched: 1,
		},
		Items: []cautils.ExceptionAuditItem{{
			Name:       "matched-exception",
			Status:     "matched",
			MatchCount: 1,
			ControlIDs: []string{"C-0001"},
		}},
	}

	data, err := rh.ToJson()
	require.NoError(t, err)

	var out struct {
		ExceptionAudit *cautils.ExceptionAudit `json:"exceptionAudit"`
	}
	require.NoError(t, json.Unmarshal(data, &out))
	require.NotNil(t, out.ExceptionAudit)
	assert.Equal(t, rh.ScanData.ExceptionAudit, out.ExceptionAudit)
}

// requireJSONSubset verifies that every value in the legacy JSON remains at
// the same path, while allowing the enriched output to add new object fields.
func requireJSONSubset(t *testing.T, want, got any, path string) {
	t.Helper()
	switch want := want.(type) {
	case map[string]any:
		gotMap, ok := got.(map[string]any)
		require.Truef(t, ok, "%s type = %T; want object", path, got)
		for key, wantValue := range want {
			gotValue, exists := gotMap[key]
			require.Truef(t, exists, "legacy JSON path %s.%s disappeared", path, key)
			requireJSONSubset(t, wantValue, gotValue, path+"."+key)
		}
	case []any:
		gotSlice, ok := got.([]any)
		require.Truef(t, ok, "%s type = %T; want array", path, got)
		require.Len(t, gotSlice, len(want), "%s length changed", path)
		for i := range want {
			requireJSONSubset(t, want[i], gotSlice[i], fmt.Sprintf("%s[%d]", path, i))
		}
	default:
		assert.Equalf(t, want, got, "legacy JSON value at %s changed", path)
	}
}

func asLegacyPostureReport(report *reporthandlingv2.PostureReport) *reporthandlingv2.PostureReport {
	return report
}

func TestResultsHandlerToJSONPreservesLegacyFieldsAndAddsEnrichment(t *testing.T) {
	const controlID = "C-ENRICHED"
	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "app",
			"namespace": "tenant-a",
			"labels": map[string]any{
				"team":    "platform",
				"ignored": "not-copied",
			},
		},
	})
	resourceID := resource.GetID()
	scanData := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			ReportGenerationTime: time.Date(2026, time.August, 9, 1, 2, 3, 456789123, time.UTC),
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{
					controlID: {ControlID: controlID, Name: "enriched control", ScoreFactor: 7},
				},
			},
		},
		Metadata: &reporthandlingv2.Metadata{},
		AllResources: map[string]workloadinterface.IMetadata{
			resourceID: resource,
		},
		ResourcesResult: map[string]resourcesresults.Result{
			resourceID: {
				ResourceID: resourceID,
				RawResource: &reporthandling.Resource{
					ResourceID: resourceID,
					Object:     map[string]any{"compatibilityMarker": "preserved"},
				},
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: controlID, Name: "enriched control"},
				},
			},
		},
		LabelsToCopy: []string{"team"},
		ScanCoverage: cautils.ScanCoverage{
			PartialGVRPulls: []cautils.PartialGVRPull{
				{GVR: "/v1/pods", Selector: "metadata.namespace=tenant-b", Error: "forbidden"},
			},
			CoverageScore: 98,
			Degraded:      true,
		},
		OmitRawResources: true,
	}
	rh := NewResultsHandler(&DummyReporter{}, nil, &SpyPrinter{})
	rh.SetData(scanData)

	legacyData, err := json.Marshal(printerv2.FinalizeResults(scanData))
	require.NoError(t, err)
	var legacyOutput map[string]any
	require.NoError(t, json.Unmarshal(legacyData, &legacyOutput))

	data, err := rh.ToJson()
	require.NoError(t, err)
	var output map[string]any
	require.NoError(t, json.Unmarshal(data, &output))
	assert.Contains(t, output, "resourceLabels")
	assert.Contains(t, output, "scanCoverage")
	summary, ok := output["summaryDetails"].(map[string]any)
	require.True(t, ok)
	controls, ok := summary["controls"].(map[string]any)
	require.True(t, ok)
	control, ok := controls[controlID].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "High", control["severity"])
	results, ok := output["results"].([]any)
	require.True(t, ok)
	require.Len(t, results, 1)
	result, ok := results[0].(map[string]any)
	require.True(t, ok)
	resultControls, ok := result["controls"].([]any)
	require.True(t, ok)
	require.Len(t, resultControls, 1)
	resultControl, ok := resultControls[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "High", resultControl["severity"])
	labels, ok := output["resourceLabels"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "platform", labels[resourceID].(map[string]any)["team"])
	coverage, ok := output["scanCoverage"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, true, coverage["degraded"])

	// ToJson historically marshaled FinalizeResults directly. All of that JSON
	// must remain intact; the new fields are additive only.
	for _, key := range []string{"reportGUID", "jobID", "paginationInfo", "customerGUIDGenerated"} {
		require.Contains(t, legacyOutput, key)
	}
	requireJSONSubset(t, legacyOutput, output, "$")

	// The legacy typed accessor remains source-compatible and retains its
	// established opa-utils return type.
	legacy := asLegacyPostureReport(rh.GetResults())
	require.NotNil(t, legacy)
	assert.Equal(t, float32(7), legacy.SummaryDetails.Controls[controlID].ScoreFactor)
}

func TestGetComplianceScoreAndRiskScoreAreIndependent(t *testing.T) {
	rh := makeResultsHandler(80.0, 40.0)
	assert.Equal(t, float32(80.0), rh.GetComplianceScore())
	assert.Equal(t, float32(40.0), rh.GetRiskScore())
	assert.NotEqual(t, rh.GetComplianceScore(), rh.GetRiskScore())
}

// TestValidatePrinter_ImageFormatsInvariant pins the invariant itself: every
// format in printer.ImageFormats must be accepted for image scans, and every
// format in printer.AllFormats that is NOT in printer.ImageFormats (e.g. github-actions)
// must be rejected. This is what stops a future format from silently
// inheriting image-scan support just by being added to AllFormats (#2782 review).
func TestValidatePrinter_ImageFormatsInvariant(t *testing.T) {
	for _, format := range printer.ImageFormats {
		t.Run("accepted: "+format, func(t *testing.T) {
			_, err := ValidatePrinter(cautils.ScanTypeImage, cautils.ScanningContext(""), format)
			assert.NoError(t, err)
		})
	}

	for _, format := range printer.AllFormats {
		if slices.Contains(printer.ImageFormats, format) {
			continue
		}
		t.Run("rejected: "+format, func(t *testing.T) {
			_, err := ValidatePrinter(cautils.ScanTypeImage, cautils.ScanningContext(""), format)
			assert.Error(t, err)
		})
	}
}

// TestClosePrinter_AllV2PrintersImplementErrorCloser tests that all v2 report printers implement
// the CloseWriter() error interface and properly surface errors on already-closed writers.
func TestClosePrinter_AllV2PrintersImplementErrorCloser(t *testing.T) {
	printers := []struct {
		name    string
		printer printer.IPrinter
	}{
		{"json", printerv2.NewJsonPrinter()},
		{"sarif", printerv2.NewSARIFPrinter(false)},
		{"html", printerv2.NewHtmlPrinter(false)},
		{"yaml", printerv2.NewYamlPrinter()},
		{"junit", printerv2.NewJunitPrinter(false)},
		{"markdown", printerv2.NewMarkdownPrinter()},
		{"pdf", printerv2.NewPdfPrinter()},
		{"prometheus", printerv2.NewPrometheusPrinter(false)},
		{"spdx", printerv2.NewSPDXPrinter()},
		{"cyclonedx", printerv2.NewCycloneDXPrinter()},
		{"gitlabsast", printerv2.NewGitLabSASTPrinter(false)},
		{"githubactions", printerv2.NewGitHubActionsPrinter()},
		{"csv", printerv2.NewCsvPrinter(false)},
		{"exceptions", printerv2.NewExceptionsPrinter()},
		{"pretty", printerv2.NewPrettyPrinter(false, "1.0", false, cautils.ControlViewType, cautils.ScanTypeCluster, nil, "", false, false)},
		{"silent", &printerv2.SilentPrinter{}},
	}

	type errorCloser interface {
		CloseWriter() error
	}

	for _, tt := range printers {
		t.Run(tt.name, func(t *testing.T) {
			closer, ok := tt.printer.(errorCloser)
			require.True(t, ok, "printer %T must implement CloseWriter() error", tt.printer)

			// When writer is nil/stdout, CloseWriter() must succeed
			err := closer.CloseWriter()
			assert.NoError(t, err)

			if tt.name == "silent" {
				return
			}

			// When writer points to an explicit file, SetWriter and CloseWriter must work cleanly
			tmp, tmpErr := os.CreateTemp(t.TempDir(), "close_test*")
			require.NoError(t, tmpErr)
			targetName := tmp.Name()
			_ = tmp.Close()

			setErr := tt.printer.SetWriter(context.Background(), targetName)
			require.NoError(t, setErr)

			// 1. Initial close on active writer must succeed
			closeErr := ClosePrinter(tt.printer)
			assert.NoError(t, closeErr)

			// 2. Subsequent close on already-closed writer must surface the underlying error
			secondCloseErr := ClosePrinter(tt.printer)
			assert.Error(t, secondCloseErr, "ClosePrinter must surface error on already-closed writer for %s", tt.name)
		})
	}
}

// mockFailingClosePrinter is a mock IPrinter implementation whose CloseWriter method returns a simulated error.
type mockFailingClosePrinter struct {
	printer.IPrinter
}

// CloseWriter returns a simulated error during writer closure.
func (m *mockFailingClosePrinter) CloseWriter() error {
	return errors.New("simulated close flush failure")
}

// ActionPrint is a no-op implementation of IPrinter.ActionPrint for testing.
func (m *mockFailingClosePrinter) ActionPrint(_ context.Context, _ *cautils.OPASessionObj, _ []cautils.ImageScanData) error {
	return nil
}

// Score is a no-op implementation of IPrinter.Score for testing.
func (m *mockFailingClosePrinter) Score(_ float32) {}

// PrintNextSteps is a no-op implementation of IPrinter.PrintNextSteps for testing.
func (m *mockFailingClosePrinter) PrintNextSteps() {}

// TestHandleResults_PropagatesPrinterCloseErrors verifies that ResultsHandler.HandleResults
// joins and propagates close errors returned by UI and output printers.
func TestHandleResults_PropagatesPrinterCloseErrors(t *testing.T) {
	rh := &ResultsHandler{
		UiPrinter:   &mockFailingClosePrinter{},
		PrinterObjs: []printer.IPrinter{&mockFailingClosePrinter{}},
	}
	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ui printer close: simulated close flush failure")
	assert.Contains(t, err.Error(), "output printer *resultshandling.mockFailingClosePrinter close: simulated close flush failure")
}

// TestHandleResults_RestoresReportAfterSeverityFilter verifies that after
// HandleResults returns, both SummaryDetails.Controls and every
// Results[i].AssociatedControls are restored to their unfiltered state.
// Without this guarantee, httphandler persistence and operator storage that
// read rh.ScanData after the call would receive an internally inconsistent
// PostureReport: full summary counts beside severity-filtered per-resource lists.
func TestHandleResults_RestoresReportAfterSeverityFilter(t *testing.T) {
	sessionObj := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: map[string]reportsummary.ControlSummary{
					"C-low":    {ControlID: "C-low", ScoreFactor: 1},
					"C-high":   {ControlID: "C-high", ScoreFactor: 7},
					"C-medium": {ControlID: "C-medium", ScoreFactor: 4},
				},
			},
		},
		ResourcesResult: map[string]resourcesresults.Result{
			"resource-1": {
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-low"},
					{ControlID: "C-high"},
				},
			},
		},
	}

	rh := &ResultsHandler{
		ScanData:  sessionObj,
		UiPrinter: &SpyPrinter{},
	}

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{
		MinSeverity: "high",
	})
	require.NoError(t, err)

	// Both Controls and AssociatedControls must be fully restored so that
	// any caller reading rh.ScanData after HandleResults sees a consistent report.
	assert.Len(t, rh.ScanData.Report.SummaryDetails.Controls, 3, "Controls must be unfiltered after HandleResults")
	assert.Len(t, rh.ScanData.ResourcesResult["resource-1"].AssociatedControls, 2, "AssociatedControls must be unfiltered after HandleResults")
}

func TestHandleResults_PdfNoControlsAfterSeverityFilter(t *testing.T) {
	ctx := context.Background()
	session := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{
					"C-LOW": {ControlID: "C-LOW", ScoreFactor: 1, StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
			},
		},
		ScanCoverage: cautils.ScanCoverage{
			Degraded:          true,
			EvaluatedControls: 1,
			TotalControls:     2,
			CoverageScore:     50,
			NotEvaluatedControls: []cautils.NotEvaluatedControl{
				{ControlID: "C-SKIPPED", Reason: "cronjobs API unavailable"},
			},
		},
	}
	outputPath := filepath.Join(t.TempDir(), "filtered.pdf")
	p := printerv2.NewPdfPrinter()
	require.NoError(t, p.SetWriter(ctx, outputPath))
	t.Cleanup(func() { _ = p.CloseWriter() })
	rh := &ResultsHandler{
		ScanData:    session,
		UiPrinter:   &SpyPrinter{},
		PrinterObjs: []printer.IPrinter{p},
		ImageScanData: []cautils.ImageScanData{
			{Image: "combined:latest", Matches: match.NewMatches()},
		},
	}
	require.NoError(t, rh.HandleResults(ctx, &cautils.ScanInfo{MinSeverity: "high"}))

	raw, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	content := string(raw)
	assert.Contains(t, content, "No matching posture controls")
	assert.NotContains(t, content, "C-LOW")
	assert.Contains(t, content, "Scan coverage")
	assert.Contains(t, content, "Skipped controls")
	assert.Contains(t, content, "C-SKIPPED")
	assert.Contains(t, content, "cronjobs API unavailable")
	assert.Contains(t, content, "Image scan: combined:latest")
	assert.Contains(t, content, "No vulnerabilities found")
}

// TestHandleResults_ComputesVAPCoverage verifies the vapreconcile.BuildCoverage
// wiring added alongside the existing BuildIndex/EnrichSummary call: a
// control bound to a policy whose only binding is scoped to a namespace the
// failing resource is not in must come out Bound but not FullyCovered.
func TestHandleResults_ComputesVAPCoverage(t *testing.T) {
	vap := unstructured.Unstructured{}
	vap.SetName("policy-a")
	vap.SetLabels(map[string]string{"controlId": "C-scoped"})

	binding := unstructured.Unstructured{
		Object: map[string]any{
			"spec": map[string]any{
				"policyName": "policy-a",
				"matchResources": map[string]any{
					"namespaceSelector": map[string]any{
						"matchLabels": map[string]any{"env": "prod"},
					},
				},
			},
		},
	}
	binding.SetName("binding-a")

	failingResource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "app",
			"namespace": "dev",
		},
	})
	devNamespace := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name":   "dev",
			"labels": map[string]any{"env": "dev"},
		},
	})
	resourceID := failingResource.GetID()

	sessionObj := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: map[string]reportsummary.ControlSummary{
					"C-scoped": {ControlID: "C-scoped", ScoreFactor: 7},
				},
			},
		},
		ResourcesResult: map[string]resourcesresults.Result{
			resourceID: {
				ResourceID: resourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-scoped", Status: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
			},
		},
		AllResources: map[string]workloadinterface.IMetadata{
			resourceID:           failingResource,
			devNamespace.GetID(): devNamespace,
		},
		VAPPolicies: []unstructured.Unstructured{vap},
		VAPBindings: []unstructured.Unstructured{binding},
	}

	rh := &ResultsHandler{
		ScanData:  sessionObj,
		UiPrinter: &SpyPrinter{},
	}

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{})
	require.NoError(t, err)

	require.Contains(t, rh.ScanData.VAPCoverage, "C-scoped")
	coverage := rh.ScanData.VAPCoverage["C-scoped"]
	assert.True(t, coverage.Bound, "the binding names the control's policy, so it must be Bound")
	assert.False(t, coverage.FullyCovered(), "the binding's namespaceSelector only matches env=prod, so the dev-namespace failure must not be covered")
	require.Len(t, coverage.Resources, 1)
	assert.False(t, coverage.Resources[0].Covered)
	assert.Contains(t, coverage.Resources[0].Reason, "namespaceSelector")

	// The existing coarse signal must still be populated exactly as before.
	require.NotNil(t, rh.ScanData.Report.SummaryDetails.Controls["C-scoped"].VAPEnforcement)
	assert.True(t, rh.ScanData.Report.SummaryDetails.Controls["C-scoped"].VAPEnforcement.Bound)
}

func makeFilteredSession() *cautils.OPASessionObj {
	return &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: map[string]reportsummary.ControlSummary{
					"C-low":  {ControlID: "C-low", ScoreFactor: 1},
					"C-high": {ControlID: "C-high", ScoreFactor: 7},
				},
			},
		},
		ResourcesResult: map[string]resourcesresults.Result{
			"resource-1": {
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{ControlID: "C-low"},
					{ControlID: "C-high"},
				},
			},
		},
	}
}

// TestSnapshotRestoreReport_NamespaceSummaries verifies the namespace rollup
// follows the same output-only contract as the rest of the report: severity
// filtering may replace it for printers and submission, and restoreReport must
// put the pre-filter rollup back for the caller's threshold evaluation.
func TestSnapshotRestoreReport_NamespaceSummaries(t *testing.T) {
	sessionObj := &cautils.OPASessionObj{Report: &reporthandlingv2.PostureReport{}}
	original := cautils.NamespaceSummaries{{Namespace: "app", ComplianceScore: 100, TotalControls: 1}}
	sessionObj.NamespaceSummaries = original

	snap := snapshotReport(sessionObj)

	filtered := cautils.NamespaceSummaries{{Namespace: "app", ComplianceScore: 50, TotalControls: 1}}
	sessionObj.NamespaceSummaries = filtered
	require.Equal(t, filtered, sessionObj.NamespaceSummaries)

	restoreReport(sessionObj, snap)
	assert.Equal(t, original, sessionObj.NamespaceSummaries,
		"restoreReport must put back the pre-filter namespace rollup")
}

// TestHandleResults_RestoresReportOnPrinterError verifies that the deferred
// restoreReport fires even when a printer close fails and HandleResults returns
// an error, so rh.ScanData.Report is never left permanently filtered.
func TestHandleResults_RestoresReportOnPrinterError(t *testing.T) {
	sessionObj := makeFilteredSession()

	rh := &ResultsHandler{
		ScanData:    sessionObj,
		UiPrinter:   &mockFailingClosePrinter{},
		PrinterObjs: []printer.IPrinter{&mockFailingClosePrinter{}},
	}

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{MinSeverity: "high"})
	require.Error(t, err)

	assert.Len(t, rh.ScanData.Report.SummaryDetails.Controls, 2,
		"Controls must be restored after printer error")
	assert.Len(t, rh.ScanData.ResourcesResult["resource-1"].AssociatedControls, 2,
		"AssociatedControls must be restored after printer error")
}

type failingReporter struct{}

func (r *failingReporter) Submit(_ context.Context, _ *cautils.OPASessionObj) error {
	return errors.New("simulated submit failure")
}
func (r *failingReporter) SetTenantConfig(_ cautils.ITenantConfig) {}
func (r *failingReporter) DisplayMessage()                         {}
func (r *failingReporter) GetURL() string                          { return "" }

// TestHandleResults_RestoresReportOnSubmitError verifies that the deferred
// restoreReport fires even when ReporterObj.Submit fails and HandleResults
// returns an error, so rh.ScanData.Report is never left permanently filtered.
func TestHandleResults_RestoresReportOnSubmitError(t *testing.T) {
	sessionObj := makeFilteredSession()
	submit := true

	rh := &ResultsHandler{
		ScanData:    sessionObj,
		UiPrinter:   &SpyPrinter{},
		ReporterObj: &failingReporter{},
	}

	err := rh.HandleResults(context.Background(), &cautils.ScanInfo{
		MinSeverity: "high",
		Submit:      cautils.NewBoolPtr(&submit),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "simulated submit failure")

	assert.Len(t, rh.ScanData.Report.SummaryDetails.Controls, 2,
		"Controls must be restored after submit error")
	assert.Len(t, rh.ScanData.ResourcesResult["resource-1"].AssociatedControls, 2,
		"AssociatedControls must be restored after submit error")
}

// capturingScorePrinter records the summary values it observes while printing,
// so tests can assert printers see the severity-filtered (recomputed) report.
type capturingScorePrinter struct {
	score         float32
	controlsCount reportsummary.SeverityCounters
}

func (c *capturingScorePrinter) SetWriter(_ context.Context, _ string) error { return nil }
func (c *capturingScorePrinter) PrintNextSteps()                             {}
func (c *capturingScorePrinter) ActionPrint(_ context.Context, data *cautils.OPASessionObj, _ []cautils.ImageScanData) error {
	if data != nil && data.Report != nil {
		c.score = data.Report.SummaryDetails.ComplianceScore
		c.controlsCount = data.Report.SummaryDetails.ControlsSeverityCounters
	}
	return nil
}
func (c *capturingScorePrinter) Score(score float32) { c.score = score }

// TestHandleResults_PrintsFilteredScoreAndRestoresUnfiltered verifies that a
// severity filter makes printers (including p.Score(rh.GetComplianceScore()))
// see the recomputed score over the retained controls, while the post-call
// GetComplianceScore()/GetRiskScore() used by the exit gate return the
// original unfiltered values. Restoring the recomputed fields is what keeps
// --compliance-threshold semantics unchanged when --min-severity is set.
func TestHandleResults_PrintsFilteredScoreAndRestoresUnfiltered(t *testing.T) {
	compLow := float32(100)
	compHigh := float32(20)
	compCritical := float32(10)
	sessionObj := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: reportsummary.ControlSummaries{
					"C-low":      {ControlID: "C-low", ScoreFactor: 1, ComplianceScore: &compLow},
					"C-high":     {ControlID: "C-high", ScoreFactor: 7, ComplianceScore: &compHigh, StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
					"C-critical": {ControlID: "C-critical", ScoreFactor: 9, ComplianceScore: &compCritical, StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed}},
				},
				ComplianceScore:          43.33, // stale full-set values, restored after HandleResults
				Score:                    44.44,
				ControlsSeverityCounters: reportsummary.SeverityCounters{HighSeverityCounter: 9, CriticalSeverityCounter: 1},
			},
		},
	}

	capture := &capturingScorePrinter{}
	rh := &ResultsHandler{
		ScanData:    sessionObj,
		UiPrinter:   &SpyPrinter{},
		PrinterObjs: []printer.IPrinter{capture},
	}

	require.NoError(t, rh.HandleResults(context.Background(), &cautils.ScanInfo{MinSeverity: "high"}))

	// Printers ran inside the filtered window: score and counters must reflect
	// only the retained (high/critical) controls.
	assert.Equal(t, float32(15), capture.score, "printed score must be recomputed over retained controls")
	assert.Equal(t, reportsummary.SeverityCounters{HighSeverityCounter: 1, CriticalSeverityCounter: 1}, capture.controlsCount,
		"printed severity counters must be recomputed over retained controls")

	// After HandleResults returns, the report is restored so the exit gate sees
	// the true unfiltered score.
	assert.Equal(t, float32(43.33), rh.GetComplianceScore(), "exit gate must see the unfiltered compliance score")
	assert.Equal(t, float32(44.44), rh.GetRiskScore(), "exit gate must see the unfiltered risk score")
	assert.Equal(t, reportsummary.SeverityCounters{HighSeverityCounter: 9, CriticalSeverityCounter: 1}, rh.ScanData.Report.SummaryDetails.ControlsSeverityCounters,
		"severity counters must be restored after HandleResults")
	assert.Len(t, rh.ScanData.Report.SummaryDetails.Controls, 3, "Controls must be unfiltered after HandleResults")
}

func TestResultsHandlerHandleResultsRestoresFrameworkControls(t *testing.T) {
	scanData := &cautils.OPASessionObj{
		Report: &reporthandlingv2.PostureReport{
			SummaryDetails: reportsummary.SummaryDetails{
				Controls: map[string]reportsummary.ControlSummary{
					"C-1": {ControlID: "C-1", ScoreFactor: 2},
					"C-2": {ControlID: "C-2", ScoreFactor: 9},
				},
				StatusCounters: reportsummary.StatusCounters{FailedResources: 3},
				Status:         apis.StatusFailed,
				Frameworks: []reportsummary.FrameworkSummary{{
					Name: "NSA",
					Controls: map[string]reportsummary.ControlSummary{
						"C-1": {ControlID: "C-1", ScoreFactor: 2},
						"C-2": {ControlID: "C-2", ScoreFactor: 9},
					},
					StatusCounters: reportsummary.StatusCounters{FailedResources: 3},
					Status:         apis.StatusFailed,
				}},
			},
		},
	}

	spy := &SpyPrinter{}
	rh := NewResultsHandler(&DummyReporter{}, nil, spy)
	rh.SetData(scanData)

	require.NoError(t, rh.HandleResults(context.Background(), &cautils.ScanInfo{MinSeverity: "high"}))

	assert.Len(t, scanData.Report.SummaryDetails.Controls, 2)
	assert.Len(t, scanData.Report.SummaryDetails.Frameworks[0].Controls, 2)
	assert.Equal(t, 3, scanData.Report.SummaryDetails.StatusCounters.Failed())
	assert.Equal(t, apis.StatusFailed, scanData.Report.SummaryDetails.Status)
	assert.Equal(t, 3, scanData.Report.SummaryDetails.Frameworks[0].StatusCounters.Failed())
	assert.Equal(t, apis.StatusFailed, scanData.Report.SummaryDetails.Frameworks[0].Status)
}

func TestGetComplianceScore_NilSafety(t *testing.T) {
	var nilRH *ResultsHandler
	assert.Equal(t, float32(0), nilRH.GetComplianceScore())

	rhNoData := NewResultsHandler(nil, nil, nil)
	assert.Equal(t, float32(0), rhNoData.GetComplianceScore())

	rhNoReport := &ResultsHandler{
		ScanData: &cautils.OPASessionObj{
			Report: nil,
		},
	}
	assert.Equal(t, float32(0), rhNoReport.GetComplianceScore())
}

func TestGetRiskScore_NilSafety(t *testing.T) {
	var nilRH *ResultsHandler
	assert.Equal(t, float32(0), nilRH.GetRiskScore())

	rhNoData := NewResultsHandler(nil, nil, nil)
	assert.Equal(t, float32(0), rhNoData.GetRiskScore())

	rhNoReport := &ResultsHandler{
		ScanData: &cautils.OPASessionObj{
			Report: nil,
		},
	}
	assert.Equal(t, float32(0), rhNoReport.GetRiskScore())
}

func TestGetResults_NilSafety(t *testing.T) {
	var nilRH *ResultsHandler
	assert.Nil(t, nilRH.GetResults())

	rhNoData := NewResultsHandler(nil, nil, nil)
	assert.Nil(t, rhNoData.GetResults())

	rhNoReport := &ResultsHandler{
		ScanData: &cautils.OPASessionObj{
			Report: nil,
		},
	}
	assert.Nil(t, rhNoReport.GetResults())
}

func TestWriteJsonAndToJson_NilReportReturnsError(t *testing.T) {
	rh := NewResultsHandler(nil, nil, nil)
	err := rh.WriteJson(io.Discard)
	assert.Error(t, err)
	assert.EqualError(t, err, "no data provided for JSON output")

	data, err := rh.ToJson()
	assert.Error(t, err)
	assert.EqualError(t, err, "no data provided for JSON output")
	assert.Nil(t, data)
}

func TestResultsHandler_NilReceiverSafety(t *testing.T) {
	var nilRH *ResultsHandler

	assert.NotPanics(t, func() {
		assert.Equal(t, float32(0), nilRH.GetRiskScore())
		assert.Equal(t, float32(0), nilRH.GetComplianceScore())
		assert.Nil(t, nilRH.GetData())
		assert.Nil(t, nilRH.GetPrinters())
		assert.Nil(t, nilRH.GetReporter())
		assert.Nil(t, nilRH.GetResults())

		nilRH.SetData(&cautils.OPASessionObj{})
		nilRH.SetScanError(errors.New("scan error"))

		err := nilRH.WriteJson(io.Discard)
		assert.Error(t, err)
		assert.EqualError(t, err, "results handler is nil")

		jsonBytes, err := nilRH.ToJson()
		assert.Error(t, err)
		assert.EqualError(t, err, "results handler is nil")
		assert.Nil(t, jsonBytes)

		err = nilRH.HandleResults(context.Background(), &cautils.ScanInfo{})
		assert.Error(t, err)
		assert.EqualError(t, err, "results handler is nil")
	})
}
