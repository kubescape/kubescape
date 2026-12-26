package v1

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/schema"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
)

// MetricsQueryParams query params for metrics endpoint
type MetricsQueryParams struct {
	// Frameworks is a comma-separated list of frameworks to scan
	// Example: "nsa,mitre,cis-v1.10.0"
	// If not provided, or if one of the names is "all" (any case), all available frameworks will be scanned.
	// "all" is reserved as the scan-all keyword across the CLI, POST /v1/scan, and GET /v1/metrics and cannot select a literal custom framework named "all".
	// The other names are still looked up, so an unknown name fails the scrape even when "all" is present.
	Frameworks string `schema:"frameworks" json:"frameworks"`

	// SkipPersistence is deprecated and ignored: a metrics scrape is always
	// read-only. It is still decoded so existing scrapers that send it keep
	// working.
	SkipPersistence bool `schema:"skipPersistence" json:"skipPersistence"`
}

// Metrics http listener for prometheus support
func (handler *HTTPHandler) Metrics(w http.ResponseWriter, r *http.Request) {

	scanID := uuid.NewString()
	defer handler.recover(r.Context(), w, scanID)

	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	metricsQueryParams := &MetricsQueryParams{}
	if err := schema.NewDecoder().Decode(metricsQueryParams, r.URL.Query()); err != nil {
		handler.writeError(w, fmt.Errorf("failed to parse query params, reason: %w", err), scanID)
		return
	}
	// One metrics scan at a time: the slot is held until the scan's response
	// is consumed, by this handler or, after a client disconnect, by the
	// cleanup goroutine.
	releaseSlot, ok := handler.tryAcquireMetricsScan()
	if !ok {
		handler.writeAdmissionError(w, errMetricsScanInFlight)
		return
	}
	slotHandedOff := false
	defer func() {
		if !slotHandedOff {
			releaseSlot()
		}
	}()

	resultsFile := filepath.Join(OutputDir, scanID)
	warnIfCachedAllFramework(r.Context(), metricsQueryParams.Frameworks)
	scanInfo, policyIdentifiers := getPrometheusDefaultScanCommand(scanID, resultsFile, metricsQueryParams.Frameworks)

	scanCtx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	// A scrape never persists its results. /v1/metrics is registered without
	// the token check that guards the other /v1/* routes, so the caller has no
	// identity that could authorize a write, and a scrape that stores what it
	// scanned replaces the stored controls of every workload it reported on.
	// The skipPersistence query param is accepted for compatibility only.
	skipPersistence := true
	scanParams := &scanRequestParams{
		scanQueryParams: &ScanQueryParams{
			ReturnResults:   true,
			KeepResults:     false,
			SkipPersistence: skipPersistence,
		},
		scanInfo:          scanInfo,
		policyIdentifiers: policyIdentifiers,
		scanID:            scanID,
		ctx:               scanCtx,
		resp:              make(chan *utilsmetav1.Response, 1),
	}

	// send to scan queue
	logger.L().Info("requesting scan", helpers.String("scanID", scanID), helpers.String("api", "v1/metrics"))
	if err := handler.enqueueScan(scanParams, cancel); err != nil {
		handler.writeAdmissionError(w, err)
		return
	}

	// Cancel the scan if the HTTP client disconnects to prevent abandoned scrapes from consuming worker resources.
	var results *utilsmetav1.Response
	select {
	case results = <-scanParams.resp:
		releaseSlot()
	case <-r.Context().Done():
		handler.state.cancel(scanID)
		cancel()
		// Wait for the worker to finish writing before removing abandoned
		// results; the scan holds the metrics slot until then.
		slotHandedOff = true
		go func() {
			defer releaseSlot()
			<-scanParams.resp
			_ = handler.state.clearBlockedResult(scanID, func() error {
				return removeResultsFileFn(scanID)
			})
			os.Remove(resultsFile)
		}()
		return
	}
	defer func() {
		_ = handler.state.clearBlockedResult(scanID, func() error {
			return removeResultsFileFn(scanID)
		})
	}() // remove json format results file
	defer os.Remove(resultsFile)    // remove prometheus format results file

	// handle response
	if results == nil {
		writeMetricsJSONError(w, &utilsmetav1.Response{
			ID:       scanID,
			Type:     utilsapisv1.ErrorScanResponseType,
			Response: "metrics scan returned empty response",
		})
		return
	}
	if results.Type == utilsapisv1.ErrorScanResponseType {
		writeMetricsJSONError(w, results)
		return
	}

	// read prometheus format results file
	resolvedFile, _ := printer.ResolveOutputFile(printer.PrometheusFormat, resultsFile, "")
	f, err := openBoundedResultFile(resolvedFile, cautils.GetMaxFileSize())
	if err != nil {
		results.Type = utilsapisv1.ErrorScanResponseType
		results.Response = fmt.Sprintf("failed read results from file. reason: %s", err.Error())
		writeMetricsJSONError(w, results)
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write(f)
}

func writeMetricsJSONError(w http.ResponseWriter, results *utilsmetav1.Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	w.Write(responseToBytes(results))
}

func getPrometheusDefaultScanCommand(scanID, resultsFile, frameworksParam string) (*cautils.ScanInfo, []cautils.PolicyIdentifier) {
	scanInfo := defaultScanInfo()
	scanInfo.ArtifactsFromCache = true
	scanInfo.UseArtifactsFrom = getter.DefaultLocalStore // Load files from cache (this will prevent kubescape from downloading the artifacts every time)
	scanInfo.Submit.SetBool(false)                       // deliberate opt-out, not left at the default - never flipped into submit mode by backend auto-detection
	scanInfo.Local = true                                // do not submit results every scan
	scanInfo.FrameworkScan = true
	scanInfo.HostSensorEnabled.SetBool(false) // disable host scanner
	scanInfo.ScanID = scanID                  // scan ID
	scanInfo.FailThreshold = 100              // Do not fail scanning
	scanInfo.ComplianceThreshold = 0          // Do not fail scanning
	scanInfo.Output = resultsFile             // results output
	// Always Prometheus: Metrics reads the Prometheus results file, and KS_FORMAT
	// is the default for the other REST endpoints, not for scrape output.
	scanInfo.Format = printer.PrometheusFormat

	// Scan the frameworks requested via the query parameter (comma-separated
	// list). Without any, scan all available frameworks (including CIS); the
	// scan process sets their identifiers when ScanAll is true. As for
	// POST /v1/scan with targetType "framework" and the CLI, "all" (any case)
	// is reserved as the scan-all keyword and is never looked up as a literal
	// framework name, while other names in the list are still scanned.
	frameworks := splitAndTrim(frameworksParam, ",")
	scanInfo.ScanAll = len(frameworks) == 0 || slices.ContainsFunc(frameworks, getter.IsAllFrameworks)
	policyIdentifiers := cautils.BuildPolicyIdentifiers(slices.DeleteFunc(frameworks, getter.IsAllFrameworks), utilsapisv1.KindFramework)

	return scanInfo, policyIdentifiers
}

// warnIfCachedAllFramework logs a migration warning when a scrape explicitly
// sends the reserved "all" keyword while a cached "all.json" file is present in
// the local policy store. "all" is reserved across the CLI, POST /v1/scan, and
// GET /v1/metrics as the scan-all keyword and does not select a literal custom
// framework named "all".
func warnIfCachedAllFramework(ctx context.Context, frameworksParam string) {
	if !slices.ContainsFunc(splitAndTrim(frameworksParam, ","), getter.IsAllFrameworks) {
		return
	}
	cachePath, err := getter.PolicyCachePath("all")
	if err != nil {
		return
	}
	info, err := os.Stat(cachePath)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	logger.L().Ctx(ctx).Warning(
		`frameworks="all" is reserved as the scan-all keyword and does not select a literal framework named "all"; rename the cached framework and update the frameworks query parameter`,
		helpers.String("path", cachePath),
	)
}

// splitAndTrim splits a string by delimiter and trims whitespace from each element
func splitAndTrim(s, sep string) []string {
	parts := strings.Split(s, sep)
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
