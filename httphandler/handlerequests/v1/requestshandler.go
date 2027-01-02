package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/schema"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
)

var OutputDir = "./results/"
var FailedOutputDir = "./failed/"

const (
	defaultScanQueueCapacity       = 10
	defaultMaxScanRequestBodyBytes = int64(1 << 20) // 1 MiB
	scanQueueCapacityEnv           = "KS_SCAN_QUEUE_CAPACITY"
	scanRequestMaxBytesEnv         = "KS_SCAN_REQUEST_MAX_BYTES"
	// outputDirPerm restricts OutputDir/FailedOutputDir to the owner plus
	// group read/traverse, instead of os.ModePerm (0777, world-writable),
	// which scan output/failure directories have no reason to be.
	outputDirPerm = 0o750
)

// A Scan Response object
//
// swagger:response scanResponse
type ScanResponse struct {
	// in:body
	Body utilsmetav1.Response
}

type HTTPHandler struct {
	offline bool
	state   *serverState
	// scanRequestChan holds pending POST /v1/scan requests
	// (KS_SCAN_QUEUE_CAPACITY).
	scanRequestChan chan *scanRequestParams
	// metricsRequestChan is the /v1/metrics lane, capacity 1. Metrics is
	// unauthenticated, so scrapes never occupy the user queue.
	metricsRequestChan  chan *scanRequestParams
	workerDone          chan struct{}
	maxRequestBodyBytes int64
	// metricsScanSlot admits one /v1/metrics scan at a time, from admission
	// until its response is consumed.
	metricsScanSlot chan struct{}
}

func NewHTTPHandler(offline bool) *HTTPHandler {
	queueCapacity := configuredPositiveInt(scanQueueCapacityEnv, defaultScanQueueCapacity)
	maxRequestBody := configuredPositiveInt64(scanRequestMaxBytesEnv, defaultMaxScanRequestBodyBytes)
	return newHTTPHandler(offline, queueCapacity, maxRequestBody)
}

// BeginShutdown rejects new scans and closes both queues. Accepted scans
// continue to drain. It is safe to call more than once, concurrently with
// admission.
func (handler *HTTPHandler) BeginShutdown() {
	handler.state.beginShutdown(func() {
		if handler.scanRequestChan != nil {
			close(handler.scanRequestChan)
		}
		if handler.metricsRequestChan != nil {
			close(handler.metricsRequestChan)
		}
	})
}

// Shutdown drains accepted scans for drainPeriod, then cancels outstanding work.
// A nil result guarantees the worker exited, including executeScan's persistence
// path. If ctx expires first, an error is returned: work may still be running.
func (handler *HTTPHandler) Shutdown(ctx context.Context, drainPeriod time.Duration) error {
	handler.BeginShutdown()
	timer := time.NewTimer(drainPeriod)
	defer timer.Stop()
	select {
	case <-handler.workerDone:
		return nil
	case <-timer.C:
	case <-ctx.Done():
	}
	handler.state.cancelAll()
	select {
	case <-handler.workerDone:
		return nil
	case <-ctx.Done():
		// Prefer an already completed join when completion races with the deadline.
		select {
		case <-handler.workerDone:
			return nil
		default:
			return fmt.Errorf("scan worker shutdown: %w", ctx.Err())
		}
	}
}

// enqueueScan is the only production path into the queues. User scans go to
// scanRequestChan and metrics scans to their own lane, metricsRequestChan, so
// an unauthenticated scrape never takes a user queue slot.
func (handler *HTTPHandler) enqueueScan(req *scanRequestParams, cancel context.CancelFunc) error {
	queue := handler.metricsRequestChan
	if req.isUserScan {
		queue = handler.scanRequestChan
	}
	err := handler.state.admitScan(req.scanID, cancel, req.isUserScan, func() bool {
		select {
		case queue <- req:
			return true
		default:
			return false
		}
	})
	if err != nil {
		cancel()
		// admitScan fails only when req was not queued, so the worker never
		// sees it and this goroutine still owns it.
		req.releaseScanInfo()
	}
	return err
}

// tryAcquireMetricsScan takes the metrics scan slot without blocking. On
// success it returns a release function that is safe to call more than once.
func (handler *HTTPHandler) tryAcquireMetricsScan() (release func(), ok bool) {
	select {
	case handler.metricsScanSlot <- struct{}{}:
		return sync.OnceFunc(func() { <-handler.metricsScanSlot }), true
	default:
		return nil, false
	}
}

func (handler *HTTPHandler) writeAdmissionError(w http.ResponseWriter, err error) {
	status := http.StatusTooManyRequests
	if errors.Is(err, errShuttingDown) {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Retry-After", "1")
	handler.writeErrorWithStatus(w, err, "", status)
}

func newHTTPHandler(offline bool, queueCapacity int, maxRequestBodyBytes int64) *HTTPHandler {
	handler := &HTTPHandler{
		offline:             offline,
		state:               newServerState(),
		scanRequestChan:     make(chan *scanRequestParams, queueCapacity),
		metricsRequestChan:  make(chan *scanRequestParams, 1),
		workerDone:          make(chan struct{}),
		maxRequestBodyBytes: maxRequestBodyBytes,
		metricsScanSlot:     make(chan struct{}, 1),
	}
	go func() {
		defer close(handler.workerDone)
		handler.watchForScan()
	}()
	return handler
}

func configuredPositiveInt(name string, defaultValue int) int {
	if raw, ok := os.LookupEnv(name); ok {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return defaultValue
}

func configuredPositiveInt64(name string, defaultValue int64) int64 {
	if raw, ok := os.LookupEnv(name); ok {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			return v
		}
	}
	return defaultValue
}

// ============================================== STATUS ========================================================
// Status API
func (handler *HTTPHandler) Status(w http.ResponseWriter, r *http.Request) {
	defer handler.recover(r.Context(), w, "")

	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	response := utilsmetav1.Response{}
	w.Header().Set("Content-Type", "application/json")

	statusQueryParams := &StatusQueryParams{}
	if err := schema.NewDecoder().Decode(statusQueryParams, r.URL.Query()); err != nil {
		handler.writeError(w, fmt.Errorf("failed to parse query params, reason: %w", err), "")
		return
	}
	logger.L().Info("requesting status", helpers.String("scanID", statusQueryParams.ScanID), helpers.String("api", "v1/status"))

	scanID := statusQueryParams.ScanID
	if scanID == "" {
		// Resolve the implicit "latest" before consulting isBusy: isBusy("")
		// falls back to latestID, which /v1/metrics scrapes overwrite just as
		// much as user scans do, so an empty ID would otherwise report on a
		// metrics scrape. An empty result here means no user scan has run.
		scanID = handler.state.getLatestUserScanID()
	}

	w.WriteHeader(http.StatusOK)
	if scanID == "" {
		response.Type = utilsapisv1.NotBusyScanResponseType
		logger.L().Debug("status: not busy, no scan")
		w.Write(responseToBytes(&response))
		return
	}
	if !handler.state.isBusy(scanID) {
		// The scan finished (or never ran here): report its ID and outcome, so
		// a caller can tell a successful scan from a failed one.
		status := statusResponse{Outcome: scanOutcomeUnknown}
		status.ID = scanID
		status.Type = utilsapisv1.NotBusyScanResponseType
		if o, ok := handler.state.outcome(scanID); ok {
			status.Outcome, status.Error = o.outcome, o.err
		}
		logger.L().Debug("status: not busy", helpers.String("ID", scanID), helpers.String("outcome", status.Outcome))
		w.Write(statusResponseToBytes(&status))
		return
	}

	response.Response = scanID
	response.ID = scanID
	response.Type = utilsapisv1.BusyScanResponseType

	logger.L().Debug("status: busy", helpers.String("ID", scanID))
	w.Write(responseToBytes(&response))
}

// statusResponse is the /v1/status response for a scan that is no longer
// busy: the usual response, plus the scan's outcome and, for a failed or
// cancelled scan, its redacted error message.
type statusResponse struct {
	utilsmetav1.Response
	Outcome string `json:"outcome,omitempty"`
	Error   string `json:"error,omitempty"`
}

func statusResponseToBytes(res *statusResponse) []byte {
	b, err := json.Marshal(res)
	if err != nil {
		logger.L().Error("failed to marshal status response", helpers.Error(err))
		return []byte(`{"response":"internal error: failed to marshal response","type":"error"}`)
	}
	return b
}

// ============================================== SCAN ========================================================
// Scan API
func (handler *HTTPHandler) Scan(w http.ResponseWriter, r *http.Request) {
	// generate id
	scanID := uuid.NewString()

	defer handler.recover(r.Context(), w, scanID)

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	r.Body = http.MaxBytesReader(w, r.Body, handler.maxRequestBodyBytes)
	scanRequestParams, err := getScanParamsFromRequest(r, scanID)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			handler.writeErrorWithStatus(w,
				fmt.Errorf("scan request body exceeds the %d byte limit", handler.maxRequestBodyBytes),
				"", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, errStageExceptions) {
			// A server-side failure, not a bad request. The detail names
			// server paths, so it is logged rather than returned.
			logger.L().Error("failed to stage scan exceptions", helpers.String("scanID", scanID), helpers.Error(err))
			handler.writeErrorWithStatus(w, errStageExceptions, "", http.StatusInternalServerError)
			return
		}
		handler.writeError(w, err, "")
		return
	}
	cancelCtx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	scanRequestParams.ctx = cancelCtx

	if handler.offline {
		scanRequestParams.scanInfo.UseDefault = true
		scanRequestParams.scanInfo.UseArtifactsFrom = getter.DefaultLocalStore
	}

	if err := handler.enqueueScan(scanRequestParams, cancel); err != nil {
		handler.writeAdmissionError(w, err)
		return
	}
	logger.L().Info("requesting scan", helpers.String("scanID", scanID), helpers.String("api", "v1/scan"))

	response := &utilsmetav1.Response{
		ID:       scanID,
		Type:     utilsapisv1.BusyScanResponseType,
		Response: fmt.Sprintf("scanning '%s' is in progress", scanID),
	}
	if scanRequestParams.resp != nil {
		// wait for scan to complete
		select {
		case response = <-scanRequestParams.resp:
		case <-r.Context().Done():
			if !scanRequestParams.scanQueryParams.KeepResults {
				// The worker may still be writing results after the caller leaves.
				go func() {
					<-scanRequestParams.resp
					_ = handler.state.clearBlockedResult(scanID, func() error {
						return removeResultsFileFn(scanID)
					})
				}()
			}
			return
		}

		retainResults := false
		if response.Type == utilsapisv1.ResultsV1ScanResponseType {
			// populate the response with the report before it is deleted below
			if res, err := readResultsFile(scanID); err != nil {
				response.Type = utilsapisv1.ErrorScanResponseType
				if scanFailed, ok := errors.AsType[*ScanFailedError](err); ok {
					response.Response = scanFailed.Message
				} else {
					response.Response = err.Error()
					retainResults = true
				}
			} else {
				response.Response = res
			}
		}

		if !scanRequestParams.scanQueryParams.KeepResults && !retainResults {
			// delete results after returning
			logger.L().Debug("deleting results", helpers.String("ID", scanID))
			_ = handler.state.clearBlockedResult(scanID, func() error {
				return removeResultsFileFn(scanID)
			})
		}
	}

	statusCode := http.StatusOK
	if response.Type == utilsapisv1.ErrorScanResponseType {
		statusCode = http.StatusInternalServerError
	}

	w.WriteHeader(statusCode)
	w.Write(responseToBytes(response))
}

// CancelScan handles DELETE /v1/scan
func (handler *HTTPHandler) CancelScan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	defer handler.recover(r.Context(), w, "")
	defer r.Body.Close()

	cancelQueryParams := &CancelScanQueryParams{}
	if err := schema.NewDecoder().Decode(cancelQueryParams, r.URL.Query()); err != nil {
		handler.writeError(w, fmt.Errorf("failed to parse query params, reason: %w", err), "")
		return
	}

	scanID := cancelQueryParams.ScanID
	if scanID == "" {
		scanID = handler.state.getRunningUserScanID()
	}

	logger.L().Info("requesting scan cancellation", helpers.String("scanID", scanID), helpers.String("api", "v1/scan"))

	if !handler.state.cancel(scanID) {
		logger.L().Info("cancel: no in-flight scan", helpers.String("ID", scanID))
		w.WriteHeader(http.StatusNotFound)
		response := utilsmetav1.Response{
			Response: fmt.Sprintf("no in-flight scan found for '%s'", scanID),
			Type:     utilsapisv1.ErrorScanResponseType,
		}
		w.Write(responseToBytes(&response))
		return
	}

	logger.L().Info("scan cancelled", helpers.String("ID", scanID))
	w.WriteHeader(http.StatusOK)
	response := utilsmetav1.Response{
		ID:       scanID,
		Response: fmt.Sprintf("scan '%s' cancelled", scanID),
		Type:     utilsapisv1.NotBusyScanResponseType,
	}
	w.Write(responseToBytes(&response))
}

// ============================================== RESULTS ========================================================

// DecodeResultsQueryParams decodes /v1/results query parameters. It is the
// only decoder for them, shared by the handlers and by API authorization, so
// the two always agree on whether a GET keeps the result.
func DecodeResultsQueryParams(query url.Values) (*ResultsQueryParams, error) {
	resultsQueryParams := &ResultsQueryParams{}
	if err := schema.NewDecoder().Decode(resultsQueryParams, query); err != nil {
		return nil, err
	}
	return resultsQueryParams, nil
}

// ResultsRequestKeepsResults reports whether GET /v1/results with this query
// leaves the result in place. It is false when the query does not decode.
func ResultsRequestKeepsResults(query url.Values) bool {
	params, err := DecodeResultsQueryParams(query)
	return err == nil && params.KeepResults
}

// parseResultsQueryParams extracts query parameters and validates them
func (handler *HTTPHandler) parseResultsQueryParams(w http.ResponseWriter, r *http.Request) (*ResultsQueryParams, bool) {
	resultsQueryParams, err := DecodeResultsQueryParams(r.URL.Query())
	if err != nil {
		handler.writeError(w, fmt.Errorf("failed to parse query params, reason: %w", err), "")
		return nil, false
	}
	logger.L().Info("requesting results", helpers.String("scanID", resultsQueryParams.ScanID), helpers.String("api", "v1/results"), helpers.String("method", r.Method))
	return resultsQueryParams, true
}

func (handler *HTTPHandler) validateScanID(w http.ResponseWriter, resultsQueryParams *ResultsQueryParams) (bool, bool) {
	isLatestFallback := false
	if resultsQueryParams.ScanID == "" {
		if handler.offline {
			// Latest *user* scan: latestID is also written by /v1/metrics
			// scrapes, which would make this fallback serve a metrics run's
			// output as if it were the caller's scan.
			resultsQueryParams.ScanID = handler.state.getLatestUserScanID()
			isLatestFallback = true
		} else {
			logger.L().Info("empty scan ID")
			w.WriteHeader(http.StatusBadRequest)
			response := utilsmetav1.Response{
				Response: "scan ID is required",
				Type:     utilsapisv1.ErrorScanResponseType,
			}
			w.Write(responseToBytes(&response))
			return false, false
		}
	}

	if resultsQueryParams.ScanID == "" { // if no scan found
		logger.L().Info("empty scan ID")
		w.WriteHeader(http.StatusBadRequest)
		response := utilsmetav1.Response{
			Response: "latest scan not found",
			Type:     utilsapisv1.ErrorScanResponseType,
		}
		w.Write(responseToBytes(&response))
		return false, false
	}

	lookupID := resultsQueryParams.ScanID
	if id, err := uuid.Parse(lookupID); err == nil {
		lookupID = id.String()
	}
	if handler.state.isBusy(lookupID) { // if requested ID is still scanning
		logger.L().Info("scan in process", helpers.String("ID", resultsQueryParams.ScanID))
		w.WriteHeader(http.StatusOK)
		response := utilsmetav1.Response{
			Type:     utilsapisv1.BusyScanResponseType,
			Response: fmt.Sprintf("scanning '%s' in progress", resultsQueryParams.ScanID),
			ID:       resultsQueryParams.ScanID,
		}
		w.Write(responseToBytes(&response))
		return false, false
	}

	return isLatestFallback, true
}

// GetResults handles GET /v1/results
func (handler *HTTPHandler) GetResults(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	defer handler.recover(r.Context(), w, "")
	defer r.Body.Close()

	resultsQueryParams, ok := handler.parseResultsQueryParams(w, r)
	if !ok {
		return
	}

	isLatestFallback, ok := handler.validateScanID(w, resultsQueryParams)
	if !ok {
		return
	}

	// File lookup canonicalizes UUIDs, so use the same identity here.
	// Read-only requests (keep=true or latest-scan fallback) stay strictly
	// read-only and never initiate deletion; only result-removing requests
	// (authorized for delete by resultsDeleteGuard) retry cleanup for
	// suppressed cancelled scans without exposing the report, retiring the
	// suppression entry once removal is confirmed.
	if id, parseErr := uuid.Parse(resultsQueryParams.ScanID); parseErr == nil {
		canonicalID := id.String()
		var suppressed bool
		if !resultsQueryParams.KeepResults && !isLatestFallback {
			suppressed = handler.state.cleanupBlockedResult(canonicalID, func() error {
				return removeResultsFileFn(canonicalID)
			})
		} else {
			suppressed = handler.state.blocksResults(canonicalID)
		}
		if suppressed {
			w.WriteHeader(http.StatusNoContent)
			w.Write(responseToBytes(&utilsmetav1.Response{
				ID:       resultsQueryParams.ScanID,
				Response: "scan results not found",
			}))
			return
		}
	}

	response := utilsmetav1.Response{ID: resultsQueryParams.ScanID}
	logger.L().Info("requesting results", helpers.String("ID", resultsQueryParams.ScanID))

	if res, err := readResultsFile(resultsQueryParams.ScanID); err != nil {
		if scanFailed, isScanFailed := errors.AsType[*ScanFailedError](err); isScanFailed {
			logger.L().Info("scan failed", helpers.String("ID", resultsQueryParams.ScanID), helpers.String("reason", scanFailed.Message))
			w.WriteHeader(http.StatusInternalServerError)
			response.Type = utilsapisv1.ErrorScanResponseType
			response.Response = scanFailed.Message
			if !resultsQueryParams.KeepResults && !isLatestFallback {
				defer removeResultsFile(resultsQueryParams.ScanID)
			}
		} else if errors.Is(err, errInvalidScanID) {
			logger.L().Info("invalid scan ID requested", helpers.String("ID", resultsQueryParams.ScanID))
			w.WriteHeader(http.StatusBadRequest)
			response.Type = utilsapisv1.ErrorScanResponseType
			response.Response = err.Error()
		} else if errors.Is(err, os.ErrNotExist) {
			logger.L().Info("scan result not found", helpers.String("ID", resultsQueryParams.ScanID))
			w.WriteHeader(http.StatusNoContent)
			response.Response = err.Error()
		} else {
			logger.L().Error("failed to read scan results", helpers.String("ID", resultsQueryParams.ScanID), helpers.Error(err))
			w.WriteHeader(http.StatusInternalServerError)
			response.Type = utilsapisv1.ErrorScanResponseType
			response.Response = err.Error()
		}
	} else {
		logger.L().Info("scan result found", helpers.String("ID", resultsQueryParams.ScanID))
		w.WriteHeader(http.StatusOK)
		response.Type = utilsapisv1.ResultsV1ScanResponseType
		response.Response = res

		if !resultsQueryParams.KeepResults {
			if isLatestFallback {
				logger.L().Info("keeping results for latest scan fallback to prevent unintended deletion", helpers.String("ID", resultsQueryParams.ScanID))
			} else {
				logger.L().Info("deleting results", helpers.String("ID", resultsQueryParams.ScanID))
				defer removeResultsFile(resultsQueryParams.ScanID)
			}
		}
	}
	w.Write(responseToBytes(&response))
}

// DeleteResults handles DELETE /v1/results
func (handler *HTTPHandler) DeleteResults(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	defer handler.recover(r.Context(), w, "")
	defer r.Body.Close()

	resultsQueryParams, ok := handler.parseResultsQueryParams(w, r)
	if !ok {
		return
	}

	if resultsQueryParams.AllResults {
		logger.L().Info("deleting all results")
		if err := handler.state.removeAllIfIdle(removeResultDirsFn); err != nil {
			if errors.Is(err, errDeleteAllBusy) {
				handler.writeError(w, err, "")
			} else {
				handler.writeErrorWithStatus(w, errors.New("failed to delete all results"), "", http.StatusInternalServerError)
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	isLatestFallback, ok := handler.validateScanID(w, resultsQueryParams)
	if !ok {
		return
	}

	logger.L().Info("deleting results", helpers.String("ID", resultsQueryParams.ScanID))

	if isLatestFallback {
		handler.writeError(w, fmt.Errorf("scan ID must be provided for deletion"), resultsQueryParams.ScanID)
		return
	}
	lookupID := resultsQueryParams.ScanID
	if id, err := uuid.Parse(lookupID); err == nil {
		lookupID = id.String()
	}
	if err := handler.state.clearBlockedResult(lookupID, func() error {
		return removeResultsFileFn(resultsQueryParams.ScanID)
	}); err != nil {
		handler.writeErrorWithStatus(w, errors.New("failed to delete scan results"), lookupID, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (handler *HTTPHandler) Live(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (handler *HTTPHandler) Ready(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (handler *HTTPHandler) recover(ctx context.Context, w http.ResponseWriter, scanID string) {
	response := utilsmetav1.Response{}
	if err := recover(); err != nil {
		handler.state.setNotBusy(scanID)
		logger.L().Ctx(ctx).Error("recover", helpers.Error(fmt.Errorf("%v", err)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		response.Response = fmt.Sprintf("%v", err)
		response.Type = utilsapisv1.ErrorScanResponseType
		w.Write(responseToBytes(&response))
	}
}

func (handler *HTTPHandler) writeError(w http.ResponseWriter, err error, scanID string) {
	handler.writeErrorWithStatus(w, err, scanID, http.StatusBadRequest)
}

func (handler *HTTPHandler) writeErrorWithStatus(w http.ResponseWriter, err error, scanID string, status int) {
	response := utilsmetav1.Response{}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	response.Response = err.Error()
	response.Type = utilsapisv1.ErrorScanResponseType
	w.Write(responseToBytes(&response))
}
