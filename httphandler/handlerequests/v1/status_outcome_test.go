package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// statusBody calls Status for id and returns the decoded JSON body, so a test
// can check which fields are present as well as their values.
func statusBody(t *testing.T, h *HTTPHandler, id string) map[string]any {
	t.Helper()
	target := "/v1/status"
	if id != "" {
		target += "?id=" + id
	}
	w := httptest.NewRecorder()
	h.Status(w, httptest.NewRequest(http.MethodGet, target, nil))
	require.Equal(t, http.StatusOK, w.Code)
	body := map[string]any{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	return body
}

func stubScan(t *testing.T, fn scanner) {
	t.Helper()
	previous := scanImpl
	t.Cleanup(func() { scanImpl = previous })
	scanImpl = fn
}

func runScan(h *HTTPHandler, ctx context.Context, id string) {
	h.state.setBusy(id, func() {})
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{},
		scanID:          id,
		ctx:             ctx,
		isUserScan:      true,
	})
}

// Once a scan finishes, /v1/status reports its ID and outcome. The operator
// completes a CRD-triggered scan only when it sees its own ID with outcome
// "succeeded" (kubescape/operator#454).
func TestStatus_ReportsOutcomeOfFinishedScan(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		scan    scanner
		outcome string
		err     string
	}{
		{
			name: "succeeded",
			ctx:  context.Background(),
			scan: func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
				return nil, nil
			},
			outcome: "succeeded",
		},
		{
			name: "failed",
			ctx:  context.Background(),
			scan: func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
				return nil, errors.New("failed to download framework")
			},
			outcome: "failed",
			err:     "failed to download framework",
		},
		{
			// Error messages are redacted like the ones stored for /v1/results.
			name: "failed with a path",
			ctx:  context.Background(),
			scan: func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
				return nil, &fs.PathError{Op: "open", Path: "/home/user/.kube/config", Err: fs.ErrNotExist}
			},
			outcome: "failed",
			err:     "open <path>: file does not exist",
		},
		{
			name: "cancelled",
			ctx:  cancelled,
			scan: func(ctx context.Context, _ *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
				return nil, ctx.Err()
			},
			outcome: "cancelled",
			err:     "scan 'scan-cancelled' was cancelled",
		},
		{
			name: "panicked",
			ctx:  context.Background(),
			scan: func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
				panic("boom")
			},
			outcome: "failed",
			err:     "scan panicked: boom",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubScan(t, tt.scan)
			previousDir := FailedOutputDir
			t.Cleanup(func() { FailedOutputDir = previousDir })
			FailedOutputDir = t.TempDir()
			h := &HTTPHandler{state: newServerState()}
			id := "scan-" + strings.ReplaceAll(tt.name, " ", "-")
			runScan(h, tt.ctx, id)

			body := statusBody(t, h, id)
			assert.Equal(t, "notBusy", body["type"])
			assert.Equal(t, id, body["id"])
			assert.Equal(t, tt.outcome, body["outcome"])
			if tt.err == "" {
				assert.NotContains(t, body, "error")
			} else {
				assert.Equal(t, tt.err, body["error"])
			}
		})
	}
}

// A scan cancelled while it was still queued never reaches executeScan.
func TestStatus_ReportsCancelledWhileQueued(t *testing.T) {
	h := &HTTPHandler{state: newServerState()}
	h.state.setBusy("scan-queued", func() {})
	require.True(t, h.state.cancel("scan-queued"))
	h.runQueuedScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{},
		scanID:          "scan-queued",
		ctx:             context.Background(),
		isUserScan:      true,
	})

	body := statusBody(t, h, "scan-queued")
	assert.Equal(t, "notBusy", body["type"])
	assert.Equal(t, "scan-queued", body["id"])
	assert.Equal(t, "cancelled", body["outcome"])
}

// The implicit "latest" scan resolves to the latest user scan and reports its
// outcome too.
func TestStatus_EmptyID_ReportsOutcomeOfLatestUserScan(t *testing.T) {
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		return nil, nil
	})
	h := &HTTPHandler{state: newServerState()}
	h.state.setLatestUserScanID("scan-latest")
	runScan(h, context.Background(), "scan-latest")

	body := statusBody(t, h, "")
	assert.Equal(t, "scan-latest", body["id"])
	assert.Equal(t, "succeeded", body["outcome"])
}

// An ID the server has no record of is reported as "unknown", never as
// succeeded.
func TestStatus_UnknownScanID_ReportsUnknown(t *testing.T) {
	h := &HTTPHandler{state: newServerState()}

	body := statusBody(t, h, "scan-never-seen")
	assert.Equal(t, "notBusy", body["type"])
	assert.Equal(t, "scan-never-seen", body["id"])
	assert.Equal(t, "unknown", body["outcome"])
}

// A running scan has no outcome yet; the busy response is unchanged.
func TestStatus_BusyScan_HasNoOutcome(t *testing.T) {
	h := &HTTPHandler{state: newServerState()}
	h.state.setBusy("scan-running", func() {})

	body := statusBody(t, h, "scan-running")
	assert.Equal(t, "busy", body["type"])
	assert.Equal(t, "scan-running", body["id"])
	assert.NotContains(t, body, "outcome")
}

// With no scan ID and no user scan yet, the response is unchanged.
func TestStatus_NoScan_HasNoOutcome(t *testing.T) {
	h := &HTTPHandler{state: newServerState()}

	body := statusBody(t, h, "")
	assert.Equal(t, map[string]any{"id": "", "type": "notBusy"}, body)
}

// The server keeps the outcomes of the most recent scans only; older IDs
// become unknown.
func TestScanOutcomesAreBounded(t *testing.T) {
	s := newServerState()
	for i := range maxScanOutcomes + 1 {
		id := fmt.Sprintf("scan-%d", i)
		s.setBusy(id, func() {})
		s.finish(id, scanOutcomeSucceeded, "", nil)
	}

	_, ok := s.outcome("scan-0")
	assert.False(t, ok, "the oldest outcome should be evicted")
	got, ok := s.outcome(fmt.Sprintf("scan-%d", maxScanOutcomes))
	require.True(t, ok)
	assert.Equal(t, scanOutcomeSucceeded, got.outcome)
	assert.Len(t, s.outcomes, maxScanOutcomes)
}

// runWithCallback runs scan id through executeScan with ReturnResults and a
// callback, and returns the response and the callback payload.
func runWithCallback(t *testing.T, h *HTTPHandler, id string) (*utilsmetav1.Response, scanCallbackPayload) {
	t.Helper()
	url, received := callbackReceiver(t)
	resp := make(chan *utilsmetav1.Response, 1)
	h.state.setBusy(id, func() {})
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{ReturnResults: true},
		scanID:          id,
		ctx:             context.Background(),
		resp:            resp,
		callbackURL:     url,
		isUserScan:      true,
	})
	var r *utilsmetav1.Response
	select {
	case r = <-resp:
	case <-time.After(5 * time.Second):
		t.Fatal("no scan response within 5s")
	}
	select {
	case p := <-received:
		return r, p
	case <-time.After(5 * time.Second):
		t.Fatal("no callback within 5s")
	}
	return nil, scanCallbackPayload{}
}

// A cancellation accepted after the scan function returned nil, but before
// the outcome was published, still makes the scan cancelled: DELETE /v1/scan
// has already told the caller so. The status, the response, the callback and
// the results file must all agree.
func TestCancelAcceptedBeforeFinishIsRecordedAsCancelled(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte("{}"), 0o600))
		// DELETE /v1/scan is accepted while the scan is finishing, and the
		// scan still returns nil (e.g. a cancelled storage write that is only
		// logged).
		require.True(t, h.state.cancel(id))
		return nil, nil
	})

	r, callback := runWithCallback(t, h, id)

	body := statusBody(t, h, id)
	assert.Equal(t, "cancelled", body["outcome"])
	assert.Equal(t, fmt.Sprintf("scan '%s' was cancelled", id), body["error"])
	assert.Equal(t, utilsapisv1.ErrorScanResponseType, r.Type)
	assert.Equal(t, fmt.Sprintf("scan '%s' was cancelled", id), r.Response)
	assert.Equal(t, callbackStatusFailed, callback.Status)
	assert.Equal(t, "scan cancelled", callback.Error)
	_, err := os.Stat(results)
	assert.True(t, os.IsNotExist(err), "the results of a cancelled scan must be removed, stat err = %v", err)
}

// Without a cancellation, a scan that returns nil is succeeded everywhere, and
// its results are kept.
func TestUncancelledScanIsRecordedAsSucceeded(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte("{}"), 0o600))
		return nil, nil
	})

	r, callback := runWithCallback(t, h, id)

	body := statusBody(t, h, id)
	assert.Equal(t, "succeeded", body["outcome"])
	assert.NotContains(t, body, "error")
	assert.Equal(t, utilsapisv1.ResultsV1ScanResponseType, r.Type)
	assert.Equal(t, callbackStatusCompleted, callback.Status)
	assert.FileExists(t, results)
}

// A cancellation accepted after executeScan's initial check, but before
// finish, must not let a concurrent /v1/results serve the cancelled results.
func TestCancelledResultsAreRemovedBeforeScanStopsBeingBusy(t *testing.T) {
	withTempOutputDirs(t)
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	require.NoError(t, os.WriteFile(results, []byte("{}"), 0o600))
	// The scan returned nil and passed the initial check as succeeded.
	h.state.setBusy(id, func() {})
	// DELETE /v1/scan is accepted before terminal publication.
	require.True(t, h.state.cancel(id))

	got := make(chan *httptest.ResponseRecorder, 1)
	final := h.state.finish(id, scanOutcomeSucceeded, "", func() error {
		// Runs under the state lock, so read the map directly.
		_, busy := h.state.statusID[id]
		assert.True(t, busy, "results must be removed while the scan is still busy")
		go func() {
			w := httptest.NewRecorder()
			h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
			got <- w
		}()
		return removeResultsFile(id)
	})
	assert.Equal(t, scanOutcomeCancelled, final.outcome)

	var w *httptest.ResponseRecorder
	select {
	case w = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no results response within 5s")
	}
	assert.Equal(t, http.StatusNoContent, w.Code)
	var resp utilsmetav1.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	assert.NotEqual(t, utilsapisv1.ResultsV1ScanResponseType, resp.Type)
	_, err := os.Stat(results)
	assert.True(t, os.IsNotExist(err), "the results of a cancelled scan must be removed, stat err = %v", err)
	assert.Equal(t, "cancelled", statusBody(t, h, id)["outcome"])
}

// Through executeScan, a cancellation that only finish observes leaves no
// results for /v1/results to serve.
func TestResultsOfCancelledScanAreNotServed(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte("{}"), 0o600))
		require.True(t, h.state.cancel(id))
		return nil, nil
	})

	runWithCallback(t, h, id)

	w := httptest.NewRecorder()
	h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
	assert.Equal(t, http.StatusNoContent, w.Code)
	var resp utilsmetav1.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	assert.NotEqual(t, utilsapisv1.ResultsV1ScanResponseType, resp.Type)
	_, err := os.Stat(results)
	assert.True(t, os.IsNotExist(err), "the results of a cancelled scan must be removed, stat err = %v", err)
}

// Without a cancellation, /v1/results serves the scan's results.
func TestResultsOfUncancelledScanAreServed(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte("{}"), 0o600))
		return nil, nil
	})

	runWithCallback(t, h, id)

	w := httptest.NewRecorder()
	h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id+"&keep=true", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	var resp utilsmetav1.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	assert.Equal(t, utilsapisv1.ResultsV1ScanResponseType, resp.Type)
	assert.FileExists(t, results)
}
