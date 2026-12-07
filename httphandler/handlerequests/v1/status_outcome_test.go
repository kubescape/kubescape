package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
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
		s.finish(id, scanOutcomeSucceeded, "")
	}

	_, ok := s.outcome("scan-0")
	assert.False(t, ok, "the oldest outcome should be evicted")
	got, ok := s.outcome(fmt.Sprintf("scan-%d", maxScanOutcomes))
	require.True(t, ok)
	assert.Equal(t, scanOutcomeSucceeded, got.outcome)
	assert.Len(t, s.outcomes, maxScanOutcomes)
}
