package v1

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/kubescape/kubescape/v4/core/cautils"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// /v1/metrics scans keep no outcome. They used to take slots of the bounded
// outcome list, so enough scrapes between two polls pushed out a finished
// CRD scan's outcome and the operator completed that scan as failed.
func TestStatus_MetricsScrapesKeepUserScanOutcome(t *testing.T) {
	t.Chdir(t.TempDir())
	h := newHTTPHandler(false, 10, 1<<20)
	t.Cleanup(func() { h.BeginShutdown() })

	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		return nil, nil
	})
	crdScan := uuid.NewString()
	runScan(h, context.Background(), crdScan)
	require.Equal(t, scanOutcomeSucceeded, statusBody(t, h, crdScan)["outcome"])

	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		return nil, errors.New("framework not found")
	})
	for range maxScanOutcomes + 1 {
		w := httptest.NewRecorder()
		h.Metrics(w, httptest.NewRequest(http.MethodGet, "/v1/metrics?frameworks=nope", nil))
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	}

	assert.Equal(t, scanOutcomeSucceeded, statusBody(t, h, crdScan)["outcome"])
	assert.Len(t, h.state.outcomes, 1, "only the user scan keeps an outcome")
}

// finish still returns a metrics scan's outcome, cancellation included, to the
// metrics handler, without keeping it.
func TestFinish_MetricsScanOutcomeIsReturnedNotKept(t *testing.T) {
	s := newServerState()
	enqueue := func() bool { return true }
	require.NoError(t, s.admitScan("user", func() {}, true, enqueue))
	s.finish("user", scanOutcomeSucceeded, "", nil)

	require.NoError(t, s.admitScan("metrics", func() {}, false, enqueue))
	assert.Equal(t, scanOutcome{outcome: scanOutcomeFailed, err: "boom"}, s.finish("metrics", scanOutcomeFailed, "boom", nil))

	require.NoError(t, s.admitScan("metrics-cancelled", func() {}, false, enqueue))
	s.statusID["metrics-cancelled"].cancelled = true
	got := s.finish("metrics-cancelled", scanOutcomeSucceeded, "", nil)
	assert.Equal(t, scanOutcomeCancelled, got.outcome)

	for _, id := range []string{"metrics", "metrics-cancelled"} {
		_, kept := s.outcome(id)
		assert.False(t, kept, id)
		assert.False(t, s.isBusy(id), id)
	}
	kept, ok := s.outcome("user")
	require.True(t, ok)
	assert.Equal(t, scanOutcomeSucceeded, kept.outcome)
}
