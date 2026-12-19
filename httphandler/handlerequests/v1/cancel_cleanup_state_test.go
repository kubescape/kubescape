package v1

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFailedCancellationCleanupBlocksOnlyAffectedResults(t *testing.T) {
	s := newServerState()
	const affected = "affected"
	cleanupErr := errors.New("cleanup failed")
	assert.Equal(t, scanOutcomeCancelled, s.finish(affected, scanOutcomeCancelled, "", func() error {
		return cleanupErr
	}).outcome)
	assert.False(t, s.isBusy(affected))
	assert.True(t, s.blocksResults(affected))

	const cleaned = "cleaned"
	s.finish(cleaned, scanOutcomeCancelled, "", func() error { return nil })
	assert.False(t, s.blocksResults(cleaned))

	for i := range maxScanOutcomes {
		id := strconv.Itoa(i)
		s.finish(id, scanOutcomeSucceeded, "", nil)
		assert.False(t, s.blocksResults(id))
	}
	_, known := s.outcome(affected)
	assert.False(t, known)
	assert.True(t, s.blocksResults(affected), "status eviction must not make a retained artifact eligible")
}

func TestGetResultsAfterFailedCancellationCleanup(t *testing.T) {
	out := withTempOutputDirs(t)
	h := newResultsHandler(false)
	cancelled, control := uuid.NewString(), uuid.NewString()
	// Identical empty reports ensure that only the cancellation state differs.
	for _, id := range []string{cancelled, control} {
		require.NoError(t, os.WriteFile(filepath.Join(out, id+printer.JsonOutputExt), []byte("{}"), 0o600))
	}
	h.state.finish(control, scanOutcomeSucceeded, "", nil)
	h.state.finish(cancelled, scanOutcomeCancelled, "", func() error { return errors.New("cleanup failed") })

	checkResults := func(t *testing.T) {
		for _, tc := range []struct {
			id     string
			status int
		}{{cancelled, http.StatusNoContent}, {control, http.StatusOK}} {
			w := httptest.NewRecorder()
			h.GetResults(w, httptest.NewRequest(http.MethodGet, "/v1/results?id="+tc.id+"&keep=true", nil))
			require.Equal(t, tc.status, w.Code)
			resp := decodeResultsResponse(t, w)
			assert.Equal(t, tc.id == control, resp.Type == utilsapisv1.ResultsV1ScanResponseType)
			require.FileExists(t, filepath.Join(out, tc.id+printer.JsonOutputExt))
		}
	}

	_, known := h.state.outcome(cancelled)
	require.True(t, known)
	t.Run("before eviction", checkResults)
	for i := range maxScanOutcomes {
		h.state.finish(strconv.Itoa(i), scanOutcomeSucceeded, "", nil)
	}
	_, known = h.state.outcome(cancelled)
	require.False(t, known)
	t.Run("after eviction", checkResults)
}
