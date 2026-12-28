//go:build unix

package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCancelledReportHTTPRecoveryRetryAndRestart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("directory permissions do not restrict root")
	}
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	t.Cleanup(func() { _ = os.Chmod(OutputDir, 0o700) })

	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte(`{"secret":"cancelled"}`), 0o600))
		require.NoError(t, os.Chmod(OutputDir, 0o500))
		return nil, nil
	})
	setFinishHook(t, &testHookBeforeFinish, func(scanID string) { require.True(t, h.state.cancel(scanID)) })
	runWithCallback(t, h, id)
	require.FileExists(t, results, "initial cleanup must leave the report in the read-only directory")
	require.True(t, h.state.blocksResults(id))

	// 1. While the directory is still read-only, GET retries cleanup, fails,
	// keeps suppression active, and returns 204 without exposing the report.
	w1 := httptest.NewRecorder()
	h.GetResults(w1, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
	require.Equal(t, http.StatusNoContent, w1.Code)
	assert.NotContains(t, w1.Body.String(), "secret")
	require.FileExists(t, results)
	require.True(t, h.state.blocksResults(id))

	// 2. Storage recovers: read-only keep=true GET must still return 204
	// without deleting the retained artifact; only a result-removing GET
	// retries cleanup, deletes the artifact from disk, retires suppression,
	// and returns 204 without exposing it.
	require.NoError(t, os.Chmod(OutputDir, 0o700))
	wKeep := httptest.NewRecorder()
	h.GetResults(wKeep, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id+"&keep=true", nil))
	require.Equal(t, http.StatusNoContent, wKeep.Code)
	assert.NotContains(t, wKeep.Body.String(), "secret")
	require.FileExists(t, results, "read-only keep=true GET must not delete the retained cancelled artifact")
	require.True(t, h.state.blocksResults(id), "read-only keep=true GET must keep suppression active")

	w2 := httptest.NewRecorder()
	h.GetResults(w2, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
	require.Equal(t, http.StatusNoContent, w2.Code)
	assert.NotContains(t, w2.Body.String(), "secret")
	require.NoFileExists(t, results, "recovered GET must remove the suppressed cancelled artifact")
	assert.False(t, h.state.blocksResults(id), "confirmed cleanup must retire suppression")

	// 3. Simulated server restart (fresh in-memory state, same OutputDir):
	// GET still returns 204 because the artifact was cleaned up before restart.
	restarted := &HTTPHandler{state: newServerState()}
	w3 := httptest.NewRecorder()
	restarted.GetResults(w3, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
	t.Logf("GET /v1/results after recovery+restart returned %d", w3.Code)
	require.Equal(t, http.StatusNoContent, w3.Code)
	assert.NotContains(t, w3.Body.String(), "secret")
}
