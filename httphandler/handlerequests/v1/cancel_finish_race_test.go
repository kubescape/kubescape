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
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setFinishHook sets one of the executeScan test seams for the duration of t.
func setFinishHook(t *testing.T, hook *func(string), fn func(string)) {
	t.Helper()
	previous := *hook
	t.Cleanup(func() { *hook = previous })
	*hook = fn
}

// A DELETE /v1/scan accepted after scanImpl returned nil, just before finish,
// must not let a GET /v1/results made as soon as the scan is published as
// finished read the cancelled scan's results (kubescape/kubescape#6427).
func TestCancelAcceptedJustBeforeFinishNeverServesResults(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	h := &HTTPHandler{state: newServerState()}
	id := uuid.NewString()
	results := filepath.Join(OutputDir, id+printer.JsonOutputExt)
	stubScan(t, func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		require.NoError(t, os.WriteFile(results, []byte(`{"artifact":"cancelled scan"}`), 0o600))
		return nil, nil
	})
	setFinishHook(t, &testHookBeforeFinish, func(scanID string) {
		require.True(t, h.state.cancel(scanID), "DELETE /v1/scan must be accepted while the scan is busy")
	})
	var served *httptest.ResponseRecorder
	var busy bool
	setFinishHook(t, &testHookAfterFinish, func(scanID string) {
		busy = h.state.isBusy(scanID)
		served = httptest.NewRecorder()
		h.GetResults(served, httptest.NewRequest(http.MethodGet, "/v1/results?id="+scanID+"&keep=true", nil))
	})

	r, _ := runWithCallback(t, h, id)

	require.NotNil(t, served)
	assert.False(t, busy, "the scan is published as finished")
	assert.Equal(t, "cancelled", statusBody(t, h, id)["outcome"])
	assert.Equal(t, utilsapisv1.ErrorScanResponseType, r.Type)
	assert.NotEqual(t, http.StatusOK, served.Code, "GET /v1/results body: %s", served.Body.String())
	assert.NotContains(t, served.Body.String(), "cancelled scan", "the cancelled scan's results must not be served")
}
