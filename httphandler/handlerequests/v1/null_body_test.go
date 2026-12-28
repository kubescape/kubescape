package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A JSON null body must be rejected as a bad request. json.Unmarshal leaves the
// request pointer nil for null, and dereferencing it used to panic into a 500.
func TestScanRejectsNullBody(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/v1/scan", strings.NewReader("null"))

	params, err := getScanParamsFromRequest(request, "null-body")
	require.Error(t, err)
	require.Nil(t, params)

	h := NewHTTPHandler(false)
	// The handler starts a worker goroutine that blocks until its queues
	// close, so a test that builds one must shut it down.
	t.Cleanup(func() {
		require.NoError(t, h.Shutdown(context.Background(), 0))
	})
	recorder := httptest.NewRecorder()
	h.Scan(recorder, httptest.NewRequest(http.MethodPost, "/v1/scan", strings.NewReader("null")))

	require.Equal(t, http.StatusBadRequest, recorder.Code, recorder.Body.String())
	require.NotContains(t, recorder.Body.String(), "nil pointer dereference")
}

// A JSON object body must keep working, including the empty object.
func TestScanAcceptsObjectBody(t *testing.T) {
	for _, body := range []string{`{}`, `{"excludeControls":[]}`} {
		t.Run(body, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/scan", strings.NewReader(body))

			params, err := getScanParamsFromRequest(request, "object-body")
			require.NoError(t, err)
			require.NotNil(t, params)
			require.NotNil(t, params.scanInfo)
		})
	}
}
