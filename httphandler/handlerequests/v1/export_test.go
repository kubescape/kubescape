package v1

import (
	"errors"
	"testing"
)

// Test-only exports for external package tests (package v1_test) so
// authorization tests can exercise listener.NewAPIAuth against a real
// HTTPHandler with suppressed cancelled scans without widening the production
// API surface.
func NewResultsHandlerForTest(offline bool) *HTTPHandler {
	return newResultsHandler(offline)
}

func WithTempOutputDirsForTest(t *testing.T) string {
	t.Helper()
	return withTempOutputDirs(t)
}

func SuppressCancelledScanForTest(h *HTTPHandler, id string) {
	h.state.finish(id, scanOutcomeCancelled, "", func() error {
		return errors.New("initial cleanup failed")
	})
}

func BlocksResultsForTest(h *HTTPHandler, id string) bool {
	return h.state.blocksResults(id)
}
