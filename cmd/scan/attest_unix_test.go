//go:build unix

package scan

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/cmd/attest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A FIFO with no writer blocks a plain open forever, so the call runs under a
// deadline, and the FIFO is released on cleanup in case a regression hangs it.
func TestAttestScanReportRejectsFIFOKeyPromptly(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))
	fifo := filepath.Join(dir, "key.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan error, 1)
	go func() {
		done <- attestScanReport(scanAttestOptions{enabled: true, keyPath: fifo}, scanInfoForAttest(reportPath, "json"))
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--attest:")
		assert.Contains(t, err.Error(), "not a regular file")
	case <-time.After(5 * time.Second):
		t.Fatal("attestScanReport blocked on a FIFO key with no writer")
	}

	_, statErr := os.Stat(attest.AttestationSidecarPath(reportPath))
	assert.True(t, os.IsNotExist(statErr), "no sidecar may be written with an unreadable key")
}
