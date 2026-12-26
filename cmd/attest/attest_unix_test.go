//go:build unix

package attest

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttestAndVerifyRejectNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)
	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.NoError(t, err)

	fifoPath := filepath.Join(dir, "pipe.pem")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))

	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", fifoPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")

	_, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", fifoPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")

	_, err = runCommand(t, GetAttestCommand(""), fifoPath, "--key", privPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")
}
