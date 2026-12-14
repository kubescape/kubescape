//go:build unix

package webhook

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAnalyzeLocalInputs_RejectsNamedPipe(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	_, _, err := analyzeLocalInputs(nil, []string{fifo}, nil)
	require.ErrorContains(t, err, "not a regular file")
}
