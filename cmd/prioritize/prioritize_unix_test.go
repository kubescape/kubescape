//go:build unix

package prioritize

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOutputFileRejectsFIFOWithoutReplacingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, syscall.Mkfifo(path, 0o600))

	err := writeOutputFile(path, []byte("report"))
	require.Error(t, err)
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr)
	assert.Equal(t, path, pathErr.Path)
	assert.Contains(t, err.Error(), "not a regular file")

	info, statErr := os.Lstat(path)
	require.NoError(t, statErr)
	assert.NotZero(t, info.Mode()&os.ModeNamedPipe, "the FIFO must remain in place")
}
