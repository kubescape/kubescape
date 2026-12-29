//go:build unix

package prioritize

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNonRegularOutputDestinationsAreRefused(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "report.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	link := filepath.Join(dir, "report-link.fifo")
	require.NoError(t, os.Symlink(fifo, link))

	for _, path := range []string{fifo, link} {
		_, _, _, err := runCommand(t, sampleAnswer, nil, "-o", path)
		require.ErrorContains(t, err, "non-regular file")
		info, statErr := os.Lstat(path)
		require.NoError(t, statErr)
		if path == fifo {
			require.NotZero(t, info.Mode()&os.ModeNamedPipe, "the FIFO must remain in place")
		} else {
			require.NotZero(t, info.Mode()&os.ModeSymlink, "the symlink must remain in place")
		}
	}
}
