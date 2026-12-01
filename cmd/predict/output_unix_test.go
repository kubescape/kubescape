//go:build !windows

package predict

import (
	"errors"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertPredictSymlinkOpenRejected(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	expectedErrno := syscall.ELOOP
	if runtime.GOOS == "freebsd" {
		expectedErrno = syscall.EMLINK
	}
	assert.True(t, errors.Is(err, expectedErrno), "expected %v from O_NOFOLLOW symlink open on %s, got: %v", expectedErrno, runtime.GOOS, err)
}
