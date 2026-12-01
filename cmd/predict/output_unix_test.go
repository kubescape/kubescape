//go:build !windows

package predict

import (
	"errors"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertPredictSymlinkOpenRejected(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.True(t, errors.Is(err, syscall.ELOOP), "expected ELOOP from O_NOFOLLOW symlink open, got: %v", err)
}
