//go:build linux || darwin

package cautils

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func alternateTestGroup(t *testing.T) int {
	t.Helper()
	egid := os.Getegid()
	if os.Geteuid() == 0 {
		gid := 12345
		if gid == egid {
			gid = 12346
		}
		return gid
	}
	groups, err := os.Getgroups()
	if err == nil {
		for _, gid := range groups {
			if gid != egid {
				return gid
			}
		}
	}
	t.Skip("no supplementary group available to change file ownership")
	return 0
}

func prepareExistingGroupFile(t *testing.T, gid int, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, data, 0o640))
	if err := os.Chown(path, -1, gid); err != nil {
		t.Skipf("cannot change test file group to %d: %v", gid, err)
	}
	return path
}

func testFileGID(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return int(stat.Gid)
}

func TestWriteFileAtomically_PreservesGroupOwnership(t *testing.T) {
	gid := alternateTestGroup(t)
	path := prepareExistingGroupFile(t, gid, []byte("initial report"))

	origInfo, err := os.Stat(path)
	require.NoError(t, err)

	require.NoError(t, WriteFileAtomically(path, []byte("updated report"), 0o600))

	newInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.False(t, os.SameFile(origInfo, newInfo), "atomic replacement creates a new inode")
	assert.Equal(t, gid, testFileGID(t, path))

	gotData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "updated report", string(gotData))
}

func TestWriteFileAtomically_GroupPreservationFailureLeavesDestinationIntact(t *testing.T) {
	gid := alternateTestGroup(t)
	path := prepareExistingGroupFile(t, gid, []byte("initial report"))

	origChown := chownTempFile
	t.Cleanup(func() { chownTempFile = origChown })
	chownTempFile = func(*os.File, int) error {
		return syscall.EPERM
	}

	err := WriteFileAtomically(path, []byte("updated report"), 0o600)
	require.ErrorIs(t, err, syscall.EPERM)

	gotData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "initial report", string(gotData))
	assert.Equal(t, gid, testFileGID(t, path))
	assert.Empty(t, atomicTempFiles(t, path))
}
