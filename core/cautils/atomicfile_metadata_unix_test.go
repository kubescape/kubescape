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

func inheritedFileGroup(t *testing.T, dir string) int {
	t.Helper()
	probe := filepath.Join(dir, "gid-probe")
	require.NoError(t, os.WriteFile(probe, nil, 0o600))
	gid := testFileGID(t, probe)
	require.NoError(t, os.Remove(probe))
	return gid
}

func alternateTestGroup(t *testing.T, dir string) int {
	t.Helper()
	inherited := inheritedFileGroup(t, dir)
	if os.Geteuid() == 0 {
		gid := 12345
		if gid == inherited {
			gid = 12346
		}
		return gid
	}
	candidates := []int{os.Getegid()}
	groups, err := os.Getgroups()
	if err == nil {
		candidates = append(candidates, groups...)
	}
	for _, gid := range candidates {
		if gid != inherited {
			return gid
		}
	}
	t.Skip("no group available that differs from the directory's inherited group")
	return 0
}

func prepareExistingGroupFile(t *testing.T, dir string, gid int, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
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
	dir := t.TempDir()
	gid := alternateTestGroup(t, dir)
	path := prepareExistingGroupFile(t, dir, gid, []byte("initial report"))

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
	dir := t.TempDir()
	gid := alternateTestGroup(t, dir)
	path := prepareExistingGroupFile(t, dir, gid, []byte("initial report"))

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
