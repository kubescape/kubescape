//go:build unix

package cautils

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteFileAtomically_NonBlockingWhenReplacedWithFIFO(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(target, []byte("initial"), 0o600))

	origHook := atomicWriteBeforeMetadataOpenHook
	t.Cleanup(func() { atomicWriteBeforeMetadataOpenHook = origHook })
	atomicWriteBeforeMetadataOpenHook = func() {
		require.NoError(t, os.Remove(target))
		require.NoError(t, syscall.Mkfifo(target, 0o600))
	}

	err := WriteFileAtomically(target, []byte("updated"), 0o600)
	require.ErrorContains(t, err, "non-regular destination")
	assert.Empty(t, atomicTempFiles(t, target))
}

func TestAnchoredOutput_WriteAtomicallyIfNotExists_CleanupFailureReportsPublished(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory 0555 permissions during unlink")
	}

	dir := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })

	t.Run("linkAndRemoveTempInRoot reports published on remove failure", func(t *testing.T) {
		sub := filepath.Join(dir, "direct")
		require.NoError(t, os.Mkdir(sub, 0o750))
		t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })

		root, err := os.OpenRoot(sub)
		require.NoError(t, err)
		defer func() { _ = root.Close() }()

		temp, tempName, err := createTempInRoot(root, ".kubescape-output-", ".tmp")
		require.NoError(t, err)
		_, err = temp.Write([]byte("published payload"))
		require.NoError(t, err)
		require.NoError(t, temp.Close())

		origHook := atomicCommitAfterLinkHook
		t.Cleanup(func() { atomicCommitAfterLinkHook = origHook })
		atomicCommitAfterLinkHook = func() {
			require.NoError(t, os.Chmod(sub, 0o555))
		}

		published, commitErr := linkAndRemoveTempInRoot(root, tempName, "report.json")
		require.True(t, published)
		require.Error(t, commitErr)

		got, readErr := os.ReadFile(filepath.Join(sub, "report.json"))
		require.NoError(t, readErr)
		assert.Equal(t, "published payload", string(got))
	})

	if runtime.GOOS != "linux" {
		t.Run("WriteAtomicallyIfNotExists wraps ErrOutputPublishedCleanupFailed", func(t *testing.T) {
			sub := filepath.Join(dir, "wrapped")
			require.NoError(t, os.Mkdir(sub, 0o750))
			t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })

			target := filepath.Join(sub, "report.json")
			anchored, err := OpenAnchoredOutput(target)
			require.NoError(t, err)
			defer func() { _ = anchored.Close() }()

			origHook := atomicCommitAfterLinkHook
			t.Cleanup(func() { atomicCommitAfterLinkHook = origHook })
			atomicCommitAfterLinkHook = func() {
				require.NoError(t, os.Chmod(sub, 0o555))
			}

			err = anchored.WriteAtomicallyIfNotExists([]byte("published report"), 0o600)
			require.ErrorIs(t, err, ErrOutputPublishedCleanupFailed)
			assert.NotErrorIs(t, err, os.ErrExist)

			got, readErr := os.ReadFile(target)
			require.NoError(t, readErr)
			assert.Equal(t, "published report", string(got))
		})
	}
}

func TestWriteFileAtomically_PreservesExistingGroupOnUnix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, []byte("initial report"), 0o600))
	require.NoError(t, os.Chmod(path, 0o640))

	origInfo, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := origInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok, "Unix file info must expose numeric ownership")

	targetGID := -1
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, gid := range groups {
		if gid != int(stat.Gid) {
			targetGID = gid
			break
		}
	}
	if targetGID < 0 {
		t.Skip("no alternate supplementary group available")
	}
	if err := os.Chown(path, -1, targetGID); err != nil {
		t.Skipf("cannot change fixture group: %v", err)
	}
	origInfo, err = os.Stat(path)
	require.NoError(t, err)
	origStat, ok := origInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.Equal(t, targetGID, int(origStat.Gid))

	require.NoError(t, WriteFileAtomically(path, []byte("updated report"), 0o600))

	newInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.False(t, os.SameFile(origInfo, newInfo), "atomic replacement creates a new inode")
	assert.Equal(t, os.FileMode(0o640), newInfo.Mode().Perm())
	newStat, ok := newInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, origStat.Uid, newStat.Uid, "replacement must preserve the owner")
	assert.Equal(t, origStat.Gid, newStat.Gid, "replacement must preserve the group")

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "updated report", string(got))
	assert.Empty(t, atomicTempFiles(t, path))
}

func TestWriteFileAtomically_OwnershipFailureLeavesDestinationIntactOnUnix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	original := []byte("initial report")
	require.NoError(t, os.WriteFile(path, original, 0o600))

	origHook := atomicWriteApplyOwnershipHook
	t.Cleanup(func() { atomicWriteApplyOwnershipHook = origHook })
	atomicWriteApplyOwnershipHook = func() error {
		return syscall.EPERM
	}

	err := WriteFileAtomically(path, []byte("updated report"), 0o600)
	require.ErrorIs(t, err, syscall.EPERM)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, got)
	assert.Empty(t, atomicTempFiles(t, path))
}

func TestWriteFileAtomically_ReadOnlyDestinationIsRefusedOnUnix(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file write permissions")
	}
	dir := t.TempDir()
	probe := filepath.Join(dir, ".probe")
	require.NoError(t, os.WriteFile(probe, []byte("probe"), 0o400))
	if f, err := os.OpenFile(probe, os.O_WRONLY, 0); err == nil {
		_ = f.Close()
		t.Skip("file write permissions are not enforced for this user")
	}

	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, []byte("previous report"), 0o600))
	require.NoError(t, os.Chmod(path, 0o400))
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	err := WriteFileAtomically(path, []byte("new report"), 0o600)
	require.ErrorIs(t, err, os.ErrPermission)

	got, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Equal(t, "previous report", string(got))
	info, statErr := os.Stat(path)
	require.NoError(t, statErr)
	assert.Equal(t, os.FileMode(0o400), info.Mode().Perm())
	assert.Empty(t, atomicTempFiles(t, path))
}
