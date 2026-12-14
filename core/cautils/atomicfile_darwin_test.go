//go:build darwin

package cautils

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireDarwinChmodACL(t *testing.T, aclSpec, path string) {
	t.Helper()
	out, err := exec.Command("chmod", "+a", aclSpec, path).CombinedOutput()
	if err != nil {
		t.Skipf("chmod +a %q unavailable on test filesystem: %v (%s)", aclSpec, err, string(out))
	}
}

func readPathDarwinFilesec(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	sec, err := readDarwinFilesec(int(f.Fd()))
	require.NoError(t, err)
	return sec
}

func TestWriteFileAtomically_PreservesACLOnDarwin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte("initial report"), 0o600))
	require.NoError(t, os.Chmod(path, 0o640))
	requireDarwinChmodACL(t, "everyone allow read", path)

	origInfo, err := os.Stat(path)
	require.NoError(t, err)
	origACL := readPathDarwinFilesec(t, path)
	require.NotEmpty(t, origACL, "fixture must carry a macOS ACL")

	require.NoError(t, WriteFileAtomically(path, []byte("updated report"), 0o600))

	newInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.False(t, os.SameFile(origInfo, newInfo), "atomic replacement creates a new inode")
	assert.Equal(t, os.FileMode(0o640), newInfo.Mode().Perm())

	gotACL := readPathDarwinFilesec(t, path)
	assert.Equal(t, origACL, gotACL, "replacement inode must retain macOS ACL")

	gotData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "updated report", string(gotData))
}

func TestWriteFileAtomically_ACLPreservationFailureLeavesDestinationIntactOnDarwin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	original := []byte("initial report")
	require.NoError(t, os.WriteFile(path, original, 0o600))
	requireDarwinChmodACL(t, "everyone allow read", path)

	origACL := readPathDarwinFilesec(t, path)
	require.NotEmpty(t, origACL)

	origHook := atomicWriteApplyAccessMetadataHook
	t.Cleanup(func() { atomicWriteApplyAccessMetadataHook = origHook })
	atomicWriteApplyAccessMetadataHook = func() error {
		return syscall.EOPNOTSUPP
	}

	err := WriteFileAtomically(path, []byte("updated report"), 0o600)
	require.ErrorIs(t, err, syscall.EOPNOTSUPP)

	gotData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, gotData)
	assert.Equal(t, origACL, readPathDarwinFilesec(t, path))
	assert.Empty(t, atomicTempFiles(t, path))
}

func TestWriteFileAtomically_DoesNotGrantInheritedParentACLWhenExistingFileHasNoneOnDarwin(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	require.NoError(t, os.WriteFile(existing, []byte("initial"), 0o600))
	require.NoError(t, os.Chmod(existing, 0o640))
	require.Empty(t, readPathDarwinFilesec(t, existing))

	requireDarwinChmodACL(t, "everyone allow read,file_inherit", dir)

	require.NoError(t, WriteFileAtomically(existing, []byte("replaced"), 0o600))
	assert.Empty(t, readPathDarwinFilesec(t, existing), "existing file without an ACL must not gain an inherited parent ACL")
	info, err := os.Stat(existing)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())

	// A brand-new destination still inherits the parent's file_inherit ACL.
	fresh := filepath.Join(dir, "new.json")
	require.NoError(t, WriteFileAtomically(fresh, []byte("fresh"), 0o640))
	assert.NotEmpty(t, readPathDarwinFilesec(t, fresh), "new file should still inherit parent file_inherit ACL")
}

func TestReadDarwinFilesec_TreatsUnsupportedErrorsAsNoACL(t *testing.T) {
	assert.True(t, isUnsupportedDarwinACLErr(syscall.ENOTSUP))
	assert.True(t, isUnsupportedDarwinACLErr(syscall.EOPNOTSUPP))
	assert.True(t, isUnsupportedDarwinACLErr(syscall.ENOSYS))
	assert.False(t, isUnsupportedDarwinACLErr(errors.New("other error")))
}
