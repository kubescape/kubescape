//go:build linux

package cautils

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func nonOwnerReaderUID() uint32 {
	if os.Getuid() == 12345 {
		return 12346
	}
	return 12345
}

func buildLinuxPOSIXACL(namedUID uint32) []byte {
	// Linux POSIX_ACL_XATTR_VERSION (v2) little-endian encoding:
	// 4-byte version followed by 8-byte entries sorted by tag:
	// USER_OBJ(1), USER(2), GROUP_OBJ(4), MASK(16), OTHER(32).
	const (
		aclVersion = 2
		tagUserObj = 0x0001
		tagUser    = 0x0002
		tagGrpObj  = 0x0004
		tagMask    = 0x0010
		tagOther   = 0x0020
		undefID    = 0xffffffff
	)
	entries := []struct {
		tag  uint16
		perm uint16
		id   uint32
	}{
		{tagUserObj, 6, undefID},
		{tagUser, 4, namedUID},
		{tagGrpObj, 0, undefID},
		{tagMask, 4, undefID},
		{tagOther, 0, undefID},
	}
	buf := make([]byte, 4+len(entries)*8)
	binary.LittleEndian.PutUint32(buf[0:4], aclVersion)
	for i, e := range entries {
		off := 4 + i*8
		binary.LittleEndian.PutUint16(buf[off:off+2], e.tag)
		binary.LittleEndian.PutUint16(buf[off+2:off+4], e.perm)
		binary.LittleEndian.PutUint32(buf[off+4:off+8], e.id)
	}
	return buf
}

func TestWriteFileAtomically_PreservesPOSIXACLOnLinux(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte("initial report"), 0o600))

	aclBytes := buildLinuxPOSIXACL(nonOwnerReaderUID())
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	err = unix.Fsetxattr(int(f.Fd()), "system.posix_acl_access", aclBytes, 0)
	_ = f.Close()
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
		t.Skip("filesystem does not support POSIX ACLs")
	}
	require.NoError(t, err)

	origInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), origInfo.Mode().Perm())

	require.NoError(t, WriteFileAtomically(path, []byte("updated report"), 0o600))

	newInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.False(t, os.SameFile(origInfo, newInfo), "atomic replacement creates a new inode")
	assert.Equal(t, os.FileMode(0o640), newInfo.Mode().Perm())

	nf, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = nf.Close() }()
	gotACL, ok, err := readFDXattr(int(nf.Fd()), "system.posix_acl_access")
	require.NoError(t, err)
	require.True(t, ok, "replacement inode must retain system.posix_acl_access")
	assert.Equal(t, aclBytes, gotACL)
}

func TestWriteFileAtomically_POSIXACLPreservationFailureLeavesDestinationIntactOnLinux(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	original := []byte("initial report")
	require.NoError(t, os.WriteFile(path, original, 0o600))

	aclBytes := buildLinuxPOSIXACL(nonOwnerReaderUID())
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	require.NoError(t, err)
	err = unix.Fsetxattr(int(f.Fd()), "system.posix_acl_access", aclBytes, 0)
	_ = f.Close()
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
		t.Skip("filesystem does not support POSIX ACLs")
	}
	require.NoError(t, err)

	origHook := atomicWriteApplyAccessMetadataHook
	t.Cleanup(func() { atomicWriteApplyAccessMetadataHook = origHook })
	atomicWriteApplyAccessMetadataHook = func() error {
		return syscall.EOPNOTSUPP
	}

	err = WriteFileAtomically(path, []byte("updated report"), 0o600)
	require.ErrorIs(t, err, syscall.EOPNOTSUPP)

	gotData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, gotData)

	rf, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = rf.Close() }()
	gotACL, ok, err := readFDXattr(int(rf.Fd()), "system.posix_acl_access")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, aclBytes, gotACL)
	assert.Empty(t, atomicTempFiles(t, path))
}

func TestWriteFileAtomically_DoesNotGrantInheritedParentDefaultACLWhenExistingFileHasNone(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	require.NoError(t, os.WriteFile(existing, []byte("initial"), 0o600))
	require.NoError(t, os.Chmod(existing, 0o640))

	defaultACL := buildLinuxPOSIXACL(nonOwnerReaderUID())
	err := unix.Setxattr(dir, "system.posix_acl_default", defaultACL, 0)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
		t.Skip("filesystem does not support POSIX default ACLs")
	}
	require.NoError(t, err)

	require.NoError(t, WriteFileAtomically(existing, []byte("replaced"), 0o600))

	ef, err := os.Open(existing)
	require.NoError(t, err)
	defer func() { _ = ef.Close() }()
	_, hasACL, err := readFDXattr(int(ef.Fd()), "system.posix_acl_access")
	require.NoError(t, err)
	assert.False(t, hasACL, "existing file without an ACL must not gain an inherited named reader ACL")
	info, err := ef.Stat()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())

	// A brand-new destination still inherits the parent's default ACL normally.
	fresh := filepath.Join(dir, "new.json")
	require.NoError(t, WriteFileAtomically(fresh, []byte("fresh"), 0o640))
	ff, err := os.Open(fresh)
	require.NoError(t, err)
	defer func() { _ = ff.Close() }()
	_, freshHasACL, err := readFDXattr(int(ff.Fd()), "system.posix_acl_access")
	require.NoError(t, err)
	assert.True(t, freshHasACL, "new file should still inherit parent default ACL")
}
