//go:build windows

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type ociExportTarget struct {
	volumeSerial uint64
	fileID       [16]byte
}

type winOCIFileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

// queryOCIExportFileID reads the 128-bit file ID. The 64-bit file index is not
// guaranteed to be unique on ReFS. It is a variable so tests can replace it.
var queryOCIExportFileID = func(h windows.Handle) (winOCIFileIDInfo, error) {
	var info winOCIFileIDInfo
	err := windows.GetFileInformationByHandleEx(
		h,
		windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	return info, err
}

// windowsLongPath converts unprefixed paths approaching MAX_PATH to extended-length
// Windows form before passing them directly to Win32 CreateFile calls.
func windowsLongPath(path string) (string, error) {
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\??\`) {
		return path, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if len(abs) < 248 {
		return abs, nil
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:], nil
	}
	return `\\?\` + abs, nil
}

func readHandleIdentityAndValidate(h windows.Handle, path string) (ociExportTarget, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return ociExportTarget{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ociExportTarget{}, fmt.Errorf("refusing to write OCI archive to symlink %q", path)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return ociExportTarget{}, fmt.Errorf("refusing to write OCI archive to non-regular file %q", path)
	}
	fileType, err := windows.GetFileType(h)
	if err != nil {
		return ociExportTarget{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if fileType != windows.FILE_TYPE_DISK {
		return ociExportTarget{}, fmt.Errorf("refusing to write OCI archive to non-regular file %q", path)
	}
	fileIDInfo, err := queryOCIExportFileID(h)
	if err != nil {
		return ociExportTarget{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	return ociExportTarget{
		volumeSerial: fileIDInfo.VolumeSerialNumber,
		fileID:       fileIDInfo.FileID,
	}, nil
}

func captureOCIExportTarget(path string) (ociExportTarget, bool, error) {
	longPath, err := windowsLongPath(path)
	if err != nil {
		return ociExportTarget{}, false, fmt.Errorf("inspect OCI export path %q: %w", path, err)
	}
	p16, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		return ociExportTarget{}, false, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return ociExportTarget{}, false, nil
		}
		return ociExportTarget{}, false, fmt.Errorf("inspect OCI export path %q: %w", path, &os.PathError{Op: "open", Path: path, Err: err})
	}
	defer func() { _ = windows.CloseHandle(h) }()

	id, err := readHandleIdentityAndValidate(h, path)
	if err != nil {
		return ociExportTarget{}, false, err
	}
	return id, true, nil
}

func verifyOpenedOCIExportTarget(f *os.File, path string, expected ociExportTarget) error {
	actual, err := readHandleIdentityAndValidate(windows.Handle(f.Fd()), path)
	runtime.KeepAlive(f)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("refusing to write OCI archive to changed path %q", path)
	}
	return nil
}

const (
	windowsPathBufLen uint32 = 32768
	winVolumeNameDOS  uint32 = 0x0
	winFileNameOpened uint32 = 0x8
)

func windowsFinalPathByHandle(h windows.Handle) (string, error) {
	buf := make([]uint16, windowsPathBufLen)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], windowsPathBufLen, winVolumeNameDOS|winFileNameOpened)
	if err != nil {
		return "", err
	}
	if n == 0 || n >= windowsPathBufLen {
		return "", windows.ERROR_INSUFFICIENT_BUFFER
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func normalizeWindowsPathForVolumeQuery(path string) string {
	switch {
	case strings.HasPrefix(path, `\\?\UNC\`):
		return `\\` + strings.TrimPrefix(path, `\\?\UNC\`)
	case strings.HasPrefix(path, `\\?\`) && len(path) >= 6 && path[5] == ':':
		return strings.TrimPrefix(path, `\\?\`)
	default:
		return path
	}
}

func ensureTrailingBackslash(path string) string {
	if path == "" || strings.HasSuffix(path, `\`) {
		return path
	}
	return path + `\`
}

func windowsVolumeRootCandidates(path string) []string {
	var candidates []string
	add := func(root string) {
		root = ensureTrailingBackslash(root)
		if root == "" {
			return
		}
		for _, existing := range candidates {
			if existing == root {
				return
			}
		}
		candidates = append(candidates, root)
	}

	normalized := normalizeWindowsPathForVolumeQuery(path)
	for _, candidate := range []string{normalized, path} {
		if candidate == "" {
			continue
		}
		if p16, err := windows.UTF16PtrFromString(candidate); err == nil {
			volBuf := make([]uint16, windowsPathBufLen)
			if err := windows.GetVolumePathName(p16, &volBuf[0], windowsPathBufLen); err == nil {
				volRoot := windows.UTF16ToString(volBuf[:])
				add(normalizeWindowsPathForVolumeQuery(volRoot))
				add(volRoot)
			}
		}
		if vol := filepath.VolumeName(candidate); vol != "" {
			add(normalizeWindowsPathForVolumeQuery(vol))
			add(vol)
		}
	}
	return candidates
}

func queryWindowsVolumeFlags(h windows.Handle, dir string) (uint32, error) {
	var fsFlags uint32
	handleErr := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &fsFlags, nil, 0)
	if handleErr == nil {
		return fsFlags, nil
	}
	return queryWindowsVolumeFlagsByPath(h, dir, handleErr)
}

func queryWindowsVolumeFlagsByPath(h windows.Handle, dir string, handleErr error) (uint32, error) {
	var fsFlags uint32
	targetPath, err := windowsFinalPathByHandle(h)
	if err != nil {
		absDir, absErr := filepath.Abs(dir)
		if absErr != nil {
			return 0, handleErr
		}
		targetPath = absDir
	}

	lastErr := handleErr
	for _, root := range windowsVolumeRootCandidates(targetPath) {
		rootPtr, ptrErr := windows.UTF16PtrFromString(root)
		if ptrErr != nil {
			lastErr = ptrErr
			continue
		}
		err = windows.GetVolumeInformation(rootPtr, nil, 0, nil, nil, &fsFlags, nil, 0)
		if err == nil {
			return fsFlags, nil
		}
		lastErr = err
	}
	return 0, lastErr
}

func ensureWindowsACLSupported(path string) error {
	dir := filepath.Dir(path)
	longDir, err := windowsLongPath(dir)
	if err != nil {
		return fmt.Errorf("resolve OCI export parent directory %q: %w", dir, err)
	}
	p16, err := windows.UTF16PtrFromString(longDir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		p16,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()

	fsFlags, err := queryWindowsVolumeFlags(h, dir)
	if err != nil {
		return fmt.Errorf("inspect OCI export volume capabilities for %q: %w", dir, err)
	}
	if fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		return fmt.Errorf("refusing to create OCI archive on volume without persistent ACL support: %q", dir)
	}
	return nil
}

func ownerOnlyDACL() (*windows.ACL, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("resolve current Windows user SID: %w", err)
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(tokenUser.User.Sid)

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(tokenUser.User.Sid),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, fmt.Errorf("build owner-only Windows DACL: %w", err)
	}
	return dacl, nil
}

func openNewOCIExportFile(path string) (*os.File, error) {
	if err := ensureWindowsACLSupported(path); err != nil {
		return nil, err
	}
	longPath, err := windowsLongPath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve OCI export path %q: %w", path, err)
	}
	dacl, err := ownerOnlyDACL()
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, fmt.Errorf("create Windows security descriptor: %w", err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, fmt.Errorf("set owner-only Windows DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, fmt.Errorf("protect Windows DACL inheritance: %w", err)
	}

	p16, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_WRITE|windows.WRITE_DAC,
		0,
		&sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(dacl)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrExist}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func openExistingOCIExportNoFollow(path string) (*os.File, error) {
	if err := ensureWindowsACLSupported(path); err != nil {
		return nil, err
	}
	longPath, err := windowsLongPath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve OCI export path %q: %w", path, err)
	}
	p16, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_WRITE|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	if _, err := readHandleIdentityAndValidate(h, path); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func restrictOCIExportFile(f *os.File) error {
	dacl, err := ownerOnlyDACL()
	if err != nil {
		return err
	}
	err = windows.SetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	runtime.KeepAlive(f)
	runtime.KeepAlive(dacl)
	if err != nil {
		return fmt.Errorf("set owner-only Windows DACL: %w", err)
	}
	return nil
}

func isSymlinkPrivilegeError(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)
}
