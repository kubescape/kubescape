//go:build windows

package predict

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

type predictOutputTarget struct {
	volumeSerial uint64
	fileID       [16]byte
}

type winPredictFileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

var queryPredictHandleVolumeFlags = func(h windows.Handle) (uint32, error) {
	var fsFlags uint32
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &fsFlags, nil, 0); err != nil {
		return 0, err
	}
	return fsFlags, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func skipWindowsUNCRoot(rest string) string {
	idx := strings.IndexAny(rest, `/\`)
	if idx < 0 {
		return ""
	}
	rest = strings.TrimLeft(rest[idx+1:], `/\`)
	idx = strings.IndexAny(rest, `/\`)
	if idx < 0 {
		return ""
	}
	return rest[idx:]
}

// windowsPathAfterVolume returns the portion of a Windows path that follows its
// drive, UNC, or Win32/NT device namespace prefix without collapsing traversal
// segments or rejecting extended-length forms.
func windowsPathAfterVolume(path string) string {
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) || strings.HasPrefix(path, `\??\`) {
		rest := path[4:]
		if len(rest) >= 4 && strings.EqualFold(rest[:3], "UNC") && (rest[3] == '\\' || rest[3] == '/') {
			return skipWindowsUNCRoot(rest[4:])
		}
		if len(rest) >= 2 && isASCIIAlpha(rest[0]) && rest[1] == ':' {
			return rest[2:]
		}
		if idx := strings.IndexAny(rest, `/\`); idx >= 0 {
			return rest[idx:]
		}
		return ""
	}
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, `//`) {
		return skipWindowsUNCRoot(strings.TrimLeft(path, `/\`))
	}
	if len(path) >= 2 && isASCIIAlpha(path[0]) && path[1] == ':' {
		return path[2:]
	}
	return path
}

// rejectWindowsNamedStream rejects Windows Alternate Data Stream paths such as
// "file.txt:stream" (including drive-relative and \\?\ / \??\ prefixed forms)
// while preserving valid drive-qualified and UNC paths.
func rejectWindowsNamedStream(path string) error {
	afterVol := windowsPathAfterVolume(path)
	base := afterVol
	if idx := strings.LastIndexAny(afterVol, `/\`); idx >= 0 {
		base = afterVol[idx+1:]
	}
	if strings.ContainsRune(base, ':') {
		return fmt.Errorf("refusing to write output to Windows named stream %q", path)
	}
	return nil
}

func toWindowsExtendedLength(abs string) string {
	if strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(abs, `\??\`) || len(abs) < 248 {
		return abs
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:]
	}
	return `\\?\` + abs
}

// windowsPredictLongPath validates against named-stream paths, resolves
// intermediate symlinked parent directories before collapsing "..", and converts
// unprefixed paths approaching MAX_PATH to extended-length Windows form.
func windowsPredictLongPath(path string) (string, error) {
	if err := rejectWindowsNamedStream(path); err != nil {
		return "", err
	}
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\??\`) {
		return path, nil
	}

	var rawParent, base string
	if idx := strings.LastIndexAny(path, `/\`); idx >= 0 {
		rawParent = path[:idx+1]
		base = path[idx+1:]
	} else if len(path) >= 2 && isASCIIAlpha(path[0]) && path[1] == ':' {
		rawParent = path[:2]
		base = path[2:]
	} else {
		rawParent = "."
		base = path
	}

	if base == "" || base == "." || base == ".." {
		return "", fmt.Errorf("refusing to write output to non-regular file %q", path)
	}

	resolvedParent, err := filepath.EvalSymlinks(rawParent)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		resolvedOutput, resolveErr := resolvePSSOutputPath(path, false)
		if resolveErr != nil {
			if errors.Is(resolveErr, errPSSSymlinkLimit) {
				return "", resolveErr
			}
			return "", err
		}
		absOutput, absErr := filepath.Abs(resolvedOutput)
		if absErr != nil {
			return "", absErr
		}
		return toWindowsExtendedLength(absOutput), nil
	}
	absParent, err := filepath.Abs(resolvedParent)
	if err != nil {
		return "", err
	}
	return toWindowsExtendedLength(filepath.Join(absParent, base)), nil
}

func readPredictHandleIdentity(h windows.Handle, path string) (predictOutputTarget, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return predictOutputTarget{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return predictOutputTarget{}, fmt.Errorf("refusing to write output to symlink %q", path)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return predictOutputTarget{}, fmt.Errorf("refusing to write output to non-regular file %q", path)
	}
	fileType, err := windows.GetFileType(h)
	if err != nil {
		return predictOutputTarget{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if fileType != windows.FILE_TYPE_DISK {
		return predictOutputTarget{}, fmt.Errorf("refusing to write output to non-regular file %q", path)
	}

	var fileIDInfo winPredictFileIDInfo
	if err := windows.GetFileInformationByHandleEx(
		h,
		windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&fileIDInfo)),
		uint32(unsafe.Sizeof(fileIDInfo)),
	); err != nil {
		return predictOutputTarget{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	return predictOutputTarget{
		volumeSerial: fileIDInfo.VolumeSerialNumber,
		fileID:       fileIDInfo.FileID,
	}, nil
}

func statPredictOutput(path string) (os.FileInfo, error) {
	resolved, err := windowsPredictLongPath(path)
	if err != nil {
		return nil, err
	}
	return os.Stat(resolved)
}

func capturePredictOutputTarget(path string) (predictOutputTarget, bool, error) {
	if err := rejectWindowsNamedStream(path); err != nil {
		return predictOutputTarget{}, false, err
	}
	longPath, err := windowsPredictLongPath(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return predictOutputTarget{}, false, nil
		}
		return predictOutputTarget{}, false, fmt.Errorf("cannot inspect output path %q: %w", path, err)
	}
	p16, err := windows.UTF16PtrFromString(longPath)
	if err != nil {
		return predictOutputTarget{}, false, err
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
			return predictOutputTarget{}, false, nil
		}
		return predictOutputTarget{}, false, fmt.Errorf("cannot inspect output path %q: %w", path, &os.PathError{Op: "open", Path: path, Err: err})
	}
	defer func() { _ = windows.CloseHandle(h) }()

	id, err := readPredictHandleIdentity(h, path)
	if err != nil {
		return predictOutputTarget{}, false, err
	}
	return id, true, nil
}

func verifyOpenedPredictOutputTarget(f *os.File, path string, expected predictOutputTarget) error {
	actual, err := readPredictHandleIdentity(windows.Handle(f.Fd()), path)
	runtime.KeepAlive(f)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("refusing to write output to changed path %q", path)
	}
	return nil
}

func normalizePredictWinPathForVolume(path string) string {
	switch {
	case strings.HasPrefix(path, `\\?\UNC\`):
		return `\\` + strings.TrimPrefix(path, `\\?\UNC\`)
	case strings.HasPrefix(path, `\\?\`) && len(path) >= 6 && path[5] == ':':
		return strings.TrimPrefix(path, `\\?\`)
	default:
		return path
	}
}

func ensurePredictWindowsHandleACLSupported(h windows.Handle, target string) error {
	fsFlags, err := queryPredictHandleVolumeFlags(h)
	if err != nil {
		return fmt.Errorf("inspect output volume capabilities for %q: %w", target, err)
	}
	if fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		return fmt.Errorf("refusing to write output file on volume without persistent ACL support: %q", target)
	}
	return nil
}

func ensurePredictWindowsACLSupported(resolvedFilePath string) error {
	dir := filepath.Dir(resolvedFilePath)
	longDir := toWindowsExtendedLength(dir)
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

	return ensurePredictWindowsHandleACLSupported(h, dir)
}

func predictOwnerOnlyDACLForSID(sid *windows.SID) (*windows.ACL, error) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(sid)

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, fmt.Errorf("build owner-only Windows DACL: %w", err)
	}
	return dacl, nil
}

func predictOwnerOnlySecurityDescriptor(pinner *runtime.Pinner) (*windows.SECURITY_DESCRIPTOR, *windows.ACL, *windows.Tokenuser, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resolve current Windows user SID: %w", err)
	}
	pinner.Pin(tokenUser.User.Sid)
	dacl, err := predictOwnerOnlyDACLForSID(tokenUser.User.Sid)
	if err != nil {
		return nil, nil, nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create Windows security descriptor: %w", err)
	}
	if err := sd.SetOwner(tokenUser.User.Sid, false); err != nil {
		return nil, nil, nil, fmt.Errorf("set owner on Windows security descriptor: %w", err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, nil, nil, fmt.Errorf("set owner-only Windows DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, nil, nil, fmt.Errorf("protect Windows DACL inheritance: %w", err)
	}
	return sd, dacl, tokenUser, nil
}

func markPredictHandleForDelete(h windows.Handle) error {
	deleteFile := byte(1)
	return windows.SetFileInformationByHandle(
		h,
		windows.FileDispositionInfo,
		&deleteFile,
		uint32(unsafe.Sizeof(deleteFile)),
	)
}

func openNewPredictOutputFile(path string) (*os.File, error) {
	if err := rejectWindowsNamedStream(path); err != nil {
		return nil, err
	}
	longPath, err := windowsPredictLongPath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve output path %q: %w", path, err)
	}
	if err := ensurePredictWindowsACLSupported(longPath); err != nil {
		return nil, err
	}
	return createPredictFile(path, func(sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
		p16, err := windows.UTF16PtrFromString(longPath)
		if err != nil {
			return 0, err
		}
		sa := windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
		return windows.CreateFile(
			p16,
			windows.GENERIC_WRITE|windows.WRITE_DAC|windows.DELETE,
			0,
			&sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
	})
}

// Create relative to the opened directory with an owner-only DACL from the
// first instant, even if the original directory path has been replaced.
func openStagedPredictOutput(root *os.Root, name string) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	return createPredictFile(name, func(sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
		attrs := windows.OBJECT_ATTRIBUTES{
			RootDirectory:      windows.Handle(dir.Fd()),
			ObjectName:         objectName,
			SecurityDescriptor: sd,
		}
		attrs.Length = uint32(unsafe.Sizeof(attrs))
		var h windows.Handle
		err := windows.NtCreateFile(
			&h, windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES|windows.DELETE|windows.SYNCHRONIZE,
			&attrs, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL,
			0, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT,
			0, 0,
		)
		return h, err
	})
}

func createPredictFile(path string, create func(*windows.SECURITY_DESCRIPTOR) (windows.Handle, error)) (*os.File, error) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	sd, dacl, tokenUser, err := predictOwnerOnlySecurityDescriptor(&pinner)
	if err != nil {
		return nil, err
	}

	h, err := create(sd)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(dacl)
	runtime.KeepAlive(tokenUser)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrExist}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	if err := ensurePredictWindowsHandleACLSupported(h, path); err != nil {
		if delErr := markPredictHandleForDelete(h); delErr != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("%w (additionally failed to delete rejected output file %q: %v)", err, path, delErr)
		}
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func openExistingPredictOutputNoFollow(path string) (*os.File, error) {
	if err := rejectWindowsNamedStream(path); err != nil {
		return nil, err
	}
	longPath, err := windowsPredictLongPath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve output path %q: %w", path, err)
	}
	if err := ensurePredictWindowsACLSupported(longPath); err != nil {
		return nil, err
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

	if _, err := readPredictHandleIdentity(h, path); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if err := ensurePredictWindowsHandleACLSupported(h, path); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func isPredictSymlinkPrivilegeError(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)
}
