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

const (
	windowsPredictPathBufLen uint32 = 32768
	winPredictVolumeNameDOS  uint32 = 0x0
	winPredictFileNameOpened uint32 = 0x8
)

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

	var abs string
	if base == "" || base == "." || base == ".." {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			abs, err = filepath.Abs(resolved)
			if err != nil {
				return "", err
			}
		} else {
			var absErr error
			abs, absErr = filepath.Abs(path)
			if absErr != nil {
				return "", absErr
			}
		}
	} else {
		resolvedParent, err := filepath.EvalSymlinks(rawParent)
		if err == nil {
			absParent, absErr := filepath.Abs(resolvedParent)
			if absErr != nil {
				return "", absErr
			}
			abs = filepath.Join(absParent, base)
		} else if errors.Is(err, os.ErrNotExist) {
			var absErr error
			abs, absErr = filepath.Abs(path)
			if absErr != nil {
				return "", absErr
			}
		} else {
			return "", err
		}
	}

	if len(abs) < 248 {
		return abs, nil
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:], nil
	}
	return `\\?\` + abs, nil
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

func capturePredictOutputTarget(path string) (predictOutputTarget, bool, error) {
	if err := rejectWindowsNamedStream(path); err != nil {
		return predictOutputTarget{}, false, err
	}
	longPath, err := windowsPredictLongPath(path)
	if err != nil {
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

func windowsPredictFinalPathByHandle(h windows.Handle) (string, error) {
	buf := make([]uint16, windowsPredictPathBufLen)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], windowsPredictPathBufLen, winPredictVolumeNameDOS|winPredictFileNameOpened)
	if err != nil {
		return "", err
	}
	if n == 0 || n >= windowsPredictPathBufLen {
		return "", windows.ERROR_INSUFFICIENT_BUFFER
	}
	return windows.UTF16ToString(buf[:n]), nil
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

func ensurePredictTrailingBackslash(path string) string {
	if path == "" || strings.HasSuffix(path, `\`) {
		return path
	}
	return path + `\`
}

func windowsPredictVolumeRootCandidates(path string) []string {
	var candidates []string
	add := func(root string) {
		root = ensurePredictTrailingBackslash(root)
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

	normalized := normalizePredictWinPathForVolume(path)
	for _, candidate := range []string{normalized, path} {
		if candidate == "" {
			continue
		}
		if p16, err := windows.UTF16PtrFromString(candidate); err == nil {
			volBuf := make([]uint16, windowsPredictPathBufLen)
			if err := windows.GetVolumePathName(p16, &volBuf[0], windowsPredictPathBufLen); err == nil {
				volRoot := windows.UTF16ToString(volBuf[:])
				add(normalizePredictWinPathForVolume(volRoot))
				add(volRoot)
			}
		}
		if vol := filepath.VolumeName(candidate); vol != "" {
			add(normalizePredictWinPathForVolume(vol))
			add(vol)
		}
	}
	return candidates
}

func queryPredictWindowsVolumeFlags(h windows.Handle, dir string) (uint32, error) {
	var fsFlags uint32
	handleErr := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &fsFlags, nil, 0)
	if handleErr == nil {
		return fsFlags, nil
	}

	targetPath, err := windowsPredictFinalPathByHandle(h)
	if err != nil {
		absDir, absErr := filepath.Abs(dir)
		if absErr != nil {
			return 0, handleErr
		}
		targetPath = absDir
	}

	lastErr := handleErr
	for _, root := range windowsPredictVolumeRootCandidates(targetPath) {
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

func ensurePredictWindowsHandleACLSupported(h windows.Handle, dir string) error {
	fsFlags, err := queryPredictWindowsVolumeFlags(h, dir)
	if err != nil {
		return fmt.Errorf("inspect output volume capabilities for %q: %w", dir, err)
	}
	if fsFlags&windows.FILE_PERSISTENT_ACLS == 0 {
		return fmt.Errorf("refusing to write output file on volume without persistent ACL support: %q", dir)
	}
	return nil
}

func ensurePredictWindowsACLSupported(resolvedFilePath string) error {
	dir := filepath.Dir(resolvedFilePath)
	longDir, err := windowsPredictLongPath(dir)
	if err != nil {
		return fmt.Errorf("resolve output parent directory %q: %w", dir, err)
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

func predictOwnerOnlyDACL() (*windows.ACL, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("resolve current Windows user SID: %w", err)
	}
	return predictOwnerOnlyDACLForSID(tokenUser.User.Sid)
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

func markPredictHandleForDelete(h windows.Handle) {
	deleteFile := byte(1)
	_ = windows.SetFileInformationByHandle(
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
	var pinner runtime.Pinner
	defer pinner.Unpin()
	sd, dacl, tokenUser, err := predictOwnerOnlySecurityDescriptor(&pinner)
	if err != nil {
		return nil, err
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
		windows.GENERIC_WRITE|windows.WRITE_DAC|windows.DELETE,
		0,
		&sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(dacl)
	runtime.KeepAlive(tokenUser)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrExist}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	if err := ensurePredictWindowsHandleACLSupported(h, filepath.Dir(longPath)); err != nil {
		markPredictHandleForDelete(h)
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
	if err := ensurePredictWindowsHandleACLSupported(h, filepath.Dir(longPath)); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func restrictPredictOutputFile(f *os.File) error {
	dacl, err := predictOwnerOnlyDACL()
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

func isPredictSymlinkPrivilegeError(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)
}
