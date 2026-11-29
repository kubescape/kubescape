//go:build !windows

package core

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type ociExportTarget struct {
	info os.FileInfo
}

func captureOCIExportTarget(path string) (ociExportTarget, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ociExportTarget{}, false, nil
	}
	if err != nil {
		return ociExportTarget{}, false, fmt.Errorf("inspect OCI export path %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ociExportTarget{}, false, fmt.Errorf("refusing to write OCI archive to symlink %q", path)
	}
	if !info.Mode().IsRegular() {
		return ociExportTarget{}, false, fmt.Errorf("refusing to write OCI archive to non-regular file %q", path)
	}
	return ociExportTarget{info: info}, true, nil
}

func verifyOpenedOCIExportTarget(f *os.File, path string, expected ociExportTarget) error {
	finfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat OCI export file %q: %w", path, err)
	}
	if !finfo.Mode().IsRegular() {
		return fmt.Errorf("refusing to write OCI archive to non-regular file %q", path)
	}
	if !os.SameFile(expected.info, finfo) {
		return fmt.Errorf("refusing to write OCI archive to changed path %q", path)
	}
	return nil
}

func openNewOCIExportFile(path string) (*os.File, error) {
	// #nosec G304 -- path is the caller-supplied OCI export destination validated against symlinks and non-regular files
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, ociExportFilePerm)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(ociExportFilePerm); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("restrict OCI export file permissions: %w", err)
	}
	return f, nil
}

func openExistingOCIExportNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- path is the caller-supplied OCI export destination opened with O_NOFOLLOW
	return os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, ociExportFilePerm)
}

func restrictOCIExportFile(f *os.File) error {
	return f.Chmod(ociExportFilePerm)
}

func isSymlinkPrivilegeError(error) bool {
	return false
}
