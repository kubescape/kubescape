//go:build !windows

package core

import (
	"fmt"
	"os"
	"syscall"
)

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
