//go:build windows

package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func isWindowsNullDevicePath(path string) bool {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, `\`) {
		return false
	}
	return strings.EqualFold(trimmed, os.DevNull) || strings.EqualFold(filepath.Base(trimmed), "NUL")
}

func tryWritePlatformNullDevice(outputPath string, data []byte) (bool, error) {
	if !isWindowsNullDevicePath(outputPath) {
		return false, nil
	}
	// os.Root on Windows rejects reserved DOS device names (NUL, COM1, ...), so
	// verify via Lstat/SameFile against os.DevNull (rejecting symlinks) and write
	// directly with O_WRONLY without creating regular files.
	linfo, lerr := os.Lstat(outputPath)
	if lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || linfo.Mode()&os.ModeCharDevice == 0 {
		return false, nil
	}
	devNullInfo, err := os.Stat(os.DevNull)
	if err != nil || devNullInfo.Mode()&os.ModeCharDevice == 0 || !os.SameFile(linfo, devNullInfo) {
		return false, nil
	}

	f, err := os.OpenFile(outputPath, os.O_WRONLY, 0)
	if err != nil {
		return true, fmt.Errorf("open validation output null device %q: %w", outputPath, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()

	finfo, err := f.Stat()
	if err != nil {
		return true, fmt.Errorf("inspect opened validation output null device %q: %w", outputPath, err)
	}
	if finfo.Mode()&os.ModeCharDevice == 0 || !os.SameFile(finfo, devNullInfo) {
		return true, fmt.Errorf("refusing to write validation output to non-regular file %q", outputPath)
	}
	if _, err := f.Write(data); err != nil {
		return true, fmt.Errorf("write validation output: %w", err)
	}
	closed = true
	if err := f.Close(); err != nil {
		return true, fmt.Errorf("write validation output: %w", err)
	}
	return true, nil
}

func isAnchoredNullDevice(os.FileInfo) bool {
	return false
}

func writeAnchoredNullDevice(anchored *cautils.AnchoredOutput, _ []byte) error {
	return fmt.Errorf("refusing to write validation output to non-regular file %q", anchored.Path())
}
