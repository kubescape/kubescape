//go:build unix

package scan

import (
	"fmt"
	"os"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func tryWritePlatformNullDevice(string, []byte) (bool, error) {
	return false, nil
}

func isAnchoredNullDevice(info os.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeCharDevice == 0 || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	devNullInfo, err := os.Lstat(os.DevNull)
	if err != nil || devNullInfo.Mode()&os.ModeCharDevice == 0 || devNullInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return os.SameFile(info, devNullInfo)
}

func writeAnchoredNullDevice(anchored *cautils.AnchoredOutput, data []byte) error {
	f, err := anchored.OpenWriteOnly()
	if err != nil {
		return fmt.Errorf("open validation output null device %q: %w", anchored.Path(), err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()

	finfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect opened validation output null device %q: %w", anchored.Path(), err)
	}
	if !isAnchoredNullDevice(finfo) {
		return fmt.Errorf("refusing to write validation output to non-regular file %q", anchored.Path())
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write validation output: %w", err)
	}
	closed = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("write validation output: %w", err)
	}
	return nil
}
