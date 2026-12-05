//go:build windows

package scan

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func resolveValidateContractOutputBase(rawPath, vol string) (cur string, rest string, err error) {
	// Fully qualified paths (e.g. C:\..., \\server\share\..., \\?\C:\..., \??\C:\...).
	if filepath.IsAbs(rawPath) || (vol != "" && len(rawPath) > len(vol) && isOutputPathSeparator(rawPath[len(vol)])) {
		return filepath.Clean(vol + string(filepath.Separator)), rawPath[len(vol):], nil
	}

	// Drive-relative paths (e.g. C:output.yaml or D:sub\out.json) resolve against
	// that drive's own current directory while preserving the drive volume.
	if vol != "" {
		driveBase, err := windowsFullPathName(vol + ".")
		if err != nil {
			return "", "", fmt.Errorf("resolve drive working directory for validation output %q: %w", rawPath, err)
		}
		canonBase, err := filepath.EvalSymlinks(driveBase)
		if err != nil {
			return "", "", fmt.Errorf("resolve symbolic links in drive working directory %q: %w", driveBase, err)
		}
		return canonBase, rawPath[len(vol):], nil
	}

	// Current-drive-rooted paths (e.g. \output.yaml or /reports/out.json)
	// resolve against the root of the current drive, not the working directory.
	if len(rawPath) > 0 && isOutputPathSeparator(rawPath[0]) {
		rootBase, err := windowsFullPathName(string(filepath.Separator))
		if err != nil {
			return "", "", fmt.Errorf("resolve current drive root for validation output %q: %w", rawPath, err)
		}
		canonRoot, err := filepath.EvalSymlinks(rootBase)
		if err != nil {
			return "", "", fmt.Errorf("resolve symbolic links in drive root %q: %w", rootBase, err)
		}
		return canonRoot, rawPath, nil
	}

	// Plain relative paths (e.g. output.yaml or sub\out.json) resolve against
	// the process working directory.
	wd, err := os.Getwd()
	if err != nil {
		return "", "", fmt.Errorf("resolve current working directory for validation output: %w", err)
	}
	canonWd, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return "", "", fmt.Errorf("resolve working directory symlinks for validation output: %w", err)
	}
	return canonWd, rawPath, nil
}

func windowsFullPathName(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFullPathName(p, uint32(len(buf)), &buf[0], nil)
		if n == 0 {
			return "", err
		}
		if n <= uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}
