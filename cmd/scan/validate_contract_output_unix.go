//go:build !windows

package scan

import (
	"fmt"
	"os"
	"path/filepath"
)

func resolveValidateContractOutputBase(rawPath, vol string) (cur string, rest string, err error) {
	if filepath.IsAbs(rawPath) {
		return filepath.Clean(vol + string(filepath.Separator)), rawPath[len(vol):], nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", "", fmt.Errorf("resolve current working directory for validation output: %w", err)
	}
	canonWd, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return "", "", fmt.Errorf("resolve working directory symlinks for validation output: %w", err)
	}
	return canonWd, rawPath[len(vol):], nil
}
