//go:build !linux && !darwin && !windows

package cautils

import (
	"fmt"
	"io/fs"
	"os"
)

type existingAccessMetadata struct{}

func readAccessMetadataFromFile(_ *os.File, _ string) (*existingAccessMetadata, error) {
	return nil, nil
}

func prepareTempForModeAndMetadata(temp *os.File, rawPath string, mode fs.FileMode, _ bool, _ *existingAccessMetadata) error {
	if atomicWriteApplyAccessMetadataHook != nil {
		if err := atomicWriteApplyAccessMetadataHook(); err != nil {
			return fmt.Errorf("preserve access metadata on %q: %w", rawPath, err)
		}
	}
	if err := temp.Chmod(mode); err != nil {
		return fmt.Errorf("set permissions on temporary output for %q: %w", rawPath, err)
	}
	return nil
}
