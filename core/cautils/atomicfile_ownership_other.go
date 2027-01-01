//go:build !unix && !windows

package cautils

import (
	"io/fs"
	"os"
)

type existingOwnership struct{}

func readOwnershipFromFile(_ *os.File, _ fs.FileInfo, _ string) (*existingOwnership, error) {
	return nil, nil
}

func applyOwnership(_ *os.File, _ string, _ *existingOwnership) error {
	return nil
}
