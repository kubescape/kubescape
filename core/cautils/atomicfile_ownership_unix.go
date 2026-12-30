//go:build unix

package cautils

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

type existingOwnership struct {
	uid int
	gid int
}

func readOwnershipFromFile(_ *os.File, info fs.FileInfo, rawPath string) (*existingOwnership, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("read ownership for %q: unsupported file info", rawPath)
	}
	return &existingOwnership{uid: int(stat.Uid), gid: int(stat.Gid)}, nil
}

func applyOwnership(temp *os.File, rawPath string, ownership *existingOwnership) error {
	info, err := temp.Stat()
	if err != nil {
		return fmt.Errorf("inspect temporary output ownership for %q: %w", rawPath, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("preserve ownership on %q: unsupported file info", rawPath)
	}
	if int(stat.Uid) == ownership.uid && int(stat.Gid) == ownership.gid {
		return nil
	}
	if err := temp.Chown(ownership.uid, ownership.gid); err != nil {
		return fmt.Errorf("preserve ownership on %q: %w", rawPath, err)
	}
	return nil
}
