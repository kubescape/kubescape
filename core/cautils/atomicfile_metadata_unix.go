//go:build linux || darwin

package cautils

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func existingFileGroup(f *os.File) (int, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("unsupported file info")
	}
	return int(stat.Gid), nil
}

var chownTempFile = func(f *os.File, gid int) error {
	return f.Chown(-1, gid)
}

func preserveTempGroup(temp *os.File, gid int) error {
	info, err := temp.Stat()
	if err != nil {
		return fmt.Errorf("inspect temporary output ownership: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("inspect temporary output ownership: unsupported file info")
	}
	if int(stat.Gid) == gid {
		return nil
	}
	if err := chownTempFile(temp, gid); err != nil {
		return fmt.Errorf("set group ownership to %d: %w", gid, err)
	}
	return nil
}
