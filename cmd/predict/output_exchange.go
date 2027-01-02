//go:build linux || darwin

package predict

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// Exchange keeps the entry displaced by publication available for inspection.
// A plain rename would discard a file installed just after the last Lstat.
func commitPSSRefresh(root *os.Root, staged, name string, prior, created os.FileInfo) error {
	return commitPSSRefreshWithExchange(root, staged, name, prior, created, exchangePSSFiles)
}

func commitPSSRefreshWithExchange(root *os.Root, staged, name string, prior, created os.FileInfo, exchange func(int, string, string) error) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	fd := int(dir.Fd())
	if err := exchange(fd, staged, name); err != nil {
		// Linux also returns EINVAL when the filesystem lacks RENAME_EXCHANGE.
		// Only fall back before publication, never during restoration.
		if err == unix.ENOSYS || err == unix.ENOTSUP || err == unix.EOPNOTSUPP || (runtime.GOOS == "linux" && err == unix.EINVAL) {
			return commitPSSRefreshWithLinks(root, staged, name, prior, created, root.Rename)
		}
		return fmt.Errorf("cannot exchange PSS report %q: %w", name, err)
	}
	displaced, err := root.Lstat(staged)
	recovery := filepath.Join(root.Name(), staged)
	if err != nil {
		return fmt.Errorf("cannot verify displaced report at %q: %w", recovery, err)
	}
	if os.SameFile(prior, displaced) && prior.Size() == displaced.Size() && prior.ModTime().Equal(displaced.ModTime()) {
		if err := root.Remove(staged); err != nil {
			return fmt.Errorf("report published but cannot remove prior report at %q: %w", recovery, err)
		}
		return nil
	}
	// Restore only while our report still occupies the destination. If another
	// writer intervenes, leave its file for recovery instead of deleting it.
	current, err := root.Lstat(name)
	if err == nil && os.SameFile(created, current) {
		if err := exchange(fd, staged, name); err != nil {
			return fmt.Errorf("cannot restore changed path %q from %q: %w", name, recovery, err)
		}
		if back, err := root.Lstat(staged); err == nil && os.SameFile(created, back) {
			return fmt.Errorf("restored changed path %q during PSS report publication", name)
		}
	}
	return fmt.Errorf("concurrent change to %q during PSS report publication; check recovery file %q", name, recovery)
}
