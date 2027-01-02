//go:build !linux && !darwin

package predict

import (
	"fmt"
	"os"
	"path/filepath"
)

// Reserve a recovery name and verify hard-link support before moving anything.
// During the move the destination can be absent, so both publication and
// restoration must use Link: neither may overwrite a concurrent arrival.
func commitPSSRefresh(root *os.Root, staged, name string, prior, _ os.FileInfo) error {
	backup := staged + ".prior"
	if err := root.Link(staged, backup); err != nil {
		return fmt.Errorf("cannot reserve PSS recovery file: %w", err)
	}
	if err := root.Rename(name, backup); err != nil {
		_ = root.Remove(backup)
		return fmt.Errorf("cannot preserve PSS report %q: %w", name, err)
	}
	displaced, err := root.Lstat(backup)
	if err == nil {
		if !os.SameFile(prior, displaced) || prior.Size() != displaced.Size() || !prior.ModTime().Equal(displaced.ModTime()) {
			err = fmt.Errorf("changed path %q during PSS report publication", name)
		} else {
			err = root.Link(staged, name)
		}
	}
	recovery := filepath.Join(root.Name(), backup)
	if err != nil {
		if restoreErr := root.Link(backup, name); restoreErr != nil {
			return fmt.Errorf("cannot publish %q: %w; prior entry retained at %q: %v", name, err, recovery, restoreErr)
		}
	}
	if removeErr := root.Remove(backup); removeErr != nil {
		return fmt.Errorf("cannot remove PSS recovery file %q: %w", recovery, removeErr)
	}
	if err != nil {
		return fmt.Errorf("restored prior entry after failed PSS refresh: %w", err)
	}
	return nil
}
