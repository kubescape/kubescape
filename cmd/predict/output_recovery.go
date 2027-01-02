package predict

import (
	"fmt"
	"os"
	"path/filepath"
)

// Reserve a recovery name and verify hard-link support before moving anything.
// During the move the destination can be absent, so both publication and
// restoration must use Link: neither may overwrite a concurrent arrival.
func commitPSSRefreshWithLinks(root *os.Root, staged, name string, prior, created os.FileInfo, rename func(string, string) error) error {
	backup := staged + ".prior"
	if err := root.Link(staged, backup); err != nil {
		return fmt.Errorf("cannot reserve PSS recovery file: %w", err)
	}
	recovery := filepath.Join(root.Name(), backup)
	if err := rename(name, backup); err != nil {
		// NFS can report an error after moving the prior report. Only
		// remove the reservation if it still links to the staged file.
		if info, statErr := root.Lstat(backup); statErr != nil || !os.SameFile(created, info) {
			return fmt.Errorf("cannot confirm rename of PSS report %q: %w; check recovery file %q", name, err, recovery)
		}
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
