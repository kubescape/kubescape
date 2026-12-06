package cautils

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// RejectSymlinkInPath returns an error when path, or any directory above it, is
// a symbolic link. Checking only the final component lets a symlinked parent
// directory send the write somewhere else. Components that do not exist yet are
// not checked, since the write creates them under a directory already checked.
//
// A directory symlink owned by root is accepted, since only root can create one.
// This keeps system layouts working, such as /var and /tmp on macOS, which are
// symlinks into /private. The final component must never be a symlink.
//
// A path with a ".." component is rejected too. filepath.Abs removes ".."
// lexically, but the kernel applies it after following a symlink, so the path
// checked here would not be the one a writer opens.
func RejectSymlinkInPath(path string) error {
	// Compare runes rather than converting them to a byte for os.IsPathSeparator:
	// truncated to a byte, U+012F would become '/'. '/' separates on every OS,
	// and filepath.Separator adds the backslash on Windows.
	isSeparator := func(r rune) bool { return r == '/' || r == filepath.Separator }
	for _, part := range strings.FieldsFunc(path, isSeparator) {
		if part == ".." {
			return fmt.Errorf("%q contains a \"..\" component", path)
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolving %q: %w", path, err)
	}
	volume := filepath.VolumeName(abs)
	current := volume + string(filepath.Separator)
	for _, part := range strings.Split(abs[len(volume):], string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspecting %q: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if current != abs && isOwnedByRoot(info) {
				continue
			}
			return fmt.Errorf("%q is a symlink", current)
		}
	}
	return nil
}
