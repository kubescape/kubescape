package pathcontainment

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	// ErrPathEscapesWorkspace indicates that the resolved target path lies outside the workspace root.
	ErrPathEscapesWorkspace = errors.New("path escapes workspace root")

	// ErrInvalidPath indicates an empty path or a path containing prohibited characters (e.g. NUL bytes).
	ErrInvalidPath = errors.New("invalid path")
)

// ResolveContainedPath validates and canonicalizes target relative to baseDir.
// It ensures that target resolves within baseDir, resolving symbolic links component
// by component to preserve filesystem semantics before evaluating parent ("..") segments.
// If intermediate components or the leaf do not exist on disk, it preserves the non-existent
// tail while asserting containment of the resolved path.
//
// Behavior:
//   - If baseDir is empty (""), unconstrained mode is assumed and filepath.Clean(target) is returned.
//   - If target is empty or contains NUL bytes ('\x00'), ErrInvalidPath is returned.
//   - If baseDir does not exist or is not a directory, an error is returned.
//   - If target resolves outside baseDir (including via directory traversal or symlinks),
//     ErrPathEscapesWorkspace is returned.
//
// On success with a non-empty baseDir, the canonical, absolute path to target is returned.
func ResolveContainedPath(baseDir, target string) (string, error) {
	if target == "" || strings.ContainsRune(target, 0) {
		return "", ErrInvalidPath
	}
	if strings.ContainsRune(baseDir, 0) {
		return "", ErrInvalidPath
	}

	// Unconstrained pass-through mode
	if baseDir == "" {
		return filepath.Clean(target), nil
	}

	// Canonicalize baseDir preserving symlink/.. semantics
	canonicalBase, err := resolveBaseDir(baseDir)
	if err != nil {
		return "", err
	}

	// Resolve target component by component to ensure symlinks are evaluated
	// before any parent ("..") directory traversal occurs.
	resolvedTarget, err := resolveComponentsPreservingSymlinks(canonicalBase, target)
	if err != nil {
		return "", err
	}

	// Verify containment
	rel, err := filepath.Rel(canonicalBase, resolvedTarget)
	if err != nil {
		return "", fmt.Errorf("%w: failed to calculate relative path between baseDir %q and target %q: %v", ErrPathEscapesWorkspace, canonicalBase, resolvedTarget, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: target %q resolves to %q outside baseDir %q", ErrPathEscapesWorkspace, target, resolvedTarget, canonicalBase)
	}

	return resolvedTarget, nil
}

// splitPath splits a path according to platform-specific path separator semantics.
// On Unix-like systems, only '/' is a separator (preserving backslashes in filenames).
// On Windows, both '/' and '\' are recognized as separators.
func splitPath(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == filepath.Separator
	})
}

// resolveExistingPath resolves p to a canonical, absolute filesystem path.
// It resolves symbolic links component by component so that parent traversal ("..")
// operates on the physical parent of a symlink target rather than lexically collapsing.
// All components in p must exist on disk.
func resolveExistingPath(p string) (string, error) {
	return resolveExistingPathHops(p, 0)
}

// resolveExistingPathHops is resolveExistingPath for a path reached through
// hops junctions.
func resolveExistingPathHops(p string, hops int) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) {
		return "", ErrInvalidPath
	}
	vol := filepath.VolumeName(p)
	var cur string
	var rest string

	if filepath.IsAbs(p) {
		cur = filepath.Clean(vol + string(filepath.Separator))
		rest = p[len(vol):]
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to get current working directory: %w", err)
		}
		canonWd, err := filepath.EvalSymlinks(wd)
		if err != nil {
			return "", fmt.Errorf("failed to resolve symlinks for working directory %q: %w", wd, err)
		}
		cur = canonWd
		rest = p
	}

	parts := splitPath(rest)
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}

		if seg == ".." {
			fi, statErr := os.Stat(cur)
			if statErr != nil {
				return "", fmt.Errorf("failed to stat path %q: %w", cur, statErr)
			}
			if !fi.IsDir() {
				return "", fmt.Errorf("%w: %q is not a directory", ErrInvalidPath, cur)
			}
			cur = filepath.Dir(cur)
			continue
		}

		next := filepath.Join(cur, seg)
		fi, lstatErr := os.Lstat(next)
		if lstatErr != nil {
			return "", fmt.Errorf("failed to stat path %q: %w", p, lstatErr)
		}
		resolved, err := resolveLink(next, fi, hops)
		if err != nil {
			return "", err
		}
		cur = resolved
	}

	canonicalPath, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", fmt.Errorf("failed to resolve symlinks for path %q: %w", p, err)
	}
	if _, err := os.Stat(canonicalPath); err != nil {
		return "", fmt.Errorf("failed to stat path %q: %w", p, err)
	}

	return canonicalPath, nil
}

// ResolveBaseDir resolves baseDir to a canonical, absolute directory path.
// It resolves symbolic links component by component so that parent traversal ("..")
// operates on the physical parent of a symlink target rather than lexically collapsing.
// All components in baseDir must exist and the final resolved path must be a directory.
func ResolveBaseDir(baseDir string) (string, error) {
	return resolveBaseDir(baseDir)
}

// resolveBaseDir resolves baseDir to a canonical, absolute directory path.
// It resolves symbolic links component by component so that parent traversal ("..")
// operates on the physical parent of a symlink target rather than lexically collapsing.
// All components in baseDir must exist and the final resolved path must be a directory.
func resolveBaseDir(baseDir string) (string, error) {
	canonicalBase, err := resolveExistingPath(baseDir)
	if err != nil {
		return "", err
	}
	baseInfo, err := os.Stat(canonicalBase)
	if err != nil {
		return "", fmt.Errorf("failed to stat baseDir %q: %w", baseDir, err)
	}
	if !baseInfo.IsDir() {
		return "", fmt.Errorf("baseDir %q is not a directory", baseDir)
	}

	return canonicalBase, nil
}

// resolveComponentsPreservingSymlinks walks target component by component.
// Symlinks are evaluated immediately as they are encountered, so that ".." operates
// on the actual filesystem parent of the resolved directory rather than being
// lexically collapsed.
func resolveComponentsPreservingSymlinks(canonicalBase, target string) (string, error) {
	vol := filepath.VolumeName(target)
	var cur string
	var rest string

	if filepath.IsAbs(target) {
		cur = filepath.Clean(vol + string(filepath.Separator))
		rest = target[len(vol):]
	} else {
		cur = canonicalBase
		rest = target
	}

	parts := splitPath(rest)

	var missingTail []string

	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}

		if seg == ".." {
			if len(missingTail) > 0 {
				missingTail = missingTail[:len(missingTail)-1]
			} else {
				fi, statErr := os.Stat(cur)
				if statErr != nil {
					return "", fmt.Errorf("failed to stat path %q: %w", cur, statErr)
				}
				if !fi.IsDir() {
					return "", fmt.Errorf("%w: %q is not a directory", ErrInvalidPath, cur)
				}
				cur = filepath.Dir(cur)
			}
			continue
		}

		if len(missingTail) > 0 {
			missingTail = append(missingTail, seg)
			continue
		}

		next := filepath.Join(cur, seg)
		fi, lstatErr := os.Lstat(next)
		if lstatErr == nil {
			resolved, err := resolveLink(next, fi, 0)
			if err != nil {
				return "", err
			}
			cur = resolved
		} else if errors.Is(lstatErr, fs.ErrNotExist) || os.IsNotExist(lstatErr) {
			missingTail = append(missingTail, seg)
		} else {
			return "", fmt.Errorf("failed to stat path %q: %w", next, lstatErr)
		}
	}

	cur = canonicalSpelling(cur)
	if len(missingTail) > 0 {
		all := append([]string{cur}, missingTail...)
		return filepath.Join(all...), nil
	}
	return cur, nil
}

// maxJunctionHops bounds the junctions followed to resolve one path, so that
// junctions pointing at each other cannot loop forever.
const maxJunctionHops = 255

// resolveLink returns the path the existing entry next leads to. A symlink is
// resolved with filepath.EvalSymlinks. Since Go 1.23 a Windows directory
// junction reports os.ModeIrregular rather than os.ModeSymlink, and
// filepath.EvalSymlinks does not follow it, so its target is read with
// os.Readlink and resolved in turn. Any other entry is returned as it is.
func resolveLink(next string, fi os.FileInfo, hops int) (string, error) {
	if fi.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(next)
		if err != nil {
			return "", fmt.Errorf("failed to resolve symlink %q: %w", next, err)
		}
		return resolved, nil
	}
	if runtime.GOOS != "windows" || fi.Mode()&os.ModeIrregular == 0 {
		return next, nil
	}
	target, err := os.Readlink(next)
	if err != nil {
		// Not a junction: other reparse points, such as cloud file
		// placeholders, also report os.ModeIrregular and are used as they are.
		return next, nil
	}
	if hops >= maxJunctionHops {
		return "", fmt.Errorf("failed to resolve junction %q: too many junctions", next)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(next), target)
	}
	resolved, err := resolveExistingPathHops(target, hops+1)
	if err != nil {
		if hops > 0 {
			// Name only the first junction, not every one in a chain.
			return "", err
		}
		return "", fmt.Errorf("failed to resolve junction %q: %w", next, err)
	}
	return resolved, nil
}

// canonicalSpelling returns the existing path p spelled the way
// filepath.EvalSymlinks spells it, which is how the base directory is spelled.
// The links in p are already resolved, but on Windows a name in it may still be
// a short (8.3) name, such as RUNNER~1, or differ in case, and a path compared
// with the base in that form looks like it is outside it. p is returned as it is
// when it cannot be resolved.
func canonicalSpelling(p string) string {
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return p
	}
	return resolved
}

// IsPathContained reports whether target resolves to a path inside base,
// preventing an untrusted path from escaping the base directory.
// Both base and target are canonicalized by resolving symlinks and normalizing
// operands consistently (relative paths are resolved against the working directory).
// Returns false if resolution fails (e.g. nonexistent file, dangling symlink,
// permission error) or if target escapes base.
func IsPathContained(base, target string) bool {
	resolvedBase, err := resolveBaseDir(base)
	if err != nil {
		return false
	}
	resolvedTarget, err := resolveExistingPath(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(resolvedBase, resolvedTarget)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
