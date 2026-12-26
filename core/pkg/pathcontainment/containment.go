package pathcontainment

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

	// Both steps share one limit on the links they follow.
	walk := newLinkWalk()

	// Canonicalize baseDir preserving symlink/.. semantics
	canonicalBase, err := resolveBaseDir(baseDir, walk)
	if err != nil {
		return "", err
	}

	// Resolve target component by component to ensure symlinks are evaluated
	// before any parent ("..") directory traversal occurs.
	resolvedTarget, err := resolveComponentsPreservingSymlinks(canonicalBase, target, walk)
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
// walk is shared by every step of one resolution.
func resolveExistingPath(p string, walk *linkWalk) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) {
		return "", ErrInvalidPath
	}
	vol := filepath.VolumeName(p)
	var cur string
	var rest string

	if filepath.IsAbs(p) {
		cur = filepath.Clean(vol + string(filepath.Separator))
		rest = p[len(vol):]
	} else if vol == "" && os.IsPathSeparator(p[0]) {
		// Rooted on the current working directory's volume, such as \dir on Windows.
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to get current working directory: %w", err)
		}
		cur = filepath.Clean(filepath.VolumeName(wd) + string(filepath.Separator))
		rest = p
	} else if vol != "" {
		// Drive-relative path such as C:sub on Windows; resolve against that drive's working directory.
		driveWd, err := filepath.Abs(vol + ".")
		if err != nil {
			return "", fmt.Errorf("failed to resolve drive-relative path %q: %w", p, err)
		}
		var canonWd string
		if walkLinkTargets {
			canonWd, err = resolveExistingPath(driveWd, walk)
		} else {
			canonWd, err = filepath.EvalSymlinks(driveWd)
		}
		if err != nil {
			return "", fmt.Errorf("failed to resolve symlinks for working directory %q: %w", driveWd, err)
		}
		cur = canonWd
		rest = p[len(vol):]
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to get current working directory: %w", err)
		}
		var canonWd string
		if walkLinkTargets {
			// The working directory may be, or lie under, a junction, which
			// filepath.EvalSymlinks leaves unresolved, so walk it like any
			// other path.
			canonWd, err = resolveExistingPath(wd, walk)
		} else {
			canonWd, err = filepath.EvalSymlinks(wd)
		}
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
		resolved, err := resolveLink(next, fi, walk)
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
	return resolveBaseDir(baseDir, newLinkWalk())
}

// resolveBaseDir resolves baseDir to a canonical, absolute directory path.
// It resolves symbolic links component by component so that parent traversal ("..")
// operates on the physical parent of a symlink target rather than lexically collapsing.
// All components in baseDir must exist and the final resolved path must be a directory.
func resolveBaseDir(baseDir string, walk *linkWalk) (string, error) {
	canonicalBase, err := resolveExistingPath(baseDir, walk)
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
func resolveComponentsPreservingSymlinks(canonicalBase, target string, walk *linkWalk) (string, error) {
	vol := filepath.VolumeName(target)
	var cur string
	var rest string

	if filepath.IsAbs(target) {
		cur = filepath.Clean(vol + string(filepath.Separator))
		rest = target[len(vol):]
	} else if vol == "" && len(target) > 0 && os.IsPathSeparator(target[0]) {
		// Rooted on the current working directory's volume, such as \dir on Windows.
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to get current working directory: %w", err)
		}
		cur = filepath.Clean(filepath.VolumeName(wd) + string(filepath.Separator))
		rest = target
	} else if vol != "" {
		// Drive-relative path such as C:sub on Windows; resolve against that drive's working directory.
		driveWd, err := filepath.Abs(vol + ".")
		if err != nil {
			return "", fmt.Errorf("failed to resolve drive-relative path %q: %w", target, err)
		}
		resolvedDriveWd, resolveErr := resolveExistingPath(driveWd, walk)
		if resolveErr == nil {
			cur = resolvedDriveWd
		} else if (errors.Is(resolveErr, fs.ErrNotExist) || os.IsNotExist(resolveErr)) &&
			!strings.EqualFold(filepath.VolumeName(driveWd), filepath.VolumeName(canonicalBase)) {
			// Reject a nonexistent foreign drive before walking parent segments
			// such as Z:..\secret.txt, which would otherwise fail with a stat error.
			return "", fmt.Errorf("path %q escapes workspace root %q: %w", target, canonicalBase, ErrPathEscapesWorkspace)
		} else {
			return "", resolveErr
		}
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
			resolved, err := resolveLink(next, fi, walk)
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

// maxLinks bounds the links followed to resolve one path, as
// filepath.EvalSymlinks does. Every link read counts, so neither links that
// point at each other nor targets that name the same link many times can make
// resolution loop or grow without bound.
const maxLinks = 255

// linkWalk is the state shared by every step of one resolution.
type linkWalk struct {
	remaining int // links that may still be followed
	depth     int // links being resolved inside one another
}

func newLinkWalk() *linkWalk {
	return &linkWalk{remaining: maxLinks}
}

// readlink is os.Readlink, replaceable in tests.
var readlink = os.Readlink

// reparseTagNameSurrogate is set in the tag of a Windows reparse point that
// stands for another named entry, such as a junction or a symlink, rather than
// holding its own data, such as a cloud file placeholder.
const reparseTagNameSurrogate = 0x20000000

// resolveLink returns the path the existing entry next leads to, or next
// itself when it is not a link.
//
// Outside Windows a symlink is resolved with filepath.EvalSymlinks. On Windows
// that is not enough: since Go 1.23 a directory junction reports
// os.ModeIrregular rather than os.ModeSymlink, and filepath.EvalSymlinks
// follows neither a junction nor a symlink whose destination passes through
// one. There the target of a symlink or junction is read and walked like any
// other path, so a chain mixing both resolves to a real location, under the
// same limit.
func resolveLink(next string, fi os.FileInfo, walk *linkWalk) (string, error) {
	kind := "symlink"
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		if !walkLinkTargets {
			resolved, err := filepath.EvalSymlinks(next)
			if err != nil {
				return "", fmt.Errorf("failed to resolve symlink %q: %w", next, err)
			}
			return resolved, nil
		}
	case walkLinkTargets && fi.Mode()&os.ModeIrregular != 0:
		tag, err := reparseTag(next)
		if err != nil {
			return "", fmt.Errorf("failed to inspect reparse point %q: %w", next, err)
		}
		if tag&reparseTagNameSurrogate == 0 {
			// The entry holds its own data and is used as it is.
			return next, nil
		}
		kind = "junction"
	default:
		return next, nil
	}

	if walk.remaining == 0 {
		return "", fmt.Errorf("failed to resolve %s %q: too many links", kind, next)
	}
	walk.remaining--
	target, err := readlink(next)
	if err != nil {
		return "", fmt.Errorf("failed to resolve %s %q: %w", kind, next, err)
	}
	walk.depth++
	resolved, err := resolveExistingPath(linkTargetPath(next, target), walk)
	walk.depth--
	if err != nil {
		if walk.depth > 0 {
			// Name only the first link, not every one in a chain.
			return "", err
		}
		return "", fmt.Errorf("failed to resolve %s %q: %w", kind, next, err)
	}
	return resolved, nil
}

// linkTargetPath returns the target read from the link at next as a path to
// walk. A relative target is not cleaned, so that ".." in it is walked after
// the links before it are resolved, as filepath.EvalSymlinks does.
func linkTargetPath(next, target string) string {
	switch {
	case filepath.IsAbs(target):
		return target
	case filepath.VolumeName(target) != "":
		// Drive-relative target such as C:dir on Windows; resolveExistingPath
		// resolves it against that drive's working directory.
		return target
	case target != "" && os.IsPathSeparator(target[0]):
		// Rooted on the link's own volume, such as \dir on Windows.
		return filepath.VolumeName(next) + target
	default:
		return filepath.Dir(next) + string(filepath.Separator) + target
	}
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
	walk := newLinkWalk()
	resolvedBase, err := resolveBaseDir(base, walk)
	if err != nil {
		return false
	}
	resolvedTarget, err := resolveExistingPath(target, walk)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(resolvedBase, resolvedTarget)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
