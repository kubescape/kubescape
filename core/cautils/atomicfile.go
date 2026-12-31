package cautils

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const atomicOutputDirPerm fs.FileMode = 0o750

// ErrAnchoredOutputUnsupported is returned on platforms where the OS does not
// provide handle-anchored directory operations that survive parent directory
// renames or swaps.
var ErrAnchoredOutputUnsupported = errors.New("anchored directory output operations are not supported on this platform")

// ErrOutputPublishedCleanupFailed wraps an error removing the temporary staging
// name after the destination file has already been published by an anchored
// commit.
var ErrOutputPublishedCleanupFailed = errors.New("output published but temporary file cleanup failed")

// AnchoredOutputSupported reports whether the current platform supports
// handle-anchored directory validation and atomic file replacement.
func AnchoredOutputSupported() bool {
	return anchoredOutputSupported
}

func checkAnchoredOutputSupport(supported bool, path string) error {
	if !supported {
		return fmt.Errorf("open anchored output %q on %s: %w", path, runtime.GOOS, ErrAnchoredOutputUnsupported)
	}
	return nil
}

// AnchoredOutput holds an open OS directory handle anchored to the parent
// directory of a target output file. All inspection, temporary-file creation,
// cleanup, and atomic replacement operations resolve the file's base name
// directly against that handle without re-resolving parent path components.
//
// Intentional symlinks in the parent directory path (including symlink/..
// traversals) are resolved by the OS when opening the handle; subsequent swaps
// of any parent directory component cannot redirect validation or writes to a
// different directory.
type AnchoredOutput struct {
	root      *os.Root
	rawPath   string
	parentRaw string
	baseName  string
}

// OpenAnchoredOutput prepares the parent directory of path (creating missing
// subdirectories anchored beneath the deepest existing ancestor) and returns an
// AnchoredOutput bound to a single OS directory handle for the parent directory.
//
// Parent path components are passed without lexical filepath.Clean collapsing
// so symlink/.. traversals preserve normal filesystem resolution. Callers must
// close the returned AnchoredOutput when finished.
func OpenAnchoredOutput(path string) (*AnchoredOutput, error) {
	if err := checkAnchoredOutputSupport(anchoredOutputSupported, path); err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("output path cannot be empty")
	}
	if isPathSeparatorByte(path[len(path)-1]) {
		return nil, fmt.Errorf("output path %q is a directory", path)
	}

	parentRaw, baseName, ok := splitPathWithoutClean(path)
	if !ok || baseName == "" || baseName == "." || baseName == ".." {
		return nil, fmt.Errorf("output path %q is a directory", path)
	}

	root, err := openAnchoredParent(parentRaw)
	if err != nil {
		return nil, fmt.Errorf("create output directory for %q: %w", path, err)
	}

	return &AnchoredOutput{
		root:      root,
		rawPath:   path,
		parentRaw: parentRaw,
		baseName:  baseName,
	}, nil
}

// Close releases the underlying directory handle.
func (o *AnchoredOutput) Close() error {
	if o == nil || o.root == nil {
		return nil
	}
	return o.root.Close()
}

// Path returns the output path passed to OpenAnchoredOutput.
func (o *AnchoredOutput) Path() string {
	return o.rawPath
}

// Parent returns the un-cleaned parent directory path used to open the handle.
func (o *AnchoredOutput) Parent() string {
	return o.parentRaw
}

// BaseName returns the target file's base name within the anchored directory.
func (o *AnchoredOutput) BaseName() string {
	return o.baseName
}

// Lstat inspects the target entry inside the anchored directory without
// following a symbolic link at the final path component.
func (o *AnchoredOutput) Lstat() (fs.FileInfo, error) {
	return o.root.Lstat(o.baseName)
}

// StatTarget inspects a relative path within the anchored directory, following
// in-directory symbolic links while failing if the target escapes the root.
func (o *AnchoredOutput) StatTarget(name string) (fs.FileInfo, error) {
	return o.root.Stat(name)
}

// Readlink returns the target of a symbolic link at the destination entry
// inside the anchored directory.
func (o *AnchoredOutput) Readlink() (string, error) {
	return o.root.Readlink(o.baseName)
}

// OpenWriteOnly opens the existing target entry inside the anchored directory
// with O_WRONLY (and O_NOFOLLOW|O_NONBLOCK on Unix) without creating,
// truncating, or blocking on special files.
func (o *AnchoredOutput) OpenWriteOnly() (*os.File, error) {
	return openAnchoredWriteOnlyNonBlock(o.root, o.baseName)
}

// WriteAtomically replaces the anchored destination with data without exposing
// a partially written file. Every stat, temporary-file creation, cleanup, and
// rename runs relative to the opened directory handle without re-resolving
// parent path components.
//
// Existing content remains untouched until all bytes have been written,
// flushed, and closed successfully. A failure before the rename removes the
// temporary file and leaves the prior destination in place. Replacing a
// regular file preserves its owner and group, permission bits and applicable
// access metadata (such as POSIX ACLs on Linux, extended ACLs on macOS, or NTFS
// DACLs on Windows), or fails explicitly without replacing the destination if
// that metadata cannot be read or preserved; perm is used for a new path or
// when the destination is a symlink that will itself be replaced.
func (o *AnchoredOutput) WriteAtomically(data []byte, perm fs.FileMode) error {
	return o.writeAtomically(data, perm, true)
}

// WriteAtomicallyIfNotExists publishes data to the anchored destination only
// when no entry exists at that name at commit time. Unlike WriteAtomically, it
// commits using an anchored no-replace operation and returns an error wrapping
// os.ErrExist if an entry exists or appears before commit, leaving any existing
// destination untouched.
func (o *AnchoredOutput) WriteAtomicallyIfNotExists(data []byte, perm fs.FileMode) error {
	return o.writeAtomically(data, perm, false)
}

func (o *AnchoredOutput) writeAtomically(data []byte, perm fs.FileMode, replaceExisting bool) (err error) {
	mode := perm
	var accessMeta *existingAccessMetadata
	var ownership *existingOwnership
	var existingRegular bool
	if replaceExisting {
		if info, statErr := o.root.Lstat(o.baseName); statErr == nil {
			if info.Mode().IsRegular() {
				var openedMode fs.FileMode
				accessMeta, ownership, openedMode, existingRegular, err = o.readExistingAccessMetadata(info)
				if err != nil {
					return err
				}
				if existingRegular {
					mode = openedMode
				} else {
					mode = info.Mode().Perm()
				}
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect existing output %q: %w", o.rawPath, statErr)
		}
	} else {
		if _, statErr := o.root.Lstat(o.baseName); statErr == nil {
			return fmt.Errorf("create output %q: %w", o.rawPath, os.ErrExist)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect existing output %q: %w", o.rawPath, statErr)
		}
	}

	temp, tempName, err := createTempInRoot(o.root, ".kubescape-output-", ".tmp")
	if err != nil {
		return fmt.Errorf("create temporary output for %q: %w", o.rawPath, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = temp.Close()
			_ = o.root.Remove(tempName)
		}
	}()

	if _, err := temp.Write(data); err != nil {
		return fmt.Errorf("write temporary output for %q: %w", o.rawPath, err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("flush temporary output for %q: %w", o.rawPath, err)
	}
	if existingRegular && ownership != nil {
		if atomicWriteApplyOwnershipHook != nil {
			if err := atomicWriteApplyOwnershipHook(); err != nil {
				return fmt.Errorf("preserve ownership on %q: %w", o.rawPath, err)
			}
		}
		if err := applyOwnership(temp, o.rawPath, ownership); err != nil {
			return err
		}
	}
	if err := prepareTempForModeAndMetadata(temp, o.rawPath, mode, existingRegular, accessMeta); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary output for %q: %w", o.rawPath, err)
	}
	if atomicWriteBeforeCommitHook != nil {
		atomicWriteBeforeCommitHook()
	}
	if replaceExisting {
		if err := o.root.Rename(tempName, o.baseName); err != nil {
			return fmt.Errorf("replace output %q: %w", o.rawPath, err)
		}
		committed = true
		return nil
	}

	published, commitErr := commitNewFileInRoot(o.root, tempName, o.baseName)
	if published {
		committed = true
	}
	if commitErr != nil {
		if published {
			return fmt.Errorf("create output %q (%w): %w", o.rawPath, ErrOutputPublishedCleanupFailed, commitErr)
		}
		return fmt.Errorf("create output %q: %w", o.rawPath, commitErr)
	}
	committed = true
	return nil
}

func (o *AnchoredOutput) readExistingAccessMetadata(lstatInfo fs.FileInfo) (*existingAccessMetadata, *existingOwnership, fs.FileMode, bool, error) {
	if atomicWriteBeforeMetadataOpenHook != nil {
		atomicWriteBeforeMetadataOpenHook()
	}
	f, openErr := openAnchoredReadOnlyNonBlock(o.root, o.baseName)
	readable := openErr == nil
	if openErr != nil && errors.Is(openErr, os.ErrPermission) {
		f, openErr = openAnchoredWriteOnlyNonBlock(o.root, o.baseName)
	}
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, nil, 0, false, nil
		}
		return nil, nil, 0, false, fmt.Errorf("inspect access metadata for %q: %w", o.rawPath, openErr)
	}
	defer func() {
		_ = f.Close()
	}()

	openedInfo, statErr := f.Stat()
	if statErr != nil {
		return nil, nil, 0, false, fmt.Errorf("inspect access metadata for %q: %w", o.rawPath, statErr)
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, nil, 0, false, fmt.Errorf("refusing to inspect non-regular destination %q", o.rawPath)
	}
	if readable {
		// Replacing a regular file used to require write permission on it.
		// Check that permission without truncating the file so an atomic
		// rename cannot bypass a read-only destination.
		writeFile, writeErr := openAnchoredWriteOnlyNonBlock(o.root, o.baseName)
		if writeErr != nil {
			return nil, nil, 0, false, fmt.Errorf("inspect access metadata for %q: %w", o.rawPath, writeErr)
		}
		if closeErr := writeFile.Close(); closeErr != nil {
			return nil, nil, 0, false, fmt.Errorf("inspect access metadata for %q: %w", o.rawPath, closeErr)
		}
	}
	if !os.SameFile(lstatInfo, openedInfo) {
		if latest, lerr := o.root.Lstat(o.baseName); lerr == nil && !latest.Mode().IsRegular() {
			return nil, nil, 0, false, nil
		}
	}

	meta, metaErr := readAccessMetadataFromFile(f, o.rawPath)
	if metaErr != nil {
		return nil, nil, 0, false, metaErr
	}
	ownership, ownershipErr := readOwnershipFromFile(f, openedInfo, o.rawPath)
	if ownershipErr != nil {
		return nil, nil, 0, false, ownershipErr
	}
	return meta, ownership, openedInfo.Mode().Perm(), true, nil
}

// Test-only hooks invoked inside WriteFileAtomically / writeAtomically to
// simulate deterministic concurrent filesystem races and metadata preservation failures.
var (
	atomicWriteAfterOpenHook           func()
	atomicWriteBeforeMetadataOpenHook  func()
	atomicWriteBeforeCommitHook        func()
	atomicWriteApplyOwnershipHook      func() error
	atomicWriteApplyAccessMetadataHook func() error
	atomicCommitAfterLinkHook          func()
)

func linkAndRemoveTempInRoot(root *os.Root, tempName, targetName string) (published bool, err error) {
	if err := root.Link(tempName, targetName); err != nil {
		return false, err
	}
	if atomicCommitAfterLinkHook != nil {
		atomicCommitAfterLinkHook()
	}
	if err := root.Remove(tempName); err != nil {
		return true, err
	}
	return true, nil
}

// WriteFileAtomically replaces path with data without exposing a partially
// written file. The parent directory is opened once as an anchored handle so
// subsequent swaps of parent directory components cannot redirect temporary
// file creation or the final atomic rename.
//
// Intentional symlinks in the parent directory path (including symlink/..
// traversals) are resolved when opening the directory handle. Existing content
// remains untouched until all bytes have been written, flushed, and closed
// successfully. Replacing a regular file preserves its owner and group and
// permission bits; perm is used for a new path or when the destination is a
// symlink that will itself be replaced.
func WriteFileAtomically(path string, data []byte, perm fs.FileMode) (err error) {
	out, err := OpenAnchoredOutput(path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if atomicWriteAfterOpenHook != nil {
		atomicWriteAfterOpenHook()
	}
	return out.WriteAtomically(data, perm)
}

func isPathSeparatorByte(b byte) bool {
	return b == '/' || b == os.PathSeparator
}

func lastSeparatorIndex(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if isPathSeparatorByte(s[i]) {
			return i
		}
	}
	return -1
}

// splitPathWithoutClean splits p into its un-cleaned parent path and final
// component without collapsing ".." across potential symlink components.
func splitPathWithoutClean(p string) (parent, base string, ok bool) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	if rest == "" {
		return "", "", false
	}
	// Trim redundant trailing separators when splitting an ancestor directory
	// (OpenAnchoredOutput already rejects trailing separators on file targets),
	// preserving a lone root separator like "/" or "C:\".
	trimmedRest := rest
	for len(trimmedRest) > 1 && isPathSeparatorByte(trimmedRest[len(trimmedRest)-1]) {
		trimmedRest = trimmedRest[:len(trimmedRest)-1]
	}
	if len(trimmedRest) == 1 && isPathSeparatorByte(trimmedRest[0]) {
		return "", "", false
	}

	idx := lastSeparatorIndex(trimmedRest)
	if idx < 0 {
		if trimmedRest == "." || trimmedRest == ".." {
			return "", "", false
		}
		if vol != "" {
			return vol + ".", trimmedRest, true
		}
		return ".", trimmedRest, true
	}

	base = trimmedRest[idx+1:]
	prefix := trimmedRest[:idx]
	for len(prefix) > 0 && isPathSeparatorByte(prefix[len(prefix)-1]) {
		prefix = prefix[:len(prefix)-1]
	}
	if prefix == "" {
		// Root-relative path such as "/file" or "//host/share/file" or "C:\file".
		parent = vol + string(trimmedRest[0])
		if vol == "" && trimmedRest[0] == '/' {
			parent = "/"
		}
		return parent, base, true
	}
	return vol + prefix, base, true
}

func openAnchoredParent(parentRaw string) (*os.Root, error) {
	// Fast path: parent already exists. os.OpenRoot passes parentRaw directly to
	// the OS without lexical filepath.Clean so symlink/.. traversals resolve via
	// the filesystem and the handle is anchored to the target directory.
	root, err := os.OpenRoot(parentRaw)
	if err == nil {
		return root, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// Walk upward without lexically collapsing ".." to find the deepest existing
	// ancestor, collecting missing concrete subdirectories to create beneath it.
	var missing []string
	cur := parentRaw
	for {
		// Refuse to walk past a dangling symlink as though it were a missing
		// directory that could be created underneath its parent.
		if linfo, lerr := os.Lstat(cur); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return nil, err
		}
		next, base, ok := splitPathWithoutClean(cur)
		if !ok || base == ".." {
			return nil, err
		}
		if base != "." {
			missing = append(missing, base)
		}
		cur = next

		ancestor, aerr := os.OpenRoot(cur)
		if aerr == nil {
			if len(missing) == 0 {
				return ancestor, nil
			}
			defer func() {
				_ = ancestor.Close()
			}()
			slices.Reverse(missing)
			rel := filepath.Join(missing...)
			if mkErr := ancestor.MkdirAll(rel, atomicOutputDirPerm); mkErr != nil {
				return nil, mkErr
			}
			created, openErr := ancestor.OpenRoot(rel)
			if openErr != nil {
				return nil, openErr
			}
			return created, nil
		}
		if !errors.Is(aerr, os.ErrNotExist) {
			return nil, aerr
		}
	}
}

func createTempInRoot(root *os.Root, prefix, suffix string) (*os.File, string, error) {
	var rnd [8]byte
	for range 10000 {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(rnd[:]) + suffix
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("exhausted temporary file names in %q", root.Name())
}
