package predict

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
)

// A nil snapshot means the destination was absent. Creation must stay exclusive.
type pssOutputSnapshot struct {
	info   os.FileInfo
	target predictOutputTarget
}

// validatePSSOutput protects every local manifest, not just workloads retained
// after namespace/kind filtering. The parser has finished reading by the time
// the writer replaces its destination, so an alias otherwise destroys input
// without making the prediction fail.
func validatePSSOutput(output string, paths []string, stdin io.Reader) (*pssOutputSnapshot, error) {
	output = strings.TrimSpace(output)
	if output == "" {
		return nil, nil
	}
	destination, err := statPSSOutputDestination(output)
	if isNotExistError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot inspect PSS output %q: %w", output, err)
	}
	if err := checkPSSInputs(output, destination, paths, stdin); err != nil {
		return nil, err
	}
	resolved, err := resolvePSSOutputPath(output, false)
	if err != nil {
		return nil, err
	}
	target, exists, err := capturePredictOutputTarget(resolved)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("refusing to write output to changed path %q", output)
	}
	return &pssOutputSnapshot{info: destination, target: target}, nil
}

func checkPSSInputs(output string, destination os.FileInfo, paths []string, stdin io.Reader) error {
	check := func(source string, info os.FileInfo) error {
		if os.SameFile(destination, info) {
			return fmt.Errorf("PSS output %q would overwrite input manifest %q; choose a different output file", output, source)
		}
		return nil
	}
	for _, path := range paths {
		if path == "-" {
			input := stdin
			if input == nil {
				input = os.Stdin
			}
			if file, ok := input.(*os.File); ok {
				info, err := file.Stat()
				if err != nil {
					return fmt.Errorf("cannot inspect PSS stdin: %w", err)
				}
				if err := check("stdin", info); err != nil {
					return err
				}
			}
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("cannot inspect PSS input %q: %w", path, err)
		}
		if !info.IsDir() {
			if err := check(path, info); err != nil {
				return err
			}
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return fmt.Errorf("cannot inspect PSS input directory %q: %w", path, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			switch strings.ToLower(filepath.Ext(entry.Name())) {
			case ".yaml", ".yml", ".json":
			default:
				continue
			}
			source := filepath.Join(path, entry.Name())
			info, err := os.Stat(source)
			if err != nil {
				return fmt.Errorf("cannot inspect PSS input %q: %w", source, err)
			}
			if err := check(source, info); err != nil && !pss.IsJSONReportFile(source) {
				return err
			}
		}
	}
	return nil
}

// statPSSOutputDestination inspects the destination that writeOutput will
// actually open after creating missing parent directories. When output does not
// exist yet because an intermediate component is absent and followed by "..",
// direct os.Stat fails with ENOENT even though MkdirAll + open will resolve the
// traversal onto an existing file (such as an input manifest).
func statPSSOutputDestination(output string) (os.FileInfo, error) {
	info, err := statPredictOutput(output)
	if !isNotExistError(err) {
		return info, err
	}
	resolved, err := resolveEffectivePSSOutputPath(output)
	if err != nil {
		return nil, err
	}
	return os.Stat(resolved)
}

func resolveEffectivePSSOutputPath(output string) (string, error) {
	return resolvePSSOutputPath(output, true)
}

// rejectPredictOutputSymlinksBeforeCreate rejects a symlink at the final output
// path, even when a missing parent hides it until writeOutput creates
// directories, before any directory is created.
func rejectPredictOutputSymlinksBeforeCreate(output string) error {
	_, err := resolvePSSOutputPath(output, false)
	return err
}

const (
	maxPSSSymlinkDepth      = 64
	maxPSSSymlinkExpansions = 64
)

var errPSSSymlinkLimit = errors.New("pss output symlink resolution limit exceeded")

func resolvePSSOutputPath(output string, followFinalSymlink bool) (string, error) {
	expansions := 0
	return resolvePSSOutputPathInternal(output, followFinalSymlink, make(map[string]struct{}), &expansions, 0)
}

func resolvePSSOutputPathInternal(output string, followFinalSymlink bool, futureDirs map[string]struct{}, expansions *int, depth int) (string, error) {
	if depth > maxPSSSymlinkDepth {
		return "", fmt.Errorf("%w: too many levels of symbolic links while resolving %q", errPSSSymlinkLimit, output)
	}
	real, rest, err := resolvePSSBaseAnchor(output)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(real); err == nil {
		real = resolved
	} else if !isNotExistError(err) {
		return "", err
	}

	segments := strings.FieldsFunc(rest, isPathSeparatorRune)
	virtual := make([]string, 0)
	for i, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(virtual) > 0 {
				virtual = virtual[:len(virtual)-1]
				continue
			}
			parent := filepath.Join(real, "..")
			if resolved, err := filepath.EvalSymlinks(parent); err == nil {
				real = resolved
			} else if isNotExistError(err) {
				real = parent
			} else {
				return "", err
			}
			continue
		}
		isLast := i == len(segments)-1
		if len(virtual) > 0 {
			virtual = append(virtual, seg)
			if !isLast {
				// MkdirAll creates missing raw parent components, even when a
				// later ".." removes them from the cleaned path.
				futureDirs[filepath.Join(append([]string{real}, virtual...)...)] = struct{}{}
			}
			continue
		}
		candidate := filepath.Join(real, seg)
		info, err := os.Lstat(candidate)
		if err != nil {
			if isNotExistError(err) {
				virtual = append(virtual, seg)
				if !isLast {
					futureDirs[candidate] = struct{}{}
				}
				continue
			}
			return "", err
		}
		isSymlink := info.Mode()&os.ModeSymlink != 0
		if isSymlink && isLast && !followFinalSymlink {
			return "", fmt.Errorf("refusing to write output to symlink %q", candidate)
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err == nil {
			if !isLast {
				if err := requirePSSOutputDir(resolved, futureDirs); err != nil {
					return "", err
				}
			}
			real = resolved
			continue
		}
		if isNotExistError(err) {
			if isSymlink {
				if resolved, resolveErr := resolveSymlinkWithFutureDirs(candidate, futureDirs, expansions, depth+1); resolveErr == nil {
					if !isLast {
						if err := requirePSSOutputDir(resolved, futureDirs); err != nil {
							return "", err
						}
					}
					real = resolved
					continue
				} else if errors.Is(resolveErr, errPSSSymlinkLimit) {
					return "", resolveErr
				}
			}
			// A dangling symlink cannot be resolved. Do not wrap ENOENT: callers
			// treat ENOENT as a safe path that does not exist yet.
			return "", fmt.Errorf("cannot resolve output symlink %q", candidate)
		}
		return "", err
	}
	return filepath.Join(append([]string{real}, virtual...)...), nil
}

// requirePSSOutputDir rejects a path that is neither a directory nor one that
// writeOutput will create.
func requirePSSOutputDir(path string, futureDirs map[string]struct{}) error {
	if _, ok := futureDirs[path]; ok {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("path component %q is not a directory", path)
	}
	return nil
}

// createPSSOutputDir creates dir and its missing parents, like os.MkdirAll, but
// also accepts a parent that is a symlink to a directory. os.MkdirAll rejects
// one that follows a directory it has just created (new/../alias/../), after
// resolvePSSOutputPath has accepted the path, and leaves that directory behind.
func createPSSOutputDir(dir string) error {
	if info, err := os.Stat(dir); err == nil {
		if info.IsDir() {
			return nil
		}
		return &os.PathError{Op: "mkdir", Path: dir, Err: syscall.ENOTDIR}
	}
	trimmed := strings.TrimRightFunc(dir, isPathSeparatorRune)
	if i := strings.LastIndexFunc(trimmed, isPathSeparatorRune); i > len(filepath.VolumeName(dir)) {
		if err := createPSSOutputDir(trimmed[:i]); err != nil {
			return err
		}
	}
	err := os.Mkdir(dir, outputDirPerm)
	if err == nil {
		return nil
	}
	if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
		return nil
	}
	return err
}

// resolveSymlinkWithFutureDirs resolves a symlink whose target depends on
// directories MkdirAll will create before writeOutput opens the output.
func resolveSymlinkWithFutureDirs(link string, futureDirs map[string]struct{}, expansions *int, depth int) (string, error) {
	if depth > maxPSSSymlinkDepth {
		return "", fmt.Errorf("%w: too many levels of symbolic links while resolving %q", errPSSSymlinkLimit, link)
	}
	if *expansions >= maxPSSSymlinkExpansions {
		return "", fmt.Errorf("%w: too many symbolic link expansions while resolving %q", errPSSSymlinkLimit, link)
	}
	*expansions++
	target, err := os.Readlink(link)
	if err != nil {
		return "", err
	}
	targetPath := target
	switch {
	case filepath.IsAbs(target):
	case len(target) > 0 && os.IsPathSeparator(target[0]):
		targetPath = filepath.VolumeName(link) + target
	default:
		targetPath = filepath.Dir(link) + string(filepath.Separator) + target
	}
	return resolveExistingOrFuturePath(targetPath, futureDirs, expansions, depth)
}

// resolveExistingOrFuturePath resolves an absolute path for a symlink target.
// Missing components are allowed only when they are scheduled to be created by
// MkdirAll; ordinary missing components cannot be traversed, even through "..".
func resolveExistingOrFuturePath(path string, futureDirs map[string]struct{}, expansions *int, depth int) (string, error) {
	if depth > maxPSSSymlinkDepth {
		return "", fmt.Errorf("%w: too many levels of symbolic links while resolving %q", errPSSSymlinkLimit, path)
	}
	real, rest, err := resolvePSSBaseAnchor(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(real); err == nil {
		real = resolved
	} else if !isNotExistError(err) {
		return "", err
	}

	segments := strings.FieldsFunc(rest, isPathSeparatorRune)
	for i, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			real = filepath.Dir(real)
			continue
		}
		candidate := filepath.Join(real, seg)
		if _, ok := futureDirs[candidate]; ok {
			real = candidate
			continue
		}
		info, err := os.Lstat(candidate)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			resolved, err := resolveSymlinkWithFutureDirs(candidate, futureDirs, expansions, depth+1)
			if err != nil {
				return "", err
			}
			if i != len(segments)-1 {
				if err := requirePSSOutputDir(resolved, futureDirs); err != nil {
					return "", err
				}
			}
			real = resolved
			continue
		}
		if !info.IsDir() && i != len(segments)-1 {
			return "", fmt.Errorf("path component %q is not a directory", candidate)
		}
		real = candidate
	}
	return real, nil
}

func resolvePSSBaseAnchor(output string) (string, string, error) {
	vol := filepath.VolumeName(output)
	rest := output[len(vol):]
	if vol != "" {
		if len(rest) > 0 && os.IsPathSeparator(rest[0]) {
			return vol + string(filepath.Separator), strings.TrimLeftFunc(rest, isPathSeparatorRune), nil
		}
		// Drive-relative Windows path (e.g. C:foo): resolve the native drive working
		// directory without discarding the volume.
		base, err := filepath.Abs(vol + ".")
		if err != nil {
			return "", "", err
		}
		return base, rest, nil
	}
	if len(rest) > 0 && os.IsPathSeparator(rest[0]) {
		// Resolve "/" on Unix or "\" against the current drive root on Windows.
		base, err := filepath.Abs(string(filepath.Separator))
		if err != nil {
			return "", "", err
		}
		return base, strings.TrimLeftFunc(rest, isPathSeparatorRune), nil
	}
	base, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	return base, rest, nil
}

func isNotExistError(err error) bool {
	return err != nil && (os.IsNotExist(err) || errors.Is(err, fs.ErrNotExist))
}

func isPathSeparatorRune(r rune) bool {
	return r == '/' || r == os.PathSeparator
}
