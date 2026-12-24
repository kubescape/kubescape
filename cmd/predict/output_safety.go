package predict

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
)

var beforePreflightAliasStat func(string)

type predictOutputPreflight struct {
	hasSnapshot bool
	existed     bool
	target      predictOutputTarget
}

// validatePSSOutput protects every local manifest, not just workloads retained
// after namespace/kind filtering. The parser has finished reading by the time
// writeOutput truncates its destination, so an alias otherwise destroys input
// without making the prediction fail.
func validatePSSOutput(output string, paths []string, stdin io.Reader) error {
	_, err := validatePSSOutputWithPreflight(output, paths, stdin)
	return err
}

func validatePSSOutputWithPreflight(output string, paths []string, stdin io.Reader) (predictOutputPreflight, error) {
	output = strings.TrimSpace(output)
	if output == "" {
		return predictOutputPreflight{}, nil
	}
	effectiveOutput, err := resolvePSSOutputPath(output)
	if err != nil {
		return predictOutputPreflight{}, fmt.Errorf("cannot inspect PSS output %q: %w", output, err)
	}
	target, existed, targetErr := capturePredictOutputTarget(effectiveOutput)
	if !existed && targetErr == nil {
		return predictOutputPreflight{hasSnapshot: true, existed: false}, nil
	}
	if beforePreflightAliasStat != nil {
		beforePreflightAliasStat(effectiveOutput)
	}
	destination, err := os.Stat(effectiveOutput)
	if isNotExistError(err) {
		if targetErr != nil {
			return predictOutputPreflight{}, targetErr
		}
		return predictOutputPreflight{}, fmt.Errorf("refusing to write output to changed path %q", output)
	}
	if err != nil {
		return predictOutputPreflight{}, fmt.Errorf("cannot inspect PSS output %q: %w", output, err)
	}
	if targetErr == nil && existed && !samePredictOutputFileInfo(target, destination) {
		return predictOutputPreflight{}, fmt.Errorf("refusing to write output to changed path %q", output)
	}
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
					return predictOutputPreflight{}, fmt.Errorf("cannot inspect PSS stdin: %w", err)
				}
				if err := check("stdin", info); err != nil {
					return predictOutputPreflight{}, err
				}
			}
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return predictOutputPreflight{}, fmt.Errorf("cannot inspect PSS input %q: %w", path, err)
		}
		if !info.IsDir() {
			if err := check(path, info); err != nil {
				return predictOutputPreflight{}, err
			}
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return predictOutputPreflight{}, fmt.Errorf("cannot inspect PSS input directory %q: %w", path, err)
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
				return predictOutputPreflight{}, fmt.Errorf("cannot inspect PSS input %q: %w", source, err)
			}
			if err := check(source, info); err != nil && !pss.IsJSONReportFile(source) {
				return predictOutputPreflight{}, err
			}
		}
	}
	if targetErr != nil {
		return predictOutputPreflight{}, targetErr
	}
	return predictOutputPreflight{hasSnapshot: true, existed: existed, target: target}, nil
}

func verifyPredictOutputPreflight(outputFile string, preflight predictOutputPreflight, target predictOutputTarget, existed bool) error {
	if !preflight.hasSnapshot {
		return nil
	}
	if !preflight.existed {
		if existed {
			return fmt.Errorf("refusing to overwrite output path %q created after preflight", outputFile)
		}
		return nil
	}
	if !existed || !samePredictOutputTarget(preflight.target, target) {
		return fmt.Errorf("refusing to write output to changed path %q", outputFile)
	}
	return nil
}

// statPSSOutputDestination inspects the destination that writeOutput will
// actually open after creating missing parent directories. When output does not
// exist yet because an intermediate component is absent and followed by "..",
// direct os.Stat fails with ENOENT even though MkdirAll + open will resolve the
// traversal onto an existing file (such as an input manifest).
func statPSSOutputDestination(output string) (os.FileInfo, error) {
	_, info, err := resolvePSSOutputTarget(output)
	return info, err
}

func resolvePSSOutputPath(output string) (string, error) {
	if _, err := os.Lstat(output); !isNotExistError(err) {
		return output, err
	}
	return resolveEffectivePSSOutputPath(output)
}

func resolvePSSOutputTarget(output string) (string, os.FileInfo, error) {
	resolved, err := resolvePSSOutputPath(output)
	if err != nil {
		return "", nil, err
	}
	info, err := os.Stat(resolved)
	return resolved, info, err
}

func resolveEffectivePSSOutputPath(output string) (string, error) {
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
		if len(virtual) > 0 {
			virtual = append(virtual, seg)
			continue
		}
		candidate := filepath.Join(real, seg)
		if _, err := os.Lstat(candidate); err != nil {
			if isNotExistError(err) {
				virtual = append(virtual, seg)
				continue
			}
			return "", err
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err == nil {
			real = resolved
			continue
		}
		if isNotExistError(err) {
			// Candidate is a dangling symlink; keep remaining segments uncollapsed so
			// os.Stat evaluates the unresolved target as the OS will.
			return filepath.Join(append([]string{candidate}, segments[i+1:]...)...), nil
		}
		return "", err
	}
	return filepath.Join(append([]string{real}, virtual...)...), nil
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
