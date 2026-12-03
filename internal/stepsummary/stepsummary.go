// Package stepsummary checks the GitHub Actions step summary file before
// kubescape appends to it.
package stepsummary

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ExistingSize returns the size of the step summary file at path, or 0 when it
// does not exist yet, after checking that an append would not be redirected
// through a symlink.
//
// It refuses a symlink at the file itself and at any directory between
// RUNNER_TEMP and the file. The runner creates those for each job (the file
// lives in $RUNNER_TEMP/_runner_file_commands), so a link there was put in
// place by an earlier step. RUNNER_TEMP and the directories above it come from
// the runner's own setup and may legitimately be links: a work directory moved
// to another disk, or /var/run -> /run in the containers act runs jobs in.
func ExistingSize(path string) (int64, error) {
	path = filepath.Clean(path)
	if err := checkRunnerTempDirs(path); err != nil {
		return 0, err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("refusing to write step summary to symlink %q", path)
	}
	return info.Size(), nil
}

// checkRunnerTempDirs refuses a symlink in the directories between RUNNER_TEMP
// and path. Without RUNNER_TEMP, or for a path outside it, there are none.
func checkRunnerTempDirs(path string) error {
	runnerTemp := strings.TrimSpace(os.Getenv("RUNNER_TEMP"))
	if runnerTemp == "" {
		return nil
	}
	dir := filepath.Clean(runnerTemp)
	rel, err := filepath.Rel(dir, filepath.Dir(path))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		dir = filepath.Join(dir, name)
		info, err := os.Lstat(dir) // #nosec G703 -- RUNNER_TEMP is runner-provided
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write step summary through symlinked directory %q", dir)
		}
	}
	return nil
}
