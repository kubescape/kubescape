//go:build !windows

package predict

import (
	"fmt"
	"os"
	"syscall"
)

type predictOutputTarget struct {
	info os.FileInfo
}

func statPredictOutput(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

func capturePredictOutputTarget(path string) (predictOutputTarget, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return predictOutputTarget{}, false, nil
		}
		return predictOutputTarget{}, false, fmt.Errorf("cannot inspect output path %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return predictOutputTarget{}, false, fmt.Errorf("refusing to write output to symlink %q", path)
	}
	if !info.Mode().IsRegular() {
		return predictOutputTarget{}, false, fmt.Errorf("refusing to write output to non-regular file %q", path)
	}
	return predictOutputTarget{info: info}, true, nil
}

func verifyOpenedPredictOutputTarget(f *os.File, path string, expected predictOutputTarget) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("cannot stat output file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to write output to non-regular file %q", path)
	}
	if expected.info != nil && !os.SameFile(expected.info, info) {
		return fmt.Errorf("refusing to write output to changed path %q", path)
	}
	return nil
}

func openNewPredictOutputFile(path string) (*os.File, error) {
	return createPredictFile(os.OpenFile, path)
}

func openStagedPredictOutput(root *os.Root, name string) (*os.File, error) {
	return createPredictFile(root.OpenFile, name)
}

func createPredictFile(open func(string, int, os.FileMode) (*os.File, error), path string) (*os.File, error) {
	f, err := open(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputFilePerm)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(outputFilePerm); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func openExistingPredictOutputNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, outputFilePerm)
}

func isPredictSymlinkPrivilegeError(_ error) bool {
	return false
}
