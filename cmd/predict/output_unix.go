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

func samePredictOutputTarget(a, b predictOutputTarget) bool {
	if a.info == nil || b.info == nil {
		return false
	}
	return os.SameFile(a.info, b.info) &&
		a.info.Mode() == b.info.Mode() &&
		a.info.Size() == b.info.Size() &&
		a.info.ModTime().Equal(b.info.ModTime())
}

func samePredictOutputInput(target predictOutputTarget, info os.FileInfo, _ *os.File, _ string) (bool, error) {
	return target.info != nil && info != nil && os.SameFile(target.info, info), nil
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
	if expected.info != nil && !samePredictOutputTarget(expected, predictOutputTarget{info: info}) {
		return fmt.Errorf("refusing to write output to changed path %q", path)
	}
	return nil
}

func openNewPredictOutputFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputFilePerm)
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

func restrictPredictOutputFile(f *os.File) error {
	return f.Chmod(outputFilePerm)
}

func isPredictSymlinkPrivilegeError(_ error) bool {
	return false
}
