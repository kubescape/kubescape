package filesizelimit

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// OpenBoundedFile opens path for reading and returns it with the size limit from
// GetMaxFileSize. Anything but a regular file is rejected with notRegularErr, and
// a file over the limit with tooLargeErr.
// A pre-open stat check prevents opening device nodes (e.g. tape or character devices).
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and descriptor-based
// validation ensures a path swapped after stat cannot slip past.
func OpenBoundedFile(path string, notRegularErr, tooLargeErr error) (*os.File, int64, error) {
	if strings.TrimSpace(path) == "" {
		return nil, 0, os.ErrNotExist
	}
	return openBoundedFile(osFiles{}, filepath.Clean(path), path, notRegularErr, tooLargeErr)
}

// files opens files by name: anywhere with osFiles, or below one directory with
// an *os.Root.
type files interface {
	Stat(name string) (os.FileInfo, error)
	OpenFile(name string, flag int, perm os.FileMode) (*os.File, error)
}

type osFiles struct{}

func (osFiles) Stat(name string) (os.FileInfo, error) { return os.Stat(name) }

func (osFiles) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(name, flag, perm)
}

// openBoundedFile opens name in from. The errors name the file by path.
func openBoundedFile(from files, name, path string, notRegularErr, tooLargeErr error) (*os.File, int64, error) {
	info, err := from.Stat(name)
	if err != nil {
		return nil, 0, err
	}
	if err := checkRegular(info, path, notRegularErr); err != nil {
		return nil, 0, err
	}

	file, err := from.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err = file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	if err := checkRegular(info, path, notRegularErr); err != nil {
		file.Close()
		return nil, 0, err
	}

	limit := GetMaxFileSize()
	if info.Size() > limit {
		file.Close()
		return nil, 0, tooLarge(path, limit, tooLargeErr)
	}
	return file, limit, nil
}

// ReadBoundedFile returns the contents of path under the same rules as
// OpenBoundedFile. The read itself is bounded too, so a file that grows after it
// was opened is still rejected.
func ReadBoundedFile(path string, notRegularErr, tooLargeErr error) ([]byte, error) {
	file, limit, err := OpenBoundedFile(path, notRegularErr, tooLargeErr)
	if err != nil {
		return nil, err
	}
	return readBounded(file, limit, path, tooLargeErr)
}

// ReadBoundedFileIn is ReadBoundedFile for a path in dir, such as a file of a
// cloned repository. A symlink that leads out of dir is refused, whether it is
// the file or one of the directories in path.
func ReadBoundedFileIn(dir, path string, notRegularErr, tooLargeErr error) ([]byte, error) {
	name, err := filepath.Rel(dir, path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, limit, err := openBoundedFile(root, name, path, notRegularErr, tooLargeErr)
	if err != nil {
		return nil, err
	}
	return readBounded(file, limit, path, tooLargeErr)
}

// readBounded reads file up to limit and closes it.
func readBounded(file *os.File, limit int64, path string, tooLargeErr error) ([]byte, error) {
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, tooLarge(path, limit, tooLargeErr)
	}
	return data, nil
}

func checkRegular(info os.FileInfo, path string, notRegularErr error) error {
	if info.IsDir() {
		return fmt.Errorf("%q is a directory, not a file: %w", path, notRegularErr)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %q", notRegularErr, path)
	}
	return nil
}

func tooLarge(path string, limit int64, tooLargeErr error) error {
	return fmt.Errorf("%w: %q exceeds the %d byte limit", tooLargeErr, path, limit)
}
