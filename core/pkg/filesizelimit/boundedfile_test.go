package filesizelimit

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	errTestNotRegular = errors.New("not regular")
	errTestTooLarge   = errors.New("too large")
)

func TestReadBoundedFile(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "8")
	dir := t.TempDir()
	atLimit := filepath.Join(dir, "at-limit")
	overLimit := filepath.Join(dir, "over-limit")
	require.NoError(t, os.WriteFile(atLimit, []byte("12345678"), 0o600))
	require.NoError(t, os.WriteFile(overLimit, []byte("123456789"), 0o600))

	tests := []struct {
		name    string
		path    string
		want    string
		wantErr error
	}{
		{name: "file at the limit", path: atLimit, want: "12345678"},
		{name: "path is cleaned", path: filepath.Join(dir, "missing") + "/../at-limit", want: "12345678"},
		{name: "file over the limit", path: overLimit, wantErr: errTestTooLarge},
		{name: "directory", path: dir, wantErr: errTestNotRegular},
		{name: "missing file", path: filepath.Join(dir, "missing"), wantErr: os.ErrNotExist},
		{name: "empty path", path: "", wantErr: os.ErrNotExist},
		{name: "blank path", path: "  ", wantErr: os.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadBoundedFile(tt.path, errTestNotRegular, errTestTooLarge)
			require.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.want, string(got))
		})
	}
}

func TestOpenBoundedFile_ReturnsLimit(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "8")
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("1234"), 0o600))

	file, limit, err := OpenBoundedFile(path, errTestNotRegular, errTestTooLarge)
	require.NoError(t, err)
	defer file.Close()
	assert.Equal(t, int64(8), limit)
}

func TestReadBoundedFileIn(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "clone")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "deploy"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "outside"), []byte("outside"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "file"), []byte("inside"), 0o600))

	content, err := ReadBoundedFileIn(dir, filepath.Join(dir, "deploy", "file"), errTestNotRegular, errTestTooLarge)
	require.NoError(t, err)
	assert.Equal(t, "inside", string(content))

	_, err = ReadBoundedFileIn(dir, filepath.Join(dir, "missing"), errTestNotRegular, errTestTooLarge)
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = ReadBoundedFileIn(dir, filepath.Join(dir, "deploy"), errTestNotRegular, errTestTooLarge)
	assert.ErrorIs(t, err, errTestNotRegular)
	_, err = ReadBoundedFileIn(dir, filepath.Join(parent, "outside"), errTestNotRegular, errTestTooLarge)
	assert.ErrorContains(t, err, "escapes")

	t.Setenv(MaxFileSizeEnvVar, "3")
	_, err = ReadBoundedFileIn(dir, filepath.Join(dir, "deploy", "file"), errTestNotRegular, errTestTooLarge)
	assert.ErrorIs(t, err, errTestTooLarge)
}

func TestReadBoundedFileIn_Symlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "clone")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "deploy"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "file"), []byte("outside"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), []byte("inside"), 0o600))

	for name, tt := range map[string]struct {
		link, target, read string
		wantErr            bool
	}{
		"file outside":      {link: "link", target: "../file", read: "link", wantErr: true},
		"file inside":       {link: "deploy/link", target: "../file", read: "deploy/link"},
		"directory outside": {link: "up", target: "..", read: "up/file", wantErr: true},
		"directory inside":  {link: "deploy/up", target: "..", read: "deploy/up/file"},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.Symlink(tt.target, filepath.Join(dir, tt.link)))
			content, err := ReadBoundedFileIn(dir, filepath.Join(dir, tt.read), errTestNotRegular, errTestTooLarge)
			if tt.wantErr {
				assert.ErrorContains(t, err, "escapes")
				assert.Empty(t, content)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "inside", string(content))
		})
	}
}

func TestReadBoundedFile_GrowthAfterOpen(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "8")

	tests := []struct {
		name    string
		append  string
		want    string
		wantErr error
	}{
		{
			name:   "grows to exactly the limit",
			append: "5678",
			want:   "12345678",
		},
		{
			name:    "grows beyond the limit",
			append:  "56789",
			wantErr: errTestTooLarge,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file")
			require.NoError(t, os.WriteFile(path, []byte("1234"), 0o600))

			file, limit, err := OpenBoundedFile(
				path, errTestNotRegular, errTestTooLarge,
			)
			require.NoError(t, err)
			defer file.Close()
			require.Equal(t, int64(8), limit)

			writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			require.NoError(t, err)

			n, writeErr := writer.WriteString(tt.append)
			closeErr := writer.Close()

			require.NoError(t, writeErr)
			require.NoError(t, closeErr)
			require.Equal(t, len(tt.append), n)

			got, err := readBounded(file, limit, path, errTestTooLarge)

			require.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.want, string(got))

			if tt.wantErr != nil {
				assert.Nil(t, got)
			}
		})
	}
}

type revalidationTestFiles struct {
	osFiles
	beforeOpen func()
	opened     *os.File
}

func (f *revalidationTestFiles) OpenFile(
	name string, flag int, perm os.FileMode,
) (*os.File, error) {
	f.beforeOpen()

	file, err := f.osFiles.OpenFile(name, flag, perm)
	f.opened = file

	return file, err
}

func TestOpenBoundedFile_RevalidatesDescriptor(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "8")

	tests := []struct {
		name      string
		directory bool
		content   string
		wantErr   error
	}{
		{
			name:      "path replaced with directory",
			directory: true,
			wantErr:   errTestNotRegular,
		},
		{
			name:    "path replaced with oversized file",
			content: "123456789",
			wantErr: errTestTooLarge,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "file")
			replacement := filepath.Join(dir, "replacement")

			require.NoError(t, os.WriteFile(
				path, []byte("1234"), 0o600,
			))

			if tt.directory {
				require.NoError(t, os.Mkdir(replacement, 0o700))
			} else {
				require.NoError(t, os.WriteFile(
					replacement, []byte(tt.content), 0o600,
				))
			}

			source := &revalidationTestFiles{
				beforeOpen: func() {
					require.NoError(t, os.Rename(
						path, filepath.Join(dir, "original"),
					))
					require.NoError(t, os.Rename(replacement, path))
				},
			}

			t.Cleanup(func() {
				if source.opened != nil {
					_ = source.opened.Close()
				}
			})

			file, limit, err := openBoundedFile(
				source, path, path,
				errTestNotRegular, errTestTooLarge,
			)

			require.NotNil(t, source.opened)
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, file)
			assert.Zero(t, limit)

			assert.ErrorIs(t, source.opened.Close(), os.ErrClosed)
		})
	}
}
