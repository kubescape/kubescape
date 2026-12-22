package filesizelimit

import (
	"errors"
	"os"
	"path/filepath"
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
