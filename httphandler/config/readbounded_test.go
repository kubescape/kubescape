package config

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadBoundedRegularFile_LimitDomain(t *testing.T) {
	notRegular := errors.New("not regular")
	tooLarge := errors.New("too large")

	dir := t.TempDir()
	content := []byte("hello")
	full := filepath.Join(dir, "full")
	require.NoError(t, os.WriteFile(full, content, 0o600))
	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))

	tests := []struct {
		name    string
		path    string
		limit   int64
		want    []byte
		wantErr error
	}{
		{name: "limit above the size", path: full, limit: 100, want: content},
		{name: "limit equal to the size", path: full, limit: int64(len(content)), want: content},
		{name: "limit one below the size", path: full, limit: int64(len(content)) - 1, wantErr: tooLarge},
		{name: "largest int64 limit returns the content", path: full, limit: math.MaxInt64, want: content},
		{name: "zero limit accepts an empty file", path: empty, limit: 0, want: []byte{}},
		{name: "zero limit rejects a non-empty file", path: full, limit: 0, wantErr: tooLarge},
		{name: "negative limit rejects every file", path: empty, limit: -1, wantErr: tooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadBoundedRegularFile(tt.path, tt.limit, notRegular, tooLarge)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
