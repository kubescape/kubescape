package config

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadBoundedRegularFile_LimitBoundaries(t *testing.T) {
	const payload = "data"
	for _, tc := range []struct {
		name     string
		content  string
		limit    int64
		invalid  bool
		tooLarge bool
	}{
		{name: "maximum_overflows_lookahead", content: payload, limit: math.MaxInt64, invalid: true},
		{name: "negative_is_invalid", content: payload, limit: -1, invalid: true},
		{name: "maximum_supported_limit", content: payload, limit: math.MaxInt64 - 1},
		{name: "exact_limit", content: payload, limit: int64(len(payload))},
		{name: "one_byte_over_limit", content: payload, limit: int64(len(payload) - 1), tooLarge: true},
		{name: "empty_file_at_zero"},
		{name: "nonempty_file_at_zero", content: payload, tooLarge: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture")
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))
			data, err := readBoundedRegularFile(path, tc.limit, ErrConfigNotRegular, ErrConfigTooLarge)
			switch {
			case tc.invalid:
				t.Logf("limit=%d data=%q err=%v", tc.limit, data, err)
				require.ErrorContains(t, err, "invalid byte limit")
				require.Nil(t, data)
			case tc.tooLarge:
				require.ErrorIs(t, err, ErrConfigTooLarge)
			default:
				require.NoError(t, err)
				require.Equal(t, tc.content, string(data))
			}
		})
	}
}
