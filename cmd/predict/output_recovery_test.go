//go:build linux || darwin

package predict

import (
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPSSExchangeFallback(t *testing.T) {
	for _, tc := range []struct {
		name              string
		err               error
		replace, fallback bool
	}{
		{"unsupported filesystem", unix.ENOTSUP, false, true},
		{"unsupported operation", unix.EOPNOTSUPP, false, true},
		{"missing syscall", unix.ENOSYS, false, true},
		{"invalid flag", unix.EINVAL, false, runtime.GOOS == "linux"},
		{"permission denied", unix.EACCES, false, false},
		{"IO error", unix.EIO, false, false},
		{"concurrent replacement", unix.ENOTSUP, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			require.NoError(t, err)
			defer func() { _ = root.Close() }()
			require.NoError(t, root.WriteFile("report", []byte("prior"), 0o600))
			require.NoError(t, root.WriteFile("staged", []byte("complete"), 0o600))
			prior, err := root.Lstat("report")
			require.NoError(t, err)
			created, err := root.Lstat("staged")
			require.NoError(t, err)
			err = commitPSSRefreshWithExchange(root, "staged", "report", prior, created, func(_ int, _, name string) error {
				if tc.replace {
					require.NoError(t, root.WriteFile("incoming", []byte("replacement"), 0o600))
					require.NoError(t, root.Rename("incoming", name))
				}
				return tc.err
			})
			want := "prior"
			switch {
			case tc.replace:
				require.ErrorContains(t, err, "changed path")
				want = "replacement"
			case tc.fallback:
				require.NoError(t, err)
				want = "complete"
			default:
				require.ErrorIs(t, err, tc.err)
			}
			data, err := root.ReadFile("report")
			require.NoError(t, err)
			require.Equal(t, want, string(data))
			_, err = root.Lstat("staged.prior")
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
