package predict

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPSSReportReplacementAtCommit(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	require.NoError(t, root.WriteFile("report", []byte("prior"), 0o600))
	require.NoError(t, root.WriteFile("staged", []byte("complete"), 0o600))
	require.NoError(t, root.WriteFile("incoming", []byte(outputSafetyManifest), 0o600))
	created, err := root.Lstat("staged")
	require.NoError(t, err)
	prior, err := root.Lstat("report")
	require.NoError(t, err)
	// Model the replacement after the writer's final identity check.
	require.NoError(t, root.Rename("incoming", "report"))
	require.ErrorContains(t, commitPSSRefresh(root, "staged", "report", prior, created), "changed path")
	data, err := root.ReadFile("report")
	require.NoError(t, err)
	require.Equal(t, outputSafetyManifest, string(data))
	back, err := root.Lstat("staged")
	require.NoError(t, err)
	require.True(t, os.SameFile(created, back))
}

func TestPSSStagingUsesOpenedParent(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "reports")
	if runtime.GOOS == "windows" {
		// Windows locks the open directory. Swap a junction to it instead.
		require.NoError(t, os.Mkdir(filepath.Join(parent, "original"), 0o700))
		cmd := exec.Command("cmd", "/c", "mklink", "/J", "reports", "original")
		cmd.Dir = parent
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
	} else {
		require.NoError(t, os.Mkdir(path, 0o700))
	}
	root, err := os.OpenRoot(path)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	require.NoError(t, os.Rename(path, path+"-original"))
	require.NoError(t, os.Mkdir(path, 0o700))
	f, err := openStagedPredictOutput(root, "staged")
	require.NoError(t, err)
	_, statErr := f.Stat()
	require.NoError(t, f.Close())
	require.NoError(t, statErr)
	require.NoError(t, root.Remove("staged"))
	entries, err := os.ReadDir(path)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestPSSRecoveryAfterRenameError(t *testing.T) {
	for name, completed := range map[string]bool{"not moved": false, "moved": true} {
		t.Run(name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			require.NoError(t, err)
			defer func() { _ = root.Close() }()
			require.NoError(t, root.WriteFile("report", []byte("prior"), 0o600))
			require.NoError(t, root.WriteFile("staged", []byte("complete"), 0o600))
			prior, err := root.Lstat("report")
			require.NoError(t, err)
			created, err := root.Lstat("staged")
			require.NoError(t, err)
			failure := errors.New("rename failed")
			err = commitPSSRefreshWithLinks(root, "staged", "report", prior, created, func(from, to string) error {
				if completed {
					require.NoError(t, root.Rename(from, to))
				}
				return failure
			})
			require.ErrorIs(t, err, failure)
			require.NoError(t, root.Remove("staged")) // refreshPSSReport cleans up on return
			path := "report"
			if completed {
				path = "staged.prior"
			} else {
				_, statErr := root.Lstat("staged.prior")
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
			data, readErr := root.ReadFile(path)
			require.NoError(t, readErr)
			require.Equal(t, "prior", string(data))
			if completed {
				require.ErrorContains(t, err, strconv.Quote(filepath.Join(root.Name(), path)))
			}
		})
	}
}
