package predict

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
	require.NoError(t, os.Mkdir(path, 0o700))
	root, err := os.OpenRoot(path)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	if err := os.Rename(path, path+"-original"); err != nil {
		if runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission) {
			t.Skip("Windows prevents moving the open directory")
		}
		require.NoError(t, err)
	}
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
