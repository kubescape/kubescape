//go:build linux || darwin

package predict

import (
	"os"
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
	require.ErrorContains(t, commitPSSRefresh(root, "staged", "report", prior, created), "restored changed path")
	data, err := root.ReadFile("report")
	require.NoError(t, err)
	require.Equal(t, outputSafetyManifest, string(data))
	back, err := root.Lstat("staged")
	require.NoError(t, err)
	require.True(t, os.SameFile(created, back))
}
