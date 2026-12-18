package mcpserver

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/stretchr/testify/require"
)

func TestMCPWorkspaceStartupWarning(t *testing.T) {
	for _, tc := range []struct {
		name, goos, path string
		want             bool
	}{
		{"root-relative", "windows", `\work`, true},
		{"forward slash", "windows", "/work", true},
		{"drive root", "windows", `\`, true},
		{"absolute drive", "windows", `C:\Projects\work`, false},
		{"absolute UNC", "windows", `\\server\share\work`, false},
		{"drive-relative", "windows", "C:work", false},
		{"relative", "windows", "work", false},
		{"unset", "windows", "", false},
		{"Unix absolute", "linux", "/work", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := workspaceMigrationWarning(tc.goos, tc.path)
			if tc.want {
				require.Contains(t, got, "drive-qualified absolute path")
				require.Contains(t, got, "--workspace or KUBESCAPE_WORKSPACE_DIR")
			} else {
				require.Empty(t, got)
			}
		})
	}
}

func TestMCPWorkspaceDriveQualifiedSelection(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("drive-qualified Windows path required")
	}
	workspace := t.TempDir()
	if volume := filepath.VolumeName(workspace); len(volume) != 2 || volume[1] != ':' {
		t.Skip("drive-letter temp directory required")
	}
	t.Chdir(t.TempDir())

	got, err := pathcontainment.ResolveBaseDir(workspace)
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(workspace)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Empty(t, workspaceMigrationWarning(runtime.GOOS, workspace))
}
