package mcpserver

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/go-logger"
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

// Exercise real startup and logging in a subprocess, so its logger
// configuration does not affect any other package tests. A temp file used as
// the workspace makes startup stop at directory validation before serving.
func TestMCPWorkspaceStartupLogs(t *testing.T) {
	const fixtureEnv = "KUBESCAPE_TEST_MCP_WORKSPACE_LOG_FIXTURE"
	if fixture := os.Getenv(fixtureEnv); fixture != "" {
		logger.InitLogger("pretty")
		logger.DisableColor(true)
		require.NoError(t, logger.L().SetLevel("info"))
		opts := []string{fixture}
		if os.Getenv("KUBESCAPE_WORKSPACE_DIR") == fixture {
			opts = nil
		}
		err := mcpServerEntrypointForOS(context.Background(), "windows", "stdio", 8080, opts...)
		require.ErrorContains(t, err, "is not a directory")
		return
	}

	p := filepath.Join(t.TempDir(), "workspace-file")
	require.NoError(t, os.WriteFile(p, nil, 0600))
	volume := filepath.VolumeName(p)
	if runtime.GOOS == "windows" && (len(volume) != 2 || volume[1] != ':') {
		t.Skip("drive-letter temp directory required")
	}
	fixture := strings.TrimPrefix(p, volume)
	for _, source := range []string{"flag", "environment"} {
		t.Run(source, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestMCPWorkspaceStartupLogs$")
			// On Windows a volume-less path uses the child process's current
			// drive. Start it on the fixture's drive.
			cmd.Dir = filepath.Dir(p)
			envWorkspace := ""
			if source == "environment" {
				envWorkspace = fixture
			}
			cmd.Env = append(cmd.Environ(), fixtureEnv+"="+fixture, "KUBESCAPE_WORKSPACE_DIR="+envWorkspace)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
			t.Logf("startup output:\n%s", output)
			require.Contains(t, string(output), "Windows MCP workspace is root-relative without a drive")
			require.Contains(t, string(output), "use a drive-qualified absolute path")
		})
	}
}
