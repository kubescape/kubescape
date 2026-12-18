package mcpserver

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/go-logger/prettylogger"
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

// Exercise real startup and capture its warning with a private logger.
// Using a temp file as the workspace stops startup at directory validation.
func TestMCPWorkspaceStartupLogs(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "workspace-file")
	require.NoError(t, os.WriteFile(p, nil, 0600))
	volume := filepath.VolumeName(p)
	if runtime.GOOS == "windows" && (len(volume) != 2 || volume[1] != ':') {
		t.Skip("drive-letter temp directory required")
	}
	// Windows volume-less paths start on the working directory's drive.
	t.Chdir(dir)
	fixture := strings.TrimPrefix(p, volume)
	for _, source := range []string{"flag", "environment"} {
		t.Run(source, func(t *testing.T) {
			opts := []string{fixture}
			envWorkspace := ""
			if source == "environment" {
				opts = nil
				envWorkspace = fixture
			}
			t.Setenv("KUBESCAPE_WORKSPACE_DIR", envWorkspace)

			logFile, err := os.CreateTemp(t.TempDir(), "startup-log-*")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, logFile.Close()) })
			startupLogger := prettylogger.NewPrettyLogger()
			startupLogger.SetWriter(logFile)
			err = mcpServerEntrypointForOS(t.Context(), startupLogger, "windows", "stdio", 8080, opts...)
			require.ErrorContains(t, err, "is not a directory")

			_, err = logFile.Seek(0, io.SeekStart)
			require.NoError(t, err)
			output, err := io.ReadAll(logFile)
			require.NoError(t, err)
			t.Logf("startup output: %q", output)
			require.Contains(t, string(output), "Windows MCP workspace is root-relative without a drive")
			require.Contains(t, string(output), "use a drive-qualified absolute path")
		})
	}
}
