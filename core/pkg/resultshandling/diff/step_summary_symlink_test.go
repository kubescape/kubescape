package diff

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStepSummaryRejectsSymlinkedParentDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra privileges on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("directory symlinks created by root are accepted")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o750))
	linkDir := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(realDir, linkDir))

	for _, name := range []string{"summary.md", "missing.md"} {
		t.Run(name, func(t *testing.T) {
			if name == "summary.md" {
				require.NoError(t, os.WriteFile(filepath.Join(realDir, name), []byte("existing\n"), 0o600))
			}
			summaryPath := filepath.Join(linkDir, name)
			t.Setenv(githubActionsStepSummaryEnvVar, summaryPath)

			err := appendStepSummary(func() (string, error) { return "summary", nil })
			require.Error(t, err)
			assert.Contains(t, err.Error(), "symlink")

			_, statErr := os.Stat(filepath.Join(realDir, "missing.md"))
			assert.True(t, os.IsNotExist(statErr), "no file may be created through the symlinked directory")
			if name == "summary.md" {
				data, readErr := os.ReadFile(filepath.Join(realDir, name))
				require.NoError(t, readErr)
				assert.Equal(t, "existing\n", string(data))
			}
		})
	}
}
