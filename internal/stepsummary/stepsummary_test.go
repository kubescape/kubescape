package stepsummary

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
}

func TestCheck(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		t.Setenv("RUNNER_TEMP", "")
		_, size, err := Check(filepath.Join(t.TempDir(), "summary.md"))
		require.NoError(t, err)
		assert.Zero(t, size)
	})

	t.Run("regular file", func(t *testing.T) {
		t.Setenv("RUNNER_TEMP", "")
		path := filepath.Join(t.TempDir(), "summary.md")
		require.NoError(t, os.WriteFile(path, []byte("abc"), 0o600))
		_, size, err := Check(path)
		require.NoError(t, err)
		assert.EqualValues(t, 3, size)
	})

	t.Run("returns the cleaned path", func(t *testing.T) {
		t.Setenv("RUNNER_TEMP", "")
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o700))
		sep := string(filepath.Separator)
		got, _, err := Check(dir + sep + "sub" + sep + ".." + sep + "summary.md")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "summary.md"), got)
	})

	t.Run("symlinked file", func(t *testing.T) {
		t.Setenv("RUNNER_TEMP", "")
		dir := t.TempDir()
		target := filepath.Join(dir, "target.md")
		require.NoError(t, os.WriteFile(target, []byte("abc"), 0o600))
		link := filepath.Join(dir, "summary.md")
		symlink(t, target, link)
		_, _, err := Check(link)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")
	})

	t.Run("symlinked directory below RUNNER_TEMP", func(t *testing.T) {
		runnerTemp := t.TempDir()
		elsewhere := filepath.Join(runnerTemp, "elsewhere")
		require.NoError(t, os.Mkdir(elsewhere, 0o700))
		commands := filepath.Join(runnerTemp, "_runner_file_commands")
		symlink(t, elsewhere, commands)
		t.Setenv("RUNNER_TEMP", runnerTemp)

		_, _, err := Check(filepath.Join(commands, "step_summary_1"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlinked directory")
	})

	t.Run("missing directory below RUNNER_TEMP", func(t *testing.T) {
		runnerTemp := t.TempDir()
		t.Setenv("RUNNER_TEMP", runnerTemp)
		_, size, err := Check(filepath.Join(runnerTemp, "_runner_file_commands", "step_summary_1"))
		require.NoError(t, err)
		assert.Zero(t, size)
	})

	t.Run("symlinked directory above RUNNER_TEMP", func(t *testing.T) {
		base := t.TempDir()
		commands := filepath.Join(base, "work", "_temp", "_runner_file_commands")
		require.NoError(t, os.MkdirAll(commands, 0o700))
		link := filepath.Join(base, "link")
		symlink(t, filepath.Join(base, "work"), link)
		require.NoError(t, os.WriteFile(filepath.Join(commands, "step_summary_1"), []byte("abc"), 0o600))
		t.Setenv("RUNNER_TEMP", filepath.Join(link, "_temp"))

		_, size, err := Check(filepath.Join(link, "_temp", "_runner_file_commands", "step_summary_1"))
		require.NoError(t, err)
		assert.EqualValues(t, 3, size)
	})

	// act puts the summary in /var/run/act/workflow, and /var/run is a link to
	// /run in most images.
	t.Run("symlinked directory outside RUNNER_TEMP", func(t *testing.T) {
		base := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(base, "run", "act", "workflow"), 0o700))
		varRun := filepath.Join(base, "var-run")
		symlink(t, filepath.Join(base, "run"), varRun)
		t.Setenv("RUNNER_TEMP", filepath.Join(base, "tmp"))

		_, _, err := Check(filepath.Join(varRun, "act", "workflow", "SUMMARY.md"))
		require.NoError(t, err)
	})

	t.Run("symlinked directory without RUNNER_TEMP", func(t *testing.T) {
		base := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(base, "real"), 0o700))
		link := filepath.Join(base, "link")
		symlink(t, filepath.Join(base, "real"), link)
		t.Setenv("RUNNER_TEMP", "")

		_, _, err := Check(filepath.Join(link, "summary.md"))
		require.NoError(t, err)
	})
}
