package predict

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteOutput_RejectsSymlinkThroughMissingParentBeforeCreatingDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(target, []byte("keep me"), 0o600))
	alias := filepath.Join(dir, "alias.yaml")
	if err := os.Symlink(rawJoinPath("new", "..", "pod.yaml"), alias); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
	missing := filepath.Join(dir, "new")
	output := rawJoinPath(missing, "..", "alias.yaml")

	err := writeOutput(sampleResult(), "json", output, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to write output to symlink")

	data, readErr := os.ReadFile(target)
	require.NoError(t, readErr)
	assert.Equal(t, "keep me", string(data))
	_, statErr := os.Stat(missing)
	assert.True(t, os.IsNotExist(statErr), "rejected output must not create directories")
}

func TestWriteOutput_AllowsAliasThroughMissingDirectoryThatWillBeCreated(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o750))
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(rawJoinPath("new", "..", "real"), alias); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
	missing := filepath.Join(dir, "new")
	output := rawJoinPath(missing, "..", "alias", "report.json")

	err := writeOutput(sampleResult(), "json", output, false)
	require.NoError(t, err)

	data, readErr := os.ReadFile(filepath.Join(realDir, "report.json"))
	require.NoError(t, readErr)
	assert.NotEmpty(t, data)
	if runtime.GOOS != "windows" {
		_, statErr := os.Stat(missing)
		require.NoError(t, statErr, "successful write should leave the directory MkdirAll created")
	}
}

func TestWriteOutput_RejectsFinalSymlinkBehindFutureDirectoryBeforeCreatingDirectory(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o750))
	target := filepath.Join(dir, "victim.txt")
	require.NoError(t, os.WriteFile(target, []byte("keep me"), 0o600))
	finalLink := filepath.Join(realDir, "report.json")
	if err := os.Symlink(target, finalLink); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(rawJoinPath("new", "..", "real"), alias); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
	missing := filepath.Join(dir, "new")
	output := rawJoinPath(missing, "..", "alias", "report.json")

	err := writeOutput(sampleResult(), "json", output, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to write output to symlink")

	data, readErr := os.ReadFile(target)
	require.NoError(t, readErr)
	assert.Equal(t, "keep me", string(data))
	_, statErr := os.Stat(missing)
	assert.True(t, os.IsNotExist(statErr), "rejected output must not create directories")
}

func TestWriteOutput_RejectsSymlinkAndNonRegularTargets(t *testing.T) {
	res := sampleResult()

	t.Run("rejects existing live symlink and preserves target content and permissions", func(t *testing.T) {
		tmpDir := t.TempDir()
		target := filepath.Join(tmpDir, "victim.txt")
		require.NoError(t, os.WriteFile(target, []byte("keep me"), 0o600))
		if runtime.GOOS != "windows" {
			require.NoError(t, os.Chmod(target, 0o644))
		}

		linkPath := filepath.Join(tmpDir, "out.json")
		if err := os.Symlink(target, linkPath); err != nil {
			if isPredictSymlinkPrivilegeError(err) {
				t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
			}
			require.NoError(t, err)
		}

		err := writeOutput(res, "json", linkPath, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")

		data, readErr := os.ReadFile(target)
		require.NoError(t, readErr)
		assert.Equal(t, "keep me", string(data))

		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(target)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
		}
	})

	t.Run("rejects dangling symlink without creating target", func(t *testing.T) {
		tmpDir := t.TempDir()
		missingTarget := filepath.Join(tmpDir, "never-created.json")
		linkPath := filepath.Join(tmpDir, "dangling.json")
		if err := os.Symlink(missingTarget, linkPath); err != nil {
			if isPredictSymlinkPrivilegeError(err) {
				t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
			}
			require.NoError(t, err)
		}

		err := writeOutput(res, "json", linkPath, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symlink")

		_, statErr := os.Lstat(missingTarget)
		assert.True(t, os.IsNotExist(statErr), "dangling symlink target must not be created")
	})

	t.Run("rejects existing directory as non-regular file", func(t *testing.T) {
		tmpDir := t.TempDir()
		dirTarget := filepath.Join(tmpDir, "outdir")
		require.NoError(t, os.MkdirAll(dirTarget, 0o750))

		err := writeOutput(res, "json", dirTarget, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "non-regular")
	})

	t.Run("rejects transient symlink swap before existing target open", func(t *testing.T) {
		tmpDir := t.TempDir()
		outputPath := filepath.Join(tmpDir, "report.json")
		require.NoError(t, os.WriteFile(outputPath, []byte("initial"), 0o600))

		victim := filepath.Join(tmpDir, "victim.txt")
		require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0o600))
		if runtime.GOOS != "windows" {
			require.NoError(t, os.Chmod(victim, 0o644))
		}

		var removeErr, symlinkErr error
		prevHook := beforeExistingPredictOutputOpen
		t.Cleanup(func() { beforeExistingPredictOutputOpen = prevHook })
		beforeExistingPredictOutputOpen = func(p string) {
			removeErr = os.Remove(p)
			if removeErr != nil {
				return
			}
			symlinkErr = os.Symlink(victim, p)
		}

		err := writeOutput(res, "json", outputPath, false)
		if isPredictSymlinkPrivilegeError(symlinkErr) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", symlinkErr)
		}
		require.NoError(t, removeErr)
		require.NoError(t, symlinkErr)
		assert.NotErrorIs(t, err, os.ErrNotExist)
		assertPredictSymlinkOpenRejected(t, err)

		data, readErr := os.ReadFile(victim)
		require.NoError(t, readErr)
		assert.Equal(t, "untouched", string(data))

		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(victim)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
		}
	})

	t.Run("rejects transient file replacement before existing target open", func(t *testing.T) {
		tmpDir := t.TempDir()
		outputPath := filepath.Join(tmpDir, "report.json")
		require.NoError(t, os.WriteFile(outputPath, []byte("initial"), 0o600))

		replacement := filepath.Join(tmpDir, "replacement.json")
		require.NoError(t, os.WriteFile(replacement, []byte("keep-replacement"), 0o600))

		var removeErr, renameErr error
		prevHook := beforeExistingPredictOutputOpen
		t.Cleanup(func() { beforeExistingPredictOutputOpen = prevHook })
		beforeExistingPredictOutputOpen = func(p string) {
			removeErr = os.Remove(p)
			if removeErr != nil {
				return
			}
			renameErr = os.Rename(replacement, p)
		}

		err := writeOutput(res, "json", outputPath, false)
		require.NoError(t, removeErr)
		require.NoError(t, renameErr)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changed path")

		data, readErr := os.ReadFile(outputPath)
		require.NoError(t, readErr)
		assert.Equal(t, "keep-replacement", string(data))
	})
}
