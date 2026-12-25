package webhook

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWriteWebhookOutput_UnresolvedIntermediateSymlink covers #7062: an output
// path that goes through a symlink whose target does not exist yet. Where it
// lands depends on directories MkdirAll would create, so it is refused before
// any directory is created.
func TestWriteWebhookOutput_UnresolvedIntermediateSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves \"..\" lexically before following symlinks")
	}
	const originalPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"

	t.Run("refused without creating the symlink target", func(t *testing.T) {
		root := t.TempDir()
		t.Chdir(root)
		require.NoError(t, os.MkdirAll("real", 0o755))
		realPod := filepath.Join("real", "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalPod), 0o600))
		if err := os.Symlink(filepath.Join(root, "real", "new"), "link"); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		err := writeWebhookOutput(sampleReport(root), "json", "real/new/../../link/../pod.yaml", false, []string{realPod}, nil, nil)
		require.Error(t, err)

		_, statErr := os.Lstat(filepath.Join(root, "real", "new"))
		assert.ErrorIs(t, statErr, os.ErrNotExist, "the failed write must not leave real/new behind")
		kept, readErr := os.ReadFile(realPod)
		require.NoError(t, readErr)
		assert.Equal(t, originalPod, string(kept))
		assert.ErrorContains(t, err, "whose target does not exist")
	})

	// #7082: a trailing separator or "." after the dangling symlink still makes
	// MkdirAll walk through it, so these are refused before any mkdir as well.
	for _, suffix := range []string{"/", "/."} {
		t.Run("refused with trailing "+suffix, func(t *testing.T) {
			root := t.TempDir()
			t.Chdir(root)
			require.NoError(t, os.MkdirAll("real", 0o755))
			if err := os.Symlink(filepath.Join(root, "real", "new"), "link"); err != nil {
				t.Skipf("symlinks not supported: %v", err)
			}

			err := writeWebhookOutput(sampleReport(root), "json", "real/new/../../link"+suffix, false, nil, nil, nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, errUnresolvedOutputSymlink)

			_, statErr := os.Lstat(filepath.Join(root, "real", "new"))
			assert.ErrorIs(t, statErr, os.ErrNotExist, "the failed write must not leave real/new behind")
		})
	}

	t.Run("final dangling symlink without a suffix keeps the existing refusal", func(t *testing.T) {
		root := t.TempDir()
		t.Chdir(root)
		require.NoError(t, os.MkdirAll("real", 0o755))
		if err := os.Symlink(filepath.Join(root, "real", "report.json"), "link"); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		err := writeWebhookOutput(sampleReport(root), "json", "link", false, nil, nil, nil)
		require.Error(t, err)
		assert.NotErrorIs(t, err, errUnresolvedOutputSymlink)
		assert.ErrorContains(t, err, "refusing to write through symlink")
	})

	t.Run("missing plain directories are still created", func(t *testing.T) {
		root := t.TempDir()
		t.Chdir(root)
		require.NoError(t, writeWebhookOutput(sampleReport(root), "json", "out/nested/report.json", false, nil, nil, nil))
		_, err := os.Stat(filepath.Join(root, "out", "nested", "report.json"))
		require.NoError(t, err)
	})

	t.Run("symlink to an existing directory still works", func(t *testing.T) {
		root := t.TempDir()
		t.Chdir(root)
		require.NoError(t, os.MkdirAll("reports", 0o755))
		if err := os.Symlink(filepath.Join(root, "reports"), "link"); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		require.NoError(t, writeWebhookOutput(sampleReport(root), "json", "link/new/report.json", false, nil, nil, nil))
		_, err := os.Stat(filepath.Join(root, "reports", "new", "report.json"))
		require.NoError(t, err)
	})
}
