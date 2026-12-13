//go:build unix

package watch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fsnotify/fsnotify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileWatcherDirectManifestReadAccess(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root can read the manifest regardless of its mode")
	}

	root := t.TempDir()
	manifest := filepath.Join(root, "pod.yaml")
	sibling := filepath.Join(root, "other.yaml")
	write(t, manifest, "kind: Pod\n")
	write(t, sibling, "kind: Pod\n")
	require.NoError(t, os.Chmod(manifest, 0o000))
	readable, _ := dependencyAccess(manifest, false)
	require.False(t, readable, "fixture must deny read access")

	w, err := newFileWatcher(manifest, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)
	deliver := func(path string, op fsnotify.Op, want bool, step string) {
		t.Helper()
		require.NoError(t, w.handle(fsnotify.Event{Name: path, Op: op}))
		select {
		case <-w.Changes():
			assert.True(t, want, step)
		default:
			assert.False(t, want, step)
		}
		assert.Empty(t, w.Changes(), "only one notification per event")
	}

	require.NoError(t, os.Chmod(manifest, 0o600))
	deliver(manifest, fsnotify.Chmod, true, "restoring access must schedule a scan")
	deliver(manifest, fsnotify.Chmod, false, "unchanged access must not schedule a scan")
	require.NoError(t, os.Chmod(manifest, 0o400))
	deliver(manifest, fsnotify.Chmod, false, "a mode change that preserves read access must not schedule a scan")
	require.NoError(t, os.Chmod(sibling, 0o000))
	deliver(sibling, fsnotify.Chmod, false, "a sibling must not schedule a scan")
	require.NoError(t, os.Chmod(manifest, 0o000))
	deliver(manifest, fsnotify.Chmod, true, "revoking access must schedule a scan")

	replacement := filepath.Join(root, "replacement.yaml")
	write(t, replacement, "kind: Pod\n")
	require.NoError(t, os.Rename(replacement, manifest))
	deliver(manifest, fsnotify.Create, true, "replacing the manifest must schedule a scan")
	deliver(manifest, fsnotify.Chmod, false, "the replacement's access must already be tracked")
	deliver(manifest, fsnotify.Write, true, "writing the manifest must schedule a scan")
	require.NoError(t, os.Rename(manifest, replacement))
	deliver(manifest, fsnotify.Rename, true, "renaming the manifest must schedule a scan")
	require.NoError(t, os.Rename(replacement, manifest))
	deliver(manifest, fsnotify.Create, true, "recreating the manifest must schedule a scan")
	require.NoError(t, os.Remove(manifest))
	deliver(manifest, fsnotify.Remove, true, "removing the manifest must schedule a scan")
	deliver(manifest, fsnotify.Chmod, false, "a stale attribute event must not schedule a scan")
}
