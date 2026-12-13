//go:build unix

package watch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fsnotify/fsnotify"
	"github.com/stretchr/testify/require"
)

func TestFileWatcherDirectManifestReadAccessAfterOverflow(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root can read the manifest regardless of its mode")
	}

	manifest := filepath.Join(t.TempDir(), "pod.yaml")
	write(t, manifest, "kind: Pod\n")
	w, err := newFileWatcher(manifest, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)

	// Overflow lost the event that revoked read access. The recovery scan
	// already has a notification and runs while the manifest is unreadable.
	require.NoError(t, os.Chmod(manifest, 0o000))
	readable, _ := dependencyAccess(manifest, false)
	require.False(t, readable, "fixture must deny read access")
	require.NoError(t, w.handleError(fsnotify.ErrEventOverflow))
	require.Len(t, w.Changes(), 1, "overflow recovery must schedule a scan")
	<-w.Changes()

	require.NoError(t, os.Chmod(manifest, 0o600))
	event := fsnotify.Event{Name: manifest, Op: fsnotify.Chmod}
	require.NoError(t, w.handle(event))
	require.Len(t, w.Changes(), 1, "restoring read access after overflow must schedule a scan")
	<-w.Changes()
	require.NoError(t, w.handle(event))
	require.Empty(t, w.Changes(), "unchanged read access must not schedule a scan")
}
