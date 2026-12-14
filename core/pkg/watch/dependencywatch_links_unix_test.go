//go:build unix

package watch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A retargeted link that kqueue does not report has to be caught by the
// timed readlink check: a Helm chart selected through "charts/current" must
// be reread when that link points elsewhere. The retarget below replaces the
// link under the same name with rename, so the test does not rely on a gap
// between a removal and a new link.
func TestCheckDependencyLinksNoticesRetargetedSymlink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	link := filepath.Join(dir, "current")
	first := filepath.Join(dir, "chart-v1")
	second := filepath.Join(dir, "chart-v2")
	require.NoError(t, os.Symlink(first, link))

	var notified []string
	watcher := &FileWatcher{
		changes:         make(chan struct{}, 1),
		dependencyLinks: map[string]string{link: first},
		signalHook:      func(path string) { notified = append(notified, path) },
	}

	watcher.checkDependencyLinks()
	require.Empty(t, notified, "an unchanged link is not a change")
	require.Equal(t, first, watcher.dependencyLinks[link])
	require.NotNil(t, watcher.dependencyLinkCheck, "the check is timed again after it runs")

	// rename replaces the link atomically: there is no moment without a link.
	replacement := filepath.Join(dir, "current-new")
	require.NoError(t, os.Symlink(second, replacement))
	require.NoError(t, os.Rename(replacement, link))
	watcher.checkDependencyLinks()
	require.Equal(t, []string{link}, notified, "the retargeted link is reported once")
	require.Equal(t, second, watcher.dependencyLinks[link])
	<-watcher.changes

	watcher.checkDependencyLinks()
	require.Equal(t, []string{link}, notified, "an unchanged link is not reported again")

	require.NoError(t, os.Remove(link))
	watcher.checkDependencyLinks()
	require.Equal(t, []string{link, link}, notified, "a removed link is reported and reread")
	require.Equal(t, "", watcher.dependencyLinks[link])
	<-watcher.changes

	watcher.checkDependencyLinks()
	require.Len(t, notified, 2, "a still missing link is not reported again")
}
