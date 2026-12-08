package fixhandler

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyManifestPathWithRoot_DetectsInRootSymlinkRedirect(t *testing.T) {
	skipOnWindowsSymlink(t)

	workspace := t.TempDir()
	manifests := filepath.Join(workspace, "manifests")
	require.NoError(t, os.Mkdir(manifests, 0o700))

	realFile := filepath.Join(manifests, "real.yaml")
	otherFile := filepath.Join(manifests, "other.yaml")
	linkFile := filepath.Join(manifests, "link.yaml")
	content := "apiVersion: apps/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  hostNetwork: true\n"
	require.NoError(t, os.WriteFile(realFile, []byte(content), 0o600))
	require.NoError(t, os.WriteFile(otherFile, []byte(content), 0o600))
	require.NoError(t, os.Symlink("real.yaml", linkFile))

	root, err := os.OpenRoot(workspace)
	require.NoError(t, err)
	defer root.Close()

	// Open real.yaml through resolved rel, while retaining linkFile as reportedPath.
	rel, err := pathRelativeToRoot(root, linkFile)
	require.NoError(t, err)
	f, err := root.OpenFile(rel, os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	snap, err := f.Stat()
	require.NoError(t, err)

	// Unchanged in-root symlink verifies cleanly.
	require.NoError(t, verifyManifestPathWithRoot(f, snap, root, linkFile))

	// Redirecting link.yaml to another in-root file must fail verification.
	require.NoError(t, os.Remove(linkFile))
	require.NoError(t, os.Symlink("other.yaml", linkFile))
	require.ErrorIs(t, verifyManifestPathWithRoot(f, snap, root, linkFile), errManifestChanged)

	// Redirecting link.yaml outside sourceRoot must also fail verification.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "evil.yaml")
	require.NoError(t, os.WriteFile(outsideFile, []byte(content), 0o600))
	require.NoError(t, os.Remove(linkFile))
	require.NoError(t, os.Symlink(outsideFile, linkFile))
	err = verifyManifestPathWithRoot(f, snap, root, linkFile)
	require.Error(t, err)
	assert.ErrorContains(t, err, "outside the opened source root")
}
