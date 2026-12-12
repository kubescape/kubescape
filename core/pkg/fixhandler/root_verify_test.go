package fixhandler

import (
	"context"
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

func TestVerifyManifestPathWithRoot_DetectsRootReplacement(t *testing.T) {
	skipOnWindowsSymlink(t)

	parent := t.TempDir()
	workspace := filepath.Join(parent, "workspace")
	manifests := filepath.Join(workspace, "manifests")
	require.NoError(t, os.MkdirAll(manifests, 0o700))

	content := "apiVersion: apps/v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\nspec:\n  hostNetwork: true\n"
	manifest := filepath.Join(manifests, "deploy.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(content), 0o600))

	outside := filepath.Join(parent, "outside")
	outsideManifests := filepath.Join(outside, "manifests")
	require.NoError(t, os.MkdirAll(outsideManifests, 0o700))
	outsideManifest := filepath.Join(outsideManifests, "deploy.yaml")
	require.NoError(t, os.WriteFile(outsideManifest, []byte(content), 0o600))

	root, err := os.OpenRoot(workspace)
	require.NoError(t, err)
	defer root.Close()

	h, toFix := buildHostNetworkFixHandler(t, workspace, filepath.Join("manifests", "deploy.yaml"), "", root)

	rel, err := pathRelativeToRoot(root, manifest)
	require.NoError(t, err)
	f, err := root.OpenFile(rel, os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	snap, err := f.Stat()
	require.NoError(t, err)

	// Rename workspace and replace its old pathname with a symlink to outside:
	// even though pathRelativeToRoot would resolve both to outside, verifyRootPath
	// must reject the changed root-path identity.
	require.NoError(t, os.Rename(workspace, filepath.Join(parent, "workspace-moved")))
	require.NoError(t, os.Symlink(outside, workspace))

	require.ErrorIs(t, verifyManifestPathWithRoot(f, snap, root, manifest), errManifestChanged)

	// Calling ApplyChanges after the root pathname was replaced must also fail
	// before opening or modifying the detached original directory.
	updated, errs := h.ApplyChanges(context.Background(), toFix)
	assert.Zero(t, updated)
	require.Len(t, errs, 1)
	assert.ErrorIs(t, errs[0], errManifestChanged)
}
