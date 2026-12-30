package pathcontainment

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveBaseDir_CanonicalizesAndRejectsInvalidTargets(t *testing.T) {
	skipOnWindowsSymlink(t)
	root := t.TempDir()
	realParent := filepath.Join(root, "real")
	realChild := filepath.Join(realParent, "child")
	require.NoError(t, os.MkdirAll(realChild, 0o750))

	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(realChild, link))

	canonChild, err := filepath.EvalSymlinks(realChild)
	require.NoError(t, err)
	canonParent, err := filepath.EvalSymlinks(realParent)
	require.NoError(t, err)

	resolved, err := ResolveBaseDir(realChild)
	require.NoError(t, err)
	assert.Equal(t, canonChild, resolved)

	resolved, err = ResolveBaseDir(link)
	require.NoError(t, err)
	assert.Equal(t, canonChild, resolved, "a symlink must resolve to its target directory")

	resolved, err = ResolveBaseDir(link + string(filepath.Separator) + "..")
	require.NoError(t, err)
	assert.Equal(t, canonParent, resolved, "parent traversal must use the physical parent of the symlink target")

	_, err = ResolveBaseDir("")
	assert.ErrorIs(t, err, ErrInvalidPath)

	_, err = ResolveBaseDir(root + "\x00")
	assert.ErrorIs(t, err, ErrInvalidPath)

	_, err = ResolveBaseDir(filepath.Join(root, "missing"))
	require.Error(t, err)

	dataFile := filepath.Join(realChild, "fleet.yaml")
	require.NoError(t, os.WriteFile(dataFile, []byte("kind: FleetConfig"), 0o600))
	_, err = ResolveBaseDir(dataFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a directory")

	linkToFile := filepath.Join(root, "link-to-file")
	require.NoError(t, os.Symlink(dataFile, linkToFile))
	_, err = ResolveBaseDir(linkToFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a directory")
}

func TestResolveBaseDir_RelativePathBecomesAbsolute(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	require.NoError(t, os.Mkdir("nested", 0o750))

	realTmp, err := filepath.EvalSymlinks(tmp)
	require.NoError(t, err)

	resolved, err := ResolveBaseDir("nested")
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(resolved))
	assert.Equal(t, filepath.Join(realTmp, "nested"), resolved)
}

func TestResolveContainedPath_MissingTailParentTraversal(t *testing.T) {
	base := t.TempDir()
	manifests := filepath.Join(base, "manifests")
	require.NoError(t, os.MkdirAll(manifests, 0o750))

	canonBase, err := filepath.EvalSymlinks(base)
	require.NoError(t, err)
	canonManifests, err := filepath.EvalSymlinks(manifests)
	require.NoError(t, err)

	t.Run("single missing component is cancelled by parent", func(t *testing.T) {
		resolved, err := ResolveContainedPath(base, "manifests/missing/../new.yaml")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(canonManifests, "new.yaml"), resolved)
	})

	t.Run("multiple missing components unwind one at a time", func(t *testing.T) {
		resolved, err := ResolveContainedPath(base, "manifests/a/b/../../new.yaml")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(canonManifests, "new.yaml"), resolved)
	})

	t.Run("missing components can cancel back to an existing directory", func(t *testing.T) {
		resolved, err := ResolveContainedPath(base, "manifests/missing/..")
		require.NoError(t, err)
		assert.Equal(t, canonManifests, resolved)
	})

	t.Run("unwinding more missing components than present still cannot escape", func(t *testing.T) {
		_, err := ResolveContainedPath(base, "manifests/missing/../../../outside.yaml")
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrPathEscapesWorkspace), "expected ErrPathEscapesWorkspace, got %v", err)
	})

	t.Run("absolute target under base preserves missing tail", func(t *testing.T) {
		target := filepath.Join(canonBase, "manifests", "missing", "service.yaml")
		resolved, err := ResolveContainedPath(base, target)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(canonManifests, "missing", "service.yaml"), resolved)
	})
}

func TestIsPathContained_RejectsInvalidBaseAndMissingTargets(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file.yaml")
	require.NoError(t, os.WriteFile(file, []byte("content"), 0o600))

	assert.True(t, IsPathContained(dir, file))
	assert.False(t, IsPathContained(filepath.Join(dir, "missing"), file))
	assert.False(t, IsPathContained(file, file))
	assert.False(t, IsPathContained("", file))
	assert.False(t, IsPathContained(dir, ""))
}
