package locationresolver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const manifestInRoot = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\n"

// ReadManifestInRoot reads what ReadManifest reads, and rejects what it
// rejects, for a path in the root.
func TestReadManifestInRootKeepsTheChecksOfReadManifest(t *testing.T) {
	t.Setenv(maxFileSizeEnvVar, "")
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "k8s"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "k8s", "app.yaml"), []byte(manifestInRoot), 0o600))

	data, err := ReadManifestInRoot(root, filepath.Join("k8s", "app.yaml"))
	require.NoError(t, err)
	assert.Equal(t, manifestInRoot, string(data))

	_, err = ReadManifestInRoot(root, "k8s")
	assert.ErrorIs(t, err, ErrManifestNotRegular)

	_, err = ReadManifestInRoot(root, "missing.yaml")
	assert.ErrorIs(t, err, os.ErrNotExist)

	t.Setenv(maxFileSizeEnvVar, "10")
	_, err = ReadManifestInRoot(root, filepath.Join("k8s", "app.yaml"))
	assert.ErrorIs(t, err, ErrManifestTooLarge)
	_, err = ReadManifest(filepath.Join(root, "k8s", "app.yaml"))
	assert.ErrorIs(t, err, ErrManifestTooLarge)
}

// A path, or a symbolic link on its way, that leads out of the root is not
// read. A link that stays in the root is.
func TestReadManifestInRootReadsNothingOutOfTheRoot(t *testing.T) {
	dir := t.TempDir()
	root, outside, sibling := filepath.Join(dir, "repo"), filepath.Join(dir, "outside"), filepath.Join(dir, "repo-other")
	for _, folder := range []string{root, outside, sibling} {
		require.NoError(t, os.Mkdir(folder, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(folder, "app.yaml"), []byte(manifestInRoot), 0o600))
	}

	_, err := ReadManifestInRoot(root, filepath.Join("..", "outside", "app.yaml"))
	assert.Error(t, err)
	_, err = ReadManifestInRoot(root, filepath.Join(outside, "app.yaml"))
	assert.Error(t, err)

	links := map[string]string{
		"out.yaml": filepath.Join("..", "outside", "app.yaml"),
		"abs.yaml": filepath.Join(outside, "app.yaml"),
		"outdir":   filepath.Join("..", "outside"),
		"in.yaml":  "app.yaml",
		"indir":    ".",
		// An absolute link that stays in the root, written with the root's
		// path, which t.TempDir reaches through a link on macOS.
		"absin.yaml": filepath.Join(root, "app.yaml"),
		"absindir":   root,
		// A folder whose name starts with the root's is not in it.
		"sibling.yaml":    filepath.Join(sibling, "app.yaml"),
		"relsibling.yaml": filepath.Join("..", "repo-other", "app.yaml"),
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
	}
	for _, name := range []string{"out.yaml", "abs.yaml", filepath.Join("outdir", "app.yaml"), "sibling.yaml", "relsibling.yaml"} {
		_, err := ReadManifestInRoot(root, name)
		assert.Error(t, err, name)
		// ReadManifest, for its callers, still follows the link.
		_, err = ReadManifest(filepath.Join(root, name))
		assert.NoError(t, err, name)
	}
	for _, name := range []string{"in.yaml", filepath.Join("indir", "app.yaml"), "absin.yaml", filepath.Join("absindir", "app.yaml")} {
		data, err := ReadManifestInRoot(root, name)
		require.NoError(t, err, name)
		assert.Equal(t, manifestInRoot, string(data), name)
	}
}

// A root reached through a link is the folder the link points to: absolute
// links in it, written with either path of the root, stay in it.
func TestReadManifestInRootThroughALinkedRoot(t *testing.T) {
	dir := t.TempDir()
	physical, root := filepath.Join(dir, "repo"), filepath.Join(dir, "link")
	require.NoError(t, os.MkdirAll(filepath.Join(physical, "real"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(physical, "real", "app.yaml"), []byte(manifestInRoot), 0o600))
	if err := os.Symlink(physical, root); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}
	require.NoError(t, os.Symlink(filepath.Join(root, "real", "app.yaml"), filepath.Join(physical, "lexical.yaml")))
	require.NoError(t, os.Symlink(filepath.Join(physical, "real"), filepath.Join(physical, "k8s")))

	for _, name := range []string{filepath.Join("real", "app.yaml"), "lexical.yaml", filepath.Join("k8s", "app.yaml")} {
		data, err := ReadManifestInRoot(root, name)
		require.NoError(t, err, name)
		assert.Equal(t, manifestInRoot, string(data), name)
	}
	// The link's own folder is not in the root.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.yaml"), []byte(manifestInRoot), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(dir, "app.yaml"), filepath.Join(physical, "up.yaml")))
	_, err := ReadManifestInRoot(root, "up.yaml")
	assert.Error(t, err)
}
