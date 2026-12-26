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
	root, outside := filepath.Join(dir, "repo"), filepath.Join(dir, "outside")
	for _, folder := range []string{root, outside} {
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
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
	}
	for _, name := range []string{"out.yaml", "abs.yaml", filepath.Join("outdir", "app.yaml")} {
		_, err := ReadManifestInRoot(root, name)
		assert.Error(t, err, name)
		// ReadManifest, for its callers, still follows the link.
		_, err = ReadManifest(filepath.Join(root, name))
		assert.NoError(t, err, name)
	}
	for _, name := range []string{"in.yaml", filepath.Join("indir", "app.yaml")} {
		data, err := ReadManifestInRoot(root, name)
		require.NoError(t, err, name)
		assert.Equal(t, manifestInRoot, string(data), name)
	}
}
