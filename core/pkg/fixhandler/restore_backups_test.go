package fixhandler

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestoreBackups_FromANestedBackupDirectory: the backup directory is built
// with filepath.Join, so on Windows it holds backslashes, which io/fs rejects.
// A failed publication must still put the previous overlay files back.
func TestRestoreBackups_FromANestedBackupDirectory(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()

	backupRelDir := filepath.Join(".staging", ".backup")
	require.NoError(t, root.MkdirAll(backupRelDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, backupRelDir, "base.yaml"), []byte("previous"), 0o600))

	require.NoError(t, restoreBackups(root, backupRelDir))

	restored, err := os.ReadFile(filepath.Join(dir, "base.yaml"))
	require.NoError(t, err)
	assert.Equal(t, "previous", string(restored))
}
