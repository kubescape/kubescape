//go:build unix

package cautils

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteFileAtomically_NonBlockingWhenReplacedWithFIFO(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(target, []byte("initial"), 0o600))

	origHook := atomicWriteBeforeMetadataOpenHook
	t.Cleanup(func() { atomicWriteBeforeMetadataOpenHook = origHook })
	atomicWriteBeforeMetadataOpenHook = func() {
		require.NoError(t, os.Remove(target))
		require.NoError(t, syscall.Mkfifo(target, 0o600))
	}

	err := WriteFileAtomically(target, []byte("updated"), 0o600)
	require.ErrorContains(t, err, "non-regular destination")
	assert.Empty(t, atomicTempFiles(t, target))
}

func TestAnchoredOutput_WriteAtomicallyIfNotExists_CleanupFailureReportsPublished(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory 0555 permissions during unlink")
	}

	dir := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })

	t.Run("linkAndRemoveTempInRoot reports published on remove failure", func(t *testing.T) {
		sub := filepath.Join(dir, "direct")
		require.NoError(t, os.Mkdir(sub, 0o750))
		t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })

		root, err := os.OpenRoot(sub)
		require.NoError(t, err)
		defer func() { _ = root.Close() }()

		temp, tempName, err := createTempInRoot(root, ".kubescape-output-", ".tmp")
		require.NoError(t, err)
		_, err = temp.Write([]byte("published payload"))
		require.NoError(t, err)
		require.NoError(t, temp.Close())

		origHook := atomicCommitAfterLinkHook
		t.Cleanup(func() { atomicCommitAfterLinkHook = origHook })
		atomicCommitAfterLinkHook = func() {
			require.NoError(t, os.Chmod(sub, 0o555))
		}

		published, commitErr := linkAndRemoveTempInRoot(root, tempName, "report.json")
		require.True(t, published)
		require.Error(t, commitErr)

		got, readErr := os.ReadFile(filepath.Join(sub, "report.json"))
		require.NoError(t, readErr)
		assert.Equal(t, "published payload", string(got))
	})

	if runtime.GOOS != "linux" {
		t.Run("WriteAtomicallyIfNotExists wraps ErrOutputPublishedCleanupFailed", func(t *testing.T) {
			sub := filepath.Join(dir, "wrapped")
			require.NoError(t, os.Mkdir(sub, 0o750))
			t.Cleanup(func() { _ = os.Chmod(sub, 0o750) })

			target := filepath.Join(sub, "report.json")
			anchored, err := OpenAnchoredOutput(target)
			require.NoError(t, err)
			defer func() { _ = anchored.Close() }()

			origHook := atomicCommitAfterLinkHook
			t.Cleanup(func() { atomicCommitAfterLinkHook = origHook })
			atomicCommitAfterLinkHook = func() {
				require.NoError(t, os.Chmod(sub, 0o555))
			}

			err = anchored.WriteAtomicallyIfNotExists([]byte("published report"), 0o600)
			require.ErrorIs(t, err, ErrOutputPublishedCleanupFailed)
			assert.NotErrorIs(t, err, os.ErrExist)

			got, readErr := os.ReadFile(target)
			require.NoError(t, readErr)
			assert.Equal(t, "published report", string(got))
		})
	}
}
