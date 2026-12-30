//go:build unix

package imagescan

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImagescan_RejectsFIFOAndNonRegularFilesWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "image-pipe")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))

	assert.False(t, hasExistingLocalRegularFile(fifoPath), "FIFO must not be treated as a regular file")

	doneRecognized := make(chan bool, 1)
	go func() {
		doneRecognized <- isRecognizedImageArchiveFile(fifoPath)
	}()
	select {
	case res := <-doneRecognized:
		assert.False(t, res, "FIFO must not be recognized as an image archive")
	case <-time.After(2 * time.Second):
		t.Fatal("isRecognizedImageArchiveFile blocked on FIFO")
	}

	svc := &Service{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	t.Chdir(dir)
	for _, input := range []string{"image:" + fifoPath, "local-file:" + fifoPath, "sbom:" + fifoPath, "purl:" + fifoPath, "image-pipe"} {
		doneScan := make(chan error, 1)
		go func(in string) {
			_, err := svc.Scan(ctx, in, RegistryCredentials{}, nil, nil)
			doneScan <- err
		}(input)
		select {
		case err := <-doneScan:
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not a regular file or directory")
		case <-time.After(2 * time.Second):
			t.Fatalf("Service.Scan(%q) blocked on FIFO input", input)
		}
	}

	t.Run("daemon scheme preserves unprefixed reference when local directory collides", func(t *testing.T) {
		collidingDir := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(collidingDir, "nginx"), 0o755))
		t.Chdir(collidingDir)

		shortCtx, shortCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shortCancel()

		_, scanErr := svc.Scan(shortCtx, "docker:nginx", RegistryCredentials{}, nil, nil)
		require.Error(t, scanErr)
		assert.NotContains(t, scanErr.Error(), "not a regular file or directory")
	})
}
