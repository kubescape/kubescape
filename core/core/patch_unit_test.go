package core

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildPatchExportOCI(t *testing.T) {
	t.Run("requires output path", func(t *testing.T) {
		_, _, err := buildPatchExport("oci", "", "example.test/app:patched")
		require.ErrorContains(t, err, "output-path must be provided")
	})

	t.Run("creates parent directories and output file", func(t *testing.T) {
		outputPath := filepath.Join(t.TempDir(), "nested", "patched.tar")
		entry, pipeReader, err := buildPatchExport("oci", outputPath, "example.test/app:patched")
		require.NoError(t, err)
		assert.Nil(t, pipeReader)
		assert.Equal(t, "oci", entry.Type)
		assert.Equal(t, "example.test/app:patched", entry.Attrs["name"])

		writer, err := entry.Output(nil)
		require.NoError(t, err)
		_, err = writer.Write([]byte("image archive"))
		require.NoError(t, err)
		require.NoError(t, writer.Close())

		contents, err := os.ReadFile(outputPath)
		require.NoError(t, err)
		assert.Equal(t, []byte("image archive"), contents)
	})
}

func TestBuildPatchExportLocal(t *testing.T) {
	_, _, err := buildPatchExport("local", "", "example.test/app:patched")
	require.ErrorContains(t, err, "output-path must be provided")

	outputPath := filepath.Join(t.TempDir(), "rootfs")
	entry, pipeReader, err := buildPatchExport("local", outputPath, "example.test/app:patched")
	require.NoError(t, err)
	assert.Nil(t, pipeReader)
	assert.Equal(t, "local", entry.Type)
	assert.Equal(t, outputPath, entry.OutputDir)
}

func TestDockerLoad(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping shell script wrapper test on Windows")
	}
	tests := []struct {
		name       string
		scriptBody string
		wantError  string
	}{
		{name: "success", scriptBody: "#!/bin/sh\ncat >/dev/null\n"},
		{name: "failure includes command output", scriptBody: "#!/bin/sh\ncat >/dev/null\necho load-rejected >&2\nexit 7\n", wantError: "load-rejected"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			binDir := t.TempDir()
			dockerPath := filepath.Join(binDir, "docker")
			require.NoError(t, os.WriteFile(dockerPath, []byte(test.scriptBody), 0o600))
			require.NoError(t, os.Chmod(dockerPath, 0o700))
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			err := dockerLoad(context.Background(), bytes.NewBufferString("image archive"))
			if test.wantError == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "docker load failed")
			assert.ErrorContains(t, err, test.wantError)
		})
	}
}

func TestTryParseScanReport(t *testing.T) {
	report := `{
		"matches": [{
			"vulnerability": {"id": "CVE-2026-0001", "fix": {"state": "fixed", "versions": ["3.0.1"]}},
			"artifact": {"name": "openssl", "version": "3.0.0", "language": ""}
		}],
		"source": {"target": {"architecture": "amd64"}},
		"distro": {"name": "ubuntu", "version": "24.04"},
		"descriptor": {"name": "grype"}
	}`
	path := filepath.Join(t.TempDir(), "grype.json")
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))

	manifest, err := tryParseScanReport(path)
	require.NoError(t, err)
	assert.Equal(t, "ubuntu", manifest.Metadata.OS.Type)
	assert.Equal(t, "24.04", manifest.Metadata.OS.Version)
	assert.Equal(t, "amd64", manifest.Metadata.Config.Arch)
	require.Len(t, manifest.OSUpdates, 1)
	assert.Equal(t, "openssl", manifest.OSUpdates[0].Name)
	assert.Equal(t, "3.0.0", manifest.OSUpdates[0].InstalledVersion)
	assert.Equal(t, "3.0.1", manifest.OSUpdates[0].FixedVersion)
	assert.Equal(t, "CVE-2026-0001", manifest.OSUpdates[0].VulnerabilityID)
}

// TestResolveBuildkitOpts guards against a regression where bkOpts.Addr was
// never populated from the --address flag, so buildkit.NewClient always saw
// an empty Addr and silently ignored the endpoint the user asked for.
func TestResolveBuildkitOpts(t *testing.T) {
	t.Run("fills Addr from buildkitAddr when unset", func(t *testing.T) {
		got := resolveBuildkitOpts("tcp://remote-buildkit:1234", buildkit.Opts{})
		assert.Equal(t, "tcp://remote-buildkit:1234", got.Addr)
	})

	t.Run("empty buildkitAddr (the flag's default) leaves Addr empty for auto-detection", func(t *testing.T) {
		got := resolveBuildkitOpts("", buildkit.Opts{})
		assert.Equal(t, "", got.Addr)
	})

	t.Run("does not override an already-set Addr", func(t *testing.T) {
		got := resolveBuildkitOpts("tcp://remote-buildkit:1234", buildkit.Opts{Addr: "tcp://explicit:5678"})
		assert.Equal(t, "tcp://explicit:5678", got.Addr)
	})

	t.Run("other bkOpts fields are preserved", func(t *testing.T) {
		got := resolveBuildkitOpts("tcp://remote-buildkit:1234", buildkit.Opts{
			CACertPath: "/ca.pem",
			CertPath:   "/cert.pem",
			KeyPath:    "/key.pem",
		})
		assert.Equal(t, "tcp://remote-buildkit:1234", got.Addr)
		assert.Equal(t, "/ca.pem", got.CACertPath)
		assert.Equal(t, "/cert.pem", got.CertPath)
		assert.Equal(t, "/key.pem", got.KeyPath)
	})
}

func TestPatchWithContextRejectsInvalidReport(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "invalid.json")
	require.NoError(t, os.WriteFile(reportPath, []byte("not-json"), 0o600))

	err := patchWithContext(
		context.Background(),
		"unused-buildkit-address",
		"nginx:latest",
		reportPath,
		"nginx:patched",
		filepath.Join(t.TempDir(), "working"),
		"image",
		"",
		buildkit.Opts{},
	)
	require.ErrorContains(t, err, "invalid character")
}

func TestCopaPatchReturnsEarlyErrors(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "invalid.json")
	require.NoError(t, os.WriteFile(reportPath, []byte("not-json"), 0o600))

	err := copaPatch(
		context.Background(),
		5*time.Second,
		"unused-buildkit-address",
		"nginx:latest",
		reportPath,
		"nginx:patched",
		filepath.Join(t.TempDir(), "working"),
		"image",
		"",
		buildkit.Opts{},
	)
	require.ErrorContains(t, err, "invalid character")
}

func TestBuildPatchedImageName_DigestPinned(t *testing.T) {
	tests := []struct {
		name       string
		image      string
		patchedTag string
		want       string
		wantErr    string
	}{
		{
			name:       "tagged image",
			image:      "nginx:1.22",
			patchedTag: "1.22-patched",
			want:       "docker.io/library/nginx:1.22-patched",
		},
		{
			name:       "digest-pinned image",
			image:      "nginx@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			patchedTag: "patched",
			want:       "docker.io/library/nginx:patched",
		},
		{
			name:       "tagged and digest-pinned image",
			image:      "nginx:1.22@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			patchedTag: "patched",
			want:       "docker.io/library/nginx:patched",
		},
		{
			name:       "custom registry with digest",
			image:      "quay.io/myorg/myapp@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			patchedTag: "patched",
			want:       "quay.io/myorg/myapp:patched",
		},
		{
			name:       "empty patched tag fails",
			image:      "nginx:1.22",
			patchedTag: "",
			wantErr:    "patched image tag cannot be empty",
		},
		{
			name:       "invalid image reference",
			image:      "://invalid",
			patchedTag: "patched",
			wantErr:    "failed to parse image reference",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildPatchedImageName(tc.image, tc.patchedTag)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

func TestRunWithTimeoutGrace(t *testing.T) {
	t.Run("completes successfully before timeout", func(t *testing.T) {
		err := runWithTimeoutGrace(context.Background(), time.Second, time.Second, func(ctx context.Context) error {
			return nil
		})
		require.NoError(t, err)
	})

	t.Run("returns worker error unchanged before timeout", func(t *testing.T) {
		workerErr := errors.New("invalid image manifest")
		err := runWithTimeoutGrace(context.Background(), time.Second, time.Second, func(ctx context.Context) error {
			return workerErr
		})
		require.ErrorIs(t, err, workerErr)
	})

	t.Run("returns nil when worker succeeds concurrently with cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		for range 25 {
			err := runWithTimeoutGrace(ctx, time.Second, time.Second, func(ctx context.Context) error {
				return nil
			})
			require.NoError(t, err)
		}
	})

	t.Run("timeout with early cleanup returns promptly and preserves DeadlineExceeded", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cleanupDone := make(chan struct{})
		done := make(chan error, 1)
		received := false
		t.Cleanup(func() {
			cancel()
			<-cleanupDone
			if !received {
				<-done
			}
		})

		// Use a 5s gracePeriod so returning within 2s proves early return after
		// cleanup without relying on a tight wall-clock bound.
		go func() {
			done <- runWithTimeoutGrace(ctx, 10*time.Millisecond, 5*time.Second, func(timeoutCtx context.Context) error {
				<-timeoutCtx.Done()
				close(cleanupDone)
				return errors.New("transport closed without wrapping context error")
			})
		}()

		<-cleanupDone
		var err error
		select {
		case err = <-done:
			received = true
		case <-time.After(2 * time.Second):
			t.Fatal("runWithTimeoutGrace did not return promptly after cleanup completed (waited toward 5s grace period)")
		}
		require.Error(t, err)
		assert.Contains(t, err.Error(), "patch exceeded timeout")
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("cancellation with early cleanup returns promptly and preserves Canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		cleanupDone := make(chan struct{})
		done := make(chan error, 1)
		received := false
		t.Cleanup(func() {
			cancel()
			<-cleanupDone
			if !received {
				<-done
			}
		})

		go func() {
			done <- runWithTimeoutGrace(ctx, 5*time.Second, 5*time.Second, func(timeoutCtx context.Context) error {
				close(started)
				<-timeoutCtx.Done()
				close(cleanupDone)
				return errors.New("aborted without wrapping context error")
			})
		}()

		<-started
		cancel()
		<-cleanupDone
		var err error
		select {
		case err = <-done:
			received = true
		case <-time.After(2 * time.Second):
			t.Fatal("runWithTimeoutGrace did not return promptly after cleanup completed (waited toward 5s grace period)")
		}
		require.Error(t, err)
		assert.Contains(t, err.Error(), "patch canceled")
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("race with already-canceled context and non-wrapping worker error preserves cause", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		for range 25 {
			err := runWithTimeoutGrace(ctx, time.Second, time.Second, func(timeoutCtx context.Context) error {
				return errors.New("non-context worker error")
			})
			require.Error(t, err)
			assert.ErrorIs(t, err, context.Canceled)
		}
	})

	// Not parallel: overrides the package-level runWithTimeoutGraceWorkerDone hook.
	t.Run("grace expiry returns on stalled worker and buffered channel lets wrapper goroutine exit", func(t *testing.T) {
		started := make(chan struct{})
		releaseWorker := make(chan struct{})
		wrapperExited := make(chan struct{})

		origWorkerDone := runWithTimeoutGraceWorkerDone
		t.Cleanup(func() { runWithTimeoutGraceWorkerDone = origWorkerDone })
		runWithTimeoutGraceWorkerDone = func() { close(wrapperExited) }

		err := runWithTimeoutGrace(context.Background(), 10*time.Millisecond, 20*time.Millisecond, func(ctx context.Context) error {
			close(started)
			<-releaseWorker
			return errors.New("late worker error")
		})
		<-started
		require.Error(t, err)
		assert.Contains(t, err.Error(), "patch exceeded timeout")
		assert.ErrorIs(t, err, context.DeadlineExceeded)

		// The hook runs after the wrapper's send on ch, so the goroutine can no longer block.
		close(releaseWorker)
		select {
		case <-wrapperExited:
		case <-time.After(2 * time.Second):
			t.Fatal("wrapper goroutine did not exit after grace expiry (blocked sending result?)")
		}
	})
}
