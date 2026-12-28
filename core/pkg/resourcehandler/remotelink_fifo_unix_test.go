//go:build unix && !aix && !illumos && !solaris

package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
)

// Whoever opens a FIFO with no writer waits, so a scan that returns never
// opened the Chart.yaml that leads to one outside the clone. A file that never
// ends, such as /dev/zero, is reached the same way. The FIFO is released on
// cleanup in case a regression is left waiting.
func TestChartFileOutsideClonedRepositoryIsNotOpened(t *testing.T) {
	outside := t.TempDir()
	t.Setenv("TMPDIR", outside) // the clone is made next to the FIFO
	fifo := filepath.Join(outside, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})
	serveRepository(t, func(dir string) {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "chart", "templates"), 0o750))
		require.NoError(t, os.Symlink("../../fifo", filepath.Join(dir, "chart", "Chart.yaml")))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "chart", "templates", "pod.yaml"), []byte(singlePodManifest), 0o600))
	})

	const (
		repository = "https://github.com/kubescape/kubescape"
		chart      = "https://github.com/kubescape/kubescape/tree/main/chart"
	)
	type scan struct {
		skipped []cautils.SkippedManifest
		err     error
	}
	// The workspace holds the clone and the FIFO: only the clone keeps the
	// Chart.yaml from the FIFO.
	for name, tt := range map[string]struct {
		link      string
		workspace []string
		wantErr   error
	}{
		"repository":                {link: repository},
		"chart":                     {link: chart, wantErr: pathcontainment.ErrPathEscapesWorkspace},
		"repository in a workspace": {link: repository, workspace: []string{outside}},
		"chart in a workspace":      {link: chart, workspace: []string{outside}, wantErr: pathcontainment.ErrPathEscapesWorkspace},
	} {
		t.Run(name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{tt.link}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			info, err := os.Stat(filepath.Join(cautils.GetClonedPath(tt.link), "chart", "Chart.yaml"))
			require.NoError(t, err, "the symlink must lead to the FIFO")
			require.NotZero(t, info.Mode()&os.ModeNamedPipe, "the symlink must lead to the FIFO")

			done := make(chan scan, 1)
			go func() {
				_, _, skipped, err := getResourcesFromPath(context.Background(), tt.link, cautils.HelmValueOptions{}, nil, tt.workspace...)
				done <- scan{skipped: skipped, err: err}
			}()

			select {
			case got := <-done:
				if tt.wantErr != nil {
					require.ErrorIs(t, got.err, tt.wantErr)
					return
				}
				require.NoError(t, got.err)
				require.Len(t, got.skipped, 2)
				reasons := map[string]string{}
				for _, skipped := range got.skipped {
					reasons[skipped.Path] = skipped.Reason
				}
				assert.Contains(t, reasons[filepath.Join(cautils.GetClonedPath(tt.link), "chart")], "outside workspace root")
				assert.Contains(t, reasons[filepath.Join(cautils.GetClonedPath(tt.link), "chart", "templates", "pod.yaml")], "its chart was not rendered")
			case <-time.After(5 * time.Second):
				t.Fatal("the scan opened the Chart.yaml that leads out of the clone")
			}
		})
	}
}
