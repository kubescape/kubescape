//go:build unix && !aix && !illumos && !solaris

package cautils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
)

// A FIFO with no writer blocks a plain open forever, so the call runs under a
// deadline, and the FIFO is released on cleanup in case a regression hangs it.
func TestReadHelmTemplateFile_FIFOWithoutWriterIsRejectedPromptly(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "template.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan error, 1)
	go func() {
		_, err := readHelmTemplateFile(fifo)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("readHelmTemplateFile blocked on a FIFO with no writer")
	}
}

func TestIsStaticTemplate_FIFOWithoutWriterDoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "template.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan error, 1)
	go func() {
		static, err := isStaticTemplate(fifo)
		if err == nil && static {
			done <- assert.AnError
			return
		}
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("isStaticTemplate blocked on a FIFO with no writer")
	}
}

func TestNewHelmChart_FIFOWithoutWriterIsRejectedPromptly(t *testing.T) {
	t.Run("FIFO helmignore", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "templates"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: app\nversion: 0.1.0\n"), 0o600))
		fifo := filepath.Join(dir, ".helmignore")
		require.NoError(t, syscall.Mkfifo(fifo, 0o600))
		t.Cleanup(func() {
			if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
				_ = f.Close()
			}
		})

		done := make(chan error, 1)
		go func() {
			_, err := NewHelmChart(dir)
			done <- err
		}()

		select {
		case err := <-done:
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrHelmTemplateNotRegular)
		case <-time.After(5 * time.Second):
			t.Fatal("NewHelmChart blocked on a FIFO .helmignore with no writer")
		}
	})

	t.Run("FIFO archive path", func(t *testing.T) {
		fifo := filepath.Join(t.TempDir(), "chart.tgz")
		require.NoError(t, syscall.Mkfifo(fifo, 0o600))
		t.Cleanup(func() {
			if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
				_ = f.Close()
			}
		})

		done := make(chan error, 1)
		go func() {
			_, err := NewHelmChart(fifo)
			done <- err
		}()

		select {
		case err := <-done:
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrHelmTemplateNotRegular)
		case <-time.After(5 * time.Second):
			t.Fatal("NewHelmChart blocked on a FIFO chart archive path")
		}
	})
}

// A Chart.yaml that leads out of the workspace or out of the clone is not
// opened to find out if its directory is a chart: opening this one would wait
// for a writer. The clone alone keeps a Chart.yaml in it when the workspace
// holds both the clone and the FIFO.
func TestLoadResources_FIFOChartFileOutsideRootsIsNotOpened(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	clone := filepath.Join(workspace, "clone")
	require.NoError(t, os.MkdirAll(clone, 0o750))
	fifos := map[string]string{"outside the workspace": filepath.Join(base, "fifo"), "in the workspace": filepath.Join(workspace, "fifo")}
	for _, fifo := range fifos {
		require.NoError(t, syscall.Mkfifo(fifo, 0o600))
		t.Cleanup(func() {
			if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
				_ = f.Close()
			}
		})
	}

	for name, tt := range map[string]struct {
		fifo      string
		cloneDir  string
		workspace []string
	}{
		"workspace":            {fifo: fifos["outside the workspace"], workspace: []string{workspace}},
		"clone":                {fifo: fifos["in the workspace"], cloneDir: clone},
		"clone in a workspace": {fifo: fifos["in the workspace"], cloneDir: clone, workspace: []string{workspace}},
	} {
		t.Run(name, func(t *testing.T) {
			scanDir := filepath.Join(clone, t.Name())
			chartDir := filepath.Join(scanDir, "chart")
			template := filepath.Join(chartDir, "templates", "pod.yaml")
			require.NoError(t, os.MkdirAll(filepath.Dir(template), 0o750))
			require.NoError(t, os.WriteFile(template, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod\n"), 0o600))
			require.NoError(t, os.Symlink(tt.fifo, filepath.Join(chartDir, "Chart.yaml")))

			done := make(chan error, 1)
			go func() {
				// named as the input, found in a broader scan, and as the chart of a template
				if _, _, _, err := LoadResourcesFromHelmChartsInClone(context.TODO(), chartDir, tt.cloneDir, HelmValueOptions{}, nil, nil, tt.workspace...); !errors.Is(err, pathcontainment.ErrPathEscapesWorkspace) {
					done <- fmt.Errorf("chart as the input: got error %v", err)
					return
				}
				if _, _, rendered, err := LoadResourcesFromHelmChartsInClone(context.TODO(), scanDir, tt.cloneDir, HelmValueOptions{}, nil, nil, tt.workspace...); err != nil || len(rendered) != 0 {
					done <- fmt.Errorf("chart in a broader scan: rendered %v, error %v", rendered, err)
					return
				}
				// The files of a clone are loaded with the clone as their workspace.
				filesDir := workspace
				if tt.cloneDir != "" {
					filesDir = tt.cloneDir
				}
				workloads, skips, err := LoadResourcesFromFilesFiltered(context.TODO(), scanDir, scanDir, nil, nil, filesDir)
				if err != nil || len(workloads) != 0 || len(skips) != 1 || skips[0].Path != template || skips[0].Reason != unrenderedHelmTemplateReason {
					done <- fmt.Errorf("template of the chart: workloads %v, skips %v, error %v", workloads, skips, err)
					return
				}
				done <- nil
			}()

			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("the Chart.yaml that leads out was opened")
			}
		})
	}
}
