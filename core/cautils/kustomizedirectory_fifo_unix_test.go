//go:build unix && !aix && !illumos && !solaris

package cautils

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A FIFO with no writer blocks a plain open forever, so the call runs under a
// deadline, and the FIFO is released on cleanup in case a regression hangs it.
func TestReadKustomizationFile_FIFOWithoutWriterIsRejectedPromptly(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "kustomization.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan error, 1)
	go func() {
		_, err := readKustomizationFile(fifo)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrKustomizationFileNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("readKustomizationFile blocked on a FIFO with no writer")
	}
}

func TestKustomizeInputOwnershipForPath_FIFOWithoutWriterDoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "kustomization.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan error, 1)
	go func() {
		ownership, err := KustomizeInputOwnershipForPath(context.Background(), dir)
		if err == nil && len(ownership.SourcePaths) > 0 {
			done <- fmt.Errorf("expected no source paths from non-regular FIFO, got %v", ownership.SourcePaths)
			return
		}
		done <- err
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("KustomizeInputOwnershipForPath blocked on a FIFO with no writer")
	}
}

func TestKustomizeInputOwnership_ExternalChartMetadataDoesNotBlock(t *testing.T) {
	outside := t.TempDir()
	fifo := filepath.Join(outside, "Chart.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	ws := t.TempDir()
	deployDir := filepath.Join(ws, "deploy")
	chartDir := filepath.Join(deployDir, "charts", "app")
	require.NoError(t, os.MkdirAll(filepath.Join(chartDir, "templates"), 0o750))
	require.NoError(t, os.Symlink(fifo, filepath.Join(chartDir, "Chart.yaml")))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte("{}\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "configmap.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(deployDir, "kustomization.yaml"), []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmGlobals:\n  chartHome: charts\nhelmCharts:\n  - name: app\n"), 0o600))

	done := make(chan error, 1)
	go func() {
		ownership, err := KustomizeInputOwnershipForPath(context.Background(), deployDir, ws)
		if err == nil {
			wantChart, evalErr := filepath.EvalSymlinks(chartDir)
			if evalErr != nil {
				done <- evalErr
				return
			}
			if !slices.Contains(ownership.HelmChartDirectories, wantChart) && !slices.Contains(ownership.HelmChartDirectories, normalizePath(chartDir)) {
				done <- fmt.Errorf("chart directory not recorded as owned: %v", ownership.HelmChartDirectories)
				return
			}
		}
		done <- err
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("KustomizeInputOwnershipForPath opened an external Chart.yaml")
	}
}

func TestKustomizeDirectory_GetWorkloads_FIFOWithoutWriterIsRejectedPromptly(t *testing.T) {
	dir := resolvedTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("resources:\n- fifo.yaml\n"), 0o600))
	fifo := filepath.Join(dir, "fifo.yaml")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan []error, 1)
	go func() {
		kd := NewKustomizeDirectory(dir)
		_, errs := kd.GetWorkloads(dir)
		done <- errs
	}()

	select {
	case errs := <-done:
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("GetWorkloads blocked on a referenced FIFO with no writer")
	}
}

func TestKustomizeDirectory_GetWorkloads_HelmChartIgnoreFIFOWithoutWriterIsRejectedPromptly(t *testing.T) {
	dir := resolvedTempDir(t)
	installFakeHelmBinary(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n"), 0o600))
	chartDir := filepath.Join(dir, "charts", "app")
	require.NoError(t, os.MkdirAll(filepath.Join(chartDir, "templates"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte("apiVersion: v2\nname: app\nversion: 0.1.0\n"), 0o600))
	fifo := filepath.Join(chartDir, ".helmignore")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})

	done := make(chan []error, 1)
	go func() {
		kd := NewKustomizeDirectory(dir)
		_, errs := kd.GetWorkloads(dir)
		done <- errs
	}()

	select {
	case errs := <-done:
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("GetWorkloads blocked on a Helm chart FIFO .helmignore with no writer")
	}
}
