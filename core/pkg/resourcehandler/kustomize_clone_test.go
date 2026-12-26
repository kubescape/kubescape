package resourcehandler

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
)

// A Kustomize configuration of a cloned repository can build a Helm chart
// whose files lead out of the clone. Helm follows those links, so what they
// lead to would end up in the scanned objects.
func TestKustomizeHelmChartsOfClonedRepositoryStayInTheClone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	installFakeHelm(t)
	const (
		kustomization = "helmGlobals:\n  chartHome: charts\nhelmCharts:\n- name: app\n  releaseName: %s\n"
		chart         = "apiVersion: v2\nname: app\nversion: 0.1.0\n"
		configMap     = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: %s\ndata:\n  v: %s\n"
	)
	outside := t.TempDir()
	t.Setenv("TMPDIR", outside) // the clone is made next to the files
	require.NoError(t, os.WriteFile(filepath.Join(outside, "configmap.yaml"), fmt.Appendf(nil, configMap, "outside-cm", "outside-value"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside-secret"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(outside, "chart", "templates"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "chart", "Chart.yaml"), []byte(chart), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "chart", "templates", "configmap.yaml"), fmt.Appendf(nil, configMap, "outside-chart-cm", "outside-value"), 0o600))

	// addConfiguration writes deploy/<name> with a chart whose templates/configmap.yaml
	// is a link to template, and returns the chart directory.
	addConfiguration := func(t *testing.T, dir, name, template string) string {
		t.Helper()
		chartDir := filepath.Join(dir, "deploy", name, "charts", "app")
		require.NoError(t, os.MkdirAll(filepath.Join(chartDir, "templates"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", name, "kustomization.yaml"), fmt.Appendf(nil, kustomization, name), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte(chart), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.yaml"), []byte("{}\n"), 0o600))
		if template != "" {
			require.NoError(t, os.Symlink(template, filepath.Join(chartDir, "templates", "configmap.yaml")))
		}
		return chartDir
	}
	serveRepository(t, func(dir string) {
		require.NoError(t, os.Mkdir(filepath.Join(dir, "shared"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "shared", "configmap.yaml"), fmt.Appendf(nil, configMap, "shared-cm", "shared"), 0o600))
		// A link that stays in the clone.
		addConfiguration(t, dir, "inside", "../../../../../shared/configmap.yaml")
		// A template that is a link out of the clone.
		addConfiguration(t, dir, "escape-template", "../../../../../../configmap.yaml")
		// A file that .Files hands to the templates is a link out of the clone.
		chartDir := addConfiguration(t, dir, "escape-files", "")
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "configmap.yaml"), fmt.Appendf(nil, configMap, "files-cm", `{{ .Files.Get "secret.txt" | quote }}`), 0o600))
		require.NoError(t, os.Symlink("../../../../../secret.txt", filepath.Join(chartDir, "secret.txt")))
		// The chart directory itself is a link out of the clone.
		chartDir = addConfiguration(t, dir, "escape-chart-dir", "")
		require.NoError(t, os.RemoveAll(chartDir))
		require.NoError(t, os.Symlink("../../../../chart", chartDir))
	})

	t.Run("a broad scan skips the configurations that lead out of the clone", func(t *testing.T) {
		link := "https://github.com/kubescape/kubescape"
		scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
		t.Cleanup(scanInfo.Cleanup)
		require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))

		_, workloads, skipped, err := getResourcesFromPath(context.Background(), link, cautils.HelmValueOptions{}, nil)
		require.NoError(t, err)
		names := map[string]bool{}
		for _, workload := range workloads {
			names[workload.GetName()] = true
		}
		assert.True(t, names["inside"], "a link that stays in the clone must still be followed")
		assert.False(t, names["escape-template"])
		assert.False(t, names["escape-files"])
		assert.False(t, names["escape-chart-dir"])
		for _, workload := range workloads {
			assert.NotContains(t, fmt.Sprint(workload.GetObject()), "outside-", "%s must not carry what a link out of the clone leads to", workload.GetName())
		}

		// The configurations are reported as not rendered. Their own files may be
		// reported too, but nothing else is.
		configurations := map[string]string{}
		for _, skip := range skipped {
			path, err := filepath.Rel(cautils.GetClonedPath(link), skip.Path)
			require.NoError(t, err)
			path = filepath.ToSlash(path)
			if !strings.HasPrefix(path, "deploy/escape-") {
				t.Errorf("unexpected skipped path %q: %s", path, skip.Reason)
			}
			if strings.Count(path, "/") == 1 {
				configurations[path] = skip.Reason
			}
		}
		require.Len(t, configurations, 3)
		for _, name := range []string{"escape-template", "escape-files", "escape-chart-dir"} {
			assert.Contains(t, configurations["deploy/"+name], "outside workspace root")
		}
	})

	t.Run("a link that names such a configuration fails the scan", func(t *testing.T) {
		link := "https://github.com/kubescape/kubescape/tree/main/deploy/escape-template"
		scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
		t.Cleanup(scanInfo.Cleanup)
		require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))

		_, _, _, err := getResourcesFromPath(context.Background(), link, cautils.HelmValueOptions{}, nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, pathcontainment.ErrPathEscapesWorkspace)
	})
}
