package resourcehandler

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

func writeKustomizeHelmChart(t *testing.T, directory, name string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(directory, "templates"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "Chart.yaml"), []byte("apiVersion: v2\nname: "+name+"\nversion: 0.1.0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "values.yaml"), []byte("{}\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(directory, "templates", "configmap.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n"), 0o600))
}

func writeKustomizeHelmRepositoryFiles(t *testing.T, chartHome, chartName, valuesFile string) func(dir string) {
	return func(dir string) {
		t.Helper()
		chart := fmt.Sprintf(`apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: %q
helmCharts:
  - name: %s
    releaseName: from-kustomize
`, chartHome, chartName)
		if valuesFile != "" {
			chart += fmt.Sprintf("    valuesFile: %q\n", valuesFile)
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "kustomization.yaml"), []byte(chart), 0o600))
	}
}

func TestGetResourcesFromPath_RendersIndependentChartNestedBelowOwnedKustomizeChart(t *testing.T) {
	installFakeHelm(t)

	repoRoot := t.TempDir()
	deployDir := filepath.Join(repoRoot, "deploy")
	appDir := filepath.Join(deployDir, "charts", "app")
	writeKustomizeHelmChart(t, appDir, "app")
	independentDir := filepath.Join(appDir, "examples", "independent")
	require.NoError(t, os.MkdirAll(filepath.Join(independentDir, "templates"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(independentDir, "Chart.yaml"), []byte("apiVersion: v2\nname: independent\nversion: 0.1.0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(independentDir, "values.yaml"), []byte("{}\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(independentDir, "templates", "configmap.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: independent-chart\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(deployDir, "kustomization.yaml"), []byte(`apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: charts
helmCharts:
  - name: app
    releaseName: from-kustomize
`), 0o600))

	_, workloads, _, err := getResourcesFromPath(context.Background(), repoRoot, cautils.HelmValueOptions{}, nil)
	require.NoError(t, err)
	names := map[string]bool{}
	for _, workload := range workloads {
		names[workload.GetName()] = true
	}
	assert.True(t, names["from-kustomize"], "the Kustomize-owned parent chart is rendered")
	assert.True(t, names["independent-chart"], "an independent nested chart must still be rendered standalone")
}

func TestKustomizeHelmChartsOfClonedRepositoryStayInTheClone(t *testing.T) {
	installFakeHelm(t)

	outside := t.TempDir()
	outsideChartHome := filepath.Join(outside, "charts")
	writeKustomizeHelmChart(t, filepath.Join(outsideChartHome, "escaped"), "escaped")
	outsideValues := filepath.Join(outside, "outside-values.yaml")
	require.NoError(t, os.WriteFile(outsideValues, []byte("replicaCount: 3\n"), 0o600))
	outsideTemplate := filepath.Join(outside, "outside-template.yaml")
	require.NoError(t, os.WriteFile(outsideTemplate, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: leaked\n"), 0o600))

	tests := []struct {
		name          string
		addFiles      func(dir string)
		wantRendered  bool
		wantError     bool
		wantSkipCount int
		skipOnWindows bool
	}{
		{
			name: "chart in the clone",
			addFiles: func(dir string) {
				writeKustomizeHelmChart(t, filepath.Join(dir, "deploy", "charts", "safe"), "safe")
				writeKustomizeHelmRepositoryFiles(t, "charts", "safe", "")(dir)
			},
			wantRendered: true,
		},
		{
			name:          "chart outside the clone",
			addFiles:      writeKustomizeHelmRepositoryFiles(t, outsideChartHome, "escaped", ""),
			wantError:     true,
			wantSkipCount: 1,
		},
		{
			name: "values file outside the clone",
			addFiles: func(dir string) {
				writeKustomizeHelmChart(t, filepath.Join(dir, "deploy", "charts", "app"), "app")
				writeKustomizeHelmRepositoryFiles(t, "charts", "app", outsideValues)(dir)
			},
			wantError:     true,
			wantSkipCount: 1,
		},
		{
			name: "chart template links outside the clone",
			addFiles: func(dir string) {
				chartDir := filepath.Join(dir, "deploy", "charts", "linked")
				writeKustomizeHelmChart(t, chartDir, "linked")
				require.NoError(t, os.Remove(filepath.Join(chartDir, "templates", "configmap.yaml")))
				require.NoError(t, os.Symlink(outsideTemplate, filepath.Join(chartDir, "templates", "configmap.yaml")))
				writeKustomizeHelmRepositoryFiles(t, "charts", "linked", "")(dir)
			},
			wantError:     true,
			wantSkipCount: 1,
			skipOnWindows: true,
		},
		{
			name: "builtin HelmChartInflationGenerator template links outside the clone",
			addFiles: func(dir string) {
				chartDir := filepath.Join(dir, "deploy", "charts", "gen-linked")
				writeKustomizeHelmChart(t, chartDir, "gen-linked")
				require.NoError(t, os.Remove(filepath.Join(chartDir, "templates", "configmap.yaml")))
				require.NoError(t, os.Symlink(outsideTemplate, filepath.Join(chartDir, "templates", "configmap.yaml")))
				genFile := `apiVersion: builtin
kind: HelmChartInflationGenerator
metadata:
  name: from-generator
chartHome: charts
name: gen-linked
releaseName: from-kustomize
`
				require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "helm-gen.yaml"), []byte(genFile), 0o600))
				kustomization := "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\ngenerators:\n  - helm-gen.yaml\n"
				require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "kustomization.yaml"), []byte(kustomization), 0o600))
			},
			wantError:     true,
			wantSkipCount: 1,
			skipOnWindows: true,
		},
		{
			name: "symlinked kustomization with chart template linking outside the clone",
			addFiles: func(dir string) {
				chartDir := filepath.Join(dir, "deploy", "charts", "sym-linked")
				writeKustomizeHelmChart(t, chartDir, "sym-linked")
				require.NoError(t, os.Remove(filepath.Join(chartDir, "templates", "configmap.yaml")))
				require.NoError(t, os.Symlink(outsideTemplate, filepath.Join(chartDir, "templates", "configmap.yaml")))
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "deploy", "config"), 0o750))
				kustomization := `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: charts
helmCharts:
  - name: sym-linked
    releaseName: from-kustomize
`
				require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "config", "settings.yaml"), []byte(kustomization), 0o600))
				require.NoError(t, os.Symlink(filepath.Join("config", "settings.yaml"), filepath.Join(dir, "deploy", "kustomization.yaml")))
			},
			wantError:     true,
			wantSkipCount: 1,
			skipOnWindows: true,
		},
	}

	for _, tt := range tests {
		for _, direct := range []bool{false, true} {
			name := tt.name + "/repository root"
			link := "https://github.com/kubescape/kubescape"
			if direct {
				name = tt.name + "/kustomize directory"
				link = "https://github.com/kubescape/kubescape/tree/main/deploy"
			}
			t.Run(name, func(t *testing.T) {
				if tt.skipOnWindows && runtime.GOOS == "windows" {
					t.Skip("creating symlinks needs extra rights on Windows")
				}
				serveRepository(t, tt.addFiles)

				scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
				t.Cleanup(scanInfo.Cleanup)
				require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))

				_, workloads, skipped, err := getResourcesFromPath(context.Background(), link, cautils.HelmValueOptions{}, nil)
				if tt.wantError && direct {
					require.Error(t, err)
					assert.Contains(t, err.Error(), "path escapes workspace root")
					return
				}
				require.NoError(t, err)

				var rendered, leaked bool
				for _, workload := range workloads {
					if workload.GetKind() == "ConfigMap" && workload.GetName() == "from-kustomize" {
						rendered = true
					}
					if workload.GetKind() == "ConfigMap" && workload.GetName() == "leaked" {
						leaked = true
					}
				}
				assert.Equal(t, tt.wantRendered, rendered, "a Kustomize-driven Helm chart must stay inside the clone")
				assert.False(t, leaked, "external symlinked template must not enter the workloads")
				if tt.wantSkipCount > 0 {
					var kustomizeSkips, helmSkips int
					for _, skip := range skipped {
						switch skip.Reason {
						case "Kustomize configuration references files outside workspace root; see scan logs for details":
							kustomizeSkips++
						case "Helm chart references files outside workspace root; see scan logs for details":
							helmSkips++
						}
					}
					assert.Equal(t, tt.wantSkipCount, kustomizeSkips)
					if tt.name == "chart template links outside the clone" ||
						tt.name == "builtin HelmChartInflationGenerator template links outside the clone" ||
						tt.name == "symlinked kustomization with chart template linking outside the clone" {
						assert.Equal(t, 1, helmSkips, "standalone Helm fallback must also emit a structured skip for the escaping chart")
					}
				}
			})
		}
	}

	t.Run("external generator file is rejected without being read", func(t *testing.T) {
		outsideGen := filepath.Join(outside, "secret-gen.yaml")
		require.NoError(t, os.WriteFile(outsideGen, []byte("not-opened"), 0o000))
		t.Cleanup(func() { _ = os.Chmod(outsideGen, 0o600) })

		ws := t.TempDir()
		deployDir := filepath.Join(ws, "deploy")
		require.NoError(t, os.MkdirAll(deployDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(deployDir, "kustomization.yaml"), []byte(fmt.Sprintf("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\ngenerators:\n  - %q\n", outsideGen)), 0o600))

		wantOutsideGen, err := filepath.EvalSymlinks(outsideGen)
		require.NoError(t, err)
		ownership, err := cautils.KustomizeInputOwnershipForPath(context.Background(), deployDir, ws)
		require.NoError(t, err)
		assert.Contains(t, ownership.SourcePaths, wantOutsideGen)
	})

	t.Run("shared kustomization via two lexical roots collects each root chart", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("creating symlinks needs extra rights on Windows")
		}
		ws := t.TempDir()
		sharedDir := filepath.Join(ws, "shared")
		require.NoError(t, os.MkdirAll(sharedDir, 0o750))
		sharedKust := filepath.Join(sharedDir, "base.yaml")
		require.NoError(t, os.WriteFile(sharedKust, []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmGlobals:\n  chartHome: charts\nhelmCharts:\n  - name: app\n"), 0o600))

		for _, env := range []string{"dev", "prod"} {
			envDir := filepath.Join(ws, env)
			writeKustomizeHelmChart(t, filepath.Join(envDir, "charts", "app"), "app")
			require.NoError(t, os.Symlink(sharedKust, filepath.Join(envDir, "kustomization.yaml")))
		}
		rootDir := filepath.Join(ws, "root")
		require.NoError(t, os.MkdirAll(rootDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "kustomization.yaml"), []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ../dev\n  - ../prod\n"), 0o600))

		ownership, err := cautils.KustomizeInputOwnershipForPath(context.Background(), rootDir, ws)
		require.NoError(t, err)
		devChart, err := filepath.EvalSymlinks(filepath.Join(ws, "dev", "charts", "app"))
		require.NoError(t, err)
		prodChart, err := filepath.EvalSymlinks(filepath.Join(ws, "prod", "charts", "app"))
		require.NoError(t, err)
		assert.Contains(t, ownership.HelmChartDirectories, devChart)
		assert.Contains(t, ownership.HelmChartDirectories, prodChart)
	})

	t.Run("user values file outside clone is allowed on cloned scan", func(t *testing.T) {
		serveRepository(t, func(dir string) {
			writeKustomizeHelmChart(t, filepath.Join(dir, "charts", "app"), "app")
		})
		link := "https://github.com/kubescape/kubescape"
		scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
		t.Cleanup(scanInfo.Cleanup)
		require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))

		_, workloads, _, err := getResourcesFromPath(context.Background(), link, cautils.HelmValueOptions{
			ValueFiles: []string{outsideValues},
		}, nil)
		require.NoError(t, err)
		assert.NotEmpty(t, workloads)
	})
}
