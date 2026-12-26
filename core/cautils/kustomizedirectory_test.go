package cautils

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetKustomizeDirectoryName(t *testing.T) {
	type args struct {
		path string
	}
	tests := []struct {
		name                string
		args                args
		want                string
		createKustomization bool
	}{
		{
			name: "kustomize directory",
			args: args{
				path: os.TempDir(),
			},
			createKustomization: true,
			want:                os.TempDir(),
		},
		{
			name: "not kustomize directory",
			args: args{
				path: os.TempDir(),
			},
			createKustomization: false,
			want:                "",
		},
		{
			name: "inexistent directory",
			args: args{
				path: filepath.Join(os.TempDir(), "bla"),
			},
			createKustomization: false,
			want:                "",
		},
		{
			name: "empty",
			args: args{
				path: "",
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tempFile := filepath.Join(tt.args.path, "kustomization.yaml")
			if tt.createKustomization {
				_ = os.WriteFile(tempFile, []byte(""), 0600)
			}
			if got := getKustomizeDirectoryName(tt.args.path); got != tt.want {
				t.Errorf("GetKustomizeDirectoryName() = %v, want %v", got, tt.want)
			}
			os.Remove(tempFile)
		})
	}
}

func kustomizeTestdataPath() string {
	o, _ := os.Getwd()
	return filepath.Join(o, "testdata", "kustomize")
}

func TestSelectedKustomizationFileRequiresRegularFile(t *testing.T) {
	for _, basename := range kustomizationFileMatchers {
		t.Run(basename, func(t *testing.T) {
			root := resolvedTempDir(t)
			fileParent := filepath.Join(root, "file")
			directoryParent := filepath.Join(root, "directory")
			require.NoError(t, os.MkdirAll(fileParent, 0o750))
			require.NoError(t, os.MkdirAll(filepath.Join(directoryParent, basename), 0o750))

			filePath := filepath.Join(fileParent, basename)
			require.NoError(t, os.WriteFile(filePath, []byte("kind: Kustomization\n"), 0o600))

			assert.Equal(t, filePath, selectedKustomizationFile(filePath))
			assert.Empty(t, selectedKustomizationFile(filepath.Join(directoryParent, basename)))
			assert.Empty(t, selectedKustomizationFile(directoryParent))
		})
	}
}

func TestKustomizeHelmChartDirectories_CustomHomeDeduplicatesPhysicalChart(t *testing.T) {
	root := resolvedTempDir(t)
	writeManifestFixture(t, root, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: vendor/charts
helmCharts:
  - name: app
    releaseName: first
  - name: app
    releaseName: second
`)

	directories, err := KustomizeHelmChartDirectories(context.Background(), root)
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(root, "vendor", "charts", "app")}, directories)
}

func TestKustomizeHelmChartDirectories_VersionedRepositoryChart(t *testing.T) {
	root := resolvedTempDir(t)
	writeManifestFixture(t, root, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: vendor/charts
helmCharts:
  - name: app
    version: 1.2.3
    repo: https://charts.example.com
    releaseName: app
`)

	directories, err := KustomizeHelmChartDirectories(context.Background(), root)
	require.NoError(t, err)
	assert.Equal(t, []string{
		filepath.Join(root, "vendor", "charts", "app-1.2.3", "app"),
	}, directories)
}

func TestKustomizeHelmChartDirectories_ChartHomeAndDownloadLayout(t *testing.T) {
	tests := []struct {
		name        string
		chartHome   func(string) string
		chartFields string
		expected    func(string) string
	}{
		{
			name:      "absolute chart home",
			chartHome: func(root string) string { return filepath.Join(root, "absolute-charts") },
			expected:  func(root string) string { return filepath.Join(root, "absolute-charts", "app") },
		},
		{
			name:        "repository without version uses regular chart home",
			chartHome:   func(string) string { return "charts" },
			chartFields: "    repo: https://charts.example.com\n",
			expected:    func(root string) string { return filepath.Join(root, "charts", "app") },
		},
		{
			name:        "version without repository uses regular chart home",
			chartHome:   func(string) string { return "charts" },
			chartFields: "    version: 1.2.3\n",
			expected:    func(root string) string { return filepath.Join(root, "charts", "app") },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := resolvedTempDir(t)
			chartHome := tt.chartHome(root)
			writeManifestFixture(t, root, "kustomization.yaml", fmt.Sprintf(`apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: %q
helmCharts:
  - name: app
%s    releaseName: app
`, chartHome, tt.chartFields))

			directories, err := KustomizeHelmChartDirectories(context.Background(), root)
			require.NoError(t, err)
			assert.Equal(t, []string{tt.expected(root)}, directories)
		})
	}
}

func TestKustomizeInputOwnership_BoundsSymlinkAliasExpansion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	ws := t.TempDir()
	const depth = 11
	levels := make([]string, depth)
	for i := range levels {
		levels[i] = filepath.Join(ws, fmt.Sprintf("level-%02d", i))
		require.NoError(t, os.MkdirAll(levels[i], 0o750))
	}
	for i := 0; i < depth; i++ {
		if i == depth-1 {
			writeManifestFixture(t, levels[i], "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n")
			continue
		}
		for _, alias := range []string{"alias-a", "alias-b"} {
			require.NoError(t, os.Symlink(levels[i+1], filepath.Join(levels[i], alias)))
		}
		writeManifestFixture(t, levels[i], "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - alias-a\n  - alias-b\n")
	}

	_, err := KustomizeInputOwnershipForPath(context.Background(), levels[0], ws)
	require.ErrorIs(t, err, ErrKustomizeInputOwnershipLimit)
}

func TestKustomizeInputOwnership_OwnsOnlyLoadedHelmDependencies(t *testing.T) {
	ws := t.TempDir()
	deployDir := filepath.Join(ws, "deploy")
	appDir := filepath.Join(deployDir, "charts", "app")
	dependencyDir := filepath.Join(appDir, "charts", "dependency")
	independentDir := filepath.Join(appDir, "examples", "independent")
	for _, chart := range []struct {
		dir  string
		name string
	}{{appDir, "app"}, {dependencyDir, "dependency"}, {independentDir, "independent"}} {
		require.NoError(t, os.MkdirAll(filepath.Join(chart.dir, "templates"), 0o750))
		writeManifestFixture(t, chart.dir, "Chart.yaml", "apiVersion: v2\nname: "+chart.name+"\nversion: 0.1.0\n")
		writeManifestFixture(t, chart.dir, "values.yaml", "{}\n")
		writeManifestFixture(t, chart.dir, filepath.Join("templates", "configmap.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: "+chart.name+"\n")
	}
	writeManifestFixture(t, deployDir, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmGlobals:
  chartHome: charts
helmCharts:
  - name: app
    releaseName: app
`)

	ownership, err := KustomizeInputOwnershipForPath(context.Background(), deployDir, ws)
	require.NoError(t, err)
	assert.Contains(t, ownership.HelmChartDirectories, normalizePath(appDir))
	assert.Contains(t, ownership.HelmChartDirectories, normalizePath(dependencyDir))
	assert.NotContains(t, ownership.HelmChartDirectories, normalizePath(independentDir),
		"an independent chart nested outside app/charts is not rendered by the Kustomize build")
}

func TestAppendOwnedHelmChartTree_PreservesPartialDiscovery(t *testing.T) {
	root := resolvedTempDir(t)
	nested := filepath.Join(root, "charts", "dependency")
	require.NoError(t, os.MkdirAll(nested, 0o750))

	seen := map[string]struct{}{}
	var directories []string
	appendOwnedHelmChartTreeWithLister(
		context.Background(),
		root,
		seen,
		&directories,
		func(string) ([]string, []error) {
			return []string{nested}, []error{errors.New("synthetic partial walk failure")}
		},
	)

	assert.Equal(t, []string{root, nested}, directories)
}

func TestKustomizeHelmChartDirectories_TraversesSelectedLocalGraph(t *testing.T) {
	root := resolvedTempDir(t)
	base := filepath.Join(root, "base")
	component := filepath.Join(root, "component")
	require.NoError(t, os.MkdirAll(base, 0o750))
	require.NoError(t, os.MkdirAll(component, 0o750))

	writeManifestFixture(t, root, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - base
components:
  - component
`)
	writeManifestFixture(t, base, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmCharts:
  - name: base-app
    releaseName: base-app
`)
	writeManifestFixture(t, component, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1alpha1
kind: Component
helmGlobals:
  chartHome: vendor/charts
helmCharts:
  - name: component-app
    releaseName: component-app
`)

	directories, err := KustomizeHelmChartDirectories(context.Background(), root)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		filepath.Join(base, "charts", "base-app"),
		filepath.Join(component, "vendor", "charts", "component-app"),
	}, directories)
}

// TestKustomizeOverlayWithBase tests that kustomize overlays can properly load
// resources from base directories. This is the main fix for issue #1617.
func TestKustomizeOverlayWithBase(t *testing.T) {
	overlayPath := filepath.Join(kustomizeTestdataPath(), "overlays", "prod")

	// Verify it's detected as a kustomize directory
	assert.True(t, isKustomizeDirectory(overlayPath), "overlay should be detected as kustomize directory")

	// Create kustomize directory and get workloads
	kd := NewKustomizeDirectory(overlayPath)
	workloads, errs := kd.GetWorkloads(overlayPath)

	// Should not have errors - this was failing before the fix because
	// overlays couldn't load resources from parent base directories
	assert.Empty(t, errs, "should not have errors loading overlay with base reference")

	// Should have workloads from the rendered overlay
	assert.NotEmpty(t, workloads, "should have workloads from rendered kustomize overlay")

	// The overlay should have produced exactly one deployment with the merged configuration
	var deploymentFound bool
	for _, wls := range workloads {
		for _, wl := range wls {
			if wl.GetKind() == "Deployment" && wl.GetName() == "test-app" {
				deploymentFound = true

				// Verify the deployment has the resource limits from the base
				obj := wl.GetObject()
				spec, ok := obj["spec"].(map[string]any)
				assert.True(t, ok, "deployment should have spec")

				template, ok := spec["template"].(map[string]any)
				assert.True(t, ok, "deployment should have template")

				templateSpec, ok := template["spec"].(map[string]any)
				assert.True(t, ok, "template should have spec")

				containers, ok := templateSpec["containers"].([]any)
				assert.True(t, ok, "template spec should have containers")
				assert.NotEmpty(t, containers, "should have at least one container")

				container, ok := containers[0].(map[string]any)
				assert.True(t, ok, "container should be a map")

				resources, ok := container["resources"].(map[string]any)
				assert.True(t, ok, "container should have resources (from base)")

				limits, ok := resources["limits"].(map[string]any)
				assert.True(t, ok, "resources should have limits")
				assert.Equal(t, "500m", limits["cpu"], "cpu limit should be from base")
				assert.Equal(t, "256Mi", limits["memory"], "memory limit should be from base")

				// Verify overlay modifications were applied
				replicas, ok := spec["replicas"].(int)
				assert.True(t, ok, "replicas should be an int")
				assert.Equal(t, 3, replicas, "replicas should be modified by overlay")
			}
		}
	}
	assert.True(t, deploymentFound, "deployment should be found in rendered output")
}

// TestKustomizeBaseDirectory tests that base directories work on their own
func TestKustomizeBaseDirectory(t *testing.T) {
	basePath := filepath.Join(kustomizeTestdataPath(), "base")

	assert.True(t, isKustomizeDirectory(basePath), "base should be detected as kustomize directory")

	kd := NewKustomizeDirectory(basePath)
	workloads, errs := kd.GetWorkloads(basePath)

	assert.Empty(t, errs, "should not have errors loading base directory")
	assert.NotEmpty(t, workloads, "should have workloads from base directory")
}

func TestKustomizeGeneratorFileRestrictions(t *testing.T) {
	for _, generator := range []string{"configMapGenerator", "secretGenerator"} {
		t.Run(generator, func(t *testing.T) {
			for _, location := range []string{"local", "parent", "absolute", "symlink"} {
				t.Run(location, func(t *testing.T) {
					parent := resolvedTempDir(t)
					root := filepath.Join(parent, "scan")
					require.NoError(t, os.Mkdir(root, 0o700))
					outside := writeManifestFixture(t, parent, "outside.txt", "outside-root")
					file := "inside.txt"
					switch location {
					case "local":
						writeManifestFixture(t, root, file, "inside-root")
					case "parent":
						file = "../outside.txt"
					case "absolute":
						file = filepath.ToSlash(outside)
					case "symlink":
						if err := os.Symlink(outside, filepath.Join(root, file)); err != nil {
							t.Skipf("symlinks are unavailable: %v", err)
						}
					}
					writeManifestFixture(t, root, "kustomization.yaml", fmt.Sprintf(`apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
generatorOptions:
  disableNameSuffixHash: true
%s:
- name: generated
  files:
  - %q
`, generator, "payload="+file))

					workloads, errs := NewKustomizeDirectory(root).GetWorkloads(root)
					if location != "local" {
						require.Len(t, errs, 1)
						assert.Contains(t, errs[0].Error(), "is not in or below")
						assert.Empty(t, workloads, "a rejected file must not produce workloads")
						return
					}
					require.Empty(t, errs)
					require.Len(t, workloads[root], 1)
					wl := workloads[root][0]
					assert.Equal(t, "generated", wl.GetName())
					if generator == "secretGenerator" {
						assert.Equal(t, "Secret", wl.GetKind())
						assert.Equal(t, map[string]any{"payload": "aW5zaWRlLXJvb3Q="}, wl.GetObject()["data"])
					} else {
						assert.Equal(t, "ConfigMap", wl.GetKind())
						assert.Equal(t, map[string]any{"payload": "inside-root"}, wl.GetObject()["data"])
					}
				})
			}
		})
	}
}

func TestKustomizeOverlayWithBaseGenerator(t *testing.T) {
	parent := resolvedTempDir(t)
	base := filepath.Join(parent, "base")
	overlay := filepath.Join(parent, "overlay")
	require.NoError(t, os.Mkdir(base, 0o700))
	require.NoError(t, os.Mkdir(overlay, 0o700))
	writeManifestFixture(t, base, "settings.txt", "from-base")
	writeManifestFixture(t, base, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
generatorOptions:
  disableNameSuffixHash: true
configMapGenerator:
- name: settings
  files:
  - settings.txt
`)
	writeManifestFixture(t, overlay, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- ../base
namePrefix: prod-
`)

	workloads, errs := NewKustomizeDirectory(overlay).GetWorkloads(overlay)
	require.Empty(t, errs, "a base directory outside the overlay must retain its own file-loading root")
	require.Len(t, workloads[overlay], 1)
	wl := workloads[overlay][0]
	assert.Equal(t, "ConfigMap", wl.GetKind())
	assert.Equal(t, "prod-settings", wl.GetName())
	assert.Equal(t, map[string]any{"settings.txt": "from-base"}, wl.GetObject()["data"])
}

// TestKustomizeGetWorkloads_PathIsNormalized covers the evidence pointer this
// deliverable is about: since a Kustomize build composes a base plus its
// overlays, no single source file matches the output document-for-document
// the way a plain YAML file or a static Helm template does (see helmchart.go
// isStaticTemplate), so the only line resolution can honestly point at is the
// Kustomize directory itself, with no ":<index>" suffix.
//
// That pointer needs to be in the same absolute, lexical form every other
// source uses (helmchart.go's absPath, fileutils.go's relative-or-absolute
// path) - absolute so it does not depend on the caller's working directory,
// but not symlink-resolved (see TestKustomizeGetWorkloads_PreservesSymlinkedDirectory
// for why). This drives GetWorkloads with a relative path from a different
// working directory and asserts both the map key and each workload's
// GetPath() come back as an absolute form of that same input, not echoing
// the relative string unchanged.
func TestKustomizeGetWorkloads_PathIsNormalized(t *testing.T) {
	testdataRoot := kustomizeTestdataPath()
	t.Chdir(testdataRoot)

	wantPath := lexicalAbsPath(filepath.Join(testdataRoot, "base"))

	kd := NewKustomizeDirectory("base")
	workloads, errs := kd.GetWorkloads("base")
	require.Empty(t, errs)

	wls, ok := workloads[wantPath]
	require.True(t, ok, "workloads should be keyed by the normalized absolute path, not the relative input")
	require.NotEmpty(t, wls)

	for _, wl := range wls {
		assert.Equal(t, wantPath, wl.(*localworkload.LocalWorkload).GetPath(),
			"GetPath() must carry the same normalized path as the map key")
	}
}

// TestKustomizeGetWorkloads_PreservesSymlinkedDirectory pins the regression
// caught in review: GetWorkloads must not resolve symlinks in the path it is
// given. The same string it returns is later fed by filesloader.go into
// filepath.Rel(repoRoot, source) to produce Source.RelativePath. If a
// repository-local symlink (e.g. "deploy" -> a shared Kustomize base kept
// outside the repo) were resolved to its external target here, that
// filepath.Rel call would compute a path escaping repoRoot - something like
// "../../shared/base" - and printers that refuse an out-of-repo location
// (GitLab SAST) would silently drop the finding, even though the scan input
// was entirely inside the repository.
func TestKustomizeGetWorkloads_PreservesSymlinkedDirectory(t *testing.T) {
	repoRoot := resolvedTempDir(t)
	externalRoot := resolvedTempDir(t)

	require.NoError(t, os.WriteFile(filepath.Join(externalRoot, "kustomization.yaml"), []byte(
		"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - deployment.yaml\n"),
		0o600))
	require.NoError(t, os.WriteFile(filepath.Join(externalRoot, "deployment.yaml"), []byte(
		"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: test-app\nspec:\n  selector:\n    matchLabels:\n"+
			"      app: test-app\n  template:\n    metadata:\n      labels:\n        app: test-app\n    spec:\n"+
			"      containers:\n        - name: test-container\n          image: nginx:1.19\n"),
		0o600))

	symlinkedDir := filepath.Join(repoRoot, "deploy")
	if err := os.Symlink(externalRoot, symlinkedDir); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	kd := NewKustomizeDirectory(symlinkedDir)
	workloads, errs := kd.GetWorkloads(symlinkedDir)
	require.Empty(t, errs)

	wantPath := lexicalAbsPath(symlinkedDir)
	wls, ok := workloads[wantPath]
	require.True(t, ok, "workloads should be keyed by the repository-local symlink path, not its resolved target")
	require.NotEmpty(t, wls)

	relPath, err := filepath.Rel(repoRoot, wantPath)
	require.NoError(t, err)
	assert.False(t, strings.HasPrefix(relPath, ".."),
		"the path GetWorkloads returns must stay inside repoRoot when computed with filepath.Rel, matching how filesloader.go derives Source.RelativePath")

	for _, wl := range wls {
		assert.Equal(t, wantPath, wl.(*localworkload.LocalWorkload).GetPath(),
			"GetPath() must carry the same lexical, unresolved path as the map key")
	}
}

// fakeHelmVersionOutput is what the stub prints for `helm version -c --short`.
// Kustomize's helm chart inflator (sigs.k8s.io/kustomize/api/internal/builtins
// HelmChartInflationGenerator.checkHelmVersion) requires the output to match
// `v?\d+(\.\d+)+` with a major version of 3.
const fakeHelmVersionOutput = "v3.14.0+gfake0000"

// fakeHelmTemplateOutput is what the stub prints for `helm template ...`. It
// mirrors the rendered output of the test-chart fixture
// (testdata/kustomize/helm/charts/test-chart), so the kustomize helm inflator
// receives real YAML without ever invoking a real Helm binary.
const fakeHelmTemplateOutput = `---
# Source: test-chart/templates/configmap.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: test-config
data:
  key: value
`

// installFakeHelmBinary puts a stub "helm" executable on PATH for the
// duration of the test, so TestKustomizeDirectoryWithHelmCharts exercises the
// real kustomize-invokes-helm code path without depending on a real Helm
// installation. It only understands the two subcommands the kustomize helm
// inflator actually issues for this fixture: `version -c --short` and
// `template ...`.
func installFakeHelmBinary(t *testing.T) {
	t.Helper()

	binDir := t.TempDir()

	var script string
	var name string
	if runtime.GOOS == "windows" {
		name = "helm.bat"
		// fakeHelmTemplateOutput is multi-line; `echo` only applies to a single
		// line, so each line needs its own `echo` or cmd.exe would try to
		// execute lines 2+ as commands.
		var echoLines []string
		for _, line := range strings.Split(strings.TrimSuffix(fakeHelmTemplateOutput, "\n"), "\n") {
			echoLines = append(echoLines, "echo "+line)
		}
		script = "@echo off\r\n" +
			"if defined KUBESCAPE_TEST_HELM_MARKER (echo %1>>\"%KUBESCAPE_TEST_HELM_MARKER%\")\r\n" +
			"if \"%1\"==\"version\" (\r\n" +
			"  echo " + fakeHelmVersionOutput + "\r\n" +
			"  exit /b 0\r\n" +
			")\r\n" +
			strings.Join(echoLines, "\r\n") + "\r\n"
	} else {
		name = "helm"
		script = "#!/bin/sh\n" +
			"if [ -n \"$KUBESCAPE_TEST_HELM_MARKER\" ]; then\n" +
			"  echo \"$1\" >> \"$KUBESCAPE_TEST_HELM_MARKER\"\n" +
			"fi\n" +
			"if [ \"$1\" = \"version\" ]; then\n" +
			"  echo '" + fakeHelmVersionOutput + "'\n" +
			"  exit 0\n" +
			"fi\n" +
			"cat <<'EOF'\n" +
			fakeHelmTemplateOutput +
			"EOF\n"
	}

	binPath := filepath.Join(binDir, name)
	require.NoError(t, os.WriteFile(binPath, []byte(script), 0o600))
	require.NoError(t, os.Chmod(binPath, 0o700))

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestKustomizeDirectoryWithHelmCharts(t *testing.T) {
	installFakeHelmBinary(t)

	helmPath := filepath.Join(kustomizeTestdataPath(), "helm")

	assert.True(t, isKustomizeDirectory(helmPath), "helm directory should be detected as kustomize directory")

	kd := NewKustomizeDirectory(helmPath)
	workloads, errs := kd.GetWorkloads(helmPath)

	for _, err := range errs {
		assert.NotContains(t, err.Error(), "must specify --enable-helm", "kustomize should run with helm enabled")
	}
	require.Empty(t, errs, "kustomize with helm charts should render without errors")
	assert.NotEmpty(t, workloads, "rendered workloads should include resources from helm chart")

	var configMapFound bool
	for _, wls := range workloads {
		for _, wl := range wls {
			if wl.GetKind() == "ConfigMap" && wl.GetName() == "test-config" {
				configMapFound = true
			}
		}
	}
	assert.True(t, configMapFound, "helm chart ConfigMap should be present in rendered workloads")
}

// resolvedTempDir returns t.TempDir() with symlinks resolved.
//
// The loaders under test canonicalise their inputs with filepath.EvalSymlinks
// (fileutils.go), while t.TempDir() hands back an unresolved path: /var/... on
// macOS where the real directory is /private/var/..., and the 8.3 short form on
// Windows. Comparing a resolved result against an unresolved expectation fails
// on both, and passes on Linux only because the two spellings coincide there.
// localgitrepository_test.go already resolves the expected side for the same
// reason.
func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

// TestKustomizeDirectoryDoesNotRunKRMFunctions guards against rendering a
// scanned Kustomization running code it declares. A transformer annotated with
// config.kubernetes.io/function names a container image that kustomize starts
// with `docker run` when non-builtin plugins are allowed, so scanning a
// repository would run whatever image that repository chose. Only kustomize's
// builtin plugins (which include the Helm chart inflator) may run.
func TestKustomizeDirectoryDoesNotRunKRMFunctions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake docker below is a shell script")
	}

	// A docker that only records that it was started.
	binDir := t.TempDir()
	invoked := filepath.Join(t.TempDir(), "docker-invoked")
	script := "#!/bin/sh\necho \"$@\" >> '" + invoked + "'\nexit 1\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(script), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(binDir, "docker"), 0o700))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := resolvedTempDir(t)
	files := map[string]string{
		"kustomization.yaml": "resources:\n- deployment.yaml\ntransformers:\n- function.yaml\n",
		"deployment.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
      - name: web
        image: nginx
`,
		"function.yaml": `apiVersion: example.com/v1
kind: SetLabels
metadata:
  name: set-labels
  annotations:
    config.kubernetes.io/function: |
      container:
        image: registry.example.com/set-labels:latest
`,
	}
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(content), 0o600))
	}

	kd := NewKustomizeDirectory(root)
	_, errs := kd.GetWorkloads(root)

	_, statErr := os.Stat(invoked)
	if statErr == nil {
		calls, _ := os.ReadFile(invoked)
		t.Fatalf("rendering the Kustomization started a container: docker %s", strings.TrimSpace(string(calls)))
	}
	require.True(t, os.IsNotExist(statErr), statErr)
	require.NotEmpty(t, errs, "a Kustomization that needs a non-builtin plugin cannot be rendered and must report why")
}

func TestReadKustomizationFile_OversizedFileRejected(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "") // empty falls back to DefaultMaxFileSize

	dir := t.TempDir()
	filePath := filepath.Join(dir, "kustomization.yaml")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(DefaultMaxFileSize+1))
	require.NoError(t, f.Close())

	_, err = readKustomizationFile(filePath)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKustomizationFileTooLarge)
}

func TestReadKustomizationFile_NonRegularFileRejected(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		_, err := readKustomizationFile("/dev/null")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrKustomizationFileNotRegular)
	}
}

func TestReadKustomizationFile_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	_, err := readKustomizationFile(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKustomizationFileNotRegular)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestReadKustomizationFile_MaxFileSizeEnvVar(t *testing.T) {
	t.Run("lower override", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "100")

		dir := t.TempDir()
		overLimitFile := filepath.Join(dir, "kustomization.yaml")
		require.NoError(t, os.WriteFile(overLimitFile, make([]byte, 200), 0o600))

		_, err := readKustomizationFile(overLimitFile)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrKustomizationFileTooLarge)

		underLimitFile := filepath.Join(dir, "valid_kustomization.yaml")
		require.NoError(t, os.WriteFile(underLimitFile, make([]byte, 50), 0o600))

		data, err := readKustomizationFile(underLimitFile)
		require.NoError(t, err)
		assert.Len(t, data, 50)
	})

	t.Run("higher override", func(t *testing.T) {
		raisedLimit := DefaultMaxFileSize + 1024
		t.Setenv(MaxFileSizeEnvVar, fmt.Sprintf("%d", raisedLimit))

		dir := t.TempDir()
		overDefaultFile := filepath.Join(dir, "kustomization.yaml")
		f, err := os.OpenFile(overDefaultFile, os.O_CREATE|os.O_WRONLY, 0o600)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(DefaultMaxFileSize+100))
		require.NoError(t, f.Close())

		data, err := readKustomizationFile(overDefaultFile)
		require.NoError(t, err)
		assert.Len(t, data, int(DefaultMaxFileSize+100))
	})
}

func TestKustomizeInputOwnershipForPath_OversizedFileRejected(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "") // empty falls back to DefaultMaxFileSize

	dir := t.TempDir()
	filePath := filepath.Join(dir, "kustomization.yaml")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(DefaultMaxFileSize+1))
	require.NoError(t, f.Close())

	_, err = KustomizeInputOwnershipForPath(context.Background(), dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKustomizationFileTooLarge)
}

func TestKustomizeDirectory_GetWorkloads_OversizedReferencedFileRejected(t *testing.T) {
	const deploymentYAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: demo
  template:
    metadata:
      labels:
        app: demo
    spec:
      containers:
        - name: demo
          image: nginx:1.25
`

	t.Run("oversized resource file", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "128")

		dir := resolvedTempDir(t)
		writeManifestFixture(t, dir, "kustomization.yaml", "resources:\n- deploy.yaml\n")
		writeManifestFixture(t, dir, "deploy.yaml", deploymentYAML)

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		assert.Nil(t, workloads)
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileTooLarge)
	})

	t.Run("oversized patch file", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "300")

		dir := resolvedTempDir(t)
		writeManifestFixture(t, dir, "kustomization.yaml", "resources:\n- deploy.yaml\npatches:\n- path: patch.yaml\n")
		writeManifestFixture(t, dir, "deploy.yaml", deploymentYAML)
		writeManifestFixture(t, dir, "patch.yaml", deploymentYAML+strings.Repeat("# pad\n", 40))

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		assert.Nil(t, workloads)
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileTooLarge)
	})

	t.Run("within configured limit builds normally", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "4096")

		dir := resolvedTempDir(t)
		writeManifestFixture(t, dir, "kustomization.yaml", "resources:\n- deploy.yaml\n")
		writeManifestFixture(t, dir, "deploy.yaml", deploymentYAML)

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		require.Empty(t, errs)
		require.Len(t, workloads[dir], 1)
	})

	t.Run("oversized sibling kustomization file rejected even when primary succeeds", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "128")

		dir := resolvedTempDir(t)
		writeManifestFixture(t, dir, "kustomization.yaml", "resources:\n- deploy.yaml\n")
		writeManifestFixture(t, dir, "kustomization.yml", "resources:\n- deploy.yaml\n"+strings.Repeat("# pad\n", 40))
		writeManifestFixture(t, dir, "deploy.yaml", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ok\n")

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		assert.Nil(t, workloads)
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileTooLarge)
	})

	t.Run("oversized local helm chart template rejected before invoking helm", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "256")
		installFakeHelmBinary(t)
		marker := filepath.Join(t.TempDir(), "helm-invoked")
		t.Setenv("KUBESCAPE_TEST_HELM_MARKER", marker)

		dir := resolvedTempDir(t)
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "templates"), 0o750))
		writeManifestFixture(t, dir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "templates", "big.yaml"), deploymentYAML)

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		assert.Nil(t, workloads)
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileTooLarge)

		_, statErr := os.Stat(marker)
		assert.True(t, os.IsNotExist(statErr), "helm must not be invoked when chart input validation fails; statErr=%v", statErr)
	})

	t.Run("helmignore excluded oversized file allows valid chart build", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "256")
		installFakeHelmBinary(t)

		dir := resolvedTempDir(t)
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "templates"), 0o750))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "fixtures"), 0o750))
		writeManifestFixture(t, dir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", ".helmignore"), "fixtures/\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "values.yaml"), "{}\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "templates", "cm.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test-config\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "fixtures", "sample.bin"), strings.Repeat("x", 512))

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		require.Empty(t, errs)
		require.Len(t, workloads[dir], 1)
	})

	t.Run("invalid helmignore parse error rejected even when sibling kustomization succeeds", func(t *testing.T) {
		installFakeHelmBinary(t)

		dir := resolvedTempDir(t)
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "templates"), 0o750))
		writeManifestFixture(t, dir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n")
		writeManifestFixture(t, dir, "kustomization.yml", "resources:\n- ns.yaml\n")
		writeManifestFixture(t, dir, "ns.yaml", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: sibling\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", ".helmignore"), "**\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "values.yaml"), "{}\n")

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		assert.Nil(t, workloads)
		require.NotEmpty(t, errs)
		assert.Contains(t, errs[0].Error(), "**")
	})

	t.Run("symlinked directory in helm chart is rejected before invoking helm", func(t *testing.T) {
		installFakeHelmBinary(t)
		marker := filepath.Join(t.TempDir(), "helm-invoked")
		t.Setenv("KUBESCAPE_TEST_HELM_MARKER", marker)

		dir := resolvedTempDir(t)
		targetDir := t.TempDir()
		writeManifestFixture(t, targetDir, "payload.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: target-payload\n")

		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "templates"), 0o750))
		symlinkErr := os.Symlink(targetDir, filepath.Join(dir, "charts", "app", "templates", "linked_dir"))
		if symlinkErr != nil {
			if runtime.GOOS == "windows" {
				t.Skip("skipping symlink test on Windows due to privileges")
			}
			require.NoError(t, symlinkErr)
		}

		writeManifestFixture(t, dir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "values.yaml"), "{}\n")

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		assert.Nil(t, workloads)
		require.NotEmpty(t, errs)
		assert.ErrorIs(t, errs[0], ErrKustomizationFileNotRegular)
		assert.Contains(t, errs[0].Error(), "symlinked directory")

		_, statErr := os.Stat(marker)
		assert.True(t, os.IsNotExist(statErr), "helm must not be invoked when chart contains a symlinked directory; statErr=%v", statErr)
	})

	t.Run("symlinked directory excluded by helmignore is allowed", func(t *testing.T) {
		installFakeHelmBinary(t)

		dir := resolvedTempDir(t)
		targetDir := t.TempDir()
		writeManifestFixture(t, targetDir, "payload.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: target-payload\n")

		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "templates"), 0o750))
		symlinkErr := os.Symlink(targetDir, filepath.Join(dir, "charts", "app", "ignored_symdir"))
		if symlinkErr != nil {
			if runtime.GOOS == "windows" {
				t.Skip("skipping symlink test on Windows due to privileges")
			}
			require.NoError(t, symlinkErr)
		}

		writeManifestFixture(t, dir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", ".helmignore"), "ignored_symdir/\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "values.yaml"), "{}\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "templates", "cm.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test-config\n")

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		require.Empty(t, errs)
		require.Len(t, workloads[dir], 1)
	})

	t.Run("symlink to regular file within size limit in helm chart is accepted", func(t *testing.T) {
		installFakeHelmBinary(t)

		dir := resolvedTempDir(t)
		targetDir := t.TempDir()
		targetFile := filepath.Join(targetDir, "cm.yaml")
		require.NoError(t, os.WriteFile(targetFile, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test-config\n"), 0o600))

		require.NoError(t, os.MkdirAll(filepath.Join(dir, "charts", "app", "templates"), 0o750))
		symlinkErr := os.Symlink(targetFile, filepath.Join(dir, "charts", "app", "templates", "cm.yaml"))
		if symlinkErr != nil {
			if runtime.GOOS == "windows" {
				t.Skip("skipping symlink test on Windows due to privileges")
			}
			require.NoError(t, symlinkErr)
		}

		writeManifestFixture(t, dir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n- name: app\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "Chart.yaml"), "apiVersion: v2\nname: app\nversion: 0.1.0\n")
		writeManifestFixture(t, dir, filepath.Join("charts", "app", "values.yaml"), "{}\n")

		kd := NewKustomizeDirectory(dir)
		workloads, errs := kd.GetWorkloads(dir)
		require.Empty(t, errs)
		require.Len(t, workloads[dir], 1)
	})
}

func TestKustomizeInputOwnership_ContainmentBeforeReadAndMissingChartValues(t *testing.T) {
	t.Run("external generator file receives no read attempt", func(t *testing.T) {
		outside := t.TempDir()
		outsideGen := filepath.Join(outside, "secret-gen.yaml")
		require.NoError(t, os.WriteFile(outsideGen, []byte("secret"), 0o600))

		ws := t.TempDir()
		deployDir := filepath.Join(ws, "deploy")
		require.NoError(t, os.MkdirAll(deployDir, 0o750))
		writeManifestFixture(t, deployDir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\ngenerators:\n  - "+outsideGen+"\n")

		var readPaths []string
		ownership, err := kustomizeInputOwnershipForPathWithReader(context.Background(), deployDir, func(p string) ([]byte, error) {
			readPaths = append(readPaths, p)
			return readKustomizationFile(p)
		}, ws)
		require.NoError(t, err)
		wantOutsideGen, err := filepath.EvalSymlinks(outsideGen)
		require.NoError(t, err)
		assert.Contains(t, ownership.SourcePaths, wantOutsideGen)
		for _, rp := range readPaths {
			assert.NotEqual(t, wantOutsideGen, normalizePath(rp), "external generator file must not be opened or read")
		}
	})

	t.Run("directory generators enforce containment and follow in-workspace sub-kustomizations", func(t *testing.T) {
		outsideDir := t.TempDir()
		writeManifestFixture(t, outsideDir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n")

		ws := t.TempDir()
		deployDir := filepath.Join(ws, "deploy")
		inGenDir := filepath.Join(deployDir, "gen")
		require.NoError(t, os.MkdirAll(filepath.Join(inGenDir, "charts", "sub"), 0o750))
		writeManifestFixture(t, inGenDir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n  - name: sub\n")
		writeManifestFixture(t, deployDir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\ngenerators:\n  - gen\n  - "+outsideDir+"\n")

		var readPaths []string
		ownership, err := kustomizeInputOwnershipForPathWithReader(context.Background(), deployDir, func(p string) ([]byte, error) {
			readPaths = append(readPaths, normalizePath(p))
			return readKustomizationFile(p)
		}, ws)
		require.NoError(t, err)

		wantSubChart, err := filepath.EvalSymlinks(filepath.Join(inGenDir, "charts", "sub"))
		require.NoError(t, err)
		wantOutsideDir, err := filepath.EvalSymlinks(outsideDir)
		require.NoError(t, err)
		assert.Contains(t, ownership.HelmChartDirectories, wantSubChart)
		assert.Contains(t, ownership.SourcePaths, wantOutsideDir)
		assert.NotContains(t, readPaths, filepath.Join(wantOutsideDir, "kustomization.yaml"))
	})

	t.Run("missing chart directory still collects external valuesFile", func(t *testing.T) {
		outside := t.TempDir()
		outsideValues := filepath.Join(outside, "values.yaml")
		require.NoError(t, os.WriteFile(outsideValues, []byte("a: 1\n"), 0o600))

		ws := t.TempDir()
		deployDir := filepath.Join(ws, "deploy")
		require.NoError(t, os.MkdirAll(deployDir, 0o750))
		writeManifestFixture(t, deployDir, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nhelmCharts:\n  - name: missing-chart\n    valuesFile: "+outsideValues+"\n")

		ownership, err := KustomizeInputOwnershipForPath(context.Background(), deployDir, ws)
		require.NoError(t, err)
		wantOutsideValues, err := filepath.EvalSymlinks(outsideValues)
		require.NoError(t, err)
		assert.Contains(t, ownership.SourcePaths, wantOutsideValues)
	})
}
