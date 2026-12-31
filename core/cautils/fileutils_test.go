package cautils

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func onlineBoutiquePath() string {
	o, _ := os.Getwd()
	return filepath.Join(filepath.Dir(o), "..", "examples", "online-boutique")
}

func helmChartPath() string {
	o, _ := os.Getwd()
	return filepath.Join(filepath.Dir(o), "..", "examples", "helm_chart")
}

func TestListFiles(t *testing.T) {

	filesPath := onlineBoutiquePath()

	files, errs := listFiles(filesPath, nil)
	assert.Equal(t, 0, len(errs))
	assert.Equal(t, 13, len(files))
}

func TestListFilesNestedGlob(t *testing.T) {
	root := filepath.Join(t.TempDir(), "manifests[old]")
	for _, name := range []string{"deploy.yaml", "app/deploy.yaml", "app/deep/deploy.yaml", "app/service.json", "app/x}y.json", "app/main.tf", "app/{literal}.tf", "app/{draft.tf", "app/deep/{nested.tf", "app/deep/{draft.yaml", "app/upper.TF", "other/notes.txt"} {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, nil, 0o600))
	}

	for _, tt := range []struct {
		pattern string
		want    []string
	}{
		{"*/deploy.yaml", []string{"app/deploy.yaml"}},
		{"*/x}y.json", []string{"app/x}y.json"}},
		{"**/x}y.json", []string{"app/x}y.json"}},
		{"**/*.yaml", []string{"deploy.yaml", "app/deploy.yaml", "app/deep/deploy.yaml", "app/deep/{draft.yaml"}},
		{"**/{draft.yaml", []string{"app/deep/{draft.yaml"}},
		{"**/{draft.{yaml,json}", []string{"app/deep/{draft.yaml"}},
		{"[a]pp/deploy.yaml", []string{"app/deploy.yaml"}},
		{"*.yaml", []string{"deploy.yaml", "app/deploy.yaml", "app/deep/deploy.yaml", "app/deep/{draft.yaml"}},
		{"deploy.yaml", []string{"deploy.yaml"}},
	} {
		t.Run(tt.pattern, func(t *testing.T) {
			files, errs := listFiles(filepath.Join(root, filepath.FromSlash(tt.pattern)), nil)
			require.Empty(t, errs)
			var want []string
			for _, name := range tt.want {
				want = append(want, filepath.Join(root, filepath.FromSlash(name)))
			}
			assert.ElementsMatch(t, want, files)
		})
	}

	filter, err := NewPathFilter(root, []string{"app/deep/"})
	require.NoError(t, err)
	files, errs := listFiles(filepath.Join(root, "**", "*.yaml"), filter)
	require.Empty(t, errs)
	assert.ElementsMatch(t, []string{filepath.Join(root, "deploy.yaml"), filepath.Join(root, "app", "deploy.yaml")}, files)

	dirs, errs := listDirs(filepath.Join(root, "*", "deep"), nil)
	require.Empty(t, errs)
	assert.Equal(t, []string{filepath.Join(root, "app", "deep")}, dirs)

	terraformGlob := filepath.Join(root, "**", "*.tf")
	files, errs = ScanGlobPaths(terraformGlob, nil)
	require.Empty(t, errs)
	assert.Empty(t, files)

	files, errs = ScanGlobCollisionPaths(terraformGlob, nil)
	require.Empty(t, errs)
	assert.ElementsMatch(t, []string{filepath.Join(root, "app", "main.tf"), filepath.Join(root, "app", "{literal}.tf"), filepath.Join(root, "app", "{draft.tf"), filepath.Join(root, "app", "deep", "{nested.tf")}, files)

	for _, tc := range []struct {
		pattern string
		file    string
	}{
		{"*/{literal}.tf", "app/{literal}.tf"},
		{"*/{draft.tf", "app/{draft.tf"},
		{"**/{nested.tf", "app/deep/{nested.tf"},
		{"[!a]pp/main.tf", "app/main.tf"},
		{"*/upper.TF", "app/upper.TF"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			files, errs := ScanGlobCollisionPaths(filepath.Join(root, filepath.FromSlash(tc.pattern)), nil)
			require.Empty(t, errs)
			assert.Equal(t, []string{filepath.Join(root, filepath.FromSlash(tc.file))}, files)
		})
	}

	files, errs = ScanGlobCollisionPaths(filepath.Join(root, "**", "*.txt"), nil)
	require.Empty(t, errs)
	assert.Empty(t, files)
}

func TestScanGlobRejectsMalformedPatternsWithoutCandidates(t *testing.T) {
	root := t.TempDir()
	for _, pattern := range []string{"deploy*[.yaml", "**/[draft.yaml", "**/{draft[.yaml", "**/[!]/deploy.yaml"} {
		t.Run(pattern, func(t *testing.T) {
			input := filepath.Join(root, filepath.FromSlash(pattern))
			for _, scan := range []func(string, *PathFilter) ([]string, []error){ScanGlobPaths, ScanGlobCollisionPaths} {
				paths, errs := scan(input, nil)
				assert.Empty(t, paths)
				require.NotEmpty(t, errs)
				for _, err := range errs {
					assert.ErrorIs(t, err, filepath.ErrBadPattern)
				}
			}
		})
	}
}

func TestListFilesNestedGlobSkipsDirectoriesBeyondFixedDepth(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "a", "archive")
	require.NoError(t, os.MkdirAll(archive, 0o750))
	require.NoError(t, os.Chmod(archive, 0))
	t.Cleanup(func() { require.NoError(t, os.Chmod(archive, 0o750)) })
	if _, err := os.ReadDir(archive); !os.IsPermission(err) {
		t.Skip("cannot make the archive directory unreadable")
	}

	manifest := filepath.Join(root, "b", "deploy.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(manifest), 0o750))
	require.NoError(t, os.WriteFile(manifest, nil, 0o600))

	files, errs := listFiles(filepath.Join(root, "*", "deploy.yaml"), nil)
	require.Empty(t, errs)
	assert.Equal(t, []string{manifest}, files)
}

func TestLoadResourcesFromFilesDoesNotSubstituteNestedBasenameForMissingExactPath(t *testing.T) {
	root := t.TempDir()
	nestedDir := filepath.Join(root, "nested")
	require.NoError(t, os.MkdirAll(nestedDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(nestedDir, "manifest.yaml"), []byte(`apiVersion: v1
kind: Pod
metadata:
  name: nested
`), 0o600))

	requestedPath := filepath.Join(root, "manifest.yaml")
	workloads, skipped, err := LoadResourcesFromFiles(context.Background(), requestedPath, root, nil)

	require.ErrorIs(t, err, ErrNoManifestFiles)
	assert.Empty(t, workloads)
	assert.Empty(t, skipped)

	workloads, _, err = LoadResourcesFromFiles(context.Background(), filepath.Join(root, "*.yaml"), root, nil)
	require.NoError(t, err)
	assert.Contains(t, workloads, filepath.Join(nestedDir, "manifest.yaml"), "explicit glob behavior must remain recursive")
}

func TestLoadResourcesFromFiles(t *testing.T) {
	workloads, _, err := LoadResourcesFromFiles(context.Background(), onlineBoutiquePath(), "", nil)
	require.NoError(t, err)
	assert.Equal(t, 12, len(workloads))

	for i, w := range workloads {
		switch filepath.Base(i) {
		case "adservice.yaml":
			assert.Equal(t, 2, len(w))
			assert.Equal(t, "apps/v1//Deployment/adservice", getRelativePath(w[0].GetID()))
			assert.Equal(t, "/v1//Service/adservice", getRelativePath(w[1].GetID()))
		}
	}
}

func TestLoadResourcesFromFiles_RejectsTrailingJSONInExplicitFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifests.json")
	data := []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"}}
{"apiVersion":"v1","kind":"Service","metadata":{"name":"second"}}`)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	workloads, skipped, err := LoadResourcesFromFiles(context.Background(), path, filepath.Dir(path), nil)

	require.Error(t, err)
	assert.ErrorContains(t, err, "multiple top-level JSON values")
	assert.Empty(t, workloads)
	require.Len(t, skipped, 1)
	assert.Equal(t, path, skipped[0].Path)
}

func TestLoadResourcesFromFiles_SupportsMixedCaseExtensions(t *testing.T) {
	o, _ := os.Getwd()
	testDir := filepath.Join(o, "testdata", "mixed_extensions")
	workloads, _, err := LoadResourcesFromFiles(context.Background(), testDir, "", nil)
	require.NoError(t, err)
	assert.Equal(t, 2, len(workloads))

	expectedFiles := []string{
		filepath.Join(testDir, "pod.yaml"),
		filepath.Join(testDir, "service.YAML"),
	}

	for _, ef := range expectedFiles {
		_, ok := workloads[ef]
		assert.True(t, ok, "Expected workload for file %s", ef)
	}
}

// helmChartLayoutPath returns the fixture holding a chart with templates, crds and a subchart.
func helmChartLayoutPath() string {
	o, _ := os.Getwd()
	return filepath.Join(o, "testdata", "helm_chart_layout")
}

// TestLoadResourcesFromFiles_SkipsHelmTemplates asserts that, for a chart the render covered, the
// plain-YAML loader leaves the templates to the helm render and keeps loading the rest of the chart.
func TestLoadResourcesFromFiles_SkipsHelmTemplates(t *testing.T) {
	testDir := helmChartLayoutPath()
	renderedCharts := []string{
		filepath.Join(testDir, "mychart"),
		filepath.Join(testDir, "mychart", "charts", "mysubchart"),
	}
	workloads, _, err := LoadResourcesFromFiles(context.Background(), testDir, testDir, renderedCharts)
	require.NoError(t, err)

	expectedFiles := []string{
		filepath.Join(testDir, "plain-pod.yaml"),
		filepath.Join(testDir, "mychart", "crds", "widget.yaml"),
	}
	for _, ef := range expectedFiles {
		_, ok := workloads[ef]
		assert.Truef(t, ok, "expected workload for file %s", ef)
	}
	assert.Equal(t, len(expectedFiles), len(workloads))
}

// TestLoadResourcesFromFiles_SkipsHelmTemplatesOfScannedChart asserts that scanning a chart
// directly skips its templates too, since charts are detected recursively rather than at the input.
func TestLoadResourcesFromFiles_SkipsHelmTemplatesOfScannedChart(t *testing.T) {
	testDir := filepath.Join(helmChartLayoutPath(), "mychart")
	renderedCharts := []string{testDir, filepath.Join(testDir, "charts", "mysubchart")}
	workloads, _, err := LoadResourcesFromFiles(context.Background(), testDir, testDir, renderedCharts)
	require.NoError(t, err)

	expectedFile := filepath.Join(testDir, "crds", "widget.yaml")
	_, ok := workloads[expectedFile]
	assert.Truef(t, ok, "expected workload for file %s", expectedFile)
	assert.Equal(t, 1, len(workloads))
}

// TestLoadResourcesFromFiles_SkipsTemplatesOfUnrenderedChart asserts that when a chart is absent
// from renderedCharts (its helm render failed), its templates are recorded as skipped instead of
// being scanned as plain YAML without the chart's values.
func TestLoadResourcesFromFiles_SkipsTemplatesOfUnrenderedChart(t *testing.T) {
	testDir := filepath.Join(helmChartLayoutPath(), "mychart")
	workloads, skips, err := LoadResourcesFromFiles(context.Background(), testDir, testDir, nil)
	require.NoError(t, err)

	staticTemplate := filepath.Join(testDir, "templates", "serviceaccount.yaml")
	assert.NotContains(t, workloads, staticTemplate)
	assert.Contains(t, skips, SkippedManifest{Path: staticTemplate, Reason: unrenderedHelmTemplateReason})
}

// TestLoadResourcesFromFiles_SkipsSymlinkToUnrenderedTemplate asserts that a manifest symlinked
// from outside templates/ into the template of an unrendered chart is skipped, not scanned.
func TestLoadResourcesFromFiles_SkipsSymlinkToUnrenderedTemplate(t *testing.T) {
	dir := t.TempDir()
	chart := filepath.Join(dir, "chart")
	require.NoError(t, os.MkdirAll(filepath.Join(chart, "templates"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(chart, "Chart.yaml"), []byte("apiVersion: v2\nname: chart\nversion: 0.1.0\n"), 0o600))
	template := filepath.Join(chart, "templates", "sa.yaml")
	require.NoError(t, os.WriteFile(template, []byte("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: sa\n"), 0o600))
	link := filepath.Join(dir, "linked.yaml")
	if err := os.Symlink(template, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	workloads, skips, err := LoadResourcesFromFiles(context.Background(), dir, dir, nil)
	require.NoError(t, err)

	assert.Empty(t, workloads)
	assert.Contains(t, skips, SkippedManifest{Path: link, Reason: unrenderedHelmTemplateReason})
}

// TestLoadResourcesFromFiles_ScansTemplateNamedAsInput asserts that a template file passed as the
// input itself is still scanned, even though its chart was not rendered.
func TestLoadResourcesFromFiles_ScansTemplateNamedAsInput(t *testing.T) {
	testDir := filepath.Join(helmChartLayoutPath(), "mychart")
	staticTemplate := filepath.Join(testDir, "templates", "serviceaccount.yaml")
	workloads, skips, err := LoadResourcesFromFiles(context.Background(), staticTemplate, testDir, nil)
	require.NoError(t, err)

	assert.Contains(t, workloads, staticTemplate)
	assert.Empty(t, skips)
}

// TestExcludeHelmTemplateFiles asserts that only the templates of a detected chart are excluded.
func TestExcludeHelmTemplateFiles(t *testing.T) {
	chart := filepath.Join("repo", "mychart")
	subchart := filepath.Join(chart, "charts", "mysubchart")
	helmDirectories := []string{chart, subchart}

	tests := []struct {
		name     string
		file     string
		excluded bool
	}{
		{
			name:     "chart template is excluded",
			file:     filepath.Join(chart, "templates", "deployment.yaml"),
			excluded: true,
		},
		{
			name:     "nested chart template is excluded",
			file:     filepath.Join(chart, "templates", "rbac", "role.yaml"),
			excluded: true,
		},
		{
			name:     "subchart template is excluded",
			file:     filepath.Join(subchart, "templates", "service.yaml"),
			excluded: true,
		},
		{
			name:     "crd is kept, helm does not render it",
			file:     filepath.Join(chart, "crds", "widget.yaml"),
			excluded: false,
		},
		{
			name:     "chart metadata is kept",
			file:     filepath.Join(chart, "values.yaml"),
			excluded: false,
		},
		{
			name:     "file outside a chart is kept",
			file:     filepath.Join("repo", "plain-pod.yaml"),
			excluded: false,
		},
		{
			name:     "directory sharing the templates prefix is kept",
			file:     filepath.Join(chart, "templates-docs", "example.yaml"),
			excluded: false,
		},
		{
			name:     "chart sharing a name prefix is kept",
			file:     filepath.Join("repo", "mychart-docs", "templates", "example.yaml"),
			excluded: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remaining := excludeHelmTemplateFiles([]string{tt.file}, helmDirectories)
			if tt.excluded {
				assert.Empty(t, remaining)
			} else {
				assert.Equal(t, []string{tt.file}, remaining)
			}
		})
	}
}

// TestExcludeHelmTemplateFiles_NoCharts asserts that a scan without charts keeps every file.
func TestExcludeHelmTemplateFiles_NoCharts(t *testing.T) {
	files := []string{filepath.Join("repo", "templates", "pod.yaml")}
	assert.Equal(t, files, excludeHelmTemplateFiles(files, nil))
}

// TestExcludeHelmChartMetadataFiles asserts that the fixed Helm chart-metadata
// files are dropped by name while all other files survive, regardless of depth.
func TestExcludeHelmChartMetadataFiles(t *testing.T) {
	files := []string{
		filepath.Join("repo", "chart", "Chart.yaml"),
		filepath.Join("repo", "chart", "Chart.lock"),
		filepath.Join("repo", "chart", "values.yaml"),
		filepath.Join("repo", "chart", "templates", "deployment.yaml"),
		filepath.Join("repo", "chart-docs", "Chart.yaml.example"),
		filepath.Join("repo", "pod.yaml"),
	}
	remaining := excludeHelmChartMetadataFiles(files)
	assert.Equal(t, []string{
		filepath.Join("repo", "chart", "values.yaml"),
		filepath.Join("repo", "chart", "templates", "deployment.yaml"),
		filepath.Join("repo", "chart-docs", "Chart.yaml.example"),
		filepath.Join("repo", "pod.yaml"),
	}, remaining)
}

// TestIsUnderAnyDir asserts that containment is decided by canonical relative
// paths, not by string prefix equality: siblings that merely share a directory
// prefix must not be reported as contained, and a directory named "." must stay
// confined to its location (#2889).
func TestIsUnderAnyDir(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		dirs      []string
		contained bool
	}{
		{
			name:      "file directly inside directory",
			path:      "/repo/app/deployment.yaml",
			dirs:      []string{"/repo/app"},
			contained: true,
		},
		{
			name:      "file nested below directory",
			path:      "/repo/app/config/base/pod.yaml",
			dirs:      []string{"/repo/app"},
			contained: true,
		},
		{
			name:      "sibling sharing a prefix is outside",
			path:      "/repo/app-docs/deployment.yaml",
			dirs:      []string{"/repo/app"},
			contained: false,
		},
		{
			name:      "unrelated path is outside",
			path:      "/repo/other/pod.yaml",
			dirs:      []string{"/repo/app"},
			contained: false,
		},
		{
			name:      "every path is under the root directory",
			path:      "/repo/app/deployment.yaml",
			dirs:      []string{string(filepath.Separator)},
			contained: true,
		},
		{
			name:      "parent directory does not claim a sibling",
			path:      "/repo/app/deployment.yaml",
			dirs:      []string{"/repo"},
			contained: true,
		},
		{
			name:      "relative path is resolved against the working directory",
			path:      "app/deployment.yaml",
			dirs:      []string{"app"},
			contained: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.contained, IsUnderAnyDir(tt.path, tt.dirs))
		})
	}
}

// TestDirSetContains asserts that the ancestor walk decides containment exactly
// as the per-directory relative-path comparison it replaces, including for a
// sibling sharing a name prefix and for a directory absent from the set.
func TestDirSetContains(t *testing.T) {
	set := newDirSet([]string{"/repo/app", "/repo/charts/web/templates"})

	tests := []struct {
		name      string
		path      string
		contained bool
	}{
		{name: "the directory itself", path: "/repo/app", contained: true},
		{name: "file directly inside", path: "/repo/app/deployment.yaml", contained: true},
		{name: "file nested below", path: "/repo/app/config/base/pod.yaml", contained: true},
		{name: "second member of the set", path: "/repo/charts/web/templates/svc.yaml", contained: true},
		{name: "sibling sharing a prefix", path: "/repo/app-docs/deployment.yaml", contained: false},
		{name: "parent of a member", path: "/repo/charts/web/Chart.yaml", contained: false},
		{name: "unrelated path", path: "/other/pod.yaml", contained: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.contained, set.contains(tt.path))
		})
	}

	assert.False(t, newDirSet(nil).contains("/repo/app/deployment.yaml"), "an empty set contains nothing")
	assert.True(t, newDirSet([]string{string(filepath.Separator)}).contains("/repo/app/deployment.yaml"),
		"every absolute path is under the filesystem root")
}

// TestDirSetContains_UncleanDirs asserts that a member that is not lexically
// clean still claims the paths below it, matching the filepath.Rel comparison
// this lookup replaced, which cleaned its arguments itself.
func TestDirSetContains_UncleanDirs(t *testing.T) {
	for _, dir := range []string{"/repo/app/", "/repo/./app", "/repo//app", "/repo/other/../app"} {
		t.Run(dir, func(t *testing.T) {
			set := newDirSet([]string{dir})
			assert.True(t, set.contains("/repo/app/deployment.yaml"), "an unclean member must still claim files below it")
			assert.False(t, set.contains("/repo/app-docs/deployment.yaml"), "a prefix sibling stays outside")
		})
	}
}

// BenchmarkExcludeHelmTemplateFiles covers the repository-scan shape the lookup
// is built for: many files checked against many rendered chart directories.
func BenchmarkExcludeHelmTemplateFiles(b *testing.B) {
	root := b.TempDir()

	charts := make([]string, 0, 200)
	for i := range 200 {
		charts = append(charts, filepath.Join(root, "charts", strconv.Itoa(i)))
	}
	files := make([]string, 0, 2000)
	for i := range 2000 {
		files = append(files, filepath.Join(root, "manifests", strconv.Itoa(i), "deployment.yaml"))
	}

	b.ResetTimer()
	for range b.N {
		excludeHelmTemplateFiles(files, charts)
	}
}

// TestIsUnderAnyDir_CanonicalizesSymlinks asserts that a path reached through a
// symlinked parent is still reported contained when only the physical layout
// matches one of dirs.
func TestIsUnderAnyDir_CanonicalizesSymlinks(t *testing.T) {
	realParent := resolvedTempDir(t)
	dir := filepath.Join(realParent, "app")
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "deployment.yaml"), []byte("apiVersion: v1\n"), 0o600))

	linkedParent := filepath.Join(resolvedTempDir(t), "linked-parent")
	if err := os.Symlink(realParent, linkedParent); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	assert.True(t, IsUnderAnyDir(
		filepath.Join(linkedParent, "app", "deployment.yaml"), []string{dir},
	), "a symlinked copy of the directory must still be treated as contained")
}

func TestLoadResourcesFromHelmCharts(t *testing.T) {
	sourceToWorkloads, sourceToChartName, _, err := LoadResourcesFromHelmCharts(context.Background(), helmChartPath(), HelmValueOptions{})
	assert.NoError(t, err)
	assert.Equal(t, 6, len(sourceToWorkloads))

	for file, workloads := range sourceToWorkloads {

		assert.Equalf(t, 1, len(workloads), "expected 1 workload in file %s", file)

		w := workloads[0]
		assert.True(t, localworkload.IsTypeLocalWorkload(w.GetObject()), "Expected localworkload as object type")
		assert.Equal(t, "kubescape", sourceToChartName[file].Name)
		assert.Equal(t, helmChartPath(), sourceToChartName[file].Path)

		switch filepath.Base(file) {
		case "serviceaccount.yaml":
			assert.Equal(t, "/v1//ServiceAccount/kubescape-discovery", getRelativePath(w.GetID()))
		case "clusterrole.yaml":
			assert.Equal(t, "rbac.authorization.k8s.io/v1//ClusterRole/release-name-kubescape", getRelativePath(w.GetID()))
		case "cronjob.yaml":
			assert.Equal(t, "batch/v1//CronJob/release-name-kubescape", getRelativePath(w.GetID()))
		case "role.yaml":
			assert.Equal(t, "rbac.authorization.k8s.io/v1//Role/release-name-kubescape", getRelativePath(w.GetID()))
		case "rolebinding.yaml":
			assert.Equal(t, "rbac.authorization.k8s.io/v1//RoleBinding/release-name-kubescape", getRelativePath(w.GetID()))
		case "clusterrolebinding.yaml":
			assert.Equal(t, "rbac.authorization.k8s.io/v1//ClusterRoleBinding/release-name-kubescape", getRelativePath(w.GetID()))
		default:
			assert.Failf(t, "missing case for file: %s", filepath.Base(file))
		}
	}
}

func writeTerraformFixture(t *testing.T, directory, resourceName string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(directory, 0o750))
	contents := `
resource "kubernetes_manifest" "` + resourceName + `" {
  manifest = {
    "apiVersion" = "v1"
    "kind"       = "ConfigMap"
    "metadata" = {
      "name"      = "` + resourceName + `"
      "namespace" = "default"
    }
  }
}
`
	require.NoError(t, os.WriteFile(filepath.Join(directory, "main.tf"), []byte(contents), 0o600))
}

// Regression for issue-3348: the Terraform loader used to only inspect the
// single directory it was pointed at, unlike the Helm/Kustomize loaders which
// both discover their configs recursively. A module living below the scan
// root (the extremely common modules/<name>/*.tf layout) was silently never
// scanned - no error, just 0 resources found for the top-level path.
func TestLoadResourcesFromTerraform_DiscoversNestedModuleDirectories(t *testing.T) {
	root := resolvedTempDir(t)
	writeTerraformFixture(t, filepath.Join(root, "modules", "foo"), "root-config")

	sourceToWorkloads, err := LoadResourcesFromTerraform(context.Background(), root)
	require.NoError(t, err)

	total := 0
	for _, wls := range sourceToWorkloads {
		total += len(wls)
	}
	require.Equal(t, 1, total, "resource defined only in modules/foo/main.tf must still be found when scanning the repo root")

	nestedFile := filepath.Join(root, "modules", "foo", "main.tf")
	require.Contains(t, sourceToWorkloads, nestedFile)
	assert.Equal(t, "root-config", sourceToWorkloads[nestedFile][0].GetName())
}

func TestLoadResourcesFromTerraform_DiscoversBracketedModuleDirectory(t *testing.T) {
	root := resolvedTempDir(t)
	bracketedModule := filepath.Join(root, "modules", "app[1]")
	siblingModule := filepath.Join(root, "modules", "app1")
	writeTerraformFixture(t, bracketedModule, "bracketed-config")
	writeTerraformFixture(t, siblingModule, "sibling-config")
	require.NoError(t, os.WriteFile(filepath.Join(bracketedModule, "notes.txt"), []byte("not Terraform"), 0o600))

	workloads, skips, err := LoadResourcesFromTerraformFilteredWithSkips(context.Background(), root, nil, root)
	require.NoError(t, err)
	require.Empty(t, skips)
	bracketedWorkloads := workloads[filepath.Join(bracketedModule, "main.tf")]
	require.Len(t, bracketedWorkloads, 1)
	assert.Equal(t, "bracketed-config", bracketedWorkloads[0].GetName())
	siblingWorkloads := workloads[filepath.Join(siblingModule, "main.tf")]
	require.Len(t, siblingWorkloads, 1)
	assert.Equal(t, "sibling-config", siblingWorkloads[0].GetName())
	assert.Len(t, workloads, 2)
}

func TestLoadResourcesFromTerraform_MixedSuccessAndFailure(t *testing.T) {
	root := resolvedTempDir(t)
	writeTerraformFixture(t, filepath.Join(root, "modules", "good"), "good-config")

	// Create a malformed module
	badModuleDir := filepath.Join(root, "modules", "bad")
	require.NoError(t, os.MkdirAll(badModuleDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(badModuleDir, "main.tf"), []byte("this is not valid HCL"), 0o600))

	sourceToWorkloads, err := LoadResourcesFromTerraform(context.Background(), root)
	require.NoError(t, err, "a single bad module should not fail the whole scan")

	total := 0
	for _, wls := range sourceToWorkloads {
		total += len(wls)
	}
	require.Equal(t, 1, total, "the good module should still be discovered and rendered")

	goodFile := filepath.Join(root, "modules", "good", "main.tf")
	require.Contains(t, sourceToWorkloads, goodFile)
	assert.Equal(t, "good-config", sourceToWorkloads[goodFile][0].GetName())
}

// A directory with no .tf files anywhere must keep returning (nil, nil), the
// same "not a Terraform input" signal LoadResourcesFromTerraform always gave,
// so callers that branch on a nil map don't see a spurious behavior change.
func TestLoadResourcesFromTerraform_NoTerraformFilesReturnsNil(t *testing.T) {
	root := resolvedTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(root, "not-terraform.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"), 0o600))

	sourceToWorkloads, err := LoadResourcesFromTerraform(context.Background(), root)
	require.NoError(t, err)
	assert.Nil(t, sourceToWorkloads)
}

func writeHelmChartFixture(t *testing.T, directory, name string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(directory, "templates"), 0o750))
	writeManifestFixture(t, directory, "Chart.yaml", "apiVersion: v2\nname: "+name+"\nversion: 0.1.0\n")
	writeManifestFixture(t, directory, "values.yaml", "{}\n")
	writeManifestFixture(t, filepath.Join(directory, "templates"), "configmap.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: "+name+"\n")
}

func TestLoadResourcesFromHelmChartsExcludingKustomizeOwnedDirectories(t *testing.T) {
	root := resolvedTempDir(t)
	chartHome := filepath.Join(root, "charts")
	base := filepath.Join(root, "base")
	ownedChart := filepath.Join(base, "charts", "app")
	ownedSubchart := filepath.Join(ownedChart, "charts", "dependency")
	standaloneChart := filepath.Join(chartHome, "standalone")

	writeHelmChartFixture(t, ownedChart, "app")
	writeHelmChartFixture(t, ownedSubchart, "dependency")
	writeHelmChartFixture(t, standaloneChart, "standalone")
	writeManifestFixture(t, root, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - base
`)
	writeManifestFixture(t, base, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmCharts:
  - name: app
    releaseName: app
`)

	ownedDirectories, err := KustomizeHelmChartDirectories(context.Background(), root)
	require.NoError(t, err)
	require.Equal(t, []string{ownedChart, ownedSubchart}, ownedDirectories)

	standaloneTemplate := filepath.Join(standaloneChart, "templates", "configmap.yaml")
	remainingFiles := excludeHelmTemplateFiles([]string{
		filepath.Join(ownedChart, "templates", "configmap.yaml"),
		filepath.Join(ownedSubchart, "templates", "configmap.yaml"),
		standaloneTemplate,
	}, ownedDirectories)
	require.Equal(t, []string{standaloneTemplate}, remainingFiles)

	cwd, err := os.Getwd()
	require.NoError(t, err)
	relativeRoot, err := filepath.Rel(cwd, root)
	require.NoError(t, err)
	for _, tt := range []struct {
		name     string
		scanPath string
	}{
		{name: "absolute scan path", scanPath: root},
		{name: "relative scan path", scanPath: relativeRoot},
	} {
		t.Run(tt.name, func(t *testing.T) {
			workloads, charts, renderedDirectories, err := LoadResourcesFromHelmChartsExcludingDirectories(
				context.Background(), tt.scanPath, HelmValueOptions{}, ownedDirectories,
			)
			require.NoError(t, err)
			require.Equal(t, []string{standaloneChart}, renderedDirectories)
			require.Len(t, workloads, 1)
			require.Len(t, charts, 1)
			for source, sourceWorkloads := range workloads {
				require.Len(t, sourceWorkloads, 1)
				assert.Equal(t, "ConfigMap", sourceWorkloads[0].GetKind())
				assert.Equal(t, "standalone", sourceWorkloads[0].GetName())
				assert.Equal(t, standaloneChart, charts[source].Path)
			}
		})
	}
}

func TestLoadResourcesFromHelmChartsExcludingDirectories_CanonicalizesSymlinkedScanPath(t *testing.T) {
	realParent := resolvedTempDir(t)
	root := filepath.Join(realParent, "project")
	ownedChart := filepath.Join(root, "charts", "app")
	standaloneChart := filepath.Join(root, "charts", "standalone")
	writeHelmChartFixture(t, ownedChart, "app")
	writeHelmChartFixture(t, standaloneChart, "standalone")
	writeManifestFixture(t, root, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
helmCharts:
  - name: app
    releaseName: app
`)

	linkedParent := filepath.Join(resolvedTempDir(t), "linked-parent")
	if err := os.Symlink(realParent, linkedParent); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	linkedRoot := filepath.Join(linkedParent, "project")
	ownedDirectories, err := KustomizeHelmChartDirectories(context.Background(), linkedRoot)
	require.NoError(t, err)
	require.Equal(t, []string{ownedChart}, ownedDirectories)

	workloads, _, renderedDirectories, err := LoadResourcesFromHelmChartsExcludingDirectories(
		context.Background(), linkedRoot, HelmValueOptions{}, ownedDirectories,
	)
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(linkedRoot, "charts", "standalone")}, renderedDirectories)
	require.Len(t, workloads, 1)
	for _, sourceWorkloads := range workloads {
		require.Len(t, sourceWorkloads, 1)
		assert.Equal(t, "standalone", sourceWorkloads[0].GetName())
	}
}

func TestExcludeHelmTemplateFiles_PreservesLexicalOwnershipOfSymlinkedTemplate(t *testing.T) {
	root := resolvedTempDir(t)
	templateDir := filepath.Join(root, "chart", "templates")
	require.NoError(t, os.MkdirAll(templateDir, 0o750))

	externalTemplate := filepath.Join(resolvedTempDir(t), "configmap.yaml")
	require.NoError(t, os.WriteFile(externalTemplate, []byte("apiVersion: v1\nkind: ConfigMap\n"), 0o600))
	linkedTemplate := filepath.Join(templateDir, "configmap.yaml")
	if err := os.Symlink(externalTemplate, linkedTemplate); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	assert.Empty(t, excludeHelmTemplateFiles(
		[]string{linkedTemplate},
		[]string{filepath.Dir(templateDir)},
	), "Helm renders a template symlink by its lexical path below templates")
}

func TestLoadFiles(t *testing.T) {
	files, _ := listFiles(onlineBoutiquePath(), nil)
	_, _, errs := loadFiles("", files)
	assert.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "invalid.yaml")
}

func TestListDirs(t *testing.T) {
	dirs, _ := listDirs(filepath.Join(onlineBoutiquePath(), "adservice.yaml"), nil)
	assert.Equal(t, 0, len(dirs))

	expectedDirs := []string{filepath.Join("examples", "helm_chart"), filepath.Join("examples", "helm_chart", "templates")}
	dirs, _ = listDirs(helmChartPath(), nil)
	assert.Equal(t, len(expectedDirs), len(dirs))
	for i := range expectedDirs {
		assert.Contains(t, dirs[i], expectedDirs[i])
	}
}

func TestLoadFile(t *testing.T) {
	files, _ := listFiles(filepath.Join(onlineBoutiquePath(), "adservice.yaml"), nil)
	assert.Equal(t, 1, len(files))

	_, _, err := loadFile(files[0])
	assert.NoError(t, err)
}

func getRelativePath(p string) string {
	pp := strings.SplitAfter(p, "api=")
	return pp[1]
}

// Converts a YAML object to a JSON object
func TestConvertYamlToJson(t *testing.T) {
	tests := []struct {
		name    string
		yamlObj any
		jsonObj any
	}{
		{
			name: "string keys",
			yamlObj: map[any]any{
				"name": "John",
				"age":  30,
				"city": "New York",
			},
			jsonObj: map[string]any{
				"name": "John",
				"age":  30,
				"city": "New York",
			},
		},
		{
			name: "integer keys",
			yamlObj: map[any]any{
				80:  "http",
				443: "https",
				-1:  "negative",
			},
			jsonObj: map[string]any{
				"80":  "http",
				"443": "https",
				"-1":  "negative",
			},
		},
		{
			name: "boolean keys",
			yamlObj: map[any]any{
				true:  "enabled",
				false: "disabled",
			},
			jsonObj: map[string]any{
				"true":  "enabled",
				"false": "disabled",
			},
		},
		{
			name: "float and nil keys",
			yamlObj: map[any]any{
				3.14: "pi",
				nil:  "empty",
			},
			jsonObj: map[string]any{
				"3.14": "pi",
				"null": "empty",
			},
		},
		{
			name: "nested maps and slices with non-string keys",
			yamlObj: map[string]any{
				"endpoints": map[any]any{
					8080: "app",
				},
				"list": []any{
					map[any]any{
						200: "ok",
					},
				},
			},
			jsonObj: map[string]any{
				"endpoints": map[string]any{
					"8080": "app",
				},
				"list": []any{
					map[string]any{
						"200": "ok",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := convertYamlToJson(tt.yamlObj)
			require.NoError(t, err)
			assert.Equal(t, tt.jsonObj, got)
		})
	}
}

// TestConvertYamlToJson_NestedNonStringKey guards against a nested mapping
// with a non-string key surviving conversion: yaml.v3 decodes such a mapping
// as map[interface{}]interface{} even under a string-keyed parent, and
// convertYamlToJson must recurse into map[string]any values so the result
// stays json.Marshal-able (issue #2833).
func TestConvertYamlToJson_NestedNonStringKey(t *testing.T) {
	input := map[string]any{"spec": map[any]any{1: "enabled"}}

	got, err := convertYamlToJson(input)
	require.NoError(t, err)
	_, err = json.Marshal(got)
	require.NoError(t, err)

	spec, ok := got.(map[string]any)["spec"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "enabled", spec["1"])
}

// TestReadYamlFile_NestedNonStringKeyIsJSONMarshalable exercises the same bug
// through readYamlFile: a manifest with a nested non-string key must produce a
// workload whose object is JSON-serializable (OPA marshals these to build its
// input, so an unconverted map[interface{}]interface{} breaks evaluation) and
// must preserve the key as a string (issue #5095).
func TestReadYamlFile_NestedNonStringKeyIsJSONMarshalable(t *testing.T) {
	manifest := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test\ndata:\n  1: enabled\n")

	workloads, err := readYamlFile(manifest)
	require.NoError(t, err)
	require.Len(t, workloads, 1)

	_, err = json.Marshal(workloads[0].GetObject())
	assert.NoError(t, err)

	data, ok := workloads[0].GetObject()["data"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "enabled", data["1"])
}

func TestReadYamlFile_NonStringKeysInConfigMapPreserved(t *testing.T) {
	manifest := []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: status-codes
data:
  200: OK
  404: Not Found
  server: nginx
`)

	workloads, err := readYamlFile(manifest)
	require.NoError(t, err)
	require.Len(t, workloads, 1)

	data, ok := workloads[0].GetObject()["data"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "OK", data["200"])
	assert.Equal(t, "Not Found", data["404"])
	assert.Equal(t, "nginx", data["server"])

	_, err = json.Marshal(workloads[0].GetObject())
	assert.NoError(t, err)
}

func TestConvertYamlToJson_KeyCollisions(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input any
		key   string
	}{
		{"integer and string", map[any]any{1: "numeric", "1": "string"}, "1"},
		{"nil and string", map[any]any{nil: "nil", "null": "string"}, "null"},
		{"boolean and string", map[any]any{true: "boolean", "true": "string"}, "true"},
		{"nested string map", map[string]any{"data": map[any]any{1: "numeric", "1": "string"}}, "1"},
		{"nested mixed map", map[any]any{"data": map[any]any{1: "numeric", "1": "string"}}, "1"},
		{"nested slice", []any{map[any]any{1: "numeric", "1": "string"}}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := convertYamlToJson(tc.input)
			require.ErrorContains(t, err, "YAML keys collide after conversion to JSON key")
			assert.Contains(t, err.Error(), strconv.Quote(tc.key))
			assert.Nil(t, got)
		})
	}
}

func TestReadYamlFile_KeyCollisionSkipsDocument(t *testing.T) {
	manifest := []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: collision
data:
  0x1: numeric
  "1": string
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: valid
data:
  2: retained
`)
	workloads, err := readYamlFile(manifest)
	require.ErrorContains(t, err, `document 1: key "data": YAML keys collide after conversion to JSON key "1"`)
	require.Len(t, workloads, 1)
	assert.Equal(t, "valid", workloads[0].GetName())
	assert.Equal(t, map[string]any{"2": "retained"}, workloads[0].GetObject()["data"])
}

func TestIsListEnvelope_KeyCollisionWithholdsAttribution(t *testing.T) {
	assert.True(t, isListEnvelope([]byte("apiVersion: v1\nkind: ConfigMap\ndata:\n  0x1: numeric\n  \"1\": string\n")))
}

func TestIsYaml(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{
			path: "temp.yaml",
			want: true,
		},
		{
			path: "temp.YAML",
			want: true,
		},
		{
			path: "temp.yml",
			want: true,
		},
		{
			path: "temp.Yml",
			want: true,
		},
		{
			path: "temp.Yaml",
			want: true,
		},
		{
			path: "temp.json",
			want: false,
		},
		{
			path: "temp.Json",
			want: false,
		},
		{
			path: "random.txt",
			want: false,
		},
		{
			path: "no-ext",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, IsYaml(tt.path))
		})
	}
}

func TestIsJson(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{
			path: "temp.yaml",
			want: false,
		},
		{
			path: "temp.yml",
			want: false,
		},
		{
			path: "temp.json",
			want: true,
		},
		{
			path: "temp.JSON",
			want: true,
		},
		{
			path: "temp.Json",
			want: true,
		},
		{
			path: "temp.Yaml",
			want: false,
		},
		{
			path: "random.txt",
			want: false,
		},
		{
			path: "no-ext",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, IsJson(tt.path))
		})
	}

}

func TestGetFileFormat(t *testing.T) {
	tests := []struct {
		path string
		want FileFormat
	}{
		{
			path: "temp.yaml",
			want: YAML_FILE_FORMAT,
		},
		{
			path: "temp.YAML",
			want: YAML_FILE_FORMAT,
		},
		{
			path: "temp.yml",
			want: YAML_FILE_FORMAT,
		},
		{
			path: "temp.Yml",
			want: YAML_FILE_FORMAT,
		},
		{
			path: "temp.Yaml",
			want: YAML_FILE_FORMAT,
		},
		{
			path: "temp.json",
			want: JSON_FILE_FORMAT,
		},
		{
			path: "temp.JSON",
			want: JSON_FILE_FORMAT,
		},
		{
			path: "temp.Json",
			want: JSON_FILE_FORMAT,
		},
		{
			path: "random.txt",
			want: "random.txt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, getFileFormat(tt.path))
		})
	}
}

func TestIsFileAndIsDir(t *testing.T) {
	tempDir := resolvedTempDir(t)
	tempFile := filepath.Join(tempDir, "test_file.txt")
	err := os.WriteFile(tempFile, []byte("test"), 0o600)
	require.NoError(t, err)

	assert.True(t, isDir(tempDir))
	assert.False(t, isFile(tempDir))

	assert.True(t, isFile(tempFile))
	assert.False(t, isDir(tempFile))

	missingPath := filepath.Join(tempDir, "missing-path")
	assert.False(t, isFile(missingPath))
	assert.False(t, isDir(missingPath))
}

func TestReadYamlFile(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		wantCount int
		wantErr   bool
	}{
		{
			name: "valid single Kubernetes object",
			content: `apiVersion: v1
kind: Pod
metadata:
  name: test-pod
  namespace: default`,
			wantCount: 1,
		},
		{
			name: "multi-document YAML with two valid objects",
			content: `apiVersion: v1
kind: Pod
metadata:
  name: pod-1
  namespace: default
---
apiVersion: v1
kind: Service
metadata:
  name: svc-1
  namespace: default`,
			wantCount: 2,
		},
		{
			name: "YAML list resource is expanded into items",
			content: `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: pod-in-list
      namespace: default
  - apiVersion: v1
    kind: Service
    metadata:
      name: svc-in-list
      namespace: default`,
			wantCount: 2,
		},
		{
			name:      "empty content returns no objects",
			content:   "",
			wantCount: 0,
		},
		{
			name: "malformed YAML document is skipped",
			content: `apiVersion: v1
kind: Pod
metadata:
  name: good-pod
  namespace: default
---
{not: valid: yaml: [`,
			wantCount: 1, // the malformed doc is skipped, the good one is kept
			wantErr:   true,
		},
		{
			name:      "non-Kubernetes object (no kind) returns no results",
			content:   "foo: bar\nbaz: qux",
			wantCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readYamlFile([]byte(tt.content))
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.wantCount, len(got))
		})
	}
}

func TestLoadResourcesFromFilesCustomResourceItems(t *testing.T) {
	for _, directoryInput := range []bool{false, true} {
		name := "single file"
		if directoryInput {
			name = "directory"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "catalog.yaml")
			require.NoError(t, os.WriteFile(path, []byte(`apiVersion: example.com/v1
kind: Catalog
metadata:
  name: products
items:
  - apiVersion: v1
    kind: Product
`), 0o600))
			input := path
			if directoryInput {
				input = root
			}

			workloads, skipped, err := LoadResourcesFromFiles(context.Background(), input, root, nil)
			require.NoError(t, err)
			assert.Empty(t, skipped)
			require.Len(t, workloads[path], 1)
			assert.Equal(t, "Catalog", workloads[path][0].GetKind())
			assert.Equal(t, "products", workloads[path][0].GetName())
			assert.Equal(t, []any{map[string]any{"apiVersion": "v1", "kind": "Product"}}, workloads[path][0].GetObject()["items"])
		})
	}
}

func TestReadYamlFileValidatesAgainstScheme(t *testing.T) {
	tests := []struct {
		name          string
		content       string
		wantCount     int
		wantErrSubstr string
	}{
		{
			name: "valid Pod is accepted",
			content: `apiVersion: v1
kind: Pod
metadata:
  name: valid-pod
  namespace: default`,
			wantCount: 1,
		},
		{
			name: "valid custom resource is ignored",
			content: `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: tls-cert
spec:
  secretName: tls-cert`,
			wantCount: 1,
		},
		{
			name: "wrong field type is surfaced",
			content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad-deployment
spec:
  replicas: "not-a-number"`,
			wantCount:     1,
			wantErrSubstr: "structurally invalid",
		},
		{
			name: "custom resource items are application data",
			content: `apiVersion: example.com/v1
kind: Catalog
metadata:
  name: products
items:
  - apiVersion: v1
    kind: Product`,
			wantCount: 1,
		},
		{
			name: "named custom resource ending in List is not a list envelope",
			content: `apiVersion: example.com/v1
kind: AllowList
metadata:
  name: allowed-products
items:
  - apiVersion: v1
    kind: Product`,
			wantCount: 1,
		},
		{
			name: "non-manifest items are ignored",
			content: `items:
  - apiVersion: v1
    kind: Product`,
			wantCount: 0,
		},
		{
			name: "custom resource items inside a List remain application data",
			content: `apiVersion: v1
kind: List
items:
  - apiVersion: example.com/v1
    kind: Catalog
    metadata:
      name: products
    items:
      - apiVersion: v1
        kind: Product`,
			wantCount: 1,
		},
		{
			name: "invalid built-in kind inside a nested List is surfaced",
			content: `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: List
    items:
      - apiVersion: v1
        kind: Product
        metadata:
          name: invalid-product`,
			wantCount:     1,
			wantErrSubstr: "is not a valid Kubernetes kind",
		},
		{
			name: "typo'd kind in a built-in group is surfaced",
			content: `apiVersion: apps/v1
kind: Deplyment
metadata:
  name: typo-deployment`,
			wantCount:     1,
			wantErrSubstr: "is not a valid Kubernetes kind",
		},
		{
			name: "typo'd kind in the core group is surfaced",
			content: `apiVersion: v1
kind: Pods
metadata:
  name: typo-pod`,
			wantCount:     1,
			wantErrSubstr: "is not a valid Kubernetes kind",
		},
		{
			name: "known kind in a future apiVersion is ignored",
			content: `apiVersion: autoscaling/v99
kind: HorizontalPodAutoscaler
metadata:
  name: future-hpa
  namespace: default`,
			wantCount: 1,
		},
		{
			name: "removed-but-real kind is not flagged as a typo",
			content: `apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: legacy-psp
spec:
  privileged: false`,
			wantCount: 1,
		},
		{
			name: "invalid built-in kind inside a List is surfaced",
			content: `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: good-pod
      namespace: default
  - apiVersion: apps/v1
    kind: Deplyment
    metadata:
      name: typo-deployment`,
			wantCount:     2,
			wantErrSubstr: "is not a valid Kubernetes kind",
		},
		{
			name: "valid List is accepted without errors",
			content: `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: good-pod
      namespace: default
  - apiVersion: v1
    kind: Service
    metadata:
      name: good-svc
      namespace: default`,
			wantCount: 2,
		},
		{
			name: "non-manifest YAML without apiVersion is ignored",
			content: `foo: bar
baz: qux`,
			wantCount: 0,
		},
		{
			name: "multi-document manifest keeps valid docs and surfaces invalid ones",
			content: `apiVersion: v1
kind: Pod
metadata:
  name: good-pod
  namespace: default
---
apiVersion: apps/v1
kind: Deplyment
metadata:
  name: typo-deployment`,
			wantCount:     2,
			wantErrSubstr: "is not a valid Kubernetes kind",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readYamlFile([]byte(tt.content))
			if tt.wantErrSubstr != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tt.wantErrSubstr)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.wantCount, len(got))
		})
	}
}

func TestReadJsonFile(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		wantCount int
		wantErr   bool
	}{
		{
			name: "valid single Kubernetes object",
			content: `{
				"apiVersion": "v1",
				"kind": "Pod",
				"metadata": {"name": "test-pod", "namespace": "default"}
			}`,
			wantCount: 1,
		},
		{
			name: "JSON array of Kubernetes objects",
			content: `[
				{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-1", "namespace": "default"}},
				{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc-1", "namespace": "default"}}
			]`,
			wantCount: 2,
		},
		{
			name:      "invalid JSON returns error",
			content:   `{not valid json`,
			wantCount: 0,
			wantErr:   true,
		},
		{
			name: "concatenated JSON objects are rejected instead of scanning only the first",
			content: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"}}
				{"apiVersion":"v1","kind":"Service","metadata":{"name":"ignored-before-fix"}}`,
			wantCount: 0,
			wantErr:   true,
		},
		{
			name:      "valid manifest followed by malformed data is rejected",
			content:   `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"}} trailing`,
			wantCount: 0,
			wantErr:   true,
		},
		{
			name: "trailing whitespace remains valid",
			content: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"whitespace"}}
				   `,
			wantCount: 1,
		},
		{
			name:      "empty JSON object (no kind) returns no workloads",
			content:   `{}`,
			wantCount: 0,
		},
		{
			name: "wrongly typed kind is an error, not a panic",
			content: `{
				"apiVersion": "v1",
				"kind": 123,
				"metadata": {"name": "test-pod", "namespace": "default"}
			}`,
			wantCount: 0,
			wantErr:   true,
		},
		{
			name: "nested array still yields the manifests it holds",
			content: `[
				[{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-1", "namespace": "default"}}],
				[{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc-1", "namespace": "default"}}]
			]`,
			wantCount: 2,
		},
		{
			name: "array mixing manifests and plain values keeps the manifests",
			content: `[
				{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-1", "namespace": "default"}},
				"not-a-manifest",
				null
			]`,
			wantCount: 1,
		},
		{
			name:      "top-level string is ignored, not a parse error",
			content:   `"not-a-manifest"`,
			wantCount: 0,
		},
		{
			name:      "top-level null is ignored, not a parse error",
			content:   `null`,
			wantCount: 0,
		},
		{
			name:      "top-level number is ignored, not a parse error",
			content:   `123`,
			wantCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readJsonFile([]byte(tt.content))
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.wantCount, len(got))
		})
	}
}

// The JSON reader reports the same schema errors as the YAML reader, and still
// returns the manifest so it is scanned.
func TestReadJsonFileValidatesAgainstScheme(t *testing.T) {
	const (
		validPod        = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"valid-pod"},"spec":{"priority":1,"containers":[{"name":"c","image":"nginx"}]}}`
		wrongFieldType  = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"bad-deployment"},"spec":{"replicas":"not-a-number"}}`
		misspelledKind  = `{"apiVersion":"apps/v1","kind":"Deplyment","metadata":{"name":"typo-deployment"}}`
		customResource  = `{"apiVersion":"cert-manager.io/v1","kind":"Certificate","metadata":{"name":"tls-cert"},"spec":{"secretName":"tls-cert"}}`
		structuralError = "structurally invalid"
		kindError       = "is not a valid Kubernetes kind"
	)
	tests := []struct {
		name           string
		content        string
		wantNames      []string
		wantErrSubstrs []string
	}{
		{
			name:      "valid Pod is accepted",
			content:   validPod,
			wantNames: []string{"valid-pod"},
		},
		{
			name:      "custom resource is ignored",
			content:   customResource,
			wantNames: []string{"tls-cert"},
		},
		{
			name:           "wrong field type is surfaced",
			content:        wrongFieldType,
			wantNames:      []string{"bad-deployment"},
			wantErrSubstrs: []string{structuralError},
		},
		{
			name:           "misspelled built-in kind is surfaced",
			content:        misspelledKind,
			wantNames:      []string{"typo-deployment"},
			wantErrSubstrs: []string{kindError},
		},
		{
			name:           "invalid array items are surfaced by index",
			content:        "[" + validPod + "," + wrongFieldType + "," + misspelledKind + "]",
			wantNames:      []string{"valid-pod", "bad-deployment", "typo-deployment"},
			wantErrSubstrs: []string{"array item 1: ", structuralError, "array item 2: ", kindError},
		},
		{
			name:           "invalid List item is surfaced",
			content:        `{"apiVersion":"v1","kind":"List","items":[` + validPod + "," + wrongFieldType + "]}",
			wantNames:      []string{"valid-pod", "bad-deployment"},
			wantErrSubstrs: []string{"item 1: ", structuralError},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readJsonFile([]byte(tt.content))
			if len(tt.wantErrSubstrs) == 0 {
				assert.NoError(t, err)
			}
			for _, want := range tt.wantErrSubstrs {
				assert.ErrorContains(t, err, want)
			}
			var names []string
			for _, workload := range got {
				names = append(names, workload.GetName())
			}
			assert.Equal(t, tt.wantNames, names)
		})
	}
}

func TestReadFileExpandsKubernetesListEnvelopes(t *testing.T) {
	tests := []struct {
		name      string
		read      func([]byte) ([]workloadinterface.IMetadata, error)
		content   string
		wantKinds []string
		wantAPIs  []string
	}{
		{
			name: "JSON generic List",
			read: readJsonFile,
			content: `{
				"apiVersion": "v1",
				"kind": "List",
				"items": [
					{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod-in-list", "namespace": "default"}},
					{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc-in-list", "namespace": "default"}}
				]
			}`,
			wantKinds: []string{"Pod", "Service"},
			wantAPIs:  []string{"v1", "v1"},
		},
		{
			name: "JSON typed list inside an array",
			read: readJsonFile,
			content: `[
				{
					"apiVersion": "v1",
					"kind": "PodList",
					"items": [
						{"metadata": {"name": "pod-in-list", "namespace": "default"}}
					]
				},
				{"apiVersion": "v1", "kind": "Service", "metadata": {"name": "standalone-service", "namespace": "default"}}
			]`,
			wantKinds: []string{"Pod", "Service"},
			wantAPIs:  []string{"v1", "v1"},
		},
		{
			name: "YAML typed list inside a multi-document manifest",
			read: readYamlFile,
			content: `apiVersion: v1
kind: PodList
items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: pod-in-list
      namespace: default
---
apiVersion: v1
kind: Service
metadata:
  name: standalone-service
  namespace: default`,
			wantKinds: []string{"Pod", "Service"},
			wantAPIs:  []string{"v1", "v1"},
		},
		{
			name: "typed list fills a missing item kind",
			read: readJsonFile,
			content: `{
				"apiVersion": "v1",
				"kind": "PodList",
				"items": [
					{"apiVersion": "v1", "metadata": {"name": "missing-kind", "namespace": "default"}}
				]
			}`,
			wantKinds: []string{"Pod"},
			wantAPIs:  []string{"v1"},
		},
		{
			name: "typed list fills a missing item apiVersion",
			read: readYamlFile,
			content: `apiVersion: v1
kind: PodList
items:
  - kind: Pod
    metadata:
      name: missing-api-version
      namespace: default`,
			wantKinds: []string{"Pod"},
			wantAPIs:  []string{"v1"},
		},
		{
			name: "typed list preserves explicit item type metadata",
			read: readJsonFile,
			content: `{
				"apiVersion": "v1",
				"kind": "PodList",
				"items": [
					{"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "explicit-type", "namespace": "default"}}
				]
			}`,
			wantKinds: []string{"Widget"},
			wantAPIs:  []string{"example.com/v1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.read([]byte(tt.content))
			require.NoError(t, err)
			require.Len(t, got, len(tt.wantKinds))
			for i, wantKind := range tt.wantKinds {
				assert.Equal(t, wantKind, got[i].GetKind())
				assert.Equal(t, tt.wantAPIs[i], got[i].GetApiVersion())
			}
		})
	}
}

func TestReadFileDoesNotTreatNamedCustomResourceAsListEnvelope(t *testing.T) {
	tests := []struct {
		name          string
		read          func([]byte) ([]workloadinterface.IMetadata, error)
		content       string
		identityField string
		identityValue string
	}{
		{
			name:          "JSON name",
			read:          readJsonFile,
			identityField: "name",
			identityValue: "production-allow-list",
			content: `{
				"apiVersion": "example.com/v1",
				"kind": "AllowList",
				"metadata": {"name": "production-allow-list"},
				"items": ["10.0.0.0/8"]
			}`,
		},
		{
			name:          "YAML generateName",
			read:          readYamlFile,
			identityField: "generateName",
			identityValue: "production-allow-list-",
			content: `apiVersion: example.com/v1
kind: AllowList
metadata:
  generateName: production-allow-list-
items:
  - 10.0.0.0/8`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.read([]byte(tt.content))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, "AllowList", got[0].GetKind())
			metadata, ok := got[0].GetObject()["metadata"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.identityValue, metadata[tt.identityField])
		})
	}
}

func TestReadFileRejectsMalformedListEnvelope(t *testing.T) {
	tests := []struct {
		name    string
		read    func([]byte) ([]workloadinterface.IMetadata, error)
		content string
	}{
		{
			name:    "JSON generic List",
			read:    readJsonFile,
			content: `{"apiVersion":"v1","kind":"List","items":"not-an-array"}`,
		},
		{
			name:    "JSON typed list with null items",
			read:    readJsonFile,
			content: `{"apiVersion":"v1","kind":"PodList","items":null}`,
		},
		{
			name: "YAML typed list missing items",
			read: readYamlFile,
			content: `apiVersion: v1
kind: PodList`,
		},
		{
			name:    "JSON typed list with non-object item",
			read:    readJsonFile,
			content: `{"apiVersion":"v1","kind":"PodList","items":["not-an-object"]}`,
		},
		{
			name: "YAML generic List with non-Kubernetes item",
			read: readYamlFile,
			content: `apiVersion: v1
kind: List
items:
  - metadata:
      name: missing-kind`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.read([]byte(tt.content))
			assert.Error(t, err)
			assert.Empty(t, got)
		})
	}
}

func generateLargeJSON(count int) []byte {
	var objects []map[string]interface{}
	for i := 0; i < count; i++ {
		objects = append(objects, map[string]interface{}{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]interface{}{
				"name":      "deploy-" + strconv.Itoa(i),
				"namespace": "default",
			},
			"spec": map[string]interface{}{
				"replicas": 3,
				"template": map[string]interface{}{
					"metadata": map[string]interface{}{
						"labels": map[string]interface{}{
							"app": "nginx",
						},
					},
					"spec": map[string]interface{}{
						"containers": []interface{}{
							map[string]interface{}{
								"name":  "nginx",
								"image": "nginx:latest",
							},
						},
					},
				},
			},
		})
	}
	data, _ := json.Marshal(objects)
	return data
}

func BenchmarkReadJsonFile(b *testing.B) {
	jsonData := generateLargeJSON(1000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := readJsonFile(jsonData)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoadFiles(b *testing.B) {
	tmpDir := b.TempDir()

	// Create 500 JSON files and 500 YAML files
	for i := 0; i < 500; i++ {
		jsonPath := filepath.Join(tmpDir, "manifest-"+strconv.Itoa(i)+".json")
		yamlPath := filepath.Join(tmpDir, "manifest-"+strconv.Itoa(i)+".yaml")

		jsonData, _ := json.Marshal(map[string]interface{}{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]interface{}{
				"name":      "deploy-json-" + strconv.Itoa(i),
				"namespace": "default",
			},
			"spec": map[string]interface{}{
				"replicas": 1,
			},
		})
		os.WriteFile(jsonPath, jsonData, 0o600)

		yamlData := []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: deploy-yaml-` + strconv.Itoa(i) + `
spec:
  replicas: 1
`)
		os.WriteFile(yamlPath, yamlData, 0o600)
	}

	files, _ := listFiles(tmpDir, nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		workloads, _, errs := loadFiles(tmpDir, files)
		if len(errs) > 0 {
			b.Fatal(errs[0])
		}
		if len(workloads) == 0 {
			b.Fatal("no workloads loaded")
		}
	}
}

// WorkloadDocuments numbers documents as gopkg.in/yaml.v3 does, so a workload
// after a document that yields none still names its own document, and gives a
// workload of a List or a YAML list the path of its item.
func TestWorkloadDocuments(t *testing.T) {
	pod := func(name string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
	}
	list := "apiVersion: v1\nkind: List\nitems:\n- " + strings.ReplaceAll(strings.TrimSuffix(pod("x"), "\n"), "\n", "\n  ") + "\n- " + strings.ReplaceAll(strings.TrimSuffix(pod("y"), "\n"), "\n", "\n  ") + "\n"
	tests := []struct {
		name    string
		content string
		want    []WorkloadDocument
	}{
		{name: "one workload per document", content: pod("a") + "---\n" + pod("b"), want: documents(0, 1)},
		{name: "an empty document", content: pod("a") + "---\n---\n" + pod("b"), want: documents(0, 2)},
		{name: "a comment-only document", content: pod("a") + "---\n# disabled\n---\n" + pod("b"), want: documents(0, 2)},
		{name: "a document that isn't a Kubernetes object", content: "replicaCount: 1\n---\n" + pod("a"), want: documents(1)},
		{name: "a List", content: list + "---\n" + pod("a"), want: []WorkloadDocument{{Document: 0, Items: []int{0}}, {Document: 0, Items: []int{1}}, {Document: 1}}},
		{name: "a YAML list", content: strings.TrimPrefix(list, "apiVersion: v1\nkind: List\nitems:\n") + "---\n" + pod("a"), want: []WorkloadDocument{{Document: 0, Items: []int{0}}, {Document: 0, Items: []int{1}}, {Document: 1}}},
		{name: "a YAML list with an item that isn't a Kubernetes object", content: "- replicaCount: 1\n- " + strings.ReplaceAll(strings.TrimSuffix(pod("x"), "\n"), "\n", "\n  ") + "\n", want: []WorkloadDocument{{Document: 0, Items: []int{1}}}},
		{name: "a List in a List", content: "apiVersion: v1\nkind: List\nitems:\n- " + strings.ReplaceAll(strings.TrimSuffix(list, "\n"), "\n", "\n  ") + "\n", want: []WorkloadDocument{{Document: 0, Items: []int{0, 0}}, {Document: 0, Items: []int{0, 1}}}},
		{name: "a typed list whose items leave out their kind", content: "apiVersion: v1\nkind: PodList\nitems:\n- metadata:\n    name: x\n- metadata:\n    name: y\n", want: []WorkloadDocument{{Document: 0, Items: []int{0}}, {Document: 0, Items: []int{1}}}},
		{name: "a YAML list after a List the loader rejects", content: "- apiVersion: v1\n  kind: List\n  items:\n  - " + strings.ReplaceAll(strings.TrimSuffix(pod("ghost"), "\n"), "\n", "\n    ") + "\n  - apiVersion: v1\n    kind: 42\n- apiVersion: v1\n  kind: PodList\n  items:\n  - apiVersion: v1\n    kind: null\n    metadata:\n      name: real\n", want: []WorkloadDocument{{Document: 0, Items: []int{1, 0}}}},
		{name: "no workloads", content: "a: 1\n---\nb: 2\n", want: nil},
		{name: "JSON objects one after another", content: streamPod("a") + "\n" + streamPod("b") + "\n", want: documents(0, 1)},
		{name: "a JSON List among JSON objects", content: streamPod("a") + "\n" + `{"apiVersion":"v1","kind":"List","items":[` + streamPod("x") + "]}\n" + streamPod("b") + "\n", want: []WorkloadDocument{{Document: 0}, {Document: 1, Items: []int{0}}, {Document: 2}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := WorkloadDocuments([]byte(tt.content))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)

			// The loader's own count of workloads is what the indexes run over.
			workloads, _ := readYamlFile([]byte(tt.content))
			assert.Len(t, got, len(workloads))
		})
	}

	// The loader splits documents by lines and doesn't take a lone CR for one,
	// so it reads other workloads than the documents hold: the mapping refuses
	// rather than match them up wrongly.
	loneCR := "values: true\r---\rapiVersion: v1\rkind: Pod\rmetadata:\r  name: a\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n"
	_, err := WorkloadDocuments([]byte(loneCR))
	assert.ErrorContains(t, err, "the loader reads")
}

// documents is the mapping of workloads that are each a whole document.
func documents(indexes ...int) []WorkloadDocument {
	var documents []WorkloadDocument
	for _, i := range indexes {
		documents = append(documents, WorkloadDocument{Document: i})
	}
	return documents
}

func TestRelativeToRoot(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "k8s"), 0o750))
	manifest := filepath.Join(root, "k8s", "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte("kind: Pod\n"), 0o600))

	linkedRoot := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(root, linkedRoot); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	// a symlink inside the repository to another file in it
	inRepoLink := filepath.Join(root, "k8s", "alias.yaml")
	require.NoError(t, os.Symlink(manifest, inRepoLink))
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	require.NoError(t, os.WriteFile(outside, []byte("kind: Pod\n"), 0o600))
	// a symlink to a differently named file, and a directory symlink, both
	// reached through the linked root: only the root's link may be resolved
	require.NoError(t, os.MkdirAll(filepath.Join(root, "shared"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(root, "shared", "pod.tpl"), []byte("kind: Pod\n"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join("..", "shared", "pod.tpl"), filepath.Join(root, "k8s", "linked.yaml")))
	require.NoError(t, os.Symlink("shared", filepath.Join(root, "aliased")))
	// a repository-local link back to the root itself
	require.NoError(t, os.Symlink(".", filepath.Join(root, "reenter")))

	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "path inside the root", path: manifest, want: filepath.Join("k8s", "pod.yaml")},
		{name: "root reached through a symlink", path: filepath.Join(linkedRoot, "k8s", "pod.yaml"), want: filepath.Join("k8s", "pod.yaml")},
		// the plain relation stays inside the root, so the link keeps the name the caller selected
		{name: "repository-local symlink keeps its own path", path: inRepoLink, want: filepath.Join("k8s", "alias.yaml")},
		{name: "path outside the root is unchanged", path: outside, want: mustRel(t, root, outside)},
		{name: "file symlink under a linked root keeps its own name", path: filepath.Join(linkedRoot, "k8s", "linked.yaml"), want: filepath.Join("k8s", "linked.yaml")},
		{name: "directory symlink under a linked root keeps its own name", path: filepath.Join(linkedRoot, "aliased", "pod.tpl"), want: filepath.Join("aliased", "pod.tpl")},
		{name: "link back to the root under a linked root keeps its own name", path: filepath.Join(linkedRoot, "reenter", "k8s", "pod.yaml"), want: filepath.Join("reenter", "k8s", "pod.yaml")},
		// Helm names a template of a packaged dependency (charts/dep-1.0.0.tgz)
		// <chart>/charts/dep/templates/..., a directory that is not on disk
		{name: "missing file under a linked root", path: filepath.Join(linkedRoot, "chart", "charts", "dep", "templates", "deployment.yaml"), want: filepath.Join("chart", "charts", "dep", "templates", "deployment.yaml")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RelativeToRoot(root, tt.path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestListFilesAndDirsUnderSymlinkedRoot(t *testing.T) {
	target := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(target, "k8s"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(target, "k8s", "pod.yaml"), []byte("kind: Pod\n"), 0o600))
	link := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	// filepath.Walk alone reports the link itself and does not descend, so
	// a scan of the link found no manifests.
	files, errs := listFiles(link, nil)
	assert.Empty(t, errs)
	assert.Equal(t, []string{filepath.Join(link, "k8s", "pod.yaml")}, files, "paths stay under the link the scan was given")

	dirs, errs := listDirs(link, nil)
	assert.Empty(t, errs)
	assert.Equal(t, []string{link, filepath.Join(link, "k8s")}, dirs)

	filter, err := NewPathFilter(link, []string{"k8s/"})
	require.NoError(t, err)
	files, _ = listFiles(link, filter)
	assert.Empty(t, files, "exclusions anchored at the link still apply")
}

func mustRel(t *testing.T, base, target string) string {
	t.Helper()
	rel, err := filepath.Rel(base, target)
	require.NoError(t, err)
	return rel
}

func TestReadFile_TrimsPaddedNamespace(t *testing.T) {
	yamlDoc := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-padded
  namespace: " prod "
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ConfigMap
  metadata:
    name: cm
    namespace: "  prod"
`)
	jsonDoc := []byte(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","namespace":"prod\t"}}`)

	yamlObjs, err := ReadFile(yamlDoc, YAML_FILE_FORMAT)
	require.NoError(t, err)
	jsonObjs, err := ReadFile(jsonDoc, JSON_FILE_FORMAT)
	require.NoError(t, err)

	all := append(yamlObjs, jsonObjs...)
	require.Len(t, all, 3)
	for _, obj := range all {
		assert.Equal(t, "prod", obj.GetNamespace())
		assert.NotContains(t, obj.GetID(), " ")
	}
	assert.Equal(t, "apps/v1/prod/Deployment/web-padded", all[0].GetID())
}

func TestReadFileYAMLReportsTruncatedSecondJSONObject(t *testing.T) {
	firstPod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"},"spec":{"containers":[{"name":"c","image":"nginx"}]}}`
	secondPod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"second"},"spec":{"containers":[{"name":"c","image":"nginx"}]}}`

	t.Run("complete JSON object followed by truncated second object returns error", func(t *testing.T) {
		data := []byte(firstPod + "\n{\n")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.Error(t, err, "truncated second JSON object must not be silently ignored")
		assert.Contains(t, err.Error(), "document 1")
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("complete JSON object followed by mid-object truncation returns error", func(t *testing.T) {
		data := []byte(firstPod + "\n{\"apiVersion\":\"v1\"")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "document 1")
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("leading YAML comment before truncated second JSON object returns error", func(t *testing.T) {
		data := []byte("# leading comment\n" + firstPod + "\n{\"apiVersion\":\"v1\"")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "document 1")
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("inline document marker before truncated second JSON object returns error", func(t *testing.T) {
		data := []byte("--- " + firstPod + "\n{\"apiVersion\":\"v1\"")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "document 1")
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("lone CR comment before truncated second JSON object returns error", func(t *testing.T) {
		data := []byte(firstPod + "\n# comment\r{\"apiVersion\":\"v1\"")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "document 1")
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("single JSON object stays valid", func(t *testing.T) {
		objs, err := ReadFile([]byte(firstPod), YAML_FILE_FORMAT)
		require.NoError(t, err)
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("single JSON object with trailing YAML comments stays valid", func(t *testing.T) {
		data := []byte(firstPod + " # inline comment\n# trailing comment\n")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.NoError(t, err)
		require.Len(t, objs, 1)
		assert.Equal(t, "first", objs[0].GetName())
	})

	t.Run("single JSON object with Unicode YAML line breaks before trailing comment stays valid", func(t *testing.T) {
		for name, sep := range map[string]string{
			"NEL": "\u0085",
			"LS":  "\u2028",
			"PS":  "\u2029",
		} {
			t.Run(name, func(t *testing.T) {
				data := []byte(firstPod + sep + "# tail\n")
				objs, err := ReadFile(data, YAML_FILE_FORMAT)
				require.NoError(t, err)
				require.Len(t, objs, 1)
				assert.Equal(t, "first", objs[0].GetName())
			})
		}
	})

	t.Run("complete consecutive JSON objects remain valid", func(t *testing.T) {
		data := []byte(firstPod + "\n" + secondPod + "\n")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.NoError(t, err)
		require.Len(t, objs, 2)
		assert.Equal(t, "first", objs[0].GetName())
		assert.Equal(t, "second", objs[1].GetName())
	})

	t.Run("JSON objects separated by YAML document boundary stay valid", func(t *testing.T) {
		data := []byte(firstPod + "\n---\n" + secondPod + "\n")
		objs, err := ReadFile(data, YAML_FILE_FORMAT)
		require.NoError(t, err)
		require.Len(t, objs, 2)
		assert.Equal(t, "first", objs[0].GetName())
		assert.Equal(t, "second", objs[1].GetName())
	})
}

// On Windows, the backslash before a dot in a value is a path separator (`..\`,
// `\.certs`) and must reach the file lookup. Elsewhere `\.` is a Helm escape for
// a dot. In a key it is an escape on every platform.
func TestSetFileKeepsSeparatorBeforeDotOnWindows(t *testing.T) {
	const (
		anyOS   = ""
		windows = "windows"
		posix   = "posix"
	)
	currentOS := posix
	if runtime.GOOS == "windows" {
		currentOS = windows
	}

	tests := []struct {
		name      string
		onlyOn    string
		input     string
		protected string
		paths     []string
	}{
		{
			name:      "parent directory traversal",
			onlyOn:    windows,
			input:     `ca=..\..\certs\ca.pem`,
			protected: `ca=..\\..\\certs\\ca.pem`,
			paths:     []string{`..\..\certs\ca.pem`},
		},
		{
			name:      "dot directory in an absolute path",
			onlyOn:    windows,
			input:     `ca=C:\repo\.certs\ca.pem`,
			protected: `ca=C:\\repo\\.certs\\ca.pem`,
			paths:     []string{`C:\repo\.certs\ca.pem`},
		},
		{
			name:      "dot directories in a brace list",
			onlyOn:    windows,
			input:     `ca={..\a.pem,C:\repo\.certs\b.pem}`,
			protected: `ca={..\\a.pem,C:\\repo\\.certs\\b.pem}`,
			paths:     []string{`..\a.pem`, `C:\repo\.certs\b.pem`},
		},
		{
			name:      "escaped dot in keys stays an escape next to Windows paths",
			onlyOn:    windows,
			input:     `tls\.crt=..\.certs\a.pem,tls\.key=..\.certs\b.pem`,
			protected: `tls\.crt=..\\.certs\\a.pem,tls\.key=..\\.certs\\b.pem`,
			paths:     []string{`..\.certs\a.pem`, `..\.certs\b.pem`},
		},
		{
			name:      "escaped dot in a key",
			onlyOn:    anyOS,
			input:     `tls\.crt=certs/a.pem`,
			protected: `tls\.crt=certs/a.pem`,
			paths:     []string{`certs/a.pem`},
		},
		{
			name:      "escaped dot in a value",
			onlyOn:    posix,
			input:     `ca=cert\.pem`,
			protected: `ca=cert\.pem`,
			paths:     []string{`cert.pem`},
		},
		{
			name:      "escaped dots in a brace list",
			onlyOn:    posix,
			input:     `ca={a\.pem,b\.pem}`,
			protected: `ca={a\.pem,b\.pem}`,
			paths:     []string{`a.pem`, `b.pem`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.onlyOn != anyOS && tt.onlyOn != currentOS {
				t.Skipf("only applies on %s", tt.onlyOn)
			}

			assert.Equal(t, tt.protected, ProtectHelmPathSeparators(tt.input))

			var paths []string
			require.NoError(t, ParseHelmFileValuePaths(tt.input, func(filePath string) error {
				paths = append(paths, filePath)
				return nil
			}))
			assert.Equal(t, tt.paths, paths)
		})
	}
}
