package resourcehandler

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/plumbing/transport/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/opa-utils/reporthandling"
)

// serveRepository answers clones of https://github.com/kubescape/kubescape with
// a repository that has deploy/pod.yaml on its main branch, without network.
// addFiles adds more files to its directory.
func serveRepository(t *testing.T, addFiles ...func(dir string)) {
	t.Helper()
	dir := t.TempDir()
	repository, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	worktree, err := repository.Worktree()
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(dir, "deploy"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "pod.yaml"), []byte(singlePodManifest), 0o600))
	for _, add := range addFiles {
		add(dir)
	}
	require.NoError(t, worktree.AddWithOptions(&git.AddOptions{All: true}))
	hash, err := worktree.Commit("add a pod", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(1, 0)}})
	require.NoError(t, err)
	require.NoError(t, repository.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), hash)))

	client.InstallProtocol("https", server.NewServer(server.MapLoader{"https://github.com/kubescape/kubescape.git": repository.Storer}))
	t.Cleanup(func() { client.InstallProtocol("https", githttp.DefaultClient) })
	// With a token, the clone doesn't ask GitHub first if the repository is public.
	t.Setenv("GITHUB_TOKEN", "test-token")
}

// chartArchive returns a packaged Helm chart that has files.
func chartArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var archive bytes.Buffer
	compressed := gzip.NewWriter(&archive)
	packaged := tar.NewWriter(compressed)
	for name, content := range files {
		require.NoError(t, packaged.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}))
		_, err := packaged.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, packaged.Close())
	require.NoError(t, compressed.Close())
	return archive.Bytes()
}

// logTo sends the log to a file for the rest of the test and returns a reader
// of what was written so far.
func logTo(t *testing.T) func() string {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	previous := logger.L().GetWriter()
	logger.L().SetWriter(file)
	t.Cleanup(func() { logger.L().SetWriter(previous); _ = file.Close() })
	return func() string {
		content, err := os.ReadFile(file.Name())
		require.NoError(t, err)
		return string(content)
	}
}

// The link clones, but the path it names is not in the repository. Next to
// another input that is a warning, a skipped input in the report and, when no
// input is left, part of the error. None of them may have the credentials.
func TestMissingPathInRepositoryLinkIsReportedWithoutCredentials(t *testing.T) {
	const (
		link = "https://dummyuser:dummypassword@github.com/kubescape/kubescape/tree/main/missing?token=dummytoken" //nolint:gosec // G101: made-up credentials
		name = "https://github.com/kubescape/kubescape/tree/main/missing"
	)
	manifest := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(singlePodManifest), 0o600))

	for _, tt := range []struct {
		name        string
		other       string
		wantSkipped int
		wantErr     bool
	}{
		{name: "next to an input that loads", other: manifest, wantSkipped: 1},
		{name: "no input loads", other: link + "2", wantSkipped: 2, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			serveRepository(t)
			logs := logTo(t)
			framework := *mockFramework("test-framework", []reporthandling.Control{
				mockControl("test-control", []reporthandling.PolicyRule{
					mockRule("test-rule", []reporthandling.RuleMatchObjects{{
						APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
					}}, ""),
				}),
			})
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{link, tt.other}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)

			_, resources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, scanInfo)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), name)
				assert.NotContains(t, err.Error(), "dummy")
			} else {
				require.NoError(t, err)
				assert.Len(t, resources, 1, "the other input must still be scanned")
			}

			require.Len(t, session.SkippedManifests, tt.wantSkipped)
			for _, skipped := range session.SkippedManifests {
				assert.Equal(t, name, skipped.Path)
				assert.Contains(t, skipped.Reason, "is not in the repository https://github.com/kubescape/kubescape")
				assert.NotContains(t, skipped.Reason, "dummy")
			}
			assert.Contains(t, logs(), name)
			assert.NotContains(t, logs(), "dummy")
		})
	}
}

func TestTerraformFileScanScope(t *testing.T) {
	var local string
	serveRepository(t, func(dir string) {
		deploy := filepath.Join(dir, "deploy")
		local = writeTerraformFixture(t, deploy, `module "web" { source = "./web" }`)
		require.NoError(t, os.WriteFile(filepath.Join(deploy, "pods.tf"), []byte(terraformPodFixture), 0o600))
		for _, name := range []string{"web", "other"} {
			module := filepath.Join(deploy, name)
			require.NoError(t, os.Mkdir(module, 0o750))
			writeTerraformFixture(t, module, strings.ReplaceAll(terraformPodFixture, "terraform-pod", name))
		}
	})

	const link = "https://github.com/kubescape/kubescape/blob/main/deploy/main.tf"
	scan := &cautils.ScanInfo{InputPatterns: []string{link}}
	t.Cleanup(scan.Cleanup)
	require.NoError(t, scan.MaterializeRemoteInputs(t.Context()))
	for _, input := range []string{local, link} {
		sources, workloads, skipped, err := getResourcesFromPath(t.Context(), input, cautils.HelmValueOptions{}, nil)
		require.NoError(t, err)
		assert.Empty(t, skipped)
		var paths []string
		for _, workload := range workloads {
			paths = append(paths, filepath.ToSlash(sources[workload.GetID()].RelativePath))
		}
		// The sibling file and called module contribute resources. The unrelated
		// module and the YAML file next to main.tf are outside the file scan.
		assert.ElementsMatch(t, []string{"deploy/pods.tf", "deploy/web/main.tf"}, paths, input)
	}
}

// A repository can hold symlinks to files of the machine that scans it.
func TestFilesOfClonedRepositoryStayInTheClone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	const (
		module    = "module \"%s\" {\n  source = \"../module\"\n}\n"
		pod       = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n"
		terraform = "resource \"kubernetes_manifest\" \"m\" {\n  manifest = {\n    apiVersion = \"v1\"\n    kind = \"Pod\"\n    metadata = { name = \"%s\" }\n  }\n}\n"
	)
	outside := t.TempDir()
	t.Setenv("TMPDIR", outside) // the clone is made next to the files
	require.NoError(t, os.WriteFile(filepath.Join(outside, "outside.yaml"), fmt.Appendf(nil, pod, "outside"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "outside.tf"), fmt.Appendf(nil, terraform, "outside-tf"), 0o600))
	serveRepository(t, func(dir string) {
		require.NoError(t, os.Mkdir(filepath.Join(dir, "shared"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "shared", "web.yaml"), fmt.Appendf(nil, pod, "shared"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "main.tf"), fmt.Appendf(nil, terraform, "inside-tf"), 0o600))
		require.NoError(t, os.Symlink("../shared/web.yaml", filepath.Join(dir, "deploy", "shared.yaml")))
		require.NoError(t, os.Symlink("../../outside.yaml", filepath.Join(dir, "deploy", "outside.yaml")))
		require.NoError(t, os.Symlink("../../outside.tf", filepath.Join(dir, "deploy", "outside.tf")))
		require.NoError(t, os.Symlink("../../outside.tf", filepath.Join(dir, "deploy", "terraform.tfvars")))
		// Two calls render the module, its file is reported once.
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "deploy", "envs"), 0o750))
		require.NoError(t, os.Mkdir(filepath.Join(dir, "deploy", "module"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "envs", "main.tf"), []byte(fmt.Sprintf(module, "a")+fmt.Sprintf(module, "b")), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "deploy", "module", "main.tf"), fmt.Appendf(nil, terraform, "module-tf"), 0o600))
		require.NoError(t, os.Symlink("../../../outside.tf", filepath.Join(dir, "deploy", "module", "outside.tf")))
	})

	const (
		folder = "https://github.com/kubescape/kubescape/tree/main/deploy"
		root   = "https://github.com/kubescape/kubescape"
	)
	for _, tt := range []struct {
		name, link string
		workspace  []string
	}{
		{name: "folder", link: folder},
		{name: "root", link: root},
		// The workspace holds the clone and the files next to it.
		{name: "folder in a workspace", link: folder, workspace: []string{outside}},
		{name: "root in a workspace", link: root, workspace: []string{outside}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := tt.link
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			require.FileExists(t, filepath.Join(cautils.GetClonedPath(link), "deploy", "outside.yaml"), "the symlink must lead to the file")

			sources, workloads, skipped, err := getResourcesFromPath(context.Background(), link, cautils.HelmValueOptions{}, nil, tt.workspace...)
			require.NoError(t, err)
			names := map[string]bool{}
			for _, workload := range workloads {
				names[workload.GetName()] = true
			}
			assert.True(t, names["shared"], "a symlink in the clone must still be read")
			assert.True(t, names["inside-tf"])
			assert.True(t, names["module-tf"])
			assert.False(t, names["outside"])
			assert.False(t, names["outside-tf"])
			for _, source := range sources {
				assert.False(t, filepath.IsAbs(source.RelativePath), source.RelativePath)
			}

			var files []string
			for _, skip := range skipped {
				file, err := filepath.Rel(cautils.GetClonedPath(link), skip.Path)
				require.NoError(t, err)
				files = append(files, filepath.ToSlash(file))
				assert.Contains(t, skip.Reason, "escapes")
			}
			assert.ElementsMatch(t, []string{"deploy/outside.yaml", "deploy/outside.tf", "deploy/terraform.tfvars", "deploy/module/outside.tf"}, files)
		})
	}
}

// A chart of a repository can hold symlinks to files of the machine that
// scans it. Helm follows them: it would render such a template, give such a
// file to the templates and apply such a .helmignore. The values files the
// user names are not the repository's, and are still read.
func TestHelmChartsOfClonedRepositoryStayInTheClone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	const (
		chart     = "apiVersion: v2\nname: %s\nversion: 0.1.0\n"
		pod       = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n"
		configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: files\ndata:\n  leak: {{ .Files.Get \"leak.txt\" | quote }}\n"
	)
	outside := t.TempDir()
	t.Setenv("TMPDIR", outside) // the clone is made next to the files
	require.NoError(t, os.WriteFile(filepath.Join(outside, "outside.yaml"), fmt.Appendf(nil, pod, "outside"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "outside.txt"), []byte("outside-content"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "outside.helmignore"), []byte("templates/hidden.yaml\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "outside.chart"), fmt.Appendf(nil, chart, "outside"), 0o600))
	values := filepath.Join(outside, "values.yaml")
	require.NoError(t, os.WriteFile(values, []byte("name: from-values\n"), 0o600))
	newChart := func(dir, name string) string {
		chartDir := filepath.Join(dir, "charts", name)
		require.NoError(t, os.MkdirAll(filepath.Join(chartDir, "templates"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), fmt.Appendf(nil, chart, name), 0o600))
		return chartDir
	}
	serveRepository(t, func(dir string) {
		require.NoError(t, os.Mkdir(filepath.Join(dir, "shared"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "shared", "web.txt"), fmt.Appendf(nil, pod, "shared"), 0o600))

		safe := newChart(dir, "safe")
		require.NoError(t, os.WriteFile(filepath.Join(safe, "values.yaml"), []byte("name: default\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(safe, "templates", "pod.yaml"), fmt.Appendf(nil, pod, "{{ .Values.name }}"), 0o600))
		require.NoError(t, os.Symlink("../../../shared/web.txt", filepath.Join(safe, "templates", "shared.yaml")))
		// Helm reads a packaged dependency from its archive, so the templates
		// it renders are not files of the clone.
		require.NoError(t, os.Mkdir(filepath.Join(safe, "charts"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(safe, "charts", "child-0.1.0.tgz"), chartArchive(t, map[string]string{
			"child/Chart.yaml":         fmt.Sprintf(chart, "child"),
			"child/templates/pod.yaml": fmt.Sprintf(pod, "packaged"),
		}), 0o600))

		template := newChart(dir, "template")
		require.NoError(t, os.Symlink("../../../../outside.yaml", filepath.Join(template, "templates", "outside.yaml")))

		files := newChart(dir, "files")
		require.NoError(t, os.WriteFile(filepath.Join(files, "templates", "configmap.yaml"), []byte(configMap), 0o600))
		require.NoError(t, os.Symlink("../../../outside.txt", filepath.Join(files, "leak.txt")))

		// The .helmignore outside the clone hides a template.
		ignore := newChart(dir, "ignore")
		require.NoError(t, os.WriteFile(filepath.Join(ignore, "templates", "hidden.yaml"), fmt.Appendf(nil, pod, "hidden"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(ignore, "templates", "shown.yaml"), fmt.Appendf(nil, pod, "shown"), 0o600))
		require.NoError(t, os.Symlink("../../../outside.helmignore", filepath.Join(ignore, ".helmignore")))

		// A Chart.yaml that leads out of the clone is not read, whether the
		// file it leads to is one of a chart or not.
		for name, target := range map[string]string{"chartfile": "outside.chart", "notchartfile": "outside.yaml"} {
			chartDir := newChart(dir, name)
			require.NoError(t, os.Remove(filepath.Join(chartDir, "Chart.yaml")))
			require.NoError(t, os.Symlink("../../../"+target, filepath.Join(chartDir, "Chart.yaml")))
			require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "pod.yaml"), fmt.Appendf(nil, pod, name), 0o600))
		}

		// A Chart.yaml that leads to no file leads out of the clone too when
		// the file would be outside. With the file in the clone, the directory
		// has no Chart.yaml, and is not a chart.
		for name, target := range map[string]string{"dangling": "../../../missing.chart", "danglinginside": "../missing.chart"} {
			chartDir := newChart(dir, name)
			require.NoError(t, os.Remove(filepath.Join(chartDir, "Chart.yaml")))
			require.NoError(t, os.Symlink(target, filepath.Join(chartDir, "Chart.yaml")))
			require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "pod.yaml"), fmt.Appendf(nil, pod, name), 0o600))
		}

		// Where a Chart.yaml leads is followed as the file system follows it:
		// through every link, and through a linked directory before the ".."
		// after it.
		for name, links := range map[string]map[string]string{
			"danglingchain":        {"Chart.yaml": "alias.chart", "alias.chart": "../missing.chart"},
			"danglingabove":        {"Chart.yaml": "above/../missing.chart", "above": "../../../above"},
			"danglingabovemissing": {"Chart.yaml": "above/../missing.chart", "above": "../../../above/missing"},
		} {
			chartDir := newChart(dir, name)
			require.NoError(t, os.Remove(filepath.Join(chartDir, "Chart.yaml")))
			for link, target := range links {
				require.NoError(t, os.Symlink(target, filepath.Join(chartDir, link)))
			}
			require.NoError(t, os.WriteFile(filepath.Join(chartDir, "templates", "pod.yaml"), fmt.Appendf(nil, pod, name), 0o600))
		}

		// A file Helm ignores is where the directory of a packaged dependency
		// would be, so its templates are named below a file.
		shadowed := newChart(dir, "shadowed")
		require.NoError(t, os.Mkdir(filepath.Join(shadowed, "charts"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(shadowed, ".helmignore"), []byte("charts/child\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(shadowed, "charts", "child"), []byte("ignored\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(shadowed, "charts", "child-0.1.0.tgz"), chartArchive(t, map[string]string{
			"child/Chart.yaml":         fmt.Sprintf(chart, "child"),
			"child/templates/pod.yaml": fmt.Sprintf(pod, "shadowed"),
		}), 0o600))
	})
	require.NoError(t, os.Mkdir(filepath.Join(outside, "above"), 0o750))
	helmValueOpts := cautils.HelmValueOptions{ValueFiles: []string{values}}

	for _, link := range []string{
		"https://github.com/kubescape/kubescape/tree/main/charts",
		"https://github.com/kubescape/kubescape",
	} {
		t.Run(link, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			clone := cautils.GetClonedPath(link)
			for _, symlink := range []string{"template/templates/outside.yaml", "files/leak.txt", "ignore/.helmignore", "chartfile/Chart.yaml", "notchartfile/Chart.yaml"} {
				require.FileExists(t, filepath.Join(clone, "charts", filepath.FromSlash(symlink)), "the symlink must lead to the file")
			}

			_, workloads, skipped, err := getResourcesFromPath(context.Background(), link, helmValueOpts, nil)
			require.NoError(t, err)
			names := map[string]bool{}
			for _, workload := range workloads {
				names[workload.GetName()] = true
				assert.NotContains(t, fmt.Sprint(workload.GetObject()), "outside-content")
			}
			assert.True(t, names["from-values"], "a values file of the user must still be read")
			assert.True(t, names["shared"], "a symlink in the clone must still be read")
			assert.True(t, names["packaged"], "a packaged dependency in the clone must still be read")
			assert.False(t, names["outside"])
			assert.False(t, names["files"])
			assert.False(t, names["shown"], "the .helmignore outside the clone must not be applied")
			assert.False(t, names["chartfile"])
			assert.False(t, names["notchartfile"], "a template is not a manifest, whatever the Chart.yaml leads to")
			assert.False(t, names["dangling"], "nor when the Chart.yaml leads to no file outside the clone")
			assert.True(t, names["danglinginside"], "a directory with no Chart.yaml is not a chart")
			assert.True(t, names["danglingchain"], "nor is one whose Chart.yaml leads to no file by two links in the clone")
			assert.False(t, names["danglingabove"], "a linked directory is followed before the \"..\" after it")
			assert.False(t, names["danglingabovemissing"], "whether the directory is there or not")
			assert.True(t, names["shadowed"], "a packaged dependency named below a file must still be read")

			reasons := map[string]string{}
			for _, skip := range skipped {
				file, err := filepath.Rel(clone, skip.Path)
				require.NoError(t, err)
				reasons[filepath.ToSlash(file)] = skip.Reason
			}
			require.Len(t, reasons, 17)
			assert.Contains(t, reasons["charts/template/templates/outside.yaml"], "escapes")
			for _, file := range []string{
				"charts/files/templates/configmap.yaml", "charts/ignore/templates/hidden.yaml", "charts/ignore/templates/shown.yaml",
				"charts/chartfile/templates/pod.yaml", "charts/notchartfile/templates/pod.yaml", "charts/dangling/templates/pod.yaml",
				"charts/danglingabove/templates/pod.yaml", "charts/danglingabovemissing/templates/pod.yaml",
			} {
				assert.Contains(t, reasons[file], "its chart was not rendered", file)
			}
			for _, chart := range []string{
				"charts/template", "charts/files", "charts/ignore", "charts/chartfile",
				"charts/notchartfile", "charts/dangling", "charts/danglingabove", "charts/danglingabovemissing",
			} {
				assert.Contains(t, reasons[chart], "Helm chart references files outside workspace root", chart)
			}
		})
	}

	// A link to such a chart itself fails the scan, as a chart that fails to
	// render does.
	for _, name := range []string{"template", "files", "ignore", "chartfile", "notchartfile", "dangling", "danglingabove", "danglingabovemissing"} {
		t.Run(name, func(t *testing.T) {
			link := "https://github.com/kubescape/kubescape/tree/main/charts/" + name
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))

			_, workloads, _, err := getResourcesFromPath(context.Background(), link, helmValueOpts, nil)
			require.ErrorIs(t, err, pathcontainment.ErrPathEscapesWorkspace)
			assert.Empty(t, workloads)
		})
	}
}

// A chart above the clone is not one of the repository. That the clone is
// below its templates directory does not make the manifests of the repository
// templates of that chart, whether its Chart.yaml is one of a chart or not.
func TestChartAboveClonedRepositoryDoesNotClaimItsManifests(t *testing.T) {
	const link = "https://github.com/kubescape/kubescape"
	for name, chartFile := range map[string]string{
		"chart":       "apiVersion: v2\nname: above\nversion: 0.1.0\n",
		"not a chart": "kind: Pod\n",
	} {
		t.Run(name, func(t *testing.T) {
			above := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(above, "Chart.yaml"), []byte(chartFile), 0o600))
			templates := filepath.Join(above, "templates")
			require.NoError(t, os.Mkdir(templates, 0o750))
			// The clone is made in it. os.TempDir reads TMPDIR on Unix and TMP,
			// then TEMP, on Windows.
			t.Setenv("TMPDIR", templates)
			t.Setenv("TMP", templates)
			t.Setenv("TEMP", templates)
			serveRepository(t)
			scanInfo := &cautils.ScanInfo{InputPatterns: []string{link}}
			t.Cleanup(scanInfo.Cleanup)
			require.NoError(t, scanInfo.MaterializeRemoteInputs(context.Background()))
			require.Equal(t, templates, filepath.Dir(cautils.GetClonedPath(link)))

			_, workloads, skipped, err := getResourcesFromPath(context.Background(), link, cautils.HelmValueOptions{}, nil)
			require.NoError(t, err)
			require.Len(t, workloads, 1)
			assert.Equal(t, "test-pod", workloads[0].GetName())
			assert.Empty(t, skipped)
		})
	}
}

func TestCloneManifestRootStaysPrivate(t *testing.T) {
	// Exercise a checkout path that Git resolves to a different spelling.
	if runtime.GOOS != "windows" {
		alias := filepath.Join(t.TempDir(), "alias")
		require.NoError(t, os.Symlink(t.TempDir(), alias))
		t.Setenv("TMPDIR", alias)
	}
	serveRepository(t)
	const link = "https://github.com/kubescape/kubescape/tree/main/deploy"
	ctx := context.Background()
	info := &cautils.ScanInfo{InputPatterns: []string{link}}
	t.Cleanup(info.Cleanup)
	require.NoError(t, info.MaterializeRemoteInputs(ctx))
	framework := *mockFramework("test-framework", []reporthandling.Control{
		mockControl("test-control", []reporthandling.PolicyRule{
			mockRule("test-rule", []reporthandling.RuleMatchObjects{{
				APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
			}}, ""),
		}),
	})
	session := cautils.NewOPASessionObj(ctx, []reporthandling.Framework{framework}, nil, info, nil)
	_, _, _, _, err := NewFileResourceHandler().GetResources(ctx, session, info)
	require.NoError(t, err)
	require.Len(t, session.CloneRoots, 1)
	for id, root := range session.CloneRoots {
		source := session.ResourceSource[id]
		assert.Empty(t, source.Path)
		assert.Equal(t, "deploy/pod.yaml", filepath.ToSlash(source.RelativePath))
		assert.Equal(t, cautils.GetClonedPath(link), root)
		path := filepath.Join(root, source.RelativePath)
		assert.NoError(t, session.ManifestDigests.Check(path, []byte(singlePodManifest)))
		assert.Error(t, session.ManifestDigests.Check(path, []byte("changed")))
	}
}
