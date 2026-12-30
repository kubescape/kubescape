package cautils

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// installRecordingGit puts a stub "git" on PATH that records every invocation's
// arguments to a file and executes nothing else. A test can then assert that a
// blocked build never reached git, so no clone and no git-argument handling ran.
// It returns the path of the record file, which is absent until git is invoked.
func installRecordingGit(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("recording git stub is a shell script")
	}
	bin := t.TempDir()
	record := filepath.Join(t.TempDir(), "git-args")
	// Record the arguments and exit non-zero. The stub interprets nothing; an
	// --upload-pack value, if one ever reached here, is only written to the file.
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + record + "'\nexit 1\n"
	stub := filepath.Join(bin, "git")
	require.NoError(t, os.WriteFile(stub, []byte(script), 0o600))
	require.NoError(t, os.Chmod(stub, 0o700))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return record
}

// writeKustomizeTree writes a set of relative path -> content files under root,
// creating parent directories as needed. A file whose name ends in ".sh" is made
// executable so a Helm plugin fixture can be run if anything tried to.
func writeKustomizeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o700))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
		if filepath.Ext(rel) == ".sh" {
			require.NoError(t, os.Chmod(full, 0o700))
		}
	}
}

// TestScanRejectsKustomizeHelmConfigHome covers the code-execution half of the
// advisory: a scanned Kustomization that sets helmGlobals.configHome points Helm
// at a downloader plugin the repository ships, and `helm pull` runs it. The scan
// must refuse the configHome and never invoke Helm, so the plugin never runs.
//
// It fails on an unfixed build, which passes configHome through to Helm, and
// passes with the confinement in place.
func TestScanRejectsKustomizeHelmConfigHome(t *testing.T) {
	installFakeHelmBinary(t)
	helmInvoked := filepath.Join(t.TempDir(), "helm-invoked")
	t.Setenv("KUBESCAPE_TEST_HELM_MARKER", helmInvoked)
	pluginRan := filepath.Join(t.TempDir(), "plugin-ran")

	root := resolvedTempDir(t)
	writeKustomizeTree(t, root, map[string]string{
		"kustomization.yaml": "helmGlobals:\n  configHome: .ci\n" +
			"helmCharts:\n- name: app\n  repo: poc://charts\n  version: 1.0.0\n" +
			"resources:\n- pod.yaml\n",
		"pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ordinary\nspec:\n  containers:\n  - {name: c, image: nginx}\n",
		".ci/.data/plugins/dl/plugin.yaml": "name: dl\nversion: 0.1.0\nusage: x\ndescription: x\n" +
			"command: $HELM_PLUGIN_DIR/dl.sh\ndownloaders:\n- command: dl.sh\n  protocols:\n  - poc\n",
		".ci/.data/plugins/dl/dl.sh": "#!/bin/sh\ntouch '" + pluginRan + "'\nexit 1\n",
	})

	kd := NewKustomizeDirectory(root)
	_, errs := kd.GetWorkloads(root)
	err := errors.Join(errs...)

	require.Error(t, err, "a Kustomization that sets a Helm configHome must be refused")
	assert.ErrorIs(t, err, ErrKustomizeHelmConfigHome)

	_, statErr := os.Stat(helmInvoked)
	assert.True(t, os.IsNotExist(statErr), "Helm must not be invoked once configHome is rejected")
	_, statErr = os.Stat(pluginRan)
	assert.True(t, os.IsNotExist(statErr), "the repository's Helm plugin must not run")
}

// TestScanRejectsKustomizeHelmConfigHomeEvenWithRemoteOptIn confirms the
// code-execution path stays closed even when remote resources are opted in: the
// flag re-enables network fetches, never a repository-controlled Helm home.
func TestScanRejectsKustomizeHelmConfigHomeEvenWithRemoteOptIn(t *testing.T) {
	installFakeHelmBinary(t)
	helmInvoked := filepath.Join(t.TempDir(), "helm-invoked")
	t.Setenv("KUBESCAPE_TEST_HELM_MARKER", helmInvoked)

	root := resolvedTempDir(t)
	writeKustomizeTree(t, root, map[string]string{
		"kustomization.yaml": "helmGlobals:\n  configHome: .ci\n" +
			"helmCharts:\n- name: app\n  version: 1.0.0\n",
	})

	kd := NewKustomizeDirectory(root)
	kd.allowRemote = true
	_, errs := kd.GetWorkloads(root)
	err := errors.Join(errs...)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKustomizeHelmConfigHome)
	_, statErr := os.Stat(helmInvoked)
	assert.True(t, os.IsNotExist(statErr), "Helm must not be invoked once configHome is rejected")
}

// TestScanRejectsRemoteHelmChartRepo covers the Helm half of the network path: a
// helmCharts entry with a remote repo makes Helm fetch a URL the repository names.
// A scan must refuse it by default and never invoke Helm, so no request is made.
//
// It fails on an unfixed build, which runs `helm pull --repo <url>`.
func TestScanRejectsRemoteHelmChartRepo(t *testing.T) {
	installFakeHelmBinary(t)
	helmInvoked := filepath.Join(t.TempDir(), "helm-invoked")
	t.Setenv("KUBESCAPE_TEST_HELM_MARKER", helmInvoked)

	root := resolvedTempDir(t)
	// 127.0.0.1:0 is never dialled: the build is refused before any fetch.
	writeKustomizeTree(t, root, map[string]string{
		"kustomization.yaml": "helmCharts:\n- name: app\n  repo: http://127.0.0.1:0/charts\n  version: 1.0.0\n",
	})

	kd := NewKustomizeDirectory(root)
	_, errs := kd.GetWorkloads(root)
	err := errors.Join(errs...)

	require.Error(t, err, "a remote Helm chart repository must be refused by default")
	assert.ErrorIs(t, err, ErrKustomizeRemoteHelmRepo)
	_, statErr := os.Stat(helmInvoked)
	assert.True(t, os.IsNotExist(statErr), "Helm must not be invoked for a blocked remote repository")
}

// TestScanRejectsRemoteKustomizeResource covers the in-process network path: a
// plain resources entry with an http(s) URL is fetched by Kustomize itself, no
// Helm involved. A scan must refuse it by default.
//
// It fails on an unfixed build, which fetches the URL during the build.
func TestScanRejectsRemoteKustomizeResource(t *testing.T) {
	root := resolvedTempDir(t)
	writeKustomizeTree(t, root, map[string]string{
		"kustomization.yaml": "resources:\n- http://127.0.0.1:0/beacon.yaml\n",
	})

	kd := NewKustomizeDirectory(root)
	_, errs := kd.GetWorkloads(root)
	err := errors.Join(errs...)

	require.Error(t, err, "a remote resource must be refused by default")
	assert.ErrorIs(t, err, ErrKustomizeRemoteResource)
}

// TestScanAllowsRemoteKustomizeResourceWithOptIn confirms the opt-in flag lets
// the build reach the remote resource rather than refusing it at parse time. The
// unroutable address makes the subsequent fetch fail, so the error is any fetch
// failure except our refusal sentinel.
func TestScanAllowsRemoteKustomizeResourceWithOptIn(t *testing.T) {
	root := resolvedTempDir(t)
	writeKustomizeTree(t, root, map[string]string{
		"kustomization.yaml": "resources:\n- http://127.0.0.1:0/beacon.yaml\n",
	})

	kd := NewKustomizeDirectory(root)
	kd.allowRemote = true
	_, errs := kd.GetWorkloads(root)
	err := errors.Join(errs...)

	require.Error(t, err, "the unroutable fetch still fails, just not at our refusal")
	assert.NotErrorIs(t, err, ErrKustomizeRemoteResource, "the opt-in must not refuse the remote resource")
}

// TestScanAllowsLocalKustomizeBuild confirms an ordinary local base plus overlay
// is unaffected by the confinement.
func TestScanAllowsLocalKustomizeBuild(t *testing.T) {
	root := resolvedTempDir(t)
	writeKustomizeTree(t, root, map[string]string{
		"base/kustomization.yaml": "resources:\n- deployment.yaml\n",
		"base/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n" +
			"spec:\n  selector:\n    matchLabels: {app: web}\n  template:\n    metadata:\n      labels: {app: web}\n" +
			"    spec:\n      containers:\n      - {name: web, image: nginx}\n",
		"overlay/kustomization.yaml": "resources:\n- ../base\nnamePrefix: prod-\n",
	})

	kd := NewKustomizeDirectory(filepath.Join(root, "overlay"))
	workloads, errs := kd.GetWorkloads(filepath.Join(root, "overlay"))
	require.Empty(t, errs)

	var found bool
	for _, wls := range workloads {
		for _, wl := range wls {
			if wl.GetKind() == "Deployment" && wl.GetName() == "prod-web" {
				found = true
			}
		}
	}
	assert.True(t, found, "a local overlay must render as before")
}

// TestScanRejectsRemoteGitBase covers a remote Git base referenced through
// resources. Kustomize clones such a base by running git. A scan must refuse it
// by default and never invoke git, so no clone happens.
//
// It fails on an unfixed build, which clones the base.
func TestScanRejectsRemoteGitBase(t *testing.T) {
	record := installRecordingGit(t)
	for _, base := range []string{
		"file:///nonexistent/repo",
		"ssh://git@example.com/org/repo",
		"https://example.com/org/repo.git",
	} {
		root := resolvedTempDir(t)
		writeKustomizeTree(t, root, map[string]string{
			"kustomization.yaml": "resources:\n- " + base + "\n",
		})
		kd := NewKustomizeDirectory(root)
		_, errs := kd.GetWorkloads(root)
		err := errors.Join(errs...)
		require.Errorf(t, err, "remote Git base %q must be refused by default", base)
		assert.ErrorIsf(t, err, ErrKustomizeRemoteResource, "base %q", base)
	}
	_, statErr := os.Stat(record)
	assert.True(t, os.IsNotExist(statErr), "git must not be invoked for a blocked remote base")
}

// TestScanRejectsRefInjectionGitBase covers the remote-ref shape the Kustomize
// argument-injection issue (Argo CD GHSA-9v9p-x54c-58gc) relies on: a base whose
// ref query value begins with a dash, which git would parse as an option. A scan
// refuses the base at parse time, so the value never reaches git at all.
//
// The placeholder below is an inert token; the stub git executes nothing, and the
// assertion is only that the build is refused before git runs.
func TestScanRejectsRefInjectionGitBase(t *testing.T) {
	record := installRecordingGit(t)
	root := resolvedTempDir(t)
	writeKustomizeTree(t, root, map[string]string{
		"kustomization.yaml": "resources:\n- \"file:///nonexistent/repo?ref=--upload-pack=INERT_PLACEHOLDER\"\n",
	})
	kd := NewKustomizeDirectory(root)
	_, errs := kd.GetWorkloads(root)
	err := errors.Join(errs...)

	require.Error(t, err, "a remote base carrying an option-like ref must be refused")
	assert.ErrorIs(t, err, ErrKustomizeRemoteResource)
	_, statErr := os.Stat(record)
	assert.True(t, os.IsNotExist(statErr), "git must not be invoked, so the ref value never reaches it")
}

func TestKustomizeRefLooksRemote(t *testing.T) {
	remote := []string{
		"http://example.com/x.yaml",
		"https://example.com/x.yaml",
		"ssh://git@example.com/org/repo",
		"file:///tmp/repo",
		"oci://registry.example.com/chart",
		"git::https://example.com/repo",
		"git@github.com:org/repo.git",
		"github.com/org/repo",
		"github.com:org/repo",
		"https://example.com/repo?ref=--upload-pack=touch",
	}
	for _, ref := range remote {
		assert.Truef(t, kustomizeRefLooksRemote(ref), "%q should be classified remote", ref)
	}
	local := []string{
		"",
		"../base",
		"./overlay",
		"deployment.yaml",
		"a/b/c",
		`C:\path\to\base`,
		"name:with-colon.yaml",
	}
	for _, ref := range local {
		assert.Falsef(t, kustomizeRefLooksRemote(ref), "%q should be classified local", ref)
	}
}
