package cautils

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const kustomizeSkipDeployment = `apiVersion: apps/v1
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
      - name: c
        image: nginx:1.27.0
`

func TestLoadResourcesFromKustomizeDirectories_ReportsNestedRenderFailure(t *testing.T) {
	root := t.TempDir()
	broken := filepath.Join(root, "broken")
	writeKustomizeFixture(t, broken, "kustomization.yaml", "resources:\n- deployment.yaml\n- missing.yaml\n")
	writeKustomizeFixture(t, broken, "deployment.yaml", kustomizeSkipDeployment)
	ok := filepath.Join(root, "ok")
	writeKustomizeFixture(t, ok, "kustomization.yaml", "resources:\n- deployment.yaml\n")
	writeKustomizeFixture(t, ok, "deployment.yaml", kustomizeSkipDeployment)

	result, err := LoadResourcesFromKustomizeDirectories(context.Background(), root)
	require.NoError(t, err)

	require.Len(t, result.Skipped, 1, "only the configuration that failed is reported")
	assert.Equal(t, broken, result.Skipped[0].Path)
	assert.Equal(t, kustomizeNotRenderedReason, result.Skipped[0].Reason)
	assert.NotContains(t, result.Skipped[0].Reason, "missing.yaml", "the raw error stays in the log")
	assert.NotEmpty(t, result.SourceToWorkloads, "the configuration that renders is still scanned")
	assert.False(t, result.OwnsPlainFile(filepath.Join(broken, "deployment.yaml")), "the failed configuration's files stay in the plain fallback")
}

func TestLoadResourcesFromKustomizeDirectories_ComponentUsedByOverlayIsNotReported(t *testing.T) {
	root := t.TempDir()
	writeKustomizeFixture(t, filepath.Join(root, "base"), "kustomization.yaml", "resources:\n- deployment.yaml\n")
	writeKustomizeFixture(t, filepath.Join(root, "base"), "deployment.yaml", kustomizeSkipDeployment)
	// The patch has no target in the component itself, so building the
	// component on its own fails. The overlay builds it fine.
	component := filepath.Join(root, "components", "priv")
	writeKustomizeFixture(t, component, "kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\npatches:\n- path: priv.yaml\n")
	writeKustomizeFixture(t, component, "priv.yaml", `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
      - name: c
        securityContext:
          privileged: true
`)
	writeKustomizeFixture(t, filepath.Join(root, "overlays", "prod"), "kustomization.yaml", "resources:\n- ../../base\ncomponents:\n- ../../components/priv\n")

	result, err := LoadResourcesFromKustomizeDirectories(context.Background(), root)
	require.NoError(t, err)

	assert.Empty(t, result.Skipped, "the component is scanned through the overlay")
	assert.True(t, result.OwnsPlainFile(filepath.Join(component, "priv.yaml")))
}

func TestLoadResourcesFromKustomizeDirectories_ComponentUsedByTransformerIsNotReported(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	app := filepath.Join(scan, "app")
	component := filepath.Join(scan, "component")
	// Only the app and component are discovered. The app builds the shared
	// transformer, which supplies the patch target missing from the component.
	transformer := filepath.Join(root, "transformer")
	writeKustomizeFixture(t, app, "deployment.yaml", kustomizeSkipDeployment)
	writeKustomizeFixture(t, app, "kustomization.yaml", "resources:\n- deployment.yaml\ntransformers:\n- ../../transformer\n")
	writeKustomizeFixture(t, transformer, "kustomization.yaml", "resources:\n- prefix.yaml\ncomponents:\n- ../scan/component\n")
	writeKustomizeFixture(t, transformer, "prefix.yaml", `apiVersion: builtin
kind: PrefixSuffixTransformer
metadata:
  name: prefix
fieldSpecs:
- path: metadata/name
`)
	writeKustomizeFixture(t, component, "kustomization.yaml", `apiVersion: kustomize.config.k8s.io/v1alpha1
kind: Component
patches:
- patch: |-
    apiVersion: builtin
    kind: PrefixSuffixTransformer
    metadata:
      name: prefix
    prefix: prod-
`)

	result, err := LoadResourcesFromKustomizeDirectories(context.Background(), scan)
	require.NoError(t, err)
	require.Len(t, result.SourceToWorkloads[app], 1)
	assert.Equal(t, "prod-web", result.SourceToWorkloads[app][0].GetName())
	assert.Empty(t, result.Skipped)
}

func TestLoadResourcesFromKustomizeDirectories_TransformerFileDoesNotCoverNestedFailure(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	nested := filepath.Join(app, "nested")
	writeKustomizeFixture(t, app, "deployment.yaml", kustomizeSkipDeployment)
	writeKustomizeFixture(t, app, "kustomization.yaml", "resources:\n- deployment.yaml\ntransformers:\n- nested/Kustomization\n")
	// This file configures a transformer despite having a Kustomization filename.
	writeKustomizeFixture(t, nested, "Kustomization", `apiVersion: builtin
kind: PrefixTransformer
metadata:
  name: prefix
prefix: prod-
fieldSpecs:
- path: metadata/name
`)

	result, err := LoadResourcesFromKustomizeDirectories(context.Background(), root)
	require.NoError(t, err)
	require.Len(t, result.SourceToWorkloads[app], 1)
	assert.Equal(t, "prod-web", result.SourceToWorkloads[app][0].GetName())
	require.Len(t, result.Skipped, 1)
	assert.Equal(t, nested, result.Skipped[0].Path)
	assert.True(t, result.OwnsPlainFile(filepath.Join(nested, "Kustomization")))
}

func TestLoadResourcesFromKustomizeDirectories_TransformerDirectoryOwnsResourceFile(t *testing.T) {
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	app := filepath.Join(scan, "app")
	transformer := filepath.Join(root, "transformer")
	plugin := filepath.Join(transformer, "nested", "Kustomization")
	writeKustomizeFixture(t, app, "deployment.yaml", kustomizeSkipDeployment)
	writeKustomizeFixture(t, app, "kustomization.yaml", "resources:\n- deployment.yaml\ntransformers:\n- ../../transformer\n")
	writeKustomizeFixture(t, transformer, "kustomization.yaml", "resources:\n- nested/Kustomization\n")
	writeKustomizeFixture(t, filepath.Dir(plugin), filepath.Base(plugin), `apiVersion: builtin
kind: PrefixTransformer
metadata:
  name: prefix
prefix: prod-
fieldSpecs:
- path: metadata/name
`)

	ctx := context.Background()
	for _, tc := range []struct {
		name string
		scan func() (KustomizeRenderResult, error)
	}{
		{"folder", func() (KustomizeRenderResult, error) { return LoadResourcesFromKustomizeDirectories(ctx, scan) }},
		{"filtered folder", func() (KustomizeRenderResult, error) {
			return LoadResourcesFromKustomizeDirectoriesFiltered(ctx, scan, nil, root)
		}},
		{"explicit workspace app", func() (KustomizeRenderResult, error) {
			return LoadResourcesFromKustomizeDirectoriesFiltered(ctx, app, nil, root)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := tc.scan()
			output := struct {
				Names      []string `json:"workloads"`
				Skipped    int      `json:"skipped"`
				OwnsPlugin bool     `json:"ownsPluginFile"`
				ScanError  bool     `json:"scanError"`
			}{Names: []string{}, Skipped: len(result.Skipped), OwnsPlugin: result.OwnsPlainFile(plugin), ScanError: err != nil}
			for _, workload := range result.SourceToWorkloads[app] {
				output.Names = append(output.Names, workload.GetName())
			}
			evidence, marshalErr := json.Marshal(output)
			require.NoError(t, marshalErr)
			t.Log(string(evidence))
			assert.NoError(t, err)
			assert.Equal(t, []string{"prod-web"}, output.Names)
			assert.Empty(t, result.Skipped)
			assert.True(t, output.OwnsPlugin, "the transformer plugin is a source file, not a build")
		})
	}
}

func TestLoadResourcesFromKustomizeDirectories_GeneratorDataDoesNotCoverNestedFailure(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	writeKustomizeFixture(t, app, "deployment.yaml", kustomizeSkipDeployment)
	// The generator reads the nested kustomization file as plain data. The
	// app build never renders that folder, so its own failure must be reported.
	writeKustomizeFixture(t, app, "kustomization.yaml", "resources:\n- deployment.yaml\nconfigMapGenerator:\n- name: data\n  files:\n  - nested/kustomization.yaml\n")
	nested := filepath.Join(app, "nested")
	writeKustomizeFixture(t, nested, "kustomization.yaml", "resources:\n- missing.yaml\n")

	result, err := LoadResourcesFromKustomizeDirectories(context.Background(), root)
	require.NoError(t, err)

	require.Len(t, result.Skipped, 1)
	assert.Equal(t, nested, result.Skipped[0].Path)
	assert.Equal(t, kustomizeNotRenderedReason, result.Skipped[0].Reason)
	assert.True(t, result.OwnsPlainFile(filepath.Join(nested, "kustomization.yaml")), "the generator still owns the file it reads")
}

func TestLoadResourcesFromKustomizeDirectories_ExplicitInputStillFails(t *testing.T) {
	dir := t.TempDir()
	writeKustomizeFixture(t, dir, "kustomization.yaml", "resources:\n- missing.yaml\n")

	result, err := LoadResourcesFromKustomizeDirectories(context.Background(), dir)
	require.Error(t, err)
	assert.Empty(t, result.Skipped)
}

func TestLoadResourcesFromKustomizeDirectories_KeepsRefusalFromOtherLoaderContext(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs extra rights on Windows")
	}
	root := t.TempDir()
	workspace := filepath.Join(root, "ws")
	sharedDir := filepath.Join(workspace, "a")
	canonical := filepath.Join(sharedDir, "b", "c", "d")
	// Loaded from the canonical directory, ../../outside stays inside the
	// workspace. Loaded through the lexical parent, it escapes the workspace.
	writeKustomizeFixture(t, canonical, "kustomization.yaml", "resources:\n- ../../outside\n")
	runOutside := filepath.Join(sharedDir, "b", "outside")
	writeKustomizeFixture(t, runOutside, "kustomization.yaml", "resources:\n- deployment.yaml\n")
	writeKustomizeFixture(t, runOutside, "deployment.yaml", kustomizeSkipDeployment)
	writeKustomizeFixture(t, filepath.Join(root, "outside"), "deployment.yaml", kustomizeSkipDeployment)
	require.NoError(t, os.Symlink(filepath.Join("b", "c", "d", "kustomization.yaml"), filepath.Join(sharedDir, "kustomization.yaml")))

	result, err := LoadResourcesFromKustomizeDirectoriesFiltered(context.Background(), workspace, nil, workspace)
	require.NoError(t, err)

	require.Len(t, result.Skipped, 1, "the refused loader context must stay reported")
	assert.Equal(t, sharedDir, result.Skipped[0].Path)
	assert.Equal(t, kustomizeOutsideWorkspaceReason, result.Skipped[0].Reason)
	assert.NotEmpty(t, result.SourceToWorkloads[canonical])
}

func TestLoadResourcesFromKustomizeDirectoriesFiltered_ReportsNestedOutsideWorkspace(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	writeKustomizeFixture(t, filepath.Join(root, "outside"), "deployment.yaml", kustomizeSkipDeployment)
	app := filepath.Join(workspace, "app")
	writeKustomizeFixture(t, app, "kustomization.yaml", "resources:\n- ../../outside/deployment.yaml\n")
	writeKustomizeFixture(t, filepath.Join(workspace, "plain"), "pod.yaml", validPodManifest)

	result, err := LoadResourcesFromKustomizeDirectoriesFiltered(context.Background(), workspace, nil, workspace)
	require.NoError(t, err)

	require.Len(t, result.Skipped, 1)
	assert.Equal(t, app, result.Skipped[0].Path)
	assert.Equal(t, kustomizeOutsideWorkspaceReason, result.Skipped[0].Reason)
}

func writeKustomizeFixture(t *testing.T, dir, name, contents string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600))
}
