package cautils

import (
	"context"
	"os"
	"path/filepath"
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
