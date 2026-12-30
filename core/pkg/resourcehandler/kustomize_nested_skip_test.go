package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A nested kustomization that can't be rendered falls back to the plain loader,
// which scans its base without the overlay's patches. That has to show up in
// the skipped manifests, or the scan looks complete when it isn't.
func TestGetResourcesFromPath_NestedKustomizeRenderFailureIsReported(t *testing.T) {
	const deployment = `apiVersion: apps/v1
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
	const privPatch = `- op: add
  path: /spec/template/spec/containers/0/securityContext
  value:
    privileged: true
`
	const plainPod = `apiVersion: v1
kind: Pod
metadata:
  name: clean
spec:
  containers:
  - name: c
    image: nginx:1.27.0
`

	cases := []struct {
		name string
		// write creates the files and returns the kustomization folder that fails.
		write func(t *testing.T, root string) string
	}{
		{
			name: "helmCharts without a helm binary",
			write: func(t *testing.T, root string) string {
				t.Setenv("PATH", t.TempDir())
				app := filepath.Join(root, "app")
				writeKustomizeSkipFile(t, filepath.Join(app, "kustomization.yaml"), `helmGlobals:
  chartHome: charts
helmCharts:
- name: web
  releaseName: web
patches:
- path: priv.yaml
  target:
    kind: Deployment
    name: web
`)
				writeKustomizeSkipFile(t, filepath.Join(app, "priv.yaml"), privPatch)
				writeKustomizeSkipFile(t, filepath.Join(app, "charts", "web", "Chart.yaml"), "apiVersion: v2\nname: web\nversion: 0.1.0\n")
				writeKustomizeSkipFile(t, filepath.Join(app, "charts", "web", "values.yaml"), "replicas: 1\n")
				writeKustomizeSkipFile(t, filepath.Join(app, "charts", "web", "templates", "deployment.yaml"), deployment)
				return app
			},
		},
		{
			name: "overlay lists a missing file",
			write: func(t *testing.T, root string) string {
				writeKustomizeSkipFile(t, filepath.Join(root, "base", "kustomization.yaml"), "resources:\n- deployment.yaml\n")
				writeKustomizeSkipFile(t, filepath.Join(root, "base", "deployment.yaml"), deployment)
				prod := filepath.Join(root, "overlays", "prod")
				writeKustomizeSkipFile(t, filepath.Join(prod, "kustomization.yaml"), `resources:
- ../../base
- service.yaml
patches:
- path: priv.yaml
  target:
    kind: Deployment
    name: web
`)
				writeKustomizeSkipFile(t, filepath.Join(prod, "priv.yaml"), privPatch)
				return prod
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			failing := tc.write(t, root)
			writeKustomizeSkipFile(t, filepath.Join(root, "plain", "pod.yaml"), plainPod)

			_, workloads, skips, err := getResourcesFromPath(context.Background(), root, cautils.HelmValueOptions{}, nil)
			require.NoError(t, err, "a broken nested kustomization must not stop the folder scan")
			require.NotEmpty(t, workloads)

			require.Len(t, skips, 1, "the kustomization that failed to render must be listed as skipped, once")
			assert.Equal(t, failing, skips[0].Path)
			assert.Contains(t, skips[0].Reason, "failed to render Kustomize configuration")
		})
	}
}

func writeKustomizeSkipFile(t *testing.T, path, contents string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
}
