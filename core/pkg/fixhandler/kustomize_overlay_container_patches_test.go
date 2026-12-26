package fixhandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// overlayContainersBase is the base every overlay below builds on. The app
// container already has a securityContext, so a fix that is compiled against
// the wrong container shows up as a lost runAsUser.
const overlayContainersBase = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx
          securityContext:
            runAsUser: 1000
`

const overlayContainersHeader = `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../base
`

func renderOverlay(t *testing.T, overlayDir string) map[string]interface{} {
	t.Helper()
	m, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), overlayDir)
	require.NoError(t, err)
	out, err := m.AsYaml()
	require.NoError(t, err)
	var obj map[string]interface{}
	require.NoError(t, yaml.Unmarshal(out, &obj))
	return obj
}

func overlayContainersByName(t *testing.T, obj map[string]interface{}) map[string]map[string]interface{} {
	t.Helper()
	byName := map[string]map[string]interface{}{}
	for _, raw := range findContainersInObject(obj, "containers") {
		c, ok := raw.(map[string]interface{})
		require.True(t, ok)
		byName[c["name"].(string)] = c
	}
	return byName
}

// writeOverlay writes the base and an overlay with the given fields after
// resources, and returns the scan root and the overlay directory.
func writeOverlay(t *testing.T, overlayFields string, files map[string]string) (root, overlayDir string) {
	t.Helper()
	root = t.TempDir()
	baseDir := filepath.Join(root, "base")
	overlayDir = filepath.Join(root, "overlays", "prod")
	require.NoError(t, os.MkdirAll(baseDir, 0755))
	require.NoError(t, os.MkdirAll(overlayDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "deployment.yaml"), []byte(overlayContainersBase), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "kustomization.yaml"), []byte("resources:\n  - deployment.yaml\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(overlayContainersHeader+overlayFields), 0600))
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(overlayDir, name), []byte(content), 0600))
	}
	return root, overlayDir
}

// fixAppContainer applies a readOnlyRootFilesystem fix to the app container
// the way a scan of a directory reports it: the resource is the rendered one
// and its source is the overlay directory, not a manifest file.
func fixAppContainer(t *testing.T, root, overlayDir string) (int, []error) {
	t.Helper()
	rendered := renderOverlay(t, overlayDir)
	index := -1
	for i, raw := range findContainersInObject(rendered, "containers") {
		if raw.(map[string]interface{})["name"] == "app" {
			index = i
		}
	}
	require.NotEqual(t, -1, index)

	path := formatYAMLPath([]yamlPathPart{
		{key: "spec"}, {key: "template"}, {key: "spec"}, {key: "containers"},
		{sequence: true, index: index}, {key: "securityContext"}, {key: "readOnlyRootFilesystem"},
	})
	handler := &FixHandler{localBasePath: root, reportObj: &reporthandlingv2.PostureReport{}}
	return handler.ApplyChanges(context.Background(), []ResourceFixInfo{{
		Resource: &reporthandling.Resource{
			Object: rendered,
			Source: &reporthandling.Source{
				FileType:               reporthandling.SourceTypeKustomizeDirectory,
				KustomizeDirectoryName: overlayDir,
				Path:                   root,
				RelativePath:           "overlays/prod",
			},
		},
		isKustomizeOverlay:  true,
		kustomizeOverlayDir: overlayDir,
		FilePath:            filepath.Join(overlayDir, "kustomization.yaml"),
		reportedPath:        overlayDir,
		YamlExpressions:     map[string]armotypes.FixPath{path: {Path: path, Value: "true"}},
	}})
}

// The generated patch is the last entry under patches, so it runs on the
// result of the overlay's own patches. The rendered containers are then the
// ones it sees, and a patch that changes them is no reason to refuse the fix.
func TestApplyKustomizeOverlay_OverlayPatchesContainers(t *testing.T) {
	limits := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app
spec:
  template:
    spec:
      containers:
        - name: app
          resources:
            limits:
              memory: 256Mi
`
	tests := []struct {
		name          string
		overlayFields string
		files         map[string]string
		containers    int
	}{
		{
			name:          "a patch file sets a memory limit",
			overlayFields: "patches:\n  - path: limits.yaml\n",
			files:         map[string]string{"limits.yaml": limits},
			containers:    1,
		},
		{
			name: "a patch inserts a sidecar before the app",
			overlayFields: `patches:
  - target:
      kind: Deployment
      name: my-app
    patch: |-
      - op: add
        path: /spec/template/spec/containers/0
        value:
          name: sidecar
          image: busybox
`,
			containers: 2,
		},
		{
			name:          "patchesStrategicMerge sets a memory limit",
			overlayFields: "patchesStrategicMerge:\n  - limits.yaml\n",
			files:         map[string]string{"limits.yaml": limits},
			containers:    1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, tt.overlayFields, tt.files)
			want := overlayContainersByName(t, renderOverlay(t, overlayDir))
			require.Len(t, want, tt.containers)
			want["app"]["securityContext"].(map[string]interface{})["readOnlyRootFilesystem"] = true

			// The second run starts from an overlay that already has the patch.
			for run := 1; run <= 2; run++ {
				_, errs := fixAppContainer(t, root, overlayDir)
				require.Empty(t, errs, "run %d", run)
				assert.Equal(t, want, overlayContainersByName(t, renderOverlay(t, overlayDir)), "run %d", run)
			}

			base, err := os.ReadFile(filepath.Join(root, "base", "deployment.yaml"))
			require.NoError(t, err)
			assert.Equal(t, overlayContainersBase, string(base))
		})
	}
}

// patchesJson6902 runs after patches, so the rendered index can belong to
// another container when the generated patch runs.
func TestApplyKustomizeOverlay_LaterContainerPatchIsRefused(t *testing.T) {
	root, overlayDir := writeOverlay(t, `patchesJson6902:
  - target:
      group: apps
      version: v1
      kind: Deployment
      name: my-app
    patch: |-
      - op: add
        path: /spec/template/spec/containers/0
        value:
          name: sidecar
          image: busybox
`, nil)
	before, err := os.ReadFile(filepath.Join(overlayDir, "kustomization.yaml"))
	require.NoError(t, err)

	_, errs := fixAppContainer(t, root, overlayDir)
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "origin manifest is unreadable")

	after, err := os.ReadFile(filepath.Join(overlayDir, "kustomization.yaml"))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
	assert.NoDirExists(t, filepath.Join(overlayDir, "patches"))
}

// Registering the remediation again moves it to the end of patches. If a
// patch behind it changes the containers, the indexes it already holds would
// then select another container.
func TestApplyKustomizeOverlay_ContainerPatchAddedAfterRemediationIsRefused(t *testing.T) {
	for _, tt := range []struct{ name, fields, target string }{
		{name: "same name", target: "my-app"},
		{name: "overlay renames the resource", fields: "namePrefix: prod-\nnamespace: prod\n", target: "my-app"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, tt.fields, nil)
			_, errs := fixAppContainer(t, root, overlayDir)
			require.Empty(t, errs)

			kustPath := filepath.Join(overlayDir, "kustomization.yaml")
			kust, err := os.ReadFile(kustPath)
			require.NoError(t, err)
			var parsed map[string]interface{}
			require.NoError(t, yaml.Unmarshal(kust, &parsed))
			parsed["patches"] = append(parsed["patches"].([]interface{}), map[string]interface{}{
				"target": map[string]interface{}{"kind": "Deployment", "name": tt.target},
				"patch":  "- op: add\n  path: /spec/template/spec/containers/0\n  value:\n    name: sidecar\n    image: busybox\n",
			})
			before, err := yaml.Marshal(parsed)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(kustPath, before, 0600))

			_, errs = fixAppContainer(t, root, overlayDir)
			require.Len(t, errs, 1)
			assert.ErrorContains(t, errs[0], "modifies containers after the remediation")

			after, err := os.ReadFile(kustPath)
			require.NoError(t, err)
			assert.Equal(t, string(before), string(after))
		})
	}
}
