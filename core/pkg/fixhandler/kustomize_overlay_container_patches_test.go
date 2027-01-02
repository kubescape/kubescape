package fixhandler

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	for _, res := range m.Resources() {
		if name := res.GetName(); !strings.Contains(name, "my-app") && name != "renamed" {
			continue
		}
		out, err := res.AsYAML()
		require.NoError(t, err)
		var obj map[string]interface{}
		require.NoError(t, yaml.Unmarshal(out, &obj))
		return obj
	}
	require.FailNow(t, "my-app is not in the rendered overlay")
	return nil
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
	return fixOverlayPath(t, root, overlayDir, path)
}

func fixOverlayPath(t *testing.T, root, overlayDir, path string) (int, []error) {
	t.Helper()
	return fixOverlayPathFrom(t, root, overlayDir, "overlays/prod", path)
}

func fixOverlayPathFrom(t *testing.T, root, overlayDir, relativePath, path string) (int, []error) {
	t.Helper()
	return fixOverlayValueFrom(t, root, overlayDir, relativePath, path, "true")
}

func fixOverlayValueFrom(t *testing.T, root, overlayDir, relativePath, path, value string) (int, []error) {
	t.Helper()
	return fixOverlayValuesFrom(t, root, overlayDir, relativePath, map[string]string{path: value})
}

func fixOverlayValuesFrom(t *testing.T, root, overlayDir, relativePath string, values map[string]string) (int, []error) {
	t.Helper()
	expressions := make(map[string]armotypes.FixPath, len(values))
	for path, value := range values {
		expressions[path] = armotypes.FixPath{Path: path, Value: value}
	}
	rendered := renderOverlay(t, overlayDir)
	handler := &FixHandler{localBasePath: root, reportObj: &reporthandlingv2.PostureReport{}}
	return handler.ApplyChanges(context.Background(), []ResourceFixInfo{{
		Resource: &reporthandling.Resource{
			Object: rendered,
			Source: &reporthandling.Source{
				FileType:               reporthandling.SourceTypeKustomizeDirectory,
				KustomizeDirectoryName: overlayDir,
				Path:                   root,
				RelativePath:           relativePath,
			},
		},
		isKustomizeOverlay:  true,
		kustomizeOverlayDir: overlayDir,
		FilePath:            filepath.Join(overlayDir, "kustomization.yaml"),
		reportedPath:        overlayDir,
		YamlExpressions:     expressions,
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
	assert.ErrorContains(t, errs[0], "after the remediation")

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

// requireRefused runs the fix and checks that it reports an error and leaves
// the overlay as it was.
func requireRefused(t *testing.T, overlayDir string, fix func() (int, []error)) {
	t.Helper()
	kustPath := filepath.Join(overlayDir, "kustomization.yaml")
	before, err := os.ReadFile(kustPath)
	require.NoError(t, err)

	_, errs := fix()
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], "after the remediation")

	after, err := os.ReadFile(kustPath)
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

const insertSidecarFirst = `    patch: |-
      - op: add
        path: /spec/template/spec/containers/0
        value:
          name: sidecar
          image: busybox
`

// appendPatch adds an entry behind the ones under patches, which has to be the
// last field of the kustomization file.
func appendPatch(t *testing.T, overlayDir, entry string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(overlayDir, "kustomization.yaml"), os.O_APPEND|os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = f.WriteString(entry)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func appendSidecarPatch(t *testing.T, overlayDir string) {
	t.Helper()
	appendPatch(t, overlayDir, "  - target:\n      kind: Deployment\n      name: my-app\n"+insertSidecarFirst)
}

// Kustomize reads the name and kind of a target as anchored regular
// expressions, matched against the name before namePrefix is applied.
func TestApplyKustomizeOverlay_LaterPatchSelectsByPattern(t *testing.T) {
	for _, tt := range []struct{ name, fields, kind, target string }{
		{name: "name pattern", kind: "Deployment", target: "my-.*"},
		{name: "anchored name pattern", kind: "Deployment", target: "^my-[a-z]+$"},
		{name: "kind pattern", kind: "Deploy.*|StatefulSet", target: "my-app"},
		{name: "renamed resource", fields: "namePrefix: prod-\n", kind: "Deployment", target: "^my-.*$"},
		{name: "renamed resource and inner anchors", fields: "namePrefix: prod-\n", kind: "Deployment", target: "(^my-app$)"},
		{name: "renamed resource and text anchors", fields: "namePrefix: prod-\n", kind: "Deployment", target: `\Amy-app\z`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, tt.fields+"patchesJson6902:\n  - target:\n      version: v1\n      kind: "+tt.kind+
				"\n      name: "+tt.target+"\n"+insertSidecarFirst, nil)
			require.Len(t, overlayContainersByName(t, renderOverlay(t, overlayDir)), 2)
			requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
		})
	}

	t.Run("pattern for another resource", func(t *testing.T) {
		root, overlayDir := writeOverlay(t, "patchesJson6902:\n  - target:\n      version: v1\n      kind: Deployment\n      name: other-.*\n"+insertSidecarFirst, nil)
		_, errs := fixAppContainer(t, root, overlayDir)
		require.Empty(t, errs)
	})
}

// replacements run after patches. One that writes the fixed field, or an object
// around it, removes the fix again or puts the containers in another order.
func TestApplyKustomizeOverlay_ReplacementOverFixIsRefused(t *testing.T) {
	source := `apiVersion: v1
kind: ConfigMap
metadata:
  name: source
  annotations:
    config.kubernetes.io/local-config: "true"
image: nginx:1.29
securityContext:
  runAsUser: 1000
podSpec:
  containers:
    - name: sidecar
      image: busybox
      securityContext:
        runAsUser: 1000
    - name: app
      image: nginx
      securityContext:
        runAsUser: 1000
`
	replacement := func(from, to string) string {
		return `source:
  kind: ConfigMap
  name: source
  fieldPath: ` + from + `
targets:
  - select:
      kind: Deployment
      name: my-app
    fieldPaths:
      - ` + to + `
`
	}
	for _, tt := range []struct {
		name, from, to string
		refused        bool
	}{
		{name: "container list", from: "podSpec.containers", to: "spec.template.spec.containers", refused: true},
		{name: "pod spec", from: "podSpec", to: "spec.template.spec", refused: true},
		{name: "one container", from: "podSpec.containers.1", to: "spec.template.spec.containers.[name=app]", refused: true},
		{name: "security context", from: "securityContext", to: "spec.template.spec.containers.[name=app].securityContext", refused: true},
		{name: "security context by index", from: "securityContext", to: "spec.template.spec.containers.0.securityContext", refused: true},
		{name: "user in the security context", from: "securityContext.runAsUser", to: "spec.template.spec.containers.[name=app].securityContext.runAsUser"},
		{name: "image of a container", from: "image", to: "spec.template.spec.containers.[name=app].image"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n  - path: replacement.yaml\n", map[string]string{
				"source.yaml":      source,
				"replacement.yaml": replacement(tt.from, tt.to),
			})
			fix := func() (int, []error) { return fixAppContainer(t, root, overlayDir) }
			if tt.refused {
				requireRefused(t, overlayDir, fix)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			app := overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]
			assert.Equal(t, true, app["securityContext"].(map[string]interface{})["readOnlyRootFilesystem"])
		})
	}

	t.Run("list of replacements in a file", func(t *testing.T) {
		root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n  - path: replacement.yaml\n", map[string]string{
			"source.yaml":      source,
			"replacement.yaml": "- " + strings.ReplaceAll(strings.TrimSpace(replacement("podSpec.containers", "spec.template.spec.containers")), "\n", "\n  ") + "\n",
		})
		requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
	})

	t.Run("another resource", func(t *testing.T) {
		other := strings.ReplaceAll(overlayContainersBase, "my-app", "other") + "---\n" + source
		root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n  - path: replacement.yaml\n", map[string]string{
			"source.yaml":      other,
			"replacement.yaml": strings.ReplaceAll(replacement("podSpec.containers", "spec.template.spec.containers"), "name: my-app", "name: other"),
		})
		_, errs := fixAppContainer(t, root, overlayDir)
		require.Empty(t, errs)
	})

	t.Run("readable origin", func(t *testing.T) {
		root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n  - path: replacement.yaml\n", map[string]string{
			"source.yaml":      source,
			"replacement.yaml": replacement("securityContext", "spec.template.spec.containers.[name=app].securityContext"),
		})
		requireRefused(t, overlayDir, func() (int, []error) {
			return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
		})
	})

	t.Run("field outside the containers", func(t *testing.T) {
		root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n  - path: replacement.yaml\n", map[string]string{
			"source.yaml":      source,
			"replacement.yaml": replacement("securityContext", "spec.template.spec.securityContext") + "    options:\n      create: true\n",
		})
		requireRefused(t, overlayDir, func() (int, []error) {
			return fixOverlayPath(t, root, overlayDir, "spec.template.spec.securityContext.runAsNonRoot")
		})
		_, errs := fixAppContainer(t, root, overlayDir)
		require.Empty(t, errs)
	})

	t.Run("deeper than the fixed field", func(t *testing.T) {
		root, overlayDir := writeOverlay(t, "  - source.yaml\nreplacements:\n  - path: replacement.yaml\n", map[string]string{
			"source.yaml":      source,
			"replacement.yaml": replacement("image", "spec.template.spec.containers.[name=app].image"),
		})
		_, errs := fixOverlayPath(t, root, overlayDir, "spec.template.spec.automountServiceAccountToken")
		require.Empty(t, errs)
		assert.Equal(t, "nginx:1.29", overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]["image"])
	})

	t.Run("inline replacement", func(t *testing.T) {
		root, overlayDir := writeOverlay(t, `  - source.yaml
replacements:
  - source:
      kind: ConfigMap
      name: source
      fieldPath: podSpec.containers
    targets:
      - select:
          kind: Deployment
        fieldPaths:
          - spec.template.spec.containers
`, map[string]string{"source.yaml": source})
		requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
	})
}

// A fix for another field also registers the remediation again, together with
// the container operations it already holds.
func TestApplyKustomizeOverlay_ReplacementOnRenamedResourceIsRefused(t *testing.T) {
	root, overlayDir := writeOverlay(t, `  - source.yaml
namePrefix: prod-
replacements:
  - source:
      kind: ConfigMap
      name: source
      fieldPath: securityContext
    targets:
      - select:
          kind: Deployment
          name: (^my-app$)
        fieldPaths:
          - spec.template.spec.containers.0.securityContext
        options:
          create: true
`, map[string]string{"source.yaml": `apiVersion: v1
kind: ConfigMap
metadata:
  name: source
  annotations:
    config.kubernetes.io/local-config: "true"
securityContext:
  runAsUser: 1000
`})
	app := overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]
	require.Equal(t, map[string]interface{}{"runAsUser": 1000}, app["securityContext"], "the replacement selects the original name")
	requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
}

const renameApp = `patches:
  - target:
      kind: Deployment
      name: my-app
    patch: |-
      - op: replace
        path: /metadata/name
        value: renamed
    options:
      allowNameChange: true
`

// A patch may rename a resource, and later selectors can still use the old name.
func TestApplyKustomizeOverlay_LaterChangeOfRenamedResourceIsRefused(t *testing.T) {
	const target = "  - target:\n      version: v1\n      kind: Deployment\n      name: my-app\n"
	for _, tt := range []struct{ name, patches string }{
		{name: "container patch", patches: renameApp},
		{name: "container patch, strategic merge", patches: "patches:\n" + target + "    patch: '{\"apiVersion\": \"apps/v1\", \"kind\": \"Deployment\", \"metadata\": {\"name\": \"renamed\"}}'\n    options:\n      allowNameChange: true\n"},
		{name: "container patch, no option", patches: "patches:\n" + target + "    patch: '[{\"op\": \"replace\", \"path\": \"/metadata/name\", \"value\": \"renamed\"}]'\n"},
		{name: "container patch, all metadata replaced", patches: "patches:\n" + target + "    patch: '[{\"op\": \"replace\", \"path\": \"/metadata\", \"value\": {\"name\": \"renamed\"}}]'\n"},
		{name: "container patch, rename in a file", patches: "patches:\n" + target + "    path: rename.json\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, tt.patches+"patchesJson6902:\n"+target+insertSidecarFirst, map[string]string{
				"rename.json": `[{"op": "replace", "path": "/metadata/name", "value": "renamed"}]`,
			})
			rendered := renderOverlay(t, overlayDir)
			require.Equal(t, "renamed", rendered["metadata"].(map[string]interface{})["name"])
			require.Len(t, overlayContainersByName(t, rendered), 2)
			requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
		})
	}

	for _, tt := range []struct{ name, patches string }{
		{name: "replacement", patches: renameApp},
		{name: "replacement, the kind changes too", patches: "patches:\n" + target + "    patch: '[{\"op\": \"replace\", \"path\": \"/metadata/name\", \"value\": \"renamed\"}, {\"op\": \"replace\", \"path\": \"/kind\", \"value\": \"DaemonSet\"}]'\n"},
		{name: "replacement, only the kind changes", patches: "patches:\n" + target + "    patch: '[{\"op\": \"replace\", \"path\": \"/kind\", \"value\": \"DaemonSet\"}]'\n"},
		{name: "replacement, the kind change is allowed", patches: "patches:\n" + target + "    patch: '{\"apiVersion\": \"apps/v1\", \"kind\": \"DaemonSet\", \"metadata\": {\"name\": \"my-app\"}}'\n    options:\n      allowKindChange: true\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, "  - source.yaml\n"+tt.patches+`replacements:
  - source:
      kind: ConfigMap
      name: source
      fieldPath: securityContext
    targets:
      - select:
          kind: Deployment
          name: my-app
        fieldPaths:
          - spec.template.spec.containers.0.securityContext
        options:
          create: true
`, map[string]string{"source.yaml": `apiVersion: v1
kind: ConfigMap
metadata:
  name: source
  annotations:
    config.kubernetes.io/local-config: "true"
securityContext:
  runAsUser: 1000
`})
			app := overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]
			require.Equal(t, map[string]interface{}{"runAsUser": 1000}, app["securityContext"])
			requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
		})
	}
}

// patchesJson6902 run after the remediation. It would select the resource by a
// name or kind that does not exist yet, and Kustomize would skip it.
func TestApplyKustomizeOverlay_IdentitySetInPatchesJson6902(t *testing.T) {
	const target = "patchesJson6902:\n  - target:\n      version: v1\n      kind: Deployment\n      name: my-app\n"
	for _, tt := range []struct{ name, fields string }{
		{name: "name", fields: target + "    patch: '[{\"op\": \"replace\", \"path\": \"/metadata/name\", \"value\": \"renamed\"}]'\n"},
		{name: "kind", fields: target + "    patch: '[{\"op\": \"replace\", \"path\": \"/kind\", \"value\": \"DaemonSet\"}]'\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, tt.fields, nil)
			requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
		})
	}

	// "app" can be the new name of my-app before a prefix is added, but the
	// origin manifest shows that my-app always had its name.
	t.Run("name of another resource", func(t *testing.T) {
		fields := "patchesJson6902:\n  - target:\n      version: v1\n      kind: Deployment\n      name: other\n    patch: '[{\"op\": \"replace\", \"path\": \"/metadata/name\", \"value\": \"app\"}]'\n"
		root, overlayDir := writeOverlay(t, fields, nil)
		requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })

		_, errs := fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
		require.Empty(t, errs)
		app := overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]
		assert.Equal(t, true, app["securityContext"].(map[string]interface{})["readOnlyRootFilesystem"])
	})
}

// A new name that the resource does not have, or that a resource of another
// kind gets, is no reason to refuse the fix.
func TestApplyKustomizeOverlay_RenameOfAnotherResource(t *testing.T) {
	const target = "  - target:\n      version: v1\n      kind: %s\n      name: other\n"
	const rename = "    patch: '[{\"op\": \"replace\", \"path\": \"/metadata/name\", \"value\": \"%s\"}]'\n"
	settings := fmt.Sprintf(target, "ConfigMap")
	deployment := fmt.Sprintf(target, "Deployment")
	for _, tt := range []struct{ name, fields string }{
		{name: "patchesJson6902, same name", fields: "patchesJson6902:\n" + settings + fmt.Sprintf(rename, "my-app")},
		{name: "patches, same name", fields: "patches:\n" + settings + fmt.Sprintf(rename, "my-app") + "patchesJson6902:\n" + deployment + insertSidecarFirst},
		{name: "patches, another name", fields: "patches:\n" + deployment + fmt.Sprintf(rename, "elsewhere") + "patchesJson6902:\n" + deployment + insertSidecarFirst},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, "  - other.yaml\n"+tt.fields, map[string]string{
				"other.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: other\n  annotations:\n    config.kubernetes.io/local-config: \"true\"\n",
			})
			_, errs := fixAppContainer(t, root, overlayDir)
			require.Empty(t, errs)
			app := overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]
			assert.Equal(t, true, app["securityContext"].(map[string]interface{})["readOnlyRootFilesystem"])
		})
	}
}

func TestJsonPatchCanSet(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		name, patch string
		want        bool
	}{
		{name: "sets the value", patch: `[{"op": "add", "path": "/metadata/name", "value": "app"}]`, want: true},
		{name: "sets it before a prefix is added", patch: `[{"op": "replace", "path": "/metadata/name", "value": "ap"}]`, want: true},
		{name: "sets another value", patch: `[{"op": "replace", "path": "/metadata/name", "value": "web"}]`},
		{name: "copies the value", patch: `[{"op": "copy", "from": "/metadata/labels/app", "path": "/metadata/name"}]`, want: true},
		{name: "replaces the parent", patch: `[{"op": "replace", "path": "/metadata", "value": {"name": "app"}}]`, want: true},
		{name: "replaces the document", patch: `[{"op": "replace", "path": "", "value": {}}]`, want: true},
		{name: "tests the value", patch: `[{"op": "test", "path": "/metadata/name", "value": "app"}]`},
		{name: "adds a list element elsewhere", patch: `[{"op": "add", "path": "/spec/volumes/-", "value": {}}]`},
		{name: "sets another field", patch: `[{"op": "add", "path": "/metadata/namespace", "value": "app"}]`},
		{name: "YAML", patch: "- op: replace\n  path: /metadata/name\n  value: app\n", want: true},
		{name: "strategic merge patch", patch: "kind: Deployment\nmetadata:\n  name: app\n"},
		{name: "not a patch", patch: "app", want: true},
		{name: "no content", want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry := map[string]interface{}{"patch": tt.patch}
			assert.Equal(t, tt.want, jsonPatchCanSet(entry, "/metadata/name", "app", dir, nil))
		})
	}
	assert.True(t, jsonPatchCanSet(map[string]interface{}{"path": "missing.yaml"}, "/kind", "Deployment", dir, nil))
}

func TestMetadataWrite_VolumeClaimTemplates(t *testing.T) {
	entry := map[string]interface{}{"pairs": map[string]interface{}{"owner": "team"}, "includeVolumeClaimTemplates": true}
	writes := overlayMetadata(kustomizationMeta{Labels: []interface{}{entry}})
	require.Len(t, writes, 1)
	for path, want := range map[string]bool{
		"spec.volumeClaimTemplates[0].metadata.labels.owner": true, "spec.volumeClaimTemplates[0].metadata": true,
		"spec.template.metadata.labels.owner": false, "metadata.labels.owner": true,
	} {
		parts, err := parseYAMLPath(path)
		require.NoError(t, err)
		assert.Equal(t, want, writes[0].writes(parts, "StatefulSet"), path)
	}
}

func TestShiftsListElement(t *testing.T) {
	const pointer = "/spec/volumes/1/emptyDir"
	for opPath, want := range map[string]bool{
		"/spec/volumes/0": true, "/spec/volumes/1": true, "/spec/volumes/2": false, "/spec/volumes/-": false,
		"/spec/volumes": false, "/spec/volumes/1/name": false, "/spec/volumes/0/items/0": false,
		"/spec/tolerations/-": false, "/spec/paused": false, "": false,
	} {
		assert.Equal(t, want, shiftsListElement(opPath, pointer), opPath)
	}
	assert.False(t, shiftsListElement("/metadata/labels/0", "/metadata/labels/app"))
}

// Kustomize has no size limit, so it still applies a patch file that is too
// large for Kubescape.
func TestApplyKustomizeOverlay_LaterPatchOverSizeLimitIsRefused(t *testing.T) {
	const limit = 4096
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", strconv.Itoa(limit))
	insert := `- op: add
  path: /spec/template/spec/containers/0
  value:
    name: sidecar
    image: busybox
`
	root, overlayDir := writeOverlay(t, `patchesJson6902:
  - path: sidecar.yaml
    target:
      version: v1
      kind: Deployment
      name: my-app
`, map[string]string{"sidecar.yaml": insert + strings.Repeat("# padding\n", limit/10)})
	require.Len(t, overlayContainersByName(t, renderOverlay(t, overlayDir)), 2)
	requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
}

func TestApplyKustomizeOverlay_RetainedContainerFixIsNotMoved(t *testing.T) {
	for _, tt := range []struct{ name, fields string }{
		{name: "same name"},
		{name: "a patch renames the resource", fields: renameApp},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, tt.fields, nil)
			_, errs := fixAppContainer(t, root, overlayDir)
			require.Empty(t, errs)

			appendSidecarPatch(t, overlayDir)
			want := overlayContainersByName(t, renderOverlay(t, overlayDir))
			require.Len(t, want, 2)

			requireRefused(t, overlayDir, func() (int, []error) {
				return fixOverlayPath(t, root, overlayDir, "spec.template.spec.automountServiceAccountToken")
			})
			assert.Equal(t, want, overlayContainersByName(t, renderOverlay(t, overlayDir)))
		})
	}
}

// Only the registered path is the remediation. Another patch file can have the
// same name.
func TestApplyKustomizeOverlay_LaterPatchWithTheNameOfTheRemediation(t *testing.T) {
	root, overlayDir := writeOverlay(t, "", nil)
	_, errs := fixAppContainer(t, root, overlayDir)
	require.Empty(t, errs)

	generated, err := os.ReadDir(filepath.Join(overlayDir, "patches"))
	require.NoError(t, err)
	require.Len(t, generated, 1)
	name := generated[0].Name()
	require.NoError(t, os.Mkdir(filepath.Join(overlayDir, "other"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "other", name),
		[]byte("- op: add\n  path: /spec/template/spec/containers/0\n  value:\n    name: sidecar\n    image: busybox\n"), 0600))
	appendPatch(t, overlayDir, "  - path: other/"+name+"\n    target:\n      kind: Deployment\n      name: my-app\n")

	requireProtected := func() {
		t.Helper()
		containers := overlayContainersByName(t, renderOverlay(t, overlayDir))
		require.Len(t, containers, 2)
		assert.Equal(t, true, containers["app"]["securityContext"].(map[string]interface{})["readOnlyRootFilesystem"])
		assert.NotContains(t, containers["sidecar"], "securityContext")
	}
	requireProtected()
	requireRefused(t, overlayDir, func() (int, []error) {
		return fixOverlayPath(t, root, overlayDir, "spec.template.spec.automountServiceAccountToken")
	})
	requireRefused(t, overlayDir, func() (int, []error) { return fixAppContainer(t, root, overlayDir) })
	requireProtected()
}

// Without container operations nothing in the remediation depends on the
// container order, so it can move behind a container patch.
func TestApplyKustomizeOverlay_RetainedPodFixCanMove(t *testing.T) {
	root, overlayDir := writeOverlay(t, "", nil)
	_, errs := fixOverlayPath(t, root, overlayDir, "spec.template.spec.hostUsers")
	require.Empty(t, errs)

	appendSidecarPatch(t, overlayDir)

	_, errs = fixOverlayPath(t, root, overlayDir, "spec.template.spec.automountServiceAccountToken")
	require.Empty(t, errs)
	assert.Len(t, overlayContainersByName(t, renderOverlay(t, overlayDir)), 2)
}

// Kubescape has a size limit for manifests that Kustomize does not have.
func TestLaterPatchFile_UnreadableCounts(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "labels.yaml"), []byte("- op: add\n  path: /metadata/labels/a\n  value: b\n"), 0600))
	for file, want := range map[string]bool{"missing.yaml": true, "labels.yaml": false} {
		entry := []interface{}{map[string]interface{}{"path": file, "target": map[string]interface{}{"kind": "Deployment"}}}
		assert.Equal(t, want, hasPrecedingContainerPatches(kustomizationMeta{Patches: entry}, "Deployment", "my-app", "", dir, nil), file)
		assert.Equal(t, want, hasSubsequentJson6902ContainerPatches(kustomizationMeta{PatchesJson6902: entry}, "Deployment", "my-app", dir, nil), file)
	}
}

func TestPrecedingPatchFile_StrategicMerge(t *testing.T) {
	inline := "kind: Deployment\nmetadata:\n  name: %s\nspec:\n  template:\n    spec:\n      containers: []\n"
	for entry, want := range map[string]bool{
		"missing.yaml":                true,
		fmt.Sprintf(inline, "my-app"): true,
		fmt.Sprintf(inline, "other"):  false,
	} {
		meta := kustomizationMeta{PatchesStrategicMerge: []interface{}{entry}}
		assert.Equal(t, want, hasPrecedingContainerPatches(meta, "Deployment", "my-app", "", t.TempDir(), nil), entry)
	}
}

func TestReplacementOverwrites_DefaultFieldPath(t *testing.T) {
	replacements := []interface{}{map[string]interface{}{"targets": []interface{}{
		map[string]interface{}{"select": map[string]interface{}{"kind": "Deployment"}},
	}}}
	assert.True(t, replacementOverwrites(replacements, &replacementTarget{kind: "Deployment", name: "my-app"}, "metadata.name"))
	assert.True(t, replacementOverwrites(replacements, &replacementTarget{kind: "Deployment", name: "my-app"}, "metadata"))
	assert.False(t, replacementOverwrites(replacements, &replacementTarget{kind: "Deployment", name: "my-app"}, "metadata.labels.app"))
}

func TestPatchTargetsResource_InvalidPatternCounts(t *testing.T) {
	assert.True(t, patchTargetsResource(map[string]interface{}{"kind": "Deployment", "name": "my-(app"}, "Deployment", "my-app"))
}

// A replacement that cannot be inspected must not count as absent. Kustomize
// has no size limit for the file, so it can read one that Kubescape cannot.
func TestLoadReplacements_UnreadableFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "empty.yaml"), nil, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "invalid.yaml"), []byte("a: [b"), 0600))
	load := func(file string) ([]interface{}, error) {
		return loadReplacements(kustomizationMeta{Replacements: []interface{}{map[string]interface{}{"path": file}}}, dir, nil)
	}

	for _, file := range []string{"missing.yaml", "invalid.yaml"} {
		_, err := load(file)
		assert.ErrorContains(t, err, file)
	}
	replacements, err := load("empty.yaml")
	require.NoError(t, err)
	assert.Empty(t, replacements)
}

// A scan of a Git repository can report the manifest a resource comes from. It
// does not have the containers that the overlay's own patches add.
func TestApplyKustomizeOverlay_KnownOriginWithoutThePatchedContainers(t *testing.T) {
	for _, tt := range []struct{ name, patch, containersKey, container, path string }{
		{
			name:          "a patch adds an init container",
			patch:         "    patch: |-\n      - op: add\n        path: /spec/template/spec/initContainers\n        value:\n          - name: init-auth\n            image: busybox\n",
			containersKey: "initContainers",
			container:     "init-auth",
			path:          "spec.template.spec.initContainers[0].securityContext.readOnlyRootFilesystem",
		},
		{
			name:          "a patch inserts a sidecar before the app",
			patch:         insertSidecarFirst,
			containersKey: "containers",
			container:     "app",
			path:          "spec.template.spec.containers[1].securityContext.readOnlyRootFilesystem",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, "patches:\n  - target:\n      kind: Deployment\n      name: my-app\n"+tt.patch, nil)
			for run := 1; run <= 2; run++ {
				_, errs := fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", tt.path)
				require.Empty(t, errs, "run %d", run)
			}
			for _, raw := range findContainersInObject(renderOverlay(t, overlayDir), tt.containersKey) {
				c := raw.(map[string]interface{})
				sc, _ := c["securityContext"].(map[string]interface{})
				assert.Equal(t, c["name"] == tt.container, sc["readOnlyRootFilesystem"] == true, "container %s", c["name"])
			}
		})
	}
}

// The app has the same index in the origin manifest and in the rendered
// resource, but another one when the remediation runs.
func TestApplyKustomizeOverlay_KnownOriginWithTemporaryContainerIsRefused(t *testing.T) {
	root, overlayDir := writeOverlay(t, "patches:\n  - target:\n      kind: Deployment\n      name: my-app\n"+insertSidecarFirst+`patchesJson6902:
  - target:
      group: apps
      version: v1
      kind: Deployment
      name: my-app
    patch: |-
      - op: remove
        path: /spec/template/spec/containers/0
`, nil)
	requireRefused(t, overlayDir, func() (int, []error) {
		return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
	})
}

const hardenApp = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-app
spec:
  template:
    spec:
      securityContext:
        fsGroup: 2000
      containers:
        - name: app
          securityContext:
            capabilities:
              drop: [ALL]
`

// writeHardenedOverlay writes a base without any security context, and
// harden.yaml next to both kustomization files.
func writeHardenedOverlay(t *testing.T, baseFields, overlayFields string) (root, overlayDir string) {
	t.Helper()
	root, overlayDir = writeOverlay(t, overlayFields, map[string]string{"harden.yaml": hardenApp})
	for name, content := range map[string]string{
		"deployment.yaml":    strings.Replace(overlayContainersBase, "          securityContext:\n            runAsUser: 1000\n", "", 1),
		"harden.yaml":        hardenApp,
		"kustomization.yaml": "resources:\n  - deployment.yaml\n" + baseFields,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(root, "base", name), []byte(content), 0600))
	}
	return root, overlayDir
}

// A patch sets a security context that the origin manifest does not have. The
// fix has to add its field to it and not replace it.
func TestApplyKustomizeOverlay_KnownOriginKeepsPatchedSecurityContext(t *testing.T) {
	for _, tt := range []struct{ name, baseFields, overlayFields string }{
		{name: "patch in the base", baseFields: "patches:\n  - path: harden.yaml\n"},
		{name: "patch in the overlay", overlayFields: "patches:\n  - path: harden.yaml\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeHardenedOverlay(t, tt.baseFields, tt.overlayFields)
			for _, path := range []string{"spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", "spec.template.spec.securityContext.runAsNonRoot"} {
				_, errs := fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", path)
				require.Empty(t, errs, path)
			}

			rendered := renderOverlay(t, overlayDir)
			assert.Equal(t, map[string]interface{}{
				"capabilities":           map[string]interface{}{"drop": []interface{}{"ALL"}},
				"readOnlyRootFilesystem": true,
			}, overlayContainersByName(t, rendered)["app"]["securityContext"])
			podSpec := rendered["spec"].(map[string]interface{})["template"].(map[string]interface{})["spec"].(map[string]interface{})
			assert.Equal(t, map[string]interface{}{"fsGroup": 2000, "runAsNonRoot": true}, podSpec["securityContext"])
		})
	}
}

// With a later patch on the same resource, the rendered object does not show
// if the security context is there when the remediation runs.
func TestApplyKustomizeOverlay_KnownOriginWithLaterPatchKeepsSecurityContext(t *testing.T) {
	for _, later := range []string{
		"patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/replicas, value: 3}\n",
		"transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchJson6902Transformer\n    metadata: {name: replicas}\n    target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    jsonOp: '[{\"op\": \"add\", \"path\": \"/spec/replicas\", \"value\": 3}]'\n",
	} {
		root, overlayDir := writeHardenedOverlay(t, "patches:\n  - path: harden.yaml\n", later)
		requireRefused(t, overlayDir, func() (int, []error) {
			return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
		})
	}
}

// The same for a patch that was added behind the remediation of an earlier fix.
func TestApplyKustomizeOverlay_KnownOriginWithPatchBehindRemediationKeepsSecurityContext(t *testing.T) {
	root, overlayDir := writeHardenedOverlay(t, "patches:\n  - path: harden.yaml\n", "")
	_, errs := fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.securityContext.runAsNonRoot")
	require.Empty(t, errs)
	appendPatch(t, overlayDir, "  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/replicas, value: 3}\n")

	requireRefused(t, overlayDir, func() (int, []error) {
		return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
	})
}

// The rendered object shows a parent field that Kustomize only creates after
// the patches, so an add operation inside it would not find it.
func TestApplyKustomizeOverlay_KnownOriginWithParentCreatedAfterPatches(t *testing.T) {
	const securityContext = "spec.template.spec.containers[0].securityContext"
	replace := func(field string) string {
		return "replacements:\n  - source: {kind: Deployment, name: my-app, fieldPath: metadata.name}\n    targets:\n      - select: {kind: Deployment, name: my-app}\n        fieldPaths: [\"" + field + "\"]\n        options: {create: true}\n"
	}
	limits := "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/containers/0/imagePullPolicy, value: Always}\n"
	for _, tt := range []struct {
		name, baseFields, overlayFields, path string
		refused                               bool
	}{
		{name: "replacement creates the parent", overlayFields: replace("spec.template.spec.containers.[name=app].securityContext.runAsUser"), path: securityContext + ".readOnlyRootFilesystem", refused: true},
		{name: "replacement creates an outer parent", overlayFields: replace("spec.template.spec.containers.[name=app].securityContext.runAsUser"), path: securityContext + ".seccompProfile.enabled", refused: true},
		{name: "replacement creates the parent behind a container patch", overlayFields: limits + replace("spec.template.spec.containers.[name=app].securityContext.runAsUser"), path: securityContext + ".readOnlyRootFilesystem", refused: true},
		{name: "replacement writes another field", baseFields: "patches:\n  - path: harden.yaml\n", overlayFields: replace("spec.minReadySeconds"), path: securityContext + ".readOnlyRootFilesystem"},
		{name: "annotations of the overlay", overlayFields: "commonAnnotations: {owner: team}\n", path: "spec.template.metadata.annotations.custom", refused: true},
		{name: "labels of the overlay", overlayFields: "commonLabels: {owner: team}\n", path: "metadata.labels.custom", refused: true},
		{name: "labels field of the overlay", overlayFields: "labels:\n  - pairs: {owner: team}\n", path: "metadata.labels.custom", refused: true},
		{name: "annotations and a fix of the container", baseFields: "patches:\n  - path: harden.yaml\n", overlayFields: "commonAnnotations: {owner: team}\n", path: securityContext + ".readOnlyRootFilesystem"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeHardenedOverlay(t, tt.baseFields, tt.overlayFields)
			fix := func() (int, []error) {
				return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", tt.path)
			}
			if tt.refused {
				requireRefused(t, overlayDir, fix)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			assert.Equal(t, map[string]interface{}{
				"capabilities":           map[string]interface{}{"drop": []interface{}{"ALL"}},
				"readOnlyRootFilesystem": true,
			}, overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]["securityContext"])
		})
	}
}

// A transformer runs after the remediation and can move the containers, so the
// rendered index may be the one of another container.
func TestApplyKustomizeOverlay_TransformerMayMoveContainers(t *testing.T) {
	for _, relativePath := range []string{"base/deployment.yaml", "overlays/prod"} {
		root, overlayDir := writeHardenedOverlay(t, "", "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/containers/0/imagePullPolicy, value: Always}\n"+
			"transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchJson6902Transformer\n    metadata: {name: sidecar}\n    target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    jsonOp: '[{\"op\": \"add\", \"path\": \"/spec/template/spec/containers/0\", \"value\": {\"name\": \"first\", \"image\": \"busybox\"}}]'\n")
		requireRefused(t, overlayDir, func() (int, []error) {
			return fixOverlayPathFrom(t, root, overlayDir, relativePath, "spec.template.spec.containers[1].securityContext.readOnlyRootFilesystem")
		})
	}
}

// When the origin manifest shows the containers as the remediation finds them,
// a transformer is no reason to refuse the fix.
func TestApplyKustomizeOverlay_KnownOriginWithTransformerIsFixed(t *testing.T) {
	root, overlayDir := writeHardenedOverlay(t, "", "transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchJson6902Transformer\n    metadata: {name: replicas}\n    target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    jsonOp: '[{\"op\": \"add\", \"path\": \"/spec/replicas\", \"value\": 3}]'\n")
	_, errs := fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
	require.Empty(t, errs)
	assert.Equal(t, map[string]interface{}{"readOnlyRootFilesystem": true}, overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]["securityContext"])
}

// The origin manifest does not have the injected container. The container it
// has at the same index says nothing about the parent of the fix.
func TestApplyKustomizeOverlay_InjectedContainerWithParentCreatedAfterPatches(t *testing.T) {
	inject := "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/containers/0, value: {name: sidecar, image: busybox}}\n"
	replace := func(field string) string {
		return "replacements:\n  - source: {kind: Deployment, name: my-app, fieldPath: metadata.name}\n    targets:\n      - select: {kind: Deployment, name: my-app}\n        fieldPaths: [\"" + field + "\"]\n        options: {create: true}\n"
	}
	fix := func(root, overlayDir string) (int, []error) {
		return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
	}

	root, overlayDir := writeOverlay(t, inject+replace("spec.template.spec.containers.[name=sidecar].securityContext.runAsUser"), nil)
	requireRefused(t, overlayDir, func() (int, []error) { return fix(root, overlayDir) })

	root, overlayDir = writeOverlay(t, inject+replace("spec.minReadySeconds"), nil)
	_, errs := fix(root, overlayDir)
	require.Empty(t, errs)
	assert.Equal(t, map[string]interface{}{"readOnlyRootFilesystem": true}, overlayContainersByName(t, renderOverlay(t, overlayDir))["sidecar"]["securityContext"])
}

// The first fix adds the security context, so a second one can rely on it. A
// patch in the base may still have set one, and that is refused as before.
func TestApplyKustomizeOverlay_KnownOriginWithEarlierFixAndTransformer(t *testing.T) {
	const transformer = "transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchJson6902Transformer\n    metadata: {name: replicas}\n    target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    jsonOp: '[{\"op\": \"add\", \"path\": \"/spec/replicas\", \"value\": 3}]'\n"
	fix := func(root, overlayDir, field string) (int, []error) {
		return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec."+field)
	}
	root, overlayDir := writeHardenedOverlay(t, "", transformer)
	for _, field := range []string{"runAsNonRoot", "readOnlyRootFilesystem"} {
		_, errs := fix(root, overlayDir, "containers[0].securityContext."+field)
		require.Empty(t, errs, field)
	}
	assert.Equal(t, map[string]interface{}{"runAsNonRoot": true, "readOnlyRootFilesystem": true}, overlayContainersByName(t, renderOverlay(t, overlayDir))["app"]["securityContext"])

	root, overlayDir = writeHardenedOverlay(t, "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/securityContext, value: {fsGroup: 2000}}\n", transformer)
	_, errs := fix(root, overlayDir, "containers[0].securityContext.runAsNonRoot")
	require.Empty(t, errs)
	requireRefused(t, overlayDir, func() (int, []error) { return fix(root, overlayDir, "securityContext.runAsNonRoot") })
}

// Kustomize writes these fields itself after the patches. A fix of one is lost, and an
// operation that needs the field to be there stops the build.
func TestApplyKustomizeOverlay_FieldWrittenByKustomizeAfterPatches(t *testing.T) {
	const patchedContainer = "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/containers/0/imagePullPolicy, value: Always}\n"
	const templateMetadataPatch = "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/metadata, value: {annotations: {a: b}}}\n"
	const laterPatch = "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: %s, value: %s}\n"
	const patchedContainerAnd = "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/containers/0/imagePullPolicy, value: Always}\n      - {op: add, path: %s, value: %s}\n"
	const laterTransformer = "transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchJson6902Transformer\n    metadata: {name: later}\n    target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    jsonOp: '[{\"op\": \"add\", \"path\": \"/spec/replicas\", \"value\": 3}]'\n"
	for _, tt := range []struct {
		name, overlayFields, path string
		refused                   bool
	}{
		{name: "replicas", overlayFields: "replicas: [{name: my-app, count: 2}]\n", path: "spec.replicas", refused: true},
		{name: "replicas before a prefix", overlayFields: "namePrefix: x-\nreplicas: [{name: my-app, count: 2}]\n", path: "spec.replicas", refused: true},
		{name: "replicas, another field", overlayFields: "replicas: [{name: my-app, count: 2}]\n", path: "spec.paused"},
		{name: "commonLabels create the selector", overlayFields: "commonLabels: {owner: team}\n", path: "spec.selector.matchLabels.custom", refused: true},
		{name: "commonLabels create the parent of matchLabels", overlayFields: "commonLabels: {owner: team}\n", path: "spec.selector.custom", refused: true},
		{name: "labels with includeSelectors", overlayFields: "labels:\n  - {pairs: {owner: team}, includeSelectors: true}\n", path: "spec.selector.matchLabels.custom", refused: true},
		{name: "labels with includeTemplates", overlayFields: "labels:\n  - {pairs: {owner: team}, includeTemplates: true}\n", path: "spec.template.metadata.labels.custom", refused: true},
		{name: "labels without selectors", overlayFields: "labels:\n  - pairs: {owner: team}\n", path: "spec.selector.matchLabels.custom"},
		{name: "labels without templates", overlayFields: "labels:\n  - pairs: {owner: team}\n", path: "spec.template.metadata.labels.owner"},
		{name: "labels next to template metadata of a patch", overlayFields: templateMetadataPatch + "labels:\n  - pairs: {owner: team}\n", path: "spec.template.metadata.annotations.custom"},
		{name: "labels in a custom field", overlayFields: "labels:\n  - pairs: {owner: team}\n    fields: [{path: spec/custom, create: true}]\n", path: "spec.custom.other", refused: true},
		{name: "label of the overlay", overlayFields: "commonLabels: {owner: team}\n", path: "metadata.labels.owner", refused: true},
		{name: "annotation of the overlay", overlayFields: "commonAnnotations: {owner: team}\n", path: "metadata.annotations.owner", refused: true},
		{name: "labels and an annotation fix", overlayFields: "commonLabels: {owner: team}\n", path: "metadata.annotations.custom"},
		{name: "namespace", overlayFields: "namespace: prod\n", path: "metadata.namespace", refused: true},
		{name: "label of buildMetadata", overlayFields: "buildMetadata: [managedByLabel]\n", path: "metadata.labels.custom", refused: true},
		{name: "annotation of buildMetadata", overlayFields: "buildMetadata: [originAnnotations]\n", path: "metadata.annotations.custom", refused: true},
		{name: "field of a later patch behind a container patch", overlayFields: patchedContainer + fmt.Sprintf(laterPatch, "/spec/replicas", "3"), path: "spec.replicas", refused: true},
		{name: "parent from a later patch behind a container patch", overlayFields: patchedContainer + fmt.Sprintf(laterPatch, "/spec/strategy", "{type: Recreate}"), path: "spec.strategy.custom", refused: true},
		{name: "another field of a later patch behind a container patch", overlayFields: patchedContainer + fmt.Sprintf(laterPatch, "/spec/replicas", "3"), path: "spec.paused"},
		{name: "inner parent from a later patch", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/strategy", "{type: RollingUpdate}") + fmt.Sprintf(laterPatch, "/spec/strategy/rollingUpdate", "{maxUnavailable: 1}"), path: "spec.strategy.rollingUpdate.maxSurge", refused: true},
		{name: "inner parent from an earlier patch", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/strategy", "{rollingUpdate: {maxUnavailable: 1}}") + fmt.Sprintf(laterPatch, "/spec/strategy/type", "RollingUpdate"), path: "spec.strategy.rollingUpdate.maxSurge"},
		{name: "field of a later patch below a parent from an earlier one", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/strategy", "{rollingUpdate: {maxUnavailable: 1}}") + fmt.Sprintf(laterPatch, "/spec/strategy/rollingUpdate/maxSurge", "2"), path: "spec.strategy.rollingUpdate.maxSurge", refused: true},
		{name: "list element of a later patch", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {}}]") + fmt.Sprintf(laterPatch, "/spec/template/spec/volumes/-", "{name: b, emptyDir: {sizeLimit: 1Gi}}"), path: "spec.template.spec.volumes[1].emptyDir.medium", refused: true},
		{name: "list element of an earlier patch", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}]") + fmt.Sprintf(laterPatch, "/spec/replicas", "3"), path: "spec.template.spec.volumes[0].emptyDir.medium"},
		{name: "element in front of one that a later patch appends", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/volumes/-, value: {name: b, emptyDir: {sizeLimit: 1Gi}}}\n", path: "spec.template.spec.volumes[0].emptyDir.sizeLimit"},
		{name: "element in front of one that a later patch inserts", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/volumes/1, value: {name: b, emptyDir: {sizeLimit: 1Gi}}}\n", path: "spec.template.spec.volumes[0].emptyDir.sizeLimit"},
		{name: "element behind one that a later patch inserts", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/volumes/0, value: {name: b, emptyDir: {sizeLimit: 1Gi}}}\n", path: "spec.template.spec.volumes[1].emptyDir.sizeLimit", refused: true},
		{name: "element in front of one that a later patch removes", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}, {name: b, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: remove, path: /spec/template/spec/volumes/1}\n", path: "spec.template.spec.volumes[0].emptyDir.sizeLimit"},
		{name: "element behind one that a later patch removes", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}, {name: b, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: remove, path: /spec/template/spec/volumes/0}\n", path: "spec.template.spec.volumes[0].emptyDir.sizeLimit", refused: true},
		{name: "element behind one that a later patch replaces", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}, {name: b, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: replace, path: /spec/template/spec/volumes/0, value: {name: b, emptyDir: {sizeLimit: 1Gi}}}\n", path: "spec.template.spec.volumes[1].emptyDir.sizeLimit"},
		{name: "elements that a later patch swaps", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}, {name: b, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: move, from: /spec/template/spec/volumes/0, path: /spec/template/spec/volumes/1}\n", path: "spec.template.spec.volumes[0].emptyDir.sizeLimit", refused: true},
		{name: "all elements from a later patch", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: add, path: /spec/template/spec/volumes/-, value: {name: b, emptyDir: {sizeLimit: 1Gi}}}\n      - {op: add, path: /spec/template/spec/volumes/1, value: {name: a, emptyDir: {sizeLimit: 1Gi}}}\n", path: "spec.template.spec.volumes[0].emptyDir.sizeLimit", refused: true},
		{name: "element that a later patch copies", overlayFields: fmt.Sprintf(patchedContainerAnd, "/spec/template/spec/volumes", "[{name: a, emptyDir: {sizeLimit: 1Gi}}]") + "patchesJson6902:\n  - target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    patch: |-\n      - {op: copy, from: /spec/template/spec/volumes/0, path: /spec/template/spec/volumes/-}\n", path: "spec.template.spec.volumes[1].emptyDir.sizeLimit", refused: true},
		{name: "labels with includeVolumeClaimTemplates", overlayFields: "labels:\n  - {pairs: {owner: team}, includeVolumeClaimTemplates: true}\n", path: "spec.template.metadata.labels.owner"},
		{name: "field of a transformer behind a container patch", overlayFields: patchedContainer + laterTransformer, path: "spec.replicas", refused: true},
		{name: "another field of a transformer behind a container patch", overlayFields: patchedContainer + laterTransformer, path: "spec.paused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeHardenedOverlay(t, "", tt.overlayFields)
			fix := func() (int, []error) {
				return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", tt.path)
			}
			if tt.refused {
				requireRefused(t, overlayDir, fix)
				renderOverlay(t, overlayDir)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			var value interface{} = renderOverlay(t, overlayDir)
			parts, err := parseYAMLPath(tt.path)
			require.NoError(t, err)
			for _, part := range parts {
				value = childAt(value, part)
			}
			assert.Equal(t, "true", fmt.Sprint(value)) // an annotation is text
		})
	}
}

// Kustomize applies replicas to every resource that has the name, or had it before a rename.
func TestApplyKustomizeOverlay_ReplicasOfAnotherName(t *testing.T) {
	const rename = "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n      - {op: replace, path: /metadata/name, value: renamed}\n"
	const replicas = "replicas: [{name: %s, count: 7}]\n"
	remembered := func(domain string) string { // an earlier name that the manifest brings itself
		var annotations string
		for key, value := range map[string]string{"Names": "app", "Kinds": "Deployment", "Namespaces": "default"} {
			annotations += "    ? \"" + domain + "/previous" + key + "\"\n    : " + value + "\n"
		}
		return "  annotations:\n" + annotations
	}
	for _, tt := range []struct {
		name, baseFields, overlayFields, entry string
		annotations                            string // of the manifest
		written                                bool   // by Kustomize, after the patches
		refused                                bool
	}{
		{name: "the name", entry: "my-app", written: true, refused: true},
		{name: "a part of the name", entry: "app"},
		{name: "the start of the name", entry: "my"},
		{name: "the start of the name, with a dot in the suffix", overlayFields: "nameSuffix: .p\n", entry: "my-a"},
		{name: "the name before a prefix", overlayFields: "namePrefix: x-\n", entry: "my-app", written: true, refused: true},
		{name: "the name with a prefix", overlayFields: "namePrefix: x-\n", entry: "x-my-app", written: true, refused: true},
		{name: "a part of the name before a prefix", overlayFields: "namePrefix: x-\n", entry: "app"},
		{name: "the name before a suffix", overlayFields: "nameSuffix: -v1\n", entry: "my-app", written: true, refused: true},
		{name: "a part of the name before a suffix", overlayFields: "nameSuffix: -v1\n", entry: "app"},
		{name: "the name before a prefix that YAML reads as a date", overlayFields: "namePrefix: 2026-12-31\n", entry: "my-app", written: true, refused: true},
		{name: "the name before a suffix that YAML reads as a date", overlayFields: "nameSuffix: 2026-12-31\n", entry: "my-app", written: true, refused: true},
		{name: "the name before both prefixes", baseFields: "namePrefix: a-\n", overlayFields: "namePrefix: b-\n", entry: "my-app", written: true, refused: true},
		{name: "the name between two prefixes", baseFields: "namePrefix: a-\n", overlayFields: "namePrefix: b-\n", entry: "a-my-app", written: true, refused: true},
		{name: "the name between a suffix and a prefix", baseFields: "nameSuffix: -v1\n", overlayFields: "namePrefix: b-\n", entry: "my-app-v1", written: true, refused: true},
		{name: "a part of the name before both prefixes", baseFields: "namePrefix: a-\n", overlayFields: "namePrefix: b-\n", entry: "app"},
		{name: "the name before a patch", overlayFields: rename, entry: "my-app", written: true, refused: true},
		{name: "the name before a patch of the base", baseFields: rename, entry: "my-app", written: true, refused: true},
		{name: "the name before, says the manifest", annotations: remembered("internal.config.kubernetes.io"), entry: "app", written: true, refused: true},
		{name: "the name before, with an escaped letter", annotations: remembered(`internal.config.kubernetes.\u0069o`), entry: "app", written: true, refused: true},
		{name: "the name before, with a short escape", annotations: remembered(`internal.config.kubernetes.\x69o`), entry: "app", written: true, refused: true},
		{name: "the name before, with a long escape", annotations: remembered(`internal.config.kubernetes.\U00000069o`), entry: "app", written: true, refused: true},
		{name: "the name before, over two lines", annotations: remembered("internal.config.\\\n      kubernetes.io"), entry: "app", written: true, refused: true},
		{name: "a part of the name, with other escapes", annotations: "  annotations: {note: \"caf\\u00e9 \\x41\"}\n", entry: "app"},
		{name: "a part of the name, with a field that is not read", overlayFields: "buildMetadata: [managedByLabel]\n", entry: "app", refused: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			other := "app" // Kustomize needs a resource for every entry
			if !tt.written {
				other = tt.entry
			}
			root, overlayDir := writeHardenedOverlay(t, "  - app.yaml\n"+tt.baseFields, tt.overlayFields+fmt.Sprintf(replicas, tt.entry))
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "app.yaml"),
				[]byte(strings.Replace(overlayContainersBase, "name: my-app", "name: "+other, 1)), 0600))
			manifest := filepath.Join(root, "base", "deployment.yaml")
			content, err := os.ReadFile(manifest)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(manifest, []byte(strings.Replace(string(content), "metadata:\n", "metadata:\n"+tt.annotations, 1)), 0600)) // #nosec G703 -- the path is in the temporary folder of the test
			require.Equal(t, tt.written, valueAt(renderOverlay(t, overlayDir), "spec.replicas") != nil)

			fix := func() (int, []error) {
				return fixOverlayValueFrom(t, root, overlayDir, "base/deployment.yaml", "spec.replicas", "3")
			}
			if tt.refused {
				requireRefused(t, overlayDir, fix)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			assert.Equal(t, "3", fmt.Sprint(valueAt(renderOverlay(t, overlayDir), "spec.replicas")))
		})
	}
}

// A fix that renames the resource runs before the replicas, which then apply to the new name.
func TestApplyKustomizeOverlay_ReplicasOfTheNameInTheFix(t *testing.T) {
	root, overlayDir := writeHardenedOverlay(t, "  - app.yaml\n", "replicas: [{name: app, count: 7}]\n")
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "app.yaml"), // Kustomize needs a resource for every entry
		[]byte(strings.NewReplacer("name: my-app", "name: app", "kind: Deployment", "kind: StatefulSet").Replace(overlayContainersBase)), 0600))
	require.Nil(t, valueAt(renderOverlay(t, overlayDir), "spec.replicas"))

	requireRefused(t, overlayDir, func() (int, []error) {
		return fixOverlayValuesFrom(t, root, overlayDir, "base/deployment.yaml", map[string]string{"metadata.name": "app", "spec.replicas": "3"})
	})
}

// The fields of the overlay do not matter for a fix next to them if the base has the parent.
func TestApplyKustomizeOverlay_ImagesOfTheOverlay(t *testing.T) {
	const inject = "patches:\n  - target: {kind: Deployment, name: my-app}\n    patch: |-\n" +
		"      - {op: add, path: /spec/template/spec/initContainers, value: [{name: init-auth, image: busybox}]}\n" +
		"      - {op: add, path: /spec/template/spec/volumes, value: [{name: a, image: {reference: busybox}}]}\n" +
		"      - {op: add, path: /spec/custom, value: {image: busybox}}\n"
	const initImage, digest = "spec.template.spec.initContainers[0].image", "sha256:0123456789012345678901234567890123456789012345678901234567890123"
	for _, tt := range []struct {
		name, images, path, value string
		refused                   bool
	}{
		{name: "another tag", images: `{name: busybox, newTag: "1.36"}`, path: initImage, value: "busybox:1.37", refused: true},
		{name: "the same tag", images: `{name: busybox, newTag: "1.37"}`, path: initImage, value: "busybox:1.37"},
		{name: "digest", images: "{name: busybox, digest: '" + digest + "'}", path: initImage, value: "busybox:1.37", refused: true},
		{name: "the same digest", images: "{name: busybox, digest: '" + digest + "'}", path: initImage, value: "busybox@" + digest},
		{name: "another name", images: "{name: busybox, newName: mirror/busybox}", path: initImage, value: "busybox:1.37", refused: true},
		{name: "the new name", images: "{name: busybox, newName: mirror/busybox}", path: initImage, value: "mirror/busybox:1.37"},
		{name: "another image", images: `{name: nginx, newTag: "1.29"}`, path: initImage, value: "busybox:1.37"},
		{name: "second entry", images: `{name: nginx, newTag: "1.29"}, {name: busybox, newTag: "1.36"}`, path: initImage, value: "busybox:1.37", refused: true},
		{name: "container of the origin", images: `{name: nginx, newTag: "1.29"}`, path: "spec.template.spec.containers[0].image", value: "nginx:1.30", refused: true},
		{name: "image volume", images: `{name: busybox, newTag: "1.36"}`, path: "spec.template.spec.volumes[0].image.reference", value: "busybox:1.37", refused: true},
		{name: "image that Kustomize leaves alone", images: `{name: busybox, newTag: "1.36"}`, path: "spec.custom.image", value: "busybox:1.37"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, overlayDir := writeOverlay(t, inject+"images: ["+tt.images+"]\n", nil)
			fix := func() (int, []error) {
				return fixOverlayValueFrom(t, root, overlayDir, "base/deployment.yaml", tt.path, tt.value)
			}
			if tt.refused {
				requireRefused(t, overlayDir, fix)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			assert.Equal(t, tt.value, valueAt(renderOverlay(t, overlayDir), tt.path))
		})
	}
}

func TestApplyKustomizeOverlay_FieldNextToLabelsOfTheOverlay(t *testing.T) {
	for path, refused := range map[string]bool{
		"metadata.labels.custom": false, "metadata.labels.owner": true,
		"spec.selector.matchLabels.custom": false, "spec.selector.matchLabels.owner": true,
		"spec.template.metadata.labels.custom": false, "spec.template.metadata.labels.owner": true,
		"spec.replicas": false,
	} {
		t.Run(path, func(t *testing.T) {
			root, overlayDir := writeHardenedOverlay(t, "", "")
			require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"),
				[]byte("resources: [../../base, other.yaml]\ncommonLabels: {owner: team}\nreplicas: [{name: other, count: 2}]\n"), 0600))
			require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "other.yaml"),
				[]byte(strings.Replace(overlayContainersBase, "name: my-app", "name: other", 1)), 0600))
			base := strings.Replace(overlayContainersBase, "  name: my-app\nspec:\n  template:\n",
				"  name: my-app\n  labels: {app: shop}\nspec:\n  selector: {matchLabels: {app: shop}}\n  template:\n    metadata: {labels: {app: shop}}\n", 1)
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))

			fix := func() (int, []error) { return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", path) }
			if refused {
				requireRefused(t, overlayDir, fix)
				return
			}
			_, errs := fix()
			require.Empty(t, errs)
			renderOverlay(t, overlayDir)
		})
	}
}

// A second fix must not drop what an earlier remediation wrote into the parent.
func TestApplyKustomizeOverlay_ContentOfEarlierParentIsKept(t *testing.T) {
	const add = "- {op: add, path: /spec/template/spec/containers/0/securityContext%s, value: %s}\n"
	for name, tt := range map[string]struct{ patch, field string }{
		"list": {fmt.Sprintf(add, "", "{}") + fmt.Sprintf(add, "/capabilities", "{}") + fmt.Sprintf(add, "/capabilities/drop", "[ALL, NET_RAW]"), "capabilities.drop[0]"},
		"map":  {fmt.Sprintf(add, "", "{privileged: false}"), "readOnlyRootFilesystem"},
	} {
		t.Run(name, func(t *testing.T) {
			root, overlayDir := writeHardenedOverlay(t, "", "transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchJson6902Transformer\n    metadata: {name: replicas}\n    target: {group: apps, version: v1, kind: Deployment, name: my-app}\n    jsonOp: '[{\"op\": \"add\", \"path\": \"/spec/replicas\", \"value\": 3}]'\n")
			fix := func(field string) (int, []error) {
				return fixOverlayPathFrom(t, root, overlayDir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext."+field)
			}
			_, errs := fix("runAsNonRoot")
			require.Empty(t, errs)
			generated, err := filepath.Glob(filepath.Join(overlayDir, "patches", "*"))
			require.NoError(t, err)
			require.Len(t, generated, 1)
			require.NoError(t, os.WriteFile(generated[0], []byte(tt.patch), 0600))

			requireRefused(t, overlayDir, func() (int, []error) { return fix(tt.field) })
		})
	}
}

func TestApplyKustomizeOverlay_LaterRemoval(t *testing.T) {
	const insert = `- op: add
  path: /spec/template/spec/containers/0
  value: {name: sidecar, image: busybox, securityContext: {runAsUser: 123}}
`
	const contextPath = "/spec/template/spec/containers/0/securityContext"
	const fixPath = "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem"
	for _, tc := range []struct {
		name, patch                          string
		file, other, refuse, shifted, prefix bool
	}{
		{name: "remove after restoring index", patch: insert + "- op: remove\n  path: /spec/template/spec/containers/0\n- op: remove\n  path: " + contextPath, refuse: true},
		{name: "remove sidecar context", patch: insert + "- op: remove\n  path: " + contextPath, shifted: true},
		{name: "remove shifted app context", patch: insert + "- op: remove\n  path: /spec/template/spec/containers/1/securityContext", shifted: true, refuse: true},
		{name: "rendered selector", patch: "- op: remove\n  path: " + contextPath, prefix: true, refuse: true},
		{name: "unused from", patch: "- op: remove\n  path: " + contextPath + "/runAsUser\n  from: {}"},
		{name: "replace parent", patch: "- op: replace\n  path: " + contextPath + "\n  value: {runAsUser: 123}", refuse: true},
		{name: "add parent", patch: "- op: add\n  path: " + contextPath + "\n  value: {runAsUser: 123}", refuse: true},
		{name: "parent", patch: "- op: remove\n  path: " + contextPath, refuse: true},
		{name: "move parent", patch: "- op: move\n  from: " + contextPath + "\n  path: /spec/template/spec/containers/0/previous", refuse: true},
		{name: "exact field in file", patch: "- op: remove\n  path: " + contextPath + "/readOnlyRootFilesystem", file: true, refuse: true},
		{name: "other target", patch: "- op: remove\n  path: " + contextPath, other: true},
		{name: "unrelated sibling", patch: "- op: remove\n  path: " + contextPath + "/runAsUser"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := `patchesJson6902:
- target:
    group: apps
    version: v1
    kind: Deployment
    name: my-app
`
			if tc.prefix {
				fields = "namePrefix: dev-\nnamespace: prod\n" + strings.Replace(fields, "name: my-app", "name: dev-my-app\n    namespace: prod", 1)
			}
			if tc.other {
				fields = strings.Replace(fields, "name: my-app", "name: my-app-other", 1)
			}
			files := map[string]string{}
			if tc.file {
				fields += "  path: later.yaml\n"
				files["later.yaml"] = tc.patch
			} else {
				fields += "  patch: |-\n    " + strings.ReplaceAll(tc.patch, "\n", "\n    ") + "\n"
			}
			root, dir := writeOverlay(t, fields, files)
			// The base patch supplies the field before the overlay removes it.
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "kustomization.yaml"), []byte(`resources: [deployment.yaml]
patches:
- target: {kind: Deployment, name: my-app}
  patch: |-
    - op: add
      path: /spec/template/spec/containers/0/securityContext/readOnlyRootFilesystem
      value: false
`), 0600))
			apply := func() (int, []error) {
				path := fixPath
				if tc.shifted {
					path = strings.Replace(path, "[0]", "[1]", 1)
				}
				count, errs := fixOverlayPathFrom(t, root, dir, "base/deployment.yaml", path)
				app := overlayContainersByName(t, renderOverlay(t, dir))["app"]
				ctx, _ := app["securityContext"].(map[string]interface{})
				t.Logf("applied=%d errors=%d rendered readOnlyRootFilesystem=%v", count, len(errs), ctx["readOnlyRootFilesystem"])
				if tc.refuse {
					require.Zero(t, count)
				} else {
					require.Equal(t, true, ctx["readOnlyRootFilesystem"])
				}
				return count, errs
			}
			if tc.refuse {
				requireRefused(t, dir, apply)
				require.NoDirExists(t, filepath.Join(dir, "patches"))
				return
			}
			count, errs := apply()
			require.Empty(t, errs)
			require.Equal(t, 1, count)
		})
	}
}

func TestLaterOverlaySelectors(t *testing.T) {
	const target = "group: apps, version: v1, kind: Deployment, name: my-app"
	const remove = `  patch: |-
    - op: remove
      path: /spec/template/spec/containers/0/securityContext
`
	const insert = `  patch: |-
    - op: add
      path: /spec/template/spec/containers/0
      value: {name: sidecar, image: busybox}
`
	for _, tc := range []struct {
		name, selector        string
		skippedInsert, refuse bool
	}{
		{"overlay source", "labelSelector: tier=db", false, false},
		{"label misses", "labelSelector: tier=db", false, false},
		{"annotation misses", "annotationSelector: owner=db", false, false},
		{"both match", "labelSelector: tier=web, annotationSelector: owner=web", false, true},
		{"skipped insertion", "labelSelector: tier=db", true, true},
		{"skipped annotation insertion", "annotationSelector: owner=db", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := "patchesJson6902:\n- target: {" + target + ", " + tc.selector + "}\n"
			if tc.skippedInsert {
				fields += insert + "- target: {" + target + "}\n"
			}
			root, dir := writeOverlay(t, fields+remove, nil)
			base := strings.Replace(overlayContainersBase, "  name: my-app", "  name: my-app\n  labels: {tier: web}\n  annotations: {owner: web}", 1)
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			apply := func() (int, []error) {
				source := "base/deployment.yaml"
				if tc.name == "overlay source" {
					source = "overlays/prod"
				}
				count, errs := fixOverlayPathFrom(t, root, dir, source, "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
				app := overlayContainersByName(t, renderOverlay(t, dir))["app"]
				ctx, _ := app["securityContext"].(map[string]interface{})
				t.Logf("applied=%d errors=%d rendered readOnlyRootFilesystem=%v", count, len(errs), ctx["readOnlyRootFilesystem"])
				if tc.refuse {
					require.Zero(t, count)
				} else {
					require.Equal(t, true, ctx["readOnlyRootFilesystem"])
				}
				return count, errs
			}
			if tc.refuse {
				requireRefused(t, dir, apply)
				return
			}
			count, errs := apply()
			require.Empty(t, errs)
			require.Equal(t, 1, count)
		})
	}
}

func TestLaterOverlayOriginalName(t *testing.T) {
	root, dir := writeOverlay(t, `namePrefix: outer-
patchesJson6902:
- target: {group: apps, version: v1, kind: Deployment, name: my-app}
  patch: |-
    - op: remove
      path: /spec/template/spec/securityContext
`, nil)
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "kustomization.yaml"), []byte("namePrefix: base-\nresources: [deployment.yaml]\n"), 0600))
	base := strings.Replace(overlayContainersBase, "      containers:", "      securityContext: {runAsNonRoot: false}\n      containers:", 1)
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
	requireRefused(t, dir, func() (int, []error) {
		return fixOverlayPathFrom(t, root, dir, "base/deployment.yaml", "spec.template.spec.securityContext.runAsNonRoot")
	})
}

func TestLaterOverlayList(t *testing.T) {
	for _, field := range []string{"drop", "add"} {
		t.Run(field, func(t *testing.T) {
			root, dir := writeOverlay(t, `patchesJson6902:
- target: {group: apps, version: v1, kind: Deployment, name: my-app}
  patch: |-
    - op: remove
      path: /spec/template/spec/containers/0/securityContext/capabilities/`+field+"/0\n", nil)
			base := strings.Replace(overlayContainersBase, "runAsUser: 1000", "capabilities: {drop: [NET_RAW], add: [SYS_TIME]}", 1)
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			apply := func() (int, []error) {
				return fixOverlayValueFrom(t, root, dir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.capabilities.drop", `["ALL"]`)
			}
			if field == "drop" {
				requireRefused(t, dir, apply)
				return
			}
			count, errs := apply()
			require.Empty(t, errs)
			require.Equal(t, 1, count)
			require.Equal(t, []interface{}{"ALL"}, valueAt(renderOverlay(t, dir), "spec.template.spec.containers[0].securityContext.capabilities.drop"))
		})
	}
}

func TestLaterOverlaySelectorWrites(t *testing.T) {
	for _, tc := range []struct {
		selector, field string
		refuse          bool
	}{
		{"labelSelector: tier=web", "annotations", false},
		{"annotationSelector: owner=web", "labels", false},
		{"labelSelector: tier=web", "labels", true},
		{"annotationSelector: owner=web", "annotations", true},
	} {
		t.Run(tc.selector+"/"+tc.field, func(t *testing.T) {
			root, dir := writeOverlay(t, fmt.Sprintf(`patchesJson6902:
- target: {group: apps, version: v1, kind: Deployment, name: my-app, %s}
  patch: |-
    - op: add
      path: /metadata/%s
      value: {patched: "yes"}
`, tc.selector, tc.field), nil)
			base := strings.Replace(overlayContainersBase, "  name: my-app", "  name: my-app\n  labels: {tier: web}\n  annotations: {owner: web}", 1)
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			apply := func() (int, []error) {
				return fixOverlayPathFrom(t, root, dir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
			}
			if tc.refuse {
				requireRefused(t, dir, apply)
				return
			}
			count, errs := apply()
			require.Empty(t, errs)
			require.Equal(t, 1, count)
			rendered := renderOverlay(t, dir)
			metadata := rendered["metadata"].(map[string]interface{})
			require.Equal(t, "yes", metadata[tc.field].(map[string]interface{})["patched"])
			app := overlayContainersByName(t, rendered)["app"]
			ctx, _ := app["securityContext"].(map[string]interface{})
			require.Equal(t, true, ctx["readOnlyRootFilesystem"])
		})
	}
}

func TestLaterOverlayWildcardWithUnrelatedPatch(t *testing.T) {
	root, dir := writeOverlay(t, `patchesJson6902:
- target: {group: apps, version: v1, kind: Deployment, name: other}
  patch: |-
    - op: remove
      path: /spec/template/spec/containers/0/securityContext
`, nil)
	base := overlayContainersBase + "        - name: sidecar\n          image: busybox\n"
	require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))

	count, errs := fixOverlayPathFrom(t, root, dir, "base/deployment.yaml", "spec.template.spec.containers[*].securityContext.readOnlyRootFilesystem")
	require.Empty(t, errs)
	require.Positive(t, count)
	containers := overlayContainersByName(t, renderOverlay(t, dir))
	for _, name := range []string{"app", "sidecar"} {
		ctx, _ := containers[name]["securityContext"].(map[string]interface{})
		require.Equal(t, true, ctx["readOnlyRootFilesystem"], name)
	}
}

func TestLaterOverlaySkippedMetadataWrite(t *testing.T) {
	for _, tc := range []struct {
		first, second, field string
	}{
		{"annotationSelector: owner=web", "labelSelector: tier=db", "annotations"},
		{"labelSelector: tier=web", "annotationSelector: owner=db", "labels"},
		{"annotationSelector: owner=web", "labelSelector: tier=db, annotationSelector: owner=web", "annotations"},
	} {
		t.Run(tc.second, func(t *testing.T) {
			root, dir := writeOverlay(t, fmt.Sprintf(`patchesJson6902:
- target: {kind: Deployment, name: my-app, %s}
  patch: |-
    - op: remove
      path: /spec/template/spec/containers/0/securityContext/runAsUser
- target: {kind: Deployment, name: my-app, %s}
  patch: |-
    - op: add
      path: /metadata/%s/patched
      value: "yes"
`, tc.first, tc.second, tc.field), nil)
			base := strings.Replace(overlayContainersBase, "  name: my-app", "  name: my-app\n  labels: {tier: web}\n  annotations: {owner: web}", 1)
			require.NoError(t, os.WriteFile(filepath.Join(root, "base", "deployment.yaml"), []byte(base), 0600))
			count, errs := fixOverlayPathFrom(t, root, dir, "base/deployment.yaml", "spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem")
			require.Empty(t, errs)
			require.Equal(t, 1, count)
			rendered := renderOverlay(t, dir)
			metadata := rendered["metadata"].(map[string]interface{})
			require.NotContains(t, metadata[tc.field], "patched")
			app := overlayContainersByName(t, rendered)["app"]
			ctx, _ := app["securityContext"].(map[string]interface{})
			require.NotContains(t, ctx, "runAsUser")
			require.Equal(t, true, ctx["readOnlyRootFilesystem"])
		})
	}
}
