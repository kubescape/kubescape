package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

func newMockKustomizeWorkload(kind, name string) workloadinterface.IMetadata {
	return localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
			"labels": map[string]any{
				"app": "demo",
			},
			"annotations": map[string]any{
				"tier": "backend",
			},
		},
		"spec": map[string]any{
			"replicas": 3,
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  "sidecar",
							"image": "log-agent:1",
						},
						map[string]any{
							"name":  "nginx",
							"image": "nginx:1.27",
						},
					},
				},
			},
		},
	})
}

func TestCleanFindingPath(t *testing.T) {
	assert.Equal(t, "", CleanFindingPath("@ base/deployment.yaml"))
	assert.Equal(t, "spec.replicas", CleanFindingPath("spec.replicas (current: 3)"))
	assert.Equal(t, "spec.containers[0].securityContext.privileged", CleanFindingPath("spec.containers[0].securityContext.privileged=false"))
	assert.Equal(t, "spec.containers[0].image", CleanFindingPath("spec.containers[0].image (app) (current: nginx:1.27)"))
	assert.Equal(t, "spec.containers[0].securityContext.privileged", CleanFindingPath("spec.containers[0].securityContext.privileged (line 42)"))
	assert.Equal(t, "spec['a=b']", CleanFindingPath("spec['a=b']"))
	assert.Equal(t, "spec['a=b']", CleanFindingPath("spec['a=b']=VALUE"))
	assert.Equal(t, "spec.replicas", CleanFindingPath(".spec.replicas"))
	assert.Equal(t, "", CleanFindingPath("..spec.replicas"))
}

func TestTraceKustomizePatch_StrategicMergeFile(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patches:
- path: patch.yaml
  target:
    kind: Deployment
    name: demo
`), 0o600))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 3
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	// Matching path
	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "overlay/patch.yaml", patchFile)

	// Unrelated path
	unrelatedPatch := TraceKustomizePatch(wl, []string{"spec.template.spec.containers[0].securityContext.privileged=false"}, source)
	assert.Equal(t, "", unrelatedPatch)
}

func TestTraceKustomizePatch_Json6902File(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patchesJson6902:
- target:
    kind: Deployment
    name: demo
  path: patch.json
`), 0o600))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch.json"), []byte(`[
  {"op": "replace", "path": "/spec/replicas", "value": 3}
]`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "overlay/patch.json", patchFile)
}

func TestTraceKustomizePatch_InlinePatch(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patches:
- patch: |-
    - op: replace
      path: /spec/replicas
      value: 3
  target:
    kind: Deployment
    name: demo
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "overlay/kustomization.yaml", patchFile)
}

func TestTraceKustomizePatch_NonKustomizeSource(t *testing.T) {
	source := reporthandling.Source{
		Path:         "repo",
		RelativePath: "deploy.yaml",
		FileType:     reporthandling.SourceTypeYaml,
	}
	wl := newMockKustomizeWorkload("Deployment", "demo")
	assert.Equal(t, "", TraceKustomizePatch(wl, []string{"spec.replicas"}, source))
}

func TestTraceKustomizePatch_EffectiveLastWriterWins(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	// patch1 sets replicas, but patch2 later overrides it
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patches:
- path: patch1.yaml
  target:
    kind: Deployment
    name: demo
- path: patch2.yaml
  target:
    kind: Deployment
    name: demo
`), 0o600))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch1.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 2
`), 0o600))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch2.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 3
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	// Last writer (patch2.yaml) must be reported
	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "overlay/patch2.yaml", patchFile)
}

func TestTraceKustomizePatch_LabelAndAnnotationSelectors(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patches:
- path: patch-frontend.yaml
  target:
    kind: Deployment
    labelSelector: app=frontend
- path: patch-backend.yaml
  target:
    kind: Deployment
    labelSelector: app=demo
    annotationSelector: tier=backend
`), 0o600))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch-frontend.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: not-used
spec:
  replicas: 1
`), 0o600))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch-backend.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: not-used
spec:
  replicas: 3
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "overlay/patch-backend.yaml", patchFile)
}

func TestTraceKustomizePatch_Json6902TestOpIgnored(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patchesJson6902:
- target:
    kind: Deployment
    name: demo
  path: patch-test.json
`), 0o600))

	// JSON patch contains only a "test" operation, not a write
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch-test.json"), []byte(`[
  {"op": "test", "path": "/spec/replicas", "value": 3}
]`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "", patchFile, "test op should not be attributed as a patch writer")
}

func TestTraceKustomizePatch_MultiDocStrategicMerge(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patchesStrategicMerge:
- multi-patch.yaml
`), 0o600))

	// Multi-document YAML patch: first doc is for "other", second doc is for "demo"
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "multi-patch.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: other
spec:
  replicas: 5
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 3
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "overlay/multi-patch.yaml", patchFile)
}

func TestTraceKustomizePatch_ApiVersionComparison(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patchesStrategicMerge:
- patch-batch.yaml
`), 0o600))

	// Patch has apiVersion: batch/v1, while resource is apps/v1
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch-batch.yaml"), []byte(`
apiVersion: batch/v1
kind: Deployment
metadata:
  name: demo
spec:
  replicas: 3
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	patchFile := TraceKustomizePatch(wl, []string{"spec.replicas (current: 3)"}, source)
	assert.Equal(t, "", patchFile, "apiVersion mismatch must not match")
}

func TestTraceKustomizePatch_ListMergeKeyMatching(t *testing.T) {
	root := t.TempDir()
	overlayDir := filepath.Join(root, "overlay")
	require.NoError(t, os.MkdirAll(overlayDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "kustomization.yaml"), []byte(`
resources:
- ../base
patchesStrategicMerge:
- patch-container.yaml
`), 0o600))

	// Patch only touches the container named "nginx" (which is index 0 in the patch,
	// but index 1 in the rendered resource [sidecar, nginx])
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "patch-container.yaml"), []byte(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
spec:
  template:
    spec:
      containers:
      - name: nginx
        securityContext:
          privileged: true
`), 0o600))

	source := reporthandling.Source{
		Path:                   root,
		RelativePath:           "base/deployment.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: overlayDir,
	}

	wl := newMockKustomizeWorkload("Deployment", "demo")

	// Finding is on nginx (containers[1] in rendered resource) -> must match patch by merge key "name"
	nginxPatch := TraceKustomizePatch(wl, []string{"spec.template.spec.containers[1].securityContext.privileged"}, source)
	assert.Equal(t, "overlay/patch-container.yaml", nginxPatch)

	// Finding is on sidecar (containers[0] in rendered resource) -> patch does NOT touch sidecar, so must not match
	sidecarPatch := TraceKustomizePatch(wl, []string{"spec.template.spec.containers[0].securityContext.privileged"}, source)
	assert.Equal(t, "", sidecarPatch, "patch touching only nginx must not attribute sidecar")
}

func TestTraceKustomizePatch_RenderedOverlay(t *testing.T) {
	const base = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, labels: {stage: old}, annotations: {tier: old}}\nspec: {replicas: 1}\n"
	const replace = "- {op: replace, path: /spec/replicas, value: 2}\n"
	const legacy = "patchesJson6902:\n- path: legacy.yaml\n  target: {kind: Deployment, name: demo}\n"
	const modern = "patches:\n- path: modern.yaml\n  target: {kind: Deployment, name: demo}\n"
	const affixes = "namePrefix: prod-\nnameSuffix: -west\n"
	const selected = "patches:\n- path: modern.yaml\n  target: {kind: Deployment, labelSelector: stage=old, annotationSelector: tier=old}\n"
	const changeMetadata = "- {op: replace, path: /metadata/labels/stage, value: new}\n- {op: replace, path: /metadata/annotations/tier, value: new}\n"
	for _, tc := range []struct {
		name, config, patch, want string
		replicas                  int64
	}{
		{"trailing JSON document", modern, changeMetadata + "---\n" + replace, "", 1},
		{"target matches only after rename", affixes + "patches:\n- path: legacy.yaml\n  target: {kind: Deployment, name: renamed}\n- path: modern.yaml\n  target: {kind: Deployment, name: demo}\n", "- {op: replace, path: /metadata/name, value: renamed}\n", "", 1},
		{"target matches only after namespace transform", affixes + "namespace: new\npatches:\n- path: modern.yaml\n  target: {kind: Deployment, name: demo, namespace: new}\n", replace, "", 1},
		{"mixed patch families", modern + legacy, replace, "legacy.yaml", 3},
		{"prefixed target", affixes + modern, replace, "modern.yaml", 2},
		{"prefixed merge identity", affixes + "patchesStrategicMerge: [modern.yaml]\n", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo}\nspec: {replicas: 2}\n", "modern.yaml", 2},
		{"selector before patch changes metadata", selected, replace + changeMetadata, "modern.yaml", 2},
		{"ambiguous later writer hides earlier candidate", "patches:\n- path: legacy.yaml\n  target: {kind: Deployment, name: demo}\n- path: modern.yaml\n  target: {kind: Deployment, labelSelector: stage=old}\n", replace + changeMetadata, "", 2},
		{"selector matches only after transform", "commonLabels: {stage: new}\npatches:\n- path: modern.yaml\n  target: {kind: Deployment, labelSelector: stage=new}\n", replace, "", 1},
		{"replica transformer overrides patch", affixes + modern + "replicas: [{name: demo, count: 5}]\n", replace, "", 5},
		{"replica transformer matches rendered name", affixes + modern + "replicas: [{name: prod-demo-west, count: 5}]\n", replace, "", 5},
		{"replica transformer matches name before an earlier rename", "patches:\n- path: modern.yaml\n  target: {kind: Deployment, name: demo}\n- path: legacy.yaml\n  target: {kind: Deployment, name: renamed}\nreplicas: [{name: demo, count: 5}]\n", "- {op: replace, path: /metadata/name, value: renamed}\n", "", 5},
		{"legacy selector matches only build metadata label", "buildMetadata: [managedByLabel]\npatchesJson6902:\n- path: legacy.yaml\n  target: {kind: Deployment, name: demo, labelSelector: app.kubernetes.io/managed-by}\n", replace, "", 1},
		{"legacy selector unaffected by build metadata", "buildMetadata: [managedByLabel]\npatchesJson6902:\n- path: legacy.yaml\n  target: {kind: Deployment, name: demo, labelSelector: stage=old}\n", replace, "legacy.yaml", 3},
		{"modern selector unaffected by build metadata", "buildMetadata: [managedByLabel]\n" + selected, replace, "modern.yaml", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for file, contents := range map[string]string{
				"kustomization.yaml": "resources: [base.yaml]\n" + tc.config,
				"base.yaml":          base,
				"modern.yaml":        tc.patch,
				"legacy.yaml":        "- {op: replace, path: /spec/replicas, value: 3}\n",
			} {
				require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600))
			}
			result, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), dir)
			require.NoError(t, err)
			require.Len(t, result.Resources(), 1)
			obj, err := result.Resources()[0].Map()
			require.NoError(t, err)
			require.EqualValues(t, tc.replicas, obj["spec"].(map[string]any)["replicas"])
			src := reporthandling.Source{Path: dir, RelativePath: ".", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: dir}
			require.Equal(t, tc.want, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.replicas"}, src))
		})
	}
}

func TestTraceKustomizePatch_RenderedNestedBase(t *testing.T) {
	const early = "patches:\n- path: early.yaml\n  target: {kind: Deployment, name: base-demo}\n"
	for _, tc := range []struct {
		name, base, overlay, want string
		replicas                  int64
		origin, inputs            string
	}{
		{"later writer selects a base name", "namePrefix: base-\n", "namePrefix: prod-\n" + early + "- path: late.yaml\n  target: {kind: Deployment, name: demo}\n", "", 3, "", "resources"},
		{"later merge patch selects a base name", "namePrefix: base-\n", "namePrefix: prod-\npatchesStrategicMerge: [early-smp.yaml, late-smp.yaml]\n", "", 3, "", "resources"},
		// The base name is invisible from the overlay, so an unmatched name stays uncertain.
		{"later writer with an unrelated name", "namePrefix: base-\n", "namePrefix: prod-\n" + early + "- path: late.yaml\n  target: {kind: Deployment, name: other}\n", "", 2, "", "resources"},
		{"recorded origin reveals a later writer", "namePrefix: base-\n", "namePrefix: prod-\n" + early + "- path: late.yaml\n  target: {kind: Deployment, name: demo}\n", "late.yaml", 3, "base/deployment.yaml", "resources"},
		{"recorded origin reveals a later merge patch", "namePrefix: base-\n", "namePrefix: prod-\npatchesStrategicMerge: [early-smp.yaml, late-smp.yaml]\n", "late-smp.yaml", 3, "base/deployment.yaml", "resources"},
		{"recorded origin rules out an unrelated name", "namePrefix: base-\n", "namePrefix: prod-\n" + early + "- path: late.yaml\n  target: {kind: Deployment, name: other}\n", "early.yaml", 2, "base/deployment.yaml", "resources"},
		{"recorded origin namespace", "namespace: moved\n", "patches:\n- path: late.yaml\n  target: {kind: Deployment, name: demo, namespace: start}\n", "late.yaml", 3, "base/deployment.yaml", "resources"},
		{"recorded origin namespace pattern", "namespace: moved\n", early + "- path: late.yaml\n  target: {kind: Deployment, name: demo, namespace: sta.*}\n", "late.yaml", 3, "base/deployment.yaml", "resources"},
		{"later writer for another kind", "namePrefix: base-\n", "namePrefix: prod-\n" + early + "- path: late.yaml\n  target: {kind: StatefulSet, name: demo}\n", "early.yaml", 2, "", "resources"},
		{"single writer through a base prefix", "namePrefix: base-\n", "namePrefix: prod-\n" + early, "early.yaml", 2, "", "resources"},
		{"single writer through a plain base", "", "patches:\n- path: early.yaml\n  target: {kind: Deployment, name: demo}\n", "early.yaml", 2, "", "resources"},
		{"legacy bases hide a later writer", "namePrefix: base-\n", "namePrefix: prod-\n" + early + "- path: late.yaml\n  target: {kind: Deployment, name: demo}\n", "", 3, "", "bases"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(root, "base"), 0o700))
			require.NoError(t, os.MkdirAll(filepath.Join(root, "overlay"), 0o700))
			for file, contents := range map[string]string{
				"base/kustomization.yaml":    "resources: [deployment.yaml]\n" + tc.base,
				"base/deployment.yaml":       "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: start}\nspec: {replicas: 1}\n",
				"overlay/kustomization.yaml": tc.inputs + ": [../base]\n" + tc.overlay,
				"overlay/early.yaml":         "- {op: replace, path: /spec/replicas, value: 2}\n",
				"overlay/late.yaml":          "- {op: replace, path: /spec/replicas, value: 3}\n",
				"overlay/early-smp.yaml":     "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: base-demo, namespace: start}\nspec: {replicas: 2}\n",
				"overlay/late-smp.yaml":      "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: start}\nspec: {replicas: 3}\n",
			} {
				require.NoError(t, os.WriteFile(filepath.Join(root, file), []byte(contents), 0o600))
			}
			overlay := filepath.Join(root, "overlay")
			result, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), overlay)
			require.NoError(t, err)
			require.Len(t, result.Resources(), 1)
			obj, err := result.Resources()[0].Map()
			require.NoError(t, err)
			require.EqualValues(t, tc.replicas, obj["spec"].(map[string]any)["replicas"])
			if tc.origin == "" {
				tc.origin = "overlay"
			}
			src := reporthandling.Source{Path: root, RelativePath: tc.origin, FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: overlay}
			got := TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.replicas"}, src)
			if tc.want != "" {
				tc.want = "overlay/" + tc.want
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// renderKustomization writes files under a temporary root, builds dir with
// Kustomize and returns the root and the rendered resource in namespace.
func renderKustomization(t *testing.T, files map[string]string, dir, namespace string) (string, map[string]any) {
	t.Helper()
	root := t.TempDir()
	for file, contents := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, file), []byte(contents), 0o600))
	}
	result, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), filepath.Join(root, dir))
	require.NoError(t, err)
	for _, res := range result.Resources() {
		if res.GetNamespace() == namespace {
			obj, err := res.Map()
			require.NoError(t, err)
			return root, obj
		}
	}
	require.FailNow(t, "no rendered resource in namespace "+namespace)
	return "", nil
}

func TestTraceKustomizePatch_ReplicaEntryForAnotherResource(t *testing.T) {
	root, obj := renderKustomization(t, map[string]string{
		"kustomization.yaml": "resources: [demo.yaml, worker.yaml]\npatches:\n- path: patch.yaml\n  target: {kind: Deployment, name: demo}\nreplicas: [{name: worker, count: 2}]\n",
		"demo.yaml":          "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a}\nspec: {replicas: 1}\n",
		"worker.yaml":        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: worker, namespace: b}\nspec: {replicas: 1}\n",
		"patch.yaml":         "- {op: replace, path: /spec/replicas, value: 2}\n",
	}, ".", "a")
	require.EqualValues(t, 2, obj["spec"].(map[string]any)["replicas"])
	src := reporthandling.Source{Path: root, RelativePath: "demo.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
	require.Equal(t, "patch.yaml", TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.replicas"}, src))
}

func TestTraceKustomizePatch_ReplicaEntryForMiddleName(t *testing.T) {
	// Two bases rename the resource, so a-demo is a name only Kustomize saw.
	root, obj := renderKustomization(t, map[string]string{
		"inner/kustomization.yaml":   "resources: [deployment.yaml]\nnamePrefix: a-\n",
		"inner/deployment.yaml":      "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: start}\nspec: {replicas: 1}\n",
		"outer/kustomization.yaml":   "resources: [../inner]\nnamePrefix: b-\n",
		"overlay/kustomization.yaml": "resources: [../outer]\npatches:\n- path: patch.yaml\n  target: {kind: Deployment, name: b-a-demo}\nreplicas: [{name: a-demo, count: 5}]\n",
		"overlay/patch.yaml":         "- {op: replace, path: /spec/replicas, value: 2}\n",
	}, "overlay", "start")
	require.EqualValues(t, 5, obj["spec"].(map[string]any)["replicas"])
	src := reporthandling.Source{Path: root, RelativePath: "inner/deployment.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: filepath.Join(root, "overlay")}
	require.Empty(t, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.replicas"}, src))
}

func TestTraceKustomizePatch_AmbiguousOriginDocument(t *testing.T) {
	// Both documents share a name, so the origin file cannot tell which one
	// became the traced resource, nor which namespace it started in.
	root, obj := renderKustomization(t, map[string]string{
		"base/kustomization.yaml":    "resources: [deployments.yaml]\n",
		"base/deployments.yaml":      "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a}\nspec: {replicas: 1}\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: b}\nspec: {replicas: 1}\n",
		"overlay/kustomization.yaml": "resources: [../base]\npatches:\n- path: early.yaml\n  target: {kind: Deployment, name: demo, namespace: b}\n- path: late.yaml\n  target: {kind: Deployment, name: demo, namespace: a}\n",
		"overlay/early.yaml":         "- {op: replace, path: /spec/replicas, value: 2}\n",
		"overlay/late.yaml":          "- {op: replace, path: /spec/replicas, value: 3}\n",
	}, "overlay", "b")
	require.EqualValues(t, 2, obj["spec"].(map[string]any)["replicas"])
	src := reporthandling.Source{Path: root, RelativePath: "base/deployments.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: filepath.Join(root, "overlay")}
	require.Empty(t, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.replicas"}, src))
}

func TestTraceKustomizePatch_InvalidDocument(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("patchesStrategicMerge: [patch.yaml]\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "patch.yaml"), []byte("kind: Deployment\nmetadata: {name: demo}\nspec: {replicas: 3}\n---\n[\n"), 0600))
	src := reporthandling.Source{Path: dir, FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: dir}
	require.Empty(t, TraceKustomizePatch(newMockKustomizeWorkload("Deployment", "demo"), []string{"spec.replicas"}, src))
}

func TestTraceKustomizePatch_DottedKeys(t *testing.T) {
	patches := map[string]string{
		"strategic merge": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n  annotations: {example.com/owner: team, example.metadata.annotations.owner: team}\nspec: {template: {metadata: {labels: {app.kubernetes.io/name: web}}}}\n",
		"json 6902":       "- {op: add, path: /metadata/annotations/example.com~1owner, value: team}\n- {op: add, path: /metadata/annotations/example.metadata.annotations.owner, value: team}\n- {op: add, path: /spec/template/metadata/labels/app.kubernetes.io~1name, value: web}\n",
	}
	tests := []struct {
		path string
		want string
	}{
		{path: "spec.template.metadata.labels[app.kubernetes.io/name]", want: "patch.yaml"},
		{path: "spec.template.metadata.labels[app.kubernetes.io/name]=YOUR_VALUE", want: "patch.yaml"},
		{path: "metadata.annotations['example.com/owner']", want: "patch.yaml"},
		{path: `metadata.annotations["example.com/owner"]`, want: "patch.yaml"},
		// Keys the patch does not write.
		{path: "spec.template.metadata.labels[app.kubernetes.io/version]", want: ""},
		{path: "metadata.annotations['example.com/other']", want: ""},
		// The end of a dotted key the patch does write is not itself a path.
		{path: "metadata.annotations['owner']", want: ""},
	}
	for name, patch := range patches {
		t.Run(name, func(t *testing.T) {
			root, obj := renderKustomization(t, map[string]string{
				"kustomization.yaml": "resources: [deployment.yaml]\npatches:\n- path: patch.yaml\n  target: {kind: Deployment, name: demo}\n",
				"deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a, annotations: {tier: backend}}\nspec: {template: {metadata: {labels: {app: demo}}}}\n",
				"patch.yaml":         patch,
			}, ".", "a")
			src := reporthandling.Source{Path: root, RelativePath: "deployment.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
			for _, tt := range tests {
				assert.Equal(t, tt.want, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{tt.path}, src), tt.path)
			}
		})
	}
}

func TestPatchMatchesPaths_Json6902ListIndex(t *testing.T) {
	patch := []byte("- {op: replace, path: /spec/template/spec/containers/0/image, value: nginx}\n")
	for path, want := range map[string]bool{"spec.containers[0].image": true, "spec.containers[1].image": false} {
		got, _, err := patchMatchesPaths(patch, nil, nil, "", []string{path})
		require.NoError(t, err)
		assert.Equal(t, want, got, path)
	}
}

func TestPatchMatchesPaths_Json6902ListIndexOrKey(t *testing.T) {
	tests := []struct {
		pointer string
		path    string
		want    bool
	}{
		// A quoted key that looks like an index is still a key.
		{pointer: "/spec/settings/foo/1", path: "spec.settings['foo[1]']", want: false},
		{pointer: "/spec/settings/foo[1]", path: "spec.settings['foo[1]']", want: true},
		{pointer: "/spec/settings/foo[1]", path: "spec.settings.foo[1]", want: false},
		{pointer: "/spec/settings/foo/1", path: "spec.settings.foo[1]", want: true},
		// Numeric ConfigMap keys.
		{pointer: "/data/0", path: "data['0']", want: true},
		{pointer: "/data/1", path: "data['0']", want: false},
		// A suffix never starts between a key and its index.
		{pointer: "/0/image", path: "spec.containers[0].image", want: false},
		{pointer: "/containers/0/image", path: "spec.containers[0].image", want: true},
		// Writing a list, or a value inside it, writes the findings below.
		{pointer: "/spec/containers", path: "spec.containers[0]", want: true},
		{pointer: "/spec/containers", path: "spec.containers[0].image", want: true},
		{pointer: "/spec/template/spec/containers", path: "spec.containers[0].image", want: true},
		{pointer: "/spec/containers/0", path: "spec.containers[0].image", want: true},
		{pointer: "/spec/containers/0/securityContext", path: "spec.containers[0].securityContext.privileged", want: true},
		{pointer: "/spec/containers/1", path: "spec.containers[0].image", want: false},
		{pointer: "/spec/initContainers", path: "spec.containers[0].image", want: false},
		{pointer: "/spec/settings/foo", path: "spec.settings['foo[1]']", want: false},
		// Writing a map writes the findings below it, but not those of another map.
		{pointer: "/spec/template/metadata/labels", path: "spec.template.metadata.labels[app.kubernetes.io/name]", want: true},
		{pointer: "/spec/template", path: "spec.template.metadata.labels[app.kubernetes.io/name]", want: true},
		{pointer: "/metadata/labels", path: "spec.template.metadata.labels[app.kubernetes.io/name]", want: false},
		{pointer: "/spec/template/metadata/labels", path: "metadata.labels[app.kubernetes.io/name]", want: false},
		{pointer: "/spec/template/metadata/annotations", path: "spec.template.metadata.labels[app.kubernetes.io/name]", want: false},
		{pointer: "/spec/template/spec", path: "spec.replicas", want: false},
		// The labels of the resource are not those of a list element.
		{pointer: "/metadata/labels", path: "spec.volumeClaimTemplates[0].metadata.labels.app", want: false},
	}
	for _, tt := range tests {
		patch := []byte("- {op: replace, path: '" + tt.pointer + "', value: x}\n")
		got, _, err := patchMatchesPaths(patch, nil, nil, "", []string{tt.path})
		require.NoError(t, err)
		assert.Equal(t, tt.want, got, "%s against %s", tt.path, tt.pointer)
	}
}

func TestTraceKustomizePatch_Json6902WholeListReplacement(t *testing.T) {
	const element = "- {op: replace, path: /spec/containers/0, value: {name: app, image: 'app:1'}}\n"
	const list = "- {op: replace, path: /spec/containers, value: [{name: app, image: 'app:2'}]}\n"
	for _, tt := range []struct{ name, early, late string }{
		{"list after element", element, list},
		{"element after list", list, element},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, obj := renderKustomization(t, map[string]string{
				"kustomization.yaml": "resources: [pod.yaml]\npatches:\n- path: early.yaml\n  target: {kind: Pod, name: demo}\n- path: late.yaml\n  target: {kind: Pod, name: demo}\n",
				"pod.yaml":           "apiVersion: v1\nkind: Pod\nmetadata: {name: demo, namespace: a}\nspec: {containers: [{name: app, image: 'app:0'}]}\n",
				"early.yaml":         tt.early,
				"late.yaml":          tt.late,
			}, ".", "a")
			src := reporthandling.Source{Path: root, RelativePath: "pod.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
			for _, path := range []string{"spec.containers[0]", "spec.containers[0].image"} {
				assert.Equal(t, "late.yaml", TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{path}, src), path)
			}
		})
	}
}

func TestTraceKustomizePatch_Json6902EnclosingMapReplacement(t *testing.T) {
	const key = "- {op: add, path: /spec/template/metadata/labels/app.kubernetes.io~1name, value: from-key}\n"
	const labels = "- {op: replace, path: /spec/template/metadata/labels, value: {app.kubernetes.io/name: from-map}}\n"
	for _, tt := range []struct{ name, early, late, value, want string }{
		{"map after key", key, labels, "from-map", "late.yaml"},
		{"key after map", labels, key, "from-key", "late.yaml"},
		{"resource labels after key", key, "- {op: replace, path: /metadata/labels, value: {app.kubernetes.io/name: other}}\n", "from-key", "early.yaml"},
		{"template annotations after key", key, "- {op: replace, path: /spec/template/metadata/annotations, value: {app.kubernetes.io/name: other}}\n", "from-key", "early.yaml"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, obj := renderKustomization(t, map[string]string{
				"kustomization.yaml": "resources: [deployment.yaml]\npatches:\n- path: early.yaml\n  target: {kind: Deployment, name: demo}\n- path: late.yaml\n  target: {kind: Deployment, name: demo}\n",
				"deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a, labels: {app: demo}}\nspec: {template: {metadata: {labels: {app: demo}, annotations: {tier: backend}}}}\n",
				"early.yaml":         tt.early,
				"late.yaml":          tt.late,
			}, ".", "a")
			template := obj["spec"].(map[string]any)["template"].(map[string]any)
			require.Equal(t, tt.value, template["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/name"])
			src := reporthandling.Source{Path: root, RelativePath: "deployment.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
			assert.Equal(t, tt.want, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.template.metadata.labels[app.kubernetes.io/name]"}, src))
		})
	}
}

func TestTraceKustomizePatch_Json6902IndexShift(t *testing.T) {
	const image0 = "- {op: replace, path: /spec/containers/0/image, value: 'app:patched'}\n"
	const image1 = "- {op: replace, path: /spec/containers/1/image, value: 'app:patched'}\n"
	for _, tt := range []struct {
		name, early, late string
		lateTarget        string
		image             string // rendered spec.containers[0].image
		want              string
	}{
		{"removing an earlier element", image1, "- {op: remove, path: /spec/containers/0}\n", "demo", "app:patched", ""},
		{"earlier write to the removed element", image0, "- {op: remove, path: /spec/containers/0}\n", "demo", "app:0", ""},
		{"moving an earlier element", image1, "- {op: move, from: /spec/containers/0, path: /spec/containers/1}\n", "demo", "app:patched", ""},
		{"removing a later element", image0, "- {op: remove, path: /spec/containers/1}\n", "demo", "app:patched", "early.yaml"},
		{"inserting at the element", image0, "- {op: add, path: /spec/containers/0, value: {name: new, image: 'new:1'}}\n", "demo", "new:1", "late.yaml"},
		{"inserting after the element", image0, "- {op: add, path: /spec/containers/1, value: {name: new, image: 'new:1'}}\n", "demo", "app:patched", "early.yaml"},
		{"removing then writing", image1, "- {op: remove, path: /spec/containers/0}\n- {op: replace, path: /spec/containers/0/image, value: 'app:late'}\n", "demo", "app:late", "late.yaml"},
		{"writing then removing", image1, "- {op: replace, path: /spec/containers/0/image, value: 'app:late'}\n- {op: remove, path: /spec/containers/0}\n", "demo", "app:patched", ""},
		{"removing from another resource", image0, "- {op: remove, path: /spec/containers/0}\n", "other", "app:patched", "early.yaml"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, obj := renderKustomization(t, map[string]string{
				"kustomization.yaml": "resources: [pod.yaml, other.yaml]\npatches:\n- path: early.yaml\n  target: {kind: Pod, name: demo}\n- path: late.yaml\n  target: {kind: Pod, name: " + tt.lateTarget + "}\n",
				"pod.yaml":           "apiVersion: v1\nkind: Pod\nmetadata: {name: demo, namespace: a}\nspec: {containers: [{name: first, image: 'first:0'}, {name: app, image: 'app:0'}]}\n",
				"other.yaml":         "apiVersion: v1\nkind: Pod\nmetadata: {name: other, namespace: b}\nspec: {containers: [{name: first, image: 'first:0'}, {name: app, image: 'app:0'}]}\n",
				"early.yaml":         tt.early,
				"late.yaml":          tt.late,
			}, ".", "a")
			container := obj["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
			require.Equal(t, tt.image, container["image"])
			src := reporthandling.Source{Path: root, RelativePath: "pod.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
			assert.Equal(t, tt.want, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{"spec.containers[0].image"}, src))
		})
	}
}

func TestPatchMatchesPaths_Json6902IndexShift(t *testing.T) {
	tests := []struct {
		op      string
		path    string
		matched bool
		shifted bool
	}{
		{op: "{op: remove, path: /spec/containers/0}", path: "spec.containers[0]", shifted: true},
		{op: "{op: remove, path: /spec/containers/0}", path: "spec.containers[1].image", shifted: true},
		{op: "{op: remove, path: /spec/containers/2}", path: "spec.containers[1].image"},
		{op: "{op: remove, path: /spec/template/spec/containers/0}", path: "spec.containers[0].image", shifted: true},
		{op: "{op: remove, path: /spec/initContainers/0}", path: "spec.containers[0].image"},
		{op: "{op: add, path: /spec/containers/0, value: x}", path: "spec.containers[1].image", shifted: true},
		{op: "{op: copy, from: /spec/containers/2, path: /spec/containers/0}", path: "spec.containers[1].image", shifted: true},
		{op: "{op: copy, from: /spec/containers/0, path: /spec/containers/2}", path: "spec.containers[1].image"},
		{op: "{op: move, from: /spec/containers/2, path: /spec/containers/0}", path: "spec.containers[0].image", matched: true},
		{op: "{op: replace, path: /spec/containers/0, value: x}", path: "spec.containers[1].image"},
		// Lists inside a list element shift too, but only below that element.
		{op: "{op: remove, path: /spec/containers/0/ports/0}", path: "spec.containers[0].ports[1].hostPort", shifted: true},
		{op: "{op: remove, path: /spec/containers/1/ports/0}", path: "spec.containers[0].ports[1].hostPort"},
		{op: "{op: remove, path: /spec/containers/0/ports/0}", path: "spec.containers[0].image"},
		{op: "{op: move, from: /spec/containers/-2/image, path: /spec/other}", path: "spec.containers[1].image", shifted: true},
		{op: "{op: move, from: /spec/containers/-1/image, path: /spec/other}", path: "spec.containers[0].name"},
		{op: "{op: move, from: /spec/initContainers/-1/image, path: /spec/other}", path: "spec.containers[0].image"},
		// Appending or removing the last element shifts nothing.
		{op: "{op: add, path: /spec/containers/-, value: x}", path: "spec.containers[0].image"},
		{op: "{op: remove, path: /spec/containers/-1}", path: "spec.containers[0].image"},
		{op: "{op: remove, path: /spec/containers/-2}", path: "spec.containers[0].image", shifted: true},
		// Removing a field, or a numeric map key, is still a definite write.
		{op: "{op: remove, path: /spec/containers/0/securityContext}", path: "spec.containers[0].securityContext.privileged", matched: true},
		{op: "{op: remove, path: /data/0}", path: "data['0']", matched: true},
	}
	for _, tt := range tests {
		matched, shifted, err := patchMatchesPaths([]byte("- "+tt.op+"\n"), nil, nil, "", []string{tt.path})
		require.NoError(t, err)
		assert.Equal(t, tt.matched, matched, "matched: %s against %s", tt.path, tt.op)
		assert.Equal(t, tt.shifted, shifted, "shifted: %s against %s", tt.path, tt.op)
	}
}

func TestPatchMatchesPaths_StrategicMergeIndexOrKey(t *testing.T) {
	tests := []struct {
		patch string
		path  string
		want  bool
	}{
		// A quoted key that looks like an index is still a key.
		{patch: "spec: {settings: {foo: [a, b]}}", path: "spec.settings['foo[1]']", want: false},
		{patch: "spec: {settings: {'foo[1]': b}}", path: "spec.settings['foo[1]']", want: true},
		{patch: "spec: {settings: {foo: [a, b]}}", path: "spec.settings.foo[1]", want: true},
		{patch: "spec: {settings: {'foo[1]': b}}", path: "spec.settings.foo[1]", want: false},
		{patch: "spec: {settings: {foo: [a]}}", path: "spec.settings.foo[1]", want: false},
		{patch: "spec: {settings: [a, b]}", path: "spec.settings['[1]']", want: false},
	}
	for _, tt := range tests {
		got, _, err := patchMatchesPaths([]byte(tt.patch), nil, nil, "", []string{tt.path})
		require.NoError(t, err)
		assert.Equal(t, tt.want, got, "%s against %s", tt.path, tt.patch)
	}
}

func TestTraceKustomizePatch_LeadingDot(t *testing.T) {
	root, obj := renderKustomization(t, map[string]string{
		"kustomization.yaml": "resources: [deployment.yaml]\npatches:\n- path: patch.yaml\n  target: {kind: Deployment, name: demo}\n",
		"deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a}\nspec: {replicas: 1}\n",
		"patch.yaml":         "- {op: replace, path: /spec/replicas, value: 3}\n",
	}, ".", "a")
	src := reporthandling.Source{Path: root, RelativePath: "deployment.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
	for path, want := range map[string]string{".spec.replicas": "patch.yaml", "..spec.replicas": ""} {
		assert.Equal(t, want, TraceKustomizePatch(localworkload.NewLocalWorkload(obj), []string{path}, src), path)
	}
}

func TestMatchYamlHeader_PaddedPatchNamespace(t *testing.T) {
	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "web", "namespace": "prod"},
	})
	header := func(ns string) map[string]any {
		return map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": ns}}
	}
	assert.True(t, matchYamlHeader(header(" prod "), resource, "web"))
	assert.False(t, matchYamlHeader(header("staging"), resource, "web"))
}

func TestTraceKustomizePatch_RemovedLabel(t *testing.T) {
	for _, tt := range []struct{ name, late string }{
		{"JSON 6902 move source", "- {op: move, from: /spec/template/metadata/labels/app.kubernetes.io~1name, path: /spec/template/metadata/labels/moved}\n"},
		{"strategic merge null", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a}\nspec: {template: {metadata: {labels: {app.kubernetes.io/name: null}}}}\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, obj := renderKustomization(t, map[string]string{
				"kustomization.yaml": "resources: [deployment.yaml]\npatches:\n- path: early.yaml\n  target: {kind: Deployment, name: demo}\n- path: late.yaml\n  target: {kind: Deployment, name: demo}\n",
				"deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo, namespace: a}\nspec: {template: {metadata: {labels: {app: demo}}}}\n",
				"early.yaml":         "- {op: add, path: /spec/template/metadata/labels/app.kubernetes.io~1name, value: demo}\n",
				"late.yaml":          tt.late,
			}, ".", "a")
			template := obj["spec"].(map[string]any)["template"].(map[string]any)
			require.NotContains(t, template["metadata"].(map[string]any)["labels"], "app.kubernetes.io/name")
			src := reporthandling.Source{Path: root, RelativePath: "deployment.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
			resource := localworkload.NewLocalWorkload(obj)
			assert.Empty(t, TraceKustomizePatch(resource, []string{"spec.template.metadata.labels[app]"}, src))
			assert.Equal(t, "late.yaml", TraceKustomizePatch(resource, []string{"spec.template.metadata.labels[app.kubernetes.io/name]"}, src))
		})
	}
}

func TestKustomizeMovePreservesIdentityOnlyWithinSpec(t *testing.T) {
	assert.True(t, isPatchDocumentProvablySafe([]byte("- {op: move, from: /spec/paused, path: /spec/other}")))
	assert.False(t, isPatchDocumentProvablySafe([]byte("- {op: move, from: /metadata/name, path: /spec/other}")))
	assert.False(t, isPatchDocumentProvablySafe([]byte("- {op: move, from: /spec/other, path: /metadata/name}")))
}

func TestTraceKustomizePatch_NegativeMoveSource(t *testing.T) {
	root, obj := renderKustomization(t, map[string]string{
		"kustomization.yaml": "resources: [pod.yaml]\npatches:\n- path: unrelated.yaml\n  target: {kind: Pod, name: demo}\n- path: early.yaml\n  target: {kind: Pod, name: demo}\n- path: late.yaml\n  target: {kind: Pod, name: demo}\n",
		"pod.yaml":           "apiVersion: v1\nkind: Pod\nmetadata: {name: demo, namespace: a}\nspec: {containers: [{name: app, image: nginx, securityContext: {}}]}\n",
		"unrelated.yaml":     "- {op: add, path: /spec/restartPolicy, value: Always}\n",
		"early.yaml":         "- {op: add, path: /spec/containers/0/securityContext/privileged, value: true}\n",
		"late.yaml":          "- {op: move, from: /spec/containers/-1/securityContext/privileged, path: /spec/containers/0/securityContext/allowPrivilegeEscalation}\n",
	}, ".", "a")
	container := obj["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	security := container["securityContext"].(map[string]any)
	require.NotContains(t, security, "privileged")
	require.Equal(t, true, security["allowPrivilegeEscalation"])
	src := reporthandling.Source{Path: root, RelativePath: "pod.yaml", FileType: reporthandling.SourceTypeKustomizeDirectory, KustomizeDirectoryName: root}
	resource := localworkload.NewLocalWorkload(obj)
	assert.Empty(t, TraceKustomizePatch(resource, []string{"spec.containers[0].securityContext.privileged"}, src))
	assert.Equal(t, "late.yaml", TraceKustomizePatch(resource, []string{"spec.containers[0].securityContext.allowPrivilegeEscalation"}, src))
}
