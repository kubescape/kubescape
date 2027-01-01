package fixhandler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

// changeOps drops the guards, leaving the operations that change the manifest.
func changeOps(ops []kustomizePatchOp) []kustomizePatchOp {
	var changes []kustomizePatchOp
	for _, op := range ops {
		if op.Op != "test" {
			changes = append(changes, op)
		}
	}
	return changes
}

func TestGuardedPatchRejectsAStaleRender(t *testing.T) {
	const original = `apiVersion: v1
kind: Pod
metadata:
  name: web
  labels:
    level: privileged
spec:
  containers:
  - name: app
    image: nginx
    args: [a]
`
	obj := map[string]interface{}{}
	require.NoError(t, yaml.Unmarshal([]byte(original), &obj))

	replace := kustomizePatchOp{Op: "replace", Path: "/metadata/labels/level", Value: "baseline"}
	addField := kustomizePatchOp{Op: "add", Path: "/spec/hostNetwork", Value: false}
	addMap := []kustomizePatchOp{
		{Op: "add", Path: "/spec/containers/0/securityContext", Value: map[string]interface{}{}},
		{Op: "add", Path: "/spec/containers/0/securityContext/privileged", Value: false},
	}
	appendItem := kustomizePatchOp{Op: "add", Path: "/spec/containers/0/args/1", Value: "b"}
	all := append([]kustomizePatchOp{replace, addField, appendItem}, addMap...)

	build := func(t *testing.T, render string, ops []kustomizePatchOp) error {
		patch, err := yaml.Marshal(guardedPatch(obj, ops))
		require.NoError(t, err)
		fSys := filesys.MakeFsInMemory()
		require.NoError(t, fSys.WriteFile("/k/all.yaml", []byte(render)))
		require.NoError(t, fSys.WriteFile("/k/patch.yaml", patch))
		require.NoError(t, fSys.WriteFile("/k/kustomization.yaml",
			[]byte("resources: [all.yaml]\npatches:\n- path: patch.yaml\n  target:\n    kind: Pod\n")))
		_, err = krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(fSys, "/k")
		return err
	}

	t.Run("unchanged render", func(t *testing.T) {
		assert.NoError(t, build(t, original, all))
	})

	stale := []struct {
		name, old, new string
		ops            []kustomizePatchOp
	}{
		{"replaced value changed", "level: privileged", "level: restricted", []kustomizePatchOp{replace}},
		{"replaced value removed", "level: privileged", "other: x", []kustomizePatchOp{replace}},
		{"added field now set", "spec:\n", "spec:\n  hostNetwork: true\n", []kustomizePatchOp{addField}},
		{"added map now set", "    image: nginx\n", "    image: nginx\n    securityContext:\n      runAsUser: 1000\n", addMap},
		{"appended list changed", "args: [a]", "args: [a, c]", []kustomizePatchOp{appendItem}},
	}
	for _, tt := range stale {
		t.Run(tt.name, func(t *testing.T) {
			require.Contains(t, original, tt.old)
			err := build(t, strings.Replace(original, tt.old, tt.new, 1), tt.ops)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "test")
		})
	}
}

func TestGuardedPatchRejectsAReorderedList(t *testing.T) {
	const original = `apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  ports:
  - name: http
    port: 80
    protocol: TCP
  - name: admin
    port: 90
    protocol: TCP
`
	const reordered = `apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  ports:
  - name: admin
    port: 90
    protocol: TCP
  - name: http
    port: 80
    protocol: TCP
`
	ops := []kustomizePatchOp{{Op: "replace", Path: "/spec/ports/0/protocol", Value: "UDP"}}
	unnamed := strings.NewReplacer("  - name: http\n    port", "  - port", "  - name: admin\n    port", "  - port")

	build := func(t *testing.T, scanned, render string) error {
		obj := map[string]interface{}{}
		require.NoError(t, yaml.Unmarshal([]byte(scanned), &obj))
		patch, err := yaml.Marshal(guardedPatch(obj, ops))
		require.NoError(t, err)
		fSys := filesys.MakeFsInMemory()
		require.NoError(t, fSys.WriteFile("/k/all.yaml", []byte(render)))
		require.NoError(t, fSys.WriteFile("/k/patch.yaml", patch))
		require.NoError(t, fSys.WriteFile("/k/kustomization.yaml",
			[]byte("resources: [all.yaml]\npatches:\n- path: patch.yaml\n  target:\n    kind: Service\n")))
		_, err = krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(fSys, "/k")
		return err
	}

	t.Run("named items reordered", func(t *testing.T) {
		assert.ErrorContains(t, build(t, original, reordered), "test")
	})
	t.Run("unnamed items reordered", func(t *testing.T) {
		assert.ErrorContains(t, build(t, unnamed.Replace(original), unnamed.Replace(reordered)), "test")
	})
	t.Run("another field of a named item changed", func(t *testing.T) {
		assert.NoError(t, build(t, original, strings.Replace(original, "port: 80", "port: 8080", 1)))
	})
}

// A map the chart writes as empty or null has to build, unchanged, both from
// base.yaml and from the render the post-renderer gets.
func TestEmitKustomizePatch_EmptyAnnotationsStillBuild(t *testing.T) {
	for written, annotations := range map[string]interface{}{"annotations: {}": map[string]interface{}{}, "annotations: null": nil} {
		t.Run(written, func(t *testing.T) {
			dir := t.TempDir()
			res := makeResource("Deployment", "my-app")
			res.GetObject()["metadata"].(map[string]interface{})["annotations"] = annotations
			render, err := yaml.Marshal(res.GetObject())
			require.NoError(t, err)
			require.Contains(t, string(render), written)

			_, err = EmitKustomizePatch([]HelmFixSuggestion{{
				Resource:           res,
				ChartName:          "my-chart",
				FidelityProvenance: true,
				FixPaths:           []armotypes.FixPath{{Path: "metadata.annotations.owner", Value: "team"}},
			}}, dir)
			require.NoError(t, err)

			for _, base := range []string{"base.yaml", "raw render"} {
				t.Run(base, func(t *testing.T) {
					if base == "raw render" {
						require.NoError(t, os.WriteFile(filepath.Join(dir, "base.yaml"), render, 0o600))
					}
					_, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), dir)
					assert.NoError(t, err)
				})
			}
		})
	}
}

// Kustomize gives every object annotations of its own before it patches, so the
// map is never missing then, and must not be tested or added as a whole.
func TestEmitKustomizePatch_AbsentAnnotationsStillBuild(t *testing.T) {
	dir := t.TempDir()
	res := makeResource("Deployment", "my-app")
	render, err := yaml.Marshal(res.GetObject())
	require.NoError(t, err)
	require.NotContains(t, string(render), "annotations")

	_, err = EmitKustomizePatch([]HelmFixSuggestion{{
		Resource:           res,
		ChartName:          "my-chart",
		FidelityProvenance: true,
		FixPaths:           []armotypes.FixPath{{Path: "metadata.annotations.owner", Value: "team"}},
	}}, dir)
	require.NoError(t, err)

	build := func(t *testing.T, annotations map[string]interface{}) (string, error) {
		changed := map[string]interface{}{}
		require.NoError(t, yaml.Unmarshal(render, &changed))
		if annotations != nil {
			changed["metadata"].(map[string]interface{})["annotations"] = annotations
		}
		content, err := yaml.Marshal(changed)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "base.yaml"), content, 0o600))
		resources, err := krusty.MakeKustomizer(krusty.MakeDefaultOptions()).Run(filesys.MakeFsOnDisk(), dir)
		if err != nil {
			return "", err
		}
		built, err := resources.AsYaml()
		return string(built), err
	}

	t.Run("unchanged render", func(t *testing.T) {
		built, err := build(t, nil)
		require.NoError(t, err)
		assert.Contains(t, built, "owner: team")
	})
	t.Run("render with another annotation keeps it", func(t *testing.T) {
		built, err := build(t, map[string]interface{}{"note": "keep"})
		require.NoError(t, err)
		assert.Contains(t, built, "owner: team")
		assert.Contains(t, built, "note: keep")
	})
	t.Run("render that sets the annotation", func(t *testing.T) {
		_, err := build(t, map[string]interface{}{"owner": "other"})
		assert.ErrorContains(t, err, "test")
	})
}
