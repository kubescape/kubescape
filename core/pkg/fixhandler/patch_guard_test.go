package fixhandler

import (
	"strings"
	"testing"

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
