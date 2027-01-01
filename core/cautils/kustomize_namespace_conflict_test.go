package cautils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The printers find the source of a rendered resource by its own namespace when
// the file holds others of its name (PathLocationResolver.FindWorkload). That
// is no guess only because a namespace transformer can't move one of those onto
// it: Kustomize refuses the build, unless the two differ in apiVersion.
func TestKustomizeRefusesToMoveTwoResourcesIntoOneNamespace(t *testing.T) {
	render := func(t *testing.T, itemVersion, namespace string) []error {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: prod
---
apiVersion: v1
kind: List
items:
- apiVersion: `+itemVersion+`
  kind: Deployment
  metadata:
    name: demo
`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte("resources:\n- all.yaml\n"+namespace), 0o600))
		_, errs := NewKustomizeDirectory(dir).GetWorkloads(dir)
		return errs
	}

	assert.Empty(t, render(t, "apps/v1", ""))
	for _, namespace := range []string{"prod", "staging", "default"} {
		assert.NotEmpty(t, render(t, "apps/v1", "namespace: "+namespace+"\n"), namespace)
	}
	assert.Empty(t, render(t, "extensions/v1beta1", "namespace: prod\n"))
}
