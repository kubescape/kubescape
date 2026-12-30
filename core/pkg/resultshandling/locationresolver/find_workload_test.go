package locationresolver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findWorkloadManifest has a Pod of its own, then a List whose second item is
// the Pod b: its privileged is on line 25.
const findWorkloadManifest = `apiVersion: v1
kind: Pod
metadata:
  name: a
spec:
  containers:
  - name: c
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: ConfigMap
  metadata:
    name: b
- apiVersion: v1
  kind: Pod
  metadata:
    name: b
    namespace: prod
  spec:
    containers:
    - name: c
      securityContext:
        privileged: true
`

func TestFindWorkloadFindsAnItemOfAList(t *testing.T) {
	resolver := newWorkloadResolverFor(t, findWorkloadManifest)

	workload, ok := resolver.FindWorkload("Pod", "b", "prod")
	require.True(t, ok)
	assert.Equal(t, WorkloadDocument{Document: 1, Items: []int{1}}, workload)

	location, err := resolver.ResolveWorkloadLocation("spec.containers[0].securityContext.privileged", workload)
	require.NoError(t, err)
	assert.Equal(t, 25, location.Line)

	raw, err := resolver.RawWorkload(workload)
	require.NoError(t, err)
	assert.Equal(t, "b", raw["metadata"].(map[string]any)["name"])
	assert.Equal(t, "Pod", raw["kind"])

	// A document is still found as one.
	workload, ok = resolver.FindWorkload("Pod", "a", "")
	require.True(t, ok)
	assert.Equal(t, WorkloadDocument{Document: 0}, workload)
	location, err = resolver.ResolveWorkloadLocation("spec.containers[0].name", workload)
	require.NoError(t, err)
	assert.Equal(t, 7, location.Line)

	_, ok = resolver.FindWorkload("Pod", "b", "other")
	assert.False(t, ok, "another namespace")
}

// FindDocumentIndex keeps returning documents only: the List item is not one.
func TestFindDocumentIndexSkipsItemsOfAList(t *testing.T) {
	resolver := newWorkloadResolverFor(t, findWorkloadManifest)

	_, ok := resolver.FindDocumentIndex("Pod", "b", "prod")
	assert.False(t, ok)
	index, ok := resolver.FindDocumentIndex("Pod", "a", "")
	require.True(t, ok)
	assert.Equal(t, 0, index)
}

// Without IndexedByWorkload the resolver doesn't know where the scanner read
// workloads, so it finds no item.
func TestFindWorkloadWithoutWorkloadIndex(t *testing.T) {
	resolver := newResolverFor(t, findWorkloadManifest)

	_, ok := resolver.FindWorkload("Pod", "b", "prod")
	assert.False(t, ok)
	workload, ok := resolver.FindWorkload("Pod", "a", "")
	require.True(t, ok)
	assert.Equal(t, WorkloadDocument{Document: 0}, workload)
}

// A resource the file holds both as a document and as an item can't be told
// apart, and neither can two items.
func TestFindWorkloadOfAResourceTheFileHoldsTwice(t *testing.T) {
	for name, manifest := range map[string]string{
		"a document and an item": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n---\napiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: b\n",
		"two items":              "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: b\n- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: b\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, ok := newWorkloadResolverFor(t, manifest).FindWorkload("Pod", "b", "")
			assert.False(t, ok)
		})
	}
}

// RawWorkload returns an item as it was read, without the empty nodes that
// resolving a field it lacks adds, as RawDocument does for a document.
func TestRawWorkloadAfterResolvingAMissingPath(t *testing.T) {
	resolver := newWorkloadResolverFor(t, findWorkloadManifest)
	workload, ok := resolver.FindWorkload("Pod", "b", "prod")
	require.True(t, ok)
	asRead, err := resolver.RawWorkload(workload)
	require.NoError(t, err)

	_, err = resolver.ResolveWorkloadLocation("spec.containers[0].securityContext.runAsNonRoot", workload)
	require.NoError(t, err)
	_, err = resolver.ResolveWorkloadLocation("spec.automountServiceAccountToken", workload)
	require.NoError(t, err)

	after, err := resolver.RawWorkload(workload)
	require.NoError(t, err)
	assert.Equal(t, asRead, after)
}

// An item that merges an anchored item is found by its own name, and a field
// it takes from the anchor resolves where ResolveLocation resolves it: at the
// merge.
func TestFindWorkloadOfAnItemThatMergesAnother(t *testing.T) {
	manifest := `apiVersion: v1
kind: List
items:
- &first
  apiVersion: v1
  kind: Pod
  metadata:
    name: a
  spec:
    hostNetwork: true
- <<: *first
  metadata:
    name: b
`
	resolver := newWorkloadResolverFor(t, manifest)
	workload, ok := resolver.FindWorkload("Pod", "b", "")
	require.True(t, ok)
	assert.Equal(t, WorkloadDocument{Document: 0, Items: []int{1}}, workload)

	location, err := resolver.ResolveWorkloadLocation("spec.hostNetwork", workload)
	require.NoError(t, err)
	want, err := resolver.ResolveLocation("spec.hostNetwork", 1)
	require.NoError(t, err)
	assert.Equal(t, want, location)

	raw, err := resolver.RawWorkload(workload)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"hostNetwork": true}, raw["spec"])
}

func TestWorkloadLookupOutOfRange(t *testing.T) {
	resolver := newWorkloadResolverFor(t, findWorkloadManifest)
	for _, workload := range []WorkloadDocument{{Document: 5, Items: []int{0}}, {Document: 1, Items: []int{9}}, {Document: -1, Items: []int{0}}} {
		_, err := resolver.RawWorkload(workload)
		assert.Error(t, err, "%v", workload)
		_, err = resolver.ResolveWorkloadLocation("kind", workload)
		assert.Error(t, err, "%v", workload)
	}
}
