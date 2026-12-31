package locationresolver

import (
	"fmt"
	"strings"
	"sync"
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

	workload, ok := resolver.FindWorkload("v1", "Pod", "b", "prod")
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
	workload, ok = resolver.FindWorkload("v1", "Pod", "a", "")
	require.True(t, ok)
	assert.Equal(t, WorkloadDocument{Document: 0}, workload)
	location, err = resolver.ResolveWorkloadLocation("spec.containers[0].name", workload)
	require.NoError(t, err)
	assert.Equal(t, 7, location.Line)

	_, ok = resolver.FindWorkload("v1", "Pod", "b", "other")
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

	_, ok := resolver.FindWorkload("v1", "Pod", "b", "prod")
	assert.False(t, ok)
	workload, ok := resolver.FindWorkload("v1", "Pod", "a", "")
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
			_, ok := newWorkloadResolverFor(t, manifest).FindWorkload("v1", "Pod", "b", "")
			assert.False(t, ok)
		})
	}
}

// RawWorkload returns an item as it was read, without the empty nodes that
// resolving a field it lacks adds, as RawDocument does for a document.
func TestRawWorkloadAfterResolvingAMissingPath(t *testing.T) {
	resolver := newWorkloadResolverFor(t, findWorkloadManifest)
	workload, ok := resolver.FindWorkload("v1", "Pod", "b", "prod")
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
	workload, ok := resolver.FindWorkload("v1", "Pod", "b", "")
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

// mixedWorkloads is a file with one Deployment demo as a document and one as an
// item of a List. An empty namespace is left out.
func mixedWorkloads(standaloneVersion, standaloneNamespace, itemVersion, itemNamespace string, listFirst bool) (manifest string, standalone, item WorkloadDocument) {
	namespaceLine := func(indent, namespace string) string {
		if namespace == "" {
			return ""
		}
		return indent + "namespace: " + namespace + "\n"
	}
	document := "apiVersion: " + standaloneVersion + "\nkind: Deployment\nmetadata:\n  name: demo\n" + namespaceLine("  ", standaloneNamespace)
	list := "apiVersion: v1\nkind: List\nitems:\n- apiVersion: " + itemVersion + "\n  kind: Deployment\n  metadata:\n    name: demo\n" + namespaceLine("    ", itemNamespace)
	if listFirst {
		return list + "---\n" + document, WorkloadDocument{Document: 1}, WorkloadDocument{Document: 0, Items: []int{0}}
	}
	return document + "---\n" + list, WorkloadDocument{Document: 0}, WorkloadDocument{Document: 1, Items: []int{0}}
}

func TestFindWorkloadAmongWorkloadsOfOneName(t *testing.T) {
	const apps, extensions = "apps/v1", "extensions/v1beta1"
	tests := []struct {
		name                                  string
		standaloneNamespace                   string
		itemVersion, itemNamespace, namespace string
		want                                  string
	}{
		{name: "standalone, item without a namespace", standaloneNamespace: "prod", itemVersion: apps, namespace: "prod", want: "standalone"},
		{name: "standalone, item in default", standaloneNamespace: "prod", itemVersion: apps, itemNamespace: "default", namespace: "prod", want: "standalone"},
		{name: "standalone, item in dev", standaloneNamespace: "prod", itemVersion: apps, itemNamespace: "dev", namespace: "prod", want: "standalone"},
		{name: "item without a namespace", standaloneNamespace: "prod", itemVersion: apps, namespace: "", want: "item"},
		{name: "item in default", standaloneNamespace: "prod", itemVersion: apps, itemNamespace: "default", namespace: "default", want: "item"},
		{name: "item in dev, standalone without a namespace", itemVersion: apps, itemNamespace: "dev", namespace: "dev", want: "item"},
		// Neither has the namespace, so a transformer set it, on either.
		{name: "transformed, item without a namespace", standaloneNamespace: "prod", itemVersion: apps, namespace: "staging"},
		{name: "transformed, standalone without a namespace", itemVersion: apps, itemNamespace: "dev", namespace: "staging"},
		{name: "transformed, both in a namespace", standaloneNamespace: "prod", itemVersion: apps, itemNamespace: "dev", namespace: "staging"},
		{name: "the file holds it twice", standaloneNamespace: "prod", itemVersion: apps, itemNamespace: "prod", namespace: "prod"},
		// Kustomize builds these two with "namespace: prod", as their IDs differ,
		// so the one that has the namespace itself may be the wrong one.
		{name: "another apiVersion has the namespace", itemVersion: extensions, itemNamespace: "prod", namespace: "prod"},
		{name: "another apiVersion lacks the namespace", standaloneNamespace: "prod", itemVersion: extensions, namespace: "prod", want: "standalone"},
	}
	for _, tt := range tests {
		for _, listFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, List first %t", tt.name, listFirst), func(t *testing.T) {
				manifest, standalone, item := mixedWorkloads(apps, tt.standaloneNamespace, tt.itemVersion, tt.itemNamespace, listFirst)
				got, ok := newWorkloadResolverFor(t, manifest).FindWorkload(apps, "Deployment", "demo", tt.namespace)
				switch tt.want {
				case "standalone":
					require.True(t, ok)
					assert.Equal(t, standalone, got)
				case "item":
					require.True(t, ok)
					assert.Equal(t, item, got)
				default:
					assert.False(t, ok, "found %v", got)
				}
			})
		}
	}
}

// An apiVersion that is no string, as a template action reads, must not hide
// a document that is found by its kind and name.
func TestFindWorkloadWithATemplatedAPIVersion(t *testing.T) {
	resolver := newWorkloadResolverFor(t, "apiVersion: {{ .Values.version }}\nkind: Deployment\nmetadata:\n  name: demo\n")
	_, ok := resolver.FindDocumentIndex("Deployment", "demo", "")
	assert.True(t, ok)
	_, ok = resolver.FindWorkload("apps/v1", "Deployment", "demo", "")
	assert.True(t, ok)
}

// anchoredItemsManifest has two Pods that share the containers of an anchor
// the first one defines.
const anchoredItemsManifest = `apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: a
  spec: &spec
    containers: &containers
    - name: c
      image: nginx:1
- apiVersion: v1
  kind: Pod
  metadata:
    name: b
  spec:
    <<: *spec
    hostNetwork: true
- apiVersion: v1
  kind: Pod
  metadata:
    name: c
  spec:
    containers: *containers
`

func rawWorkload(t *testing.T, resolver *PathLocationResolver, name string) map[string]any {
	t.Helper()
	workload, ok := resolver.FindWorkload("v1", "Pod", name, "")
	require.True(t, ok)
	raw, err := resolver.RawWorkload(workload)
	require.NoError(t, err)
	return raw
}

// The document is decoded once for all of its items, so an item is returned as
// a copy: changing it changes neither a later read of it nor another item that
// shares an anchor with it.
func TestRawWorkloadReturnsACopy(t *testing.T) {
	resolver := newWorkloadResolverFor(t, anchoredItemsManifest)
	containers := []any{map[string]any{"name": "c", "image": "nginx:1"}}
	want := map[string]map[string]any{
		"a": {"containers": containers},
		"b": {"containers": containers, "hostNetwork": true},
		"c": {"containers": containers},
	}

	for _, changed := range []string{"a", "b", "c"} {
		raw := rawWorkload(t, resolver, changed)
		raw["kind"] = "changed"
		raw["metadata"].(map[string]any)["name"] = "changed"
		spec := raw["spec"].(map[string]any)
		spec["containers"].([]any)[0].(map[string]any)["image"] = "changed"
		spec["containers"].([]any)[0] = nil
		spec["added"] = true

		for name, spec := range want {
			assert.Equal(t, map[string]any{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata":   map[string]any{"name": name},
				"spec":       spec,
			}, rawWorkload(t, resolver, name), "%s after a change to %s", name, changed)
		}
	}
}

// Items keep reading as they were written when paths are resolved in the
// document, by several goroutines and before any item was read.
func TestRawWorkloadWhileResolving(t *testing.T) {
	resolver := newWorkloadResolverFor(t, anchoredItemsManifest)
	_, err := resolver.ResolveWorkloadLocation("spec.securityContext.runAsNonRoot", WorkloadDocument{Document: 0, Items: []int{0}})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			raw, err := resolver.RawWorkload(WorkloadDocument{Document: 0, Items: []int{0}})
			assert.NoError(t, err)
			assert.NotContains(t, raw["spec"], "securityContext")
			raw["spec"] = nil
		})
	}
	wg.Wait()
}

// A templated apiVersion doesn't say what it renders to, so the namespace alone
// tells such workloads apart. One written out still has to be the rendered one.
func TestFindWorkloadAmongTemplatedAPIVersions(t *testing.T) {
	deployment := func(apiVersion, namespace string) string {
		return "apiVersion: " + apiVersion + "\nkind: Deployment\nmetadata:\n  name: demo\n  namespace: " + namespace + "\n"
	}
	item := func(apiVersion, namespace string) string {
		return "apiVersion: v1\nkind: List\nitems:\n- apiVersion: " + apiVersion + "\n  kind: Deployment\n  metadata:\n    name: demo\n    namespace: " + namespace + "\n"
	}
	first, second := WorkloadDocument{Document: 0}, WorkloadDocument{Document: 1}
	for _, templated := range []string{"{{ .Values.version }}", `"{{ .Values.version }}"`, `'{{ include "chart.version" . }}'`} {
		tests := []struct {
			name      string
			documents []string
			want      *WorkloadDocument
		}{
			{name: "both templated", documents: []string{deployment(templated, "prod"), deployment(templated, "dev")}, want: &first},
			{name: "both templated, the other first", documents: []string{deployment(templated, "dev"), deployment(templated, "prod")}, want: &second},
			{name: "the other one is written out", documents: []string{deployment("apps/v1", "dev"), deployment(templated, "prod")}, want: &second},
			{name: "next to another apiVersion in the namespace", documents: []string{deployment("extensions/v1beta1", "prod"), deployment(templated, "prod")}, want: &second},
			{name: "either could be in the namespace", documents: []string{deployment("apps/v1", "prod"), deployment(templated, "prod")}},
			{name: "both templated in the namespace", documents: []string{deployment(templated, "prod"), deployment(templated, "prod")}},
			{name: "neither is in the namespace", documents: []string{deployment(templated, "dev"), deployment(templated, "qa")}},
		}
		for _, tt := range tests {
			t.Run(templated+" "+tt.name, func(t *testing.T) {
				got, ok := newWorkloadResolverFor(t, strings.Join(tt.documents, "---\n")).FindWorkload("apps/v1", "Deployment", "demo", "prod")
				if tt.want == nil {
					assert.False(t, ok, "found %v", got)
					return
				}
				require.True(t, ok)
				assert.Equal(t, *tt.want, got)
			})
		}
	}

	t.Run("an item of a List", func(t *testing.T) {
		got, ok := newWorkloadResolverFor(t, deployment("apps/v1", "dev")+"---\n"+item(`"{{ .Values.version }}"`, "prod")).FindWorkload("apps/v1", "Deployment", "demo", "prod")
		require.True(t, ok)
		assert.Equal(t, WorkloadDocument{Document: 1, Items: []int{0}}, got)
	})
}
