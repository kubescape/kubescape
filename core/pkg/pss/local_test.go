package pss

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLocalWorkloads_SingleFile(t *testing.T) {
	yamlContent := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-dep
  namespace: prod
spec:
  template:
    spec:
      containers:
      - name: nginx
        image: nginx:alpine
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "dep.yaml")
	require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

	objs, err := ParseLocalWorkloads([]string{filePath})
	require.NoError(t, err)
	require.Len(t, objs, 1)
	assert.Equal(t, "Deployment", objs[0].GetKind())
	assert.Equal(t, "nginx-dep", objs[0].GetName())
	assert.Equal(t, "prod", objs[0].GetNamespace())
}

func TestParseLocalWorkloads_MultiDoc(t *testing.T) {
	yamlContent := `
apiVersion: v1
kind: Service
metadata:
  name: my-service
spec:
  ports:
  - port: 80
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
spec:
  template:
    spec:
      containers:
      - name: web
        image: web:latest
---
# empty doc

---
apiVersion: v1
kind: Pod
metadata:
  name: standalone-pod
spec:
  containers:
  - name: box
    image: busybox
`
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "multi.yaml")
	require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

	objs, err := ParseLocalWorkloads([]string{filePath})
	require.NoError(t, err)
	// Service and empty doc should be skipped, only Deployment and Pod kept
	require.Len(t, objs, 2)
	assert.Equal(t, "Deployment", objs[0].GetKind())
	assert.Equal(t, "web-app", objs[0].GetName())
	assert.Equal(t, "Pod", objs[1].GetKind())
	assert.Equal(t, "standalone-pod", objs[1].GetName())
}

func TestParseLocalWorkloads_Directory(t *testing.T) {
	tmpDir := t.TempDir()

	file1 := filepath.Join(tmpDir, "dep.yaml")
	file2 := filepath.Join(tmpDir, "pod.json")
	file3 := filepath.Join(tmpDir, "notes.txt")

	require.NoError(t, os.WriteFile(file1, []byte(`
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: my-stateful
spec:
  template:
    spec:
      containers:
      - name: db
        image: postgres
`), 0600))

	require.NoError(t, os.WriteFile(file2, []byte(`{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {"name": "json-pod"},
  "spec": {
    "containers": [{"name": "c", "image": "redis"}]
  }
}`), 0600))

	require.NoError(t, os.WriteFile(file3, []byte("Just some plain text"), 0600))

	objs, err := ParseLocalWorkloads([]string{tmpDir})
	require.NoError(t, err)
	require.Len(t, objs, 2)

	kinds := []string{objs[0].GetKind(), objs[1].GetKind()}
	assert.Contains(t, kinds, "StatefulSet")
	assert.Contains(t, kinds, "Pod")
}

func TestParseLocalWorkloads_InvalidYAML(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "bad.yaml")
	require.NoError(t, os.WriteFile(filePath, []byte(":: bad yaml ::"), 0600))

	_, err := ParseLocalWorkloads([]string{filePath})
	assert.Error(t, err)
}

func TestParseLocalWorkloads_NonExistent(t *testing.T) {
	_, err := ParseLocalWorkloads([]string{"/non/existent/file.yaml"})
	assert.Error(t, err)
}

func TestParseLocalWorkloadsFromReader(t *testing.T) {
	content := `
apiVersion: batch/v1
kind: Job
metadata:
  name: batch-job
spec:
  template:
    spec:
      containers:
      - name: worker
        image: worker:v1
`
	objs, err := ParseLocalWorkloadsFromReader(strings.NewReader(content), "stdin")
	require.NoError(t, err)
	require.Len(t, objs, 1)
	assert.Equal(t, "Job", objs[0].GetKind())
	assert.Equal(t, "batch-job", objs[0].GetName())
}

type repeatingByteReader struct {
	byteVal byte
}

func (r repeatingByteReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = r.byteVal
	}
	return len(p), nil
}

func TestParseLocalWorkloadsFromReader_OversizedInputRejected(t *testing.T) {
	reader := io.LimitReader(repeatingByteReader{byteVal: ' '}, maxWorkloadBytes+10)
	_, err := ParseLocalWorkloadsFromReader(reader, "stdin")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrWorkloadTooLarge)
	assert.Contains(t, err.Error(), "stdin")
}

func TestParseLocalWorkloads_OversizedFileRejected(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "oversized.yaml")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxWorkloadBytes+1))
	require.NoError(t, f.Close())

	_, err = ParseLocalWorkloads([]string{filePath})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrWorkloadTooLarge)
}

func TestParseLocalWorkloads_NonRegularFileRejected(t *testing.T) {
	// /dev/null is a character device, not a regular file
	if _, err := os.Stat("/dev/null"); err == nil {
		_, err := ParseLocalWorkloads([]string{"/dev/null"})
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrWorkloadNotRegular)
	}
}

func TestParseLocalWorkloads_ListEnvelopes(t *testing.T) {
	t.Run("generic List with Pod and non-workload", func(t *testing.T) {
		yamlContent := `
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Service
  metadata:
    name: svc-1
- apiVersion: v1
  kind: Pod
  metadata:
    name: pod-in-list
  spec:
    containers:
    - name: c1
      image: nginx
`
		tmpDir := t.TempDir()
		filePath := filepath.Join(tmpDir, "list.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

		objs, err := ParseLocalWorkloads([]string{filePath})
		require.NoError(t, err)
		require.Len(t, objs, 1)
		assert.Equal(t, "Pod", objs[0].GetKind())
		assert.Equal(t, "pod-in-list", objs[0].GetName())
	})

	t.Run("typed PodList restores item kind and apiVersion", func(t *testing.T) {
		yamlContent := `
apiVersion: v1
kind: PodList
items:
- metadata:
    name: pod-in-podlist
  spec:
    containers:
    - name: c1
      image: nginx
`
		tmpDir := t.TempDir()
		filePath := filepath.Join(tmpDir, "podlist.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

		objs, err := ParseLocalWorkloads([]string{filePath})
		require.NoError(t, err)
		require.Len(t, objs, 1)
		assert.Equal(t, "Pod", objs[0].GetKind())
		assert.Equal(t, "v1", objs[0].GetAPIVersion())
		assert.Equal(t, "pod-in-podlist", objs[0].GetName())
	})

	t.Run("named CR with List suffix is not treated as list envelope", func(t *testing.T) {
		yamlContent := `
apiVersion: example.com/v1
kind: AllowList
metadata:
  name: my-allowlist
spec:
  items:
  - allowed: true
`
		tmpDir := t.TempDir()
		filePath := filepath.Join(tmpDir, "allowlist.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

		objs, err := ParseLocalWorkloads([]string{filePath})
		require.NoError(t, err)
		// AllowList is not a supported workload kind and has identity, so it is skipped
		assert.Empty(t, objs)
	})

	t.Run("malformed List envelope returns error", func(t *testing.T) {
		yamlContent := `
apiVersion: v1
kind: List
items: not-an-array
`
		tmpDir := t.TempDir()
		filePath := filepath.Join(tmpDir, "bad-list.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

		_, err := ParseLocalWorkloads([]string{filePath})
		assert.Error(t, err)
		assert.ErrorContains(t, err, "items must be an array")
	})

	t.Run("nested List expands recursively", func(t *testing.T) {
		yamlContent := `
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: PodList
  items:
  - metadata:
      name: nested-pod
    spec:
      containers:
      - name: c1
        image: nginx
`
		tmpDir := t.TempDir()
		filePath := filepath.Join(tmpDir, "nested.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(yamlContent), 0600))

		objs, err := ParseLocalWorkloads([]string{filePath})
		require.NoError(t, err)
		require.Len(t, objs, 1)
		assert.Equal(t, "Pod", objs[0].GetKind())
		assert.Equal(t, "nested-pod", objs[0].GetName())
	})
}

func encodePSSUTF16WithBOM(text string, order binary.ByteOrder) []byte {
	units := append([]uint16{0xFEFF}, utf16.Encode([]rune(text))...)
	out := make([]byte, len(units)*2)
	for i, u := range units {
		order.PutUint16(out[i*2:], u)
	}
	return out
}

func TestParseDocuments_BOMAndUTF16MultiDocument(t *testing.T) {
	multiDoc := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: first-pod\nspec:\n  containers:\n  - name: c1\n    image: nginx\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: second-deploy\nspec:\n  template:\n    spec:\n      containers:\n      - name: c2\n        image: busybox\n"

	cases := []struct {
		name string
		data []byte
	}{
		{name: "utf8 bom", data: append([]byte{0xEF, 0xBB, 0xBF}, []byte(multiDoc)...)},
		{name: "utf16le bom", data: encodePSSUTF16WithBOM(multiDoc, binary.LittleEndian)},
		{name: "utf16be bom", data: encodePSSUTF16WithBOM(multiDoc, binary.BigEndian)},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/file", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "multi.yaml")
			require.NoError(t, os.WriteFile(path, tc.data, 0o600))

			workloads, err := ParseLocalWorkloadSources([]string{path})
			require.NoError(t, err)
			require.Len(t, workloads, 2)
			assert.Equal(t, "first-pod", workloads[0].Object["metadata"].(map[string]any)["name"])
			assert.Equal(t, "second-deploy", workloads[1].Object["metadata"].(map[string]any)["name"])
			require.NotNil(t, workloads[0].Source)
			require.NotNil(t, workloads[1].Source)
			assert.Equal(t, 1, workloads[0].Source.Line)
			assert.Equal(t, 10, workloads[1].Source.Line)

			objs, err := ParseLocalWorkloads([]string{path})
			require.NoError(t, err)
			require.Len(t, objs, 2)
			assert.Equal(t, "first-pod", objs[0].GetName())
			assert.Equal(t, "second-deploy", objs[1].GetName())
		})

		t.Run(tc.name+"/stdin", func(t *testing.T) {
			workloads, err := parseDocuments(tc.data, "<stdin>", "")
			require.NoError(t, err)
			require.Len(t, workloads, 2)
			assert.Equal(t, "first-pod", workloads[0].Object["metadata"].(map[string]any)["name"])
			assert.Equal(t, "second-deploy", workloads[1].Object["metadata"].(map[string]any)["name"])
		})
	}

	t.Run("invalid utf16 rejected", func(t *testing.T) {
		_, err := parseDocuments([]byte{0xFF, 0xFE, 'a'}, "bad.yaml", "bad.yaml")
		require.Error(t, err)
		assert.ErrorIs(t, err, textencoding.ErrInvalidUTF16)
	})
}
