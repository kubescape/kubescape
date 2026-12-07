package locationresolver

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/kubescape/v4/internal/jsonstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func onlineBoutiquePath() string {
	o, _ := os.Getwd()
	return filepath.Join(filepath.Dir(o), "..", "..", "..", "examples", "online-boutique")
}

func TestResolveLocation(t *testing.T) {
	yamlFilePath := filepath.Join(onlineBoutiquePath(), "adservice.yaml")
	fixPathToExpectedLineAndColumn := map[string]Location{
		"spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem=true":        {Line: 31, Column: 9},
		"spec.template.spec.containers[0].securityContext.runAsNonRoot=true":                  {Line: 31, Column: 9},
		"spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation=false":     {Line: 31, Column: 9},
		"spec.template.spec.containers[0].securityContext.capabilities.drop=NET_RAW":          {Line: 31, Column: 9},
		"spec.template.spec.containers[0].securityContext.seLinuxOptions=YOUR_VALUE":          {Line: 31, Column: 9},
		"spec.template.spec.containers[0].securityContext.seccompProfile=YOUR_VALUE":          {Line: 31, Column: 9},
		"spec.template.spec.securityContext.runAsNonRoot=true":                                {Line: 28, Column: 7},
		"spec.template.spec.securityContext.allowPrivilegeEscalation=false":                   {Line: 28, Column: 7},
		"spec.template.spec.containers[0].securityContext.seccompProfile.type=RuntimeDefault": {Line: 31, Column: 9},
		"spec.template.spec.containers[0].image":                                              {Line: 32, Column: 16},
		"spec.template.spec.containers[0].seccompProfile=YOUR_VALUE":                          {Line: 31, Column: 9},
		"spec.template.spec.containers[0].seLinuxOptions=YOUR_VALUE":                          {Line: 31, Column: 9},
		"spec.template.spec.containers[0].capabilities.drop=YOUR_VALUE":                       {Line: 31, Column: 9},
		"metadata.namespace=YOUR_NAMESPACE":                                                   {Line: 18, Column: 3},
		"metadata.labels=YOUR_VALUE":                                                          {Line: 18, Column: 3},
		"spec.template.metadata.labels=YOUR_VALUE":                                            {Line: 26, Column: 9},
		"spec.template.spec.containers[0].resources.limits.cpu=YOUR_VALUE":                    {Line: 49, Column: 18},
	}

	resolver, _ := NewPathLocationResolver(yamlFilePath)

	for fixPath := range fixPathToExpectedLineAndColumn {
		location, err := resolver.ResolveLocation(fixPath, 100000)
		assert.Contains(t, err.Error(), "node index [100000] out of range ")
		assert.Empty(t, location)
	}

	// Negative node indices must be rejected, not passed to the slice.
	for fixPath := range fixPathToExpectedLineAndColumn {
		location, err := resolver.ResolveLocation(fixPath, -1)
		assert.Contains(t, err.Error(), "node index [-1] out of range ")
		assert.Empty(t, location)
	}

	for fixPath, expected := range fixPathToExpectedLineAndColumn {
		location, err := resolver.ResolveLocation(fixPath, 0)
		assert.NoError(t, err)

		assert.Equalf(t, expected.Line, location.Line, "fixPath %s, expected line: %d, actual line: %d", fixPath, expected.Line, location.Line)
		assert.Equalf(t, expected.Column, location.Column, "fixPath %s, expected column: %d, actual column: %d", fixPath, expected.Column, location.Column)
	}

	fixPathToExpectedLineAndColumn = map[string]Location{
		"metadata.namespace=YOUR_NAMESPACE": {Line: 65, Column: 3},
		"metadata.labels=YOUR_VALUE":        {Line: 65, Column: 3},
	}

	for fixPath, expected := range fixPathToExpectedLineAndColumn {
		location, err := resolver.ResolveLocation(fixPath, 1)
		assert.NoError(t, err)

		assert.Equalf(t, expected.Line, location.Line, "fixPath %s, expected line: %d, actual line: %d", fixPath, expected.Line, location.Line)
		assert.Equalf(t, expected.Column, location.Column, "fixPath %s, expected column: %d, actual column: %d", fixPath, expected.Column, location.Column)
	}
	// A string that is not a path is refused rather than resolved: its spaces
	// are outside the key alphabet, so it is reported as malformed instead of
	// being looked up as a key that happens not to exist.
	location, err := resolver.ResolveLocation("some invalid string as an input", 0)
	assert.ErrorIs(t, err, pathparse.ErrMalformedPath)
	assert.Equal(t, Location{}, location)
}

func TestResolveLocation_ZeroCandidateNodesDoesNotPanic(t *testing.T) {
	yamlFilePath := filepath.Join(onlineBoutiquePath(), "adservice.yaml")
	resolver, err := NewPathLocationResolver(yamlFilePath)
	assert.NoError(t, err)

	// traversing into a scalar yields zero candidate nodes, which previously
	// caused a nil pointer dereference panic on candidateNodes.Back().
	assert.NotPanics(t, func() {
		location, err := resolver.ResolveLocation("metadata.name.foo=1", 0)
		assert.NoError(t, err)
		assert.Equal(t, Location{Line: 18, Column: 9}, location)
	})
}

func TestFixPathToValidYamlExpression(t *testing.T) {
	tests := []struct {
		name    string
		fixPath string
		want    string
	}{
		{
			name:    "path with no value is prefixed only",
			fixPath: "spec.template.spec.containers[0].image",
			want:    `.["spec"]["template"]["spec"]["containers"][0]["image"]`,
		},
		{
			name:    "value is stripped",
			fixPath: "spec.template.spec.containers[0].securityContext.privileged=true",
			want:    `.["spec"]["template"]["spec"]["containers"][0]["securityContext"]["privileged"]`,
		},
		{
			name:    "placeholder value is stripped",
			fixPath: "spec.template.spec.containers[0].resources.limits.cpu=YOUR_VALUE",
			want:    `.["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["cpu"]`,
		},
		{
			// The CIS control-plane rules emit flag-style fix values that themselves
			// contain "=". Splitting on the last "=" leaves "--anonymous-auth" glued
			// to the path and yields an expression yq cannot evaluate.
			name:    "flag-style value containing = is fully stripped",
			fixPath: "spec.containers[0].command[3]=--anonymous-auth=false",
			want:    `.["spec"]["containers"][0]["command"][3]`,
		},
		{
			name:    "value with multiple = is fully stripped",
			fixPath: "spec.containers[0].command[0]=--enable-admission-plugins=NodeRestriction",
			want:    `.["spec"]["containers"][0]["command"][0]`,
		},
		{
			name:    "value containing = and a path separator is fully stripped",
			fixPath: "spec.containers[0].command[1]=--encryption-provider-config=/etc/kubernetes/enc.yaml",
			want:    `.["spec"]["containers"][0]["command"][1]`,
		},
		{
			name:    "empty value after separator",
			fixPath: "metadata.namespace=",
			want:    `.["metadata"]["namespace"]`,
		},
		{
			name:    "empty input",
			fixPath: "",
			want:    ".",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, FixPathToValidYamlExpression(tt.fixPath))
		})
	}
}

func TestPathLocationResolver_NonExistentYaml(t *testing.T) {
	yamlFilePath := filepath.Join(onlineBoutiquePath(), "adservice_invalid.yaml")
	resolver, err := NewPathLocationResolver(yamlFilePath)
	assert.Nil(t, resolver)
	assert.NotNil(t, err)
}

func TestPathLocationResolver_InvalidYaml(t *testing.T) {
	yamlFilePath := filepath.Join(onlineBoutiquePath(), "invalid.yaml")
	resolver, err := NewPathLocationResolver(yamlFilePath)
	assert.Nil(t, resolver)
	assert.NotNil(t, err)
}

func TestNewPathLocationResolver_OversizedManifestRejected(t *testing.T) {
	t.Setenv(maxFileSizeEnvVar, "")
	dir := t.TempDir()
	filePath := filepath.Join(dir, "oversized.yaml")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(defaultMaxFileSize+1))
	require.NoError(t, f.Close())

	resolver, err := NewPathLocationResolver(filePath)
	assert.Nil(t, resolver)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrManifestTooLarge)
}

func TestNewPathLocationResolver_NonRegularManifestRejected(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		dir := t.TempDir()
		symlink := filepath.Join(dir, "dev_null.yaml")
		require.NoError(t, os.Symlink("/dev/null", symlink))

		resolver, err := NewPathLocationResolver(symlink)
		assert.Nil(t, resolver)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrManifestNotRegular)
	}
}

func TestNewPathLocationResolver_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	resolver, err := NewPathLocationResolver(dir)
	assert.Nil(t, resolver)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrManifestNotRegular)
}

func TestNewPathLocationResolver_MaxFileSizeEnvVar(t *testing.T) {
	const validYAML = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\n"

	t.Run("lower override rejects manifest", func(t *testing.T) {
		t.Setenv(maxFileSizeEnvVar, "10")
		dir := t.TempDir()
		filePath := filepath.Join(dir, "test.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(validYAML), 0o600)) // len > 10

		resolver, err := NewPathLocationResolver(filePath)
		assert.Nil(t, resolver)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrManifestTooLarge)
	})

	t.Run("higher override permits manifest", func(t *testing.T) {
		t.Setenv(maxFileSizeEnvVar, "1000")
		dir := t.TempDir()
		filePath := filepath.Join(dir, "test.yaml")
		require.NoError(t, os.WriteFile(filePath, []byte(validYAML), 0o600))

		resolver, err := NewPathLocationResolver(filePath)
		require.NoError(t, err)
		assert.NotNil(t, resolver)
	})
}

func TestNewPathLocationResolver_MaxInt64FallsBackToDefault(t *testing.T) {
	t.Setenv(maxFileSizeEnvVar, "9223372036854775807")
	assert.Equal(t, int64(defaultMaxFileSize), getMaxFileSize(), "math.MaxInt64 must fall back to default to avoid overflow")

	dir := t.TempDir()
	filePath := filepath.Join(dir, "valid.yaml")
	require.NoError(t, os.WriteFile(filePath, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\n"), 0o600))

	resolver, err := NewPathLocationResolver(filePath)
	require.NoError(t, err)
	assert.NotNil(t, resolver)
}

func TestGetMaxFileSize_InvalidFallback(t *testing.T) {
	t.Run("non-numeric value falls back to default", func(t *testing.T) {
		t.Setenv(maxFileSizeEnvVar, "invalid")
		assert.Equal(t, int64(defaultMaxFileSize), getMaxFileSize())
	})

	t.Run("negative value falls back to default", func(t *testing.T) {
		t.Setenv(maxFileSizeEnvVar, "-100")
		assert.Equal(t, int64(defaultMaxFileSize), getMaxFileSize())
	})

	t.Run("zero value falls back to default", func(t *testing.T) {
		t.Setenv(maxFileSizeEnvVar, "0")
		assert.Equal(t, int64(defaultMaxFileSize), getMaxFileSize())
	})
}

// The scanner numbers a file's workloads ("<path>:<n>"), skipping documents that
// yield none, so the location of a workload after an empty or comment-only
// document is in its own document, not the one before it.
func TestResolveLocationOfAWorkloadAfterADocumentWithout(t *testing.T) {
	pod := func(name, image string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\nspec:\n  containers:\n  - name: c\n    image: " + image + "\n"
	}
	for name, between := range map[string]string{
		"an empty document":       "---\n---\n",
		"a comment-only document": "---\n# disabled\n---\n",
		"a values-style document": "---\nreplicaCount: 1\n---\n",
	} {
		t.Run(name, func(t *testing.T) {
			content := pod("a", "a-image") + between + pod("b", "b-image")
			resolver := newWorkloadResolverFor(t, content)

			location, err := resolver.ResolveLocation("spec.containers[0].image", 1)

			require.NoError(t, err)
			require.Positive(t, location.Line)
			lines := strings.Split(content, "\n")
			assert.Equal(t, "    image: b-image", lines[location.Line-1], "line %d", location.Line)
		})
	}
}

// A file without workloads is still indexed by document, and a workload inside
// a List has no document of its own to point into.
func TestResolveLocationWithoutWorkloadsAndInAList(t *testing.T) {
	location, err := newWorkloadResolverFor(t, "a: 1\n---\nb: 2\n").ResolveLocation("b", 1)
	require.NoError(t, err)
	assert.Equal(t, 3, location.Line)

	list := "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: x\n"
	_, err = newWorkloadResolverFor(t, list).ResolveLocation("metadata.name", 0)
	assert.ErrorContains(t, err, "inside a List")

	// Nor has a workload of a file the loader splits differently from the
	// decoder, here at lone CR line breaks.
	loneCR := "values: true\r---\rapiVersion: v1\rkind: Pod\rmetadata:\r  name: a\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n"
	_, err = newWorkloadResolverFor(t, loneCR).ResolveLocation("metadata.name", 0)
	assert.ErrorContains(t, err, "the loader reads")
}

// newWorkloadResolverFor is newResolverFor indexed by workload, as the
// consumers of scan results make it.
func newWorkloadResolverFor(t *testing.T, manifest string) *PathLocationResolver {
	t.Helper()
	path := filepath.Join(t.TempDir(), "d.yaml")
	require.NoError(t, os.WriteFile(path, []byte(manifest), 0o600))
	resolver, err := NewPathLocationResolver(path, IndexedByWorkload(cautils.WorkloadDocuments))
	require.NoError(t, err)
	return resolver
}

func TestFindDocumentIndexAndRawDocument(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: prod
spec:
  replicas: 1
---
apiVersion: v1
kind: Service
metadata:
  name: demo
  namespace: prod
spec:
  ports:
  - port: 80
`
	path := filepath.Join(t.TempDir(), "multi.yaml")
	require.NoError(t, os.WriteFile(path, []byte(manifest), 0o600))

	resolver, err := NewPathLocationResolver(path)
	require.NoError(t, err)
	assert.Equal(t, 2, resolver.DocumentCount())

	// Exact match on Deployment demo
	idx, ok := resolver.FindDocumentIndex("Deployment", "demo", "prod")
	assert.True(t, ok)
	assert.Equal(t, 0, idx)

	// Exact match on Service demo
	idx, ok = resolver.FindDocumentIndex("Service", "demo", "prod")
	assert.True(t, ok)
	assert.Equal(t, 1, idx)

	// Non-matching kind
	_, ok = resolver.FindDocumentIndex("ConfigMap", "demo", "prod")
	assert.False(t, ok)

	// Non-matching name
	_, ok = resolver.FindDocumentIndex("Deployment", "other", "prod")
	assert.False(t, ok)

	// RawDocument on valid doc
	raw, err := resolver.RawDocument(0)
	require.NoError(t, err)
	assert.Equal(t, "Deployment", raw["kind"])
	spec, ok := raw["spec"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, 1, spec["replicas"])

	// RawDocument out of range
	_, err = resolver.RawDocument(5)
	assert.Error(t, err)
}

func TestResolveDocumentLocation_LeadingCommentDocument(t *testing.T) {
	for name, manifest := range map[string]string{
		"leading non-workload document": `values: 1
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: prod
spec:
  replicas: 1
---
apiVersion: v1
kind: Service
metadata:
  name: demo
  namespace: prod
spec:
  ports:
  - port: 80
`,
		"preceding comment document between workloads": `apiVersion: v1
kind: Service
metadata:
  name: frontend
  namespace: prod
---
# comment-only document
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: prod
spec:
  replicas: 1
`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.yaml")
			require.NoError(t, os.WriteFile(path, []byte(manifest), 0o600))

			resolver, err := NewPathLocationResolver(path, IndexedByWorkload(cautils.WorkloadDocuments))
			require.NoError(t, err)

			idx, ok := resolver.FindDocumentIndex("Deployment", "demo", "prod")
			require.True(t, ok)
			// Target is at document index 1 in the first case, and 2 in the second case.
			// Because a document without a workload precedes it, document index != workload index.
			require.Greater(t, idx, 0)

			// ResolveDocumentLocation resolves directly by docIndex without remapping through workloadDocuments
			loc, err := resolver.ResolveDocumentLocation("spec.replicas", idx)
			require.NoError(t, err)
			assert.Positive(t, loc.Line)

			// ResolveLocation called with docIndex would misattribute or fail because docIndex != workload index.
			// ResolveDocumentLocation must resolve the exact line of spec.replicas.
			lines := strings.Split(manifest, "\n")
			assert.Equal(t, "  replicas: 1", lines[loc.Line-1])
		})
	}
}

// JSON objects written one after another, as `jq '.items[]'` prints them, are
// one workload each for the scanner. Each finding must point into its own object.
func TestResolveLocationInAJSONStream(t *testing.T) {
	pod := func(name, image string) string {
		return `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `"},"spec":{"containers":[{"name":"c","image":"` + image + `"}]}}`
	}
	pretty := func(name, image string) string {
		return strings.ReplaceAll(pod(name, image), ",", ",\n  ")
	}
	// The YAML decoder also breaks lines at U+0085, U+2028 and U+2029, even
	// inside a string, but they don't start a new line of the file.
	separators := func(name, image string) string {
		return strings.Replace(pod(name, image), `"metadata":{`, `"metadata":{"annotations":{"note":"1`+" "+`2`+" "+`3`+"\u0085"+`4"},`, 1)
	}
	tests := map[string]string{
		"one object per line":         pod("a", "a-image") + "\n" + pod("b", "b-image") + "\n",
		"pretty printed objects":      pretty("a", "a-image") + "\n" + pretty("b", "b-image") + "\n",
		"objects on the same line":    pod("ä", "a-image") + " " + pod("b", "b-image") + "\n",
		"CRLF line breaks":            strings.ReplaceAll(pretty("a", "a-image")+"\n"+pretty("b", "b-image")+"\n", "\n", "\r\n"),
		"leading blank lines and BOM": "\xef\xbb\xbf\n\n" + pod("a", "a-image") + "\n" + pod("b", "b-image") + "\n",
		"line separators in strings":  separators("a", "a-image") + "\n" + separators("b", "b-image") + "\n",
		"line separators, pretty":     strings.ReplaceAll(separators("a", "a-image")+"\n"+separators("b", "b-image")+"\n", ",", ",\n  "),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			resolver := newWorkloadResolverFor(t, content)
			lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(content, "\xef\xbb\xbf"), "\r\n", "\n"), "\n")
			for workload, image := range []string{"a-image", "b-image"} {
				location, err := resolver.ResolveLocation("spec.containers[0].image", workload)
				require.NoError(t, err)
				require.Positive(t, location.Line)
				require.Positive(t, location.Column)
				line := []rune(lines[location.Line-1])
				require.LessOrEqual(t, location.Column, len(line), "line %d", location.Line)
				assert.True(t, strings.HasPrefix(string(line[location.Column-1:]), `"`+image+`"`),
					"workload %d resolves to line %d column %d: %q", workload, location.Line, location.Column, string(line))
			}

			// A fix checks it edits the right object by its kind and name.
			index, ok := resolver.FindDocumentIndex("Pod", "b", "")
			require.True(t, ok)
			assert.Equal(t, 1, index)
		})
	}
}

func TestResolveLocationInNewlineHeavyJSONStream(t *testing.T) {
	const blankLines = 4 << 20 // 4,194,304 newlines immediately after '{'
	podTail := `"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"},"spec":{"containers":[{"name":"c","image":"first-image"}]}}`
	secondPod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"second"},"spec":{"containers":[{"name":"c","image":"second-image"}]}}`
	blank := strings.Repeat("\n", blankLines)

	tests := []struct {
		name              string
		content           string
		wantFirstLine     int
		wantFirstImage    string
		wantSecondLine    int
		wantSecondImage   string
		maxTotalAllocByte uint64
	}{
		{
			name:              "plain 4MiB blank lines",
			content:           "{" + blank + podTail + "\n" + secondPod + "\n",
			wantFirstLine:     blankLines + 1,
			wantFirstImage:    "first-image",
			wantSecondLine:    blankLines + 2,
			wantSecondImage:   "second-image",
			maxTotalAllocByte: 150 << 20, // ~46 MiB standard / ~71 MiB -race vs ~368 MiB with dense per-line table
		},
		{
			name:              "4MiB blank lines plus Unicode line separators",
			content:           "{" + blank + strings.Replace(podTail, `"metadata":{`, `"metadata":{"annotations":{"note":"1`+"\u2028"+`2`+"\u2029"+`3`+"\u0085"+`4"},`, 1) + "\n" + secondPod + "\n",
			wantFirstLine:     blankLines + 1,
			wantFirstImage:    "first-image",
			wantSecondLine:    blankLines + 2,
			wantSecondImage:   "second-image",
			maxTotalAllocByte: 150 << 20,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "heavy.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))

			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)

			resolver, err := NewPathLocationResolver(path)
			require.NoError(t, err)

			runtime.ReadMemStats(&after)
			allocated := after.TotalAlloc - before.TotalAlloc
			t.Logf("%s: TotalAlloc = %d bytes (%.1f MiB)", tc.name, allocated, float64(allocated)/(1<<20))
			assert.Less(t, allocated, tc.maxTotalAllocByte,
				"newline-heavy JSON stream should not allocate a per-line coordinate table")

			loc0, err := resolver.ResolveLocation("spec.containers[0].image", 0)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFirstLine, loc0.Line)
			lines := strings.Split(tc.content, "\n")
			line0 := []rune(lines[loc0.Line-1])
			require.LessOrEqual(t, loc0.Column, len(line0))
			assert.True(t, strings.HasPrefix(string(line0[loc0.Column-1:]), `"`+tc.wantFirstImage+`"`),
				"first Pod resolved to line %d col %d: %q", loc0.Line, loc0.Column, string(line0))

			loc1, err := resolver.ResolveLocation("spec.containers[0].image", 1)
			require.NoError(t, err)
			assert.Equal(t, tc.wantSecondLine, loc1.Line)
			line1 := []rune(lines[loc1.Line-1])
			require.LessOrEqual(t, loc1.Column, len(line1))
			assert.True(t, strings.HasPrefix(string(line1[loc1.Column-1:]), `"`+tc.wantSecondImage+`"`),
				"second Pod resolved to line %d col %d: %q", loc1.Line, loc1.Column, string(line1))
		})
	}

	t.Run("concurrent resolution memory bound", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "heavy-concurrent.yaml")
		content := "{" + blank + podTail + "\n" + secondPod + "\n"
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		const workers = 4
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)

		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resolver, err := NewPathLocationResolver(path)
				if err != nil {
					errs <- err
					return
				}
				loc, err := resolver.ResolveLocation("spec.containers[0].image", 0)
				if err != nil {
					errs <- err
					return
				}
				if loc.Line != blankLines+1 {
					errs <- assert.AnError
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}

		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("concurrent (%d workers): TotalAlloc = %d bytes (%.1f MiB), HeapAlloc = %.1f MiB",
			workers, allocated, float64(allocated)/(1<<20), float64(after.HeapAlloc)/(1<<20))
		assert.Less(t, allocated, uint64(500<<20),
			"concurrent resolution of newline-heavy JSON streams should stay bounded")
	})
}

func TestDecoderLineMapSparseEquivalence(t *testing.T) {
	// Reference dense line-start builder matching the original per-line algorithm.
	denseLineStarts := func(obj jsonstream.Object) [][2]int {
		line, col := obj.Line, obj.Column
		starts := [][2]int{{line, col}}
		data := obj.Data
		for i := 0; i < len(data); {
			r, size := utf8.DecodeRune(data[i:])
			i += size
			switch r {
			case '\r', '\n':
				if r == '\r' && i < len(data) && data[i] == '\n' {
					i++
				}
				line, col = line+1, 1
				starts = append(starts, [2]int{line, col})
			case '\u0085', '\u2028', '\u2029':
				col++
				starts = append(starts, [2]int{line, col})
			default:
				col++
			}
		}
		return starts
	}

	cases := []struct {
		name     string
		obj      jsonstream.Object
		maxSpans int
	}{
		{
			name:     "same-line object without Unicode separators uses constant space",
			obj:      jsonstream.Object{Line: 3, Column: 15, Data: []byte("{\n\"a\":\"é\"\r\n\"b\":1\r\"c\":2}")},
			maxSpans: 0,
		},
		{
			name:     "same-line object with Unicode separators, CRLF, lone CR, and blank lines",
			obj:      jsonstream.Object{Line: 2, Column: 9, Data: []byte("{\"a\":\"x\u0085y\u2028z\u2029w\"}" + strings.Repeat("\n", 500) + "\r\n{\"b\":\"\u2028\"}\r{\"c\":1}")},
			maxSpans: 10,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := newDecoderLineMap(tc.obj)
			assert.LessOrEqual(t, len(got.spans), tc.maxSpans, "expected sparse span count")

			want := denseLineStarts(tc.obj)
			for decLine, expectedStart := range want {
				for _, nodeCol := range []int{1, 4, 12} {
					gotLine, gotCol := got.mapPosition(decLine+1, nodeCol)
					assert.Equal(t, expectedStart[0], gotLine, "decLine=%d nodeCol=%d", decLine+1, nodeCol)
					assert.Equal(t, expectedStart[1]+nodeCol-1, gotCol, "decLine=%d nodeCol=%d", decLine+1, nodeCol)
				}
			}
		})
	}
}
