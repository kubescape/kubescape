package locationresolver

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/kubescape/v4/internal/jsonstream"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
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

func TestResolveLocationWorkloadIndexBounds(t *testing.T) {
	const mixed = "replicaCount: 1\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n"
	const extraDocument = "---\nmetadata:\n  name: values\n"

	for _, tt := range []struct {
		name    string
		content string
		index   int
		wantErr string
	}{
		{"at workload count", mixed, 2, "workload index [2] out of range [2]"},
		{"above workload count", mixed + extraDocument, 3, "workload index [3] out of range [2]"},
		{"negative", mixed, -1, "workload index [-1] out of range [2]"},
		{"very large", mixed, 1 << 30, "workload index [1073741824] out of range [2]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			location, precise, err := newWorkloadResolverFor(t, tt.content).ResolveLocationWithPrecision("metadata.name", tt.index)
			assert.EqualError(t, err, tt.wantErr)
			assert.Zero(t, location)
			assert.False(t, precise)
		})
	}

	resolver := newWorkloadResolverFor(t, mixed)
	first, err := resolver.ResolveLocation("metadata.name", 0)
	require.NoError(t, err)
	assert.Equal(t, 6, first.Line)

	last, err := resolver.ResolveLocation("metadata.name", 1)
	require.NoError(t, err)
	assert.Equal(t, 11, last.Line)
}

// A file without workloads is still indexed by document, and a workload inside
// a List has no document of its own to point into.
func TestResolveLocationWithoutWorkloadsAndInAList(t *testing.T) {
	location, err := newWorkloadResolverFor(t, "a: 1\n---\nb: 2\n").ResolveLocation("b", 1)
	require.NoError(t, err)
	assert.Equal(t, 3, location.Line)

	// A workload that can't be placed in the file has no location.
	path := filepath.Join(t.TempDir(), "d.yaml")
	require.NoError(t, os.WriteFile(path, []byte("apiVersion: v1\nkind: List\nitems: []\n"), 0o600))
	resolver, err := NewPathLocationResolver(path, IndexedByWorkload(func([]byte) ([]WorkloadDocument, error) {
		return []WorkloadDocument{{Document: -1}, {Document: 0, Items: []int{0}}}, nil
	}))
	require.NoError(t, err)
	for i := range 2 {
		_, err = resolver.ResolveLocation("metadata.name", i)
		assert.ErrorContains(t, err, "can't be placed in the file")
	}

	// Nor has a workload of a file the loader splits differently from the
	// decoder, here at lone CR line breaks.
	loneCR := "values: true\r---\rapiVersion: v1\rkind: Pod\rmetadata:\r  name: a\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: b\n"
	_, err = newWorkloadResolverFor(t, loneCR).ResolveLocation("metadata.name", 0)
	assert.ErrorContains(t, err, "the loader reads")
}

// A workload inside a List or a YAML list is placed in its own item, and its
// paths are resolved there rather than at the top of the file.
func TestResolveLocationInAList(t *testing.T) {
	pod := func(name, indent string) string {
		return strings.ReplaceAll("apiVersion: v1\nkind: Pod\nmetadata:\n  name: "+name+"\nspec:\n  containers:\n  - name: c\n    image: nginx\n    securityContext:\n      privileged: true", "\n", "\n"+indent)
	}
	tests := []struct {
		name     string
		content  string
		workload int
		wantLine int
	}{
		{name: "the first item of a List", content: "# comment\napiVersion: v1\nkind: List\nitems:\n- " + pod("x", "  ") + "\n- " + pod("y", "  ") + "\n", workload: 0, wantLine: 14},
		{name: "the second item of a List", content: "# comment\napiVersion: v1\nkind: List\nitems:\n- " + pod("x", "  ") + "\n- " + pod("y", "  ") + "\n", workload: 1, wantLine: 24},
		{name: "a List after another document", content: pod("a", "") + "\n---\napiVersion: v1\nkind: List\nitems:\n- " + pod("x", "  ") + "\n", workload: 1, wantLine: 24},
		{name: "a List in a List", content: "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: List\n  items:\n  - " + pod("x", "    ") + "\n", workload: 0, wantLine: 16},
		{name: "a Deployment of a ClusterServiceVersion", content: "apiVersion: operators.coreos.com/v1alpha1\nkind: ClusterServiceVersion\nmetadata:\n  name: x\nspec:\n  install:\n    spec:\n      deployments:\n      - name: a\n        spec: {}\n      - name: b\n        " + strings.ReplaceAll(pod("x", "        "), "apiVersion: v1", "other: v1") + "\n", workload: 2, wantLine: 21},
		{name: "a ClusterServiceVersion without a type in a typed list", content: "apiVersion: operators.coreos.com/v1alpha1\nkind: ClusterServiceVersionList\nitems:\n- spec:\n" + "    install:\n      spec:\n        deployments:\n        - name: b\n          " + strings.ReplaceAll(pod("x", "          "), "apiVersion: v1", "other: v1") + "\n", workload: 1, wantLine: 18},
		{name: "a ClusterServiceVersion without a kind in a typed list", content: "apiVersion: operators.coreos.com/v1alpha1\nkind: ClusterServiceVersionList\nitems:\n- apiVersion: operators.coreos.com/v1alpha1\n  spec:\n" + "    install:\n      spec:\n        deployments:\n        - name: b\n          " + strings.ReplaceAll(pod("x", "          "), "apiVersion: v1", "other: v1") + "\n", workload: 1, wantLine: 19},
		{name: "a ClusterServiceVersion without an apiVersion in a typed list", content: "apiVersion: operators.coreos.com/v1alpha1\nkind: ClusterServiceVersionList\nitems:\n- kind: ClusterServiceVersion\n  spec:\n" + "    install:\n      spec:\n        deployments:\n        - name: b\n          " + strings.ReplaceAll(pod("x", "          "), "apiVersion: v1", "other: v1") + "\n", workload: 1, wantLine: 19},
		{name: "a ClusterServiceVersion in a List", content: "apiVersion: v1\nkind: List\nitems:\n- apiVersion: operators.coreos.com/v1alpha1\n  kind: ClusterServiceVersion\n  spec:\n    install:\n      spec:\n        deployments:\n        - name: b\n          " + strings.ReplaceAll(pod("x", "          "), "apiVersion: v1", "other: v1") + "\n", workload: 1, wantLine: 20},
		{name: "a YAML list", content: "- replicaCount: 1\n- " + pod("x", "  ") + "\n", workload: 0, wantLine: 11},
		{name: "items merged in after a List's own", content: "apiVersion: v1\nkind: List\nitems:\n- " + pod("x", "  ") + "\n<<:\n  items:\n  - " + pod("y", "    ") + "\n", workload: 0, wantLine: 13},
		{name: "a List merged from several mappings", content: "apiVersion: v1\nkind: List\n<<:\n- {}\n- items:\n  - " + pod("x", "    ") + "\n", workload: 0, wantLine: 15},
		{name: "a JSON List", content: `{"apiVersion":"v1","kind":"List","items":[` + "\n" + `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"x"},"spec":{"containers":[{"name":"c","image":"nginx"}]}},` + "\n" + `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"y"},"spec":{"containers":[{"name":"c","image":"nginx","securityContext":{"privileged":true}}]}}` + "\n]}\n", workload: 1, wantLine: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			location, precise, err := newWorkloadResolverFor(t, tt.content).ResolveLocationWithPrecision("spec.containers[0].securityContext.privileged", tt.workload)
			require.NoError(t, err)
			assert.Equal(t, tt.wantLine, location.Line)
			assert.True(t, precise)
		})
	}
}

// A path with no segments names no field, so it stays unresolved instead of
// getting the line of the document, or of the List item, it was resolved in.
func TestResolveLocationOfAPathWithNoSegments(t *testing.T) {
	resolver, err := NewPathLocationResolver(filepath.Join(onlineBoutiquePath(), "adservice.yaml"))
	require.NoError(t, err)
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
	list := newWorkloadResolverFor(t, "apiVersion: v1\nkind: List\nitems:\n- "+strings.ReplaceAll(pod, "\n", "\n  ")+"\n")

	for _, path := range []string{"", "=x", "=YOUR_VALUE"} {
		for _, tt := range []struct {
			name     string
			resolver *PathLocationResolver
			index    int
		}{
			{"first document", resolver, 0},
			{"second document", resolver, 1},
			{"a List item", list, 0},
		} {
			t.Run(fmt.Sprintf("%s %q", tt.name, path), func(t *testing.T) {
				location, err := tt.resolver.ResolveLocation(path, tt.index)
				require.NoError(t, err)
				assert.Equal(t, Location{}, location)
			})
		}
	}
}

// A List the loader rejects as a whole yields no workload, so no path of its
// items may be given to a workload read after it. Here the loader drops the
// first List for its item with a numeric kind, and reads only "real", whose
// null kind it restores from its PodList.
func TestResolveLocationAfterARejectedList(t *testing.T) {
	content := `- apiVersion: v1
  kind: List
  items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: ghost
  - apiVersion: v1
    kind: 42
- apiVersion: v1
  kind: PodList
  items:
  - apiVersion: v1
    kind: null
    metadata:
      name: real
`
	workloads, _ := cautils.ReadFile([]byte(content), cautils.YAML_FILE_FORMAT)
	require.Len(t, workloads, 1)
	require.Equal(t, "real", workloads[0].GetName())

	location, err := newWorkloadResolverFor(t, content).ResolveLocation("metadata.name", 0)
	require.NoError(t, err)
	assert.Equal(t, 16, location.Line, "real's name, not ghost's on line 7")
}

// A quoted "<<" is an ordinary key, not a merge, so the loader reads only
// "real" here, from the second mapping merged into the List.
func TestResolveLocationInAListWithAQuotedMergeKey(t *testing.T) {
	content := `apiVersion: v1
kind: List
<<:
- "<<":
    items:
    - apiVersion: v1
      kind: Pod
      metadata:
        name: ghost
- items:
  - apiVersion: v1
    kind: Pod
    metadata:
      name: real
`
	workloads, _ := cautils.ReadFile([]byte(content), cautils.YAML_FILE_FORMAT)
	require.Len(t, workloads, 1)
	require.Equal(t, "real", workloads[0].GetName())

	location, err := newWorkloadResolverFor(t, content).ResolveLocation("metadata.name", 0)
	require.NoError(t, err)
	assert.Equal(t, 14, location.Line, "real's name, not ghost's on line 9")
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

// Resolving a path a document lacks makes yq add its missing nodes to the
// document, empty. RawDocument still returns the document as it was read, so
// a caller comparing it with the rendered object doesn't take the field for
// one the file sets.
func TestRawDocumentAfterResolvingAMissingPath(t *testing.T) {
	manifest := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n  - name: c\n"
	resolver := newResolverFor(t, manifest)
	asRead, err := resolver.RawDocument(0)
	require.NoError(t, err)

	_, err = resolver.ResolveDocumentLocation("spec.containers[0].securityContext.privileged", 0)
	require.NoError(t, err)
	_, err = resolver.ResolveLocation("spec.automountServiceAccountToken", 0)
	require.NoError(t, err)

	after, err := resolver.RawDocument(0)
	require.NoError(t, err)
	assert.Equal(t, asRead, after)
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
	// The scanner also reads a UTF-16 file with a byte order mark, as PowerShell
	// writes it, so each stream is checked in UTF-16 too.
	files := map[string]string{}
	for name, content := range tests {
		files[name] = content
		files[name+", UTF-16LE"] = encodeUTF16(content, binary.LittleEndian, "\xff\xfe")
		files[name+", UTF-16BE"] = encodeUTF16(content, binary.BigEndian, "\xfe\xff")
	}
	for name, file := range files {
		content := tests[strings.TrimSuffix(strings.TrimSuffix(name, ", UTF-16LE"), ", UTF-16BE")]
		t.Run(name, func(t *testing.T) {
			resolver := newWorkloadResolverFor(t, file)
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

// Lines that only the YAML decoder breaks must map to the same file positions
// as one entry per decoder line would give.
func TestDecoderLinesStart(t *testing.T) {
	perLine := func(object jsonstream.Object) [][2]int {
		line, column := object.Line, object.Column
		starts := [][2]int{{line, column}}
		data := object.Data
		for i := 0; i < len(data); {
			r, size := utf8.DecodeRune(data[i:])
			i += size
			switch r {
			case '\r', '\n':
				if r == '\r' && i < len(data) && data[i] == '\n' {
					i++
				}
				line, column = line+1, 1
				starts = append(starts, [2]int{line, column})
			case '\u0085', '\u2028', '\u2029':
				column++
				starts = append(starts, [2]int{line, column})
			default:
				column++
			}
		}
		return starts
	}
	tests := map[string]string{
		"no line breaks":                   `{"a":"b"}`,
		"blank lines":                      "{\n\n\n\"a\":\"b\"\n\n}",
		"CRLF and lone CR":                 "{\r\n\"a\":1,\r\"b\":2,\r\r\n\"c\":3\n\r}",
		"Unicode separators":               "{\"a\":\"1\u00852\u20283\u20294\"}",
		"separators next to line breaks":   "{\"a\":\"\u2028\n\u2029\r\n\u0085\r\"}",
		"separators in a row":              "{\"a\":\"\u2028\u2028\u2029\u0085\"}",
		"separator first and last":         "\u2028{\"a\":1}\u2029",
		"multibyte text and invalid UTF-8": "{\"ä\":\"日本\xff\u2028é\"\n\"x\":\"\xe2\x80\"}",
		"separators after blank lines":     "{" + strings.Repeat("\n", 100) + "\"a\":\"x\u2028y\"" + strings.Repeat("\r\n", 100) + "\"b\":\"\u2029\"}",
	}
	for name, data := range tests {
		for _, start := range [][2]int{{1, 1}, {4, 17}} {
			object := jsonstream.Object{Data: []byte(data), Line: start[0], Column: start[1]}
			t.Run(fmt.Sprintf("%s at %d:%d", name, start[0], start[1]), func(t *testing.T) {
				want := perLine(object)
				lines := newDecoderLines(object)
				require.Equal(t, len(want), lines.count)
				for n, position := range want {
					line, column := lines.start(n + 1)
					assert.Equal(t, position, [2]int{line, column}, "decoder line %d", n+1)
				}
			})
		}
	}
}

// Only the lines U+0085, U+2028 and U+2029 start take memory, not blank lines.
func TestDecoderLinesKeepOnlyUnicodeBreaks(t *testing.T) {
	object := jsonstream.Object{Data: []byte("{" + strings.Repeat("\n", 1<<20) + "\"a\":\"b\"}"), Line: 1, Column: 1}
	lines := newDecoderLines(object)
	assert.Equal(t, 1<<20+1, lines.count)
	assert.Empty(t, lines.unicodeBreaks)
	assert.Zero(t, testing.AllocsPerRun(10, func() { newDecoderLines(object) }))

	object.Data = []byte("{" + strings.Repeat("\n", 1<<20) + "\"a\":\"1\u00852\u20283\u20294\"}")
	lines = newDecoderLines(object)
	assert.Equal(t, 1<<20+4, lines.count)
	assert.Len(t, lines.unicodeBreaks, 3)
}

// One entry per line made a JSON object full of blank lines cost far more
// memory than its size (#6325).
func TestResolveLocationInANewlineHeavyJSONStream(t *testing.T) {
	pod := func(name, image string) string {
		return `"apiVersion":"v1","kind":"Pod","metadata":{"annotations":{"note":"` + "1\u20282\u20293\u00854" + `"},"name":"` + name + `"},"spec":{"containers":[{"name":"c","image":"` + image + `"}]}}`
	}
	const blankLines = 1 << 20
	content := "{" + strings.Repeat("\n", blankLines) + pod("a", "a-image") + "\r\n{" + pod("b", "b-image") + "\n"
	path := filepath.Join(t.TempDir(), "d.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	resolver, err := NewPathLocationResolver(path)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d byte stream, %d bytes allocated", len(content), allocated)
	assert.Less(t, allocated, uint64(32*len(content)))

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for workload, want := range []struct {
		line  int
		image string
	}{{blankLines + 1, "a-image"}, {blankLines + 2, "b-image"}} {
		location, err := resolver.ResolveLocation("spec.containers[0].image", workload)
		require.NoError(t, err)
		require.Equal(t, want.line, location.Line)
		line := []rune(lines[location.Line-1])
		require.LessOrEqual(t, location.Column, len(line))
		assert.True(t, strings.HasPrefix(string(line[location.Column-1:]), `"`+want.image+`"`),
			"workload %d resolves to line %d column %d", workload, location.Line, location.Column)
	}
}

// encodeUTF16 writes text as UTF-16 with the given byte order mark. A UTF-8
// byte order mark in text is dropped: the UTF-16 one takes its place.
func encodeUTF16(text string, order binary.AppendByteOrder, bom string) string {
	out := []byte(bom)
	for _, unit := range utf16.Encode([]rune(strings.TrimPrefix(text, "\xef\xbb\xbf"))) {
		out = order.AppendUint16(out, unit)
	}
	return string(out)
}

// aliasedDeployment anchors its container as &base and reuses it as the init
// container: privileged is on line 14, and the init container is the alias on
// line 16.
const aliasedDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - *base
`

// mergedDeployment merges the anchored container into the init container,
// which sets its own name on line 17.
const mergedDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - <<: *base
        name: init
`

// metadataAliasDeployment uses an alias inside metadata, which the identity
// index decodes.
const metadataAliasDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: &name demo
  namespace: default
  labels:
    app: *name
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx:1
`

const plainConfigMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: default
data:
  key: value
`

// decodedAsYAML decodes one document with yaml.v3, which resolves aliases and
// merges as the loader does.
func decodedAsYAML(t *testing.T, document string) map[string]any {
	t.Helper()
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(document), &doc))
	return doc
}

// yqlib converts an alias to a yaml node without its anchor, and decoding that
// node panicked: RawDocument and the identity index decode every document. The
// aliases are now resolved, so a document with anchors decodes as it reads.
func TestRawDocumentAndFindDocumentIndexWithAliases(t *testing.T) {
	tests := []struct {
		name      string
		documents []string
	}{
		{name: "a container reused with an alias", documents: []string{aliasedDeployment}},
		{name: "a container merged with <<", documents: []string{mergedDeployment}},
		{name: "an alias inside metadata", documents: []string{metadataAliasDeployment}},
		{name: "aliases only in the second document", documents: []string{plainConfigMap, aliasedDeployment}},
		{name: "aliases only in the first document", documents: []string{mergedDeployment, plainConfigMap}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := newResolverFor(t, strings.Join(tt.documents, "---\n"))
			for i, document := range tt.documents {
				want := decodedAsYAML(t, document)
				metadata := want["metadata"].(map[string]any)

				var index int
				var found bool
				require.NotPanics(t, func() {
					index, found = resolver.FindDocumentIndex(want["kind"].(string), metadata["name"].(string), metadata["namespace"].(string))
				})
				require.True(t, found)
				assert.Equal(t, i, index)

				var got map[string]any
				var err error
				require.NotPanics(t, func() { got, err = resolver.RawDocument(i) })
				require.NoError(t, err)
				assert.Equal(t, want, got)
			}
		})
	}
}

// RawDocument reads a copy of the document once a path was resolved in it.
// The copy's aliases still point into the document yq walked, so they must
// resolve within the copy.
func TestRawDocumentWithAliasesAfterResolvingAMissingPath(t *testing.T) {
	resolver := newResolverFor(t, mergedDeployment)

	_, err := resolver.ResolveDocumentLocation("spec.template.spec.containers[0].securityContext.runAsNonRoot", 0)
	require.NoError(t, err)

	var got map[string]any
	require.NotPanics(t, func() { got, err = resolver.RawDocument(0) })
	require.NoError(t, err)
	assert.Equal(t, decodedAsYAML(t, mergedDeployment), got)
}

// A field the init container takes from an anchor, through an alias or a
// merge, is written under the other container. It resolves to the init
// container's own node, never to the other container's line.
func TestResolveLocationDoesNotFollowAnAliasIntoAnotherContainer(t *testing.T) {
	tests := []struct {
		name     string
		manifest string
		doc      int
		path     string
		wantLine int
	}{
		{name: "the anchored container's own field", manifest: aliasedDeployment, path: "spec.template.spec.containers[0].securityContext.privileged", wantLine: 14},
		{name: "a field through the alias", manifest: aliasedDeployment, path: "spec.template.spec.initContainers[0].securityContext.privileged", wantLine: 16},
		{name: "the alias itself", manifest: aliasedDeployment, path: "spec.template.spec.initContainers[0]", wantLine: 16},
		{name: "a field missing behind the alias", manifest: aliasedDeployment, path: "spec.template.spec.initContainers[0].securityContext.runAsNonRoot", wantLine: 16},
		{name: "a field through the merge", manifest: mergedDeployment, path: "spec.template.spec.initContainers[0].securityContext.privileged", wantLine: 16},
		{name: "a field the merging container sets", manifest: mergedDeployment, path: "spec.template.spec.initContainers[0].name", wantLine: 17},
		{name: "the anchored container in the merge file", manifest: mergedDeployment, path: "spec.template.spec.containers[0].securityContext.privileged", wantLine: 14},
		{name: "a field in the second document after aliases in the first", manifest: aliasedDeployment + "---\n" + plainConfigMap, doc: 1, path: "data.key", wantLine: 24},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := newResolverFor(t, tt.manifest)
			location, err := resolver.ResolveDocumentLocation(tt.path, tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.wantLine, location.Line)

			location, err = resolver.ResolveLocation(tt.path, tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.wantLine, location.Line)
		})
	}
}

// mergeBeforeKeysDeployment writes the init container's own keys before its
// "<<" merge (name on 16, image on 17), and mergeAfterKeysDeployment after it
// (name on 17, image on 18). The anchored container sets name on 11, image on
// 12 and privileged on 14.
const mergeBeforeKeysDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - name: init
        image: busybox
        <<: *base
`

const mergeAfterKeysDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - <<: *base
        name: init
        image: busybox
`

// mergeSequencePod merges two anchors into the init container (line 16).
const mergeSequencePod = `apiVersion: v1
kind: Pod
metadata:
  name: sequence
spec:
  containers:
  - &a
    name: app
    image: nginx:1
  - &b
    name: sidecar
    securityContext:
      privileged: true
  initContainers:
  - name: init
    <<: [*a, *b]
`

// nestedMergePod chains merges: mid merges base, and the first init container
// merges mid. The second init container merges inside its securityContext,
// whose mapping starts on line 20.
const nestedMergePod = `apiVersion: v1
kind: Pod
metadata:
  name: nested
spec:
  containers:
  - &base
    name: app
    securityContext: &sc
      privileged: true
      runAsUser: 0
  - &mid
    name: mid
    <<: *base
  initContainers:
  - name: init
    <<: *mid
  - name: init2
    securityContext:
      runAsUser: 1000
      <<: *sc
`

// yq applies a "<<" merge after the keys written before it, so for those keys
// it returned the anchored container's node. A key the mapping writes itself
// now gets its own line in either order, and a key only a merge provides gets
// the line of the mapping that merges it, never the anchor's.
func TestResolveLocationOfExplicitKeysBesideAMerge(t *testing.T) {
	const initContainer = "spec.template.spec.initContainers[0]."
	tests := []struct {
		name     string
		manifest string
		path     string
		wantLine int
	}{
		{name: "name before the merge", manifest: mergeBeforeKeysDeployment, path: initContainer + "name", wantLine: 16},
		{name: "image before the merge", manifest: mergeBeforeKeysDeployment, path: initContainer + "image", wantLine: 17},
		{name: "a field only the anchor has, keys before the merge", manifest: mergeBeforeKeysDeployment, path: initContainer + "securityContext.privileged", wantLine: 16},
		{name: "name after the merge", manifest: mergeAfterKeysDeployment, path: initContainer + "name", wantLine: 17},
		{name: "image after the merge", manifest: mergeAfterKeysDeployment, path: initContainer + "image", wantLine: 18},
		{name: "a field only the anchor has, keys after the merge", manifest: mergeAfterKeysDeployment, path: initContainer + "securityContext.privileged", wantLine: 16},
		{name: "the anchored container keeps its own line", manifest: mergeBeforeKeysDeployment, path: "spec.template.spec.containers[0].name", wantLine: 11},
		{name: "a merge sequence: an own key", manifest: mergeSequencePod, path: "spec.initContainers[0].name", wantLine: 15},
		{name: "a merge sequence: a key from the first anchor", manifest: mergeSequencePod, path: "spec.initContainers[0].image", wantLine: 15},
		{name: "a merge sequence: a key from the second anchor", manifest: mergeSequencePod, path: "spec.initContainers[0].securityContext.privileged", wantLine: 15},
		{name: "a nested merge: an own key", manifest: nestedMergePod, path: "spec.initContainers[0].name", wantLine: 16},
		{name: "a nested merge: a key two merges away", manifest: nestedMergePod, path: "spec.initContainers[0].securityContext.privileged", wantLine: 16},
		{name: "a nested merge: the middle container's own key", manifest: nestedMergePod, path: "spec.containers[1].name", wantLine: 13},
		{name: "a merge inside securityContext: an own key", manifest: nestedMergePod, path: "spec.initContainers[1].securityContext.runAsUser", wantLine: 20},
		{name: "a merge inside securityContext: a merged key", manifest: nestedMergePod, path: "spec.initContainers[1].securityContext.privileged", wantLine: 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := newResolverFor(t, tt.manifest)
			location, err := resolver.ResolveDocumentLocation(tt.path, 0)
			require.NoError(t, err)
			assert.Equal(t, tt.wantLine, location.Line)

			location, err = resolver.ResolveLocation(tt.path, 0)
			require.NoError(t, err)
			assert.Equal(t, tt.wantLine, location.Line)
		})
	}
}

// When a field is missing from a mapping on a path that passes a "<<" merge,
// yq may look for it in the anchor instead. That line isn't certain, so
// resolving it is an error and callers fall back, rather than give the
// anchored container's line.
func TestResolveLocationOfAMissingFieldBesideAMergeIsAnError(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: uncertain
spec:
  containers:
  - &base
    name: app
    securityContext:
      privileged: true
  initContainers:
  - name: init
    securityContext:
      runAsUser: 1000
    <<: *base
`
	resolver := newResolverFor(t, manifest)
	for _, path := range []string{
		"spec.initContainers[0].securityContext.privileged",
		"spec.initContainers[0].securityContext.runAsNonRoot",
	} {
		_, err := resolver.ResolveDocumentLocation(path, 0)
		assert.Error(t, err, path)
	}

	// Paths that stay in own nodes, or pass no merge, still resolve, also
	// after the failed lookups: they must not have added nodes to the anchor.
	location, err := resolver.ResolveDocumentLocation("spec.initContainers[0].securityContext.runAsUser", 0)
	require.NoError(t, err)
	assert.Equal(t, 14, location.Line)
	location, err = resolver.ResolveDocumentLocation("spec.containers[0].securityContext.runAsNonRoot", 0)
	require.NoError(t, err)
	assert.Equal(t, 10, location.Line, "the missing field's securityContext, as before")
	asRead, err := resolver.RawDocument(0)
	require.NoError(t, err)
	assert.Equal(t, decodedAsYAML(t, manifest), asRead)
}

// diamondMergeManifest chains depth anchors, each merging the one below it
// twice, and merges the top one into spec. A key none of them has makes a
// lookup that follows every merge path take 2^depth steps.
func diamondMergeManifest(depth int) string {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: diamond\nanchors:\n  l0: &l0\n    base: true\n")
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&b, "  l%d: &l%d\n    <<: [*l%d, *l%d]\n", i, i, i-1, i-1)
	}
	fmt.Fprintf(&b, "spec:\n  <<: *l%d\n  own: true\n", depth)
	return b.String()
}

// Looking up a key beside a merge visits each merged mapping once, so anchors
// that merge the same mapping on several paths don't make it exponential.
func TestResolveLocationBesideADiamondOfMergesIsBounded(t *testing.T) {
	resolver := newResolverFor(t, diamondMergeManifest(30))

	type result struct {
		location Location
		err      error
	}
	done := make(chan result, 1)
	go func() {
		location, err := resolver.ResolveDocumentLocation("spec.missing.field", 0)
		done <- result{location, err}
	}()
	select {
	case got := <-done:
		// The field is missing beside a merge: no certain line.
		assert.Error(t, got.err)
	case <-time.After(10 * time.Second):
		t.Fatal("resolving a missing key beside 30 levels of merges did not finish in 10s")
	}

	// A key the anchors do provide still resolves to the mapping that merges
	// it: line 69, "<<: *l30".
	location, err := resolver.ResolveDocumentLocation("spec.base", 0)
	require.NoError(t, err)
	assert.Equal(t, 69, location.Line)
}

// A mapping that merges itself must not make the lookup recurse forever.
func TestResolveLocationInAMappingThatMergesItself(t *testing.T) {
	manifest := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: self\nspec: &a\n  k: v\n  <<: *a\n"
	resolver := newResolverFor(t, manifest)

	_, err := resolver.ResolveDocumentLocation("spec.missing", 0)
	assert.Error(t, err)
	location, err := resolver.ResolveDocumentLocation("spec.k", 0)
	require.NoError(t, err)
	assert.Equal(t, 6, location.Line)
}

// The name and labels of an object from a ClusterServiceVersion are written
// under other keys there.
func TestResolveLocation_ClusterServiceVersionFields(t *testing.T) {
	resolver := newWorkloadResolverFor(t, `apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata:
  name: shop
spec:
  install:
    spec:
      deployments:
      - spec: {}
        name: web
        label:
          app: web
      clusterPermissions:
      - rules:
        - verbs: ["*"]
        serviceAccountName: web
`)
	for _, tt := range []struct {
		workload, wantLine int
		path               string
	}{
		{1, 10, "metadata.name"},
		{1, 12, "metadata.labels.app"},
		{2, 15, "rules[0].verbs"},
		{3, 16, "subjects[0].name"},
	} {
		location, precise, err := resolver.ResolveLocationWithPrecision(tt.path, tt.workload)
		require.NoError(t, err)
		assert.Equal(t, tt.wantLine, location.Line, tt.path)
		assert.True(t, precise, tt.path)
	}
}
