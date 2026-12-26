package pathparse

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seg(key string, index int) Segment {
	return Segment{Key: key, Index: index}
}

// mustParse parses a path the test expects to be well-formed.
func mustParse(t *testing.T, path string) []Segment {
	t.Helper()
	segments, err := ParsePath(path)
	require.NoError(t, err, "path %q should parse", path)
	return segments
}

// TestParsePath_EmittedByRules covers every path shape a regolibrary rule
// actually emits that the previous "."-splitting parser could not read. The
// inputs are taken verbatim from the rules' own test fixtures, so they are the
// substituted output rather than the sprintf templates in raw.rego.
func TestParsePath_EmittedByRules(t *testing.T) {
	cases := []struct {
		name string
		rule string
		path string
		want []Segment
	}{
		// Keys carrying dots. A "."-split shattered these into fragments that
		// matched nothing.
		{
			name: "pod security admission label",
			rule: "pod-security-admission-restricted-applied-2",
			path: "metadata.labels[pod-security.kubernetes.io/enforce]",
			want: []Segment{seg("metadata", -1), seg("labels", -1), seg("pod-security.kubernetes.io/enforce", -1)},
		},
		{
			name: "ingress class annotation",
			rule: "ingress-no-tls",
			path: "metadata.annotations[kubernetes.io/ingress.class]",
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("kubernetes.io/ingress.class", -1)},
		},
		{
			name: "azure internal load balancer annotation",
			rule: "ensure-https-loadbalancers-encrypted-with-tls-azure",
			path: "metadata.annotations[service.beta.kubernetes.io/azure-load-balancer-internal]",
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("service.beta.kubernetes.io/azure-load-balancer-internal", -1)},
		},
		{
			// Dotted and quoted at once, the only emitted path that is both.
			name: "aws ssl cert annotation is quoted and dotted",
			rule: "ensure-https-loadbalancers-encrypted-with-tls-aws",
			path: "metadata.annotations['service.beta.kubernetes.io/aws-load-balancer-ssl-cert']",
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("service.beta.kubernetes.io/aws-load-balancer-ssl-cert", -1)},
		},
		{
			name: "common label through a pod template",
			rule: "k8s-common-labels-usage",
			path: "spec.template.metadata.labels[app.kubernetes.io/name]",
			want: []Segment{seg("spec", -1), seg("template", -1), seg("metadata", -1), seg("labels", -1), seg("app.kubernetes.io/name", -1)},
		},
		{
			name: "common label through a CronJob job template",
			rule: "k8s-common-labels-usage",
			path: "spec.jobTemplate.spec.template.metadata.labels[app.kubernetes.io/name]",
			want: []Segment{seg("spec", -1), seg("jobTemplate", -1), seg("spec", -1), seg("template", -1), seg("metadata", -1), seg("labels", -1), seg("app.kubernetes.io/name", -1)},
		},

		// Plain keys. Nothing shattered here, which is what made these worse:
		// the bracket was dropped and the path resolved to the whole labels
		// map, reading as a successful lookup of the wrong field.
		{
			name: "plain label key is kept, not dropped",
			rule: "label-usage-for-resources",
			path: "metadata.labels[app]",
			want: []Segment{seg("metadata", -1), seg("labels", -1), seg("app", -1)},
		},
		{
			name: "placeholder label key is kept, not dropped",
			rule: "label-usage-for-resources",
			path: "metadata.labels[YOUR_LABEL]",
			want: []Segment{seg("metadata", -1), seg("labels", -1), seg("YOUR_LABEL", -1)},
		},
		{
			name: "plain label key through a pod template",
			rule: "label-usage-for-resources",
			path: "spec.template.metadata.labels[app]",
			want: []Segment{seg("spec", -1), seg("template", -1), seg("metadata", -1), seg("labels", -1), seg("app", -1)},
		},
		{
			name: "placeholder label key through a CronJob job template",
			rule: "label-usage-for-resources",
			path: "spec.jobTemplate.spec.template.metadata.labels[YOUR_LABEL]",
			want: []Segment{seg("spec", -1), seg("jobTemplate", -1), seg("spec", -1), seg("template", -1), seg("metadata", -1), seg("labels", -1), seg("YOUR_LABEL", -1)},
		},
		{
			// Secret data keys arrive bracketed too, and their names are
			// exactly what the credential patterns look for.
			name: "secret data key",
			rule: "rule-credentials-in-env-var",
			path: "data[aws_access_key_id]",
			want: []Segment{seg("data", -1), seg("aws_access_key_id", -1)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, mustParse(t, tc.path), "path emitted by %s", tc.rule)
		})
	}
}

// TestParsePath_IndexBelongsToItsSegment pins the shape callers depend on: an
// index qualifies the segment it follows rather than standing alone. Splitting
// it out would shift every parent path by one and unmatch the safe-field rules
// that gate redaction.
func TestParsePath_IndexBelongsToItsSegment(t *testing.T) {
	cases := []struct {
		name string
		path string
		want []Segment
	}{
		{
			name: "container index",
			path: "spec.containers[0].image",
			want: []Segment{seg("spec", -1), seg("containers", 0), seg("image", -1)},
		},
		{
			name: "two indexes in one path",
			path: "spec.containers[1].env[2].value",
			want: []Segment{seg("spec", -1), seg("containers", 1), seg("env", 2), seg("value", -1)},
		},
		{
			name: "indexed segment at the end",
			path: "spec.containers[0]",
			want: []Segment{seg("spec", -1), seg("containers", 0)},
		},
		{
			name: "projected volume source keeps both indexes",
			path: "spec.volumes[0].projected.sources[0].serviceAccountToken",
			want: []Segment{seg("spec", -1), seg("volumes", 0), seg("projected", -1), seg("sources", 0), seg("serviceAccountToken", -1)},
		},
		{
			// A non-numeric bracket is a key, so it becomes its own segment
			// rather than an index. The lookup then finds nothing on a list,
			// which is the honest answer.
			name: "non-numeric bracket is a key, not an index",
			path: "spec.containers[container_ndx].image",
			want: []Segment{seg("spec", -1), seg("containers", -1), seg("container_ndx", -1), seg("image", -1)},
		},
		{
			name: "negative index is treated as a key",
			path: "spec.containers[-1].image",
			want: []Segment{seg("spec", -1), seg("containers", -1), seg("-1", -1), seg("image", -1)},
		},
		{
			// An index can follow a bracketed key, and it qualifies that key.
			// Dropping it would resolve the path to the whole list - the same
			// "succeeds against the wrong thing" failure reading brackets
			// exists to end.
			name: "index following a bracketed key qualifies it",
			path: "metadata.annotations[foo.bar/list][2]",
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("foo.bar/list", 2)},
		},
		{
			name: "index following a bracketed key mid-path",
			path: "metadata.annotations[foo.bar/list][2].name",
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("foo.bar/list", 2), seg("name", -1)},
		},
		{
			// Quoting is how a rule says "key, not index". Stripping the quotes
			// before testing for digits would throw that signal away.
			name: "quoted digits stay a key",
			path: "data['0']",
			want: []Segment{seg("data", -1), seg("0", -1)},
		},
		{
			name: "double-quoted digits stay a key",
			path: `data["12"]`,
			want: []Segment{seg("data", -1), seg("12", -1)},
		},
		{
			name: "leading zeros are still digits",
			path: "spec.containers[007].image",
			want: []Segment{seg("spec", -1), seg("containers", 7), seg("image", -1)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, mustParse(t, tc.path))
		})
	}
}

// TestParsePath_ValueSeparator covers the "<path>=<value>" form that
// assisted-remediation strings arrive in.
func TestParsePath_ValueSeparator(t *testing.T) {
	cases := []struct {
		name string
		path string
		want []Segment
	}{
		{
			name: "value is dropped",
			path: "spec.hostPID=false",
			want: []Segment{seg("spec", -1), seg("hostPID", -1)},
		},
		{
			// CIS control-plane rules emit values that contain "=" themselves,
			// so the split has to be on the first separator.
			name: "only the first separator splits",
			path: "spec.containers[0].command=--anonymous-auth=false",
			want: []Segment{seg("spec", -1), seg("containers", 0), seg("command", -1)},
		},
		{
			// An "=" inside a quoted bracket key is part of the key, not the
			// value separator.
			name: "separator inside a quoted bracket key is part of the key",
			path: "metadata.labels['a=b']=c",
			want: []Segment{seg("metadata", -1), seg("labels", -1), seg("a=b", -1)},
		},
		{
			name: "leading dot is trimmed",
			path: ".spec.nodeName",
			want: []Segment{seg("spec", -1), seg("nodeName", -1)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, mustParse(t, tc.path))
		})
	}
}

// TestParsePath_Malformed pins that input outside the grammar is rejected, not
// approximated. Each of these used to be read as the nearest well-formed path,
// and that path names a real field: a location resolved for it pointed at a
// line the rule never named, with nothing to say it was a guess.
func TestParsePath_Malformed(t *testing.T) {
	for _, path := range []string{
		"metadata.labels[app",            // unclosed bracket
		"metadata.labels]",               // stray ']'
		"spec..image",                    // empty segment
		"spec.image.",                    // trailing '.'
		"..spec",                         // empty leading segment
		"metadata.labels[].app",          // empty brackets
		"spec.containers[*].image",       // wildcard is a yq operator, not a key
		"[0].spec",                       // index with no key to qualify
		"spec.containers[0][1]",          // second index on one segment
		"spec.containers.[0]",            // bracket directly after '.'
		"metadata.labels[app]x",          // text straight after a bracket
		`metadata.annotations."a.b"x`,    // text straight after a quoted key
		`metadata.annotations."a.b`,      // unclosed dot-quoted key
		`metadata.annotations['a.b]`,     // unclosed quote inside a bracket
		`metadata.annotations['a.b'x]`,   // text between closing quote and ']'
		`metadata.labels[a'b]`,           // stray quote inside a bracket
		`metadata.annotations.""`,        // empty quoted key
		`metadata.labels[app]x=value`,    // malformed before the value separator
		"metadata.labels[app[foo]",       // unmatched '[' inside a bracket
		"metadata.labels[app[foo]=value", // same, in the <path>=<value> form
		"metadata.labels[[app]",          // '[' opening the bracket contents
		"data[+0]",                       // a sign is not an index, and no key contains one
		"metadata.labels[app foo]",       // space inside a bracket
		"metadata.labels[a|b]",           // yq operator inside a bracket
		"metadata.labels[a=b]",           // '=' is not a key character unquoted
		"metadata.lab els",               // space in a bare key
		`metadata.labels\app`,            // backslash in a bare key
		"metadata.labels[app foo]=value", // same, in the <path>=<value> form
		"spec.containers[99999999999999999999999999999999].image", // unquoted numeric index overflows int
		"[99999999999999999999999999999999].spec",                 // overflowing index with no key to qualify
	} {
		t.Run(path, func(t *testing.T) {
			segments, err := ParsePath(path)
			assert.ErrorIs(t, err, ErrMalformedPath)
			assert.Nil(t, segments)
		})
	}
}

// TestParsePath_OverflowingNumericIndex pins that an unquoted all-digit bracket
// too long for an int is rejected as ErrMalformedPath rather than silently
// becoming a map key. A quoted key with the same digits stays a valid map key.
func TestParsePath_OverflowingNumericIndex(t *testing.T) {
	const (
		overflow = "99999999999999999999999999999999"
		path     = "metadata.labels[" + overflow + "]"
		quoted   = `metadata.labels['` + overflow + `']`
	)
	obj := map[string]any{
		"metadata": map[string]any{
			"labels": map[string]any{overflow: "wrong-key-value"},
		},
	}

	value, ok := ExtractRawValue(obj, path)
	t.Logf("ExtractRawValue(%q) -> value=%q ok=%t", path, value, ok)
	segments, err := ParsePath(path)
	t.Logf("ParsePath(%q) -> segments=%v err=%v", path, segments, err)
	assert.False(t, ok, "overflowing numeric index must not resolve to a map key")
	assert.Empty(t, value)
	assert.ErrorIs(t, err, ErrMalformedPath)
	assert.Nil(t, segments)

	// The quoted spelling is how a rule names a literal all-digit key.
	quotedSegments, quotedErr := ParsePath(quoted)
	t.Logf("ParsePath(%q) -> segments=%v err=%v", quoted, quotedSegments, quotedErr)
	assert.NoError(t, quotedErr)
	assert.Equal(t, []Segment{seg("metadata", -1), seg("labels", -1), seg(overflow, -1)}, quotedSegments)
}

func TestQuoteOverflowingDigits(t *testing.T) {
	const big = "12345678901234567890" // > math.MaxInt64 and > math.MaxInt32
	cases := []struct {
		name          string
		path          string
		want          string
		stillRejected bool
	}{
		{
			name: "overflowing ConfigMap key is quoted",
			path: "data[" + big + "]",
			want: "data['" + big + "']",
		},
		{
			name: "in-range list index stays an index",
			path: "spec.containers[0].image",
			want: "spec.containers[0].image",
		},
		{
			name: "in-range numeric bracket is unchanged even on a map key",
			path: "data[12345]",
			want: "data[12345]",
		},
		{
			name: "list index kept alongside overflowing key",
			path: "spec.containers[0].env[" + big + "].value",
			want: "spec.containers[0].env['" + big + "'].value",
		},
		{
			name: "already single-quoted key unchanged",
			path: "data['" + big + "']",
			want: "data['" + big + "']",
		},
		{
			name: "already double-quoted key unchanged",
			path: `data["` + big + `"]`,
			want: `data["` + big + `"]`,
		},
		{
			name: "value suffix preserved verbatim including brackets",
			path: "spec.labels[" + big + "]=--value[99999999999999999999]=x",
			want: "spec.labels['" + big + "']=--value[99999999999999999999]=x",
		},
		{
			name: "equals inside quoted key is not a value separator",
			path: "data['a=b'][" + big + "]",
			want: "data['a=b']['" + big + "']",
		},
		{
			name: "leading bracket overflow quoted",
			path: "[" + big + "].spec",
			want: "['" + big + "'].spec",
		},
		{
			name:          "malformed unclosed overflowing bracket unchanged",
			path:          "data[" + big,
			want:          "data[" + big,
			stillRejected: true,
		},
		{
			name:          "malformed unclosed quote unchanged",
			path:          "data['x][" + big + "]",
			want:          "data['x][" + big + "]",
			stillRejected: true,
		},
		{
			name:          "malformed space inside bracket unchanged",
			path:          "data[123 456][" + big + "]",
			want:          "data[123 456][" + big + "]",
			stillRejected: true,
		},
		{
			name: "empty path unchanged",
			path: "",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := QuoteOverflowingDigits(tc.path)
			assert.Equal(t, tc.want, got)
			if tc.stillRejected {
				_, err := ParsePath(got)
				assert.ErrorIs(t, err, ErrMalformedPath)
			}
		})
	}

	// The normalized path parses to the exact segments master's parser produced
	// for the unquoted spelling via its overflow-to-map-key fallback, and
	// resolves the map entry.
	obj := map[string]any{"data": map[string]any{big: "secret-value"}}
	norm := QuoteOverflowingDigits("data[" + big + "]")
	segments, err := ParsePath(norm)
	require.NoError(t, err)
	assert.Equal(t, []Segment{seg("data", -1), seg(big, -1)}, segments)
	assert.Equal(t, big, segments[1].Key)
	assert.Equal(t, -1, segments[1].Index)

	val, ok := ExtractRawValue(obj, norm)
	assert.True(t, ok)
	assert.Equal(t, "secret-value", val)

	// ParsePath itself stays strict on the raw unquoted path.
	_, err = ParsePath("data[" + big + "]")
	assert.ErrorIs(t, err, ErrMalformedPath)
}

// TestParsePath_Empty covers input with no path in it at all, which is not an
// error: there is simply nothing to resolve.
func TestParsePath_Empty(t *testing.T) {
	for _, path := range []string{"", ".", "=value"} {
		t.Run(path, func(t *testing.T) {
			segments, err := ParsePath(path)
			assert.NoError(t, err)
			assert.Nil(t, segments)
		})
	}
}

// TestParsePath_QuotedKeys covers both quoting forms. A dot-quoted key is how
// kubescape fix already spells a key holding dots - its tests pin
// metadata.annotations."foo.bar/baz" - so it has to parse as one segment
// rather than being split at the dot inside the quotes.
func TestParsePath_QuotedKeys(t *testing.T) {
	cases := []struct {
		path string
		want []Segment
	}{
		{
			path: `metadata.annotations."foo.bar/baz"`,
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("foo.bar/baz", -1)},
		},
		{
			path: `metadata.annotations.'foo.bar/baz'`,
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("foo.bar/baz", -1)},
		},
		{
			path: `metadata.annotations["a.b/c"]`,
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("a.b/c", -1)},
		},
		{
			// A "]" inside quotes belongs to the key.
			path: `metadata.annotations['a]b']`,
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("a]b", -1)},
		},
		{
			// The quoted form is how a key holding a literal "[" is written;
			// unquoted, the same key is rejected.
			path: `metadata.labels['app[foo']`,
			want: []Segment{seg("metadata", -1), seg("labels", -1), seg("app[foo", -1)},
		},
		{
			path: `metadata.labels['app[foo']=value`,
			want: []Segment{seg("metadata", -1), seg("labels", -1), seg("app[foo", -1)},
		},
		{
			// An index can follow a dot-quoted key and qualifies it.
			path: `spec."containers"[0].image`,
			want: []Segment{seg("spec", -1), seg("containers", 0), seg("image", -1)},
		},
		{
			// A quoted "=" is part of the key, not the value separator.
			path: `metadata.annotations."a=b"=value`,
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("a=b", -1)},
		},
		{
			path: "metadata.annotations.foo/bar",
			want: []Segment{seg("metadata", -1), seg("annotations", -1), seg("foo/bar", -1)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, mustParse(t, tc.path))
		})
	}
}

// TestParsePath_SafeFieldPathsAreUnchanged is the redaction guard. matchesSafeField
// compares a field's parents positionally against the canonical location its
// Kubernetes schema defines, so if any of these paths parsed differently after
// this change, the kind/path scoping protecting credential redaction would
// silently loosen.
func TestParsePath_SafeFieldPathsAreUnchanged(t *testing.T) {
	cases := []struct {
		path string
		want []Segment
	}{
		{
			path: "spec.automountServiceAccountToken",
			want: []Segment{seg("spec", -1), seg("automountServiceAccountToken", -1)},
		},
		{
			path: "spec.template.spec.automountServiceAccountToken",
			want: []Segment{seg("spec", -1), seg("template", -1), seg("spec", -1), seg("automountServiceAccountToken", -1)},
		},
		{
			path: "spec.jobTemplate.spec.template.spec.automountServiceAccountToken",
			want: []Segment{seg("spec", -1), seg("jobTemplate", -1), seg("spec", -1), seg("template", -1), seg("spec", -1), seg("automountServiceAccountToken", -1)},
		},
		{
			path: "spec.volumes[0].secret.secretName",
			want: []Segment{seg("spec", -1), seg("volumes", 0), seg("secret", -1), seg("secretName", -1)},
		},
		{
			path: "spec.volumes[0].projected.sources[0].serviceAccountToken.tokenExpirationSeconds",
			want: []Segment{seg("spec", -1), seg("volumes", 0), seg("projected", -1), seg("sources", 0), seg("serviceAccountToken", -1), seg("tokenExpirationSeconds", -1)},
		},
		{
			path: "spec.tls[0].secretName",
			want: []Segment{seg("spec", -1), seg("tls", 0), seg("secretName", -1)},
		},
		{
			path: "automountServiceAccountToken",
			want: []Segment{seg("automountServiceAccountToken", -1)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, mustParse(t, tc.path))
		})
	}
}

// TestBracketedKeyIsResolved covers what reading the bracket buys: the value at
// the key the path names, rather than the map containing it. Dropping the
// bracket did not fail - it returned the whole map, which reads as a successful
// lookup of the wrong field.

func TestClassifyMetadataPath(t *testing.T) {
	cases := []struct {
		path string
		want PathKind
	}{
		{"metadata.name", PathKindResourceName},
		{`metadata["name"]`, PathKindResourceName},
		{`metadata['name']`, PathKindResourceName},
		{"spec.template.metadata.name", PathKindResourceName},
		{`spec.template.metadata["name"]`, PathKindResourceName},
		{"metadata.namespace", PathKindNamespace},
		{`metadata["namespace"]`, PathKindNamespace},
		{`metadata['namespace']`, PathKindNamespace},
		{"metadata", PathKindMetadataParent},
		{"spec.template.metadata", PathKindMetadataParent},
		{"metadata.labels", PathKindLabels},
		{`metadata.labels["app"]`, PathKindLabels},
		{`metadata['labels']['app.kubernetes.io/name']`, PathKindLabels},
		{"metadata.annotations", PathKindAnnotations},
		{`metadata.annotations["foo"]`, PathKindAnnotations},
		{`metadata['annotations']['foo.bar/baz']`, PathKindAnnotations},
		{"data[key]", PathKindOther},
		{`data["setting"]`, PathKindOther},
		{`data["metadata"]`, PathKindOther},
		{`data['metadata']`, PathKindOther},
		{`stringData["metadata"]`, PathKindOther},
		{`binaryData["metadata"]`, PathKindOther},
		{"spec.containers[0].env[0].value", PathKindOther},
		{"spec.containers[0].image", PathKindOther},
		{"", PathKindOther},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, ClassifyMetadataPath(tc.path))
		})
	}
}

func TestIsPayloadPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{`data["foo"]`, true},
		{`data["metadata"]`, true},
		{`stringData["secret"]`, true},
		{`binaryData["cert"]`, true},
		{"spec.containers[0].env[0].value", true},
		{"spec.template.spec.containers[0].env[0].value", true},
		{"spec.containers[0].env[0].name", false},
		{"spec.containers[0].env[0]", false},
		{"metadata.name", false},
		{"spec.template", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, IsPayloadPath(tc.path))
		})
	}
}

func TestIsEnvVarNamePath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"spec.containers[0].env[0].name", true},
		{"spec.template.spec.containers[0].env[0].name", true},
		{"spec.initContainers[0].env[0].name", true},
		{"spec.containers[0].env[0].value", false},
		{"spec.containers[0].env[0]", false},
		{"metadata.name", false},
		{"data[key]", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			assert.Equal(t, tc.want, IsEnvVarNamePath(tc.path))
		})
	}
}

func TestExtractRawValueResolved(t *testing.T) {
	manifest := map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"name": "nginx",
				},
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name": "web",
							"env": []any{
								map[string]any{
									"name":  "JSON_CONFIG",
									"value": `{"namespace":"production","setting":"val123"}`,
								},
							},
						},
					},
				},
			},
		},
	}

	// Environment variable string value: must NOT be reported as structured
	val, isStructured, ok := ExtractRawValueResolved(manifest, "spec.template.spec.containers[0].env[0].value")
	require.True(t, ok)
	assert.False(t, isStructured)
	assert.Equal(t, `{"namespace":"production","setting":"val123"}`, val)

	// Template ancestor object: must be reported as structured
	val, isStructured, ok = ExtractRawValueResolved(manifest, "spec.template")
	require.True(t, ok)
	assert.True(t, isStructured)
	assert.Contains(t, val, `"name":"nginx"`)
}

func TestHasObjectMetaIdentifiers(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want bool
	}{
		{
			name: "spec.template with labels",
			val:  `{"metadata":{"labels":{"app":"nginx"}}}`,
			want: true,
		},
		{
			name: "parent metadata object",
			val:  `{"name":"nginx","namespace":"default"}`,
			want: true,
		},
		{
			name: "metadata object with creationTimestamp and name",
			val:  `{"name":"nginx","creationTimestamp":"2023-01-01T00:00:00Z"}`,
			want: true,
		},
		{
			name: "nested workload template",
			val:  `{"template":{"metadata":{"name":"pod-name"}}}`,
			want: true,
		},
		{
			name: "scalar string",
			val:  "sample-scalar-val",
			want: false,
		},
		{
			name: "spec.jobTemplate with metadata.generateName only",
			val:  `{"metadata":{"generateName":"billing-cron-"},"spec":{"template":{"spec":{"containers":[{"name":"job"}]}}}}`,
			want: true,
		},
		{
			name: "direct metadata object with generateName and creationTimestamp",
			val:  `{"generateName":"billing-cron-","creationTimestamp":null}`,
			want: true,
		},
		{
			name: "plain json payload with generateName without metadata wrapper or ObjectMeta siblings",
			val:  `{"generateName":"billing-cron-","mode":"batch"}`,
			want: false,
		},
		{
			name: "json config data without metadata",
			val:  `{"host":"localhost","port":5432,"db":"mydb"}`,
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, HasObjectMetaIdentifiers(tc.val))
		})
	}
}

func legacyJSONRoundTrip(t *testing.T, obj map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(obj)
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out map[string]any
	require.NoError(t, dec.Decode(&out))
	return out
}

func TestNormalizeForPathExtraction(t *testing.T) {
	t.Run("nil and empty maps", func(t *testing.T) {
		assert.Nil(t, NormalizeForPathExtraction(nil))
		empty := map[string]any{}
		assert.Equal(t, map[string]any{}, NormalizeForPathExtraction(empty))
	})

	t.Run("already generic JSON tree performs zero allocations", func(t *testing.T) {
		obj := map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":      "nginx",
				"namespace": "default",
				"labels":    map[string]any{"app": "web"},
			},
			"spec": map[string]any{
				"hostNetwork": true,
				"replicas":    json.Number("3"),
				"containers": []any{
					map[string]any{
						"name":  "app",
						"image": "nginx:1.25",
					},
				},
			},
		}

		allocs := testing.AllocsPerRun(50, func() {
			got := NormalizeForPathExtraction(obj)
			if got == nil {
				t.Fatal("unexpected nil")
			}
		})
		assert.Equal(t, float64(0), allocs)
		assert.Equal(t, legacyJSONRoundTrip(t, obj), NormalizeForPathExtraction(obj))
	})

	t.Run("numbers convert identically to JSON decoder UseNumber without mutating input", func(t *testing.T) {
		obj := map[string]any{
			"intVal":        42,
			"int64Large":    int64(9007199254740993),
			"uintVal":       uint64(18446744073709551615),
			"floatNormal":   12.34,
			"floatZero":     0.0,
			"floatNegZero":  math.Copysign(0, -1),
			"floatTiny":     1e-8,
			"floatHuge":     1e25,
			"float32Tiny":   float32(1e-8),
			"float32Cutoff": float32(1e-6),
			"float32Zero":   float32(0),
			"float32Neg":    float32(math.Copysign(0, -1)),
			"float32Huge":   float32(1e21),
			"nestedNumbers": []any{int32(-7), float32(1.5)},
		}

		got := NormalizeForPathExtraction(obj)
		want := legacyJSONRoundTrip(t, obj)
		assert.Equal(t, want, got)

		// Original input must remain untouched.
		assert.IsType(t, int(0), obj["intVal"])
		assert.IsType(t, int64(0), obj["int64Large"])
	})

	t.Run("invalid UTF-8 strings and keys match JSON replacement", func(t *testing.T) {
		obj := map[string]any{
			"x":    "\xff",
			"\xff": "key-val",
		}
		got := NormalizeForPathExtraction(obj)
		want := legacyJSONRoundTrip(t, obj)
		assert.Equal(t, want, got)
		assert.Equal(t, "\xff", obj["x"])
	})

	t.Run("empty and invalid json.Number literals match JSON behavior", func(t *testing.T) {
		emptyNum := map[string]any{"x": json.Number("")}
		assert.Equal(t, legacyJSONRoundTrip(t, emptyNum), NormalizeForPathExtraction(emptyNum))
		assert.Equal(t, json.Number(""), emptyNum["x"])

		for _, bad := range []string{"invalid", "01", "1.", "1e", "1e+"} {
			invalidNum := map[string]any{"bad": json.Number(bad), "n": int64(7)}
			got := NormalizeForPathExtraction(invalidNum)
			assert.IsType(t, int64(0), got["n"], "invalid json.Number %q should fall back to original map", bad)
			assert.Equal(t, json.Number(bad), got["bad"])
		}
	})

	t.Run("typed structs and typed slices convert cleanly", func(t *testing.T) {
		type securityContext struct {
			Privileged bool `json:"privileged"`
		}
		type container struct {
			Name            string           `json:"name"`
			Args            []string         `json:"args"`
			SecurityContext *securityContext `json:"securityContext,omitempty"`
		}

		obj := map[string]any{
			"kind": "Pod",
			"metadata": map[string]string{
				"name": "typed-pod",
			},
			"spec": map[string]any{
				"containers": []container{
					{
						Name:            "app",
						Args:            []string{"--port", "8080"},
						SecurityContext: &securityContext{Privileged: true},
					},
				},
			},
		}

		got := NormalizeForPathExtraction(obj)
		assert.Equal(t, legacyJSONRoundTrip(t, obj), got)

		val, ok := ExtractRawValue(got, "spec.containers[0].securityContext.privileged")
		require.True(t, ok)
		assert.Equal(t, "true", val)

		nameVal, ok := ExtractRawValue(got, "metadata.name")
		require.True(t, ok)
		assert.Equal(t, "typed-pod", nameVal)

		// Original typed slice must not be mutated.
		_, stillTyped := obj["spec"].(map[string]any)["containers"].([]container)
		assert.True(t, stillTyped)
	})

	t.Run("typed nil map and slice match JSON null", func(t *testing.T) {
		var nilMap map[string]any
		var nilSlice []any
		obj := map[string]any{
			"m": nilMap,
			"s": nilSlice,
		}
		got := NormalizeForPathExtraction(obj)
		assert.Equal(t, legacyJSONRoundTrip(t, obj), got)
	})

	t.Run("unmarshalable value falls back to original object", func(t *testing.T) {
		obj := map[string]any{
			"bad": math.NaN(),
		}
		got := NormalizeForPathExtraction(obj)
		assert.True(t, math.IsNaN(got["bad"].(float64)))
	})
}

func BenchmarkNormalizeForPathExtraction(b *testing.B) {
	genericObj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "bench-pod",
			"namespace": "default",
			"labels":    map[string]any{"app": "example"},
		},
		"spec": map[string]any{
			"hostNetwork": true,
			"description": strings.Repeat("x", 4096),
		},
	}

	b.Run("generic-json", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = NormalizeForPathExtraction(genericObj)
		}
	})

	withIntsObj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      "bench-deploy",
			"namespace": "default",
			"labels":    map[string]any{"app": "example"},
		},
		"spec": map[string]any{
			"replicas":    int64(3),
			"hostNetwork": true,
			"description": strings.Repeat("x", 4096),
		},
	}

	b.Run("with-integers", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = NormalizeForPathExtraction(withIntsObj)
		}
	})
}
