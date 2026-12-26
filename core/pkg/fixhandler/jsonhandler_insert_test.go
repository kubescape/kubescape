package fixhandler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prettyJSONPod is a JSON Pod indented over several lines, with one-line
// objects and arrays and an escaped string. Re-encoding the file would expand
// the objects and arrays and decode the escape.
const prettyJSONPod = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "first",
    "labels": {"app": "web", "tier": "front"},
    "annotations": {"owner": "caf\u00e9 team"}
  },
  "spec": {
    "containers": [
      {
        "name": "app",
        "image": "nginx:1.25",
        "args": ["--port", "8080"],
        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}}
      }
    ]
  }
}
`

const prettyJSONPodResources = `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}}
`

func fixesFor(expressions ...string) []ResourceFixInfo {
	paths := map[string]armotypes.FixPath{}
	for _, expression := range expressions {
		paths[expression] = armotypes.FixPath{}
	}
	return []ResourceFixInfo{{Resource: podResource("first"), YamlExpressions: paths}}
}

// A fix that adds a field writes it in place, as JSON, so everything it
// doesn't touch stays as written.
func TestApplyFixToFileContentAddsAFieldToAJSONManifestInPlace(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expressions []string
		want        string
	}{
		{
			name:        "a missing object in an object over several lines",
			input:       prettyJSONPod,
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.readOnlyRootFilesystem |= true`},
			want: strings.Replace(prettyJSONPod, prettyJSONPodResources, `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
        "securityContext": {"readOnlyRootFilesystem": true}
`, 1),
		},
		{
			name:  "two fields in the same missing object",
			input: prettyJSONPod,
			expressions: []string{
				`select(di==0) | .spec.containers[0].securityContext.allowPrivilegeEscalation |= false`,
				`select(di==0) | .spec.containers[0].securityContext.readOnlyRootFilesystem |= true`,
			},
			want: strings.Replace(prettyJSONPod, prettyJSONPodResources, `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
        "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true}
`, 1),
		},
		{
			name:        "a string value",
			input:       prettyJSONPod,
			expressions: []string{`select(di==0) | .spec.containers[0].imagePullPolicy |= "Always"`},
			want: strings.Replace(prettyJSONPod, prettyJSONPodResources, `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
        "imagePullPolicy": "Always"
`, 1),
		},
		{
			name:        "a field after an array that closes on its own line",
			input:       prettyJSONPod,
			expressions: []string{`select(di==0) | .spec.automountServiceAccountToken |= false`},
			want:        strings.Replace(prettyJSONPod, "    ]\n  }\n}", "    ],\n    \"automountServiceAccountToken\": false\n  }\n}", 1),
		},
		{
			name:        "CRLF line breaks",
			input:       strings.ReplaceAll(prettyJSONPod, "\n", "\r\n"),
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.readOnlyRootFilesystem |= true`},
			want: strings.ReplaceAll(strings.Replace(prettyJSONPod, prettyJSONPodResources, `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
        "securityContext": {"readOnlyRootFilesystem": true}
`, 1), "\n", "\r\n"),
		},
		{
			name:        "tab indentation",
			input:       strings.ReplaceAll(prettyJSONPod, "  ", "\t"),
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.readOnlyRootFilesystem |= true`},
			want: strings.ReplaceAll(strings.Replace(prettyJSONPod, prettyJSONPodResources, `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
        "securityContext": {"readOnlyRootFilesystem": true}
`, 1), "  ", "\t"),
		},
		{
			name:        "a one-line object",
			input:       podWithALargeInteger,
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.privileged |= false`},
			want:        strings.Replace(podWithALargeInteger, `"image": "nginx"}`, `"image": "nginx", "securityContext": {"privileged": false}}`, 1),
		},
		{
			name:        "a minified document",
			input:       `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"},"spec":{"containers":[{"name":"c","image":"nginx"}]}}`,
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.privileged |= false`},
			want:        `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"},"spec":{"containers":[{"name":"c","image":"nginx", "securityContext": {"privileged": false}}]}}`,
		},
		{
			name:        "an empty object",
			input:       strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "securityContext": {},`, 1),
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.privileged |= false`},
			want:        strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "securityContext": {"privileged": false},`, 1),
		},
		{
			name:        "a null field",
			input:       strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "securityContext": null,`, 1),
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.privileged |= false`},
			want:        strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "securityContext": {"privileged": false},`, 1),
		},
		{
			name:        "a null string field",
			input:       strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "imagePullPolicy": null,`, 1),
			expressions: []string{`select(di==0) | .spec.containers[0].imagePullPolicy |= "Always"`},
			want:        strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "imagePullPolicy": "Always",`, 1),
		},
		{
			name:        "an item appended to a one-line array",
			input:       strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "securityContext": {"capabilities": {"drop": ["NET_RAW"]}},`, 1),
			expressions: []string{`select(di==0) | .spec.containers[0].securityContext.capabilities.drop += ["ALL"]`},
			want:        strings.Replace(prettyJSONPod, `"image": "nginx:1.25",`, `"image": "nginx:1.25", "securityContext": {"capabilities": {"drop": ["NET_RAW", "ALL"]}},`, 1),
		},
		{
			name: "an item appended to an array over several lines",
			input: strings.Replace(prettyJSONPod, `"args": ["--port", "8080"],`, `"args": [
          "--port"
        ],`, 1),
			expressions: []string{`select(di==0) | .spec.containers[0].args += ["8080"]`},
			want: strings.Replace(prettyJSONPod, `"args": ["--port", "8080"],`, `"args": [
          "--port",
          "8080"
        ],`, 1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixed, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", tt.input, fixesFor(tt.expressions...))

			require.NoError(t, err)
			assert.Equal(t, tt.want, fixed)
			assert.True(t, json.Valid([]byte(fixed)), "the fixed file must still be JSON:\n%s", fixed)
		})
	}
}

// The YAML decoder the in-place editor uses rejects the JSON escape "\/", so
// such a file is still re-encoded, and stays JSON.
func TestApplyFixToFileContentReEncodesAJSONManifestTheEditorCannotRead(t *testing.T) {
	input := strings.Replace(podWithALargeInteger, `"name": "first",`, `"name": "first", "annotations": {"path": "a\/b"},`, 1)

	fixed, err := applyFixToFileContent(context.Background(), "/tmp/pod.json", input, fixesFor(`select(di==0) | .spec.containers[0].securityContext.privileged |= false`))

	require.NoError(t, err)
	assert.NotEqual(t, strings.Count(input, "\n"), strings.Count(fixed, "\n"), "the file must have been re-encoded:\n%s", fixed)
	assert.Contains(t, fixed, `"generation": 9007199254740993`)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(fixed), &decoded), "the fixed file must still be JSON:\n%s", fixed)
	container := decoded["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	assert.Equal(t, map[string]any{"privileged": false}, container["securityContext"])
	assert.Equal(t, "a/b", decoded["metadata"].(map[string]any)["annotations"].(map[string]any)["path"])
}

// MCP apply_remediation and the LSP code actions fix through ApplyFixesInPlace,
// which must add the field in place too.
func TestApplyFixesInPlaceAddsAFieldToAJSONManifestInPlace(t *testing.T) {
	const expression = `select(di==0) | .spec.containers[0].securityContext.readOnlyRootFilesystem |= true`

	fixed, expressions, err := ApplyFixesInPlace(context.Background(), "/tmp/pod.json", prettyJSONPod, fixesFor(expression))

	require.NoError(t, err)
	assert.Equal(t, []string{expression}, expressions)
	assert.Equal(t, strings.Replace(prettyJSONPod, prettyJSONPodResources, `        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},
        "securityContext": {"readOnlyRootFilesystem": true}
`, 1), fixed)
}

// kubescape fix --output-patch shows only the line the field follows and the
// field itself.
func TestBuildPatchAddsAFieldToAJSONManifestInPlace(t *testing.T) {
	baseDir := t.TempDir()
	source := writeManifest(t, baseDir, "pod.json", prettyJSONPod)
	fix := fixesFor(`select(di==0) | .spec.containers[0].securityContext.readOnlyRootFilesystem |= true`)[0]
	fix.FilePath, fix.relativePath = source, "pod.json"

	result, err := patchHandler(baseDir, "").BuildPatch(context.Background(), []ResourceFixInfo{fix})

	require.NoError(t, err)
	var removed, added []string
	for _, line := range strings.Split(result.Patch, "\n") {
		switch {
		case strings.HasPrefix(line, "---"), strings.HasPrefix(line, "+++"):
		case strings.HasPrefix(line, "-"):
			removed = append(removed, line[1:])
		case strings.HasPrefix(line, "+"):
			added = append(added, line[1:])
		}
	}
	assert.Equal(t, []string{`        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}}`}, removed, "the patch:\n%s", result.Patch)
	assert.Equal(t, []string{
		`        "resources": {"limits": {"cpu": "500m", "memory": "128Mi"}},`,
		`        "securityContext": {"readOnlyRootFilesystem": true}`,
	}, added)
}

// YAML flow collections get the same placement. Keys are quoted only where
// the collection's own keys are double-quoted; block mappings are unchanged.
func TestYAMLTreeEditor_FlowInsertionFollowsTheCollection(t *testing.T) {
	tests := []struct{ name, input, expression, want string }{
		{
			name:       "plain keys over several lines",
			input:      "spec: {\n  old: true\n}\n",
			expression: `select(di==0).spec.new |= false`,
			want:       "spec: {\n  old: true,\n  new: false\n}\n",
		},
		{
			name:       "double-quoted keys",
			input:      "spec: {\"old\": true}\n",
			expression: `select(di==0).spec.new |= "value"`,
			want:       "spec: {\"old\": true, \"new\": \"value\"}\n",
		},
		{
			name:       "plain keys on one line",
			input:      "spec: {old: true}\n",
			expression: `select(di==0).spec.new |= "value"`,
			want:       "spec: {old: true, new: value}\n",
		},
		{
			name:       "a trailing comma",
			input:      "spec: {\n  old: true,\n}\n",
			expression: `select(di==0).spec.new |= false`,
			want:       "spec: {\n  old: true,\n new: false}\n",
		},
		{
			name:       "a comment after the last entry",
			input:      "spec: {\n  old: true # note\n}\n",
			expression: `select(di==0).spec.new |= false`,
			want:       "spec: {\n  old: true # note\n, new: false}\n",
		},
		{
			name:       "a block mapping with double-quoted keys",
			input:      "\"spec\":\n  \"old\": true\n",
			expression: `select(di==0).spec.new |= "value"`,
			want:       "\"spec\":\n  \"old\": true\n  new: value\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkYAMLEdit(t, tt.input, tt.expression, tt.want)
		})
	}
}
