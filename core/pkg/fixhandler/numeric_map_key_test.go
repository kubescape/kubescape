package fixhandler

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFixPathToValidYamlExpression_OverflowingNumericMapKey(t *testing.T) {
	const key = "12345678901234567890"

	input := "apiVersion: v1\n" +
		"kind: ConfigMap\n" +
		"metadata:\n  name: numeric-key-config\n" +
		"data:\n  \"" + key + "\": old\n" +
		"  keep: untouched\n"

	want := strings.Replace(input, ": old\n", ": updated\n", 1)

	tests := []struct {
		name string
		path string
	}{
		{"unquoted", "data[" + key + "]"},
		{"single_quoted", "data['" + key + "']"},
		{"double_quoted", "data[\"" + key + "\"]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expression := FixPathToValidYamlExpression(tt.path, "updated", 0)

			t.Logf("fix path: %s", tt.path)
			t.Logf("generated expression: %q", expression)

			require.NotEmpty(t, expression)

			got, err := ApplyFixToContent(
				context.Background(), input, expression,
			)

			require.NoError(t, err)
			t.Logf("resulting manifest:\n%s", got)

			assert.Equal(t, want, got)
		})
	}
}

func TestFixPathToValidYamlExpression_NumericKeySemantics(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		input string
		want  string
	}{
		{
			name:  "ordinary array index",
			path:  "items[0]",
			input: "items:\n  - old\n  - untouched\n",
			want:  "items:\n  - updated\n  - untouched\n",
		},
		{
			name:  "quoted small numeric key",
			path:  "data['0']",
			input: "data:\n  \"0\": old\n  keep: untouched\n",
			want:  "data:\n  \"0\": updated\n  keep: untouched\n",
		},
		{
			name:  "quoted key containing brackets",
			path:  `data."key[12345678901234567890]"`,
			input: "data:\n  \"key[12345678901234567890]\": old\n",
			want:  "data:\n  \"key[12345678901234567890]\": updated\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expression := FixPathToValidYamlExpression(tt.path, "updated", 0)
			require.NotEmpty(t, expression)

			got, err := ApplyFixToContent(
				context.Background(), tt.input, expression,
			)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFixPathToValidYamlExpression_OverflowDoesNotRewriteSequence(t *testing.T) {
	input := "items:\n  - old\n  - untouched\n"

	expression := FixPathToValidYamlExpression(
		"items[12345678901234567890]", "updated", 0,
	)

	if expression == "" {
		return
	}

	got, err := ApplyFixToContent(
		context.Background(), input, expression,
	)

	t.Logf("result: %q, error: %v", got, err)

	if err == nil {
		assert.Equal(t, input, got)
	}
}

func TestJSONNumericMapKeyDoesNotRewriteSequence(t *testing.T) {
	inputs := []struct {
		name    string
		content string
	}{
		{
			name:    "ordinary JSON",
			content: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first"},"spec":{"values":["old","untouched"]}}`,
		},
		{
			name:    "JSON requiring escape fallback",
			content: `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first","annotations":{"path":"a\/b"}},"spec":{"values":["old","untouched"]}}`,
		},
	}

	paths := []struct {
		name string
		path string
	}{
		{"single_quoted", "spec.values['0']"},
		{"double_quoted", `spec.values["0"]`},
		{"normalized", `spec.values."0"`},
		{"overflowing", "spec.values[12345678901234567890]"},
	}

	for _, input := range inputs {
		for _, path := range paths {
			t.Run(input.name+"/"+path.name, func(t *testing.T) {
				expression := FixPathToValidYamlExpression(path.path, "updated", 0)
				require.NotEmpty(t, expression)

				got, err := applyFixToFileContent(
					context.Background(),
					"pod.json",
					input.content,
					fixesFor(expression),
				)

				t.Logf("expression: %s", expression)
				t.Logf("result: %q, error: %v", got, err)

				require.Error(t, err, "a mapping-key fix must not modify a JSON sequence")
				assert.Empty(t, got, "a rejected edit must not return modified content")
			})
		}
	}
}

func TestJSONNumericMapKeyPreservesValidFixes(t *testing.T) {
	const prefix = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first","annotations":{"path":"a\/b"}},"spec":`

	tests := []struct {
		name  string
		path  string
		input string
		want  string
	}{
		{
			name:  "quoted numeric map key",
			path:  "spec.values['0']",
			input: prefix + `{"values":{"0":"old","keep":"untouched"}}}`,
			want:  prefix + `{"values":{"0":"updated","keep":"untouched"}}}`,
		},
		{
			name:  "ordinary array index",
			path:  "spec.values[0]",
			input: prefix + `{"values":["old","untouched"]}}`,
			want:  prefix + `{"values":["updated","untouched"]}}`,
		},
		{
			name:  "overflowing numeric map key",
			path:  "spec.values[12345678901234567890]",
			input: prefix + `{"values":{"12345678901234567890":"old","keep":"untouched"}}}`,
			want:  prefix + `{"values":{"12345678901234567890":"updated","keep":"untouched"}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expression := FixPathToValidYamlExpression(tt.path, "updated", 0)
			require.NotEmpty(t, expression)

			got, err := applyFixToFileContent(
				context.Background(), "pod.json", tt.input,
				fixesFor(expression),
			)

			t.Logf("result: %s", got)

			require.NoError(t, err)
			assert.JSONEq(t, tt.want, got)
		})
	}
}

func TestJSONFallbackRejectsMappingSequenceBypasses(t *testing.T) {
	cases := []struct {
		name      string
		path      string
		values    string
		wantError string
	}{
		{
			"numeric_index_on_mapping",
			"spec.values[0]['0']",
			`{"0":["old","keep"]}`,
			"cannot apply sequence index",
		},
		{
			"star_pattern",
			`spec.values."foo*"['0']`,
			`{"fooA":["old","keep"]}`,
			"nonliteral key",
		},
		{
			"question_pattern",
			`spec.values."foo?"['0']`,
			`{"fooA":["old","keep"]}`,
			"nonliteral key",
		},
		{
			"literal_and_pattern_match",
			`spec.values."foo*"['0']`,
			`{"foo*":{"0":"old"},"fooA":["old","keep"]}`,
			"nonliteral key",
		},
	}

	inputs := []struct {
		name     string
		metadata string
	}{
		{"ordinary_JSON", `{"name":"first"}`},
		{"escape_fallback", `{"name":"first","annotations":{"path":"a\/b"}}`},
	}

	for _, tc := range cases {
		for _, input := range inputs {
			t.Run(tc.name+"/"+input.name, func(t *testing.T) {
				content := `{"apiVersion":"v1","kind":"Pod","metadata":` +
					input.metadata +
					`,"spec":{"values":` + tc.values + `}}`

				expression := FixPathToValidYamlExpression(tc.path, "updated", 0)
				require.NotEmpty(t, expression)

				got, err := applyFixToJSONContent(
					context.Background(), content, expression, fixesFor(expression),
				)

				t.Logf("Expression: %s", expression)
				t.Logf("Result: %q", got)
				t.Logf("Error: %v", err)

				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantError)
				assert.Empty(t, got)

				if input.name == "escape_fallback" || tc.name == "numeric_index_on_mapping" {
					got, err = applyFixToFileContent(
						context.Background(), "pod.json", content, fixesFor(expression),
					)
					require.Error(t, err)
					require.Contains(t, err.Error(), tc.wantError)
					assert.Empty(t, got)
				}
			})
		}
	}
}

func TestJSONFallbackPreservesLiteralPatternKey(t *testing.T) {
	const input = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first","annotations":{"path":"a\/b"}},"spec":{"values":{"foo*":{"0":"old"},"keep":"untouched"}}}`
	const want = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"first","annotations":{"path":"a\/b"}},"spec":{"values":{"foo*":{"0":"updated"},"keep":"untouched"}}}`

	expression := FixPathToValidYamlExpression(
		`spec.values."foo*"['0']`, "updated", 0,
	)
	require.NotEmpty(t, expression)

	got, err := applyFixToJSONContent(
		context.Background(), input, expression, fixesFor(expression),
	)
	require.NoError(t, err)
	assert.JSONEq(t, want, got)
}
