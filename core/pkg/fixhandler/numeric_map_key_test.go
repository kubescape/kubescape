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
