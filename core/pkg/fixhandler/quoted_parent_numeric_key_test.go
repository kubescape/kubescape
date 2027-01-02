package fixhandler

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFixPathKeepsMetadataTextInsideQuotedKeys(t *testing.T) {
	for _, tc := range []struct{ name, path, input, want string }{
		{
			name:  "numeric key below a quoted key with annotation text",
			path:  `data."x.annotations[team]"['0']`,
			input: "data:\n  x.annotations[team]:\n    \"0\": old\n",
			want:  "data:\n  x.annotations[team]:\n    \"0\": updated\n",
		},
		{
			name:  "numeric key below a quoted key with label text",
			path:  `data."x.labels[team]"["0"]`,
			input: "data:\n  x.labels[team]:\n    \"0\": old\n",
			want:  "data:\n  x.labels[team]:\n    \"0\": updated\n",
		},
		{
			name:  "bracketed label below a quoted key with label text",
			path:  `data."x.labels[team]".labels[app.kubernetes.io/name]`,
			input: "data:\n  x.labels[team]:\n    labels:\n      app.kubernetes.io/name: old\n",
			want:  "data:\n  x.labels[team]:\n    labels:\n      app.kubernetes.io/name: updated\n",
		},
		{
			name:  "bracketed label with a quoted numeric key after it",
			path:  `metadata.labels[example.com/team]['0']`,
			input: "metadata:\n  labels:\n    example.com/team:\n      \"0\": old\n",
			want:  "metadata:\n  labels:\n    example.com/team:\n      \"0\": updated\n",
		},
		{
			name:  "quoted label key with label text inside",
			path:  `metadata.labels['x.labels[team]']`,
			input: "metadata:\n  labels:\n    x.labels[team]: old\n",
			want:  "metadata:\n  labels:\n    x.labels[team]: updated\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expression := FixPathToValidYamlExpression(tc.path, "updated", 0)
			t.Logf("fix path: %s", tc.path)
			t.Logf("expression: %s", expression)
			require.NotEmpty(t, expression, "the fix is skipped")

			got, err := ApplyFixToContent(context.Background(), tc.input, expression)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
