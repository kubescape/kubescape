package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPerContextOutputPaths_SeparateInvocations(t *testing.T) {
	tests := []struct {
		name   string
		first  string
		second string
	}{
		{"trailing_dot", "prod.", "prod"},
		{"colon_underscore", "prod:blue", "prod_blue"},
		{"asterisk_underscore", "prod*blue", "prod_blue"},
		{"question_underscore", "prod?blue", "prod_blue"},
		{"control_underscore", "prod\x01blue", "prod_blue"},
		{"trailing_space", "prod ", "prod"},
		{"escape_marker", "prod:blue", "prod%3ablue"},
		{"escape_marker_case", "prod:blue", "prod%3Ablue"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "report.json")

			firstPaths, err := perContextOutputPaths(
				output, []string{tt.first, "first-peer"},
				[]string{"json"}, false,
			)
			require.NoError(t, err)

			secondPaths, err := perContextOutputPaths(
				output, []string{tt.second, "second-peer"},
				[]string{"json"}, false,
			)
			require.NoError(t, err)

			first := firstPaths[tt.first]
			second := secondPaths[tt.second]

			t.Logf("first context=%q path=%q", tt.first, first)
			t.Logf("second context=%q path=%q", tt.second, second)

			require.NoError(t, os.WriteFile(
				first, []byte("first report"), 0600,
			))

			require.NoError(t, os.WriteFile(
				second, []byte("second report"), 0600,
			))

			got, err := os.ReadFile(first)
			require.NoError(t, err)

			t.Logf("first report after second write: %q", got)

			require.Equal(t, "first report", string(got),
				"second invocation must not overwrite the first context's report")

			require.NotEqual(t, first, second)

			repeated, err := perContextOutputPaths(
				output, []string{tt.first, "third-peer"},
				[]string{"json"}, false,
			)
			require.NoError(t, err)
			require.Equal(t, first, repeated[tt.first],
				"filename must remain stable across invocations")
		})
	}
}
