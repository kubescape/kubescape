package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPerContextOutputPath_WindowsSafeNames(t *testing.T) {
	tests := []struct {
		name        string
		output      string
		kubeContext string
		want        string
	}{
		{
			name:        "EKS ARN",
			output:      "report.json",
			kubeContext: "arn:aws:eks:us-east-1:111122223333:cluster/prod",
			want:        "report.arn%3aaws%3aeks%3aus-east-1%3a111122223333%3acluster_prod.json",
		},
		{
			name:        "Windows invalid characters",
			output:      "report.json",
			kubeContext: "a:b*c?d<e>f|g\"h/i\\j",
			want:        "report.a%3ab%2ac%3fd%3ce%3ef%7cg%22h_i_j.json",
		},
		{
			name:        "control characters",
			output:      "report.json",
			kubeContext: "prod\x00\x01\x1fdev",
			want:        "report.prod%00%01%1fdev.json",
		},
		{
			name:        "trailing dots",
			output:      "report",
			kubeContext: "prod...",
			want:        "report.prod%2e%2e%2e",
		},
		{
			name:        "trailing spaces and dots",
			output:      "report",
			kubeContext: "prod. . ",
			want:        "report.prod%2e%20%2e%20",
		},
		{
			name:        "ordinary context unchanged",
			output:      "report.json",
			kubeContext: "prod.eu-west-1__blue",
			want:        "report.prod.eu-west-1__blue.json",
		},
		{
			name:        "trailing spaces",
			output:      "report",
			kubeContext: "prod   ",
			want:        "report.prod%20%20%20",
		},
		{
			name:        "directory and extension preserved",
			output:      filepath.Join("reports", "report.yaml"),
			kubeContext: "prod:blue",
			want:        filepath.Join("reports", "report.prod%3ablue.yaml"),
		},
		{
			name:        "Unicode preserved",
			output:      "report.json",
			kubeContext: "pr\u00f3d",
			want:        "report.pr\u00f3d.json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := perContextOutputPath(tt.output, tt.kubeContext)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPerContextOutputPath_DotOnlyContextEncoded(t *testing.T) {
	for _, context := range []string{".", "..", "...", " . . "} {
		t.Run(context, func(t *testing.T) {
			path, err := perContextOutputPath(
				filepath.Join(t.TempDir(), "report.json"), context,
			)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, []byte("report"), 0600))
		})
	}
}

func TestPerContextOutputPaths_WindowsSanitizationKeepsDistinctNames(t *testing.T) {
	tests := []struct {
		name     string
		contexts []string
	}{
		{
			name:     "colon and slash",
			contexts: []string{"prod:blue", "prod/blue"},
		},
		{
			name:     "colon and underscore",
			contexts: []string{"prod:blue", "prod_blue"},
		},
		{
			name:     "trailing dots",
			contexts: []string{"prod.", "prod"},
		},
		{
			name:     "case folded sanitized names",
			contexts: []string{"Prod:Blue", "prod_blue"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths, err := perContextOutputPaths(
				"report.json", tt.contexts, []string{"json"}, false,
			)
			require.NoError(t, err)
			require.Len(t, paths, 2)
			assert.NotEqual(t, paths[tt.contexts[0]], paths[tt.contexts[1]])
		})
	}
}

func TestPerContextOutputPath_WindowsSafeFileWrite(t *testing.T) {
	dir := t.TempDir()
	context := "arn:aws:eks:us-east-1:111122223333:cluster/prod"
	want := "report.arn%3aaws%3aeks%3aus-east-1%3a111122223333%3acluster_prod.json"

	path, err := perContextOutputPath(filepath.Join(dir, "report.json"), context)
	require.NoError(t, err)

	t.Logf("Derived report path: %s", path)

	content := []byte(`{"test":"fleet report"}`)
	err = os.WriteFile(path, content, 0600)
	t.Logf("File write error: %v", err)
	require.NoError(t, err)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, want, entries[0].Name())

	got, err := os.ReadFile(filepath.Join(dir, want))
	require.NoError(t, err)
	assert.Equal(t, content, got)
}

func TestPerContextOutputPath_DiscardContextValidation(t *testing.T) {
	tests := []struct {
		name    string
		context string
		wantErr bool
	}{
		{name: "dot", context: "."},
		{name: "double dot", context: ".."},
		{name: "multiple dots", context: "..."},
		{name: "padded dots", context: " . . "},
		{name: "ordinary context", context: "prod"},
		{name: "empty context", context: "", wantErr: true},
		{name: "whitespace context", context: "   ", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := perContextOutputPath(os.DevNull, tt.context)
			t.Logf("context=%q output=%q error=%v", tt.context, got, err)
			if tt.wantErr {
				require.ErrorContains(t, err, "empty kube context name")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, os.DevNull, got)
		})
	}
}

func TestPerContextOutputPaths_DiscardDotContexts(t *testing.T) {
	paths, err := perContextOutputPaths(
		os.DevNull, []string{".", "..", "prod"}, []string{"json"}, false,
	)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		".":    os.DevNull,
		"..":   os.DevNull,
		"prod": os.DevNull,
	}, paths)
}
