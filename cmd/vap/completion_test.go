package vap

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetVapHelperCmd_FlagCompletions(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected []string
		excluded []string
	}{
		{
			name:     "list-policies format lists supported formats",
			args:     []string{"__complete", "vap", "list-policies", "--format", ""},
			expected: []string{"pretty-print", "json", "yaml", "csv"},
		},
		{
			name:     "create-policy-binding action lists admission actions",
			args:     []string{"__complete", "vap", "create-policy-binding", "--action", ""},
			expected: []string{"Deny", "Warn", "Audit"},
		},
		{
			name:     "create-policy-binding action completes comma-separated segment with canonical case",
			args:     []string{"__complete", "vap", "create-policy-binding", "--action", "Audit,w"},
			expected: []string{"Audit,Warn"},
			excluded: []string{"Audit,warn", "Audit,Audit", "Audit,Deny"},
		},
		{
			name:     "create-policy-binding action excludes Warn when Deny is selected",
			args:     []string{"__complete", "vap", "create-policy-binding", "--action", "Deny,"},
			expected: []string{"Deny,Audit"},
			excluded: []string{"Deny,Warn", "Deny,Deny"},
		},
		{
			name:     "create-policy-binding action excludes Deny when Warn is selected",
			args:     []string{"__complete", "vap", "create-policy-binding", "--action", "Warn,"},
			expected: []string{"Warn,Audit"},
			excluded: []string{"Warn,Deny", "Warn,Warn"},
		},
		{
			name:     "create-policy-binding control suggests embedded control IDs",
			args:     []string{"__complete", "vap", "create-policy-binding", "--control", "C-0016"},
			expected: []string{"C-0016"},
		},
		{
			name:     "create-policy-binding policy suggests embedded policy names",
			args:     []string{"__complete", "vap", "create-policy-binding", "--policy", "kubescape-c-0016"},
			expected: []string{"kubescape-c-0016-allow-privilege-escalation"},
		},
		{
			name:     "generate-policy control suggests embedded control IDs",
			args:     []string{"__complete", "vap", "generate-policy", "--control", "C-0016"},
			expected: []string{"C-0016"},
		},
		{
			name:     "generate-policy policy suggests embedded policy names",
			args:     []string{"__complete", "vap", "generate-policy", "--policy", "kubescape-c-0016"},
			expected: []string{"kubescape-c-0016-allow-privilege-escalation"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetVapHelperCmd())

			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(io.Discard)
			root.SetArgs(tt.args)
			require.NoError(t, root.Execute())

			lines := strings.Split(strings.TrimSpace(output.String()), "\n")
			for _, exp := range tt.expected {
				assert.Contains(t, lines, exp)
			}
			for _, exc := range tt.excluded {
				assert.NotContains(t, lines, exc)
			}
		})
	}
}
