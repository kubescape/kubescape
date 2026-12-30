package webhook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const labelSelectorWebhook = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: policy
webhooks:
- name: check.example.com
  admissionReviewVersions: [v1]
  sideEffects: None
  clientConfig: {url: "https://hook.example.com"}
  objectSelector: {matchLabels: {policy: "on"}}
  rules:
  - {apiGroups: [apps], apiVersions: [v1], operations: [CREATE], resources: [deployments]}
`

// Workloads that share an apiVersion, kind, namespace and name must each be
// reported where they are defined.
func TestCoverageSARIF_SameIdentityKeepsItsOwnLocation(t *testing.T) {
	// The webhook covers a Deployment labeled "on" and not one labeled "off".
	deploy := func(metadata, policy string) string {
		return fmt.Sprintf("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  %s\n  namespace: shop\n  labels: {policy: %q}\n", metadata, policy)
	}
	on, off := deploy("name: web", "on"), deploy("name: web", "off")
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n  namespace: shop\n"

	tests := []struct {
		name  string
		files map[string]string
		stdin string
		args  []string
		want  []string // the location of each finding, "" for none
	}{
		{
			name:  "uncovered workload in the second file",
			files: map[string]string{"a.yaml": on, "b.yaml": off},
			want:  []string{"apps/b.yaml:1"},
		},
		{
			name:  "uncovered workload in the first file",
			files: map[string]string{"a.yaml": off, "b.yaml": on},
			want:  []string{"apps/a.yaml:1"},
		},
		{
			name:  "both uncovered",
			files: map[string]string{"a.yaml": off, "b.yaml": "# staging\n" + off},
			want:  []string{"apps/a.yaml:1", "apps/b.yaml:2"},
		},
		{
			name:  "documents of one file with another kind between",
			files: map[string]string{"a.yaml": on + "---\n" + configMap + "---\n" + off},
			want:  []string{"apps/a.yaml:14"},
		},
		{
			name: "List in the second file",
			files: map[string]string{
				"a.yaml": on,
				"b.yaml": "apiVersion: v1\nkind: List\nitems:\n- " + strings.TrimSuffix(strings.ReplaceAll(off, "\n", "\n  "), "  "),
			},
			want: []string{"apps/b.yaml:1"},
		},
		{
			name:  "generateName",
			files: map[string]string{"a.yaml": deploy("generateName: web-", "on") + "---\n" + deploy("generateName: api-", "off")},
			want:  []string{"apps/a.yaml:8"},
		},
		{
			name:  "null name and null labels",
			files: map[string]string{"a.yaml": deploy("name: null", "on"), "b.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: null, namespace: shop, labels: null}\n"},
			want:  []string{"apps/b.yaml:1"},
		},
		{
			name:  "filters that drop earlier workloads",
			files: map[string]string{"a.yaml": strings.ReplaceAll(off, "shop", "dev"), "b.yaml": on, "c.yaml": off},
			args:  []string{"--namespace", "shop", "--workload", "deployment/web", "--verdict", "not-matched"},
			want:  []string{"apps/c.yaml:1"},
		},
		{
			name:  "stdin has no file",
			stdin: on + "---\n" + off,
			want:  []string{""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.Mkdir("apps", 0o700))
			require.NoError(t, os.WriteFile("hook.yaml", []byte(labelSelectorWebhook), 0o600))
			for name, content := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join("apps", name), []byte(content), 0o600))
			}
			input := "apps"
			if tt.stdin != "" {
				input = "-"
			}

			var out bytes.Buffer
			cmd := GetWebhookCmd()
			cmd.SetIn(strings.NewReader(tt.stdin))
			cmd.SetOut(&out)
			cmd.SetArgs(append([]string{"coverage", input, "--webhooks", "hook.yaml", "--format", "sarif"}, tt.args...))
			require.NoError(t, cmd.Execute())

			var log sarifLog
			require.NoError(t, json.Unmarshal(out.Bytes(), &log))
			require.Len(t, log.Runs, 1)
			got := []string{}
			for _, result := range log.Runs[0].Results {
				location := ""
				if len(result.Locations) > 0 {
					physical := result.Locations[0].PhysicalLocation
					location = fmt.Sprintf("%s:%d", physical.ArtifactLocation.URI, physical.Region.StartLine)
				}
				got = append(got, location)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
