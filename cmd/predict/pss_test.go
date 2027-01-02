package predict

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestGetPredictCmd(t *testing.T) {
	cmd := GetPredictCmd()
	require.NotNil(t, cmd)
	assert.Equal(t, "predict", cmd.Use)

	pssSubCmd, _, err := cmd.Find([]string{"pss"})
	require.NoError(t, err)
	require.NotNil(t, pssSubCmd)
	assert.Equal(t, "pss [<path>.../`-`] [flags]", pssSubCmd.Use)

	assert.NotNil(t, pssSubCmd.Flags().Lookup("namespace"))
	assert.NotNil(t, pssSubCmd.Flags().Lookup("level"))
	assert.NotNil(t, pssSubCmd.Flags().Lookup("workload"))
	assert.NotNil(t, pssSubCmd.Flags().Lookup("format"))
	assert.NotNil(t, pssSubCmd.Flags().Lookup("output"))
	assert.NotNil(t, pssSubCmd.Flags().Lookup("verbose"))
}

func TestGetPredictCmd_RejectsUnexpectedArgs(t *testing.T) {
	t.Run("args validation", func(t *testing.T) {
		tests := []struct {
			name        string
			args        []string
			wantErr     bool
			errContains string
		}{
			{
				name:    "no arguments is accepted",
				args:    []string{},
				wantErr: false,
			},
			{
				name:        "unexpected single argument is rejected",
				args:        []string{"unexpected"},
				wantErr:     true,
				errContains: `unknown command "unexpected" for "predict"`,
			},
			{
				name:        "multiple unexpected arguments rejected on first unknown command",
				args:        []string{"foo", "bar"},
				wantErr:     true,
				errContains: `unknown command "foo" for "predict"`,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cmd := GetPredictCmd()
				err := cmd.Args(cmd, tt.args)
				if tt.wantErr {
					require.Error(t, err)
					assert.Contains(t, err.Error(), tt.errContains)
				} else {
					require.NoError(t, err)
				}
			})
		}
	})

	t.Run("command execution", func(t *testing.T) {
		tests := []struct {
			name        string
			args        []string
			wantErr     bool
			errContains string
			outContains string
		}{
			{
				name:        "no arguments displays help without error",
				args:        []string{},
				wantErr:     false,
				outContains: "Predict which workloads would fail or break under security policy",
			},
			{
				name:        "unexpected argument fails execution",
				args:        []string{"unexpected"},
				wantErr:     true,
				errContains: `unknown command "unexpected" for "predict"`,
			},
			{
				name:        "multiple unexpected arguments fail execution",
				args:        []string{"foo", "bar"},
				wantErr:     true,
				errContains: `unknown command "foo" for "predict"`,
			},
			{
				name:        "valid subcommand pss routes normally",
				args:        []string{"pss", "--help"},
				wantErr:     false,
				outContains: "predict pss [<path>.../`-`] [flags]",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cmd := GetPredictCmd()
				cmd.SilenceErrors = true
				cmd.SilenceUsage = true

				var out bytes.Buffer
				cmd.SetArgs(tt.args)
				cmd.SetOut(&out)
				cmd.SetErr(&out)

				err := cmd.Execute()
				if tt.wantErr {
					require.Error(t, err)
					assert.Contains(t, err.Error(), tt.errContains)
				} else {
					require.NoError(t, err)
					if tt.outContains != "" {
						assert.Contains(t, out.String(), tt.outContains)
					}
				}
			})
		}
	})
}

func TestRunPSS_FlagValidation(t *testing.T) {
	ctx := context.Background()

	t.Run("invalid level", func(t *testing.T) {
		flags := &pssFlags{level: "InvalidLevel"}
		err := runPSS(ctx, flags, []string{"some/file.yaml"})
		assert.ErrorContains(t, err, "invalid PSS level")
	})

	t.Run("unsupported format", func(t *testing.T) {
		flags := &pssFlags{level: "Restricted", format: "invalid-fmt"}
		err := runPSS(ctx, flags, []string{"some/file.yaml"})
		assert.ErrorContains(t, err, "unsupported format")
	})

	t.Run("empty format", func(t *testing.T) {
		flags := &pssFlags{level: "Restricted", format: "   "}
		err := runPSS(ctx, flags, []string{"some/file.yaml"})
		assert.ErrorContains(t, err, "format cannot be empty")
	})

	t.Run("cluster mode without namespace", func(t *testing.T) {
		flags := &pssFlags{level: "Restricted", format: "pretty-printer", namespace: ""}
		err := runPSS(ctx, flags, nil)
		assert.ErrorContains(t, err, "--namespace (-n) is required")
	})

	t.Run("cluster mode with whitespace namespace", func(t *testing.T) {
		flags := &pssFlags{level: "Restricted", format: "pretty-printer", namespace: "   "}
		err := runPSS(ctx, flags, nil)
		assert.ErrorContains(t, err, "--namespace (-n) is required")
	})

	t.Run("whitespace output flag", func(t *testing.T) {
		flags := &pssFlags{level: "Restricted", format: "pretty-printer", output: "   "}
		err := runPSS(ctx, flags, []string{"some/file.yaml"})
		assert.EqualError(t, err, "--output requires a file path")
	})

	t.Run("whitespace workload flag in local mode is treated as no filter", func(t *testing.T) {
		tmpDir := t.TempDir()
		podYAML := filepath.Join(tmpDir, "pod.yaml")
		require.NoError(t, os.WriteFile(podYAML, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: c1
    image: nginx
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
`), 0600))
		flags := &pssFlags{level: "Restricted", format: "pretty-printer", workload: "   "}
		err := runPSS(ctx, flags, []string{podYAML})
		assert.NoError(t, err)
	})
}

func TestRunPSS_LocalFiles(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	compliantYAML := filepath.Join(tmpDir, "compliant.yaml")
	require.NoError(t, os.WriteFile(compliantYAML, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
  namespace: test-ns
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: c1
    image: nginx
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
`), 0600))

	violatingYAML := filepath.Join(tmpDir, "violating.yaml")
	require.NoError(t, os.WriteFile(violatingYAML, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
  namespace: test-ns
spec:
  containers:
  - name: priv
    image: nginx
    securityContext:
      privileged: true
`), 0600))

	t.Run("all passing returns no error", func(t *testing.T) {
		flags := &pssFlags{
			level:   "Restricted",
			format:  "pretty-printer",
			verbose: true,
		}
		err := runPSS(ctx, flags, []string{compliantYAML})
		assert.NoError(t, err)
	})

	t.Run("violations return error indicating failure", func(t *testing.T) {
		flags := &pssFlags{
			level:  "Restricted",
			format: "json",
		}
		err := runPSS(ctx, flags, []string{violatingYAML})
		assert.Error(t, err)
		assert.ErrorContains(t, err, "PSS compliance check failed")
	})

	t.Run("workload filter matches", func(t *testing.T) {
		flags := &pssFlags{
			level:    "Restricted",
			format:   "table",
			workload: "Pod/compliant-pod",
		}
		err := runPSS(ctx, flags, []string{compliantYAML, violatingYAML})
		assert.NoError(t, err)
	})

	t.Run("workload filter not found returns error", func(t *testing.T) {
		flags := &pssFlags{
			level:    "Restricted",
			format:   "table",
			workload: "Deployment/missing",
		}
		err := runPSS(ctx, flags, []string{compliantYAML})
		assert.ErrorContains(t, err, "workload \"Deployment/missing\" not found")
	})

	t.Run("output to file", func(t *testing.T) {
		outFile := filepath.Join(tmpDir, "out.json")
		flags := &pssFlags{
			level:  "Restricted",
			format: "json",
			output: outFile,
		}
		err := runPSS(ctx, flags, []string{compliantYAML})
		assert.NoError(t, err)

		content, readErr := os.ReadFile(outFile)
		require.NoError(t, readErr)
		assert.Contains(t, string(content), `"total_workloads": 1`)
		assert.Contains(t, string(content), `"passing": 1`)
	})

	t.Run("namespace filter in local mode", func(t *testing.T) {
		// Multi-document file containing one prod pod (compliant) and one dev pod (violating)
		multiNamespaceYAML := filepath.Join(tmpDir, "multi-ns.yaml")
		require.NoError(t, os.WriteFile(multiNamespaceYAML, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: prod-pod
  namespace: prod
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: c1
    image: nginx
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
---
apiVersion: v1
kind: Pod
metadata:
  name: dev-pod
  namespace: dev
spec:
  containers:
  - name: priv
    image: nginx
    securityContext:
      privileged: true
`), 0600))

		// When filtered to namespace prod, only prod-pod is evaluated (compliant -> passes)
		flags := &pssFlags{
			namespace: "prod",
			level:     "Restricted",
			format:    "table",
		}
		err := runPSS(ctx, flags, []string{multiNamespaceYAML})
		assert.NoError(t, err)

		// When filtered to dev, dev-pod is evaluated (violating -> fails)
		flagsDev := &pssFlags{
			namespace: "dev",
			level:     "Restricted",
			format:    "table",
		}
		errDev := runPSS(ctx, flagsDev, []string{multiNamespaceYAML})
		assert.Error(t, errDev)
	})

	t.Run("all unevaluated workloads return incomplete error", func(t *testing.T) {
		malformedYAML := filepath.Join(tmpDir, "malformed.yaml")
		require.NoError(t, os.WriteFile(malformedYAML, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: malformed-pod
spec: not-a-map
`), 0600))

		flags := &pssFlags{
			level:  "Restricted",
			format: "table",
		}
		err := runPSS(ctx, flags, []string{malformedYAML})
		assert.Error(t, err)
		assert.ErrorContains(t, err, "PSS evaluation incomplete: 1/1 workload(s) could not be evaluated")
	})

	t.Run("mixed passing and unevaluated workloads return incomplete error", func(t *testing.T) {
		mixedYAML := filepath.Join(tmpDir, "mixed-unevaluated.yaml")
		require.NoError(t, os.WriteFile(mixedYAML, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: compliant-pod
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: c1
    image: nginx
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
---
apiVersion: v1
kind: Pod
metadata:
  name: malformed-pod
spec: not-a-map
`), 0600))

		flags := &pssFlags{
			level:  "Restricted",
			format: "table",
		}
		err := runPSS(ctx, flags, []string{mixedYAML})
		assert.Error(t, err)
		assert.ErrorContains(t, err, "PSS evaluation incomplete: 1/2 workload(s) could not be evaluated")
	})

	t.Run("List envelope with violating pod returns compliance failure", func(t *testing.T) {
		listYAML := filepath.Join(tmpDir, "list-violating.yaml")
		require.NoError(t, os.WriteFile(listYAML, []byte(`
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata:
    name: privileged-in-list
  spec:
    containers:
    - name: priv
      image: nginx
      securityContext:
        privileged: true
`), 0600))

		flags := &pssFlags{
			level:  "Restricted",
			format: "table",
		}
		err := runPSS(ctx, flags, []string{listYAML})
		assert.Error(t, err)
		assert.ErrorContains(t, err, "PSS compliance check failed: 1/1 workload(s) violated target level Restricted")
	})

	t.Run("PodList envelope with violating pod returns compliance failure", func(t *testing.T) {
		podListYAML := filepath.Join(tmpDir, "podlist-violating.yaml")
		require.NoError(t, os.WriteFile(podListYAML, []byte(`
apiVersion: v1
kind: PodList
items:
- metadata:
    name: privileged-in-podlist
  spec:
    containers:
    - name: priv
      image: nginx
      securityContext:
        privileged: true
`), 0600))

		flags := &pssFlags{
			level:  "Restricted",
			format: "table",
		}
		err := runPSS(ctx, flags, []string{podListYAML})
		assert.Error(t, err)
		assert.ErrorContains(t, err, "PSS compliance check failed: 1/1 workload(s) violated target level Restricted")
	})
}

func TestRunPSS_ClusterModeWithMock(t *testing.T) {
	origFetch := fetchClusterWorkloadsFn
	defer func() { fetchClusterWorkloadsFn = origFetch }()

	mockWorkload := unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "cluster-dep",
				"namespace": "production",
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"securityContext": map[string]any{
							"runAsNonRoot": true,
							"seccompProfile": map[string]any{
								"type": "RuntimeDefault",
							},
						},
						"containers": []any{
							map[string]any{
								"name":  "app",
								"image": "app:v1",
								"securityContext": map[string]any{
									"allowPrivilegeEscalation": false,
									"capabilities": map[string]any{
										"drop": []any{"ALL"},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	fetchClusterWorkloadsFn = func(ctx context.Context, namespace, filter string, _ io.Writer) ([]unstructured.Unstructured, error) {
		return []unstructured.Unstructured{mockWorkload}, nil
	}
	flags := &pssFlags{
		namespace: "production",
		level:     "Restricted",
		format:    "table",
	}

	err := runPSS(context.Background(), flags, nil)
	assert.NoError(t, err)
}

func TestPSSCmdRejectsMalformedWorkloadFilters(t *testing.T) {
	for _, tc := range []struct{ name, filter string }{
		{"missing kind", "/web"},
		{"blank kind", "  / web"},
		{"missing name", "Deployment/"},
		{"blank name", "Deployment/  "},
		{"extra slash", "Deployment/web/extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := getPSSCmd()
			cmd.SilenceErrors = true
			input := strings.NewReader(stdinManifests)
			cmd.SetIn(input)
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetArgs([]string{"--workload", tc.filter, "--format", "json", "-"})

			err := cmd.Execute()
			assert.ErrorContains(t, err, "invalid --workload")
			assert.Equal(t, len(stdinManifests), input.Len(), "validation must precede reading stdin")
			assert.Zero(t, output.Len(), "invalid filters must not produce a report")
		})
	}
}

func TestPSSCmdRejectsMissingKindBeforeClusterLookup(t *testing.T) {
	previous := fetchClusterWorkloadsFn
	t.Cleanup(func() { fetchClusterWorkloadsFn = previous })
	fetchClusterWorkloadsFn = func(context.Context, string, string) ([]unstructured.Unstructured, error) {
		t.Fatal("invalid workload filter reached cluster lookup")
		return nil, nil
	}
	cmd := getPSSCmd()
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"-n", "prod", "--workload", "/web"})
	require.ErrorContains(t, cmd.Execute(), "invalid --workload")
}

func TestFilterWorkloads(t *testing.T) {
	w1 := unstructured.Unstructured{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "api"}}}
	w2 := unstructured.Unstructured{Object: map[string]any{"kind": "Pod", "metadata": map[string]any{"name": "api"}}}
	w3 := unstructured.Unstructured{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "web"}}}

	workloads := []unstructured.Unstructured{w1, w2, w3}

	// Filter by bare name
	filtered := filterWorkloads(workloads, "api")
	assert.Len(t, filtered, 2)

	// Filter by bare name with whitespace padding
	filtered = filterWorkloads(workloads, "  api  ")
	assert.Len(t, filtered, 2)

	// Filter by Kind/Name
	filtered = filterWorkloads(workloads, "Deployment/api")
	require.Len(t, filtered, 1)
	assert.Equal(t, "Deployment", filtered[0].GetKind())
	assert.Equal(t, "api", filtered[0].GetName())

	// Filter by Kind/Name with whitespace padding
	filtered = filterWorkloads(workloads, "  Deployment  /  api  ")
	require.Len(t, filtered, 1)
	assert.Equal(t, "Deployment", filtered[0].GetKind())
	assert.Equal(t, "api", filtered[0].GetName())

	// Filter case-insensitive kind
	filtered = filterWorkloads(workloads, "pod/api")
	require.Len(t, filtered, 1)
	assert.Equal(t, "Pod", filtered[0].GetKind())
	assert.Equal(t, "api", filtered[0].GetName())

	// Non-matching
	filtered = filterWorkloads(workloads, "non-existent")
	assert.Empty(t, filtered)

	// kubectl short names and plurals select the same kind
	for _, filter := range []string{"deploy/api", "deployments/api", "DEPLOY/api", " deployments / api "} {
		filtered = filterWorkloads(workloads, filter)
		require.Len(t, filtered, 1, filter)
		assert.Equal(t, "Deployment", filtered[0].GetKind(), filter)
		assert.Equal(t, "api", filtered[0].GetName(), filter)
	}
	filtered = filterWorkloads(workloads, "po/api")
	require.Len(t, filtered, 1)
	assert.Equal(t, "Pod", filtered[0].GetKind())

	// An alias still has to name the right kind
	assert.Empty(t, filterWorkloads(workloads, "sts/api"))
}

func TestPSSCmd_HonorsCommandOutputWriter(t *testing.T) {
	tmpDir := t.TempDir()
	manifest := filepath.Join(tmpDir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
  namespace: test-ns
spec:
  containers:
  - name: c1
    image: nginx
`), 0o600))

	cmd := getPSSCmd()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{manifest, "-f", "json"})

	_ = cmd.Execute()
	assert.Contains(t, buf.String(), `"namespace": "test-ns"`)
}

func TestPSSCmd_FormatNormalization(t *testing.T) {
	tmpDir := t.TempDir()
	manifest := filepath.Join(tmpDir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
spec:
  containers:
  - name: c1
    image: nginx
`), 0o600))

	formats := []string{"JSON", "Json", " json ", " TABLE ", "table", " Pretty-Printer "}
	for _, f := range formats {
		t.Run("format_"+strings.TrimSpace(f), func(t *testing.T) {
			cmd := getPSSCmd()
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetArgs([]string{manifest, "-f", f})
			_ = cmd.Execute()
			assert.NotEmpty(t, buf.String())
		})
	}
}

func TestPSSCmd_RejectsEmptyOrWhitespaceOutput(t *testing.T) {
	for _, tc := range []struct {
		name string
		arg  string
	}{
		{name: "empty output", arg: ""},
		{name: "spaces only", arg: "   "},
		{name: "tab and newline", arg: "\t\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := getPSSCmd()
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs([]string{"some/file.yaml", "-o", tc.arg})
			err := cmd.Execute()
			require.Error(t, err)
			assert.EqualError(t, err, "--output requires a file path")
		})
	}
}

func TestPSSCmd_RejectsWhitespaceNamespaceInClusterMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		arg  string
	}{
		{name: "empty namespace", arg: ""},
		{name: "spaces only", arg: "   "},
		{name: "tab only", arg: "\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := getPSSCmd()
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs([]string{"-n", tc.arg})
			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--namespace (-n) is required when scanning a live cluster")
		})
	}
}

func TestPSSCmd_TrimsWhitespaceAroundOutput(t *testing.T) {
	tmpDir := t.TempDir()
	manifest := filepath.Join(tmpDir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte(`
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
spec:
  containers:
  - name: c1
    image: nginx
`), 0o600))

	outputPath := filepath.Join(tmpDir, "output.json")
	cmd := getPSSCmd()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{manifest, "-f", "json", "-o", "  " + outputPath + "  "})
	_ = cmd.Execute()

	assert.FileExists(t, outputPath)
	data, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"test-pod"`)
}

func TestGetPredictCmd_FlagCompletions(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected []string
		excluded []string
	}{
		{
			name:     "format lists pss formats",
			args:     []string{"__complete", "predict", "pss", "--format", ""},
			expected: []string{"pretty-printer", "json", "table", "sarif", "junit"},
			excluded: []string{"html", "pdf"},
		},
		{
			name:     "format prefix j matches json and junit",
			args:     []string{"__complete", "predict", "pss", "--format", "j"},
			expected: []string{"json", "junit"},
			excluded: []string{"sarif", "table"},
		},
		{
			name:     "level lists PSS levels",
			args:     []string{"__complete", "predict", "pss", "--level", ""},
			expected: []string{"Privileged", "Baseline", "Restricted"},
		},
		{
			name:     "level preserves lowercase prefix",
			args:     []string{"__complete", "predict", "pss", "--level", "r"},
			expected: []string{"restricted"},
			excluded: []string{"Privileged", "Baseline"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetPredictCmd())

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
