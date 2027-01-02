package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
)

func TestWebhookCmd_RegistrationAndCompletions(t *testing.T) {
	cmd := GetWebhookCmd()
	assert.Equal(t, "webhook", cmd.Use)

	covCmd, _, err := cmd.Find([]string{"coverage"})
	require.NoError(t, err)
	require.NotNil(t, covCmd)
	assert.Equal(t, "coverage", covCmd.Name())

	compFn, ok := covCmd.GetFlagCompletionFunc("format")
	require.True(t, ok)
	matches, dir := compFn(covCmd, nil, "j")
	assert.Equal(t, []string{"json", "junit"}, matches)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, dir)

	vFn, ok := covCmd.GetFlagCompletionFunc("verdict")
	require.True(t, ok)
	vMatches, vDir := vFn(covCmd, nil, "not")
	assert.Equal(t, []string{"not-matched"}, vMatches)
	assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, vDir)
}

func TestCoverageCmd_ArgsAndFlagValidation(t *testing.T) {
	t.Run("requires paths or --cluster", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "provide one or more manifest paths")
	})

	t.Run("rejects --cluster with paths", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "--cluster", "pod.yaml"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "cannot combine --cluster with local manifest paths")
	})

	t.Run("rejects --cluster with --webhooks", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "--cluster", "--webhooks", "wh.yaml"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "cannot combine --cluster with --webhooks")
	})

	t.Run("rejects stdin combined with other paths", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "-", "pod.yaml"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "stdin '-' cannot be combined")
	})

	t.Run("rejects unsupported format", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "--format", "xml", "pod.yaml"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "unsupported format")
	})

	t.Run("rejects invalid verdict", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(p, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"), 0o600))

		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "--verdict", "bogus", p})
		err := cmd.Execute()
		require.ErrorContains(t, err, "invalid --verdict")
	})

	t.Run("rejects invalid verdict before cluster or file access", func(t *testing.T) {
		orig := clusterAnalyzeFn
		t.Cleanup(func() { clusterAnalyzeFn = orig })

		clusterCalled := false
		clusterAnalyzeFn = func(context.Context, string) (*analysisReport, error) {
			clusterCalled = true
			return nil, errors.New("cluster should not be contacted")
		}

		missingPath := filepath.Join(t.TempDir(), "does-not-exist.yaml")
		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "missing local path", args: []string{"coverage", "--verdict", "bogus", missingPath}},
			{name: "cluster mode", args: []string{"coverage", "--cluster", "--verdict", "bogus"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clusterCalled = false
				var out bytes.Buffer
				cmd := GetWebhookCmd()
				cmd.SetOut(&out)
				cmd.SetArgs(tc.args)

				err := cmd.Execute()
				require.EqualError(t, err, `invalid --verdict "bogus"; supported: matched, not-matched, indeterminate`)
				assert.False(t, clusterCalled)
				assert.Empty(t, out.String())
			})
		}
	})

	t.Run("rejects whitespace --output", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "--output", "   ", "pod.yaml"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "--output requires a file path")
	})

	t.Run("rejects empty or whitespace --output", func(t *testing.T) {
		dir := t.TempDir()
		whPath := filepath.Join(dir, "wh.yaml")
		wlPath := filepath.Join(dir, "workloads.yaml")
		require.NoError(t, os.WriteFile(whPath, []byte(sampleValidatingWebhook), 0o600))
		require.NoError(t, os.WriteFile(wlPath, []byte(sampleWorkloads), 0o600))

		for _, tc := range []struct {
			name string
			flag []string
		}{
			{name: "empty --output", flag: []string{"--output", ""}},
			{name: "empty --output=", flag: []string{"--output="}},
			{name: "empty -o", flag: []string{"-o", ""}},
			{name: "spaces only", flag: []string{"--output", "   "}},
			{name: "tab and newline", flag: []string{"--output", "\t\n"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out bytes.Buffer
				cmd := GetWebhookCmd()
				cmd.SetOut(&out)
				args := append([]string{"coverage", wlPath, "--webhooks", whPath, "--format", "json"}, tc.flag...)
				cmd.SetArgs(args)

				err := cmd.Execute()
				require.EqualError(t, err, "--output requires a file path")
				assert.Empty(t, out.String())
			})
		}
	})
}

func TestCoverageCmd_StdinFiltersAndFailOnFlags(t *testing.T) {
	whDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(whDir, "wh.yaml"), []byte(sampleValidatingWebhook), 0o600))

	stdinYAML := `apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    env: prod
---
apiVersion: v1
kind: Namespace
metadata:
  name: dev
  labels:
    env: dev
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: dev
`

	t.Run("filters by verdict and recomputes summary", func(t *testing.T) {
		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetIn(strings.NewReader(stdinYAML))
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", "-", "--webhooks", whDir, "--verdict", "not-matched", "--format", "json"})

		require.NoError(t, cmd.Execute())

		var rep jsonReport
		require.NoError(t, json.Unmarshal(out.Bytes(), &rep))
		require.Len(t, rep.Workloads, 1)
		assert.Equal(t, "worker", rep.Workloads[0].Name)
		require.Len(t, rep.Summary, 1)
		assert.Equal(t, 0, rep.Summary[0].Matched)
		assert.Equal(t, 1, rep.Summary[0].NotMatched)
	})

	t.Run("fail-on-not-matched returns ExitError code 1", func(t *testing.T) {
		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetIn(strings.NewReader(stdinYAML))
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", "-", "--webhooks", whDir, "--fail-on-not-matched"})

		err := cmd.Execute()
		var exitErr *shared.ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, 1, exitErr.Code)
		assert.Contains(t, err.Error(), "1 not_matched")
	})

	t.Run("fail-on-not-matched passes when filtered to matched namespace", func(t *testing.T) {
		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetIn(strings.NewReader(stdinYAML))
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", "-", "--webhooks", whDir, "--namespace", "prod", "--workload", "Deployment/api", "--fail-on-not-matched"})

		require.NoError(t, cmd.Execute())
		assert.Contains(t, out.String(), "1 matched, 0 not_matched, 0 indeterminate")
	})

	// A filter that selects nothing must not leave an empty scope for the
	// gate to pass on: worker is not matched, so a typo must not hide it.
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"workload filter with a typo", []string{"--workload", "wroker"}, `workload "wroker" not found`},
		{"workload in another namespace", []string{"--namespace", "prod", "--workload", "worker"}, `workload "worker" not found in namespace "prod"`},
		{"webhook filter with a typo", []string{"--webhook", "no-such-webhook"}, `webhook "no-such-webhook" not found`},
	} {
		t.Run("fail-on-not-matched does not pass when "+tc.name, func(t *testing.T) {
			var out bytes.Buffer
			cmd := GetWebhookCmd()
			cmd.SetIn(strings.NewReader(stdinYAML))
			cmd.SetOut(&out)
			cmd.SetArgs(append([]string{"coverage", "-", "--webhooks", whDir, "--fail-on-not-matched"}, tc.args...))

			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestCoverageCmd_ClusterModeStub(t *testing.T) {
	orig := clusterAnalyzeFn
	t.Cleanup(func() { clusterAnalyzeFn = orig })

	clusterAnalyzeFn = func(_ context.Context, ns string) (*analysisReport, error) {
		assert.Equal(t, "prod", ns)
		return &analysisReport{
			Analysis: &webhookcoverage.Analysis{
				ValidatingSource:         webhookcoverage.Source{Available: true},
				MutatingSource:           webhookcoverage.Source{Available: true},
				ValidatingConfigurations: 1,
				SubjectsComplete:         true,
				Webhooks: []webhookcoverage.WebhookSummary{{
					Type:          webhookcoverage.ValidatingWebhook,
					Configuration: "gate",
					Webhook:       "check.example.com",
					Indeterminate: 1,
				}},
				Workloads: []webhookcoverage.WorkloadAnalysis{{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  "prod",
					Name:       "p1",
					Results: []webhookcoverage.Result{{
						Type:          webhookcoverage.ValidatingWebhook,
						Configuration: "gate",
						Webhook:       "check.example.com",
						Verdict:       webhookcoverage.Indeterminate,
						Reasons:       []webhookcoverage.Reason{webhookcoverage.ReasonMatchConditions},
					}},
				}},
			},
		}, nil
	}

	var out bytes.Buffer
	cmd := GetWebhookCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"coverage", "--cluster", "--namespace", "prod", "--fail-on-indeterminate"})

	err := cmd.Execute()
	var exitErr *shared.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 1, exitErr.Code)
	assert.Contains(t, out.String(), "Pod/p1")

	// Propagates cluster errors cleanly.
	clusterAnalyzeFn = func(context.Context, string) (*analysisReport, error) {
		return nil, errors.New("cluster unreachable")
	}
	cmd2 := GetWebhookCmd()
	cmd2.SetArgs([]string{"coverage", "--cluster"})
	err = cmd2.Execute()
	require.ErrorContains(t, err, "cluster unreachable")
}

func TestCoverageCmd_IncompleteAnalysisReturnsExitError(t *testing.T) {
	t.Run("denied cluster collection with zero verdicts", func(t *testing.T) {
		orig := clusterAnalyzeFn
		t.Cleanup(func() { clusterAnalyzeFn = orig })

		clusterAnalyzeFn = func(context.Context, string) (*analysisReport, error) {
			return &analysisReport{
				Analysis: &webhookcoverage.Analysis{
					Operation: admissionregistrationv1.Create,
					ValidatingSource: webhookcoverage.Source{
						Available: false,
						Err:       errors.New("validatingwebhookconfigurations is forbidden"),
					},
					MutatingSource: webhookcoverage.Source{
						Available: false,
						Err:       errors.New("mutatingwebhookconfigurations is forbidden"),
					},
					SubjectsComplete: false,
				},
			}, nil
		}

		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", "--cluster", "--fail-on-not-matched", "--fail-on-indeterminate", "--format", "table"})

		err := cmd.Execute()
		var exitErr *shared.ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, 1, exitErr.Code)
		assert.Contains(t, err.Error(), "incomplete")
		assert.Contains(t, out.String(), "WARNING: incomplete analysis:")
	})

	t.Run("invalid local webhook input returns ExitError while preserving output", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: default\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "bad-wh.yaml"), []byte("apiVersion: admissionregistration.k8s.io/v1\nkind: MutatingWebhookConfiguration\nmetadata:\n  name: broken-mutating\nwebhooks: \"not-a-list\"\n"), 0o600))

		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", dir, "--format", "junit"})

		err := cmd.Execute()
		var exitErr *shared.ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, 1, exitErr.Code)
		assert.Contains(t, err.Error(), "incomplete")
		assert.Contains(t, out.String(), "IncompleteAnalysis")
		assert.Contains(t, out.String(), "broken-mutating")
	})
}

func TestCoverageCmd_VerdictFilterDoesNotSuppressGates(t *testing.T) {
	whDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(whDir, "wh.yaml"), []byte(sampleValidatingWebhook), 0o600))

	t.Run("verdict matched does not suppress fail-on-not-matched", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "workloads.yaml"), []byte(sampleWorkloads), 0o600))

		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", dir, "--webhooks", whDir, "--verdict", "matched", "--fail-on-not-matched", "--format", "json"})

		err := cmd.Execute()
		var exitErr *shared.ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, 1, exitErr.Code)
		assert.Contains(t, err.Error(), "2 not_matched")

		// Displayed output still honors --verdict matched.
		var rep jsonReport
		require.NoError(t, json.Unmarshal(out.Bytes(), &rep))
		require.Len(t, rep.Workloads, 1)
		assert.Equal(t, "api", rep.Workloads[0].Name)
	})

	t.Run("verdict matched does not suppress fail-on-indeterminate", func(t *testing.T) {
		dir := t.TempDir()
		manifests := `apiVersion: v1
kind: Namespace
metadata:
  name: prod
  labels:
    env: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: canary
  namespace: unknown-ns
`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "workloads.yaml"), []byte(manifests), 0o600))

		var out bytes.Buffer
		cmd := GetWebhookCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"coverage", dir, "--webhooks", whDir, "--verdict", "matched", "--fail-on-indeterminate", "--format", "json"})

		err := cmd.Execute()
		var exitErr *shared.ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, 1, exitErr.Code)
		assert.Contains(t, err.Error(), "1 indeterminate")

		var rep jsonReport
		require.NoError(t, json.Unmarshal(out.Bytes(), &rep))
		require.Len(t, rep.Workloads, 1)
		assert.Equal(t, "api", rep.Workloads[0].Name)
	})
}

func TestCoverageCmd_OutputStdinIdentityCheckOnlyWhenReadingStdin(t *testing.T) {
	dir := t.TempDir()
	whPath := filepath.Join(dir, "wh.yaml")
	wlPath := filepath.Join(dir, "workloads.yaml")
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(whPath, []byte(sampleValidatingWebhook), 0o600))
	require.NoError(t, os.WriteFile(wlPath, []byte(sampleWorkloads), 0o600))
	require.NoError(t, os.WriteFile(reportPath, []byte("previous-report"), 0o600))

	t.Run("explicit manifest path allows redirected stdin pointing to output file", func(t *testing.T) {
		inFile, err := os.Open(reportPath)
		require.NoError(t, err)
		defer func() { _ = inFile.Close() }()

		origStdin := os.Stdin
		os.Stdin = inFile
		t.Cleanup(func() { os.Stdin = origStdin })

		cmd := GetWebhookCmd()
		cmd.SetIn(inFile)
		cmd.SetArgs([]string{"coverage", wlPath, "--webhooks", whPath, "--format", "json", "--output", reportPath})

		require.NoError(t, cmd.Execute())
		written, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		var rep jsonReport
		require.NoError(t, json.Unmarshal(written, &rep))
		assert.True(t, rep.Complete)
	})

	t.Run("stdin dash input refuses overwriting the file read from stdin", func(t *testing.T) {
		stdinManifest := filepath.Join(dir, "stdin-manifest.yaml")
		require.NoError(t, os.WriteFile(stdinManifest, []byte(sampleWorkloads), 0o600))

		inFile, err := os.Open(stdinManifest)
		require.NoError(t, err)
		defer func() { _ = inFile.Close() }()

		cmd := GetWebhookCmd()
		cmd.SetIn(inFile)
		cmd.SetArgs([]string{"coverage", "-", "--webhooks", whPath, "--format", "json", "--output", stdinManifest})

		err = cmd.Execute()
		require.ErrorContains(t, err, "refusing to overwrite input file read from stdin")
		preserved, readErr := os.ReadFile(stdinManifest)
		require.NoError(t, readErr)
		assert.Equal(t, sampleWorkloads, string(preserved))
	})
}

func TestCoverageCmd_GateFailsWithoutWebhooks(t *testing.T) {
	notAWebhook := filepath.Join(t.TempDir(), "cm.yaml")
	require.NoError(t, os.WriteFile(notAWebhook, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n"), 0o600))

	for _, gate := range []string{"--fail-on-not-matched", "--fail-on-indeterminate"} {
		cmd := GetWebhookCmd()
		cmd.SetIn(strings.NewReader("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n"))
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs([]string{"coverage", "-", "--webhooks", notAWebhook, gate})

		var exitErr *shared.ExitError
		require.ErrorAs(t, cmd.Execute(), &exitErr)
		assert.NotZero(t, exitErr.Code, gate)
		assert.ErrorContains(t, exitErr, "no webhook configurations")
	}
}
