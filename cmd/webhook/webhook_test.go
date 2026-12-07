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

	t.Run("rejects whitespace --output", func(t *testing.T) {
		cmd := GetWebhookCmd()
		cmd.SetArgs([]string{"coverage", "--output", "   ", "pod.yaml"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "--output requires a file path")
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
