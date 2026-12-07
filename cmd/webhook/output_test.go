package webhook

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
)

func sampleReport(dir string) *analysisReport {
	a := &webhookcoverage.Analysis{
		Operation:                admissionregistrationv1.Create,
		ValidatingSource:         webhookcoverage.Source{Available: true},
		MutatingSource:           webhookcoverage.Source{Available: true},
		ValidatingConfigurations: 1,
		MutatingConfigurations:   0,
		SubjectsComplete:         true,
		Webhooks: []webhookcoverage.WebhookSummary{
			{
				Type:          webhookcoverage.ValidatingWebhook,
				Configuration: "pod-policy",
				Webhook:       "require-labels.example.com",
				Matched:       1,
				NotMatched:    1,
				Indeterminate: 1,
			},
		},
		Workloads: []webhookcoverage.WorkloadAnalysis{
			{
				APIVersion:           "apps/v1",
				Kind:                 "Deployment",
				Namespace:            "prod",
				Name:                 "api",
				NamespaceLabelsKnown: true,
				Results: []webhookcoverage.Result{{
					Type:          webhookcoverage.ValidatingWebhook,
					Configuration: "pod-policy",
					Webhook:       "require-labels.example.com",
					Verdict:       webhookcoverage.Matched,
				}},
			},
			{
				APIVersion:           "apps/v1",
				Kind:                 "Deployment",
				Namespace:            "dev",
				Name:                 "worker",
				NamespaceLabelsKnown: true,
				Results: []webhookcoverage.Result{{
					Type:          webhookcoverage.ValidatingWebhook,
					Configuration: "pod-policy",
					Webhook:       "require-labels.example.com",
					Verdict:       webhookcoverage.NotMatched,
					Reasons:       []webhookcoverage.Reason{"namespaceSelector did not match"},
				}},
			},
			{
				APIVersion:           "apps/v1",
				Kind:                 "Deployment",
				Namespace:            "staging",
				Name:                 "canary",
				NamespaceLabelsKnown: false,
				Results: []webhookcoverage.Result{{
					Type:          webhookcoverage.ValidatingWebhook,
					Configuration: "pod-policy",
					Webhook:       "require-labels.example.com",
					Verdict:       webhookcoverage.Indeterminate,
					Reasons:       []webhookcoverage.Reason{"namespace labels unknown"},
				}},
			},
		},
		Skipped: []webhookcoverage.SkippedKind{
			{APIVersion: "v1", Kind: "ConfigMap", Reason: webhookcoverage.SkipNotAWorkload, Count: 2},
		},
	}

	manifestPath := filepath.Join(dir, "manifests", "deploy.yaml")
	return &analysisReport{
		Analysis: a,
		Sources: map[string]workloadSource{
			subjectKey("apps/v1", "Deployment", "dev", "worker"):     {File: manifestPath, Line: 12},
			subjectKey("apps/v1", "Deployment", "staging", "canary"): {File: manifestPath, Line: 30},
		},
	}
}

func TestWriteWebhookOutput_AllFormats(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	rep := sampleReport(dir)

	t.Run("pretty-printer", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", true, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "Admission Webhook Coverage Analysis")
		assert.Contains(t, out, "pod-policy")
		assert.Contains(t, out, "Deployment/worker")
		assert.Contains(t, out, "namespaceSelector did not match")
		assert.Contains(t, out, "Skipped Kinds:")
	})

	t.Run("table", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "table", "", false, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "WORKLOAD")
		assert.Contains(t, out, "Deployment/api")
		assert.Contains(t, out, "NotMatched")
	})

	t.Run("json", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "json", "", false, nil, &buf))
		var parsed jsonReport
		require.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
		assert.True(t, parsed.Complete)
		assert.Equal(t, "CREATE", parsed.Operation)
		require.Len(t, parsed.Summary, 1)
		assert.Equal(t, 1, parsed.Summary[0].Matched)
		assert.Equal(t, 1, parsed.Summary[0].NotMatched)
		assert.Equal(t, 1, parsed.Summary[0].Indeterminate)
		require.Len(t, parsed.Workloads, 3)
		assert.NotEmpty(t, parsed.Limitations)
	})

	t.Run("markdown", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "markdown", "", false, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "## Admission Webhook Coverage")
		assert.Contains(t, out, "| Type | Configuration | Webhook |")
		assert.Contains(t, out, "`Deployment/worker`")
	})

	t.Run("junit", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "junit", "", false, nil, &buf))
		var suites junitSuites
		require.NoError(t, xml.Unmarshal(buf.Bytes(), &suites))
		assert.Equal(t, 3, suites.Tests)
		assert.Equal(t, 1, suites.Failures)
		assert.Equal(t, 1, suites.Skipped)
	})

	t.Run("sarif", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "sarif", "", false, nil, &buf))
		var log sarifLog
		require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
		assert.Equal(t, "2.1.0", log.Version)
		require.Len(t, log.Runs, 1)
		require.Len(t, log.Runs[0].Results, 2)
		assert.Equal(t, "error", log.Runs[0].Results[0].Level)
		assert.Equal(t, "warning", log.Runs[0].Results[1].Level)
		require.Len(t, log.Runs[0].Results[0].Locations, 1)
		assert.Equal(t, 12, log.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.StartLine)
	})
}

func TestWriteWebhookOutput_SafeFileWriting(t *testing.T) {
	dir := t.TempDir()
	rep := sampleReport(dir)
	inputFile := filepath.Join(dir, "input.yaml")
	require.NoError(t, os.WriteFile(inputFile, []byte("kind: Pod\n"), 0o600))

	// Refuses overwriting an input manifest.
	err := writeWebhookOutput(rep, "json", inputFile, false, []string{inputFile}, nil)
	require.ErrorContains(t, err, "refusing to overwrite input manifest")

	// Refuses directory / trailing slash.
	err = writeWebhookOutput(rep, "json", filepath.Join(dir, "subdir")+"/", false, nil, nil)
	require.ErrorContains(t, err, "is a directory")

	// Refuses symlink output target.
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "real.json")
		require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
		link := filepath.Join(dir, "link.json")
		require.NoError(t, os.Symlink(target, link))
		err = writeWebhookOutput(rep, "json", link, false, nil, nil)
		require.ErrorContains(t, err, "refusing to write through symlink")
		kept, readErr := os.ReadFile(target)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(kept))
	}

	// Creates nested directory and writes with 0600 permissions.
	outPath := filepath.Join(dir, "nested", "report.json")
	require.NoError(t, writeWebhookOutput(rep, "json", outPath, false, nil, nil))
	info, statErr := os.Stat(outPath)
	require.NoError(t, statErr)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func TestShouldColor(t *testing.T) {
	var buf bytes.Buffer
	assert.False(t, shouldColor(&buf))

	t.Setenv("FORCE_COLOR", "1")
	assert.True(t, shouldColor(&buf))

	t.Setenv("NO_COLOR", "1")
	assert.False(t, shouldColor(&buf))
}

func TestWriteWebhookOutput_IncompleteAllFormats(t *testing.T) {
	rep := &analysisReport{
		Analysis: &webhookcoverage.Analysis{
			Operation: admissionregistrationv1.Create,
			ValidatingSource: webhookcoverage.Source{
				Available: false,
				Err:       errors.New("validatingwebhookconfigurations is forbidden"),
			},
			MutatingSource: webhookcoverage.Source{
				Available:  true,
				DecodeErrs: []error{errors.New("broken-mutating: invalid webhooks field")},
			},
			SubjectsComplete: false,
		},
	}

	t.Run("pretty-printer", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "Complete:       false")
		assert.Contains(t, out, "Incomplete Analysis:")
		assert.Contains(t, out, "validatingwebhookconfigurations is forbidden")
		assert.Contains(t, out, "broken-mutating: invalid webhooks field")
		assert.Contains(t, out, "workloads: incomplete collection")
	})

	t.Run("table", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "table", "", false, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "WARNING: incomplete analysis:")
		assert.Contains(t, out, "validatingwebhookconfigurations is forbidden")
		assert.Contains(t, out, "broken-mutating: invalid webhooks field")
		assert.Contains(t, out, "workloads: incomplete collection")
	})

	t.Run("json", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "json", "", false, nil, &buf))
		var parsed jsonReport
		require.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
		assert.False(t, parsed.Complete)
		assert.False(t, parsed.SubjectsComplete)
		assert.False(t, parsed.Sources.Validating.Available)
		assert.Contains(t, parsed.Sources.Validating.Error, "forbidden")
		assert.Len(t, parsed.Sources.Mutating.DecodeErrors, 1)
	})

	t.Run("markdown", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "markdown", "", false, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "**Complete:** `false`")
		assert.Contains(t, out, "### Incomplete Analysis")
		assert.Contains(t, out, "validatingwebhookconfigurations is forbidden")
	})

	t.Run("junit", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "junit", "", false, nil, &buf))
		var suites junitSuites
		require.NoError(t, xml.Unmarshal(buf.Bytes(), &suites))
		assert.Equal(t, 1, suites.Tests)
		assert.Equal(t, 1, suites.Failures)
		require.Len(t, suites.Suites, 1)
		require.Len(t, suites.Suites[0].Cases, 1)
		assert.Equal(t, "analysis/completeness", suites.Suites[0].Cases[0].Name)
		require.NotNil(t, suites.Suites[0].Cases[0].Failure)
		assert.Equal(t, "IncompleteAnalysis", suites.Suites[0].Cases[0].Failure.Type)
		assert.Contains(t, suites.Suites[0].Cases[0].Failure.Message, "validatingwebhookconfigurations is forbidden")
	})

	t.Run("sarif", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "sarif", "", false, nil, &buf))
		var log sarifLog
		require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
		require.Len(t, log.Runs, 1)
		require.Len(t, log.Runs[0].Results, 1)
		assert.Equal(t, "webhook/analysis/incomplete", log.Runs[0].Results[0].RuleID)
		assert.Equal(t, "error", log.Runs[0].Results[0].Level)
		assert.Contains(t, log.Runs[0].Results[0].Message.Text, "validatingwebhookconfigurations is forbidden")
	})
}
