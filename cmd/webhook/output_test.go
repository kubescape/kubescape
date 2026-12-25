package webhook

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/jwalton/gchalk"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/kubescape/kubescape/v4/internal/termcolor"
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
		require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", true, nil, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "Admission Webhook Coverage Analysis")
		assert.Contains(t, out, "pod-policy")
		assert.Contains(t, out, "Deployment/worker")
		assert.Contains(t, out, "namespaceSelector did not match")
		assert.Contains(t, out, "Skipped Kinds:")
	})

	t.Run("table", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "table", "", false, nil, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "WORKLOAD")
		assert.Contains(t, out, "Deployment/api")
		assert.Contains(t, out, "NotMatched")
	})

	t.Run("json", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "json", "", false, nil, nil, &buf))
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
		require.NoError(t, writeWebhookOutput(rep, "markdown", "", false, nil, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "## Admission Webhook Coverage")
		assert.Contains(t, out, "| Type | Configuration | Webhook |")
		assert.Contains(t, out, "`Deployment/worker`")
	})

	t.Run("junit", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "junit", "", false, nil, nil, &buf))
		var suites junitSuites
		require.NoError(t, xml.Unmarshal(buf.Bytes(), &suites))
		assert.Equal(t, 3, suites.Tests)
		assert.Equal(t, 1, suites.Failures)
		assert.Equal(t, 1, suites.Skipped)
	})

	t.Run("sarif", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "sarif", "", false, nil, nil, &buf))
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
	err := writeWebhookOutput(rep, "json", inputFile, false, []string{inputFile}, nil, nil)
	require.ErrorContains(t, err, "refusing to overwrite input manifest")

	// Refuses directory / trailing slash.
	err = writeWebhookOutput(rep, "json", filepath.Join(dir, "subdir")+"/", false, nil, nil, nil)
	require.ErrorContains(t, err, "is a directory")

	// Refuses symlink output target.
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "real.json")
		require.NoError(t, os.WriteFile(target, []byte("keep"), 0o600))
		link := filepath.Join(dir, "link.json")
		require.NoError(t, os.Symlink(target, link))
		err = writeWebhookOutput(rep, "json", link, false, nil, nil, nil)
		require.ErrorContains(t, err, "refusing to write through symlink")
		kept, readErr := os.ReadFile(target)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(kept))
	}

	// Creates nested directory and writes with 0600 permissions.
	outPath := filepath.Join(dir, "nested", "report.json")
	require.NoError(t, writeWebhookOutput(rep, "json", outPath, false, nil, nil, nil))
	info, statErr := os.Stat(outPath)
	require.NoError(t, statErr)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

func clearColorEnvForWebhookTest(t *testing.T) {
	t.Helper()
	t.Setenv("FORCE_COLOR", "")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "")
}

type disableColorWriter struct {
	bytes.Buffer
	disable bool
}

func (w *disableColorWriter) DisableColor() bool { return w.disable }

func TestWriteWebhookOutput_ColorPolicyAndMalformedForceColor(t *testing.T) {
	origLevel := gchalk.GetLevel()
	t.Cleanup(func() { gchalk.SetLevel(origLevel) })

	rep := sampleReport(t.TempDir())

	t.Run("isolated from inherited FORCE_COLOR and NO_COLOR", func(t *testing.T) {
		clearColorEnvForWebhookTest(t)
		var buf bytes.Buffer
		assert.False(t, termcolor.Enabled(&buf))
		require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, &buf))
		assert.NotContains(t, buf.String(), "\x1b[")
	})

	for _, tc := range []struct {
		name       string
		forceColor string
		noColor    string
		term       string
		wantColor  bool
	}{
		{name: "FORCE_COLOR=1 emits ANSI when gchalk is LevelNone", forceColor: "1", wantColor: true},
		{name: "FORCE_COLOR=true emits ANSI when gchalk is LevelNone", forceColor: "true", wantColor: true},
		{name: "FORCE_COLOR=200 emits ANSI when gchalk is LevelNone", forceColor: "200", wantColor: true},
		{name: "FORCE_COLOR=garbage stays plain", forceColor: "garbage", wantColor: false},
		{name: "FORCE_COLOR=yes stays plain", forceColor: "yes", wantColor: false},
		{name: "FORCE_COLOR=99x stays plain", forceColor: "99x", wantColor: false},
		{name: "FORCE_COLOR=false stays plain", forceColor: "false", wantColor: false},
		{name: "FORCE_COLOR=FALSE stays plain", forceColor: "FALSE", wantColor: false},
		{name: "FORCE_COLOR=0 stays plain", forceColor: "0", wantColor: false},
		{name: "NO_COLOR=1 overrides FORCE_COLOR=1", forceColor: "1", noColor: "1", wantColor: false},
		{name: "FORCE_COLOR=1 overrides TERM=dumb", forceColor: "1", term: "dumb", wantColor: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearColorEnvForWebhookTest(t)
			gchalk.SetLevel(gchalk.LevelNone)
			t.Setenv("FORCE_COLOR", tc.forceColor)
			t.Setenv("NO_COLOR", tc.noColor)
			t.Setenv("TERM", tc.term)

			var buf bytes.Buffer
			require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, &buf))
			if tc.wantColor {
				assert.Contains(t, buf.String(), "\x1b[")
			} else {
				assert.NotContains(t, buf.String(), "\x1b[")
			}
		})
	}

	t.Run("FORCE_COLOR=garbage and false stay plain even when gchalk global level is raised", func(t *testing.T) {
		for _, val := range []string{"garbage", "false"} {
			t.Run(val, func(t *testing.T) {
				clearColorEnvForWebhookTest(t)
				gchalk.SetLevel(gchalk.LevelAnsi256)
				t.Setenv("FORCE_COLOR", val)

				var buf bytes.Buffer
				require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, &buf))
				assert.NotContains(t, buf.String(), "\x1b[")
			})
		}
	})

	t.Run("DisableColor writer suppresses color even with FORCE_COLOR=1", func(t *testing.T) {
		clearColorEnvForWebhookTest(t)
		gchalk.SetLevel(gchalk.LevelAnsi256)
		t.Setenv("FORCE_COLOR", "1")
		w := &disableColorWriter{disable: true}
		require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, w))
		assert.NotContains(t, w.String(), "\x1b[")
	})

	t.Run("writePretty respects false even when gchalk global level is raised", func(t *testing.T) {
		clearColorEnvForWebhookTest(t)
		gchalk.SetLevel(gchalk.LevelAnsi256)
		var buf bytes.Buffer
		require.NoError(t, writePretty(&buf, rep.Analysis, false, false))
		assert.NotContains(t, buf.String(), "\x1b[")
	})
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
		require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "Complete:       false")
		assert.Contains(t, out, "Incomplete Analysis:")
		assert.Contains(t, out, "validatingwebhookconfigurations is forbidden")
		assert.Contains(t, out, "broken-mutating: invalid webhooks field")
		assert.Contains(t, out, "workloads: incomplete collection")
	})

	t.Run("table", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "table", "", false, nil, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "WARNING: incomplete analysis:")
		assert.Contains(t, out, "validatingwebhookconfigurations is forbidden")
		assert.Contains(t, out, "broken-mutating: invalid webhooks field")
		assert.Contains(t, out, "workloads: incomplete collection")
	})

	t.Run("json", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "json", "", false, nil, nil, &buf))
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
		require.NoError(t, writeWebhookOutput(rep, "markdown", "", false, nil, nil, &buf))
		out := buf.String()
		assert.Contains(t, out, "**Complete:** `false`")
		assert.Contains(t, out, "### Incomplete Analysis")
		assert.Contains(t, out, "validatingwebhookconfigurations is forbidden")
	})

	t.Run("junit", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "junit", "", false, nil, nil, &buf))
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
		require.NoError(t, writeWebhookOutput(rep, "sarif", "", false, nil, nil, &buf))
		var log sarifLog
		require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
		require.Len(t, log.Runs, 1)
		require.Len(t, log.Runs[0].Results, 1)
		assert.Equal(t, "webhook/analysis/incomplete", log.Runs[0].Results[0].RuleID)
		assert.Equal(t, "error", log.Runs[0].Results[0].Level)
		assert.Contains(t, log.Runs[0].Results[0].Message.Text, "validatingwebhookconfigurations is forbidden")
	})
}

// TestWebhookOutput_NeutralizesManifestStrings verifies that kind, name,
// namespace, webhook, and reason values taken from user-supplied manifests
// cannot break out of Markdown code spans, inject terminal control sequences,
// or add table lines/columns. Regression for the gap where escapeMD only
// handled "|" and "\n" and the table/pretty writers printed raw strings.
func TestWebhookOutput_NeutralizesManifestStrings(t *testing.T) {
	// The pretty writer emits ANSI when FORCE_COLOR=1, which would trip the
	// control-character checks below for reasons unrelated to manifest values.
	clearColorEnvForWebhookTest(t)
	const (
		injectedLink = "[pwn](https://evil.example)"
		bel          = "\a"   // C0 bell
		esc          = "\x1b" // C0 escape (ANSI introducer)
		nul          = "\x00" // C0 NUL
	)
	maliciousName := "api` " + injectedLink + " `end" + esc + "[2K" + nul + bel
	maliciousNS := "team\a-a\nb"

	analysis := &webhookcoverage.Analysis{
		Operation:                admissionregistrationv1.Create,
		ValidatingSource:         webhookcoverage.Source{Available: true},
		MutatingSource:           webhookcoverage.Source{Available: true},
		ValidatingConfigurations: 1,
		Webhooks: []webhookcoverage.WebhookSummary{{
			Type:          webhookcoverage.ValidatingWebhook,
			Configuration: "pod`policy|" + injectedLink,
			Webhook:       "hook.example.com" + esc + "[31m",
			Matched:       0,
			NotMatched:    1,
		}},
		Workloads: []webhookcoverage.WorkloadAnalysis{{
			APIVersion:           "apps/v1",
			Kind:                 "Deployment",
			Namespace:            maliciousNS,
			Name:                 maliciousName,
			NamespaceLabelsKnown: true,
			Results: []webhookcoverage.Result{{
				Type:          webhookcoverage.ValidatingWebhook,
				Configuration: "pod`policy|" + injectedLink,
				Webhook:       "hook.example.com" + esc + "[31m",
				Verdict:       webhookcoverage.NotMatched,
				Reasons:       []webhookcoverage.Reason{webhookcoverage.Reason("no match `" + injectedLink + "`" + esc + "[2J" + bel)},
			}},
		}},
	}
	report := &analysisReport{Analysis: analysis}

	render := func(t *testing.T, format string) string {
		t.Helper()
		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(report, format, "", true, nil, nil, &buf))
		return buf.String()
	}

	// No format may emit a raw control character from a manifest value.
	for _, format := range []string{"markdown", "table", "pretty-printer"} {
		out := render(t, format)
		for _, bad := range []string{bel, esc, nul, "\r", "\n\x1b"} {
			assert.NotContainsf(t, out, bad, "%s output kept control character %q", format, bad)
		}
	}

	// Markdown wraps cells in backticks, so the injected backticks must be
	// neutralized: the live link text is only safe inside a code span.
	md := render(t, "markdown")
	assert.NotContains(t, md, "` "+injectedLink, "markdown code span was terminated by a manifest backtick")
	assert.Contains(t, md, "' "+injectedLink+" '", "markdown should replace backticks with quotes")
	// A literal pipe must still be escaped even inside a table code span.
	assert.Contains(t, md, "pod'policy\\|", "markdown should escape pipes in webhook configuration")
	// The Reasons column is plain Markdown, so a reason must be wrapped in a
	// code span or its link text becomes active.
	assert.Contains(t, md, "`no match '"+injectedLink+"'", "markdown should wrap reasons in a code span")

	// Outside code spans, no manifest text may remain that Markdown would turn
	// into a link. escapeMD replaces backticks with quotes, so the code-span
	// content itself contains no backticks and can be stripped with this.
	stripped := codeSpanPattern.ReplaceAllString(md, "")
	assert.NotContains(t, stripped, injectedLink, "manifest link survived outside a markdown code span")

	// Table whitespace: the newline in the namespace must collapse to a space
	// so the workload stays on a single row.
	tbl := render(t, "table")
	assert.Contains(t, tbl, "team-a b", "embedded newline should collapse to a space")
}

// codeSpanPattern matches inline Markdown code spans emitted by the writers.
// Their content never contains a backtick, because escapeMD replaces it.
var codeSpanPattern = regexp.MustCompile("`[^`]*`")

// TestWriteWebhookOutput_MarkdownDecodeErrorStaysInert runs the local loader and
// the Markdown writer end to end: a malformed webhook configuration whose name
// is a Markdown link must not become an active link in the Incomplete Analysis
// bullets.
func TestWriteWebhookOutput_MarkdownDecodeErrorStaysInert(t *testing.T) {
	const injectedLink = "[pwn](https://evil.example)"
	dir := t.TempDir()
	badWebhook := `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: "` + "`" + injectedLink + "`" + `"
webhooks: "not-a-list"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad-webhook.yaml"), []byte(badWebhook), 0o600))

	rep, _, err := analyzeLocalInputs(nil, []string{dir}, nil)
	require.NoError(t, err)
	require.Len(t, rep.Analysis.ValidatingSource.DecodeErrs, 1)

	var buf bytes.Buffer
	require.NoError(t, writeWebhookOutput(rep, "markdown", "", false, nil, nil, &buf))
	md := buf.String()

	require.Contains(t, md, "### Incomplete Analysis")
	// The configuration name is part of the decode error, so the whole bullet
	// must be a code span with the name's backticks replaced.
	reason := "validating webhooks decode error: " + rep.Analysis.ValidatingSource.DecodeErrs[0].Error()
	assert.Contains(t, md, "- `"+escapeMD(reason)+"`")

	stripped := codeSpanPattern.ReplaceAllString(md, "")
	assert.NotContains(t, stripped, injectedLink, "decode-error link survived outside a markdown code span")
}

func TestWriteWebhookOutput_SymlinkAndMissingParentOverwriteProtection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves \"..\" lexically before following symlinks")
	}

	const originalPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"
	const originalWebhook = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\n"

	t.Run("refuses overwrite when output reaches input manifest via symlink, .., and missing parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalPod), 0o600))
		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		rep := sampleReport(root)
		outAlias := linkPath + "/../missing/../pod.yaml"
		err := writeWebhookOutput(rep, "json", outAlias, false, []string{realPod}, nil, nil)
		require.ErrorContains(t, err, "refusing to overwrite input manifest")

		_, statErr := os.Stat(filepath.Join(realDir, "missing"))
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		kept, readErr := os.ReadFile(realPod)
		require.NoError(t, readErr)
		assert.Equal(t, originalPod, string(kept))
	})

	t.Run("refuses overwrite when output reaches webhook input via symlink, .., and missing parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realWh := filepath.Join(realDir, "wh.yaml")
		require.NoError(t, os.WriteFile(realWh, []byte(originalWebhook), 0o600))
		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		rep := sampleReport(root)
		outAlias := linkPath + "/../missing/../wh.yaml"
		err := writeWebhookOutput(rep, "json", outAlias, false, []string{realWh}, nil, nil)
		require.ErrorContains(t, err, "refusing to overwrite input manifest")

		_, statErr := os.Stat(filepath.Join(realDir, "missing"))
		assert.ErrorIs(t, statErr, os.ErrNotExist)

		kept, readErr := os.ReadFile(realWh)
		require.NoError(t, readErr)
		assert.Equal(t, originalWebhook, string(kept))
	})

	t.Run("refuses overwrite when output reaches stdin input file via symlink, .., and missing parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalPod), 0o600))
		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		stdinFile, err := os.Open(realPod)
		require.NoError(t, err)
		defer stdinFile.Close()

		rep := sampleReport(root)
		outAlias := linkPath + "/../missing/../pod.yaml"
		err = writeWebhookOutput(rep, "json", outAlias, false, nil, stdinFile, nil)
		require.ErrorContains(t, err, "refusing to overwrite input file read from stdin")

		kept, readErr := os.ReadFile(realPod)
		require.NoError(t, readErr)
		assert.Equal(t, originalPod, string(kept))
	})

	t.Run("allows writing distinct file via missing parent traversal through symlink", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalPod), 0o600))
		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		rep := sampleReport(root)
		distinctOut := linkPath + "/../missing/../report.json"
		err := writeWebhookOutput(rep, "json", distinctOut, false, []string{realPod}, nil, nil)
		require.NoError(t, err)

		outBytes, readErr := os.ReadFile(filepath.Join(realDir, "report.json"))
		require.NoError(t, readErr)
		assert.Contains(t, string(outBytes), `"operation": "CREATE"`)

		kept, readErr := os.ReadFile(realPod)
		require.NoError(t, readErr)
		assert.Equal(t, originalPod, string(kept))
	})
}

func TestWriteWebhookOutput_SARIFSymlinkParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/.. traversal test skipped on Windows")
	}

	const podWebhook = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: pod-policy
webhooks:
- name: require-prod-pods.example.com
  admissionReviewVersions: ["v1"]
  sideEffects: None
  matchPolicy: Exact
  namespaceSelector:
    matchLabels:
      env: prod
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    operations: ["CREATE"]
    resources: ["pods"]
    scope: Namespaced
`
	const podManifest = `apiVersion: v1
kind: Namespace
metadata:
  name: dev
  labels:
    env: dev
---
apiVersion: v1
kind: Pod
metadata:
  name: real-web
  namespace: dev
`

	t.Run("emits resolved real/pod.yaml URI when loaded via work/link/../pod.yaml", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		workPod := filepath.Join(workDir, "pod.yaml")
		whFile := filepath.Join(root, "wh.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(podManifest), 0o600))
		require.NoError(t, os.WriteFile(workPod, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: decoy-web\n  namespace: dev\n"), 0o600))
		require.NoError(t, os.WriteFile(whFile, []byte(podWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		t.Chdir(root)
		podViaLink := filepath.Join("work", "link") + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "pod.yaml"
		rep, _, err := analyzeLocalInputs(nil, []string{podViaLink}, []string{whFile})
		require.NoError(t, err)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "real-web", rep.Analysis.Workloads[0].Name)

		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "sarif", "", false, nil, nil, &buf))

		var log sarifLog
		require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
		require.Len(t, log.Runs, 1)
		require.Len(t, log.Runs[0].Results, 1)
		require.Len(t, log.Runs[0].Results[0].Locations, 1)
		uri := log.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
		assert.Equal(t, "real/pod.yaml", uri)
		assert.NotContains(t, uri, "work/pod.yaml")
	})

	t.Run("sarifURI resolves symlink/.. source paths directly and escapes special characters", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod #1.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(podManifest), 0o600))
		linkPath := filepath.Join(workDir, "link")
		if err := os.Symlink(childDir, linkPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		t.Chdir(root)
		uri := sarifURI(filepath.Join("work", "link") + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "pod #1.yaml")
		assert.Equal(t, "real/pod%20%231.yaml", uri)
	})
}
