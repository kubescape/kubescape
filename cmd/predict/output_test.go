package predict

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	gitv5 "github.com/go-git/go-git/v5"
	"github.com/kubescape/backend/pkg/versioncheck"
	corev1 "k8s.io/api/core/v1"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sampleResult() pss.NamespaceResult {
	return pss.NamespaceResult{
		Namespace:             "test-ns",
		TargetLevel:           pss.Restricted,
		TotalWorkloads:        2,
		PassingWorkloads:      1,
		FailingWorkloads:      1,
		UnevaluatedWorkloads:  0,
		CurrentEffectiveLevel: pss.Baseline,
		Results: []pss.WorkloadResult{
			{
				Kind:     "Deployment",
				Name:     "failing-app",
				PassesAt: pss.Baseline,
				Violations: []pss.Violation{
					{
						Check:       "Capabilities",
						Container:   "main",
						Level:       pss.Restricted,
						Description: "container 'main' must drop ALL capabilities",
					},
				},
			},
			{
				Kind:       "Pod",
				Name:       "passing-app",
				PassesAt:   pss.Restricted,
				Violations: nil,
			},
		},
	}
}

func TestWriteJSON(t *testing.T) {
	res := sampleResult()
	var buf bytes.Buffer
	err := writeJSON(&buf, res)
	require.NoError(t, err)

	var parsed map[string]any
	err = json.Unmarshal(buf.Bytes(), &parsed)
	require.NoError(t, err)

	assert.Equal(t, "test-ns", parsed["namespace"])
	assert.Equal(t, "Restricted", parsed["target_level"])

	summary, ok := parsed["summary"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, float64(2), summary["total_workloads"])
	assert.Equal(t, float64(1), summary["passing"])
	assert.Equal(t, float64(1), summary["failing"])
	assert.Equal(t, "Baseline", summary["current_effective_level"])

	failing, ok := parsed["failing_workloads"].([]any)
	require.True(t, ok)
	require.Len(t, failing, 1)

	fw := failing[0].(map[string]any)
	assert.Equal(t, "Deployment", fw["kind"])
	assert.Equal(t, "failing-app", fw["name"])
	assert.Equal(t, "Baseline", fw["passes_at"])
}

// TestWriteTable verifies tabular output for failing workloads and verbose mode.
func TestWriteTable(t *testing.T) {
	res := sampleResult()

	// Non-verbose: only failing workloads
	var buf bytes.Buffer
	err := writeTable(&buf, res, false)
	require.NoError(t, err)
	out := buf.String()

	assert.Contains(t, out, "KIND")
	assert.Contains(t, out, "NAME")
	assert.Contains(t, out, "failing-app")
	assert.NotContains(t, out, "passing-app")
	assert.Contains(t, out, "Summary: 1/2 workloads pass at Restricted (current effective level: Baseline)")

	// Verbose: includes passing workloads
	buf.Reset()
	err = writeTable(&buf, res, true)
	require.NoError(t, err)
	outVerbose := buf.String()

	assert.Contains(t, outVerbose, "failing-app")
	assert.Contains(t, outVerbose, "passing-app")
}

func TestWriteMarkdown(t *testing.T) {
	res := sampleResult()

	t.Run("non-verbose shows only failing workloads and violation details", func(t *testing.T) {
		var buf bytes.Buffer
		err := writeMarkdown(&buf, res, false)
		require.NoError(t, err)
		out := buf.String()

		assert.Contains(t, out, "# Kubescape PSS Prediction Report")
		assert.Contains(t, out, "| Namespace | test-ns |")
		assert.Contains(t, out, "| Target Level | Restricted |")
		assert.Contains(t, out, "| Passing | 1 |")
		assert.Contains(t, out, "| Failing | 1 |")
		assert.Contains(t, out, "| test-ns | Deployment/failing-app | FAIL | Baseline | 1 |")
		assert.NotContains(t, out, "passing-app")
		assert.Contains(t, out, "## Violation Details")
		assert.Contains(t, out, "| test-ns/Deployment/failing-app | Capabilities | main | Restricted | container 'main' must drop ALL capabilities |")
	})

	t.Run("verbose includes passing workloads", func(t *testing.T) {
		var buf bytes.Buffer
		err := writeMarkdown(&buf, res, true)
		require.NoError(t, err)
		out := buf.String()

		assert.Contains(t, out, "| test-ns | Deployment/failing-app | FAIL | Baseline | 1 |")
		assert.Contains(t, out, "| test-ns | Pod/passing-app | PASS | Restricted | 0 |")
	})

	t.Run("all passing non-verbose renders clean pass summary", func(t *testing.T) {
		passing := pss.NamespaceResult{
			Namespace:             "prod",
			TargetLevel:           pss.Restricted,
			TotalWorkloads:        1,
			PassingWorkloads:      1,
			CurrentEffectiveLevel: pss.Restricted,
			Results: []pss.WorkloadResult{
				{Kind: "Pod", Name: "safe", PassesAt: pss.Restricted},
			},
		}
		var buf bytes.Buffer
		err := writeMarkdown(&buf, passing, false)
		require.NoError(t, err)
		assert.Contains(t, buf.String(), "All 1 workload(s) pass at **Restricted**.")
	})

	t.Run("all undecodable workloads reports incomplete evaluation instead of all passing", func(t *testing.T) {
		undecodable := pss.NamespaceResult{
			Namespace:             "prod",
			TargetLevel:           pss.Restricted,
			TotalWorkloads:        2,
			PassingWorkloads:      0,
			FailingWorkloads:      0,
			UnevaluatedWorkloads:  2,
			CurrentEffectiveLevel: pss.Privileged,
			DecodeWarnings:        []string{"bad1.yaml: invalid YAML", "bad2.yaml: invalid YAML"},
		}
		var buf bytes.Buffer
		err := writeMarkdown(&buf, undecodable, false)
		require.NoError(t, err)
		out := buf.String()
		assert.Contains(t, out, "Evaluation incomplete: 2 workload(s) could not be evaluated; no workloads passed.")
		assert.NotContains(t, out, "All 0 workload(s) pass")
	})

	t.Run("mixed passing and unevaluated workloads reports incomplete evaluation in non-verbose mode", func(t *testing.T) {
		mixed := pss.NamespaceResult{
			Namespace:             "prod",
			TargetLevel:           pss.Restricted,
			TotalWorkloads:        2,
			PassingWorkloads:      1,
			FailingWorkloads:      0,
			UnevaluatedWorkloads:  1,
			CurrentEffectiveLevel: pss.Restricted,
			DecodeWarnings:        []string{"bad.yaml: invalid YAML"},
			Results: []pss.WorkloadResult{
				{Kind: "Pod", Name: "safe", PassesAt: pss.Restricted},
			},
		}
		var buf bytes.Buffer
		err := writeMarkdown(&buf, mixed, false)
		require.NoError(t, err)
		out := buf.String()
		assert.Contains(t, out, "Evaluation incomplete: 1 evaluated workload(s) pass at **Restricted**, but 1 workload(s) could not be evaluated.")
		assert.NotContains(t, out, "All 1 workload(s) pass")
	})

	t.Run("distinguishes same-named workloads across namespaces in violation details", func(t *testing.T) {
		multiNS := pss.NamespaceResult{
			TargetLevel:           pss.Restricted,
			TotalWorkloads:        2,
			FailingWorkloads:      2,
			CurrentEffectiveLevel: pss.Baseline,
			Results: []pss.WorkloadResult{
				{
					Namespace: "team-a",
					Kind:      "Deployment",
					Name:      "api",
					PassesAt:  pss.Baseline,
					Violations: []pss.Violation{
						{Check: "Capabilities", Container: "app", Level: pss.Restricted, Description: "must drop ALL"},
					},
				},
				{
					Namespace: "team-b",
					Kind:      "Deployment",
					Name:      "api",
					PassesAt:  pss.Baseline,
					Violations: []pss.Violation{
						{Check: "RunAsNonRoot", Container: "app", Level: pss.Restricted, Description: "must set runAsNonRoot"},
					},
				},
			},
		}
		var buf bytes.Buffer
		err := writeMarkdown(&buf, multiNS, false)
		require.NoError(t, err)
		out := buf.String()
		assert.Contains(t, out, "| team-a/Deployment/api | Capabilities |")
		assert.Contains(t, out, "| team-b/Deployment/api | RunAsNonRoot |")
	})

	t.Run("escapes table delimiters, HTML tags, and newlines", func(t *testing.T) {
		adversarial := pss.NamespaceResult{
			Namespace:             "ns|1",
			TargetLevel:           pss.Restricted,
			TotalWorkloads:        1,
			FailingWorkloads:      1,
			UnevaluatedWorkloads:  1,
			CurrentEffectiveLevel: pss.Baseline,
			DecodeWarnings:        []string{"bad|manifest\n<script>alert(1)</script>"},
			Results: []pss.WorkloadResult{
				{
					Kind:     "Pod",
					Name:     "app|1",
					PassesAt: pss.Baseline,
					Violations: []pss.Violation{
						{
							Check:       "Check|Name",
							Level:       pss.Restricted,
							Description: "line1\nline2|<img src=x>",
						},
					},
				},
			},
		}
		var buf bytes.Buffer
		err := writeMarkdown(&buf, adversarial, false)
		require.NoError(t, err)
		out := buf.String()
		assert.Contains(t, out, `ns\|1`)
		assert.Contains(t, out, `app\|1`)
		assert.Contains(t, out, `Check\|Name`)
		assert.Contains(t, out, `line1 line2\|&lt;img src=x&gt;`)
		assert.Contains(t, out, `bad\|manifest &lt;script&gt;alert(1)&lt;/script&gt;`)
		assert.Contains(t, out, "Baseline (incomplete; see decode warnings)")
		assert.Contains(t, out, "| Unevaluated | 1 |")
	})

	t.Run("strips raw control characters from markdown cells", func(t *testing.T) {
		unsafe := pss.NamespaceResult{
			Namespace:             "team-a\x07",
			TargetLevel:           pss.Restricted,
			TotalWorkloads:        1,
			FailingWorkloads:      1,
			CurrentEffectiveLevel: pss.Baseline,
			DecodeWarnings:        []string{"warn\x1b[2K\x00"},
			Results: []pss.WorkloadResult{
				{
					Kind:     "Deployment",
					Name:     "api\x1b[2K\x00",
					PassesAt: pss.Baseline,
					Violations: []pss.Violation{
						{
							Check:       "RunAsNonRoot\x7f",
							Container:   "app\x07",
							Level:       pss.Restricted,
							Description: "desc\x1b[31m\x00\x7f",
						},
					},
				},
			},
		}
		var buf bytes.Buffer
		require.NoError(t, writeMarkdown(&buf, unsafe, false))
		out := buf.String()
		assert.Contains(t, out, "team-a/Deployment/api[2K")
		assert.Contains(t, out, "| app |")
		for _, bad := range []string{"\x00", "\x07", "\x1b", "\x7f"} {
			assert.NotContains(t, out, bad)
		}
	})
}

func TestWriteGitHubActions(t *testing.T) {
	t.Run("emits annotations with source location and escapes workflow characters", func(t *testing.T) {
		t.Chdir(t.TempDir())
		res := pss.NamespaceResult{
			Namespace:        "team-a",
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Deployment",
					Name:     "api",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: "manifests/deploy.yaml", Line: 12, Column: 5},
					Violations: []pss.Violation{
						{
							Check:       "Capabilities:cap,check%1",
							Container:   "app",
							Level:       pss.Restricted,
							Description: "100% bad\nline2",
						},
					},
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, res))
		out := buf.String()
		assert.Contains(t, out, "::error file=manifests/deploy.yaml,line=12,col=5,title=PSS Restricted%3A Capabilities%3Acap%2Ccheck%251::team-a/Deployment/api (container app): 100%25 bad%0Aline2\n")
	})

	t.Run("strips raw control characters from properties, messages, and step summary", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		summaryPath := filepath.Join(dir, "summary.md")
		t.Setenv(githubActionsStepSummaryEnvVar, summaryPath)

		res := pss.NamespaceResult{
			Namespace:        "team-a\x07",
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Deployment",
					Name:     "api\x1b[2K\x00",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: "manifests/app\x1b[2K\x00.yaml", Line: 4},
					Violations: []pss.Violation{
						{
							Check:       "Capabilities\x7f",
							Container:   "app\x07",
							Level:       pss.Restricted,
							Description: "msg\x00line1\nline2",
						},
					},
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, res))
		out := buf.String()
		assert.Contains(t, out, "::error title=PSS Restricted%3A Capabilities::team-a/Deployment/api[2K (container app): msgline1%0Aline2\n")
		assert.NotContains(t, out, "file=")
		for _, bad := range []string{"\x00", "\x07", "\x1b", "\x7f"} {
			assert.NotContains(t, out, bad)
		}

		summaryBytes, err := os.ReadFile(summaryPath)
		require.NoError(t, err)
		assert.Contains(t, string(summaryBytes), "- **Namespace:** team-a\n")
		assert.NotContains(t, string(summaryBytes), "\x07")
	})

	t.Run("caps annotations at 10 and emits overflow and unevaluated warnings", func(t *testing.T) {
		violations := make([]pss.Violation, 12)
		for i := range violations {
			violations[i] = pss.Violation{
				Check:       "HostPorts",
				Level:       pss.Baseline,
				Description: "hostPort forbidden",
			}
		}
		res := pss.NamespaceResult{
			TargetLevel:          pss.Restricted,
			TotalWorkloads:       2,
			FailingWorkloads:     1,
			UnevaluatedWorkloads: 1,
			Results: []pss.WorkloadResult{
				{Kind: "Pod", Name: "noisy", PassesAt: pss.Privileged, Violations: violations},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, res))
		out := buf.String()
		assert.Equal(t, 10, bytes.Count([]byte(out), []byte("::error ")))
		assert.Contains(t, out, "::warning title=Kubescape PSS::Showing 10 of 12 PSS violations; rerun with --format table for the full list.")
		assert.NotContains(t, out, "see the step summary")
		assert.Contains(t, out, "::warning title=Kubescape PSS::Evaluation incomplete: 1 workload(s) could not be evaluated.")
	})

	t.Run("preserves spaces in file paths without URL percent-encoding", func(t *testing.T) {
		t.Chdir(t.TempDir())
		res := pss.NamespaceResult{
			Namespace:        "team-a",
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Deployment",
					Name:     "api",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: "manifests/my app.yaml", Line: 4},
					Violations: []pss.Violation{
						{
							Check:       "RunAsNonRoot",
							Level:       pss.Restricted,
							Description: "must set runAsNonRoot",
						},
					},
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, res))
		out := buf.String()
		assert.Contains(t, out, "::error file=manifests/my app.yaml,line=4,")
		assert.NotContains(t, out, "%20")
		assert.NotContains(t, out, "%2520")
	})

	t.Run("writes GITHUB_STEP_SUMMARY and rejects symlinks", func(t *testing.T) {
		dir := t.TempDir()
		summaryPath := filepath.Join(dir, "summary.md")
		t.Setenv(githubActionsStepSummaryEnvVar, summaryPath)

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, sampleResult()))
		data, err := os.ReadFile(summaryPath)
		require.NoError(t, err)
		assert.Contains(t, string(data), "## Kubescape PSS Prediction (Restricted)")
		assert.Contains(t, string(data), "- **Passing:** 1 / 2")

		if runtime.GOOS != "windows" {
			linkPath := filepath.Join(dir, "link.md")
			require.NoError(t, os.Symlink(summaryPath, linkPath))
			t.Setenv(githubActionsStepSummaryEnvVar, linkPath)
			err = writeGitHubActions(&buf, sampleResult())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "symlink")
		}
	})

	t.Run("respects existing GITHUB_STEP_SUMMARY size and truncates on rune boundary", func(t *testing.T) {
		dir := t.TempDir()

		// Already at limit: nothing should be appended.
		fullPath := filepath.Join(dir, "full.md")
		existingFull := bytes.Repeat([]byte("a"), githubActionsMaxStepSummaryBytes)
		require.NoError(t, os.WriteFile(fullPath, existingFull, 0600))
		t.Setenv(githubActionsStepSummaryEnvVar, fullPath)

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, sampleResult()))
		afterFull, err := os.ReadFile(fullPath)
		require.NoError(t, err)
		assert.Len(t, afterFull, githubActionsMaxStepSummaryBytes)

		// Near limit with multi-byte UTF-8 namespace: truncates cleanly at rune boundary.
		partialPath := filepath.Join(dir, "partial.md")
		existingPartial := bytes.Repeat([]byte("b"), githubActionsMaxStepSummaryBytes-len(githubActionsSummaryTruncatedNote)-30)
		require.NoError(t, os.WriteFile(partialPath, existingPartial, 0600))
		t.Setenv(githubActionsStepSummaryEnvVar, partialPath)

		res := sampleResult()
		res.Namespace = strings.Repeat("é", 40)
		require.NoError(t, writeGitHubActions(&buf, res))
		afterPartial, err := os.ReadFile(partialPath)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(afterPartial), githubActionsMaxStepSummaryBytes)
		assert.True(t, utf8.Valid(afterPartial), "truncated summary must remain valid UTF-8")
		assert.Contains(t, string(afterPartial), githubActionsSummaryTruncatedNote)
	})

	t.Run("strips ASCII control characters from workflow commands and omits file property when path has controls", func(t *testing.T) {
		t.Chdir(t.TempDir())
		res := pss.NamespaceResult{
			Namespace:        "ns\x07one",
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Deployment",
					Name:     "api\x1b[31m",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: "manifests/\x1b[31mdeploy.yaml", Line: 9, Column: 3},
					Violations: []pss.Violation{
						{
							Check:       "Cap\x00Check\x7f",
							Container:   "app\x1b[0m",
							Level:       pss.Restricted,
							Description: "bad\x1b[31m\tvalue\r\nline2\x00",
						},
					},
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, res))
		out := buf.String()
		assert.Equal(t, "::error title=PSS Restricted%3A CapCheck::nsone/Deployment/api[31m (container app[0m): bad[31m\tvalue%0D%0Aline2\n", out)
		assert.NotContains(t, out, "file=")
		assert.NotContains(t, out, "line=")
		assert.NotContains(t, out, "col=")
		for _, ctrl := range []string{"\x00", "\x07", "\x1b", "\x7f"} {
			assert.NotContains(t, out, ctrl)
		}
	})

	t.Run("omits file property when raw path has controls removed by path cleaning", func(t *testing.T) {
		t.Chdir(t.TempDir())
		res := pss.NamespaceResult{
			Namespace:        "default",
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Pod",
					Name:     "test-pod",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: "bad\x1b/../pod.yaml", Line: 4, Column: 2},
					Violations: []pss.Violation{
						{
							Check:       "RunAsNonRoot",
							Level:       pss.Restricted,
							Description: "must set runAsNonRoot",
						},
					},
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitHubActions(&buf, res))
		out := buf.String()
		assert.Equal(t, "::error title=PSS Restricted%3A RunAsNonRoot::default/Pod/test-pod: must set runAsNonRoot\n", out)
		assert.NotContains(t, out, "file=")
		assert.NotContains(t, out, "line=")
		assert.NotContains(t, out, "col=")
	})
}

func TestWriteGitLabCodeQuality(t *testing.T) {
	t.Run("emits valid Code Quality issues with severities, locations, and unique fingerprints", func(t *testing.T) {
		t.Chdir(t.TempDir())
		res := pss.NamespaceResult{
			Namespace:        "team-a",
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   2,
			PassingWorkloads: 1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Deployment",
					Name:     "api",
					PassesAt: pss.Privileged,
					Source:   &pss.Source{File: "manifests/my app.yaml", Line: 14, Column: 3},
					Violations: []pss.Violation{
						{
							Check:       "PrivilegedContainers",
							Container:   "web",
							Level:       pss.Baseline,
							Description: "privileged mode is forbidden",
						},
						{
							Check:       "RunAsNonRoot",
							Container:   "web",
							Level:       pss.Restricted,
							Description: "must set runAsNonRoot",
						},
					},
				},
				{
					Kind:     "Pod",
					Name:     "safe",
					PassesAt: pss.Restricted,
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitLabCodeQuality(&buf, res))

		var issues []pssCodeQualityIssue
		require.NoError(t, json.Unmarshal(buf.Bytes(), &issues))
		require.Len(t, issues, 2)

		assert.Equal(t, "issue", issues[0].Type)
		assert.Equal(t, "kubescape", issues[0].EngineName)
		assert.Equal(t, []string{"Security"}, issues[0].Categories)
		assert.Equal(t, "pss/Restricted/PrivilegedContainers", issues[0].CheckName)
		assert.Equal(t, "major", issues[0].Severity)
		assert.Equal(t, "manifests/my app.yaml", issues[0].Location.Path)
		assert.Equal(t, 14, issues[0].Location.Lines.Begin)
		assert.Contains(t, issues[0].Description, "team-a/Deployment/api (container web)")
		assert.Contains(t, issues[0].Content.Body, "**Check:** PrivilegedContainers")
		assert.NotEmpty(t, issues[0].Fingerprint)

		assert.Equal(t, "pss/Restricted/RunAsNonRoot", issues[1].CheckName)
		assert.Equal(t, "minor", issues[1].Severity)
		assert.NotEqual(t, issues[0].Fingerprint, issues[1].Fingerprint)
	})

	t.Run("defaults missing source line to 1 and encodes empty slice when no violations", func(t *testing.T) {
		t.Chdir(t.TempDir())
		resNoLine := pss.NamespaceResult{
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Pod",
					Name:     "no-line",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: "manifests/pod.yaml"},
					Violations: []pss.Violation{
						{Check: "Capabilities", Level: pss.Restricted, Description: "drop ALL"},
					},
				},
			},
		}

		var buf bytes.Buffer
		require.NoError(t, writeGitLabCodeQuality(&buf, resNoLine))
		var issues []pssCodeQualityIssue
		require.NoError(t, json.Unmarshal(buf.Bytes(), &issues))
		require.Len(t, issues, 1)
		assert.Equal(t, "manifests/pod.yaml", issues[0].Location.Path)
		assert.Equal(t, 1, issues[0].Location.Lines.Begin)

		passing := pss.NamespaceResult{TargetLevel: pss.Restricted, TotalWorkloads: 1, PassingWorkloads: 1}
		buf.Reset()
		require.NoError(t, writeGitLabCodeQuality(&buf, passing))
		assert.Equal(t, "[]", strings.TrimSpace(buf.String()))
	})

	t.Run("rejects source-less and out-of-repository inputs without clobbering output file", func(t *testing.T) {
		workDir := t.TempDir()
		t.Chdir(workDir)

		outFile := filepath.Join(workDir, "existing.json")
		require.NoError(t, os.WriteFile(outFile, []byte("keep"), 0o600))

		// Source-less (cluster / stdin)
		err := writeOutput(sampleResult(), "gitlab-codequality", outFile, false)
		require.ErrorContains(t, err, "has no source file")

		// Out-of-repository file path
		outsideDir := t.TempDir()
		outsideRes := pss.NamespaceResult{
			TargetLevel:      pss.Restricted,
			TotalWorkloads:   1,
			FailingWorkloads: 1,
			Results: []pss.WorkloadResult{
				{
					Kind:     "Pod",
					Name:     "outside",
					PassesAt: pss.Baseline,
					Source:   &pss.Source{File: filepath.Join(outsideDir, "outside-pod.yaml"), Line: 3},
					Violations: []pss.Violation{
						{Check: "Capabilities", Level: pss.Restricted, Description: "drop ALL"},
					},
				},
			},
		}
		err = writeOutput(outsideRes, "gitlab-codequality", outFile, false)
		require.ErrorContains(t, err, "resolves outside the repository or working directory")

		// Existing file must remain untouched on validation errors.
		kept, readErr := os.ReadFile(outFile)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(kept))

		// Stdin and cluster invocations via runPSS are also rejected.
		err = runPSS(t.Context(), &pssFlags{
			level:  "Restricted",
			format: "gitlab-codequality",
			stdin:  strings.NewReader("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"),
			stdout: io.Discard,
		}, []string{"-"})
		require.ErrorContains(t, err, "stdin has no repository file path")

		err = runPSS(t.Context(), &pssFlags{
			level:     "Restricted",
			namespace: "default",
			format:    "gitlab-codequality",
			stdout:    io.Discard,
		}, nil)
		require.ErrorContains(t, err, "cluster scans have no repository file paths")
	})

	t.Run("rejects manifests across separate git checkouts without clobbering output file", func(t *testing.T) {
		parentDir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)

		repoA := filepath.Join(parentDir, "A")
		repoB := filepath.Join(parentDir, "B")
		_, err = gitv5.PlainInit(repoA, false)
		require.NoError(t, err)
		_, err = gitv5.PlainInit(repoB, false)
		require.NoError(t, err)

		failingPod := `apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: true
`
		require.NoError(t, os.WriteFile(filepath.Join(repoA, "pod.yaml"), []byte(failingPod), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(repoB, "pod.yaml"), []byte(failingPod), 0o600))

		t.Chdir(repoA)
		outFile := filepath.Join(repoA, "existing.json")
		require.NoError(t, os.WriteFile(outFile, []byte("keep"), 0o600))

		err = runPSS(t.Context(), &pssFlags{
			level:  "Restricted",
			format: "gitlab-codequality",
			output: outFile,
			stdout: io.Discard,
		}, []string{"pod.yaml", filepath.Join("..", "B", "pod.yaml")})
		require.ErrorContains(t, err, "resolves outside the repository or working directory")

		kept, readErr := os.ReadFile(outFile)
		require.NoError(t, readErr)
		assert.Equal(t, "keep", string(kept))
	})

	t.Run("propagates write error", func(t *testing.T) {
		t.Chdir(t.TempDir())
		res := sampleResult()
		res.Results[0].Source = &pss.Source{File: "manifests/app.yaml", Line: 5}
		fw := &failAfterNWriter{remaining: 0, err: errors.New("disk full")}
		err := writeGitLabCodeQuality(fw, res)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "disk full")
	})
}

// TestWriteTable_WithDecodeWarnings verifies that unevaluated workloads and
// decode warnings are displayed in the summary table before the summary line.
func TestWriteTable_WithDecodeWarnings(t *testing.T) {
	res := sampleResult()
	res.UnevaluatedWorkloads = 1
	res.TotalWorkloads += 1
	res.DecodeWarnings = []string{"Pod/bad-pod: PodSpec extraction failed"}

	var buf bytes.Buffer
	err := writeTable(&buf, res, false)
	require.NoError(t, err)
	out := buf.String()

	assert.Contains(t, out, "Warnings (1 unevaluated):")
	assert.Contains(t, out, "⚠ Pod/bad-pod: PodSpec extraction failed")
	assert.Contains(t, out, "Summary: 1/3 workloads pass at Restricted (current effective level: Baseline)")
}

func TestWritePretty(t *testing.T) {
	res := sampleResult()

	var buf bytes.Buffer
	err := writePretty(&buf, res, false)
	require.NoError(t, err)
	out := buf.String()

	assert.Contains(t, out, "PSS Compliance Prediction")
	assert.Contains(t, out, "Namespace:    test-ns")
	assert.Contains(t, out, "Target Level: Restricted")
	assert.Contains(t, out, "Failing Workloads (1):")
	assert.Contains(t, out, "✗ Deployment/failing-app  (passes at: Baseline)")
	assert.Contains(t, out, "Capabilities [main] (Restricted):")
	assert.NotContains(t, out, "Passing Workloads")

	// Verbose: includes passing workloads
	buf.Reset()
	err = writePretty(&buf, res, true)
	require.NoError(t, err)
	outVerbose := buf.String()

	assert.Contains(t, outVerbose, "Passing Workloads (1):")
	assert.Contains(t, outVerbose, "✓ Pod/passing-app")
}

func TestWritePretty_Empty(t *testing.T) {
	res := pss.NamespaceResult{
		Namespace:   "empty-ns",
		TargetLevel: pss.Restricted,
	}

	var buf bytes.Buffer
	err := writePretty(&buf, res, false)
	require.NoError(t, err)
	assert.Contains(t, buf.String(), "No workloads found.")
}

type fingerprintViolation struct {
	check         string
	level         pss.Level
	container     string
	containerType string
	subject       string
	description   string
}

func fingerprintResult(violations ...fingerprintViolation) pss.NamespaceResult {
	pssViolations := make([]pss.Violation, 0, len(violations))
	for _, v := range violations {
		containerType := v.containerType
		if containerType == "" {
			containerType = "container"
		}
		pssViolations = append(pssViolations, pss.Violation{
			Check:         v.check,
			Level:         v.level,
			Container:     v.container,
			ContainerType: containerType,
			Subject:       v.subject,
			Description:   v.description,
		})
	}
	return pss.NamespaceResult{
		TargetLevel:      pss.Restricted,
		TotalWorkloads:   1,
		FailingWorkloads: 1,
		Results: []pss.WorkloadResult{
			{
				Kind:       "Pod",
				Name:       "app",
				PassesAt:   pss.Privileged,
				Source:     &pss.Source{File: "manifests/pod.yaml", Line: 10},
				Violations: pssViolations,
			},
		},
	}
}

func codeQualityFingerprints(t *testing.T, result pss.NamespaceResult) []string {
	t.Helper()
	issues, err := buildGitLabCodeQualityIssues(result)
	require.NoError(t, err)
	fingerprints := make([]string, 0, len(issues))
	for _, issue := range issues {
		fingerprints = append(fingerprints, issue.Fingerprint)
	}
	return fingerprints
}

func TestPSSCodeQualityFingerprint_StableAcrossValueChanges(t *testing.T) {
	t.Chdir(t.TempDir())

	port80 := codeQualityFingerprints(t, fingerprintResult(fingerprintViolation{
		check:       "HostPorts",
		level:       pss.Baseline,
		container:   "web",
		subject:     "portName:http",
		description: `pod "app" binds hostPort 80`,
	}))
	port8080 := codeQualityFingerprints(t, fingerprintResult(fingerprintViolation{
		check:       "HostPorts",
		level:       pss.Baseline,
		container:   "web",
		subject:     "portName:http",
		description: `pod "app" binds hostPort 8080`,
	}))
	require.Len(t, port80, 1)
	require.Len(t, port8080, 1)
	assert.Equal(t, port80[0], port8080[0])

	otherWorkload := fingerprintResult(fingerprintViolation{
		check:       "HostPorts",
		level:       pss.Baseline,
		container:   "web",
		subject:     "portName:http",
		description: `pod "app" binds hostPort 80`,
	})
	otherWorkload.Results[0].Name = "other"
	other := codeQualityFingerprints(t, otherWorkload)
	require.Len(t, other, 1)
	assert.NotEqual(t, port80[0], other[0])
}

func TestPSSCodeQualityFingerprint_SurvivesRemovalAndReordering(t *testing.T) {
	t.Chdir(t.TempDir())

	http := fingerprintViolation{
		check:       "HostPorts",
		level:       pss.Baseline,
		container:   "web",
		subject:     "portName:http",
		description: `pod "app" binds hostPort 80`,
	}
	https := fingerprintViolation{
		check:       "HostPorts",
		level:       pss.Baseline,
		container:   "web",
		subject:     "portName:https",
		description: `pod "app" binds hostPort 443`,
	}
	metrics := fingerprintViolation{
		check:       "HostPorts",
		level:       pss.Baseline,
		container:   "web",
		subject:     "portName:metrics",
		description: `pod "app" binds hostPort 9090`,
	}

	baseline := codeQualityFingerprints(t, fingerprintResult(http, https))
	require.Len(t, baseline, 2)
	require.NotEqual(t, baseline[0], baseline[1])

	removed := codeQualityFingerprints(t, fingerprintResult(https))
	require.Len(t, removed, 1)
	assert.Equal(t, baseline[1], removed[0], "the remaining https port must keep its own fingerprint")
	assert.NotEqual(t, baseline[0], removed[0], "the removed http port fingerprint must be gone")

	reordered := codeQualityFingerprints(t, fingerprintResult(https, http))
	require.Len(t, reordered, 2)
	assert.Equal(t, baseline[1], reordered[0])
	assert.Equal(t, baseline[0], reordered[1])

	simultaneous := codeQualityFingerprints(t, fingerprintResult(https, metrics))
	require.Len(t, simultaneous, 2)
	assert.Equal(t, baseline[1], simultaneous[0], "https must keep its fingerprint when http is removed")
	assert.NotEqual(t, baseline[0], simultaneous[0], "https must not reuse the removed http fingerprint")
	assert.NotEqual(t, baseline[0], simultaneous[1], "the added metrics port must not reuse the removed http fingerprint")
	assert.NotEqual(t, baseline[1], simultaneous[1], "the added metrics port must have its own fingerprint")

	changedValue := https
	changedValue.description = `pod "app" binds hostPort 8443`
	retainedValue := codeQualityFingerprints(t, fingerprintResult(metrics, changedValue))
	require.Len(t, retainedValue, 2)
	assert.Equal(t, simultaneous[1], retainedValue[0])
	assert.Equal(t, baseline[1], retainedValue[1])
}

func TestPSSCodeQualityFingerprint_DistinguishesNamedVolumesWithNumericSuffix(t *testing.T) {
	t.Chdir(t.TempDir())

	volume1 := codeQualityFingerprints(t, fingerprintResult(fingerprintViolation{
		check:       "HostPath",
		level:       pss.Baseline,
		subject:     "volume:data1",
		description: `pod uses hostPath volume "data1"`,
	}))
	volume2 := codeQualityFingerprints(t, fingerprintResult(fingerprintViolation{
		check:       "HostPath",
		level:       pss.Baseline,
		subject:     "volume:data2",
		description: `pod uses hostPath volume "data2"`,
	}))
	require.Len(t, volume1, 1)
	require.Len(t, volume2, 1)
	assert.NotEqual(t, volume1[0], volume2[0])

	sameVolumeNewPath := codeQualityFingerprints(t, fingerprintResult(fingerprintViolation{
		check:       "HostPath",
		level:       pss.Baseline,
		subject:     "volume:data1",
		description: `pod uses hostPath volume "data1" with path /new`,
	}))
	require.Len(t, sameVolumeNewPath, 1)
	assert.Equal(t, volume1[0], sameVolumeNewPath[0])
}

func TestPSSCodeQualityFingerprint_CoalescesRepeatedWorkloadRecords(t *testing.T) {
	t.Chdir(t.TempDir())

	// Two Pod/app records with the same named port http and hostPorts 80 and
	// 443 share one value-independent anchor fingerprint for the sorted-first
	// detail (443) and a value-keyed fingerprint for the additional detail
	// (80). Removing 80 keeps 443's fingerprint; replacing 80 with 8080 keeps
	// 443 and introduces a new fingerprint; identical copies dedupe.
	workload := func(line int, hostPort int) pss.WorkloadResult {
		return pss.WorkloadResult{
			Kind:     "Pod",
			Name:     "app",
			PassesAt: pss.Privileged,
			Source:   &pss.Source{File: "manifests/pod.yaml", Line: line},
			Violations: []pss.Violation{{
				Check:         "HostPorts",
				Level:         pss.Baseline,
				Container:     "web",
				ContainerType: "container",
				Subject:       "portName:http",
				Description:   fmt.Sprintf(`pod "app" binds hostPort %d`, hostPort),
			}},
		}
	}
	unrelated := pss.WorkloadResult{
		Kind:     "Pod",
		Name:     "other",
		PassesAt: pss.Privileged,
		Source:   &pss.Source{File: "manifests/pod.yaml", Line: 17},
		Violations: []pss.Violation{{
			Check:         "HostPorts",
			Level:         pss.Baseline,
			Container:     "web",
			ContainerType: "container",
			Subject:       "portName:metrics",
			Description:   `pod "other" binds hostPort 9090`,
		}},
	}
	report := func(records ...pss.WorkloadResult) []pssCodeQualityIssue {
		res := fingerprintResult()
		res.Results = records
		issues, err := buildGitLabCodeQualityIssues(res)
		require.NoError(t, err)
		seen := make(map[string]bool, len(issues))
		for _, issue := range issues {
			require.False(t, seen[issue.Fingerprint], "duplicate fingerprint for %s", issue.Description)
			seen[issue.Fingerprint] = true
		}
		return issues
	}
	appIssues := func(issues []pssCodeQualityIssue) []pssCodeQualityIssue {
		var found []pssCodeQualityIssue
		for _, issue := range issues {
			if strings.Contains(issue.Description, "Pod/app") {
				found = append(found, issue)
			}
		}
		return found
	}

	for _, lines := range [][2]int{{1, 9}, {0, 0}} {
		// Baseline: hostPorts 80 and 443 produce two distinct issues (one per
		// distinct detail), sorted by description so 443 is the anchor.
		baseline := report(workload(lines[0], 80), workload(lines[1], 443), unrelated)
		require.Len(t, baseline, 3)
		app := appIssues(baseline)
		require.Len(t, app, 2)
		assert.Equal(t, `PSS Restricted (HostPorts): Pod/app (container web) - pod "app" binds hostPort 443`, app[0].Description)
		assert.Equal(t, `PSS Restricted (HostPorts): Pod/app (container web) - pod "app" binds hostPort 80`, app[1].Description)
		anchorFP, detail80FP := app[0].Fingerprint, app[1].Fingerprint
		assert.NotEqual(t, anchorFP, detail80FP)
		unrelatedFP := baseline[2].Fingerprint

		// Sibling removal (80 removed): the unchanged 443 violation keeps the
		// exact same fingerprint as in the baseline report.
		siblingRemoved := report(workload(lines[1], 443), unrelated)
		require.Len(t, siblingRemoved, 2)
		assert.Equal(t, anchorFP, appIssues(siblingRemoved)[0].Fingerprint)
		assert.Equal(t, unrelatedFP, siblingRemoved[1].Fingerprint)

		// Simultaneous removal/addition (80 -> 8080): 443 keeps its anchor
		// fingerprint, 80's fingerprint disappears, and 8080 gets a new one.
		replaced := report(workload(lines[0], 8080), workload(lines[1], 443), unrelated)
		require.Len(t, replaced, 3)
		replacedApp := appIssues(replaced)
		require.Len(t, replacedApp, 2)
		assert.Equal(t, anchorFP, replacedApp[0].Fingerprint)
		assert.Equal(t, `PSS Restricted (HostPorts): Pod/app (container web) - pod "app" binds hostPort 443`, replacedApp[0].Description)
		assert.NotEqual(t, detail80FP, replacedApp[1].Fingerprint)
		assert.Contains(t, replacedApp[1].Description, "hostPort 8080")
		assert.Equal(t, unrelatedFP, replaced[2].Fingerprint)

		// Value edit of the single remaining violation keeps the anchor.
		singleValueChange := report(workload(lines[0], 8080), unrelated)
		require.Len(t, singleValueChange, 2)
		assert.Equal(t, anchorFP, appIssues(singleValueChange)[0].Fingerprint)

		// Truly identical copies collapse to one detail and one fingerprint.
		identical := report(workload(lines[0], 80), workload(lines[1], 80), unrelated)
		require.Len(t, identical, 2)
		assert.Equal(t, `PSS Restricted (HostPorts): Pod/app (container web) - pod "app" binds hostPort 80`, identical[0].Description)
		assert.Equal(t, "**Details:** pod \"app\" binds hostPort 80", identical[0].Content.Body[strings.LastIndex(identical[0].Content.Body, "**Details:**"):])
		assert.Equal(t, anchorFP, identical[0].Fingerprint)
		assert.Equal(t, unrelatedFP, identical[1].Fingerprint)
	}
}

func TestPSSCodeQualityFingerprint_AmbiguousUnnamedPorts(t *testing.T) {
	t.Chdir(t.TempDir())

	resultFor := func(ports ...corev1.ContainerPort) pss.NamespaceResult {
		res := fingerprintResult()
		res.Results[0].Violations = pss.Evaluate(corev1.PodSpec{
			Containers: []corev1.Container{{Name: "web", Ports: ports}},
		}, pss.Baseline)
		return res
	}
	unnamed := func(hostPort int32) corev1.ContainerPort {
		return corev1.ContainerPort{ContainerPort: 8080, HostPort: hostPort, Protocol: corev1.ProtocolTCP}
	}

	// When only one of the ambiguous unnamed ports violates, its subject must
	// stay value-independent: changing hostPort or removing the compliant
	// sibling cannot rotate the surviving fingerprint.
	single := codeQualityFingerprints(t, resultFor(unnamed(80), unnamed(0)))
	require.Len(t, single, 1)
	assert.Equal(t, single, codeQualityFingerprints(t, resultFor(unnamed(8080), unnamed(0))))
	assert.Equal(t, single, codeQualityFingerprints(t, resultFor(unnamed(80))))

	// Adding a second violating unnamed port with the same containerPort and
	// protocol gives each distinct detail its own fingerprint: the anchor (443)
	// keeps the value-independent fingerprint, so removing 80 rotates nothing,
	// while 80's value-keyed fingerprint lets GitLab detect a simultaneous
	// removal/addition.
	both := func(ports ...corev1.ContainerPort) []pssCodeQualityIssue {
		issues, err := buildGitLabCodeQualityIssues(resultFor(ports...))
		require.NoError(t, err)
		return issues
	}
	first := both(unnamed(80), unnamed(443))
	require.Len(t, first, 2)
	assert.Equal(t, single[0], first[0].Fingerprint)
	assert.Contains(t, first[0].Description, "hostPort 443")
	assert.NotEqual(t, first[0].Fingerprint, first[1].Fingerprint)
	assert.Contains(t, first[1].Description, "hostPort 80")

	changed := both(unnamed(8080), unnamed(443))
	require.Len(t, changed, 2)
	assert.Equal(t, first[0].Fingerprint, changed[0].Fingerprint)
	assert.NotEqual(t, first[1].Fingerprint, changed[1].Fingerprint)
	assert.Contains(t, changed[1].Description, "hostPort 8080")

	// Removing the non-anchor sibling returns to the single anchor fingerprint.
	only443 := both(unnamed(443))
	require.Len(t, only443, 1)
	assert.Equal(t, first[0].Fingerprint, only443[0].Fingerprint)

	// Naming the ports restores distinct, value-stable subjects.
	named := func(name string, hostPort int32) corev1.ContainerPort {
		p := unnamed(hostPort)
		p.Name = name
		return p
	}
	namedFingerprints := codeQualityFingerprints(t, resultFor(named("http", 80), named("https", 443)))
	require.Len(t, namedFingerprints, 2)
	assert.NotEqual(t, namedFingerprints[0], namedFingerprints[1])
	assert.Equal(t, namedFingerprints, codeQualityFingerprints(t, resultFor(named("http", 8080), named("https", 8443))))
}

func TestPSSCodeQualityFingerprint_SurvivesManifestDocumentChanges(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)
	require.NoError(t, os.MkdirAll("manifests", 0o755))

	doc := func(name, portName string, hostPort int) string {
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
spec:
  containers:
    - name: web
      image: nginx
      ports:
        - name: %s
          containerPort: 8080
          hostPort: %d
`, name, portName, hostPort)
	}
	podFile := filepath.Join("manifests", "pod.yaml")
	writeDocs := func(docs ...string) {
		require.NoError(t, os.WriteFile(podFile, []byte(strings.Join(docs, "---\n")), 0o600))
	}

	hostPortIssues := func() []pssCodeQualityIssue {
		workloads, err := pss.ParseLocalWorkloadSources([]string{podFile})
		require.NoError(t, err)
		res := pss.AggregateLocal("", workloads, pss.Restricted)
		issues, err := buildGitLabCodeQualityIssues(res)
		require.NoError(t, err)
		seen := make(map[string]bool, len(issues))
		var hostPorts []pssCodeQualityIssue
		for _, issue := range issues {
			require.False(t, seen[issue.Fingerprint], "duplicate fingerprint for %s", issue.Description)
			seen[issue.Fingerprint] = true
			if issue.CheckName == "pss/Restricted/HostPorts" {
				hostPorts = append(hostPorts, issue)
			}
		}
		return hostPorts
	}
	fingerprintFor := func(issues []pssCodeQualityIssue, want string) string {
		for _, issue := range issues {
			if strings.Contains(issue.Description, want) {
				return issue.Fingerprint
			}
		}
		t.Fatalf("no HostPorts issue containing %q", want)
		return ""
	}

	writeDocs(doc("app-http", "http", 80), doc("app-https", "https", 443))
	baseline := hostPortIssues()
	httpFingerprint := fingerprintFor(baseline, "hostPort 80")
	httpsFingerprint := fingerprintFor(baseline, "hostPort 443")
	require.NotEqual(t, httpFingerprint, httpsFingerprint)

	// Changing an offending value keeps its own fingerprint.
	writeDocs(doc("app-http", "http", 8080), doc("app-https", "https", 443))
	changed := hostPortIssues()
	assert.Equal(t, httpFingerprint, fingerprintFor(changed, "hostPort 8080"))
	assert.Equal(t, httpsFingerprint, fingerprintFor(changed, "hostPort 443"))

	// Rewriting and reparsing with documents reordered shifts line numbers but
	// keeps each surviving finding's fingerprint.
	writeDocs(doc("app-https", "https", 443), doc("app-http", "http", 8080))
	reordered := hostPortIssues()
	assert.Equal(t, httpsFingerprint, fingerprintFor(reordered, "hostPort 443"))
	assert.Equal(t, httpFingerprint, fingerprintFor(reordered, "hostPort 8080"))

	// Removing a document and adding one above also keeps the survivor stable.
	writeDocs(doc("other", "metrics", 9090), doc("app-https", "https", 443))
	removed := hostPortIssues()
	assert.Equal(t, httpsFingerprint, fingerprintFor(removed, "hostPort 443"))

	// Adding a distinct violation across repeated documents keeps the anchor
	// fingerprint for 443 and adds a value-keyed fingerprint for 80.
	writeDocs(doc("app-http", "http", 80), doc("app-http", "http", 443))
	combined := hostPortIssues()
	require.Len(t, combined, 2)
	assert.Equal(t, httpFingerprint, fingerprintFor(combined, "hostPort 443"))
	detail80Fingerprint := fingerprintFor(combined, "hostPort 80")
	assert.NotEqual(t, httpFingerprint, detail80Fingerprint)

	// Replacing 80 with 8080 keeps 443's anchor fingerprint while making the
	// added 8080 violation a new GitLab finding (and 80's fingerprint gone).
	writeDocs(doc("app-http", "http", 8080), doc("app-http", "http", 443))
	combinedChanged := hostPortIssues()
	require.Len(t, combinedChanged, 2)
	assert.Equal(t, httpFingerprint, fingerprintFor(combinedChanged, "hostPort 443"))
	assert.NotEqual(t, detail80Fingerprint, fingerprintFor(combinedChanged, "hostPort 8080"))

	// Removing the 80 sibling returns to the single anchor finding.
	writeDocs(doc("app-http", "http", 443))
	siblingRemoved := hostPortIssues()
	require.Len(t, siblingRemoved, 1)
	assert.Equal(t, httpFingerprint, siblingRemoved[0].Fingerprint)
}

func TestPSSCodeQualityFingerprint_DetectsAddedDistinctViolation(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)
	require.NoError(t, os.MkdirAll("manifests", 0o755))
	podFile := filepath.Join("manifests", "pod.yaml")

	doc := func(name, portName string, hostPort int) string {
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
spec:
  containers:
    - name: web
      image: nginx
      ports:
        - name: %s
          containerPort: 8080
          hostPort: %d
`, name, portName, hostPort)
	}
	report := func() []pssCodeQualityIssue {
		workloads, err := pss.ParseLocalWorkloadSources([]string{podFile})
		require.NoError(t, err)
		res := pss.AggregateLocal("", workloads, pss.Restricted)
		var buf bytes.Buffer
		require.NoError(t, writeGitLabCodeQuality(&buf, res))
		var issues []pssCodeQualityIssue
		require.NoError(t, json.Unmarshal(buf.Bytes(), &issues))
		seen := make(map[string]bool, len(issues))
		for _, issue := range issues {
			require.False(t, seen[issue.Fingerprint], "duplicate fingerprint for %s", issue.Description)
			seen[issue.Fingerprint] = true
		}
		return issues
	}
	appIssues := func(issues []pssCodeQualityIssue) []pssCodeQualityIssue {
		var found []pssCodeQualityIssue
		for _, issue := range issues {
			if issue.CheckName == "pss/Restricted/HostPorts" && strings.Contains(issue.Description, "Pod/app") {
				found = append(found, issue)
			}
		}
		return found
	}
	byPort := func(issues []pssCodeQualityIssue, want string) pssCodeQualityIssue {
		for _, issue := range issues {
			if strings.HasSuffix(issue.Description, want) {
				return issue
			}
		}
		t.Fatalf("no Pod/app HostPorts issue ending with %q", want)
		return pssCodeQualityIssue{}
	}
	writeDocs := func(docs ...string) {
		require.NoError(t, os.WriteFile(podFile, []byte(strings.Join(docs, "---\n")), 0o600))
	}

	// Single violation value stability: 80 -> 8080 keeps the anchor fingerprint.
	writeDocs(doc("app", "http", 80))
	single80 := byPort(appIssues(report()), "hostPort 80")
	writeDocs(doc("app", "http", 8080))
	single8080 := byPort(appIssues(report()), "hostPort 8080")
	assert.Equal(t, single80.Fingerprint, single8080.Fingerprint)

	// Baseline: two Pod/app documents with the same named port http, hostPorts
	// 80 and 443. GitLab compares reports by fingerprint alone.
	writeDocs(doc("app", "http", 80), doc("app", "http", 443))
	baseline := appIssues(report())
	require.Len(t, baseline, 2)
	fp443 := byPort(baseline, "hostPort 443").Fingerprint
	fp80 := byPort(baseline, "hostPort 80").Fingerprint
	assert.NotEqual(t, fp443, fp80)

	// Sibling removal: remove the 80 document. The unchanged 443 violation
	// must keep its baseline fingerprint (no false new finding).
	writeDocs(doc("app", "http", 443))
	removed := appIssues(report())
	require.Len(t, removed, 1)
	assert.Equal(t, fp443, removed[0].Fingerprint, "the unchanged 443 violation must keep its fingerprint")
	assert.NotEqual(t, fp80, removed[0].Fingerprint)

	// Simultaneous removal/addition: replace 80 with 8080. 443 must keep its
	// baseline fingerprint, while 8080 must get a new fingerprint absent from
	// the baseline so GitLab reports the added violation.
	writeDocs(doc("app", "http", 8080), doc("app", "http", 443))
	replaced := appIssues(report())
	require.Len(t, replaced, 2)
	assert.Equal(t, fp443, byPort(replaced, "hostPort 443").Fingerprint, "443 must keep its baseline fingerprint")
	new8080 := byPort(replaced, "hostPort 8080").Fingerprint
	assert.NotEqual(t, fp443, new8080)
	assert.NotEqual(t, fp80, new8080, "the added 8080 violation must be a new GitLab finding")

	// Identical copies deduplicate to a single detail and one fingerprint.
	writeDocs(doc("app", "http", 80), doc("app", "http", 80))
	identical := appIssues(report())
	require.Len(t, identical, 1)
	assert.Contains(t, identical[0].Description, "hostPort 80")
	assert.NotContains(t, identical[0].Description, "; container \"web\" binds hostPort 80")
	assert.Equal(t, single80.Fingerprint, identical[0].Fingerprint)
}

func TestPSSCodeQualityFingerprint_CoalescesIdenticalManifestDocuments(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)
	podFile := filepath.Join("manifests", "pod.yaml")
	require.NoError(t, os.MkdirAll("manifests", 0o755))

	doc := func(name, portName string, hostPort int) string {
		return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
spec:
  containers:
    - name: web
      image: nginx
      ports:
        - name: %s
          containerPort: 8080
          hostPort: %d
`, name, portName, hostPort)
	}
	// Two identical Pod/app documents plus an unrelated failing workload.
	require.NoError(t, os.WriteFile(podFile, []byte(
		doc("app", "http", 80)+"---\n"+doc("app", "http", 80)+"---\n"+doc("other", "metrics", 9090)), 0o600))

	workloads, err := pss.ParseLocalWorkloadSources([]string{podFile})
	require.NoError(t, err)
	res := pss.AggregateLocal("", workloads, pss.Restricted)

	var buf bytes.Buffer
	require.NoError(t, writeGitLabCodeQuality(&buf, res), "a repeated document must not abort the report")
	var decoded []pssCodeQualityIssue
	require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
	require.NotEmpty(t, decoded)

	seen := make(map[string]bool, len(decoded))
	var hostPorts []pssCodeQualityIssue
	for _, issue := range decoded {
		require.False(t, seen[issue.Fingerprint], "duplicate fingerprint for %s", issue.Description)
		seen[issue.Fingerprint] = true
		if issue.CheckName == "pss/Restricted/HostPorts" {
			hostPorts = append(hostPorts, issue)
		}
	}
	require.Len(t, hostPorts, 2)
	assert.Contains(t, hostPorts[0].Description, `PSS Restricted (HostPorts): Pod/app`)
	assert.Contains(t, hostPorts[0].Description, "hostPort 80")
	assert.NotContains(t, hostPorts[0].Description, "; container \"web\" binds hostPort 80", "identical copies must not be duplicated")
	assert.Contains(t, hostPorts[1].Description, `PSS Restricted (HostPorts): Pod/other`)
	assert.Contains(t, hostPorts[1].Description, "hostPort 9090")
	assert.NotEqual(t, hostPorts[0].Fingerprint, hostPorts[1].Fingerprint)
}

func TestPSSCodeQualityFingerprint_DistinguishesViolationLevelAndContainerType(t *testing.T) {
	t.Chdir(t.TempDir())

	levels := codeQualityFingerprints(t, fingerprintResult(
		fingerprintViolation{check: "SomeCheck", level: pss.Baseline, container: "web", subject: "field"},
		fingerprintViolation{check: "SomeCheck", level: pss.Restricted, container: "web", subject: "field"},
	))
	require.Len(t, levels, 2)
	assert.NotEqual(t, levels[0], levels[1])

	containerTypes := codeQualityFingerprints(t, fingerprintResult(
		fingerprintViolation{check: "SomeCheck", level: pss.Baseline, container: "web", containerType: "container", subject: "field"},
		fingerprintViolation{check: "SomeCheck", level: pss.Baseline, container: "web", containerType: "initContainer", subject: "field"},
	))
	require.Len(t, containerTypes, 2)
	assert.NotEqual(t, containerTypes[0], containerTypes[1])
}

// TestWriteSARIF verifies SARIF report generation for sample prediction results.
func TestWriteSARIF(t *testing.T) {
	res := sampleResult()

	var buf bytes.Buffer
	err := writeSARIF(&buf, res)
	require.NoError(t, err)

	var report sarifReport
	err = json.Unmarshal(buf.Bytes(), &report)
	require.NoError(t, err)

	assert.Equal(t, "2.1.0", report.Version)
	require.Len(t, report.Runs, 1)
	run := report.Runs[0]
	assert.Equal(t, "kubescape", run.Tool.Driver.Name)

	require.Len(t, run.Tool.Driver.Rules, 1)
	assert.Equal(t, "PSS/Capabilities", run.Tool.Driver.Rules[0].ID)

	require.Len(t, run.Results, 1)
	assert.Equal(t, "PSS/Capabilities", run.Results[0].RuleID)
	assert.Equal(t, 0, run.Results[0].RuleIndex)
	assert.Equal(t, "warning", run.Results[0].Level)
	require.NotEmpty(t, run.Results[0].Locations)
	assert.Equal(t, "failing-app", run.Results[0].Locations[0].LogicalLocations[0].Name)
	assert.Equal(t, "test-ns/Deployment/failing-app/main", run.Results[0].Locations[0].LogicalLocations[0].FullyQualifiedName)
}

// TestWriteSARIF_DriverVersion verifies that the SARIF driver reports the
// running kubescape version, and leaves the optional version out when it is
// unset.
func TestWriteSARIF_DriverVersion(t *testing.T) {
	originalBuildNumber := versioncheck.BuildNumber
	t.Cleanup(func() { versioncheck.BuildNumber = originalBuildNumber })

	t.Run("release build", func(t *testing.T) {
		versioncheck.BuildNumber = "v4.0.17"

		var buf bytes.Buffer
		require.NoError(t, writeSARIF(&buf, sampleResult()))

		var report sarifReport
		require.NoError(t, json.Unmarshal(buf.Bytes(), &report))
		require.Len(t, report.Runs, 1)
		assert.Equal(t, "v4.0.17", report.Runs[0].Tool.Driver.Version)
	})

	t.Run("unset version", func(t *testing.T) {
		versioncheck.BuildNumber = ""

		var buf bytes.Buffer
		require.NoError(t, writeSARIF(&buf, sampleResult()))

		var report struct {
			Runs []struct {
				Tool struct {
					Driver map[string]json.RawMessage `json:"driver"`
				} `json:"tool"`
			} `json:"runs"`
		}
		require.NoError(t, json.Unmarshal(buf.Bytes(), &report))
		require.Len(t, report.Runs, 1)
		assert.NotContains(t, report.Runs[0].Tool.Driver, "version")
	})
}

// TestWriteSARIF_DeterministicRuleOrdering verifies that SARIF rules are sorted
// alphabetically by rule ID rather than emitting in non-deterministic map order,
// and that each result's ruleIndex points to the correct rule in the driver.
func TestWriteSARIF_DeterministicRuleOrdering(t *testing.T) {
	res := pss.NamespaceResult{
		Namespace:        "test-ns",
		TargetLevel:      pss.Restricted,
		TotalWorkloads:   2,
		PassingWorkloads: 0,
		FailingWorkloads: 2,
		Results: []pss.WorkloadResult{
			{
				Kind:     "Deployment",
				Name:     "app-a",
				PassesAt: pss.Privileged,
				Violations: []pss.Violation{
					{Check: "Privileged", Level: pss.Baseline, Description: "container is privileged"},
					{Check: "Capabilities", Level: pss.Restricted, Description: "drop ALL capabilities"},
				},
			},
			{
				Kind:     "DaemonSet",
				Name:     "app-b",
				PassesAt: pss.Privileged,
				Violations: []pss.Violation{
					{Check: "HostNetwork", Level: pss.Baseline, Description: "hostNetwork not allowed"},
					{Check: "AllowPrivilegeEscalation", Level: pss.Restricted, Description: "allowPrivilegeEscalation must be false"},
				},
			},
		},
	}

	for i := 0; i < 5; i++ {
		var buf bytes.Buffer
		err := writeSARIF(&buf, res)
		require.NoError(t, err)

		var report sarifReport
		err = json.Unmarshal(buf.Bytes(), &report)
		require.NoError(t, err)

		require.Len(t, report.Runs, 1)
		driver := report.Runs[0].Tool.Driver
		require.Len(t, driver.Rules, 4)

		expectedRules := []string{
			"PSS/AllowPrivilegeEscalation",
			"PSS/Capabilities",
			"PSS/HostNetwork",
			"PSS/Privileged",
		}
		for idx, expectedID := range expectedRules {
			assert.Equal(t, expectedID, driver.Rules[idx].ID)
		}

		for _, result := range report.Runs[0].Results {
			require.GreaterOrEqual(t, result.RuleIndex, 0)
			require.Less(t, result.RuleIndex, len(driver.Rules))
			assert.Equal(t, result.RuleID, driver.Rules[result.RuleIndex].ID)
		}
	}
}

// TestWriteSARIF_CleanReport verifies that a clean report outputs empty slices rather than null.
func TestWriteSARIF_CleanReport(t *testing.T) {
	// A report with no failing results should serialize empty arrays for rules and results, not null
	res := pss.NamespaceResult{
		Namespace:        "clean-ns",
		TargetLevel:      pss.Restricted,
		TotalWorkloads:   1,
		PassingWorkloads: 1,
		Results: []pss.WorkloadResult{
			{Kind: "Pod", Name: "clean-pod", PassesAt: pss.Restricted},
		},
	}

	var buf bytes.Buffer
	err := writeSARIF(&buf, res)
	require.NoError(t, err)

	out := buf.String()
	assert.Contains(t, out, `"rules": []`)
	assert.Contains(t, out, `"results": []`)
}

// TestWriteJUnit verifies JUnit XML output generation and aggregate counters.
func TestWriteJUnit(t *testing.T) {
	res := sampleResult()

	var buf bytes.Buffer
	err := writeJUnit(&buf, res)
	require.NoError(t, err)

	var suites junitTestSuites
	err = xml.Unmarshal(buf.Bytes(), &suites)
	require.NoError(t, err)

	assert.Equal(t, 2, suites.Tests)
	assert.Equal(t, 1, suites.Failures)
	assert.Equal(t, 0, suites.Skipped)

	require.Len(t, suites.TestSuite, 1)
	suite := suites.TestSuite[0]
	assert.Equal(t, "PSS Compliance: test-ns @ Restricted", suite.Name)
	assert.Equal(t, 2, suite.Tests)
	assert.Equal(t, 1, suite.Failures)
	assert.Equal(t, 0, suite.Skipped)

	require.Len(t, suite.TestCases, 2)
	assert.Equal(t, "Deployment/failing-app", suite.TestCases[0].Name)
	assert.NotNil(t, suite.TestCases[0].Failure)
	assert.Contains(t, suite.TestCases[0].Failure.Text, "Capabilities")

	assert.Equal(t, "Pod/passing-app", suite.TestCases[1].Name)
	assert.Nil(t, suite.TestCases[1].Failure)
}

// TestWriteJUnit_WithDecodeWarnings verifies JUnit XML output when unevaluated workloads exist.
func TestWriteJUnit_WithDecodeWarnings(t *testing.T) {
	res := sampleResult()
	res.UnevaluatedWorkloads = 1
	res.TotalWorkloads += 1
	res.DecodeWarnings = []string{"Pod/bad-pod: PodSpec extraction failed"}

	var buf bytes.Buffer
	err := writeJUnit(&buf, res)
	require.NoError(t, err)

	var suites junitTestSuites
	err = xml.Unmarshal(buf.Bytes(), &suites)
	require.NoError(t, err)

	assert.Equal(t, 3, suites.Tests)
	assert.Equal(t, 1, suites.Failures)
	assert.Equal(t, 1, suites.Skipped)

	require.Len(t, suites.TestSuite, 1)
	suite := suites.TestSuite[0]
	assert.Equal(t, 3, suite.Tests)
	assert.Equal(t, 1, suite.Failures)
	assert.Equal(t, 1, suite.Skipped)

	require.Len(t, suite.TestCases, 3)
	skippedCase := suite.TestCases[2]
	assert.Equal(t, "Pod/bad-pod: PodSpec extraction failed", skippedCase.Name)
	assert.Equal(t, "pss.test-ns.unevaluated", skippedCase.ClassName)
	require.NotNil(t, skippedCase.Skipped)
	assert.Equal(t, "Pod/bad-pod: PodSpec extraction failed", skippedCase.Skipped.Message)
}

func TestWriteOutput_Dispatch(t *testing.T) {
	res := sampleResult()

	for _, format := range []string{"json", "table", "sarif", "junit", "pretty-printer"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			err := writeOutput(res, format, "", false, &buf)
			assert.NoError(t, err)
			assert.NotEmpty(t, buf.String())
		})
	}

	err := writeOutput(res, "unknown-format", "", false, &bytes.Buffer{})
	assert.Error(t, err)
}

func TestWriteOutput_CustomWriter(t *testing.T) {
	res := sampleResult()
	var buf bytes.Buffer
	err := writeOutput(res, "json", "", false, &buf)
	require.NoError(t, err)
	assert.Contains(t, buf.String(), `"namespace": "test-ns"`)
}

func TestWriteOutput_WriterError(t *testing.T) {
	res := sampleResult()
	writeErr := errors.New("write failed")
	err := writeOutput(res, "json", "", false, &errWriter{err: writeErr})
	require.ErrorIs(t, err, writeErr)
}

type errWriter struct {
	err error
}

func (e *errWriter) Write(p []byte) (n int, err error) {
	return 0, e.err
}

type failAfterNWriter struct {
	remaining int
	err       error
}

func (w *failAfterNWriter) Write(p []byte) (n int, err error) {
	if w.remaining <= 0 {
		return 0, w.err
	}
	w.remaining--
	return len(p), nil
}

func TestWriteTable_FailingWriter(t *testing.T) {
	res := sampleResult()

	t.Run("immediate write failure", func(t *testing.T) {
		ew := &errWriter{err: errors.New("write failed")}
		err := writeTable(ew, res, false)
		assert.Error(t, err)
		assert.Equal(t, "write failed", err.Error())
	})

	t.Run("flush failure", func(t *testing.T) {
		fw := &failAfterNWriter{remaining: 1, err: errors.New("flush failed")}
		err := writeTable(fw, res, false)
		assert.Error(t, err)
	})
}

func TestWritePretty_FailingWriter(t *testing.T) {
	res := sampleResult()

	t.Run("immediate write failure", func(t *testing.T) {
		ew := &errWriter{err: errors.New("write failed")}
		err := writePretty(ew, res, false)
		assert.Error(t, err)
		assert.Equal(t, "write failed", err.Error())
	})

	t.Run("mid-stream write failure", func(t *testing.T) {
		fw := &failAfterNWriter{remaining: 2, err: errors.New("disk full")}
		err := writePretty(fw, res, true)
		assert.Error(t, err)
		assert.Equal(t, "disk full", err.Error())
	})
}

type countingWriter struct {
	writes int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

func TestWriteJUnit_FailingWriter(t *testing.T) {
	res := sampleResult()

	t.Run("immediate write failure on header", func(t *testing.T) {
		ew := &errWriter{err: errors.New("write failed")}
		err := writeJUnit(ew, res)
		assert.Error(t, err)
		assert.Equal(t, "write failed", err.Error())
	})

	t.Run("write failure on trailing newline", func(t *testing.T) {
		var cw countingWriter
		require.NoError(t, writeJUnit(&cw, res))
		// Fail on the very last write (trailing newline)
		fw := &failAfterNWriter{remaining: cw.writes - 1, err: errors.New("disk full")}
		err := writeJUnit(fw, res)
		assert.Error(t, err)
		assert.Equal(t, "disk full", err.Error())
	})
}

func TestWriteOutput_NestedDirectoryAndPermissions(t *testing.T) {
	res := sampleResult()
	tmpDir := t.TempDir()

	t.Run("creates nested directories and writes json output", func(t *testing.T) {
		nestedOutput := filepath.Join(tmpDir, "nested", "sub", "report.json")
		err := writeOutput(res, "json", nestedOutput, false)
		require.NoError(t, err)

		info, err := os.Stat(nestedOutput)
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())

		// On Unix systems, verify permissions are 0600
		if runtime.GOOS != "windows" {
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}

		data, err := os.ReadFile(nestedOutput)
		require.NoError(t, err)
		assert.Contains(t, string(data), `"namespace": "test-ns"`)
	})

	t.Run("supports all valid formats when writing to file", func(t *testing.T) {
		t.Chdir(tmpDir)
		glRes := sampleResult()
		glRes.Results[0].Source = &pss.Source{File: "manifests/app.yaml", Line: 10}
		formats := []string{"json", "table", "sarif", "junit", "pretty-printer", "markdown", "github-actions", "gitlab-codequality"}
		for _, fmtName := range formats {
			outPath := filepath.Join(tmpDir, fmtName+"-report.out")
			inputRes := res
			if fmtName == "gitlab-codequality" {
				inputRes = glRes
			}
			err := writeOutput(inputRes, fmtName, outPath, true)
			require.NoError(t, err, "format %s should succeed", fmtName)

			info, err := os.Stat(outPath)
			require.NoError(t, err)
			assert.Greater(t, info.Size(), int64(0))
		}
	})

	t.Run("tightens permissions on pre-existing file", func(t *testing.T) {
		existingFile := filepath.Join(tmpDir, "existing.json")
		require.NoError(t, os.WriteFile(existingFile, []byte("old content"), 0o600))
		if runtime.GOOS != "windows" {
			require.NoError(t, os.Chmod(existingFile, 0o644))
			initialInfo, err := os.Stat(existingFile)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o644), initialInfo.Mode().Perm())
		}

		err := writeOutput(res, "json", existingFile, false)
		require.NoError(t, err)

		info, err := os.Stat(existingFile)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
	})

	t.Run("returns error on unsupported format", func(t *testing.T) {
		outPath := filepath.Join(tmpDir, "invalid.out")
		err := writeOutput(res, "unknown-format", outPath, false)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported format")
	})

	t.Run("preserves symlink target resolution without overwriting lexical sentinel", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("skipping symlink test on windows")
		}
		baseDir := t.TempDir()
		sentinel := filepath.Join(baseDir, "report.json")
		require.NoError(t, os.WriteFile(sentinel, []byte("sentinel content"), 0o600))

		physicalDir := filepath.Join(baseDir, "physical", "child")
		require.NoError(t, os.MkdirAll(physicalDir, 0o750))

		linkPath := filepath.Join(baseDir, "link")
		require.NoError(t, os.Symlink(physicalDir, linkPath))

		outputPath := linkPath + string(filepath.Separator) + ".." + string(filepath.Separator) + "report.json"
		err := writeOutput(res, "json", outputPath, false)
		require.NoError(t, err)

		// Sentinel in baseDir must remain untouched
		sentinelContent, err := os.ReadFile(sentinel)
		require.NoError(t, err)
		assert.Equal(t, "sentinel content", string(sentinelContent))

		// Actual target in physical directory must be written
		targetFile := filepath.Join(baseDir, "physical", "report.json")
		targetContent, err := os.ReadFile(targetFile)
		require.NoError(t, err)
		assert.Contains(t, string(targetContent), `"namespace": "test-ns"`)
	})

	t.Run("fails when output path has trailing slash and leaves sentinel untouched", func(t *testing.T) {
		baseDir := t.TempDir()
		sentinelFile := filepath.Join(baseDir, "report.json")
		require.NoError(t, os.WriteFile(sentinelFile, []byte("sentinel content"), 0o600))

		trailingSlashPath := sentinelFile + string(filepath.Separator)
		err := writeOutput(res, "json", trailingSlashPath, false)
		assert.Error(t, err)

		sentinelContent, err := os.ReadFile(sentinelFile)
		require.NoError(t, err)
		assert.Equal(t, "sentinel content", string(sentinelContent))
	})

	t.Run("preserves existing report when formatting fails", func(t *testing.T) {
		baseDir := t.TempDir()
		existingReport := filepath.Join(baseDir, "report.json")
		require.NoError(t, os.WriteFile(existingReport, []byte(`{"preserved":true}`), 0o600))

		err := writeOutput(res, "unknown-format", existingReport, false)
		require.Error(t, err)

		data, readErr := os.ReadFile(existingReport)
		require.NoError(t, readErr)
		assert.Equal(t, `{"preserved":true}`, string(data))
	})

	t.Run("rejects destination replaced between preflight and publication", func(t *testing.T) {
		baseDir := t.TempDir()
		reportPath := filepath.Join(baseDir, "report.json")
		manifestPath := filepath.Join(baseDir, "pod.yaml")
		require.NoError(t, writeOutput(res, "json", reportPath, false))
		require.NoError(t, os.WriteFile(manifestPath, []byte("apiVersion: v1\nkind: Pod\n"), 0o600))

		preflight, err := validatePSSOutputWithPreflight(reportPath, []string{baseDir}, nil)
		require.NoError(t, err)

		// Replace reportPath with a new file before publication.
		require.NoError(t, os.Remove(reportPath))
		require.NoError(t, os.WriteFile(reportPath, []byte("replaced-manifest"), 0o600))

		err = writeOutputWithPreflight(res, "json", reportPath, preflight, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changed path")

		data, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		assert.Equal(t, "replaced-manifest", string(data))
	})

	t.Run("rejects destination replaced right before opening existing handle", func(t *testing.T) {
		baseDir := t.TempDir()
		reportPath := filepath.Join(baseDir, "report.json")
		require.NoError(t, writeOutput(res, "json", reportPath, false))

		origHook := beforeExistingPredictOutputOpen
		t.Cleanup(func() { beforeExistingPredictOutputOpen = origHook })
		beforeExistingPredictOutputOpen = func(path string) {
			_ = os.Remove(path)
			_ = os.WriteFile(path, []byte("concurrent-replacement"), 0o600)
		}

		err := writeOutput(res, "json", reportPath, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changed path")

		data, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		assert.Equal(t, "concurrent-replacement", string(data))
	})

	t.Run("preserves existing report when staged write or close fails", func(t *testing.T) {
		baseDir := t.TempDir()
		reportPath := filepath.Join(baseDir, "report.json")
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"preserved":"complete"}`), 0o600))

		origWrite := writeAndClosePredictTempFile
		t.Cleanup(func() { writeAndClosePredictTempFile = origWrite })
		writeAndClosePredictTempFile = func(f *os.File, _ []byte) error {
			_ = f.Close()
			return os.ErrInvalid
		}

		err := writeOutput(res, "json", reportPath, false)
		require.Error(t, err)

		data, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		assert.Equal(t, `{"preserved":"complete"}`, string(data))
	})

	t.Run("rejects destination replaced after directory preflight check", func(t *testing.T) {
		baseDir := t.TempDir()
		reportPath := filepath.Join(baseDir, "report.json")
		require.NoError(t, writeOutput(res, "json", reportPath, false))

		preflight, err := validatePSSOutputWithPreflight(reportPath, []string{baseDir}, nil)
		require.NoError(t, err)

		require.NoError(t, os.Remove(reportPath))
		require.NoError(t, os.WriteFile(reportPath, []byte("apiVersion: v1\nkind: Pod\n"), 0o600))

		err = writeOutputWithPreflight(res, "json", reportPath, preflight, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changed path")

		data, readErr := os.ReadFile(reportPath)
		require.NoError(t, readErr)
		assert.Equal(t, "apiVersion: v1\nkind: Pod\n", string(data))
	})

	t.Run("rejects destination replaced after preflight capture even if restored before publish", func(t *testing.T) {
		baseDir := t.TempDir()
		reportPath := filepath.Join(baseDir, "report.json")
		require.NoError(t, writeOutput(res, "json", reportPath, false))

		preflight, err := validatePSSOutputWithPreflight(reportPath, []string{baseDir}, nil)
		require.NoError(t, err)

		require.NoError(t, os.Remove(reportPath))
		require.NoError(t, os.WriteFile(reportPath, []byte("apiVersion: v1\nkind: Pod\n"), 0o600))

		err = writeOutputWithPreflight(res, "json", reportPath, preflight, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changed path")
	})
}
