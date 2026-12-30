package printer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/file"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func printGitHubActionsImageScan(t *testing.T, imageScanData []cautils.ImageScanData) (string, string) {
	t.Helper()
	dir := t.TempDir()
	summaryPath := filepath.Join(dir, "step-summary.md")
	gp := NewGitHubActionsPrinter()
	gp.stepSummaryPath = summaryPath
	require.NoError(t, gp.SetWriter(context.Background(), filepath.Join(dir, "github-actions.txt")))
	require.NoError(t, gp.ActionPrint(context.Background(), nil, imageScanData))
	require.NoError(t, gp.CloseWriter())

	annotations, err := os.ReadFile(filepath.Join(dir, "github-actions.txt"))
	require.NoError(t, err)
	summary, err := os.ReadFile(summaryPath)
	require.NoError(t, err)
	return string(annotations), string(summary)
}

func errorLines(output string) []string {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "::error ") {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestGitHubActionsPrinter_ImageScanAnnotations(t *testing.T) {
	exploited := containerScanningMatch("CVE-2024-0001", "Critical", "openssl", "a", "3.3.2")
	exploited.Vulnerability.Metadata.KnownExploited = []vulnerability.KnownExploited{{CVE: "CVE-2024-0001"}}
	likely := containerScanningMatch("CVE-2024-0002", "Critical", "zlib", "a")
	likely.Vulnerability.Metadata.EPSS = []vulnerability.EPSS{{CVE: "CVE-2024-0002", EPSS: 0.42, Percentile: 0.97}}
	plain := containerScanningMatch("CVE-2024-0003", "Critical", "busybox", "a")
	high := containerScanningMatch("CVE-2024-0004", "High", "curl", "a", "8.9.1")
	medium := containerScanningMatch("CVE-2024-0005", "Medium", "musl", "a")
	notAffected := containerScanningMatch("CVE-2024-0006", "Critical", "libxml2", "a")

	annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{{
		Image:       "nginx:1.27",
		Matches:     match.NewMatches(plain, high, medium, notAffected, likely, exploited),
		VexStatuses: map[string]cautils.VexStatus{"CVE-2024-0006": {Status: "not_affected"}},
	}})

	assert.Equal(t, []string{
		"::error title=CVE-2024-0001 in openssl 1.0.0::Critical vulnerability CVE-2024-0001 in openssl 1.0.0 (image nginx:1.27). Fixed in 3.3.2. Exploit signals: CISA KEV.",
		"::error title=CVE-2024-0002 in zlib 1.0.0::Critical vulnerability CVE-2024-0002 in zlib 1.0.0 (image nginx:1.27). No fix is available. Exploit signals: EPSS 42.0%25 (97th).",
		"::error title=CVE-2024-0003 in busybox 1.0.0::Critical vulnerability CVE-2024-0003 in busybox 1.0.0 (image nginx:1.27). No fix is available.",
		"::error title=CVE-2024-0004 in curl 1.0.0::High vulnerability CVE-2024-0004 in curl 1.0.0 (image nginx:1.27). Fixed in 8.9.1.",
	}, errorLines(annotations))
	assert.Contains(t, annotations, "Kubescape: 4 of 4 High/Critical vulnerability(ies) annotated; 0 suppressed by GitHub's 10-annotation step limit; 1 vulnerability(ies) below the High severity threshold; 1 marked not affected or fixed by VEX.")
	assert.NotContains(t, annotations, "CVE-2024-0006")

	assert.Contains(t, summary, "### Kubescape Image Scan Summary")
	assert.Contains(t, summary, "| nginx:1.27 | 3 | 1 | 1 | 0 | 0 | 1 |")
	assert.Contains(t, summary, "| Critical | CVE-2024-0001 | openssl | 1.0.0 | 3.3.2 | CISA KEV | nginx:1.27 |")
	assert.Contains(t, summary, "| High | CVE-2024-0004 | curl | 1.0.0 | 8.9.1 | - | nginx:1.27 |")
	assert.NotContains(t, summary, "CVE-2024-0006")
}

func TestGitHubActionsPrinter_ImageScanCapsAnnotationsButSummarizesAll(t *testing.T) {
	matches := make([]match.Match, 0, 12)
	for i := range 12 {
		matches = append(matches, containerScanningMatch(fmt.Sprintf("CVE-2024-1%03d", i), "High", fmt.Sprintf("pkg%02d", i), "a"))
	}

	annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: match.NewMatches(matches...)}})

	assert.Len(t, errorLines(annotations), githubActionsMaxAnnotations)
	assert.Contains(t, annotations, "Kubescape: 10 of 12 High/Critical vulnerability(ies) annotated; 2 suppressed by GitHub's 10-annotation step limit")
	assert.Contains(t, summary, "CVE-2024-1011")
}

func TestGitHubActionsPrinter_ImageScanMergesDuplicateMatches(t *testing.T) {
	first := containerScanningMatch("CVE-2024-0007", "High", "openssl", "a", "3.3.2")
	second := containerScanningMatch("CVE-2024-0007", "High", "openssl", "b", "3.4.1", "3.3.2")

	annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: match.NewMatches(first, second)}})

	lines := errorLines(annotations)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], "Fixed in 3.3.2, 3.4.1.")
	assert.Contains(t, summary, "| app:1.0 | 0 | 1 | 0 | 0 | 0 | 0 |")
}

func TestGitHubActionsPrinter_ImageScanDuplicateFixStatePrecedence(t *testing.T) {
	tests := []struct {
		name            string
		firstState      vulnerability.FixState
		secondState     vulnerability.FixState
		wantState       vulnerability.FixState
		wantAnnotation  string
		wantFixedInCell string
	}{
		{
			name:            "not-fixed then fixed",
			firstState:      vulnerability.FixStateNotFixed,
			secondState:     vulnerability.FixStateFixed,
			wantState:       vulnerability.FixStateFixed,
			wantAnnotation:  "Fix state: fixed; version not specified.",
			wantFixedInCell: "fixed",
		},
		{
			name:            "fixed then not-fixed",
			firstState:      vulnerability.FixStateFixed,
			secondState:     vulnerability.FixStateNotFixed,
			wantState:       vulnerability.FixStateFixed,
			wantAnnotation:  "Fix state: fixed; version not specified.",
			wantFixedInCell: "fixed",
		},
		{
			name:            "wont-fix then fixed",
			firstState:      vulnerability.FixStateWontFix,
			secondState:     vulnerability.FixStateFixed,
			wantState:       vulnerability.FixStateFixed,
			wantAnnotation:  "Fix state: fixed; version not specified.",
			wantFixedInCell: "fixed",
		},
		{
			name:            "fixed then wont-fix",
			firstState:      vulnerability.FixStateFixed,
			secondState:     vulnerability.FixStateWontFix,
			wantState:       vulnerability.FixStateFixed,
			wantAnnotation:  "Fix state: fixed; version not specified.",
			wantFixedInCell: "fixed",
		},
		{
			name:            "not-fixed then wont-fix",
			firstState:      vulnerability.FixStateNotFixed,
			secondState:     vulnerability.FixStateWontFix,
			wantState:       vulnerability.FixStateWontFix,
			wantAnnotation:  "Fix state: wont-fix.",
			wantFixedInCell: "wont-fix",
		},
		{
			name:            "wont-fix then not-fixed",
			firstState:      vulnerability.FixStateWontFix,
			secondState:     vulnerability.FixStateNotFixed,
			wantState:       vulnerability.FixStateWontFix,
			wantAnnotation:  "Fix state: wont-fix.",
			wantFixedInCell: "wont-fix",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := containerScanningMatch("CVE-2026-5678", "High", "openssl", "a")
			first.Vulnerability.Reference.Namespace = "namespace:first"
			first.Vulnerability.Fix.State = tt.firstState
			first.Package.Locations = file.NewLocationSet(file.NewLocation("/a"))

			second := containerScanningMatch("CVE-2026-5678", "High", "openssl", "a")
			second.Vulnerability.Reference.Namespace = "namespace:second"
			second.Vulnerability.Fix.State = tt.secondState
			second.Package.Locations = file.NewLocationSet(file.NewLocation("/b"))

			matches := match.NewMatches(first, second)
			require.Equal(t, 2, matches.Count(), "duplicate fixtures must both survive match deduplication")
			sortedMatches := matches.Sorted()
			require.Len(t, sortedMatches, 2)
			assert.Equal(t, tt.firstState, sortedMatches[0].Vulnerability.Fix.State)
			assert.Equal(t, tt.secondState, sortedMatches[1].Vulnerability.Fix.State)
			assert.Empty(t, sortedMatches[0].Vulnerability.Fix.Versions)
			assert.Empty(t, sortedMatches[1].Vulnerability.Fix.Versions)

			annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{{
				Image:   "app:1.0",
				Matches: matches,
			}})

			lines := errorLines(annotations)
			require.Len(t, lines, 1)
			assert.Contains(t, lines[0], "Fix state: "+string(tt.wantState))
			assert.Contains(t, lines[0], tt.wantAnnotation)
			assert.Contains(t, summary, "| High | CVE-2026-5678 | openssl | 1.0.0 | "+tt.wantFixedInCell+" | - | app:1.0 |")
		})
	}
}

func TestGitHubActionsPrinter_ImageScanKeepsHighestRiskAcrossDuplicates(t *testing.T) {
	low := containerScanningMatch("CVE-2024-0010", "Medium", "openssl", "a", "3.3.2")
	low.Vulnerability.Metadata.EPSS = []vulnerability.EPSS{{CVE: "CVE-2024-0010", EPSS: 0.3, Percentile: 0.9}}
	critical := containerScanningMatch("CVE-2024-0010", "Critical", "openssl", "b", "3.4.1")
	critical.Vulnerability.Metadata.KnownExploited = []vulnerability.KnownExploited{{CVE: "CVE-2024-0010"}}
	critical.Vulnerability.Metadata.EPSS = []vulnerability.EPSS{{CVE: "CVE-2024-0010", EPSS: 0.1, Percentile: 0.5}}

	annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: match.NewMatches(low, critical)}})

	assert.Equal(t, []string{
		"::error title=CVE-2024-0010 in openssl 1.0.0::Critical vulnerability CVE-2024-0010 in openssl 1.0.0 (image app:1.0). Fixed in 3.3.2, 3.4.1. Exploit signals: CISA KEV, EPSS 30.0%25 (90th).",
	}, errorLines(annotations))
	assert.Contains(t, annotations, "Kubescape: 1 of 1 High/Critical vulnerability(ies) annotated; 0 suppressed by GitHub's 10-annotation step limit; 0 vulnerability(ies) below the High severity threshold;")
	assert.Contains(t, summary, "| app:1.0 | 1 | 0 | 0 | 0 | 0 | 0 |")
}

func TestGitHubActionsPrinter_ImageScanKeepsPlatformsApart(t *testing.T) {
	vuln := containerScanningMatch("CVE-2024-0008", "Critical", "glibc", "a")

	annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{
		{Image: "app:1.0", Platform: "linux/amd64", Matches: match.NewMatches(vuln)},
		{Image: "app:1.0", Platform: "linux/arm64", Matches: match.NewMatches(vuln)},
	})

	lines := errorLines(annotations)
	require.Len(t, lines, 2)
	assert.Contains(t, lines[0], "(image app:1.0 (linux/amd64))")
	assert.Contains(t, lines[1], "(image app:1.0 (linux/arm64))")
	assert.Contains(t, summary, "| app:1.0 (linux/amd64) | 1 | 0 | 0 | 0 | 0 | 0 |")
	assert.Contains(t, summary, "| app:1.0 (linux/arm64) | 1 | 0 | 0 | 0 | 0 | 0 |")
}

func TestGitHubActionsPrinter_CleanImageScan(t *testing.T) {
	annotations, summary := printGitHubActionsImageScan(t, []cautils.ImageScanData{{Image: "distroless:latest"}})

	assert.Empty(t, errorLines(annotations))
	assert.Contains(t, annotations, "Kubescape: 0 of 0 High/Critical vulnerability(ies) annotated")
	assert.Contains(t, summary, "| distroless:latest | 0 | 0 | 0 | 0 | 0 | 0 |")
	assert.NotContains(t, summary, "#### High/Critical Vulnerabilities")
}

func TestGitHubActionsPrinter_ImageScanEscapesWorkflowCommands(t *testing.T) {
	vuln := containerScanningMatch("CVE-2024-0009", "High", "evil,pkg:x%y", "a")

	annotations, _ := printGitHubActionsImageScan(t, []cautils.ImageScanData{{Image: "app:1.0\n::warning::spoofed", Matches: match.NewMatches(vuln)}})

	lines := errorLines(annotations)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], "title=CVE-2024-0009 in evil%2Cpkg%3Ax%25y 1.0.0::")
	assert.Contains(t, lines[0], "app:1.0%0A::warning::spoofed")
	assert.NotContains(t, annotations, "\n::warning::spoofed")
}

func TestGenerateImageStepSummary_TruncatesWithinBudget(t *testing.T) {
	matches := make([]match.Match, 0, 50)
	for i := range 50 {
		matches = append(matches, containerScanningMatch(fmt.Sprintf("CVE-2024-2%03d", i), "Critical", fmt.Sprintf("package-%02d", i), "a"))
	}
	findings, counts := collectImageFindings([]cautils.ImageScanData{{Image: "app:1.0", Matches: match.NewMatches(matches...)}})

	full := generateImageStepSummary(counts, findings, githubActionsMaxStepSummaryBytes)
	require.Contains(t, full, "CVE-2024-2049")

	budget := len(full) / 2
	truncated := generateImageStepSummary(counts, findings, budget)
	assert.LessOrEqual(t, len(truncated), budget)
	assert.Contains(t, truncated, "### Kubescape Image Scan Summary")
	assert.Contains(t, truncated, "entries omitted")
	assert.Empty(t, generateImageStepSummary(counts, findings, 0))
}

func TestGitHubActionsPrinter_ImageScanNilWriterReturnsError(t *testing.T) {
	gp := NewGitHubActionsPrinter()
	require.Nil(t, gp.writer)

	var err error
	require.NotPanics(t, func() {
		err = gp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{{Image: "app:1.0"}})
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output writer is nil")
}

func TestGitHubActionsPrinter_ImageScanTruncatesExistingOutputFile(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "github-actions.txt")
	staleTail := strings.Repeat("STALE_BYTES_FROM_LONGER_PRIOR_REPORT\n", 20)
	require.NoError(t, os.WriteFile(outPath, []byte(staleTail), 0o600))

	gp := NewGitHubActionsPrinter()
	gp.stepSummaryPath = ""
	require.NoError(t, gp.SetWriter(context.Background(), outPath))
	require.NoError(t, gp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{{Image: "distroless:latest"}}))
	require.NoError(t, gp.CloseWriter())

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	got := string(raw)
	assert.Contains(t, got, "Kubescape: 0 of 0 High/Critical vulnerability(ies) annotated")
	assert.NotContains(t, got, "STALE_BYTES_FROM_LONGER_PRIOR_REPORT")
}

func TestGitHubActionsPrinter_CombinedScanPreservesExistingOutputFile(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "github-actions.txt")
	const originalContent = "EXISTING_REPORT_MUST_NOT_BE_TRUNCATED"
	require.NoError(t, os.WriteFile(outPath, []byte(originalContent), 0o600))

	gp := NewGitHubActionsPrinter()
	require.NoError(t, gp.SetWriter(context.Background(), outPath))
	t.Cleanup(func() { _ = gp.CloseWriter() })

	session := ghSessionFixture(t, "C-0057", 9.0)
	err := gp.ActionPrint(context.Background(), session, []cautils.ImageScanData{{Image: "nginx:1.27"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "github-actions requires separate posture and image scans")

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, originalContent, string(raw))
}

func TestGitHubActionsPrinter_ImageScanPreservesFixState(t *testing.T) {
	tests := []struct {
		name           string
		state          vulnerability.FixState
		versions       []string
		wantAnnotation string
		wantSummary    string
	}{
		{
			name:           "fixed with version",
			state:          vulnerability.FixStateFixed,
			versions:       []string{"3.0.1"},
			wantAnnotation: "Fixed in 3.0.1.",
			wantSummary:    "3.0.1",
		},
		{
			name:           "fixed without version",
			state:          vulnerability.FixStateFixed,
			wantAnnotation: "Fix state: fixed; version not specified.",
			wantSummary:    "fixed",
		},
		{
			name:           "wont fix",
			state:          vulnerability.FixStateWontFix,
			wantAnnotation: "Fix state: wont-fix.",
			wantSummary:    "wont-fix",
		},
		{
			name:           "not fixed",
			state:          vulnerability.FixStateNotFixed,
			wantAnnotation: "No fix is available.",
			wantSummary:    "-",
		},
		{
			name:           "fixed with whitespace-only versions",
			state:          vulnerability.FixStateFixed,
			versions:       []string{" ", ""},
			wantAnnotation: "Fix state: fixed; version not specified.",
			wantSummary:    "fixed",
		},
		{
			name:           "wont fix with whitespace-only versions",
			state:          vulnerability.FixStateWontFix,
			versions:       []string{" ", ""},
			wantAnnotation: "Fix state: wont-fix.",
			wantSummary:    "wont-fix",
		},
		{
			name:           "fixed with mixed blank and valid versions",
			state:          vulnerability.FixStateFixed,
			versions:       []string{" ", " 3.0.1 ", ""},
			wantAnnotation: "Fixed in 3.0.1.",
			wantSummary:    "3.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vuln := containerScanningMatch(
				"CVE-2026-1234",
				"High",
				"openssl",
				"a",
				tt.versions...,
			)
			vuln.Vulnerability.Fix.State = tt.state

			annotations, summary := printGitHubActionsImageScan(
				t,
				[]cautils.ImageScanData{{
					Image:   "app:1.0",
					Matches: match.NewMatches(vuln),
				}},
			)

			assert.Contains(t, annotations, tt.wantAnnotation)
			assert.Contains(t, summary, "| High | CVE-2026-1234 | openssl | 1.0.0 | "+tt.wantSummary+" | - | app:1.0 |")
		})
	}
}
