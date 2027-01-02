package diff

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
)

const (
	githubActionsMaxAnnotations       = 10
	githubActionsMaxStepSummaryBytes  = 1024*1024 - 4*1024
	githubActionsSummaryTruncatedNote = "\n\n_Summary truncated to stay within the 1 MiB GitHub Actions step summary limit._\n"
	githubActionsStepSummaryEnvVar    = "GITHUB_STEP_SUMMARY"
)

// PrintGitHubActions emits GitHub Actions ::error workflow annotations for
// new and incomparable posture regressions at or above threshold (capped at
// the 10-annotation per-step runner limit) and appends a Markdown regression
// summary to GITHUB_STEP_SUMMARY when configured.
func PrintGitHubActions(w io.Writer, cs *ChangeSet, threshold string) error {
	findings := Regressions(cs, threshold).all()
	lines := newHeadLines(cs)
	ew := errWriter{w: w}

	limit := len(findings)
	if limit > githubActionsMaxAnnotations {
		limit = githubActionsMaxAnnotations
	}

	for _, f := range findings[:limit] {
		title := fmt.Sprintf("Kubescape %s regression: %s", f.Kind, f.Change.ControlID)
		if f.Change.Severity != "" {
			title = fmt.Sprintf("Kubescape %s regression: %s (%s)", f.Kind, f.Change.ControlID, f.Change.Severity)
		}
		// ControlChange.Path is an evidence location inside the resource (a
		// field path or a fix command), not a repository file, so it belongs
		// in the message. Emit file= when SourcePath carries a repository
		// manifest path.
		if sourcePath, ok := normalizeRepoRelativePath(f.Change.SourcePath); ok {
			if line := lines.line(f.Change); line > 0 {
				ew.printf("::error file=%s,line=%d,title=%s::%s\n",
					printer.EscapeWorkflowProperty(sourcePath),
					line,
					printer.EscapeWorkflowProperty(title),
					printer.EscapeWorkflowData(buildPostureAnnotationMessage(f)),
				)
				continue
			}
			ew.printf("::error file=%s,title=%s::%s\n",
				printer.EscapeWorkflowProperty(sourcePath),
				printer.EscapeWorkflowProperty(title),
				printer.EscapeWorkflowData(buildPostureAnnotationMessage(f)),
			)
			continue
		}
		ew.printf("::error title=%s::%s\n",
			printer.EscapeWorkflowProperty(title),
			printer.EscapeWorkflowData(buildPostureAnnotationMessage(f)),
		)
	}

	if len(findings) > githubActionsMaxAnnotations {
		ew.printf("::warning title=Kubescape Diff::Showing %d of %d regressions; see the step summary or rerun with --format markdown for the full list.\n",
			githubActionsMaxAnnotations, len(findings))
	}

	if ew.err != nil {
		return ew.err
	}

	return appendStepSummary(func() (string, error) {
		var buf bytes.Buffer
		if err := PrintMarkdown(&buf, cs, threshold); err != nil {
			return "", err
		}
		return buf.String(), nil
	})
}

// PrintVulnerabilityGitHubActions emits GitHub Actions ::error workflow
// annotations for new vulnerabilities at or above threshold (capped at the
// 10-annotation per-step runner limit) and appends a Markdown summary to
// GITHUB_STEP_SUMMARY when configured.
func PrintVulnerabilityGitHubActions(w io.Writer, cs *VulnerabilityChangeSet, threshold string) error {
	var findings []VulnerabilityChange
	if cs != nil {
		raw := newVulnerabilitiesAtOrAbove(cs, threshold)
		findings = make([]VulnerabilityChange, len(raw))
		copy(findings, raw)
		sortVulnerabilityChanges(findings)
	}

	ew := errWriter{w: w}

	limit := len(findings)
	if limit > githubActionsMaxAnnotations {
		limit = githubActionsMaxAnnotations
	}

	for _, c := range findings[:limit] {
		title := fmt.Sprintf("Kubescape new vulnerability: %s (%s)", defaultIfEmpty(c.ID, "unknown"), defaultIfEmpty(c.Severity, "Unknown"))
		fix := "none"
		if len(c.FixedIn) > 0 {
			fix = strings.Join(c.FixedIn, ", ")
		}
		msg := fmt.Sprintf("package=%s version=%s fix=%s",
			defaultIfEmpty(c.Package, "unknown"),
			defaultIfEmpty(c.Version, "unknown"),
			fix,
		)
		ew.printf("::error title=%s::%s\n",
			printer.EscapeWorkflowProperty(title),
			printer.EscapeWorkflowData(msg),
		)
	}

	if len(findings) > githubActionsMaxAnnotations {
		ew.printf("::warning title=Kubescape Diff::Showing %d of %d new vulnerabilities; see the step summary or rerun with --format markdown for the full list.\n",
			githubActionsMaxAnnotations, len(findings))
	}

	if ew.err != nil {
		return ew.err
	}

	return appendStepSummary(func() (string, error) {
		if cs == nil {
			return "", nil
		}
		var buf bytes.Buffer
		if err := PrintVulnerabilityMarkdown(&buf, cs, threshold); err != nil {
			return "", err
		}
		return buf.String(), nil
	})
}

func defaultIfEmpty(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}

func buildPostureAnnotationMessage(f ciFinding) string {
	parts := []string{
		fmt.Sprintf("resource=%s", defaultIfEmpty(f.Change.ResourceID, "unknown")),
		fmt.Sprintf("control=%s", defaultIfEmpty(f.Change.ControlID, "unknown")),
		fmt.Sprintf("severity=%s", defaultIfEmpty(f.Change.Severity, "Unknown")),
		fmt.Sprintf("base=%s", defaultIfEmpty(f.Change.BaseStatus, "none")),
		fmt.Sprintf("head=%s", defaultIfEmpty(f.Change.HeadStatus, "none")),
	}
	if f.Change.ControlName != "" {
		parts = append(parts, fmt.Sprintf("name=%s", f.Change.ControlName))
	}
	if f.Change.RuleName != "" {
		parts = append(parts, fmt.Sprintf("rule=%s", f.Change.RuleName))
	}
	if f.Change.EvidenceType != "" && f.Change.EvidenceType != evidenceTypeControl {
		parts = append(parts, fmt.Sprintf("evidence=%s", f.Change.EvidenceType))
	}
	if f.Change.Path != "" {
		if f.Change.EvidenceType == evidenceTypeFixCommand {
			parts = append(parts, fmt.Sprintf("command=%s", f.Change.Path))
		} else {
			parts = append(parts, fmt.Sprintf("path=%s", f.Change.Path))
		}
	}
	if f.Change.EvidenceResourceID != "" && f.Change.EvidenceResourceID != f.Change.ResourceID {
		parts = append(parts, fmt.Sprintf("evidenceResource=%s", f.Change.EvidenceResourceID))
	}
	if f.Change.Reason != "" {
		parts = append(parts, fmt.Sprintf("reason=%s", f.Change.Reason))
	}
	return strings.Join(parts, "; ")
}

func appendStepSummary(render func() (string, error)) error {
	summaryPath := strings.TrimSpace(os.Getenv(githubActionsStepSummaryEnvVar))
	if summaryPath == "" {
		return nil
	}
	if err := cautils.RejectSymlinkInPath(summaryPath); err != nil {
		return fmt.Errorf("refusing to write step summary to %q: %w", summaryPath, err)
	}
	var existingSize int64
	if info, err := os.Stat(summaryPath); err == nil { // #nosec G304,G703 -- GITHUB_STEP_SUMMARY is runner-provided
		existingSize = info.Size()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stating %s: %w", githubActionsStepSummaryEnvVar, err)
	}
	remaining := int64(githubActionsMaxStepSummaryBytes) - existingSize
	if remaining <= 0 {
		return nil
	}

	content, err := render()
	if err != nil {
		return err
	}
	if content == "" {
		return nil
	}
	if int64(len(content)) > remaining {
		noteLen := len(githubActionsSummaryTruncatedNote)
		if remaining <= int64(noteLen) {
			return nil
		}
		maxLen := int(remaining) - noteLen
		for maxLen > 0 && !utf8.RuneStart(content[maxLen]) {
			maxLen--
		}
		content = content[:maxLen] + githubActionsSummaryTruncatedNote
	}

	f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304,G703 -- GITHUB_STEP_SUMMARY is runner-provided
	if err != nil {
		return fmt.Errorf("opening %s: %w", githubActionsStepSummaryEnvVar, err)
	}
	_, writeErr := io.WriteString(f, content)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("writing %s: %w", githubActionsStepSummaryEnvVar, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("closing %s: %w", githubActionsStepSummaryEnvVar, closeErr)
	}
	return nil
}
