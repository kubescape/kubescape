package predict

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
)

const (
	githubActionsMaxAnnotations       = 10
	githubActionsMaxStepSummaryBytes  = 1024*1024 - 4*1024
	githubActionsSummaryTruncatedNote = "\n\n_Summary truncated to stay within the 1 MiB GitHub Actions step summary limit._\n"
	githubActionsStepSummaryEnvVar    = "GITHUB_STEP_SUMMARY"
)

type pssAnnotation struct {
	workload  pss.WorkloadResult
	violation pss.Violation
}

// writeGitHubActions emits GitHub Actions ::error workflow annotations for
// PSS violations (capped at the 10-annotation per-step runner limit) and
// appends a Markdown summary to GITHUB_STEP_SUMMARY when configured.
func writeGitHubActions(w io.Writer, result pss.NamespaceResult) error {
	var annotations []pssAnnotation
	for _, r := range result.FailingResults() {
		for _, v := range r.Violations {
			annotations = append(annotations, pssAnnotation{workload: r, violation: v})
		}
	}

	ew := &errorWriter{w: w}
	limit := len(annotations)
	if limit > githubActionsMaxAnnotations {
		limit = githubActionsMaxAnnotations
	}

	for _, item := range annotations[:limit] {
		title := fmt.Sprintf("PSS %s: %s", result.TargetLevel.String(), item.violation.Check)
		props := buildGitHubActionsProps(item.workload.Source, title)
		msg := buildGitHubActionsMessage(result, item.workload, item.violation)
		ew.printf("::error %s::%s\n", props, escapeWorkflowData(msg))
	}

	if len(annotations) > githubActionsMaxAnnotations {
		ew.printf("::warning title=Kubescape PSS::Showing %d of %d PSS violations; rerun with --format table for the full list.\n",
			githubActionsMaxAnnotations, len(annotations))
	}
	if result.UnevaluatedWorkloads > 0 {
		ew.printf("::warning title=Kubescape PSS::Evaluation incomplete: %d workload(s) could not be evaluated.\n",
			result.UnevaluatedWorkloads)
	}
	if ew.err != nil {
		return ew.err
	}

	return appendPredictStepSummary(result)
}

func buildGitHubActionsProps(src *pss.Source, title string) string {
	var parts []string
	if src != nil && src.File != "" {
		file := filepath.ToSlash(repoRelativePath(src.File))
		if file == "" {
			file = src.File
		}
		if stripWorkflowControls(file) == file {
			parts = append(parts, "file="+escapeWorkflowProperty(file))
			if src.Line > 0 {
				parts = append(parts, fmt.Sprintf("line=%d", src.Line))
			}
			if src.Column > 0 {
				parts = append(parts, fmt.Sprintf("col=%d", src.Column))
			}
		}
	}
	parts = append(parts, "title="+escapeWorkflowProperty(title))
	return strings.Join(parts, ",")
}

func buildGitHubActionsMessage(result pss.NamespaceResult, r pss.WorkloadResult, v pss.Violation) string {
	identity := resultWorkloadIdentity(result, r)
	if v.Container != "" {
		return fmt.Sprintf("%s (container %s): %s", identity, v.Container, v.Description)
	}
	return fmt.Sprintf("%s: %s", identity, v.Description)
}

// stripWorkflowControls removes non-printable ASCII control characters (except tab, CR, and LF)
// and DEL to prevent workflow command truncation or terminal escape injection (CWE-150).
func stripWorkflowControls(s string) string {
	hasControl := false
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			hasControl = true
			break
		}
	}
	if !hasControl {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func escapeWorkflowData(s string) string {
	s = stripWorkflowControls(s)
	return strings.NewReplacer(
		"%", "%25",
		"\r", "%0D",
		"\n", "%0A",
	).Replace(s)
}

func escapeWorkflowProperty(s string) string {
	s = escapeWorkflowData(s)
	return strings.NewReplacer(
		":", "%3A",
		",", "%2C",
	).Replace(s)
}

func appendPredictStepSummary(result pss.NamespaceResult) error {
	summaryPath := strings.TrimSpace(os.Getenv(githubActionsStepSummaryEnvVar))
	if summaryPath == "" {
		return nil
	}
	var existingSize int64
	if info, err := os.Lstat(summaryPath); err == nil { // #nosec G304,G703 -- GITHUB_STEP_SUMMARY is runner-provided
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write step summary to symlink %q", summaryPath)
		}
		existingSize = info.Size()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stating %s: %w", githubActionsStepSummaryEnvVar, err)
	}

	remaining := int64(githubActionsMaxStepSummaryBytes) - existingSize
	if remaining <= 0 {
		return nil
	}

	summary := buildPredictStepSummary(result)
	if int64(len(summary)) > remaining {
		noteLen := len(githubActionsSummaryTruncatedNote)
		if remaining <= int64(noteLen) {
			return nil
		}
		cut := int(remaining) - noteLen
		for cut > 0 && !utf8.RuneStart(summary[cut]) {
			cut--
		}
		summary = summary[:cut] + githubActionsSummaryTruncatedNote
	}

	f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, outputFilePerm) // #nosec G304,G703 -- GITHUB_STEP_SUMMARY is runner-provided
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(f, summary)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func buildPredictStepSummary(result pss.NamespaceResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "## Kubescape PSS Prediction (%s)\n\n", result.TargetLevel.String())
	fmt.Fprintf(&sb, "- **Namespace:** %s\n", resultScope(result))
	fmt.Fprintf(&sb, "- **Passing:** %d / %d\n", result.PassingWorkloads, result.TotalWorkloads)
	fmt.Fprintf(&sb, "- **Failing:** %d\n", result.FailingWorkloads)
	if result.UnevaluatedWorkloads > 0 {
		fmt.Fprintf(&sb, "- **Unevaluated:** %d\n", result.UnevaluatedWorkloads)
	}
	sb.WriteString("\n")
	if showNamespaceBreakdown(result) {
		writeMarkdownNamespaceTable(&errorWriter{w: &sb}, result)
		sb.WriteString("\n")
	}
	return sb.String()
}
