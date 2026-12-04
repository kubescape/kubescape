package predict

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
)

const (
	gitLabCodeQualityEngine   = "kubescape"
	gitLabCodeQualityCategory = "Security"
	gitLabCodeQualityType     = "issue"
)

type pssCodeQualityIssue struct {
	Type        string                 `json:"type"`
	CheckName   string                 `json:"check_name"`
	Description string                 `json:"description"`
	Content     pssCodeQualityContent  `json:"content"`
	Categories  []string               `json:"categories"`
	Severity    string                 `json:"severity"`
	Fingerprint string                 `json:"fingerprint"`
	EngineName  string                 `json:"engine_name"`
	Location    pssCodeQualityLocation `json:"location"`
}

type pssCodeQualityContent struct {
	Body string `json:"body"`
}

type pssCodeQualityLocation struct {
	Path  string              `json:"path"`
	Lines pssCodeQualityLines `json:"lines"`
}

type pssCodeQualityLines struct {
	Begin int `json:"begin"`
}

// writeGitLabCodeQuality writes failing PSS violations as a GitLab Code Quality
// JSON array suitable for Merge Request Code Quality widgets.
func writeGitLabCodeQuality(w io.Writer, result pss.NamespaceResult) error {
	issues, err := buildGitLabCodeQualityIssues(result)
	if err != nil {
		return err
	}
	return encodeGitLabCodeQualityIssues(w, issues)
}

func encodeGitLabCodeQualityIssues(w io.Writer, issues []pssCodeQualityIssue) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(issues)
}

func buildGitLabCodeQualityIssues(result pss.NamespaceResult) ([]pssCodeQualityIssue, error) {
	issues := make([]pssCodeQualityIssue, 0)
	targetLevel := result.TargetLevel.String()

	for _, r := range result.FailingResults() {
		identity := resultWorkloadIdentity(result, r)
		if r.Source == nil || strings.TrimSpace(r.Source.File) == "" {
			return nil, fmt.Errorf("gitlab-codequality format requires local manifest files inside a repository: %s has no source file (stdin and cluster scans are not supported)", identity)
		}
		rel := repoRelativePath(r.Source.File)
		if rel == "" || filepath.IsAbs(rel) || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("gitlab-codequality format requires repository-relative file paths: %q resolves outside the repository or working directory", r.Source.File)
		}
		filePath := filepath.ToSlash(rel)

		line := 1
		if r.Source.Line > 0 {
			line = r.Source.Line
		}

		for _, v := range r.Violations {
			issues = append(issues, pssCodeQualityIssue{
				Type:        gitLabCodeQualityType,
				CheckName:   fmt.Sprintf("pss/%s/%s", targetLevel, v.Check),
				Description: buildCodeQualityDescription(targetLevel, identity, v),
				Content:     pssCodeQualityContent{Body: buildCodeQualityBody(targetLevel, identity, v)},
				Categories:  []string{gitLabCodeQualityCategory},
				Severity:    pssCodeQualitySeverity(v.Level),
				Fingerprint: pssCodeQualityFingerprint(targetLevel, v.Check, identity, v.Container, filePath, v.Description),
				EngineName:  gitLabCodeQualityEngine,
				Location: pssCodeQualityLocation{
					Path:  filePath,
					Lines: pssCodeQualityLines{Begin: line},
				},
			})
		}
	}

	return issues, nil
}

func buildCodeQualityDescription(targetLevel, identity string, v pss.Violation) string {
	if v.Container != "" {
		return fmt.Sprintf("PSS %s (%s): %s (container %s) - %s", targetLevel, v.Check, identity, v.Container, v.Description)
	}
	return fmt.Sprintf("PSS %s (%s): %s - %s", targetLevel, v.Check, identity, v.Description)
}

func buildCodeQualityBody(targetLevel, identity string, v pss.Violation) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "**Workload:** `%s`\n\n", identity)
	fmt.Fprintf(&sb, "**Target Level:** %s\n\n", targetLevel)
	fmt.Fprintf(&sb, "**Violation Level:** %s\n\n", v.Level.String())
	if v.Container != "" {
		fmt.Fprintf(&sb, "**Container:** `%s`\n\n", v.Container)
	}
	fmt.Fprintf(&sb, "**Check:** %s\n\n", v.Check)
	fmt.Fprintf(&sb, "**Details:** %s", v.Description)
	return sb.String()
}

func pssCodeQualitySeverity(level pss.Level) string {
	switch level {
	case pss.Baseline:
		return "major"
	case pss.Restricted:
		return "minor"
	default:
		return "info"
	}
}

func pssCodeQualityFingerprint(targetLevel, check, identity, container, filePath, description string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		targetLevel, check, identity, container, filePath, description)))
	return hex.EncodeToString(sum[:])
}
