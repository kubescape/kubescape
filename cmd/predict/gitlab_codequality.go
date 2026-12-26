package predict

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pss"
)

const (
	gitLabCodeQualityEngine   = pss.GitLabReportEngine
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
	return buildGitLabCodeQualityIssuesWithGetwd(result, os.Getwd)
}

func buildGitLabCodeQualityIssuesWithGetwd(result pss.NamespaceResult, getwd func() (string, error)) ([]pssCodeQualityIssue, error) {
	issues := make([]pssCodeQualityIssue, 0)
	targetLevel := result.TargetLevel.String()
	var reportRoot string

	for _, r := range result.FailingResults() {
		identity := resultWorkloadIdentity(result, r)
		if r.Source == nil || strings.TrimSpace(r.Source.File) == "" {
			return nil, fmt.Errorf("gitlab-codequality format requires local manifest files inside a repository: %s has no source file (stdin and cluster scans are not supported)", identity)
		}
		if reportRoot == "" {
			reportRoot = gitLabReportRootWithGetwd(r.Source.File, getwd)
		}
		abs := resolveRealPathWithGetwd(r.Source.File, getwd)
		rel, err := filepath.Rel(reportRoot, abs)
		if err != nil || rel == "" || rel == "." || filepath.IsAbs(rel) || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("gitlab-codequality format requires repository-relative file paths under a single root (%s): %q resolves outside the repository or working directory", reportRoot, r.Source.File)
		}
		filePath := filepath.ToSlash(rel)

		line := 1
		if r.Source.Line > 0 {
			line = r.Source.Line
		}

		for _, v := range r.Violations {
			issues = append(issues, pssCodeQualityIssue{
				Type:        gitLabCodeQualityType,
				CheckName:   fmt.Sprintf("%s%s/%s", pss.GitLabReportCheckPrefix, targetLevel, v.Check),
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

func gitLabReportRoot(firstSourceFile string) string {
	return gitLabReportRootWithGetwd(firstSourceFile, os.Getwd)
}

func gitLabReportRootWithGetwd(firstSourceFile string, getwd func() (string, error)) string {
	var wd string
	if resolvedWD, err := getwd(); err == nil {
		wd = resolveRealPath(resolvedWD)
		if root, err := cautils.GetGitRootDir(wd); err == nil {
			return resolveRealPath(root)
		}
	}
	abs := resolveRealPathWithGetwd(firstSourceFile, getwd)
	if filepath.IsAbs(abs) {
		if root, err := cautils.GetGitRootDir(filepath.Dir(abs)); err == nil {
			return resolveRealPath(root)
		}
	}
	if wd != "" {
		return wd
	}
	if !filepath.IsAbs(abs) {
		return "."
	}
	return filepath.Dir(abs)
}

func resolveRealPath(p string) string {
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	cur := abs
	var suffix []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		suffix = append(suffix, filepath.Base(cur))
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return resolved
		}
		cur = parent
	}
}

func resolveRealPathWithGetwd(p string, getwd func() (string, error)) string {
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) {
		if _, err := getwd(); err != nil {
			return cleaned
		}
	}
	return resolveRealPath(cleaned)
}

func pssCodeQualityFingerprint(targetLevel, check, identity, container, filePath, description string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		targetLevel, check, identity, container, filePath, description)))
	return hex.EncodeToString(sum[:])
}
