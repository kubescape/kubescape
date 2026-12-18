package predict

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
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

type violationKey struct {
	targetLevel string
	check       string
	identity    string
	container   string
	filePath    string
	level       pss.Level
	shape       string
}

// buildGitLabCodeQualityIssues emits one issue per violation. The fingerprint
// stays stable when a violation's value changes (for example hostPort 80 -> 8080)
// by normalizing numeric values in the description and distinguishing repeated
// same-shaped violations by occurrence order. Different violations keep distinct
// fingerprints so GitLab can report additions and removals.
func buildGitLabCodeQualityIssues(result pss.NamespaceResult) ([]pssCodeQualityIssue, error) {
	issues := make([]pssCodeQualityIssue, 0)
	targetLevel := result.TargetLevel.String()
	seen := make(map[violationKey]int)
	var reportRoot string

	for _, r := range result.FailingResults() {
		identity := resultWorkloadIdentity(result, r)
		if r.Source == nil || strings.TrimSpace(r.Source.File) == "" {
			return nil, fmt.Errorf("gitlab-codequality format requires local manifest files inside a repository: %s has no source file (stdin and cluster scans are not supported)", identity)
		}
		if reportRoot == "" {
			reportRoot = gitLabReportRoot(r.Source.File)
		}
		abs := resolveRealPath(r.Source.File)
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
			shape := normalizeDescriptionShape(v.Description)
			k := violationKey{
				targetLevel: targetLevel,
				check:       v.Check,
				identity:    identity,
				container:   v.Container,
				filePath:    filePath,
				level:       v.Level,
				shape:       shape,
			}
			occurrence := seen[k]
			seen[k] = occurrence + 1

			issues = append(issues, pssCodeQualityIssue{
				Type:        gitLabCodeQualityType,
				CheckName:   fmt.Sprintf("pss/%s/%s", targetLevel, v.Check),
				Description: buildCodeQualityDescription(targetLevel, identity, v),
				Content:     pssCodeQualityContent{Body: buildCodeQualityBody(targetLevel, identity, v)},
				Categories:  []string{gitLabCodeQualityCategory},
				Severity:    pssCodeQualitySeverity(v.Level),
				Fingerprint: pssCodeQualityFingerprint(targetLevel, v.Check, identity, v.Container, filePath, v.Level.String(), shape, strconv.Itoa(occurrence)),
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
	wd, err := os.Getwd()
	if err == nil {
		wd = resolveRealPath(wd)
		if root, err := cautils.GetGitRootDir(wd); err == nil {
			return resolveRealPath(root)
		}
	}
	abs := resolveRealPath(firstSourceFile)
	if root, err := cautils.GetGitRootDir(filepath.Dir(abs)); err == nil {
		return resolveRealPath(root)
	}
	return wd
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

func normalizeDescriptionShape(description string) string {
	var b strings.Builder
	b.Grow(len(description))
	inDigits := false
	for _, r := range description {
		if r >= '0' && r <= '9' {
			if !inDigits {
				b.WriteByte('#')
				inDigits = true
			}
			continue
		}
		inDigits = false
		b.WriteRune(r)
	}
	return b.String()
}

func pssCodeQualityFingerprint(targetLevel, check, identity, container, filePath, violationLevel, shape, occurrence string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		targetLevel, check, identity, container, filePath, violationLevel, shape, occurrence)))
	return hex.EncodeToString(sum[:])
}
