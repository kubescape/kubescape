package predict

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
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

type violationGroupKey struct {
	targetLevel    string
	check          string
	identity       string
	container      string
	containerType  string
	filePath       string
	violationLevel string
	subject        string
}

type violationGroup struct {
	identity  string
	check     string
	container string
	filePath  string
	level     pss.Level
	// details maps each distinct violation description to its smallest
	// manifest line; identical copies collapse to one entry.
	details map[string]int
}

// buildGitLabCodeQualityIssues emits one issue per distinct violation detail
// for each value-independent identity across all workload results.
//
// The value-independent identity (source element, workload, check, container,
// file path, and violation level) produces a stable anchor fingerprint shared
// by all details in the group. Changing a single offending value (for example
// hostPort 80 -> 8080) keeps that anchor fingerprint, so GitLab does not treat
// a still-open violation as resolved and reopened.
//
// When several distinct offending values share one ambiguous identity (for
// example two Pod/app documents with the same named port http and hostPorts 80
// and 443), the sorted details are assigned deterministic fingerprints: the
// first (anchor) detail keeps the value-independent fingerprint, and every
// other distinct detail gets a fingerprint derived from both the identity and
// that detail. This keeps a single finding's fingerprint stable when its value
// changes and makes an added distinct detail visible as a new finding.
//
// Because every detail in an ambiguous group has the same value-independent
// identity, the anchor is necessarily chosen from the current detail set:
// removing the anchor detail transfers the anchor fingerprint to the surviving
// detail, and adding an earlier-sorting detail moves the anchor to that new
// detail. Removing a non-anchor detail or replacing it keeps the anchor's
// identity intact. No deterministic, stateless fingerprint can avoid that
// transfer while also excluding line numbers, @hostPort, occurrence indices and
// detail counts and keeping single-value edits stable; the trade-off is
// documented and verified by
// TestPSSCodeQualityFingerprint_AnchorTransferOnAmbiguousSiblingChanges.
//
// Manifest line numbers are deliberately excluded from fingerprints so that
// inserting, removing, or reordering documents does not rotate surviving
// findings; they are used only for location.lines.begin.
func buildGitLabCodeQualityIssues(result pss.NamespaceResult) ([]pssCodeQualityIssue, error) {
	targetLevel := result.TargetLevel.String()
	order := make([]violationGroupKey, 0)
	groups := make(map[violationGroupKey]*violationGroup)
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
			k := violationGroupKey{
				targetLevel:    targetLevel,
				check:          v.Check,
				identity:       identity,
				container:      v.Container,
				containerType:  v.ContainerType,
				filePath:       filePath,
				violationLevel: v.Level.String(),
				subject:        v.Subject,
			}
			g, ok := groups[k]
			if !ok {
				g = &violationGroup{
					identity:  identity,
					check:     v.Check,
					container: v.Container,
					filePath:  filePath,
					level:     v.Level,
					details:   make(map[string]int),
				}
				groups[k] = g
				order = append(order, k)
			}
			if prev, seen := g.details[v.Description]; !seen || line < prev {
				g.details[v.Description] = line
			}
		}
	}

	issues := make([]pssCodeQualityIssue, 0)
	for _, k := range order {
		g := groups[k]
		details := make([]string, 0, len(g.details))
		for d := range g.details {
			details = append(details, d)
		}
		sort.Strings(details)
		anchor := pssCodeQualityFingerprint(k.targetLevel, k.check, k.identity, k.container, k.containerType, k.filePath, k.violationLevel, k.subject)
		for i, detail := range details {
			fingerprint := anchor
			if i > 0 {
				fingerprint = pssCodeQualityDetailFingerprint(anchor, detail)
			}
			issues = append(issues, pssCodeQualityIssue{
				Type:        gitLabCodeQualityType,
				CheckName:   fmt.Sprintf("%s%s/%s", pss.GitLabReportCheckPrefix, k.targetLevel, g.check),
				Description: buildCodeQualityDescription(k.targetLevel, g.identity, g.check, g.container, []string{detail}),
				Content:     pssCodeQualityContent{Body: buildCodeQualityBody(k.targetLevel, g.identity, g.check, g.container, g.level, []string{detail})},
				Categories:  []string{gitLabCodeQualityCategory},
				Severity:    pssCodeQualitySeverity(g.level),
				Fingerprint: fingerprint,
				EngineName:  gitLabCodeQualityEngine,
				Location: pssCodeQualityLocation{
					Path:  g.filePath,
					Lines: pssCodeQualityLines{Begin: g.details[detail]},
				},
			})
		}
	}

	return issues, nil
}

func buildCodeQualityDescription(targetLevel, identity, check, container string, details []string) string {
	detail := strings.Join(details, "; ")
	if container != "" {
		return fmt.Sprintf("PSS %s (%s): %s (container %s) - %s", targetLevel, check, identity, container, detail)
	}
	return fmt.Sprintf("PSS %s (%s): %s - %s", targetLevel, check, identity, detail)
}

func buildCodeQualityBody(targetLevel, identity, check, container string, level pss.Level, details []string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "**Workload:** `%s`\n\n", identity)
	fmt.Fprintf(&sb, "**Target Level:** %s\n\n", targetLevel)
	fmt.Fprintf(&sb, "**Violation Level:** %s\n\n", level.String())
	if container != "" {
		fmt.Fprintf(&sb, "**Container:** `%s`\n\n", container)
	}
	fmt.Fprintf(&sb, "**Check:** %s\n\n", check)
	if len(details) == 1 {
		fmt.Fprintf(&sb, "**Details:** %s", details[0])
		return sb.String()
	}
	fmt.Fprintf(&sb, "**Details:**\n")
	for _, d := range details {
		fmt.Fprintf(&sb, "- %s\n", d)
	}
	return strings.TrimRight(sb.String(), "\n")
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

func pssCodeQualityFingerprint(targetLevel, check, identity, container, containerType, filePath, violationLevel, subject string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		targetLevel, check, identity, container, containerType, filePath, violationLevel, subject)))
	return hex.EncodeToString(sum[:])
}

// pssCodeQualityDetailFingerprint distinguishes a non-anchor distinct detail
// sharing an ambiguous identity without changing the anchor's fingerprint.
func pssCodeQualityDetailFingerprint(anchor, detail string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("detail\x00%s\x00%s", anchor, detail)))
	return hex.EncodeToString(sum[:])
}
