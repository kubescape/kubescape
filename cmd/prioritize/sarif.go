package prioritize

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/owenrumney/go-sarif/v2/sarif"
)

const (
	sarifToolName    = "kubescape"
	sarifToolInfoURI = "https://kubescape.io"
	// sarifCategory keeps the ranking apart from scan results in GitHub
	// Code Scanning, which replaces the alerts of one category per upload.
	sarifCategory = "kubescape-prioritize/"
	// sarifFingerprintKey names the fingerprint that identifies a finding of
	// a workload across runs.
	sarifFingerprintKey = "kubescapePrioritizeFinding/v1"
)

// writeSARIF writes the ranking as a SARIF 2.1.0 report: one result per
// listed finding of each listed workload, in rank order, so --limit and
// --top-findings decide what the report holds.
func (r ranking) writeSARIF(out io.Writer) error {
	report, err := sarif.New(sarif.Version210)
	if err != nil {
		return err
	}
	run := sarif.NewRunWithInformationURI(sarifToolName, sarifToolInfoURI)
	category := sarifCategory
	run.WithAutomationDetails(&sarif.RunAutomationDetails{ID: &category})

	rules := map[string]*sarif.ReportingDescriptor{}
	for _, item := range r.Items {
		for _, f := range item.TopFindings {
			ruleFor(run, rules, f)
			run.AddResult(sarifResult(item, f))
		}
	}

	// The notes the table prints go to the run's invocation, so a reader of
	// the report knows when it is partial.
	invocation := sarif.NewInvocation().WithExecutionSuccess(true)
	for _, msg := range r.notices() {
		invocation.ToolExecutionNotifications = append(invocation.ToolExecutionNotifications, sarif.NewNotification().WithLevel("warning").WithMessage(sarif.NewTextMessage(msg)))
	}
	run.AddInvocations(invocation)
	run.Properties = sarif.Properties{"total": r.Total, "returned": r.Returned, "truncated": r.Truncated}
	report.AddRun(run)
	return report.PrettyWrite(out)
}

// notices are the warnings of the answer and, when the ranking was cut by
// --limit, how many workloads it left out.
func (r ranking) notices() []string {
	var out []string
	for _, w := range r.Warnings {
		out = append(out, strings.TrimSpace(w))
	}
	listed := 0
	for _, item := range r.Items {
		listed += len(item.TopFindings)
	}
	if listed == 0 && len(r.Items) > 0 {
		// A result is a finding, so a ranking without listed findings
		// would read as a clean report.
		out = append(out, fmt.Sprintf("%d workload(s) are ranked, but no finding is listed (--top-findings 0), so the report has no results", len(r.Items)))
	}
	if r.Truncated {
		out = append(out, fmt.Sprintf("showing %d of %d workloads; narrow the question with --namespace, --min-severity, --exposure, --loaded-only or --fixable-only, or raise --limit", r.Returned, r.Total))
	}
	return out
}

// ruleFor adds the rule of a finding's vulnerability or control once. A rule
// is the ID alone, so one CVE in two packages is one rule; its severity is
// the highest of its findings.
func ruleFor(run *sarif.Run, rules map[string]*sarif.ReportingDescriptor, f rankFinding) {
	rule, ok := rules[f.ID]
	if !ok {
		rule = run.AddRule(f.ID).WithShortDescription(sarif.NewMultiformatMessageString(f.ID))
		rule.WithProperties(sarif.Properties{"security-severity": securitySeverity(""), "tags": []string{"security"}})
		rules[f.ID] = rule
	}
	if current, _ := rule.Properties["security-severity"].(string); securitySeverity(f.Severity) > current {
		rule.Properties["security-severity"] = securitySeverity(f.Severity)
	}
}

// securitySeverity and sarifLevel follow grype's SARIF output for a
// severity, so image scans and the ranking read the same in GitHub Code
// Scanning. The values compare as strings because they have one digit
// before the point.
func securitySeverity(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "9.0"
	case "high":
		return "7.0"
	case "medium":
		return "4.0"
	case "low":
		return "1.0"
	}
	return "0.0"
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "note"
}

func sarifResult(item rankItem, f rankFinding) *sarif.Result {
	w := item.Workload
	workload := fmt.Sprintf("%s/%s/%s", w.Namespace, w.Kind, w.Name)
	result := sarif.NewRuleResult(f.ID).
		WithLevel(sarifLevel(f.Severity)).
		WithMessage(sarif.NewTextMessage(findingMessage(workload, item, f)))
	result.AddLocation(sarif.NewLocationWithPhysicalLocation(
		sarif.NewPhysicalLocation().WithArtifactLocation(sarif.NewSimpleArtifactLocation(workloadURI(w.Namespace, w.Kind, w.Name)))).
		WithLogicalLocations([]*sarif.LogicalLocation{sarif.NewLogicalLocation().WithFullyQualifiedName(workload).WithKind("resource")}))
	result.PartialFingerprints = map[string]any{sarifFingerprintKey: findingFingerprint(item, f)}
	props := sarif.Properties{
		"score":         f.Score,
		"workload_rank": item.Rank,
		"workload":      workload,
		"exposure":      item.Exposure.Value,
		"blast_radius":  item.BlastRadius.Value,
		"severity":      f.Severity,
	}
	if f.Kind != "control" {
		props["loaded"] = f.Loaded
		props["fixable"] = f.Fixable
		for k, v := range map[string]string{"container": f.Container, "package": f.Package, "version": f.Version, "package_type": f.PackageType, "purl": f.PURL, "fixed_in": f.FixedIn, "loaded_reason": f.LoadedReason} {
			if v != "" {
				props[k] = v
			}
		}
	}
	result.Properties = props
	return result
}

// findingMessage says what the finding is, where, and why it ranks where it
// does, in the order the table shows.
func findingMessage(workload string, item rankItem, f rankFinding) string {
	var b strings.Builder
	if f.Kind == "control" {
		fmt.Fprintf(&b, "Control %s fails on %s", f.ID, workload)
	} else {
		fmt.Fprintf(&b, "%s in %s %s", f.ID, f.Package, f.Version)
		if f.Container != "" {
			fmt.Fprintf(&b, " (container %s)", f.Container)
		}
		fmt.Fprintf(&b, " of %s", workload)
	}
	fmt.Fprintf(&b, ": score %d, workload rank %d. Severity %s", f.Score, item.Rank, f.Severity)
	if f.Kind != "control" {
		fmt.Fprintf(&b, ", loaded %s", f.Loaded)
	}
	fmt.Fprintf(&b, ", exposure %s, blast radius %s", item.Exposure.Value, item.BlastRadius.Value)
	if f.Kind != "control" {
		if f.Fixable && f.FixedIn != "" {
			fmt.Fprintf(&b, ", fixed in %s", f.FixedIn)
		} else if !f.Fixable {
			b.WriteString(", no fix yet")
		}
	}
	b.WriteString(".")
	return b.String()
}

// workloadURI is the location of a workload that comes from the cluster, not
// a file: GitHub Code Scanning drops a result without one. It is the one the
// SARIF output of a cluster scan uses (cluster/<namespace>/<kind>/<name>.yaml),
// so a workload has one location in both.
func workloadURI(namespace, kind, name string) string {
	if namespace == "" {
		namespace = "_cluster"
	}
	kind = strings.ToLower(kind)
	if kind == "" {
		kind = "resource"
	}
	if name == "" {
		name = "unnamed"
	}
	return fmt.Sprintf("cluster/%s/%s/%s.yaml", url.PathEscape(namespace), url.PathEscape(kind), url.PathEscape(name))
}

// findingFingerprint identifies a finding of a workload whatever its score or
// rank, so GitHub Code Scanning keeps one alert for it across runs. Every
// field that tells two findings apart is part of it: the same CVE can be in
// two containers, or in two copies of a package with different PURLs.
func findingFingerprint(item rankItem, f rankFinding) string {
	w := item.Workload
	parts := []string{w.Namespace, w.Kind, w.Name, f.Kind, f.ID, f.Container, f.Package, f.Version, f.PackageType, f.PURL}
	h := sha256.New()
	for _, p := range parts {
		// The length keeps "a"+"bc" apart from "ab"+"c".
		fmt.Fprintf(h, "%d:%s;", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}
