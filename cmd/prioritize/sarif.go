package prioritize

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/owenrumney/go-sarif/v2/sarif"
)

const (
	sarifToolName    = "kubescape"
	sarifToolInfoURI = "https://kubescape.io"
	// sarifCategory starts the category, which keeps the ranking apart from
	// scan results in GitHub Code Scanning, which replaces the alerts of one
	// category per upload. The scope follows it (sarifCategoryFor).
	sarifCategory = "kubescape-prioritize"
	// sarifFingerprintKey names the fingerprint that identifies a finding of
	// a workload across runs, for SARIF readers that read it.
	sarifFingerprintKey = "kubescapePrioritizeFinding/v1"
	// sarifLineHashKey is the fingerprint GitHub Code Scanning matches
	// alerts across uploads on. A workload is not a file, so no line hash
	// can be computed from source; the finding's fingerprint is given
	// instead, in the "<hash>:<occurrence>" form the upload action writes.
	sarifLineHashKey = "primaryLocationLineHash"
	// sarifMaxResults is the most results GitHub Code Scanning keeps from one
	// run: it accepts up to 25,000, but stores only the top 5,000 by severity
	// and drops the rest without an error, which closes their alerts.
	sarifMaxResults = 5000
)

// writeSARIF writes the ranking as a SARIF 2.1.0 report: one result per
// finding of each workload, in rank order. The ranking is the whole scope
// (everyFindingRanker), because GitHub Code Scanning treats a result that is
// missing from the next upload of the category as fixed: a finding that only
// moved down the ranking would be closed.
func (r ranking) writeSARIF(out io.Writer) error {
	if r.Incomplete {
		// A workload left out of the ranking would have its alerts closed
		// as fixed, as would a finding that moved down it.
		return fmt.Errorf("--format sarif needs a complete ranking, because Code Scanning closes the alerts of every finding an upload leaves out, and this ranking is incomplete (see the warnings above); narrow it with --namespace to a scope without the gaps, or run again once they are fixed")
	}
	if len(r.Scope.Exposure) > 0 && r.ExposureIncomplete {
		// A workload whose external path was not seen can be kept or left
		// out by the filter, and then its alerts closed.
		return fmt.Errorf("--format sarif with --exposure needs the exposure of every workload, and some of what decides it (Services, Ingresses, Gateway API routes, ReferenceGrants or network policies) could not be read (see the warnings above); run it without --exposure, or again once they can be read")
	}
	if r.ControlsPendingScan > 0 {
		// Their controls are left out of the ranking, so an upload would
		// close their alerts before a scan has checked the new workload.
		return fmt.Errorf("--format sarif with --include-controls needs a configuration scan of every workload, and %d workload(s) were created after their last one (see the warnings above); run again after the next configuration scan", r.ControlsPendingScan)
	}
	results := 0
	for _, item := range r.Items {
		results += len(item.TopFindings)
	}
	if results > sarifMaxResults {
		return fmt.Errorf("the SARIF report would have %d results, more than the %d GitHub Code Scanning keeps from one run (it drops the rest); narrow it with --namespace, --min-severity, --exposure, --loaded-only or --fixable-only", results, sarifMaxResults)
	}
	report, err := sarif.New(sarif.Version210)
	if err != nil {
		return err
	}
	run := sarif.NewRunWithInformationURI(sarifToolName, sarifToolInfoURI)
	category := r.sarifCategoryFor()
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
	run.Properties = sarif.Properties{"workloads": r.Total, "results": results}
	report.AddRun(run)
	return report.PrettyWrite(out)
}

// notices are the warnings of the answer.
func (r ranking) notices() []string {
	var out []string
	for _, w := range r.Warnings {
		out = append(out, strings.TrimSpace(w))
	}
	return out
}

// sarifCategoryFor is the category of the report: kubescape-prioritize and
// the scope, one part per filter, with the defaults written out. Two reports
// with different filters cover different findings, so each keeps its own
// alerts: an upload for one namespace does not close the alerts of another.
func (r ranking) sarifCategoryFor() string {
	sc := r.Scope
	exposure := "any"
	if len(sc.Exposure) > 0 {
		exposure = strings.Join(slices.Sorted(slices.Values(sc.Exposure)), ",")
	}
	namespace := sc.Namespace
	if namespace == "" || namespace == "all namespaces" {
		// No namespace can be named "*", so a cluster-wide report never
		// shares the category of one namespace's.
		namespace = "*"
	}
	parts := []string{sarifCategory}
	if r.sarifName != "" {
		parts = append(parts, r.sarifName)
	}
	parts = append(parts,
		"namespace="+namespace,
		"min-severity="+sc.MinSeverity,
		"exposure="+exposure,
		fmt.Sprintf("loaded-only=%t", sc.LoadedOnly),
		fmt.Sprintf("fixable-only=%t", sc.FixableOnly),
		fmt.Sprintf("include-controls=%t", sc.IncludeControls),
	)
	// GitHub reads the category as everything before the last slash.
	return strings.Join(parts, "/") + "/"
}

// ruleFor adds the rule of a finding's vulnerability or control once. A rule
// is the ID alone, so one CVE in two packages is one rule; its severity is
// the highest of its findings.
func ruleFor(run *sarif.Run, rules map[string]*sarif.ReportingDescriptor, f rankFinding) {
	rule, ok := rules[f.ID]
	if !ok {
		rule = run.AddRule(f.ID).WithShortDescription(sarif.NewMultiformatMessageString(f.ID))
		rule.WithProperties(sarif.Properties{"security-severity": securitySeverity(""), "tags": []string{"security"}})
		rule.WithDefaultConfiguration(sarif.NewReportingConfiguration().WithLevel(sarifLevel("")))
		rules[f.ID] = rule
	}
	if current, _ := rule.Properties["security-severity"].(string); securitySeverity(f.Severity) > current {
		rule.Properties["security-severity"] = securitySeverity(f.Severity)
		rule.DefaultConfiguration.WithLevel(sarifLevel(f.Severity))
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
	fingerprint := findingFingerprint(item, f)
	result.PartialFingerprints = map[string]any{sarifFingerprintKey: fingerprint, sarifLineHashKey: fingerprint + ":1"}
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
// rank, so an alert stays one alert across runs. Every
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
