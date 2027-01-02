package prioritize

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
)

// ranking is the part of the what_to_fix_first answer the table shows. The
// JSON format prints the whole answer.
type ranking struct {
	Incomplete bool `json:"incomplete"`
	// ExposureIncomplete is set when a failed read (a Service, Ingress,
	// Gateway API route, ReferenceGrant or network policy source) left some
	// workload's exposure unknown, and ControlsPendingScan counts the
	// workloads whose
	// controls wait for a new configuration scan.
	ExposureIncomplete  bool `json:"exposure_incomplete"`
	ControlsPendingScan int  `json:"controls_pending_scan"`
	// sarifName is the --sarif-category name, added to the SARIF category.
	sarifName string
	Scope     struct {
		IncludeControls bool     `json:"include_controls"`
		Namespace       string   `json:"namespace"`
		MinSeverity     string   `json:"min_severity"`
		Exposure        []string `json:"exposure"`
		LoadedOnly      bool     `json:"loaded_only"`
		FixableOnly     bool     `json:"fixable_only"`
	} `json:"scope"`
	Total      int        `json:"total"`
	Returned   int        `json:"returned"`
	Truncated  bool       `json:"truncated"`
	Items      []rankItem `json:"items"`
	Warnings   []string   `json:"warnings"`
	NarrowWith struct {
		Namespace map[string]int `json:"namespace"`
	} `json:"narrow_with"`
}

type rankItem struct {
	Rank     int `json:"rank"`
	Score    int `json:"score"`
	Workload struct {
		Namespace string `json:"namespace"`
		Kind      string `json:"kind"`
		Name      string `json:"name"`
	} `json:"workload"`
	Exposure    rankSignal `json:"exposure"`
	BlastRadius rankSignal `json:"blast_radius"`
	Findings    struct {
		Total         int `json:"total"`
		Controls      int `json:"controls"`
		CriticalHigh  int `json:"critical_high"`
		Loaded        int `json:"loaded"`
		LoadedFixable int `json:"loaded_fixable"`
	} `json:"findings"`
	TopFindings []rankFinding `json:"top_findings"`
}

type rankSignal struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

type rankFinding struct {
	// Kind is "control" for a failing configuration control, and empty for
	// a vulnerability.
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	PackageType string `json:"package_type"`
	PURL        string `json:"purl"`
	Container   string `json:"container"`
	Severity    string `json:"severity"`
	Fixable     bool   `json:"fixable"`
	FixedIn     string `json:"fixed_in"`
	Loaded      string `json:"loaded"`
	// LoadedReason says why Loaded is unknown; it is empty otherwise.
	LoadedReason string `json:"loaded_reason"`
	Score        int    `json:"score"`
}

// writeTable prints one row per workload, then its top findings, to out.
// Warnings go to errOut so that a script reading the table does not see them.
func (r ranking) writeTable(out, errOut io.Writer) error {
	ew := &errWriter{w: out}
	if err := r.render(ew, errOut); err != nil {
		return err
	}
	return ew.err
}

// errWriter remembers the first write error, so that a full or closed pipe is
// reported even for writes whose results are not checked one by one.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (r ranking) render(out, errOut io.Writer) error {
	if len(r.Items) == 0 {
		var err error
		switch {
		case len(r.Warnings) > 0:
			// The ranking could not cover every workload, so an empty result
			// is not proof that nothing is vulnerable.
			_, err = fmt.Fprintf(out, "No workloads were ranked in %s, but the answer may be incomplete. See the warnings below, or use --format json.\n", scopeText(r.Scope.Namespace))
		case r.filtered() || r.Scope.IncludeControls:
			// A filter can empty the ranking while vulnerabilities remain.
			_, err = fmt.Fprintf(out, "No workloads in %s match the ranking filters.\n", scopeText(r.Scope.Namespace))
		default:
			_, err = fmt.Fprintf(out, "No vulnerabilities at %s or above were found in %s.\n", plain(r.Scope.MinSeverity), scopeText(r.Scope.Namespace))
		}
		writeWarnings(errOut, r.Warnings)
		return err
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RANK\tSCORE\tWORKLOAD\tEXPOSURE\tBLAST RADIUS\tFINDINGS\tCRITICAL/HIGH\tLOADED\tLOADED+FIXABLE")
	for _, it := range r.Items {
		findings := fmt.Sprint(it.Findings.Total)
		if it.Findings.Controls > 0 {
			findings = fmt.Sprintf("%d (controls: %d)", it.Findings.Total, it.Findings.Controls)
		}
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n",
			it.Rank, it.Score, workloadName(it), plain(it.Exposure.Value), plain(it.BlastRadius.Value),
			findings, it.Findings.CriticalHigh, it.Findings.Loaded, it.Findings.LoadedFixable)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	for _, it := range r.Items {
		if len(it.TopFindings) == 0 && !hasUnknownSignal(it) {
			continue
		}
		fmt.Fprintf(out, "\n#%d %s\n", it.Rank, workloadName(it))
		if len(it.TopFindings) > 0 {
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "  SCORE\tFINDING\tSEVERITY\tPACKAGE\tLOADED\tFIX")
			for _, f := range it.TopFindings {
				fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\n", f.Score, plain(f.ID), plain(f.Severity), packageText(f), plain(f.Loaded), fixText(f))
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			for _, reason := range loadedReasons(it.TopFindings) {
				fmt.Fprintf(out, "  loaded is unknown: %s\n", plain(reason))
			}
		}
		for _, s := range []struct {
			name string
			sig  rankSignal
		}{{"exposure", it.Exposure}, {"blast radius", it.BlastRadius}} {
			if s.sig.Value == "unknown" && s.sig.Reason != "" {
				fmt.Fprintf(out, "  %s is unknown: %s\n", s.name, plain(s.sig.Reason))
			}
		}
	}

	if r.Truncated {
		fmt.Fprintf(out, "\nShowing %d of %d workloads. Narrow the question with --namespace, --min-severity, --exposure, --loaded-only or --fixable-only, or raise --limit.\n", r.Returned, r.Total)
	}
	writeWarnings(errOut, r.Warnings)
	return nil
}

// filtered reports whether the ranking was narrowed by an exposure,
// loaded_only or fixable_only filter.
func (r ranking) filtered() bool {
	return len(r.Scope.Exposure) > 0 || r.Scope.LoadedOnly || r.Scope.FixableOnly
}

func hasUnknownSignal(it rankItem) bool {
	for _, sig := range []rankSignal{it.Exposure, it.BlastRadius} {
		if sig.Value == "unknown" && sig.Reason != "" {
			return true
		}
	}
	return false
}

// loadedReasons returns each distinct reason a finding's loaded state is
// unknown, in the order the findings are listed.
func loadedReasons(findings []rankFinding) []string {
	var reasons []string
	seen := map[string]bool{}
	for _, f := range findings {
		if f.LoadedReason == "" || seen[f.LoadedReason] {
			continue
		}
		seen[f.LoadedReason] = true
		reasons = append(reasons, f.LoadedReason)
	}
	return reasons
}

func workloadName(it rankItem) string {
	return plain(fmt.Sprintf("%s/%s/%s", it.Workload.Namespace, it.Workload.Kind, it.Workload.Name))
}

func packageText(f rankFinding) string {
	if f.Kind == prioritize.FindingKindControl {
		return "control"
	}
	if f.Version == "" {
		return plain(f.Package)
	}
	return plain(f.Package + " " + f.Version)
}

func fixText(f rankFinding) string {
	switch {
	case !f.Fixable:
		return "none"
	case f.FixedIn != "":
		return plain(f.FixedIn)
	}
	return "yes"
}

func scopeText(namespace string) string {
	if namespace == "" || namespace == "all namespaces" {
		return "any namespace"
	}
	return "namespace " + plain(namespace)
}

func writeWarnings(w io.Writer, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	fmt.Fprintln(w, "Warnings:")
	for _, msg := range warnings {
		fmt.Fprintf(w, "  - %s\n", plain(strings.TrimSpace(msg)))
	}
}

// plain makes report text safe to print on a terminal: a control character,
// such as an escape sequence or a line break, is shown as an escape instead of
// being acted on, so stored text cannot change how a row looks.
func plain(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case !unicode.IsControl(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}
