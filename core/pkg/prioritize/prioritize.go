// Package prioritize answers "what should I fix first, and why?" for the
// vulnerabilities Kubescape already stores. It joins signals Kubescape
// already computes elsewhere into one score per finding, then ranks
// workloads by their most urgent finding.
//
// The signals and points follow the Fix What Matters proposal
// (kubescape/designs-and-proposals, proposals/fix-what-matters.md, section
// 7.3):
//
//	Severity      Critical 40, High 30, Medium 15, Low 5
//	Loaded        yes 30, unknown 15, no 0
//	Exposure      external 25, open 15, isolated 0, unknown 10
//	Blast radius  cluster 25, namespace 15, none 0, unknown 8
//	Fixable       yes 10, no 0
//
// The exploited signal (KEV/EPSS) is not stored in the cluster yet, so it is
// not scored here; callers report it as not used rather than giving every
// finding "unknown" points.
//
// This package does no I/O: callers collect the inputs and hand them in, so
// every rule is testable without a cluster.
package prioritize

import (
	"sort"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
)

// Loaded says whether the vulnerable package is loaded at runtime.
type Loaded string

const (
	// LoadedYes: the finding is in the workload's filtered (runtime-relevant) report.
	LoadedYes Loaded = "yes"
	// LoadedNo: the workload has a filtered report and the finding is not in it.
	LoadedNo Loaded = "no"
	// LoadedUnknown: the filtered report cannot settle it (relevancy is off,
	// or runtime profiling of the container is not complete).
	LoadedUnknown Loaded = "unknown"
)

// Exposure says who can reach the workload over the network.
type Exposure string

const (
	// ExposureExternal: reachable from outside the cluster (LoadBalancer,
	// NodePort, external IP, Ingress or Gateway route).
	ExposureExternal Exposure = "external"
	// ExposureOpen: reachable from pods in other namespaces (no NetworkPolicy
	// isolates it, or a rule admits any namespace or an IP block).
	ExposureOpen Exposure = "open"
	// ExposureIsolated: every NetworkPolicy rule that selects it scopes its peers.
	ExposureIsolated Exposure = "isolated"
	// ExposureUnknown: the exposure could not be determined.
	ExposureUnknown Exposure = "unknown"
)

// BlastRadius says what the workload's ServiceAccount can do.
type BlastRadius string

const (
	// BlastCluster: cluster-admin, an unbounded grant, or a sensitive
	// permission in every namespace.
	BlastCluster BlastRadius = "cluster"
	// BlastNamespace: a sensitive permission in some namespaces.
	BlastNamespace BlastRadius = "namespace"
	// BlastNone: no token reaches the workload, or the ServiceAccount has no
	// sensitive permission.
	BlastNone BlastRadius = "none"
	// BlastUnknown: the RBAC analysis is missing or incomplete.
	BlastUnknown BlastRadius = "unknown"
)

// Weights are the points each signal value adds to a finding's score.
type Weights struct {
	Severity    map[vulnexposure.Severity]int `json:"severity"`
	Loaded      map[Loaded]int                `json:"loaded"`
	Exposure    map[Exposure]int              `json:"exposure"`
	BlastRadius map[BlastRadius]int           `json:"blast_radius"`
	Fixable     int                           `json:"fixable"`
}

// DefaultWeights returns the points from the Fix What Matters proposal.
func DefaultWeights() Weights {
	return Weights{
		Severity: map[vulnexposure.Severity]int{
			vulnexposure.SeverityCritical: 40,
			vulnexposure.SeverityHigh:     30,
			vulnexposure.SeverityMedium:   15,
			vulnexposure.SeverityLow:      5,
		},
		Loaded:      map[Loaded]int{LoadedYes: 30, LoadedUnknown: 15, LoadedNo: 0},
		Exposure:    map[Exposure]int{ExposureExternal: 25, ExposureOpen: 15, ExposureIsolated: 0, ExposureUnknown: 10},
		BlastRadius: map[BlastRadius]int{BlastCluster: 25, BlastNamespace: 15, BlastNone: 0, BlastUnknown: 8},
		Fixable:     10,
	}
}

// FindingKindControl marks a finding that is a failing configuration control
// (proposal section 7.12) rather than a vulnerability.
const FindingKindControl = "control"

// Finding is one vulnerability in one container of a workload, or one failing
// configuration control of a workload (Kind FindingKindControl).
type Finding struct {
	Upstreams []string `json:"-"`
	// Kind is FindingKindControl for a failing control, and empty for a
	// vulnerability.
	Kind string `json:"kind,omitempty"`
	ID   string `json:"id"`
	// Aliases are the other IDs the scanner lists for the same
	// vulnerability, such as the CVE behind a GHSA advisory.
	Aliases []string `json:"aliases,omitempty"`
	Package string   `json:"package"`
	Version string   `json:"version,omitempty"`
	// Type and PURL tell apart packages with the same name and version,
	// such as two Maven artifacts with different group IDs.
	Type     string `json:"package_type,omitempty"`
	PURL     string `json:"purl,omitempty"`
	Severity string `json:"severity"`
	Fixable  bool   `json:"fixable"`
	FixedIn  string `json:"fixed_in,omitempty"`
	Loaded   Loaded `json:"loaded"`
	// LoadedReason says why Loaded is unknown; empty when it is known.
	LoadedReason string `json:"loaded_reason,omitempty"`
	Container    string `json:"container,omitempty"`
}

// Signal is one workload-level signal: its value and the evidence behind it.
type Signal struct {
	Value string `json:"value"`
	// Via names the objects that produced the value, e.g.
	// "Service shop/web (NodePort)".
	Via []string `json:"via,omitempty"`
	// Reason explains an "unknown" value, or a caveat about a known one.
	Reason string `json:"reason,omitempty"`
}

// WorkloadInput is everything the ranking needs about one workload.
type WorkloadInput struct {
	Workload    vulnexposure.Workload
	Findings    []Finding
	Exposure    Exposure
	ExposureVia []string
	ExposureWhy string
	Blast       BlastRadius
	BlastVia    []string
	BlastWhy    string
}

// ScoredFinding is a finding with its score.
type ScoredFinding struct {
	Finding
	Score int `json:"score"`
}

// Counts summarise every finding of a workload, not only the ones shown.
// Loaded and LoadedFixable count vulnerabilities only: a failing control is
// part of the running workload but is not a loaded package.
type Counts struct {
	Total         int `json:"total"`
	CriticalHigh  int `json:"critical_high"`
	Loaded        int `json:"loaded"`
	LoadedFixable int `json:"loaded_fixable"`
	// Controls is how many of Total are failing controls.
	Controls int `json:"controls,omitempty"`
}

// RankedWorkload is one entry of the ranked answer.
type RankedWorkload struct {
	Rank        int                   `json:"rank"`
	Score       int                   `json:"score"`
	Workload    vulnexposure.Workload `json:"-"`
	Exposure    Signal                `json:"exposure"`
	BlastRadius Signal                `json:"blast_radius"`
	Counts      Counts                `json:"findings"`
	TopFindings []ScoredFinding       `json:"top_findings"`
	// bestSeverity breaks ties between workloads with the same score.
	bestSeverity vulnexposure.Severity
}

// Points are the points one finding gets for each signal; Total is its score.
type Points struct {
	Severity    int `json:"severity"`
	Loaded      int `json:"loaded"`
	Exposure    int `json:"exposure"`
	BlastRadius int `json:"blast_radius"`
	Fixable     int `json:"fixable"`
	Total       int `json:"total"`
}

// ScorePoints gives the points of one finding on a workload with the given
// exposure and blast radius, signal by signal.
func ScorePoints(f Finding, exposure Exposure, blast BlastRadius, w Weights) Points {
	p := Points{
		Severity:    w.Severity[vulnexposure.ParseSeverity(f.Severity)],
		Loaded:      w.Loaded[normalizeLoaded(f.Loaded)],
		Exposure:    w.Exposure[normalizeExposure(exposure)],
		BlastRadius: w.BlastRadius[normalizeBlast(blast)],
	}
	if f.Fixable {
		p.Fixable = w.Fixable
	}
	p.Total = p.Severity + p.Loaded + p.Exposure + p.BlastRadius + p.Fixable
	return p
}

// ScoreFinding adds up the points of one finding on a workload with the
// given exposure and blast radius.
func ScoreFinding(f Finding, exposure Exposure, blast BlastRadius, w Weights) int {
	return ScorePoints(f, exposure, blast, w).Total
}

// Rank scores every finding and ranks workloads by their best finding's
// score. Ties are broken by that finding's severity, then by namespace,
// kind and name, so the order is stable. topFindings caps how many findings
// each workload lists (its counts always cover all of them); 0 lists none.
func Rank(inputs []WorkloadInput, w Weights, topFindings int) []RankedWorkload {
	ranked := make([]RankedWorkload, 0, len(inputs))
	for _, in := range inputs {
		findings := dedupe(in.Findings)
		if len(findings) == 0 {
			continue
		}
		exposure := normalizeExposure(in.Exposure)
		blast := normalizeBlast(in.Blast)

		// Keep the best finding even when the caller requests no details.
		keep := max(1, topFindings)
		capacity := len(findings)
		if keep <= capacity/2 {
			capacity = 2 * keep
		}
		scored := make([]ScoredFinding, 0, capacity)
		var counts Counts
		for _, f := range findings {
			f.Loaded = normalizeLoaded(f.Loaded)
			scored = append(scored, ScoredFinding{Finding: f, Score: ScoreFinding(f, exposure, blast, w)})
			if len(scored) == capacity && keep < capacity {
				scored = trimFindings(scored, keep)
			}
			counts.Total++
			if sev := vulnexposure.ParseSeverity(f.Severity); sev >= vulnexposure.SeverityHigh {
				counts.CriticalHigh++
			}
			if f.Kind == FindingKindControl {
				counts.Controls++
			} else if f.Loaded == LoadedYes {
				counts.Loaded++
				if f.Fixable {
					counts.LoadedFixable++
				}
			}
		}
		scored = trimFindings(scored, keep)
		top := scored
		if topFindings <= 0 {
			top = []ScoredFinding{}
		}
		ranked = append(ranked, RankedWorkload{
			Score:        scored[0].Score,
			Workload:     in.Workload,
			Exposure:     Signal{Value: string(exposure), Via: in.ExposureVia, Reason: in.ExposureWhy},
			BlastRadius:  Signal{Value: string(blast), Via: in.BlastVia, Reason: in.BlastWhy},
			Counts:       counts,
			TopFindings:  top,
			bestSeverity: vulnexposure.ParseSeverity(scored[0].Severity),
		})
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.bestSeverity != b.bestSeverity {
			return a.bestSeverity > b.bestSeverity
		}
		return workloadLess(a.Workload, b.Workload)
	})
	for i := range ranked {
		ranked[i].Rank = i + 1
	}
	return ranked
}

// Retaining the earlier winners before appending the next batch preserves
// stable ordering when a new finding ties with an existing one.
func trimFindings(scored []ScoredFinding, keep int) []ScoredFinding {
	if len(scored) < 2 {
		return scored
	}
	if keep == 1 {
		for _, candidate := range scored[1:] {
			if findingRanksBefore(candidate, scored[0]) {
				scored[0] = candidate
			}
		}
		clear(scored[1:])
		return scored[:1]
	}

	sortFindings(scored)
	if keep < len(scored) {
		clear(scored[keep:])
		return scored[:keep]
	}
	return scored
}

// sortFindings orders a workload's findings: highest score, then severity,
// then ID, package, container, version, package type and PURL.
func sortFindings(f []ScoredFinding) {
	sort.SliceStable(f, func(i, j int) bool {
		return findingRanksBefore(f[i], f[j])
	})
}

func findingRanksBefore(a, b ScoredFinding) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	// Identical severity strings always have the same parsed rank.
	if a.Severity != b.Severity {
		if sa, sb := vulnexposure.ParseSeverity(a.Severity), vulnexposure.ParseSeverity(b.Severity); sa != sb {
			return sa > sb
		}
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Container != b.Container {
		return a.Container < b.Container
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	return a.PURL < b.PURL
}

// dedupe drops repeated findings (same CVE, package, version, type, PURL and
// container), which grype reports when one package matches through several
// sources. A repeat that is loaded, fixable or more severe wins, so the
// strongest evidence is kept.
func dedupe(in []Finding) []Finding {
	type key struct{ kind, id, pkg, version, pkgType, purl, container string }
	index := make(map[key]int, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		k := key{f.Kind, f.ID, f.Package, f.Version, f.Type, f.PURL, f.Container}
		i, seen := index[k]
		if !seen {
			index[k] = len(out)
			out = append(out, f)
			continue
		}
		if loadedRank(f.Loaded) > loadedRank(out[i].Loaded) {
			out[i].Loaded = f.Loaded
			out[i].LoadedReason = f.LoadedReason
		}
		if f.Fixable && !out[i].Fixable {
			out[i].Fixable, out[i].FixedIn = true, f.FixedIn
		}
		if vulnexposure.ParseSeverity(f.Severity) > vulnexposure.ParseSeverity(out[i].Severity) {
			out[i].Severity = f.Severity
		}
	}
	return out
}

func loadedRank(l Loaded) int {
	switch normalizeLoaded(l) {
	case LoadedYes:
		return 2
	case LoadedUnknown:
		return 1
	default:
		return 0
	}
}

func workloadLess(a, b vulnexposure.Workload) bool {
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.Name < b.Name
}

// The normalize helpers map an empty or unexpected value to "unknown", so a
// caller that forgets a signal gets middle points, never zero.
func normalizeLoaded(l Loaded) Loaded {
	switch Loaded(strings.ToLower(string(l))) {
	case LoadedYes:
		return LoadedYes
	case LoadedNo:
		return LoadedNo
	default:
		return LoadedUnknown
	}
}

func normalizeExposure(e Exposure) Exposure {
	switch e {
	case ExposureExternal, ExposureOpen, ExposureIsolated:
		return e
	default:
		return ExposureUnknown
	}
}

func normalizeBlast(b BlastRadius) BlastRadius {
	switch b {
	case BlastCluster, BlastNamespace, BlastNone:
		return b
	default:
		return BlastUnknown
	}
}
