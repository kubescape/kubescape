package pss

import (
	"fmt"
	"sort"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// NamespaceResult aggregates PSS evaluation results across all workloads in
// a namespace. It is the shared result type used by both the CLI and MCP tool.
type NamespaceResult struct {
	// Namespace is the evaluated namespace (empty for local file scans).
	Namespace string

	// TargetLevel is the PSS level workloads were evaluated against.
	TargetLevel Level

	// TotalWorkloads is the number of workloads evaluated (including unevaluated).
	TotalWorkloads int

	// PassingWorkloads is the count of workloads that pass at the target level.
	PassingWorkloads int

	// FailingWorkloads is the count of workloads that have violations at the target level.
	FailingWorkloads int

	// UnevaluatedWorkloads is the count of workloads that could not be evaluated
	// (e.g., PodSpec extraction failed).
	UnevaluatedWorkloads int

	// CurrentEffectiveLevel is the strictest level at which every evaluated
	// workload in the namespace still passes. If even Baseline fails for some
	// workload, this is Privileged.
	CurrentEffectiveLevel Level

	// Results contains WorkloadResult for every evaluated workload, both
	// passing and failing, sorted by Kind, Namespace, then Name.
	Results []WorkloadResult

	// DecodeWarnings contains human-readable messages for workloads that
	// could not be evaluated (PodSpec extraction or decode errors).
	DecodeWarnings []string

	AllNamespaces bool

	Namespaces []NamespaceSummary
}

type NamespaceSummary struct {
	Namespace            string
	TotalWorkloads       int
	PassingWorkloads     int
	FailingWorkloads     int
	UnevaluatedWorkloads int
	EffectiveLevel       Level
	EnforceLevel         *Level
}

func (ns *NamespaceSummary) ReadyForTarget() bool {
	return ns.TotalWorkloads > 0 && ns.FailingWorkloads == 0 && ns.UnevaluatedWorkloads == 0
}

func (nr *NamespaceResult) ApplyEnforceLevels(levels map[string]Level) {
	for i := range nr.Namespaces {
		if level, ok := levels[nr.Namespaces[i].Namespace]; ok {
			nr.Namespaces[i].EnforceLevel = &level
		}
	}
}

// FailingResults returns only the WorkloadResults that have violations.
func (nr *NamespaceResult) FailingResults() []WorkloadResult {
	var failing []WorkloadResult
	for _, r := range nr.Results {
		if len(r.Violations) > 0 {
			failing = append(failing, r)
		}
	}
	return failing
}

// PassingResults returns only the WorkloadResults that have no violations.
func (nr *NamespaceResult) PassingResults() []WorkloadResult {
	var passing []WorkloadResult
	for _, r := range nr.Results {
		if len(r.Violations) == 0 {
			passing = append(passing, r)
		}
	}
	return passing
}

// HasFailures returns true if any workload has violations at the target level.
func (nr *NamespaceResult) HasFailures() bool {
	return nr.FailingWorkloads > 0
}

// Aggregate evaluates a slice of unstructured workloads against the given
// target PSS level and produces a NamespaceResult. Workloads whose PodSpec
// cannot be extracted are counted as unevaluated and recorded in DecodeWarnings.
//
// The results are sorted by Kind, Namespace, then Name for deterministic output.
func Aggregate(namespace string, workloads []unstructured.Unstructured, targetLevel Level) NamespaceResult {
	local := make([]LocalWorkload, len(workloads))
	for i := range workloads {
		local[i].Unstructured = workloads[i]
	}
	return AggregateLocal(namespace, local, targetLevel)
}

// AggregateLocal is Aggregate for workloads read from local manifests. Each
// WorkloadResult carries the Source of the workload it was evaluated from.
func AggregateLocal(namespace string, workloads []LocalWorkload, targetLevel Level) NamespaceResult {
	nr := NamespaceResult{
		Namespace:             namespace,
		TargetLevel:           targetLevel,
		TotalWorkloads:        len(workloads),
		CurrentEffectiveLevel: Restricted,
		Results:               make([]WorkloadResult, 0, len(workloads)),
	}
	summaries := make(map[string]*NamespaceSummary)

	for _, item := range workloads {
		kind := item.GetKind()
		name := item.GetName()

		workloadNamespace := item.GetNamespace()
		if workloadNamespace == "" {
			workloadNamespace = namespace
		}
		summary, ok := summaries[workloadNamespace]
		if !ok {
			summary = &NamespaceSummary{Namespace: workloadNamespace, EffectiveLevel: Restricted}
			summaries[workloadNamespace] = summary
		}
		summary.TotalWorkloads++
		res, err := WorkloadResultFromUnstructured(kind, name, workloadNamespace, item.Object, targetLevel)
		if err != nil {
			identity := kind + "/" + name
			if workloadNamespace != "" {
				identity = workloadNamespace + "/" + identity
			}
			nr.DecodeWarnings = append(nr.DecodeWarnings, fmt.Sprintf("%s: %v", identity, err))
			nr.UnevaluatedWorkloads++
			summary.UnevaluatedWorkloads++
			continue
		}
		res.Source = item.Source

		nr.CurrentEffectiveLevel = min(nr.CurrentEffectiveLevel, res.PassesAt)
		summary.EffectiveLevel = min(summary.EffectiveLevel, res.PassesAt)

		if len(res.Violations) > 0 {
			nr.FailingWorkloads++
			summary.FailingWorkloads++
		} else {
			nr.PassingWorkloads++
			summary.PassingWorkloads++
		}

		nr.Results = append(nr.Results, res)
	}

	// Namespace is part of identity, including when a local scan has no scope.
	sort.Slice(nr.Results, func(i, j int) bool {
		if nr.Results[i].Kind != nr.Results[j].Kind {
			return nr.Results[i].Kind < nr.Results[j].Kind
		}
		if nr.Results[i].Namespace != nr.Results[j].Namespace {
			return nr.Results[i].Namespace < nr.Results[j].Namespace
		}
		return nr.Results[i].Name < nr.Results[j].Name
	})

	nr.Namespaces = make([]NamespaceSummary, 0, len(summaries))
	for _, summary := range summaries {
		nr.Namespaces = append(nr.Namespaces, *summary)
	}
	sort.Slice(nr.Namespaces, func(i, j int) bool {
		return nr.Namespaces[i].Namespace < nr.Namespaces[j].Namespace
	})

	return nr
}

// ToMap converts NamespaceResult to the JSON-compatible map structure expected
// by the MCP server and backwards-compatible consumers.
func (nr *NamespaceResult) ToMap() map[string]any {
	summary := map[string]any{
		"total_workloads":         nr.TotalWorkloads,
		"passing":                 nr.PassingWorkloads,
		"failing":                 nr.FailingWorkloads,
		"current_effective_level": nr.CurrentEffectiveLevel.String(),
	}
	if nr.UnevaluatedWorkloads > 0 {
		summary["unevaluated"] = nr.UnevaluatedWorkloads
		summary["current_effective_level_complete"] = false
	}

	failingWorkloads := make([]map[string]any, 0, len(nr.FailingResults()))
	for _, res := range nr.FailingResults() {
		vSummaries := make([]map[string]any, 0, len(res.Violations))
		for _, v := range res.Violations {
			vSummaries = append(vSummaries, map[string]any{
				"check":       v.Check,
				"container":   v.Container,
				"level":       v.Level.String(),
				"description": v.Description,
			})
		}
		failingWorkloads = append(failingWorkloads, map[string]any{
			"kind":       res.Kind,
			"name":       res.Name,
			"namespace":  res.Namespace,
			"violations": vSummaries,
			"passes_at":  res.PassesAt.String(),
		})
	}

	result := map[string]any{
		"namespace":         nr.Namespace,
		"target_level":      nr.TargetLevel.String(),
		"summary":           summary,
		"failing_workloads": failingWorkloads,
	}

	if len(nr.DecodeWarnings) > 0 {
		result["decode_warnings"] = nr.DecodeWarnings
	}

	return result
}
