package webhook

import (
	"fmt"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var validVerdicts = []string{"matched", "not-matched", "indeterminate"}

type filterOptions struct {
	namespace string
	workload  string
	webhook   string
	verdict   string
}

type workloadSource struct {
	File string
	Line int
}

type analysisReport struct {
	Analysis *webhookcoverage.Analysis
	Sources  []workloadSource // indexed by WorkloadAnalysis.Ref; nil for a cluster
}

// source returns where wl was read from. File is empty when that is not a file.
func (r *analysisReport) source(wl webhookcoverage.WorkloadAnalysis) workloadSource {
	if wl.Ref < 0 || wl.Ref >= len(r.Sources) {
		return workloadSource{}
	}
	return r.Sources[wl.Ref]
}

func normalizeVerdictFilter(raw string) (webhookcoverage.Verdict, bool, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", false, nil
	}
	switch v {
	case "matched":
		return webhookcoverage.Matched, true, nil
	case "not-matched", "not_matched", "notmatched":
		return webhookcoverage.NotMatched, true, nil
	case "indeterminate":
		return webhookcoverage.Indeterminate, true, nil
	default:
		return "", false, fmt.Errorf("invalid --verdict %q; supported: %s", raw, strings.Join(validVerdicts, ", "))
	}
}

func filterAnalysis(a *webhookcoverage.Analysis, opts filterOptions) (*webhookcoverage.Analysis, error) {
	if a == nil {
		return nil, nil
	}
	wantVerdict, hasVerdict, err := normalizeVerdictFilter(opts.verdict)
	if err != nil {
		return nil, err
	}

	nsFilter := strings.TrimSpace(opts.namespace)
	wlFilter := strings.ToLower(strings.TrimSpace(opts.workload))
	whFilter := strings.ToLower(strings.TrimSpace(opts.webhook))

	out := &webhookcoverage.Analysis{
		Operation:                a.Operation,
		ValidatingSource:         a.ValidatingSource,
		MutatingSource:           a.MutatingSource,
		ValidatingConfigurations: a.ValidatingConfigurations,
		MutatingConfigurations:   a.MutatingConfigurations,
		ConfigurationIssues:      append([]string(nil), a.ConfigurationIssues...),
		SubjectsComplete:         a.SubjectsComplete,
		Skipped:                  append([]webhookcoverage.SkippedKind(nil), a.Skipped...),
	}

	type summaryKey struct {
		typ    webhookcoverage.WebhookType
		config string
		name   string
	}
	summaryMap := make(map[summaryKey]*webhookcoverage.WebhookSummary)
	var summaryOrder []summaryKey
	// Whether --workload and --webhook selected anything. A filter that selects
	// nothing (a typo, say) must not leave an empty scope behind: the
	// --fail-on-* gates would then pass without having checked anything.
	workloadFound, webhookFound := false, false

	for _, s := range a.Webhooks {
		if whFilter != "" && !matchesWebhookFilter(string(s.Configuration), string(s.Webhook), whFilter) {
			continue
		}
		webhookFound = true
		k := summaryKey{typ: s.Type, config: s.Configuration, name: s.Webhook}
		summaryMap[k] = &webhookcoverage.WebhookSummary{
			Type:          s.Type,
			Configuration: s.Configuration,
			Webhook:       s.Webhook,
		}
		summaryOrder = append(summaryOrder, k)
	}

	for _, wl := range a.Workloads {
		if nsFilter != "" && wl.Namespace != nsFilter {
			continue
		}
		if wlFilter != "" && !matchesWorkloadFilter(wl, wlFilter) {
			continue
		}
		workloadFound = true

		filteredResults := make([]webhookcoverage.Result, 0, len(wl.Results))
		for _, r := range wl.Results {
			if whFilter != "" && !matchesWebhookFilter(r.Configuration, r.Webhook, whFilter) {
				continue
			}
			webhookFound = true
			if hasVerdict && r.Verdict != wantVerdict {
				continue
			}
			filteredResults = append(filteredResults, r)

			k := summaryKey{typ: r.Type, config: r.Configuration, name: r.Webhook}
			sm, ok := summaryMap[k]
			if !ok {
				sm = &webhookcoverage.WebhookSummary{
					Type:          r.Type,
					Configuration: r.Configuration,
					Webhook:       r.Webhook,
				}
				summaryMap[k] = sm
				summaryOrder = append(summaryOrder, k)
			}
			switch r.Verdict {
			case webhookcoverage.Matched:
				sm.Matched++
			case webhookcoverage.NotMatched:
				sm.NotMatched++
			case webhookcoverage.Indeterminate:
				sm.Indeterminate++
			}
		}

		// When filtering by verdict or webhook, omit workloads that have no
		// matching results unless no webhooks exist at all.
		if (hasVerdict || whFilter != "") && len(filteredResults) == 0 {
			continue
		}
		wlCopy := wl
		wlCopy.Results = filteredResults
		out.Workloads = append(out.Workloads, wlCopy)
	}

	if wlFilter != "" && !workloadFound {
		if nsFilter != "" {
			return nil, fmt.Errorf("workload %q not found in namespace %q", strings.TrimSpace(opts.workload), nsFilter)
		}
		return nil, fmt.Errorf("workload %q not found", strings.TrimSpace(opts.workload))
	}
	if whFilter != "" && !webhookFound {
		return nil, fmt.Errorf("webhook %q not found in the webhook configurations", strings.TrimSpace(opts.webhook))
	}

	out.Webhooks = make([]webhookcoverage.WebhookSummary, 0, len(summaryOrder))
	for _, k := range summaryOrder {
		out.Webhooks = append(out.Webhooks, *summaryMap[k])
	}
	return out, nil
}

// matchesWorkloadFilter reports whether wl matches a "Name",
// "Kind/Name", "Kind.Group/Name", or "Kind.Version.Group/Name" filter.
// The kind may be a supported kubectl short name or plural.
func matchesWorkloadFilter(wl webhookcoverage.WorkloadAnalysis, filterLower string) bool {
	rawKind, name, hasKind := strings.Cut(filterLower, "/")
	if !hasKind {
		return strings.ToLower(wl.Name) == strings.TrimSpace(filterLower)
	}

	rawKind = strings.TrimSpace(rawKind)
	if rawKind == "" || strings.ToLower(wl.Name) != strings.TrimSpace(name) {
		return false
	}

	gvr, gr := schema.ParseResourceArg(rawKind)
	if !strings.EqualFold(wl.Kind, gr.Resource) && !strings.EqualFold(wl.Kind, cautils.NormalizeWorkloadKind(gr.Resource)) {
		return false
	}
	if !strings.Contains(rawKind, ".") {
		return true
	}

	apiGroup, apiVersion, ok := splitAPIVersion(wl.APIVersion)
	if !ok {
		return false
	}

	// Group-qualified selector: kind.group/name (including dotted groups such as example.com).
	if gr.Group != "" && apiGroup != "" && strings.EqualFold(apiGroup, gr.Group) {
		return true
	}
	// Version-qualified selector: kind.version.group/name (kubectl GVR syntax, including core kind.v1./name).
	if gvr != nil && gvr.Version != "" && strings.EqualFold(apiVersion, gvr.Version) && strings.EqualFold(apiGroup, gvr.Group) {
		return true
	}
	return false
}

func splitAPIVersion(apiVersion string) (group, version string, ok bool) {
	apiVersion = strings.TrimSpace(apiVersion)
	if apiVersion == "" || strings.HasPrefix(apiVersion, "/") {
		return "", "", false
	}
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || gv.Version == "" {
		return "", "", false
	}
	return gv.Group, gv.Version, true
}

func matchesWebhookFilter(config, webhook, filterLower string) bool {
	if strings.ToLower(config) == filterLower || strings.ToLower(webhook) == filterLower {
		return true
	}
	return strings.ToLower(config+"/"+webhook) == filterLower
}

func countVerdicts(a *webhookcoverage.Analysis) (matched, notMatched, indeterminate int) {
	if a == nil {
		return 0, 0, 0
	}
	for _, w := range a.Webhooks {
		matched += w.Matched
		notMatched += w.NotMatched
		indeterminate += w.Indeterminate
	}
	return matched, notMatched, indeterminate
}
