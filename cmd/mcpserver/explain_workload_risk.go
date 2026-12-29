package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

const (
	explainDefaultLimit = 20
	explainMaxLimit     = 200
	// explainMaxProfiles bounds how many container profiles are read for the
	// hardening suggestions; a workload has one per container.
	explainMaxProfiles = 20

	rankScopeNamespace = "namespace"
	rankScopeCluster   = "cluster"
)

func createExplainWorkloadRiskTool(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool("explain_workload_risk",
		mcp.WithDescription("Explain why one workload is ranked where it is by what_to_fix_first, and how to make it safer. "+
			"Returns its rank and score with the points for each signal (severity, loaded, exposure, blast radius, fixable), "+
			"the objects behind its exposure and blast radius, the vulnerability reports read, every finding (a page at a time, most urgent first), "+
			fmt.Sprintf("and hardening suggestions from its runtime container profiles (the same as get_configuration_drift, for every container; at most %d profiles). ", explainMaxProfiles)+
			"Read-only; it never starts a scan and never applies a suggestion."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("namespace", mcp.Required(), mcp.Description("Namespace of the workload")),
		mcp.WithString("kind", mcp.Required(), mcp.Description("Kind of the workload, as what_to_fix_first names it, for example Deployment (case-insensitive)")),
		mcp.WithString("name", mcp.Required(), mcp.Description("Name of the workload")),
		mcp.WithString("min_severity", mcp.Description("Lowest vulnerability severity to consider: Critical, High, Medium, Low, Negligible (default High, as in what_to_fix_first)")),
		mcp.WithString("rank_among", mcp.Description("Rank the workload among the workloads of its namespace or of the whole cluster: namespace or cluster (default cluster, as what_to_fix_first without a namespace)")),
		mcp.WithString("exposure", mcp.Description("Rank only workloads with these exposure values, comma-separated: external, open, unknown, isolated, as in what_to_fix_first (optional)")),
		mcp.WithBoolean("loaded_only", mcp.Description("Count only findings whose package is loaded at runtime, or not known to be unused, as in what_to_fix_first (optional)")),
		mcp.WithBoolean("fixable_only", mcp.Description("Count only findings with a fixed version, as in what_to_fix_first (optional)")),
		mcp.WithBoolean("include_controls", mcp.Description(includeControlsDescription+", as in what_to_fix_first")),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("How many findings to return, 1 to %d (default %d). Counts always cover every finding.", explainMaxLimit, explainDefaultLimit))),
		mcp.WithNumber("offset", mcp.Description("How many findings to skip; pass the previous answer's next_offset (default 0)")),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok && request.Params.Arguments != nil {
			// Treating another JSON shape as no arguments would drop the
			// caller's filters, as toolHandler says.
			return mcpToolError(ErrCodeInvalidArgument, "arguments must be a JSON object", nil), nil
		}
		if args == nil {
			args = map[string]any{}
		}
		var w vulnexposure.Workload
		for _, a := range []struct {
			name string
			dst  *string
		}{{"namespace", &w.Namespace}, {"kind", &w.Kind}, {"name", &w.Name}} {
			v, toolErr := mcpRequiredStringArg(args, a.name)
			if toolErr != nil {
				return toolErr, nil
			}
			*a.dst = v
		}
		minSeverity := vulnexposure.SeverityHigh
		rawSeverity, toolErr := mcpStringArg(args, "min_severity")
		if toolErr != nil {
			return toolErr, nil
		}
		if rawSeverity != "" {
			minSeverity = vulnexposure.ParseSeverity(rawSeverity)
			if minSeverity == vulnexposure.SeverityUnknown {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("min_severity must be one of Critical, High, Medium, Low, Negligible (got %q)", rawSeverity), map[string]any{"argument": "min_severity", "supported_values": []string{"Critical", "High", "Medium", "Low", "Negligible"}}), nil
			}
		}
		rankAmong, toolErr := mcpStringArg(args, "rank_among")
		if toolErr != nil {
			return toolErr, nil
		}
		switch strings.ToLower(rankAmong) {
		case "", rankScopeCluster:
			rankAmong = rankScopeCluster
		case rankScopeNamespace:
			rankAmong = rankScopeNamespace
		default:
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("rank_among must be namespace or cluster (got %q)", rankAmong), map[string]any{"argument": "rank_among", "supported_values": []string{rankScopeNamespace, rankScopeCluster}}), nil
		}
		exposureFilter, toolErr := exposureFilterArg(args)
		if toolErr != nil {
			return toolErr, nil
		}
		loadedOnly, toolErr := mcpBoolArg(args, "loaded_only")
		if toolErr != nil {
			return toolErr, nil
		}
		fixableOnly, toolErr := mcpBoolArg(args, "fixable_only")
		if toolErr != nil {
			return toolErr, nil
		}
		includeControls, toolErr := mcpBoolArg(args, "include_controls")
		if toolErr != nil {
			return toolErr, nil
		}
		filters := rankingFilters{exposure: exposureFilter, loadedOnly: loadedOnly, fixableOnly: fixableOnly, includeControls: includeControls}
		limit, toolErr := boundedIntArg(args, "limit", explainDefaultLimit, 1, explainMaxLimit)
		if toolErr != nil {
			return toolErr, nil
		}
		offset, present, toolErr := mcpIntArg(args, "offset")
		if toolErr != nil {
			return toolErr, nil
		}
		if present && offset < 0 {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("offset must be 0 or more (got %d)", offset), map[string]any{"argument": "offset", "minimum": 0}), nil
		}

		params := url.Values{
			"namespace":    {w.Namespace},
			"kind":         {strings.ToLower(w.Kind)},
			"name":         {w.Name},
			"min_severity": {fmt.Sprint(minSeverity)},
			"rank_among":   {rankAmong},
			"exposure":     {strings.Join(exposureFilter, ",")},
			"loaded_only":  {strconv.FormatBool(loadedOnly)},
			"fixable_only": {strconv.FormatBool(fixableOnly)},
			"limit":        {strconv.Itoa(limit)},
			"offset":       {strconv.Itoa(offset)},
		}
		if includeControls {
			params.Set("include_controls", "true")
		}
		return ksServer.doAnalysis(ctx, "explain_workload_risk", params, func(ctx context.Context) *mcp.CallToolResult {
			return ksServer.explainWorkloadRisk(ctx, w, minSeverity, rankAmong, filters, limit, offset)
		}), nil
	})
}

func (ksServer *KubescapeMcpserver) explainWorkloadRisk(ctx context.Context, want vulnexposure.Workload, minSeverity vulnexposure.Severity, rankAmong string, filters rankingFilters, limit, offset int) *mcp.CallToolResult {
	scope := ""
	if rankAmong == rankScopeNamespace {
		scope = want.Namespace
	}
	// Every finding is kept, so the answer can page through them.
	r, toolErr := ksServer.rankStoredVulnerabilities(ctx, scope, minSeverity, filters, int(^uint(0)>>1))
	if toolErr != nil {
		return toolErr
	}

	reports, w, found := workloadReports(r.manifests, r.summaries, want)
	if !found && filters.includeControls {
		// A workload with no vulnerability report is known from its
		// configuration scan summary alone, ranked or not.
		if cw, ok := r.controls.lookup(want); ok {
			w, found, reports = cw, true, []explainReport{}
		}
	}
	if !found && r.configSummaryErr != nil {
		// The workload may be known only through a configuration scan
		// summary that could not be read.
		return mcpToolError(classifyScanError(r.configSummaryErr),
			fmt.Sprintf("no stored vulnerability report names workload %s %s/%s, and WorkloadConfigurationScanSummary objects could not be listed (%v), so a workload known only through its configuration scan cannot be found", want.Kind, want.Namespace, want.Name, r.configSummaryErr),
			map[string]any{"namespace": want.Namespace, "kind": want.Kind, "name": want.Name, "resource_type": "WorkloadConfigurationScanSummary"})
	}
	if !found && r.summaryErr != nil {
		// The workload may be known only through a summary that could not
		// be read: that is not proof it has no report.
		return mcpToolError(classifyScanError(r.summaryErr),
			fmt.Sprintf("no stored vulnerability report names workload %s %s/%s, and VulnerabilityManifestSummary objects could not be listed (%v), so a workload known only through its summary cannot be found", want.Kind, want.Namespace, want.Name, r.summaryErr),
			map[string]any{"namespace": want.Namespace, "kind": want.Kind, "name": want.Name, "resource_type": "VulnerabilityManifestSummary"})
	}
	if !found {
		return mcpToolError(ErrCodeResourceNotFound,
			fmt.Sprintf("no stored vulnerability report or VulnerabilityManifestSummary names workload %s %s/%s; what_to_fix_first and list_vulnerability_manifests (level workload) list the workloads Kubescape has reports for", want.Kind, want.Namespace, want.Name),
			map[string]any{"namespace": want.Namespace, "kind": want.Kind, "name": want.Name})
	}

	result := rankingPreamble(scope, minSeverity, filters)
	resultScope := map[string]any{"rank_among": scopeName(scope), "min_severity": minSeverity.String()}
	filters.addTo(resultScope)
	result["scope"] = resultScope
	result["workload"] = map[string]string{"namespace": w.Namespace, "kind": w.Kind, "name": w.Name}
	result["evidence"] = map[string]any{"vulnerability_reports": reports}
	warnings := append(append([]string(nil), r.notes...), r.warnings...)
	if filters.includeControls {
		// This workload's own count, not the scope's.
		result["accepted_controls"] = r.controls.accepted[w]
	}

	var ranked *prioritize.RankedWorkload
	for i := range r.ranked {
		if r.ranked[i].Workload == w {
			ranked = &r.ranked[i]
			break
		}
	}
	if ranked == nil {
		// It has reports but is not ranked: say why, rather than guessing.
		reason := belowSeverityReason(r, w, minSeverity)
		if len(reports) == 0 {
			// Known from its configuration scan summary alone.
			reason = fmt.Sprintf("it has no stored vulnerability report, and none of its configuration controls fails at %s or above that no exception covers; lower min_severity to include less severe ones", minSeverity)
		}
		if why, ok := r.staleControls[w]; ok && len(reports) == 0 {
			reason = why
		}
		if missing := missingSummaryImages(reports); len(missing) > 0 {
			reason = fmt.Sprintf("the image report its VulnerabilityManifestSummary names is not stored (%s), so it has no findings to rank", strings.Join(missing, ", "))
		}
		if why, ok := r.filteredOut[w]; ok {
			reason = why + "; call again without that filter to see its rank"
		}
		if r.c != nil {
			for _, u := range r.c.unresolvedWorkloads {
				if u == w {
					reason = "its pod template could not be resolved live, so its exposure and permissions are not known and it is not ranked"
					if why := r.c.workloadGetErrors[w]; why != "" {
						reason += ": " + why
					}
				}
			}
		}
		result["rank"] = nil
		result["not_ranked_because"] = reason
		result["total"], result["returned"], result["truncated"] = 0, 0, false
		result["items"] = []any{}
		if len(warnings) > 0 {
			result["warnings"] = warnings
		}
		return marshalToolResult(result)
	}

	result["rank"] = ranked.Rank
	result["ranked_workloads"] = len(r.ranked)
	result["score"] = ranked.Score
	findings := ranked.TopFindings
	best := findings[0]
	result["score_breakdown"] = map[string]any{
		"finding": breakdownFinding(best.Finding),
		"points":  prioritize.ScorePoints(best.Finding, prioritize.Exposure(ranked.Exposure.Value), prioritize.BlastRadius(ranked.BlastRadius.Value), prioritize.DefaultWeights()),
	}
	result["exposure"] = ranked.Exposure
	result["blast_radius"] = ranked.BlastRadius
	byLoaded := map[string]int{}
	for _, f := range findings {
		// A failing control is not a package, so it has no loaded state to
		// count (counts.controls has it).
		if f.Kind != prioritize.FindingKindControl {
			byLoaded[string(f.Loaded)]++
		}
	}
	result["findings"] = map[string]any{"counts": ranked.Counts, "by_loaded": byLoaded}

	hardening, hardeningWarnings := ksServer.hardeningSuggestions(ctx, r.c, w)
	result["hardening"] = hardening
	warnings = append(warnings, hardeningWarnings...)

	result["total"] = len(findings)
	page := []prioritize.ScoredFinding{}
	if offset < len(findings) {
		page = findings[offset:min(offset+limit, len(findings))]
	}
	result["returned"] = len(page)
	result["truncated"] = offset+len(page) < len(findings)
	if offset+len(page) < len(findings) {
		result["next_offset"] = offset + len(page)
	}
	result["items"] = page
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return marshalToolResult(result)
}

// explainReport is one vulnerability report the answer read.
type explainReport struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Kind is filtered (only the packages loaded at runtime), not_filtered
	// (a workload report that is not filtered) or image (the image's full
	// report).
	Kind       string `json:"kind"`
	Container  string `json:"container,omitempty"`
	Completion string `json:"completion,omitempty"`
	// Via names the VulnerabilityManifestSummary that links the workload to
	// an image report, when the workload has no report of its own.
	Via string `json:"via,omitempty"`
	// Missing is true when that summary names an image report that is not
	// stored.
	Missing bool `json:"missing,omitempty"`
}

// workloadReports returns the reports of the workload named by want, and
// the workload as the reports name it. A container with a report of its own
// lists it, and the image report a filtered report was paired with. A
// container without one, which kubevuln links to its image's report only
// through a VulnerabilityManifestSummary (relevancy off, or its runtime
// profile not ready yet), lists that image report with the summary as via.
func workloadReports(items []storagev1beta1.VulnerabilityManifest, summaries []storagev1beta1.VulnerabilityManifestSummary, want vulnexposure.Workload) ([]explainReport, vulnexposure.Workload, bool) {
	matches := func(mw vulnexposure.Workload) bool {
		return mw.Namespace == want.Namespace && mw.Name == want.Name && strings.EqualFold(mw.Kind, want.Kind)
	}
	var w vulnexposure.Workload
	found := false
	images := map[string]bool{}
	covered := map[string]bool{}
	var out []explainReport
	for i := range items {
		m := &items[i]
		mw, isWorkload := workloadFromManifest(m)
		if !isWorkload || !matches(mw) {
			continue
		}
		w, found = mw, true
		container := m.Annotations[manifestContainerAnnotation]
		covered[container] = true
		kind := "not_filtered"
		if m.Labels[manifestContextLabel] == manifestContextFiltered {
			kind = "filtered"
			if id := m.Annotations[manifestImageIDAnnotation]; id != "" {
				images[id] = true
			}
		}
		out = append(out, explainReport{Namespace: m.Namespace, Name: m.Name, Kind: kind, Container: container, Completion: m.Annotations[manifestCompletionAnnot]})
	}
	// A filtered report is paired with one full report of its image, picked
	// as findingsFromManifests picks it: when two full reports name the same
	// image (the same digest pulled under two tags, say), the later one.
	fullByImage := map[string]*storagev1beta1.VulnerabilityManifest{}
	for i := range items {
		m := &items[i]
		if _, isWorkload := workloadFromManifest(m); isWorkload {
			continue
		}
		if id := m.Annotations[manifestImageIDAnnotation]; id != "" {
			fullByImage[id] = m
		}
	}
	for id := range images {
		if m := fullByImage[id]; m != nil {
			out = append(out, explainReport{Namespace: m.Namespace, Name: m.Name, Kind: "image"})
		}
	}
	stored := make(map[string]bool, len(items))
	for i := range items {
		stored[items[i].Namespace+"/"+items[i].Name] = true
	}
	// A container without a report of its own is ranked from the image
	// report the first of its summaries with a stored report names, as
	// findingsFromManifests does. Only when none of them names a stored
	// report is the first one's missing report the evidence.
	viaSummary := map[string]explainReport{}
	for i := range summaries {
		s := &summaries[i]
		sw, isWorkload := workloadFromWlidAnnotation(s.Annotations)
		container := s.Annotations[manifestContainerAnnotation]
		if !isWorkload || !matches(sw) || covered[container] {
			continue
		}
		if !found {
			w, found = sw, true
		}
		ref := s.Spec.Vulnerabilities.ImageVulnerabilitiesObj
		report := explainReport{
			Namespace: ref.Namespace, Name: ref.Name, Kind: "image", Container: container,
			Via:     fmt.Sprintf("VulnerabilityManifestSummary %s/%s", s.Namespace, s.Name),
			Missing: ref.Name == "" || !stored[ref.Namespace+"/"+ref.Name],
		}
		if !report.Missing {
			covered[container] = true
			viaSummary[container] = report
			continue
		}
		if _, seen := viaSummary[container]; !seen {
			viaSummary[container] = report
		}
	}
	for _, r := range viaSummary {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Container < out[j].Container
	})
	return out, w, found
}

// missingSummaryImages names the image reports that a summary points to and
// that are not stored.
func missingSummaryImages(reports []explainReport) []string {
	var out []string
	for _, r := range reports {
		if r.Missing {
			out = append(out, fmt.Sprintf("%s/%s, named by %s", r.Namespace, r.Name, strings.TrimPrefix(r.Via, "VulnerabilityManifestSummary ")))
		}
	}
	return out
}

// explainHardening is the hardening part of the answer: one entry per
// container profile, with get_configuration_drift's suggestions.
type explainHardening struct {
	Profiles []explainProfileHardening `json:"profiles"`
	// Note says why there are no suggestions, when there are none.
	Note string `json:"note,omitempty"`
}

type explainProfileHardening struct {
	Container string `json:"container,omitempty"`
	Profile   string `json:"profile"`
	// Image is the image the profile was recorded for.
	Image       string              `json:"image,omitempty"`
	Status      string              `json:"status,omitempty"`
	Completion  string              `json:"completion,omitempty"`
	Suggestions []explainSuggestion `json:"suggestions"`
	// Note explains an empty or partial list of suggestions.
	Note string `json:"note,omitempty"`
}

type explainSuggestion struct {
	Path  string `json:"path"`
	Value string `json:"value"`
}

// hardeningSuggestions reads the workload's container profiles, which
// node-agent labels with the workload's kind and name, and compares each
// with the live workload, as get_configuration_drift does. Nothing is
// applied. A profile that cannot be read is a warning, not a failure.
func (ksServer *KubescapeMcpserver) hardeningSuggestions(ctx context.Context, c *exposureCorrelation, w vulnexposure.Workload) (explainHardening, []string) {
	out := explainHardening{Profiles: []explainProfileHardening{}}
	obj := c.workloadObjects[w]
	if obj == nil {
		out.Note = "the workload could not be read live, so it cannot be compared with its container profiles"
		return out, nil
	}
	manifest, err := json.Marshal(obj)
	if err != nil {
		out.Note = fmt.Sprintf("the workload could not be encoded for the comparison: %v", err)
		return out, nil
	}
	ksClient, err := ksServer.getKsClient()
	if err != nil {
		out.Note = fmt.Sprintf("Kubescape storage could not be reached, so container profiles were not read: %v", err)
		return out, nil
	}
	selector := labels.SelectorFromSet(labels.Set{
		helpersv1.RelatedKindMetadataKey: w.Kind,
		helpersv1.RelatedNameMetadataKey: w.Name,
	}).String()
	list, err := ksClient.ContainerProfiles(w.Namespace).List(ctx, metav1.ListOptions{LabelSelector: selector, Limit: explainMaxProfiles})
	switch {
	case apierrors.IsForbidden(err):
		out.Note = fmt.Sprintf("container profiles could not be listed in namespace %q (forbidden), so no hardening is suggested", w.Namespace)
		return out, nil
	case err != nil:
		out.Note = "container profiles could not be listed, so no hardening is suggested"
		return out, []string{fmt.Sprintf("listing container profiles for %s/%s (%s): %v", w.Namespace, w.Kind, w.Name, err)}
	}
	if len(list.Items) == 0 {
		out.Note = "no container profile is stored for this workload; node-agent records one per container while the workload runs, when runtime profiling is enabled"
		return out, nil
	}
	var warnings []string
	if list.Continue != "" {
		warnings = append(warnings, fmt.Sprintf("workload %s/%s (%s) may have more than %d container profiles; only the first %d were read", w.Namespace, w.Kind, w.Name, explainMaxProfiles, explainMaxProfiles))
	}
	for _, item := range list.Items {
		h := explainProfileHardening{Profile: item.Name, Container: item.Labels[helpersv1.ContainerNameMetadataKey], Suggestions: []explainSuggestion{}}
		// A list returns metadata only: read the profile for its content.
		profile, err := ksClient.ContainerProfiles(w.Namespace).Get(ctx, item.Name, metav1.GetOptions{})
		if err != nil {
			h.Note = "the profile could not be read"
			warnings = append(warnings, fmt.Sprintf("reading container profile %s/%s: %v", w.Namespace, item.Name, err))
			out.Profiles = append(out.Profiles, h)
			continue
		}
		h.Image = profile.Spec.ImageTag
		h.Status = profile.Annotations[helpersv1.StatusMetadataKey]
		h.Completion = profile.Annotations[helpersv1.CompletionMetadataKey]
		// The comparison needs to know which container the profile describes;
		// when it cannot, it returns nothing, which must not read as "no drift".
		liveImage, note := profileTarget(obj, w.Kind, h.Container)
		if note == "" {
			note = profileImageNote(profile.Spec.ImageTag, profile.Spec.ImageID, liveImage, h.Container)
		}
		if note != "" {
			h.Note = note
			out.Profiles = append(out.Profiles, h)
			continue
		}
		for _, fix := range fixhandler.DetectProfileDrift(manifest, profile, w.Kind, h.Container, 0) {
			h.Suggestions = append(h.Suggestions, explainSuggestion{Path: fix.FixPath.Path, Value: fix.FixPath.Value})
		}
		if fixhandler.ProfileMarkedIncomplete(profile) {
			h.Note = "the profile is not complete: a read-only root filesystem and dropping ALL capabilities are not suggested, and the capabilities suggested for dropping are those the container has not used so far"
		}
		out.Profiles = append(out.Profiles, h)
	}
	sort.Slice(out.Profiles, func(i, j int) bool { return out.Profiles[i].Profile < out.Profiles[j].Profile })
	return out, warnings
}

// profileTarget finds the live container a profile is compared with and
// returns its image, or a note that says why the profile cannot be compared.
// The comparison (fixhandler.DetectProfileDrift) finds the profile's
// container by the name in its kubescape.io/workload-container-name label,
// or, without that label, only when the workload has exactly one regular
// container.
func profileTarget(obj map[string]any, kind, container string) (image, note string) {
	podSpecPath := []string{"spec", "template", "spec"}
	switch strings.ToLower(kind) {
	case "pod":
		podSpecPath = []string{"spec"}
	case "cronjob":
		podSpecPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	}
	names := map[string][]string{}
	images := map[string]string{}
	for _, list := range []string{"containers", "initContainers"} {
		items, _, _ := unstructured.NestedSlice(obj, append(append([]string(nil), podSpecPath...), list)...)
		for _, item := range items {
			if c, ok := item.(map[string]any); ok {
				cname, _ := c["name"].(string)
				names[list] = append(names[list], cname)
				if _, seen := images[cname]; !seen {
					images[cname], _ = c["image"].(string)
				}
			}
		}
	}
	if container == "" {
		if n := len(names["containers"]); n != 1 {
			return "", fmt.Sprintf("the profile does not name its container (no %s label) and the workload has %d containers, so it was not compared", helpersv1.ContainerNameMetadataKey, n)
		}
		return images[names["containers"][0]], ""
	}
	if !slices.Contains(names["containers"], container) && !slices.Contains(names["initContainers"], container) {
		return "", fmt.Sprintf("the profile is for container %q, which the workload does not have now (it may have changed since the profile was recorded), so it was not compared", container)
	}
	return images[container], ""
}

// profileImageNote says why a profile's observations may not describe the
// live container, or returns "" when the profile was recorded for the image
// the container runs now. During a rollout, storage keeps the profiles of
// the old pod template, which may come from another image: what that image
// did not do says nothing about the new one.
func profileImageNote(profileImage, profileImageID, liveImage, container string) string {
	switch {
	case profileImage == "":
		return "the profile does not record the image it was learned from, so it may describe an earlier version of the workload; it was not compared"
	case liveImage == "":
		return fmt.Sprintf("container %q names no image in the live workload, so it is not known whether the profile describes it; it was not compared", container)
	case normalizedImage(profileImage) != normalizedImage(liveImage):
		return fmt.Sprintf("the profile was recorded for image %q, but the container now runs %q (a rollout may be in progress, or the new image has not been profiled yet), so it was not compared", profileImage, liveImage)
	case imageTagMayBeRewritten(profileImage) && !sameDigest(profileImageID, profileImage, liveImage):
		return fmt.Sprintf("the profile's image %q may have been learned from another image: node-agent versions before kubescape/node-agent#1286 record \"index.docker.io\" anywhere in an image name as \"docker.io\", so two images can be recorded the same way; it was not compared (an image pinned by digest is compared by its digest)", profileImage)
	}
	return ""
}

// imageTagMayBeRewritten says whether a profile's imageTag can name another
// image than the one it was learned from. node-agent recorded an image as its
// full name with the first "index.docker.io" written as "docker.io", wherever
// it was (normalizeImageName before kubescape/node-agent#1286, which renames
// only the registry; profiles recorded earlier keep their tags). A Docker Hub
// image's full name starts with "index.docker.io/", so it is recorded as
// "docker.io/..." with the rest as written, and no other image is recorded
// that way. Any other tag with "docker.io" in it, "index.docker.io/..."
// included (recorded from "index.index.docker.io/..."), may come from an
// image that had "index.docker.io" there.
func imageTagMayBeRewritten(tag string) bool {
	return !strings.HasPrefix(tag, "docker.io/") && strings.Contains(tag, "docker.io")
}

// sameDigest says whether the live image is pinned by the digest the
// profile was learned from: the digest its imageID, as the container
// runtime reported it, ends with, or, without an imageID, the digest its
// recorded image ends with. A digest names an image's contents, whatever
// name they had.
func sameDigest(profileImageID, profileImage, liveImage string) bool {
	ref, err := name.NewDigest(liveImage)
	if err != nil {
		return false
	}
	recorded := profileImageID
	if recorded == "" {
		recorded = profileImage
	}
	digest := ref.DigestStr()
	return recorded == digest || strings.HasSuffix(recorded, "@"+digest)
}

// normalizedImage writes an image reference the way node-agent records it in
// a profile's imageTag: with its registry and tag, docker.io for Docker Hub.
// Only the registry is renamed, so a repository or tag that contains
// "index.docker.io" stays as it is and names another image.
func normalizedImage(image string) string {
	ref, err := name.ParseReference(image)
	if err != nil {
		return image
	}
	registry := ref.Context().RegistryStr()
	if registry == name.DefaultRegistry {
		registry = "docker.io"
	}
	separator := ":"
	if _, ok := ref.(name.Digest); ok {
		separator = "@"
	}
	return registry + "/" + ref.Context().RepositoryStr() + separator + ref.Identifier()
}

// breakdownFinding names the finding the score comes from, with the fields
// that tell it apart from other copies of the package.
func breakdownFinding(f prioritize.Finding) map[string]string {
	out := map[string]string{"id": f.ID}
	if f.Kind != prioritize.FindingKindControl {
		out["package"] = f.Package
	}
	for k, v := range map[string]string{"kind": f.Kind, "version": f.Version, "package_type": f.Type, "purl": f.PURL, "container": f.Container} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// belowSeverityReason says why a workload with reports has no finding at or
// above minSeverity: lowering min_severity helps only when a lower supported
// value would admit one of its findings.
func belowSeverityReason(r *storedRanking, w vulnexposure.Workload, minSeverity vulnexposure.Severity) string {
	known, _ := findingsFromManifests(r.manifests, r.summaries, w.Namespace, vulnexposure.SeverityNegligible)
	if len(known[w]) > 0 {
		return fmt.Sprintf("none of its stored vulnerabilities is %s or more severe; lower min_severity to include them", minSeverity)
	}
	all, _ := findingsFromManifests(r.manifests, r.summaries, w.Namespace, vulnexposure.SeverityUnknown)
	if len(all[w]) > 0 {
		return "none of its stored vulnerabilities has a known severity, so none reaches any min_severity"
	}
	return "its stored vulnerability reports list no vulnerabilities"
}
