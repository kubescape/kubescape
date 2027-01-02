package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
)

const (
	whatToFixFirstDefaultLimit       = 10
	whatToFixFirstMaxLimit           = 50
	whatToFixFirstDefaultTopFindings = 3
	whatToFixFirstMaxTopFindings     = 20

	// The labels and annotations kubevuln writes on a VulnerabilityManifest.
	manifestContextLabel        = "kubescape.io/context"
	manifestContextFiltered     = "filtered"
	manifestImageIDAnnotation   = "kubescape.io/image-id"
	manifestContainerAnnotation = "kubescape.io/workload-container-name"
	manifestCompletionAnnot     = "kubescape.io/completion"
	manifestCompletionComplete  = "complete"
	// manifestProfileStatusAnnot is the kubescape.io/status the container's
	// profile had when kubevuln made the filtered report from it
	// (kubescape/kubevuln#1311); storage's list_vulnerabilities_in_manifest
	// reads the same annotation.
	manifestProfileStatusAnnot = "kubescape.io/profile-status"
	profileStatusCompleted     = "completed"

	loadedReasonRelevancyOff = "the workload's report is not filtered (relevancy is off), so Kubescape does not know which packages are loaded"
	loadedReasonImageOnly    = "Kubescape has only the image's full report for this container (relevancy is off, or its runtime profile is not ready yet), so it does not know which packages are loaded"
	loadedReasonProfiling    = "the report does not show that it was made from this container's completed runtime profile, so a package not seen loaded yet may still be loaded"
	loadedReasonScanVersion  = "the filtered and full reports were generated with different scanner or vulnerability database versions"
	loadedReasonPURL         = "the reports list different PURLs for this package or at least one is missing, so the package cannot be matched confidently"
)

const whatToFixFirstNote = "The score adds points per signal (proposal Fix What Matters, section 7.3). " +
	"A workload's score is its most urgent finding's score. Signals use only data Kubescape already stored or could read with the caller's permissions; " +
	"\"unknown\" gets middle points and says why. The ranking is a prioritisation aid, not proof that a vulnerability is exploitable."

func createWhatToFixFirstTool(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool("what_to_fix_first",
		mcp.WithDescription("Answer \"what should I fix first, and why?\" for the vulnerabilities Kubescape has already stored. "+
			"Ranks workloads by their most urgent vulnerability, scoring each one on five signals: severity; loaded (is the vulnerable package loaded at runtime, from the filtered report); "+
			"exposure (reachable from outside the cluster, from other namespaces, or isolated); blast radius (what the workload's ServiceAccount can do); and fixable (does a fixed version exist). "+
			"Each workload says why it is ranked where it is. Read-only; it never starts a scan. Use namespace, min_severity, exposure, loaded_only and fixable_only to narrow the answer rather than raising limit."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("namespace", mcp.Description("Only rank workloads in this namespace (optional; omit for the whole cluster)")),
		mcp.WithString("min_severity", mcp.Description("Lowest vulnerability severity to consider: Critical, High, Medium, Low, Negligible (default High)")),
		mcp.WithString("exposure", mcp.Description("Only rank workloads with these exposure values, comma-separated: external, open, unknown, isolated (optional)")),
		mcp.WithBoolean("loaded_only", mcp.Description("Only count findings whose package is loaded at runtime; \"unknown\" is kept because it is not proof the package is unused (optional)")),
		mcp.WithBoolean("fixable_only", mcp.Description("Only count findings with a fixed version (optional)")),
		mcp.WithBoolean("include_controls", mcp.Description(includeControlsDescription)),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("How many workloads to return, 1 to %d (default %d)", whatToFixFirstMaxLimit, whatToFixFirstDefaultLimit))),
		mcp.WithNumber("top_findings", mcp.Description(fmt.Sprintf("How many findings to list per workload, 0 to %d (default %d). Counts always cover every finding.", whatToFixFirstMaxTopFindings, whatToFixFirstDefaultTopFindings))),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok && request.Params.Arguments != nil {
			return mcpToolError(ErrCodeInvalidArgument, "arguments must be a JSON object", nil), nil
		}
		if args == nil {
			args = map[string]any{}
		}
		return ksServer.callWhatToFixFirst(ctx, args), nil
	})
}

// callWhatToFixFirst validates the what_to_fix_first arguments and answers.
// The MCP tool and the CLI's prioritize command both go through it, so they
// accept the same arguments and give the same answer.
func (ksServer *KubescapeMcpserver) callWhatToFixFirst(ctx context.Context, args map[string]any) *mcp.CallToolResult {
	return ksServer.callWhatToFixFirstScoped(ctx, args, false)
}

// callWhatToFixFirstScoped answers what_to_fix_first. With every, the answer
// lists every ranked workload and every one of its findings, for a caller that
// needs the whole scope (a SARIF report): limit and top_findings are refused.
func (ksServer *KubescapeMcpserver) callWhatToFixFirstScoped(ctx context.Context, args map[string]any, every bool) *mcp.CallToolResult {
	if every {
		for _, name := range []string{"limit", "top_findings"} {
			if _, ok := args[name]; ok {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("%s does not apply: the answer lists every workload and finding in scope", name), map[string]any{"argument": name})
			}
		}
	}
	namespace, toolErr := mcpStringArg(args, "namespace")
	if toolErr != nil {
		return toolErr
	}
	minSeverity := vulnexposure.SeverityHigh
	rawSeverity, toolErr := mcpStringArg(args, "min_severity")
	if toolErr != nil {
		return toolErr
	}
	if rawSeverity != "" {
		minSeverity = vulnexposure.ParseSeverity(rawSeverity)
		if minSeverity == vulnexposure.SeverityUnknown {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("min_severity must be one of Critical, High, Medium, Low, Negligible (got %q)", rawSeverity), map[string]any{"argument": "min_severity", "supported_values": []string{"Critical", "High", "Medium", "Low", "Negligible"}})
		}
	}
	limit, toolErr := boundedIntArg(args, "limit", whatToFixFirstDefaultLimit, 1, whatToFixFirstMaxLimit)
	if toolErr != nil {
		return toolErr
	}
	topFindings, toolErr := boundedIntArg(args, "top_findings", whatToFixFirstDefaultTopFindings, 0, whatToFixFirstMaxTopFindings)
	if toolErr != nil {
		return toolErr
	}
	if every {
		limit, topFindings = math.MaxInt, math.MaxInt
	}
	exposureFilter, toolErr := exposureFilterArg(args)
	if toolErr != nil {
		return toolErr
	}
	loadedOnly, toolErr := mcpBoolArg(args, "loaded_only")
	if toolErr != nil {
		return toolErr
	}
	fixableOnly, toolErr := mcpBoolArg(args, "fixable_only")
	if toolErr != nil {
		return toolErr
	}
	includeControls, toolErr := mcpBoolArg(args, "include_controls")
	if toolErr != nil {
		return toolErr
	}

	params := url.Values{
		"namespace":    {namespace},
		"min_severity": {fmt.Sprint(minSeverity)},
		"exposure":     {strings.Join(exposureFilter, ",")},
		"loaded_only":  {strconv.FormatBool(loadedOnly)},
		"fixable_only": {strconv.FormatBool(fixableOnly)},
		"limit":        {strconv.Itoa(limit)},
		"top_findings": {strconv.Itoa(topFindings)},
	}
	if includeControls {
		params.Set("include_controls", "true")
	}
	return ksServer.doAnalysis(ctx, "what_to_fix_first", params, func(ctx context.Context) *mcp.CallToolResult {
		return ksServer.whatToFixFirst(ctx, namespace, minSeverity, rankingFilters{exposure: exposureFilter, loadedOnly: loadedOnly, fixableOnly: fixableOnly, includeControls: includeControls}, limit, topFindings)
	})
}

// exposureFilterArg reads the optional comma-separated exposure argument and
// returns the values in the order given, without duplicates. An empty
// argument means no filter.
func exposureFilterArg(args map[string]any) ([]string, *mcp.CallToolResult) {
	raw, toolErr := mcpStringArg(args, "exposure")
	if toolErr != nil {
		return nil, toolErr
	}
	if raw == "" {
		return nil, nil
	}
	supported := []string{string(prioritize.ExposureExternal), string(prioritize.ExposureOpen), string(prioritize.ExposureUnknown), string(prioritize.ExposureIsolated)}
	seen := map[string]bool{}
	var values []string
	for _, part := range strings.Split(raw, ",") {
		v := strings.ToLower(strings.TrimSpace(part))
		if !slices.Contains(supported, v) {
			return nil, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("exposure must be a comma-separated list of external, open, unknown, isolated (got %q)", raw),
				map[string]any{"argument": "exposure", "supported_values": supported})
		}
		if !seen[v] {
			seen[v] = true
			values = append(values, v)
		}
	}
	return values, nil
}

// exposureForRanking scores only what is confirmed. The exposure tool reports
// the union of every possible path for a StatefulSet with no live Pods; here a
// path that only one PodIndexLabel generation mode reaches is not evidence of
// external exposure, and an ingress result that depends on that mode is
// unknown unless both modes give the same signal.
func exposureForRanking(c *exposureCorrelation, f vulnexposure.Finding, externalUnknown string) (prioritize.Exposure, []string, string) {
	w := f.Workload
	unconfirmed := c.externalUnconfirmed[w]
	confirmed := make([]exposure.ExposurePath, 0, len(c.externalExposure[w]))
	for _, p := range c.externalExposure[w] {
		if !slices.Contains(unconfirmed, p) {
			confirmed = append(confirmed, p)
		}
	}
	if len(confirmed) == 0 && len(unconfirmed) > 0 && externalUnknown == "" {
		externalUnknown = "a Service or route reaches it in only one of the two ways Kubernetes may label its Pods (with a generated Pod index label, or with the one in its Pod template), which cannot be determined while it has no Pods"
	}
	value, via, why := prioritize.ExposureSignal(f.Exposure, confirmed, externalUnknown)
	if variants := c.statefulSetIngressVariants[w]; len(variants) == 2 {
		v0, _, _ := prioritize.ExposureSignal(variants[0], confirmed, externalUnknown)
		v1, _, _ := prioritize.ExposureSignal(variants[1], confirmed, externalUnknown)
		if v0 != v1 {
			return prioritize.ExposureUnknown, nil, "whether its NetworkPolicies admit traffic depends on which of the two ways Kubernetes may label its Pods applies (with a generated Pod index label, or with the one in its Pod template), which cannot be determined while it has no Pods"
		}
	}
	return value, via, why
}

// boundedIntArg reads an optional integer argument and refuses values
// outside [lo, hi], naming the range so the caller can retry.
func boundedIntArg(args map[string]any, name string, def, lo, hi int) (int, *mcp.CallToolResult) {
	v, present, toolErr := mcpIntArg(args, name)
	if toolErr != nil {
		return 0, toolErr
	}
	if !present {
		return def, nil
	}
	if v < lo || v > hi {
		return 0, mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("%s must be between %d and %d (got %d)", name, lo, hi, v), map[string]any{"argument": name, "minimum": lo, "maximum": hi})
	}
	return v, nil
}

// rankingFilters narrow a ranking, as what_to_fix_first's exposure,
// loaded_only and fixable_only arguments ask.
type rankingFilters struct {
	exposure    []string
	loadedOnly  bool
	fixableOnly bool
	// includeControls adds the workloads' failing configuration controls
	// to their findings (proposal section 7.12).
	includeControls bool
}

const includeControlsDescription = "Also rank the workloads' failing configuration controls (for example C-0016, allow privilege escalation), read from the configuration scan summaries every install stores. " +
	"A control is scored like a vulnerability, by its severity, as loaded and fixable, with the workload's exposure and blast radius; it has kind \"control\" and no package (optional, default false)"

// keep reports whether a finding stays under loaded_only and fixable_only.
// "unknown" stays under loaded_only: it is not proof the package is unused.
func (f rankingFilters) keep(finding prioritize.Finding) bool {
	if f.loadedOnly && finding.Loaded == prioritize.LoadedNo {
		return false
	}
	return !f.fixableOnly || finding.Fixable
}

// addTo adds the filters in use to an answer's scope.
func (f rankingFilters) addTo(scope map[string]any) {
	if len(f.exposure) > 0 {
		scope["exposure"] = f.exposure
	}
	if f.loadedOnly {
		scope["loaded_only"] = true
	}
	if f.fixableOnly {
		scope["fixable_only"] = true
	}
	if f.includeControls {
		scope["include_controls"] = true
	}
}

// storedRanking is the ranking of the stored vulnerabilities in one scope.
// what_to_fix_first and explain_workload_risk share it, so a workload is
// ranked the same way by both.
type storedRanking struct {
	ranked []prioritize.RankedWorkload
	// manifests are the reports the ranking read, and summaries the
	// VulnerabilityManifestSummaries that link a workload to its image's
	// report when it has no report of its own.
	manifests []storagev1beta1.VulnerabilityManifest
	summaries []storagev1beta1.VulnerabilityManifestSummary
	c         *exposureCorrelation
	// filteredOut says, for a workload with findings in scope that the
	// filters left out of the ranking, which filter did.
	filteredOut map[vulnexposure.Workload]string
	// summaryErr is why the VulnerabilityManifestSummaries could not be
	// listed, if they could not: a workload known only through its summary
	// is then missing from summaries.
	summaryErr     error
	missingReports bool
	// controls is what the configuration scan summaries say
	// (include_controls only), and configSummaryErr why they could not be
	// listed, if they could not.
	controls         *controlEvidence
	configSummaryErr error
	// staleControls says, for a workload whose configuration scan summary
	// is older than the live object, why its controls are not ranked.
	staleControls map[vulnexposure.Workload]string
	// notes come from pairing the reports, warnings from the exposure and
	// identity analyses.
	notes, warnings []string
}

// rankStoredVulnerabilities ranks the workloads in namespace (all when
// empty) by their findings at or above minSeverity that the filters keep,
// listing at most topFindings findings per workload. ranked is empty when
// no report names a workload in scope, or the filters leave none.
func (ksServer *KubescapeMcpserver) rankStoredVulnerabilities(ctx context.Context, namespace string, minSeverity vulnexposure.Severity, filters rankingFilters, topFindings int) (*storedRanking, *mcp.CallToolResult) {
	ksClient, err := ksServer.getKsClient()
	if err != nil {
		return nil, mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to connect to Kubescape storage: %v", err), nil)
	}
	k8sClient, err := ksServer.getDynamicK8sClient()
	if err != nil {
		return nil, mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to get k8s client: %v", err), nil)
	}

	// kubevuln stores reports in its own namespace whatever namespace the
	// workload runs in, so list them all and filter by the workload's
	// namespace, which the report's WLID names.
	manifests, err := listExposureManifests(ctx, ksClient.VulnerabilityManifests(""))
	if err != nil {
		return nil, mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list VulnerabilityManifest objects: %v", err), map[string]any{"resource_type": "VulnerabilityManifest"})
	}
	// With relevancy off, and before a container's runtime profile is ready,
	// kubevuln stores only the image's report, which names no workload; the
	// workload's VulnerabilityManifestSummary is what links it to that report.
	var summaryNotes []string
	summaries, summaryErr := listManifestSummaries(ctx, ksClient.VulnerabilityManifestSummaries(""))
	if summaryErr != nil {
		summaries = nil
		summaryNotes = append(summaryNotes, fmt.Sprintf("could not list VulnerabilityManifestSummary objects (%v), so workloads that have only their image's report are not ranked", summaryErr))
	}
	findingsByWorkload, notes, missingReports := findingsWithFullReportIndexer(manifests.Items, summaries, namespace, minSeverity, indexFullReport)
	controls := &controlEvidence{known: map[vulnexposure.Workload]bool{}, accepted: map[vulnexposure.Workload]int{}}
	var configSummaryErr error
	if filters.includeControls {
		// Configuration scan summaries are stored in the workload's own
		// namespace, so a namespaced question lists only that namespace.
		configSummaries, err := listConfigurationSummaries(ctx, ksClient.WorkloadConfigurationScanSummaries(namespace))
		if err != nil {
			configSummaryErr = err
			summaryNotes = append(summaryNotes, fmt.Sprintf("could not list WorkloadConfigurationScanSummary objects (%v), so failing controls are not ranked", err))
		} else {
			controls = controlFindingsFromSummaries(configSummaries, namespace, minSeverity)
			for w, fs := range controls.findings {
				findingsByWorkload[w] = append(findingsByWorkload[w], fs...)
			}
		}
	}
	out := &storedRanking{manifests: manifests.Items, summaries: summaries, filteredOut: map[vulnexposure.Workload]string{}, summaryErr: summaryErr, missingReports: missingReports, controls: controls, configSummaryErr: configSummaryErr, staleControls: map[vulnexposure.Workload]string{}, notes: append(summaryNotes, notes...)}

	// Filter findings before ranking, so counts, total and top_findings all
	// describe what the caller asked to see. A workload left without findings
	// drops out entirely.
	if filters.loadedOnly || filters.fixableOnly {
		for w, findings := range findingsByWorkload {
			kept := make([]prioritize.Finding, 0, len(findings))
			for _, f := range findings {
				if filters.keep(f) {
					kept = append(kept, f)
				}
			}
			if len(kept) == 0 {
				delete(findingsByWorkload, w)
				out.filteredOut[w] = "none of its findings is left by " + filters.findingFilterNames()
			} else {
				findingsByWorkload[w] = kept
			}
		}
	}
	if len(findingsByWorkload) == 0 {
		out.dropStaleControls(ctx, k8sClient.DynamicClient, findingsByWorkload)
		return out, nil
	}

	// The exposure and identity analyses take one vulnerability list per
	// workload; they only need to know which workloads to look at.
	vulnsByWorkload := make(map[vulnexposure.Workload][]storagev1beta1.Vulnerability, len(findingsByWorkload))
	for w, fs := range findingsByWorkload {
		for _, f := range fs {
			vulnsByWorkload[w] = append(vulnsByWorkload[w], storagev1beta1.Vulnerability{VulnerabilityMetadata: storagev1beta1.VulnerabilityMetadata{ID: f.ID, Severity: f.Severity}})
		}
	}
	c, toolErr := correlateExposure(ctx, k8sClient, namespace, vulnsByWorkload, minSeverity)
	if toolErr != nil {
		return nil, toolErr
	}
	out.c = c
	out.dropStaleControls(ctx, k8sClient.DynamicClient, findingsByWorkload)
	externalUnknown := func(w vulnexposure.Workload) string {
		switch {
		case c.externalIncomplete:
			return "Services, Ingresses or Gateway API routes could not all be listed, so an external path may exist that was not seen"
		case c.externalUnclear[w].Any():
			return unclearExposureReason(c.externalUnclear[w])
		}
		return ""
	}
	identities, identityWarnings := correlateWorkloadIdentities(ctx, c.dynClient, vulnsByWorkload, minSeverity, c.workloadObjects, c.workloadGetErrors)

	inputs := make(map[vulnexposure.Workload]*prioritize.WorkloadInput, len(findingsByWorkload))
	for _, f := range c.findings {
		if _, done := inputs[f.Workload]; done || len(findingsByWorkload[f.Workload]) == 0 {
			continue
		}
		in := &prioritize.WorkloadInput{Workload: f.Workload, Findings: findingsByWorkload[f.Workload], Blast: prioritize.BlastUnknown, BlastWhy: "the RBAC analysis did not cover this workload"}
		in.Exposure, in.ExposureVia, in.ExposureWhy = exposureForRanking(c, f, externalUnknown(f.Workload))
		inputs[f.Workload] = in
	}
	for _, id := range identities {
		if in, ok := inputs[id.Workload]; ok {
			in.Blast, in.BlastVia, in.BlastWhy = prioritize.BlastRadiusSignal(id)
		}
	}
	list := make([]prioritize.WorkloadInput, 0, len(inputs))
	for _, in := range inputs {
		// Exposure is a workload signal, so this filter runs after the
		// exposure analysis and before ranking.
		if len(filters.exposure) > 0 && !slices.Contains(filters.exposure, string(in.Exposure)) {
			out.filteredOut[in.Workload] = fmt.Sprintf("its exposure is %s, which the exposure filter (%s) leaves out", in.Exposure, strings.Join(filters.exposure, ","))
			continue
		}
		list = append(list, *in)
	}
	out.ranked = prioritize.Rank(list, prioritize.DefaultWeights(), topFindings)

	// Only warn for failing controls that survived correlation and filtering.
	var unverified []string
	for _, item := range out.ranked {
		w := item.Workload
		if item.Counts.Controls > 0 && controls.scannedAt[w].IsZero() {
			unverified = append(unverified, fmt.Sprintf("%s/%s (%s)", w.Namespace, w.Name, w.Kind))
		}
	}
	if len(unverified) > 0 {
		sort.Strings(unverified)
		out.notes = append(out.notes, "could not verify configuration scan freshness for failing controls: "+strings.Join(unverified, ", "))
	}

	for _, w := range c.unresolvedWorkloads {
		out.warnings = append(out.warnings, fmt.Sprintf("workload %s/%s (%s): could not resolve its pod template live, so it is not ranked", w.Namespace, w.Kind, w.Name))
	}
	out.warnings = append(out.warnings, c.exposureWarnings...)
	out.warnings = append(out.warnings, identityWarnings...)
	for _, e := range append(c.decodeErrs, c.indexErrs...) {
		out.warnings = append(out.warnings, e.Error())
	}
	return out, nil
}

// dropStaleControls checks accepted counts even when there is nothing to rank.
// Do not add these workloads to the exposure or identity analyses.
func (r *storedRanking) dropStaleControls(ctx context.Context, client dynamic.Interface, findingsByWorkload map[vulnexposure.Workload][]prioritize.Finding) {
	var stale, unverified []string
	for w := range r.controls.accepted {
		if _, ok := r.controls.scannedAt[w]; !ok {
			unverified = append(unverified, fmt.Sprintf("%s/%s (%s)", w.Namespace, w.Name, w.Kind))
		}
	}
	for w, scanned := range r.controls.scannedAt {
		var obj map[string]any
		if len(findingsByWorkload[w]) > 0 {
			// Correlation already attempted this lookup, including failed GETs.
			obj = r.c.workloadObjects[w]
		} else if r.controls.accepted[w] > 0 {
			if live, err := getWorkloadObject(ctx, client, w); err == nil {
				obj = live.Object
			}
		} else {
			continue
		}
		created, err := time.Parse(time.RFC3339, stringAt(obj, "metadata", "creationTimestamp"))
		if err != nil {
			// Keep only comparable timestamps for the post-ranking freshness check.
			delete(r.controls.scannedAt, w)
			if r.controls.accepted[w] > 0 {
				unverified = append(unverified, fmt.Sprintf("%s/%s (%s)", w.Namespace, w.Name, w.Kind))
			}
			continue
		}
		if !scanned.Before(created) {
			continue
		}
		kept := findingsByWorkload[w][:0]
		for _, f := range findingsByWorkload[w] {
			if f.Kind != prioritize.FindingKindControl {
				kept = append(kept, f)
			}
		}
		if len(kept) == 0 {
			delete(findingsByWorkload, w)
		} else {
			findingsByWorkload[w] = kept
		}
		delete(r.controls.accepted, w)
		why := fmt.Sprintf("its configuration scan summary was written at %s, before the workload was created at %s, so it describes an earlier workload of the same name; a new configuration scan will update it", scanned.UTC().Format(time.RFC3339), created.UTC().Format(time.RFC3339))
		r.staleControls[w] = why
		stale = append(stale, fmt.Sprintf("%s/%s (%s)", w.Namespace, w.Name, w.Kind))
	}
	if len(unverified) > 0 {
		sort.Strings(unverified)
		r.notes = append(r.notes, "could not verify configuration scan freshness for these workloads; accepted_controls includes their unverified counts: "+strings.Join(unverified, ", "))
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		r.notes = append(r.notes, fmt.Sprintf("the configuration scan summaries of %d workload(s) were written before the workload was created, so their controls are not ranked until a new scan: %s", len(stale), strings.Join(stale, ", ")))
	}
}

// stringAt reads a string field of an unstructured object.
func stringAt(obj map[string]any, fields ...string) string {
	v, _, _ := unstructured.NestedString(obj, fields...)
	return v
}

// findingFilterNames names the finding filters in use, for a message.
func (f rankingFilters) findingFilterNames() string {
	switch {
	case f.loadedOnly && f.fixableOnly:
		return "loaded_only and fixable_only"
	case f.loadedOnly:
		return "loaded_only"
	}
	return "fixable_only"
}

func (ksServer *KubescapeMcpserver) whatToFixFirst(ctx context.Context, namespace string, minSeverity vulnexposure.Severity, filters rankingFilters, limit, topFindings int) *mcp.CallToolResult {
	r, toolErr := ksServer.rankStoredVulnerabilities(ctx, namespace, minSeverity, filters, topFindings)
	if toolErr != nil {
		return toolErr
	}
	warnings := append([]string(nil), r.notes...)

	result := rankingPreamble(namespace, minSeverity, filters)
	// Set this before the empty-result return. A failed summary list can
	// leave no workloads to correlate. Other warnings may only qualify a score.
	if r.summaryErr != nil || r.configSummaryErr != nil || r.missingReports ||
		(r.c != nil && len(r.c.unresolvedWorkloads) > 0) {
		result["incomplete"] = true
	}
	if filters.includeControls {
		result["accepted_controls"] = r.controls.totalAccepted()
		if len(r.staleControls) > 0 {
			// Their controls are left out until a new configuration scan,
			// although they may still fail.
			result["controls_pending_scan"] = len(r.staleControls)
		}
	}
	if r.c != nil && r.c.externalIncomplete {
		// An exposure filter may then keep or drop a workload on an
		// external exposure that was not seen.
		result["external_exposure_incomplete"] = true
	}
	if r.c == nil {
		result["counts"] = map[string]any{"workloads": 0, "by_exposure": map[string]int{}, "by_blast_radius": map[string]int{}}
		result["total"], result["returned"], result["truncated"] = 0, 0, false
		result["items"] = []any{}
		if len(warnings) > 0 {
			result["warnings"] = warnings
		}
		return marshalToolResult(result)
	}

	ranked := r.ranked
	byNamespace := map[string]int{}
	byExposure := map[string]int{}
	byBlast := map[string]int{}
	for _, r := range ranked {
		byNamespace[r.Workload.Namespace]++
		byExposure[r.Exposure.Value]++
		byBlast[r.BlastRadius.Value]++
	}
	result["counts"] = map[string]any{"workloads": len(ranked), "by_exposure": byExposure, "by_blast_radius": byBlast}
	result["total"] = len(ranked)
	shown := ranked
	if len(shown) > limit {
		shown = shown[:limit]
		if namespace == "" && len(byNamespace) > 1 {
			result["narrow_with"] = map[string]any{"namespace": byNamespace}
		}
	}
	result["returned"] = len(shown)
	result["truncated"] = len(shown) < len(ranked)
	items := make([]map[string]any, 0, len(shown))
	for _, r := range shown {
		items = append(items, map[string]any{
			"rank":         r.Rank,
			"score":        r.Score,
			"workload":     map[string]string{"namespace": r.Workload.Namespace, "kind": r.Workload.Kind, "name": r.Workload.Name},
			"exposure":     r.Exposure,
			"blast_radius": r.BlastRadius,
			"findings":     r.Counts,
			"top_findings": r.TopFindings,
		})
	}
	result["items"] = items

	warnings = append(warnings, r.warnings...)
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return marshalToolResult(result)
}

// rankingPreamble is what every ranking answer starts with: its scope, the
// points used, the signal left out and how to read the score.
func rankingPreamble(namespace string, minSeverity vulnexposure.Severity, filters rankingFilters) map[string]any {
	scope := map[string]any{"namespace": scopeName(namespace), "min_severity": minSeverity.String()}
	filters.addTo(scope)
	return map[string]any{
		"scope":            scope,
		"weights":          weightsTable(prioritize.DefaultWeights()),
		"signals_not_used": []map[string]string{{"signal": "exploited", "reason": "known-exploited (KEV) and EPSS data are not stored in the cluster yet, so no finding gets points for it"}},
		"note":             whatToFixFirstNote,
	}
}

// findingsFromManifests turns stored reports into findings per workload,
// keeping only workloads in namespace (all when empty) and vulnerabilities
// at or above minSeverity.
//
// The loaded signal comes from pairing reports. kubevuln writes, per
// workload container, a filtered report (label kubescape.io/context:
// filtered) holding only vulnerabilities in packages loaded at runtime, and,
// per image, a full report with every vulnerability. A vulnerability in the
// full report is "yes" when the filtered report has it, "no" when it does not
// and that report was made from a completed profile, and "unknown" otherwise,
// including when the filtered report was written before runtime profiling
// completed. A vulnerability only the filtered report holds (from a scan with
// a newer database, say) is ranked as "yes". A workload report that is not
// filtered gives "unknown" for all its findings.
//
// A package is the same in both reports when its CVE, name, version, type and
// PURL match (see loadedState).
//
// With relevancy off, and before a container's runtime profile is ready,
// kubevuln stores only the image's full report, which names no workload. The
// workload's VulnerabilityManifestSummary (its WLID and container name, and
// spec.vulnerabilitiesRef.all naming that report) links the two, so a
// workload container with a summary and no report of its own is ranked from
// its image's report, with "unknown" for every finding.
func findingsFromManifests(items []storagev1beta1.VulnerabilityManifest, summaries []storagev1beta1.VulnerabilityManifestSummary, namespace string, minSeverity vulnexposure.Severity) (map[vulnexposure.Workload][]prioritize.Finding, []string) {
	findings, notes, _ := findingsWithFullReportIndexer(items, summaries, namespace, minSeverity, indexFullReport)
	return findings, notes
}

// The final result reports missing image data independently of warning text.
func findingsWithFullReportIndexer(items []storagev1beta1.VulnerabilityManifest, summaries []storagev1beta1.VulnerabilityManifestSummary, namespace string, minSeverity vulnexposure.Severity, buildIndex func(*storagev1beta1.VulnerabilityManifest) fullReportIndex) (map[vulnexposure.Workload][]prioritize.Finding, []string, bool) {
	fullByImage := map[string]*storagev1beta1.VulnerabilityManifest{}
	filteredByImage := map[string]int{}
	for i := range items {
		m := &items[i]
		if w, isWorkload := workloadFromManifest(m); isWorkload {
			if (namespace == "" || w.Namespace == namespace) && m.Labels[manifestContextLabel] == manifestContextFiltered {
				filteredByImage[m.Annotations[manifestImageIDAnnotation]]++
			}
			continue
		}
		if id := m.Annotations[manifestImageIDAnnotation]; id != "" {
			fullByImage[id] = m
		}
	}

	type containerKey struct {
		workload  vulnexposure.Workload
		container string
	}
	out := map[vulnexposure.Workload][]prioritize.Finding{}
	covered := map[containerKey]bool{}
	var missingFull []string
	sharedFullIndexes := map[*storagev1beta1.VulnerabilityManifest]fullReportIndex{}
	for i := range items {
		m := &items[i]
		w, isWorkload := workloadFromManifest(m)
		if !isWorkload || (namespace != "" && w.Namespace != namespace) {
			continue
		}
		container := m.Annotations[manifestContainerAnnotation]
		covered[containerKey{w, container}] = true
		filtered := m.Labels[manifestContextLabel] == manifestContextFiltered

		if !filtered {
			for _, match := range m.Spec.Payload.Matches {
				if f, ok := findingFromMatch(match, minSeverity, container, prioritize.LoadedUnknown); ok {
					f.LoadedReason = loadedReasonRelevancyOff
					out[w] = append(out[w], f)
				}
			}
			continue
		}

		full := fullByImage[m.Annotations[manifestImageIDAnnotation]]
		if full == nil {
			// Only the loaded part is known: rank it, and say the rest is missing.
			missingFull = append(missingFull, fmt.Sprintf("%s/%s/%s", w.Namespace, w.Name, container))
			for _, match := range m.Spec.Payload.Matches {
				if f, ok := findingFromMatch(match, minSeverity, container, prioritize.LoadedYes); ok {
					out[w] = append(out[w], f)
				}
			}
			continue
		}
		fullIndex, indexed := sharedFullIndexes[full]
		if !indexed {
			fullIndex = buildIndex(full)
			if filteredByImage[m.Annotations[manifestImageIDAnnotation]] > 1 {
				sharedFullIndexes[full] = fullIndex
			}
		}
		pair := newReportPair(m.Spec.Payload.Matches, fullIndex)

		filteredUpstreams := map[[5]string][]string{}
		filteredByKey := make(map[[5]string]storagev1beta1.Match, len(m.Spec.Payload.Matches))
		for _, match := range m.Spec.Payload.Matches {
			key := findingKey(match)
			filteredByKey[key] = match
			for _, upstream := range match.Artifact.Upstreams {
				filteredUpstreams[key] = append(filteredUpstreams[key], upstream.Name)
			}
		}
		filteredTool, fullTool := m.Spec.Metadata.Tool, full.Spec.Metadata.Tool
		versionsDiffer := filteredTool.Version != fullTool.Version || filteredTool.DatabaseVersion != fullTool.DatabaseVersion
		// A package only the full report has is not loaded only if the filtered
		// report was made from a profile that had finished learning. Completion
		// "complete" alone does not say that: node-agent sets it as soon as it
		// starts watching a container, and kubevuln makes filtered reports from
		// learning ("ready") profiles too. The live profile cannot tell either, as
		// it may have completed after the report was made.
		notLoaded := prioritize.LoadedUnknown
		if m.Annotations[manifestCompletionAnnot] == manifestCompletionComplete &&
			m.Annotations[manifestProfileStatusAnnot] == profileStatusCompleted {
			notLoaded = prioritize.LoadedNo
		}
		// A full report and a filtered report can classify the same match with
		// different severities. Combine them before applying minSeverity so the
		// stronger severity is neither filtered out nor skipped by the
		// filtered-only loop below.
		for _, match := range full.Spec.Payload.Matches {
			key := findingKey(match)
			combined := match
			if fm, ok := filteredByKey[key]; ok {
				if vulnexposure.ParseSeverity(fm.Vulnerability.Severity) > vulnexposure.ParseSeverity(combined.Vulnerability.Severity) {
					combined.Vulnerability.Severity = fm.Vulnerability.Severity
				}
				if vulnexposure.FixAvailable(fm.Vulnerability) && !vulnexposure.FixAvailable(combined.Vulnerability) {
					combined.Vulnerability.Fix = fm.Vulnerability.Fix
				}
			}
			state, reason := pair.loadedState(match, notLoaded, versionsDiffer)
			if f, ok := findingFromMatch(combined, minSeverity, container, state); ok {
				f.LoadedReason = reason
				for _, upstream := range filteredUpstreams[key] {
					if !slices.Contains(f.Upstreams, upstream) {
						f.Upstreams = append(f.Upstreams, upstream)
					}
				}
				out[w] = append(out[w], f)
			}
		}
		// What only the filtered report holds is still ranked: a newer scan's
		// CVE, or a package the full report names under another PURL (whose
		// own entry is then "unknown").
		for _, match := range m.Spec.Payload.Matches {
			if pair.inFull[findingKey(match)] {
				continue
			}
			if f, ok := findingFromMatch(match, minSeverity, container, prioritize.LoadedYes); ok {
				out[w] = append(out[w], f)
			}
		}
	}

	found, missingImage := imageReportsFromSummaries(items, summaries, namespace, func(w vulnexposure.Workload, container string) bool {
		return covered[containerKey{w, container}]
	})
	for _, r := range found {
		for _, match := range r.report.Spec.Payload.Matches {
			if f, ok := findingFromMatch(match, minSeverity, r.container, prioritize.LoadedUnknown); ok {
				f.LoadedReason = loadedReasonImageOnly
				out[r.workload] = append(out[r.workload], f)
			}
		}
	}

	var notes []string
	if len(missingImage) > 0 {
		notes = append(notes, fmt.Sprintf("the image report a VulnerabilityManifestSummary names is missing for %d container(s), so they are not ranked: %s", len(missingImage), strings.Join(missingImage, ", ")))
	}
	if len(missingFull) > 0 {
		sort.Strings(missingFull)
		notes = append(notes, fmt.Sprintf("the full image report is missing for %d container(s), so only their loaded vulnerabilities are ranked: %s", len(missingFull), strings.Join(missingFull, ", ")))
	}
	return out, notes, len(missingImage) > 0 || len(missingFull) > 0
}

// loadedKey identifies the package across findings when the PURL is present.
// Without a PURL, two packages may share a name, version and type; retain
// only the filtered finding's own evidence, not evidence for other CVEs.
func loadedKey(m storagev1beta1.Match) [5]string {
	findingID := ""
	if m.Artifact.PURL == "" {
		findingID = m.Vulnerability.ID
	}
	return [5]string{m.Artifact.Name, m.Artifact.Version, string(m.Artifact.Type), m.Artifact.PURL, findingID}
}

// findingKey keeps distinct CVEs for a package when combining both reports.
func findingKey(m storagev1beta1.Match) [5]string {
	return [5]string{m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, string(m.Artifact.Type), m.Artifact.PURL}
}

// packageKey identifies the fields available even when a PURL is missing.
func packageKey(m storagev1beta1.Match) [3]string {
	return [3]string{m.Artifact.Name, m.Artifact.Version, string(m.Artifact.Type)}
}

// reportPair indexes a workload's filtered report against its image's full
// report.
type reportPair struct {
	loaded       map[[5]string]bool
	filteredPURL map[[3]string][]string
	fullReportIndex
}

// fullReportIndex is read-only after construction and can be shared by report pairs.
type fullReportIndex struct {
	inFull   map[[5]string]bool
	fullPURL map[[3]string]map[string]bool
}

func newReportPair(filtered []storagev1beta1.Match, full fullReportIndex) reportPair {
	p := reportPair{
		loaded:          make(map[[5]string]bool, len(filtered)),
		filteredPURL:    map[[3]string][]string{},
		fullReportIndex: full,
	}
	for _, m := range filtered {
		p.loaded[loadedKey(m)] = true
		k := packageKey(m)
		p.filteredPURL[k] = append(p.filteredPURL[k], m.Artifact.PURL)
	}
	return p
}

func indexFullReport(report *storagev1beta1.VulnerabilityManifest) fullReportIndex {
	full := report.Spec.Payload.Matches
	p := fullReportIndex{
		inFull:   make(map[[5]string]bool, len(full)),
		fullPURL: make(map[[3]string]map[string]bool),
	}
	for _, m := range full {
		p.inFull[findingKey(m)] = true
		k := packageKey(m)
		if p.fullPURL[k] == nil {
			p.fullPURL[k] = map[string]bool{}
		}
		p.fullPURL[k][m.Artifact.PURL] = true
	}
	return p
}

// loadedState is "yes" only for a package the filtered report names with the
// same PURL. When the filtered report names the same name, version and
// type under another PURL, that is another package only if the full report
// holds that PURL too; if it does not, or a PURL is missing on either side,
// the reports may come from scans that write PURLs differently, and the
// answer is "unknown" rather than a guess.
func (p reportPair) loadedState(m storagev1beta1.Match, notLoaded prioritize.Loaded, versionsDiffer bool) (prioritize.Loaded, string) {
	if p.loaded[loadedKey(m)] {
		return prioritize.LoadedYes, ""
	}
	k := packageKey(m)
	if purls := p.filteredPURL[k]; len(purls) > 0 {
		if m.Artifact.PURL == "" {
			return prioritize.LoadedUnknown, loadedReasonPURL
		}
		for _, purl := range purls {
			if purl == "" || !p.fullPURL[k][purl] {
				return prioritize.LoadedUnknown, loadedReasonPURL
			}
		}
	}
	if versionsDiffer {
		return prioritize.LoadedUnknown, loadedReasonScanVersion
	}
	if notLoaded == prioritize.LoadedUnknown {
		return notLoaded, loadedReasonProfiling
	}
	return notLoaded, ""
}

func findingFromMatch(match storagev1beta1.Match, minSeverity vulnexposure.Severity, container string, loaded prioritize.Loaded) (prioritize.Finding, bool) {
	if vulnexposure.ParseSeverity(match.Vulnerability.Severity) < minSeverity {
		return prioritize.Finding{}, false
	}
	f := prioritize.Finding{
		ID:        match.Vulnerability.ID,
		Aliases:   vulnerabilityAliases(match),
		Package:   match.Artifact.Name,
		Version:   match.Artifact.Version,
		Type:      string(match.Artifact.Type),
		PURL:      match.Artifact.PURL,
		Severity:  match.Vulnerability.Severity,
		Fixable:   vulnexposure.FixAvailable(match.Vulnerability),
		Loaded:    loaded,
		Container: container,
	}
	for _, upstream := range match.Artifact.Upstreams {
		f.Upstreams = append(f.Upstreams, upstream.Name)
	}
	if f.Fixable {
		f.FixedIn = strings.Join(match.Vulnerability.Fix.Versions, ", ")
	}
	return f, true
}

// vulnerabilityAliases lists the IDs grype relates to a match's
// vulnerability, other than its own. For packages matched through the GitHub
// advisory database grype reports the GHSA ID and lists the CVE here.
func vulnerabilityAliases(m storagev1beta1.Match) []string {
	var aliases []string
	for _, r := range m.RelatedVulnerabilities {
		if r.ID == "" || strings.EqualFold(r.ID, m.Vulnerability.ID) || slices.ContainsFunc(aliases, func(a string) bool { return strings.EqualFold(a, r.ID) }) {
			continue
		}
		aliases = append(aliases, r.ID)
	}
	return aliases
}

// weightsTable spells the points out by name, so the answer says which
// points were used.
func weightsTable(w prioritize.Weights) map[string]any {
	severity := map[string]int{}
	for s, p := range w.Severity {
		severity[s.String()] = p
	}
	return map[string]any{
		"severity":     severity,
		"loaded":       w.Loaded,
		"exposure":     w.Exposure,
		"blast_radius": w.BlastRadius,
		"fixable":      w.Fixable,
	}
}

func scopeName(namespace string) string {
	if namespace == "" {
		return "all namespaces"
	}
	return namespace
}

func marshalToolResult(v any) *mcp.CallToolResult {
	b, err := json.Marshal(v)
	if err != nil {
		return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil)
	}
	return mcp.NewToolResultText(string(b))
}

// unclearExposureReason says why a route to one of the workload's Services
// could not be settled.
func unclearExposureReason(why exposure.Uncertainty) string {
	var causes []string
	if why.ReferenceGrant {
		causes = append(causes, "a Gateway API route in another namespace points at one of its Services, and whether a ReferenceGrant allows it could not be checked")
	}
	if why.MirrorBackendGrant {
		causes = append(causes, "a Gateway API route mirrors requests to one of its Services from a backend in another namespace, and whether a ReferenceGrant allows the route to use that backend could not be checked")
	}
	if why.Hostname {
		causes = append(causes, "a Gateway API route to one of its Services has a route or listener hostname that is not valid as written, so it may expose the Service once filled in")
	}
	return strings.Join(causes, "; also, ")
}
