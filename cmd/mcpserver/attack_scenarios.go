package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attackscenario"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/mark3labs/mcp-go/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

const (
	attackScenarioDefaultLimit = 50
	attackScenarioMaxLimit     = 500
)

var validAttackScenarioImpacts = []string{
	"audit-tampering",
	"cluster-control",
	"code-execution",
	"node-control",
	"recon",
	"restricted-read-modify",
	"service-availability",
}

var (
	attackScenarioCoreGVRs = []schema.GroupVersionResource{
		roleGVR,
		clusterRoleGVR,
		roleBindingGVR,
		clusterRoleBindingGVR,
		serviceAccountGVR,
		{Group: "", Version: "v1", Resource: "services"},
		podGVR,
		namespaceGVR,
		{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"},
		networkPolicyGVR,
		{Group: "apps", Version: "v1", Resource: "deployments"},
		{Group: "apps", Version: "v1", Resource: "statefulsets"},
		{Group: "apps", Version: "v1", Resource: "daemonsets"},
		{Group: "apps", Version: "v1", Resource: "replicasets"},
		{Group: "batch", Version: "v1", Resource: "cronjobs"},
		{Group: "batch", Version: "v1", Resource: "jobs"},
		{Group: "", Version: "v1", Resource: "secrets"},
		{Group: "", Version: "v1", Resource: "configmaps"},
		{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"},
		{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "mutatingwebhookconfigurations"},
		{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"},
	}

	attackScenarioOptionalGVRs = []schema.GroupVersionResource{
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"},
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"},
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"},
		{Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "referencegrants"},
	}

	mutatingAdmissionPolicyVersions  = []string{"v1", "v1beta1", "v1alpha1"}
	mutatingAdmissionPolicyResources = []string{"mutatingadmissionpolicies", "mutatingadmissionpolicybindings"}
)

// createAttackScenarioTools registers list_attack_scenarios and analyze_attack_scenarios,
// exposing Kubescape's declarative multi-step Kubernetes attack scenario engine over MCP.
func createAttackScenarioTools(ksServer *KubescapeMcpserver) {
	registerScenarioTools(ksServer, attackscenario.Options{}, make(chan struct{}, 2))
}

func registerScenarioTools(ksServer *KubescapeMcpserver, opts attackscenario.Options, slots chan struct{}) {
	listTool := mcp.NewTool(
		"list_attack_scenarios",
		mcp.WithDescription("List Kubescape's built-in multi-step Kubernetes attack scenarios from the embedded catalog. Read-only: requires no cluster access. Supports optional filtering by impact category or keyword search."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("impact", mcp.Description("Filter scenarios by impact category: cluster-control, node-control, code-execution, service-availability, restricted-read-modify, audit-tampering, or recon")),
		mcp.WithString("search", mcp.Description("Case-insensitive substring filter matched against scenario name and description")),
	)

	ksServer.s.AddTool(listTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok && request.Params.Arguments != nil {
			return mcpToolError(ErrCodeInvalidArgument, "arguments must be a JSON object", nil), nil
		}
		if args == nil {
			args = map[string]any{}
		}

		impactFilter, toolErr := mcpStringArg(args, "impact")
		if toolErr != nil {
			return toolErr, nil
		}
		impactFilter = strings.ToLower(strings.TrimSpace(impactFilter))
		if impactFilter != "" && !slices.Contains(validAttackScenarioImpacts, impactFilter) {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("invalid impact %q", impactFilter), map[string]any{
				"argument":         "impact",
				"supported_values": validAttackScenarioImpacts,
			}), nil
		}

		search, toolErr := mcpStringArg(args, "search")
		if toolErr != nil {
			return toolErr, nil
		}
		searchLower := strings.ToLower(strings.TrimSpace(search))

		defs, err := attackscenario.Load()
		if err != nil {
			return mcpToolError(ErrCodeAnalysisUnavailable, fmt.Sprintf("failed to load attack scenarios: %v", err), nil), nil
		}

		type scenarioSummary struct {
			Name        string   `json:"name"`
			Impact      string   `json:"impact"`
			Description string   `json:"description"`
			Steps       []string `json:"steps"`
			Reviewed    bool     `json:"reviewed"`
			Source      string   `json:"source"`
		}

		matched := make([]scenarioSummary, 0, len(defs))
		for _, def := range defs {
			if impactFilter != "" && def.Impact != impactFilter {
				continue
			}
			if searchLower != "" &&
				!strings.Contains(strings.ToLower(def.Name), searchLower) &&
				!strings.Contains(strings.ToLower(def.Description), searchLower) {
				continue
			}
			stepIDs := make([]string, len(def.Steps))
			for i, step := range def.Steps {
				stepIDs[i] = step.ID
			}
			matched = append(matched, scenarioSummary{
				Name:        def.Name,
				Impact:      def.Impact,
				Description: def.Description,
				Steps:       stepIDs,
				Reviewed:    def.Reviewed,
				Source:      def.Source,
			})
		}

		out := map[string]any{
			"total":     len(defs),
			"returned":  len(matched),
			"scenarios": matched,
		}
		resBytes, err := json.Marshal(out)
		if err != nil {
			return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil), nil
		}
		return mcp.NewToolResultText(string(resBytes)), nil
	})

	analyzeTool := mcp.NewTool(
		"analyze_attack_scenarios",
		mcp.WithDescription("Evaluate live cluster Kubernetes resources against Kubescape's built-in multi-step attack scenario catalog (RBAC escalation, admission/webhook abuse, workload/node breakouts, service exposure, and identity pivots) using Strong Kleene truth semantics (TRUE, FALSE, UNKNOWN). Read-only."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("scenario", mcp.Description("Evaluate only a single scenario by exact name (use list_attack_scenarios to discover valid names)")),
		mcp.WithString("impact", mcp.Description("Filter evaluated scenarios by impact category: cluster-control, node-control, code-execution, service-availability, restricted-read-modify, audit-tampering, or recon")),
		mcp.WithBoolean("include_negative", mcp.Description("When true, include FALSE and UNKNOWN results in addition to confirmed TRUE findings (default false)")),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("Maximum number of result items to return, 1 to %d (default %d). Summary counts always cover all evaluated bindings.", attackScenarioMaxLimit, attackScenarioDefaultLimit))),
	)

	ksServer.s.AddTool(analyzeTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok && request.Params.Arguments != nil {
			return mcpToolError(ErrCodeInvalidArgument, "arguments must be a JSON object", nil), nil
		}
		if args == nil {
			args = map[string]any{}
		}

		scenarioName, toolErr := mcpStringArg(args, "scenario")
		if toolErr != nil {
			return toolErr, nil
		}
		scenarioName = strings.TrimSpace(scenarioName)

		impactFilter, toolErr := mcpStringArg(args, "impact")
		if toolErr != nil {
			return toolErr, nil
		}
		impactFilter = strings.ToLower(strings.TrimSpace(impactFilter))
		if impactFilter != "" && !slices.Contains(validAttackScenarioImpacts, impactFilter) {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("invalid impact %q", impactFilter), map[string]any{
				"argument":         "impact",
				"supported_values": validAttackScenarioImpacts,
			}), nil
		}

		includeNegative, toolErr := mcpBoolArg(args, "include_negative")
		if toolErr != nil {
			return toolErr, nil
		}

		limit, toolErr := boundedIntArg(args, "limit", attackScenarioDefaultLimit, 1, attackScenarioMaxLimit)
		if toolErr != nil {
			return toolErr, nil
		}

		allDefs, err := attackscenario.Load()
		if err != nil {
			return mcpToolError(ErrCodeAnalysisUnavailable, fmt.Sprintf("failed to load attack scenarios: %v", err), nil), nil
		}

		selectedDefs, err := selectAttackScenarioDefinitions(allDefs, scenarioName, impactFilter)
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument, err.Error(), map[string]any{"argument": "scenario"}), nil
		}

		params := url.Values{
			"scenario":         {scenarioName},
			"impact":           {impactFilter},
			"include_negative": {strconv.FormatBool(includeNegative)},
			"limit":            {strconv.Itoa(limit)},
		}

		return ksServer.doAnalysis(ctx, "analyze_attack_scenarios", params, func(ctx context.Context) *mcp.CallToolResult {
			// Charge one slot per shared execution, regardless of response limit.
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				return mcpToolError(ErrCodeAnalysisUnavailable, "scenario inventory busy; retry later", nil)
			}
			dynClient, err := ksServer.getDynamicClient()
			if err != nil {
				return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to get k8s client: %v", err), nil)
			}
			var discClient discovery.DiscoveryInterface
			if ksServer.k8sClient != nil && ksServer.k8sClient.DiscoveryClient != nil {
				discClient = ksServer.k8sClient.DiscoveryClient
			}

			needs := scenarioInventory(selectedDefs)
			var metadataClient rest.Interface
			if (needs["secrets"] || needs["mutatingadmissionpolicies"]) && ksServer.k8sClient.KubernetesClient != nil {
				metadataClient = ksServer.k8sClient.KubernetesClient.CoreV1().RESTClient()
			}
			session, err := collectAttackScenarioSession(ctx, dynClient, discClient, needs, metadataClient)
			if err != nil {
				code := classifyScanError(err)
				return mcpToolError(code, classifyScanErrorMessage(code, "attack scenario analysis", err), nil)
			}

			scanInfo := &cautils.ScanInfo{}
			runtime := attackscenario.NewKubescapeRuntimeWithInputs(session, attackscenario.RuntimeInputs{
				ScanInfo:             scanInfo,
				PodInventoryComplete: needs["pods"],
			})
			report := attackscenario.Evaluate(selectedDefs, runtime, runtime, opts, "", "")

			complete := report.Complete
			coverageGaps := append([]attackscenario.CoverageGap(nil), report.CoverageGaps...)
			existingScenarios := map[string]bool{}
			for _, g := range coverageGaps {
				if g.Scenario != "" {
					existingScenarios[g.Scenario] = true
				}
			}
			if report.Summary.Unknown > 0 {
				complete = false
			}
			for _, res := range report.Results {
				if (res.Verdict == attackscenario.Unknown.String() || len(res.Missing) > 0) && !existingScenarios[res.Scenario] {
					existingScenarios[res.Scenario] = true
					coverageGaps = append(coverageGaps, attackscenario.CoverageGap{
						Scenario: res.Scenario,
						Reason:   res.Reason,
						Missing:  append([]string(nil), res.Missing...),
					})
				}
			}
			skippedKeys := make([]string, 0, len(session.InfoMap))
			for key, status := range session.InfoMap {
				if status.InnerStatus == apis.StatusSkipped {
					skippedKeys = append(skippedKeys, key)
				}
			}
			slices.Sort(skippedKeys)
			for _, key := range skippedKeys {
				status := session.InfoMap[key]
				complete = false
				coverageGaps = append(coverageGaps, attackscenario.CoverageGap{
					Reason:  status.InnerInfo,
					Missing: []string{key},
				})
			}

			filtered := make([]attackscenario.Result, 0, len(report.Results))
			for _, res := range report.Results {
				if !includeNegative && res.Verdict != attackscenario.True.String() {
					continue
				}
				filtered = append(filtered, res)
			}

			totalMatching := len(filtered)
			truncated := totalMatching > limit
			if truncated {
				filtered = filtered[:limit]
			}

			out := map[string]any{
				"format":             report.Format,
				"complete":           complete,
				"execution_verified": report.ExecutionVerified,
				"summary":            report.Summary,
				"total_matching":     totalMatching,
				"returned":           len(filtered),
				"truncated":          truncated,
				"results":            filtered,
				"coverage_gaps":      coverageGaps,
				"omitted_scenarios":  append([]string{}, report.OmittedScenarios...),
				"provider_readiness": runtime.Readiness(),
			}

			resBytes, err := json.Marshal(out)
			if err != nil {
				return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil)
			}
			return mcp.NewToolResultText(string(resBytes))
		}), nil
	})
}

func selectAttackScenarioDefinitions(defs []attackscenario.Definition, scenarioName, impactFilter string) ([]attackscenario.Definition, error) {
	selected := make([]attackscenario.Definition, 0, len(defs))
	foundNamed := scenarioName == ""
	for _, def := range defs {
		if scenarioName != "" {
			if def.Name != scenarioName {
				continue
			}
			foundNamed = true
		}
		if impactFilter != "" && def.Impact != impactFilter {
			continue
		}
		selected = append(selected, def)
	}
	if !foundNamed {
		return nil, fmt.Errorf("unknown attack scenario %q", scenarioName)
	}
	return selected, nil
}

func collectAttackScenarioSession(ctx context.Context, dynClient dynamic.Interface, discClient discovery.DiscoveryInterface, needs map[string]bool, metadataClient rest.Interface) (*cautils.OPASessionObj, error) {
	resources := map[string]workloadinterface.IMetadata{}
	listedGVRs := map[string]bool{}
	infoMap := map[string]apis.StatusInfo{}

	var discLists []*metav1.APIResourceList
	var discErr error
	if needs["mutatingadmissionpolicies"] || needs["networkpolicies"] {
		if discClient == nil {
			discErr = fmt.Errorf("kubernetes discovery client unavailable")
		} else {
			_, discLists, discErr = discovery.ToDiscoveryInterfaceWithContext(discClient).ServerGroupsAndResourcesWithContext(ctx)
		}
	}
	if needs["mutatingadmissionpolicies"] {
		collectMutatingAdmissionPolicies(ctx, dynClient, discClient != nil, discLists, discErr, resources, listedGVRs, infoMap)
		addNativeParameterNeeds(needs, resources)
	}
	for _, gvr := range attackScenarioCoreGVRs {
		if !needs[gvr.Resource] {
			continue
		}
		if gvr.Resource == "secrets" {
			if err := collectScenarioSecretNames(ctx, metadataClient, resources); err != nil {
				infoMap[gvrKey(gvr)] = apis.StatusInfo{InnerStatus: apis.StatusSkipped, InnerInfo: err.Error()}
			} else {
				listedGVRs[gvrKey(gvr)] = true
			}
			continue
		}
		list, err := dynClient.Resource(gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("failed to list %s objects: %w", gvr.Resource, err)
		}
		listedGVRs[gvrKey(gvr)] = true
		for i := range list.Items {
			w := workloadinterface.NewWorkloadObj(list.Items[i].Object)
			resources[w.GetID()] = w
		}
	}

	for _, gvr := range attackScenarioOptionalGVRs {
		if !needs[gvr.Resource] {
			continue
		}
		collectOptionalGVR(ctx, dynClient, gvr, resources, listedGVRs, infoMap)
	}

	session := &cautils.OPASessionObj{AllResources: resources, ListedGVRs: listedGVRs, InfoMap: infoMap}
	if needs["networkpolicies"] {
		session.UnsupportedPolicies = networkpolicy.CollectUnsupportedPolicies(ctx, dynClient, discLists, discErr, "")
	}
	return session, nil
}

func collectOptionalGVR(ctx context.Context, dynClient dynamic.Interface, gvr schema.GroupVersionResource, resources map[string]workloadinterface.IMetadata, listedGVRs map[string]bool, infoMap map[string]apis.StatusInfo) {
	key := gvrKey(gvr)
	list, err := dynClient.Resource(gvr).List(ctx, metav1.ListOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			listedGVRs[key] = true
			return
		}
		infoMap[key] = apis.StatusInfo{
			InnerStatus: apis.StatusSkipped,
			InnerInfo:   err.Error(),
		}
		return
	}
	listedGVRs[key] = true
	for i := range list.Items {
		w := workloadinterface.NewWorkloadObj(list.Items[i].Object)
		resources[w.GetID()] = w
	}
}

func collectMutatingAdmissionPolicies(ctx context.Context, dynClient dynamic.Interface, hasDiscClient bool, discLists []*metav1.APIResourceList, discErr error, resources map[string]workloadinterface.IMetadata, listedGVRs map[string]bool, infoMap map[string]apis.StatusInfo) {
	const group = "admissionregistration.k8s.io"

	if hasDiscClient {
		resourcesByGV := make(map[string]*metav1.APIResourceList, len(discLists))
		for _, rl := range discLists {
			if rl != nil {
				resourcesByGV[rl.GroupVersion] = rl
			}
		}

		var servedVersion string
		servedResources := map[string]bool{}
		for _, ver := range mutatingAdmissionPolicyVersions {
			gv := schema.GroupVersion{Group: group, Version: ver}.String()
			resList, ok := resourcesByGV[gv]
			if !ok {
				continue
			}
			for _, r := range resList.APIResources {
				if slices.Contains(mutatingAdmissionPolicyResources, r.Name) {
					servedResources[r.Name] = true
				}
			}
			if len(servedResources) > 0 {
				servedVersion = ver
				break
			}
		}

		if servedVersion != "" {
			for _, resName := range mutatingAdmissionPolicyResources {
				gvr := schema.GroupVersionResource{Group: group, Version: servedVersion, Resource: resName}
				if !servedResources[resName] {
					listedGVRs[gvrKey(gvr)] = true
					continue
				}
				collectOptionalGVR(ctx, dynClient, gvr, resources, listedGVRs, infoMap)
			}
			return
		}

		// Check if discovery failed for admissionregistration.k8s.io (or globally).
		var groupDiscErr error
		if discErr != nil {
			var failedGroups *discovery.ErrGroupDiscoveryFailed
			if errors.As(discErr, &failedGroups) {
				for gv, gErr := range failedGroups.Groups {
					if gv.Group == group {
						groupDiscErr = gErr
						break
					}
				}
			} else {
				groupDiscErr = discErr
			}
		}

		for _, resName := range mutatingAdmissionPolicyResources {
			gvr := schema.GroupVersionResource{Group: group, Version: "v1alpha1", Resource: resName}
			key := gvrKey(gvr)
			if groupDiscErr != nil {
				infoMap[key] = apis.StatusInfo{
					InnerStatus: apis.StatusSkipped,
					InnerInfo:   groupDiscErr.Error(),
				}
			} else {
				listedGVRs[key] = true
			}
		}
		return
	}

	// Without a discovery client, probe v1 -> v1beta1 -> v1alpha1 directly so a
	// cluster serving v1 or v1beta1 is not falsely treated as empty on v1alpha1 NotFound.
	for _, resName := range mutatingAdmissionPolicyResources {
		listed := false
		for _, ver := range mutatingAdmissionPolicyVersions {
			gvr := schema.GroupVersionResource{Group: group, Version: ver, Resource: resName}
			key := gvrKey(gvr)
			list, err := dynClient.Resource(gvr).List(ctx, metav1.ListOptions{})
			if err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				infoMap[key] = apis.StatusInfo{
					InnerStatus: apis.StatusSkipped,
					InnerInfo:   err.Error(),
				}
				listed = true
				break
			}
			listedGVRs[key] = true
			for i := range list.Items {
				w := workloadinterface.NewWorkloadObj(list.Items[i].Object)
				resources[w.GetID()] = w
			}
			listed = true
			break
		}
		if !listed {
			key := gvrKey(schema.GroupVersionResource{Group: group, Version: "v1alpha1", Resource: resName})
			listedGVRs[key] = true
		}
	}
}

func gvrKey(gvr schema.GroupVersionResource) string {
	return gvr.Group + "/" + gvr.Version + "/" + gvr.Resource
}
