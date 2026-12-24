package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/cel-go/cel"
	vapcel "github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/mark3labs/mcp-go/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

var supportedAdvancedWorkloadKinds = []string{"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs"}
var supportedPatchTypes = []string{"strategic-merge-patch", "merge-patch", "json-patch"}


// classifyK8sAPIError classifies an error from a direct Kubernetes API call.
// Forbidden, NotFound, and timeout/cancellation get their specific codes via
// classifyScanError. A BadRequest (400) or Invalid (422) response means the
// caller's input was rejected -- a malformed patch, an object failing
// validation, an invalid continue token -- and is INVALID_ARGUMENT. Anything
// else (other API-server status errors, transport failures) remains
// K8S_CLIENT_ERROR rather than the scan-pipeline fallback.
func classifyK8sAPIError(err error) ErrorCode {
	if apierrors.IsBadRequest(err) || apierrors.IsInvalid(err) {
		return ErrCodeInvalidArgument
	}
	if code := classifyScanError(err); code != ErrCodeScanFailed {
		return code
	}
	return ErrCodeK8sClientError
}

func createAdvancedTools(ksServer *KubescapeMcpserver) {
	// Tool 1: scan_resource_slice
	scanResourceSliceTool := mcp.NewTool(
		"scan_resource_slice",
		mcp.WithDescription("Scan a slice of resources to support granular, token-budgeted chunks. Returns simplified objects with name, namespace, labels, annotations, creationTimestamp, ownerReferences, and spec. Used to avoid overloading context windows for large clusters."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("resource_kind", mcp.Required(), mcp.Description("Kind of resource (e.g. pods, deployments)")),
		mcp.WithString("namespace", mcp.Description("Namespace (optional, defaults to all)")),
		mcp.WithNumber("limit", mcp.Description("Number of resources to fetch in this slice (default 10)")),
		mcp.WithString("continue", mcp.Description("Continue token for pagination (optional)")),
		mcp.WithBoolean("include_status", mcp.Description("Include status section of each resource (optional, defaults to false; increases response size)")),
	)

	ksServer.s.AddTool(scanResourceSliceTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, toolErr := mcpObjectArgs(request.Params.Arguments)
		if toolErr != nil {
			return toolErr, nil
		}

		kind, toolErr := mcpRequiredStringArg(args, "resource_kind")
		if toolErr != nil {
			return toolErr, nil
		}
		namespace, toolErr := mcpStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}

		limit := int64(10)
		if l, ok := args["limit"].(float64); ok {
			if l <= 0 || l != float64(int64(l)) {
				return mcpToolError(ErrCodeInvalidArgument, "limit must be a positive integer", map[string]any{"argument": "limit"}), nil
			}
			limit = int64(l)
			if limit > 500 {
				limit = 500
			}
		} else if lRaw, ok := args["limit"]; ok && lRaw != nil {
			return mcpToolError(ErrCodeInvalidArgument, "limit must be a number", map[string]any{"argument": "limit"}), nil
		}

		continueToken, toolErr := mcpStringArg(args, "continue")
		if toolErr != nil {
			return toolErr, nil
		}

		includeStatus, toolErr := mcpBoolArg(args, "include_status")
		if toolErr != nil {
			return toolErr, nil
		}

		// Simplified mapping for common kinds, to support granular resource fetching.
		// Validated before client acquisition so an unsupported kind is rejected
		// regardless of whether a Kubernetes configuration is available.
		var gvr schema.GroupVersionResource
		switch strings.ToLower(kind) {
		case "pods", "pod":
			gvr = podGVR
		case "deployments", "deployment":
			gvr = deploymentGVR
		case "daemonsets", "daemonset":
			gvr = daemonSetGVR
		case "statefulsets", "statefulset":
			gvr = statefulSetGVR
		case "replicasets", "replicaset":
			gvr = replicaSetGVR
		case "jobs", "job":
			gvr = jobGVR
		case "cronjobs", "cronjob":
			gvr = cronJobGVR
		default:
			return mcpToolError(ErrCodeUnsupportedResource,
				fmt.Sprintf("unsupported resource kind %q; supported kinds are: %s", kind, strings.Join(supportedAdvancedWorkloadKinds, ", ")),
				map[string]any{"kind": kind, "supported_kinds": supportedAdvancedWorkloadKinds}), nil
		}

		dynClient, err := ksServer.getDynamicClient()
		if err != nil {
			return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to get k8s client: %v", err), nil), nil
		}

		listOpts := metav1.ListOptions{
			Limit:    limit,
			Continue: continueToken,
		}
		var list *unstructured.UnstructuredList
		if namespace != "" {
			list, err = dynClient.Resource(gvr).Namespace(namespace).List(ctx, listOpts)
		} else {
			list, err = dynClient.Resource(gvr).List(ctx, listOpts)
		}

		if err != nil {
			return mcpToolError(classifyK8sAPIError(err), fmt.Sprintf("failed to list resources: %v", err), map[string]any{"resource_type": kind}), nil
		}

		nextContinueToken := list.GetContinue()

		// strip out noisy fields to save tokens. Initialized (not nil) so an
		// empty result set marshals to "[]", not "null" -- MCP clients that
		// validate the response against the tool's declared array schema
		// reject a null.
		simplifiedItems := make([]map[string]any, 0, len(list.Items))
		for _, item := range list.Items {
			metadata := map[string]any{
				"name":      item.GetName(),
				"namespace": item.GetNamespace(),
			}
			if labels := item.GetLabels(); len(labels) > 0 {
				metadata["labels"] = labels
			}
			if rawAnnotations := item.GetAnnotations(); len(rawAnnotations) > 0 {
				filtered := make(map[string]string, len(rawAnnotations))
				for k, v := range rawAnnotations {
					if k != "kubectl.kubernetes.io/last-applied-configuration" {
						filtered[k] = v
					}
				}
				if len(filtered) > 0 {
					metadata["annotations"] = filtered
				}
			}
			if ts := item.GetCreationTimestamp(); !ts.IsZero() {
				metadata["creationTimestamp"] = ts.Time.UTC().Format(time.RFC3339)
			}
			if ownerRefs := item.GetOwnerReferences(); len(ownerRefs) > 0 {
				metadata["ownerReferences"] = ownerRefs
			}
			simplified := map[string]any{
				"apiVersion": item.GetAPIVersion(),
				"kind":       item.GetKind(),
				"metadata":   metadata,
				"spec":       item.Object["spec"],
			}
			if includeStatus {
				if status, ok := item.Object["status"]; ok && status != nil {
					simplified["status"] = status
				}
			}
			simplifiedItems = append(simplifiedItems, simplified)
		}

		result := map[string]any{
			"resources": simplifiedItems,
			"continue":  nextContinueToken,
			"count":     len(simplifiedItems),
		}

		resBytes, err := jsonMarshal(result)
		if err != nil {
			return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil), nil
		}
		return mcp.NewToolResultStructured(result, string(resBytes)), nil
	})

	// Tool 2: evaluate_cel_rule
	evaluateCelRuleTool := mcp.NewTool(
		"evaluate_cel_rule",
		mcp.WithDescription("Evaluate a CEL (Common Expression Language) rule against a JSON resource object."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("cel_expression", mcp.Required(), mcp.Description("The CEL expression to evaluate (e.g. 'object.metadata.name == \"test\"')")),
		mcp.WithString("resource_json", mcp.Required(), mcp.Description("The JSON representation of the resource to evaluate against")),
	)

	ksServer.s.AddTool(evaluateCelRuleTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, toolErr := mcpObjectArgs(request.Params.Arguments)
		if toolErr != nil {
			return toolErr, nil
		}

		// Enforce raw input byte caps before trimming to prevent unbounded payloads.
		if rawCel, ok := args["cel_expression"].(string); ok && len(rawCel) > 10000 {
			return mcpToolError(ErrCodeInvalidArgument, "input exceeds size limits", map[string]any{"argument": "cel_expression"}), nil
		}
		if rawRes, ok := args["resource_json"].(string); ok && len(rawRes) > 1000000 {
			return mcpToolError(ErrCodeInvalidArgument, "input exceeds size limits", map[string]any{"argument": "resource_json"}), nil
		}

		celExpr, toolErr := mcpRequiredStringArg(args, "cel_expression")
		if toolErr != nil {
			return toolErr, nil
		}
		resourceJSON, toolErr := mcpRequiredStringArg(args, "resource_json")
		if toolErr != nil {
			return toolErr, nil
		}

		var resourceObj map[string]any
		// UseNumber keeps integers as integers; it also accepts trailing data, so check first.
		decoder := json.NewDecoder(strings.NewReader(resourceJSON))
		decoder.UseNumber()
		err := json.Unmarshal([]byte(resourceJSON), &json.RawMessage{})
		if err == nil {
			err = decoder.Decode(&resourceObj)
		}
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("failed to parse resource_json: %v", err), map[string]any{"argument": "resource_json"}), nil
		}

		env, err := vapcel.NewObjectEnv()
		if err != nil {
			return mcpToolError(ErrCodeScanFailed, fmt.Sprintf("failed to create CEL env: %v", err), nil), nil
		}

		ast, issues := env.Compile(celExpr)
		if issues != nil && issues.Err() != nil {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("failed to compile CEL expression: %v", issues.Err()), map[string]any{"argument": "cel_expression"}), nil
		}

		prg, err := env.Program(ast, cel.CostLimit(100000))
		if err != nil {
			return mcpToolError(ErrCodeScanFailed, fmt.Sprintf("failed to create CEL program: %v", err), nil), nil
		}

		out, _, err := prg.Eval(map[string]any{
			"object": resourceObj,
		})
		if err != nil {
			return mcpToolError(ErrCodeScanFailed, fmt.Sprintf("failed to evaluate CEL rule: %v", err), nil), nil
		}

		return mcp.NewToolResultText(fmt.Sprintf("%v", out.Value())), nil
	})

	// Tool 3: dry_run_remediation
	dryRunRemediationTool := mcp.NewTool(
		"dry_run_remediation",
		mcp.WithDescription("Propose and dry-run a YAML/JSON patch against a cluster resource. Includes strict validation barriers."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("resource_kind", mcp.Required(), mcp.Description("Kind of resource to patch (e.g. pods)")),
		mcp.WithString("namespace", mcp.Description("Namespace of the resource (optional for cluster-scoped)")),
		mcp.WithString("resource_name", mcp.Required(), mcp.Description("Name of the resource to patch")),
		mcp.WithString("patch_json", mcp.Required(), mcp.Description("JSON representation of the patch to apply")),
		mcp.WithString("patch_type", mcp.Description("Patch type to apply (optional, default: strategic-merge-patch; alternatives: merge-patch, json-patch)")),
	)

	ksServer.s.AddTool(dryRunRemediationTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, toolErr := mcpObjectArgs(request.Params.Arguments)
		if toolErr != nil {
			return toolErr, nil
		}

		if rawPatch, ok := args["patch_json"].(string); ok && len(rawPatch) > 1000000 {
			return mcpToolError(ErrCodeInvalidArgument, "patch_json exceeds size limit", map[string]any{"argument": "patch_json"}), nil
		}

		kind, toolErr := mcpRequiredStringArg(args, "resource_kind")
		if toolErr != nil {
			return toolErr, nil
		}
		name, toolErr := mcpRequiredStringArg(args, "resource_name")
		if toolErr != nil {
			return toolErr, nil
		}
		patchJSON, toolErr := mcpRequiredStringArg(args, "patch_json")
		if toolErr != nil {
			return toolErr, nil
		}
		namespace, toolErr := mcpStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}
		patchTypeStr, toolErr := mcpStringArg(args, "patch_type")
		if toolErr != nil {
			return toolErr, nil
		}

		if !json.Valid([]byte(patchJSON)) {
			return mcpToolError(ErrCodeInvalidArgument, "patch_json must be valid JSON", map[string]any{"argument": "patch_json"}), nil
		}

		if patchTypeStr == "" {
			patchTypeStr = "strategic-merge-patch"
		}

		var patchType types.PatchType
		switch strings.ToLower(patchTypeStr) {
		case "strategic-merge-patch", "strategic-merge", string(types.StrategicMergePatchType):
			patchType = types.StrategicMergePatchType
		case "merge-patch", "merge", string(types.MergePatchType):
			patchType = types.MergePatchType
		case "json-patch", "json", string(types.JSONPatchType):
			patchType = types.JSONPatchType
		default:
			return mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("invalid patch_type %q; supported patch types are: %s", patchTypeStr, strings.Join(supportedPatchTypes, ", ")),
				map[string]any{"argument": "patch_type", "supported_patch_types": supportedPatchTypes}), nil
		}

		// Security/Privilege Drop checks: explicitly allow only certain workload kinds.
		// Validated before client acquisition so an unsupported kind is rejected
		// regardless of whether a Kubernetes configuration is available.
		var gvr schema.GroupVersionResource
		switch strings.ToLower(kind) {
		case "pods", "pod":
			gvr = podGVR
		case "deployments", "deployment":
			gvr = deploymentGVR
		case "daemonsets", "daemonset":
			gvr = daemonSetGVR
		case "statefulsets", "statefulset":
			gvr = statefulSetGVR
		case "replicasets", "replicaset":
			gvr = replicaSetGVR
		case "jobs", "job":
			gvr = jobGVR
		case "cronjobs", "cronjob":
			gvr = cronJobGVR
		default:
			return mcpToolError(ErrCodeUnsupportedResource,
				fmt.Sprintf("security barrier: patching kind %q is not permitted; supported kinds are: %s", kind, strings.Join(supportedAdvancedWorkloadKinds, ", ")),
				map[string]any{"kind": kind, "supported_kinds": supportedAdvancedWorkloadKinds}), nil
		}

		dynClient, err := ksServer.getDynamicClient()
		if err != nil {
			return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to get k8s client: %v", err), nil), nil
		}

		var patchedObj *unstructured.Unstructured
		patchOptions := metav1.PatchOptions{
			DryRun: []string{metav1.DryRunAll}, // Dry-Run barrier
		}

		if namespace != "" {
			patchedObj, err = dynClient.Resource(gvr).Namespace(namespace).Patch(ctx, name, patchType, []byte(patchJSON), patchOptions)
		} else {
			patchedObj, err = dynClient.Resource(gvr).Patch(ctx, name, patchType, []byte(patchJSON), patchOptions)
		}

		if err != nil {
			return mcpToolError(classifyK8sAPIError(err), fmt.Sprintf("dry-run patch failed: %v", err), map[string]any{"kind": kind, "name": name, "namespace": namespace}), nil
		}

		resBytes, err := jsonMarshal(patchedObj.Object)
		if err != nil {
			return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil), nil
		}
		return mcp.NewToolResultStructured(patchedObj.Object, string(resBytes)), nil
	})
}
