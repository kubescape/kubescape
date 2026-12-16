package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/mapreconcile"
	"github.com/mark3labs/mcp-go/mcp"
	admissionregistrationv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var mutatingAdmissionPolicyOperations = map[string]admissionregistrationv1alpha1.OperationType{
	"CREATE":  admissionregistrationv1alpha1.Create,
	"UPDATE":  admissionregistrationv1alpha1.Update,
	"CONNECT": admissionregistrationv1alpha1.Connect,
}

// createMutatingAdmissionPolicyTools registers
// analyze_mutating_admission_policy_impact, which reports which of a
// cluster's live MutatingAdmissionPolicy objects would mutate a specific
// resource -- and with what raw CEL mutation expression -- surfacing
// implicit, in-cluster mutation that never appears in the manifest a user
// applied. See core/pkg/mapreconcile for the matching model and its
// documented limits (it reports a match and its expression, it does not
// evaluate the expression to compute the mutated object).
func createMutatingAdmissionPolicyTools(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool(
		"analyze_mutating_admission_policy_impact",
		mcp.WithDescription("Determine which of the cluster's live MutatingAdmissionPolicy objects would mutate a specific resource on a given operation (default CREATE), and what each one's raw CEL mutation expression is. This surfaces implicit mutation that happens at admission time and never appears in the manifest a user applied -- it reports that a policy's mutation would run and what its expression is, it does not evaluate the expression to compute the resulting object. A match with determinable false is one that might apply rather than one that does: match_conditions lists the CEL gates the apiserver still evaluates on the request."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("namespace", mcp.Description("Namespace of the resource (omit for a cluster-scoped resource)")),
		mcp.WithString("name", mcp.Required(), mcp.Description("Name of the resource")),
		mcp.WithString("api_group", mcp.Description("API group of the resource (omit or empty for the core group, e.g. Pod/ConfigMap)")),
		mcp.WithString("api_version", mcp.Required(), mcp.Description("API version of the resource, e.g. v1")),
		mcp.WithString("resource", mcp.Required(), mcp.Description("Plural resource name, e.g. pods, deployments")),
		mcp.WithString("subresource", mcp.Description("Subresource the request targets, e.g. status or scale (omit for the resource itself). A policy scoped to the resource does not cover its subresources, and the reverse, so this changes which policies match. Scale analysis requires permission to get the scale subresource")),
		mcp.WithString("operation", mcp.Description("Admission operation to check: CREATE, UPDATE, or CONNECT (default CREATE)")),
		mcp.WithBoolean("cluster_scoped", mcp.Description("Set true for a cluster-scoped resource (namespace is ignored, and any namespaceSelector is treated as non-restricting, matching the Kubernetes API's own documented behavior)")),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok || args == nil {
			args = map[string]any{}
		}

		name, toolErr := mcpRequiredStringArg(args, "name")
		if toolErr != nil {
			return toolErr, nil
		}
		apiVersion, toolErr := mcpRequiredStringArg(args, "api_version")
		if toolErr != nil {
			return toolErr, nil
		}
		resource, toolErr := mcpRequiredStringArg(args, "resource")
		if toolErr != nil {
			return toolErr, nil
		}
		// A resource is one path segment as well. "validatingadmissionpolicies/status"
		// would be read from the API as the status of the object named by name,
		// but matched as a resource of that literal name, so it would match the
		// wrong rules and miss the resources no policy is ever run against.
		if strings.Contains(resource, "/") {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("resource must name one resource; pass its subresource separately (got %q, want e.g. resource %q and subresource %q)", resource, "pods", "status"), map[string]any{"argument": "resource"}), nil
		}
		apiGroup, argErr := optionalStringArg(args, "api_group")
		if argErr != nil {
			return mcpToolError(ErrCodeInvalidArgument, argErr.Error(), map[string]any{"argument": "api_group"}), nil
		}
		namespace, argErr := optionalStringArg(args, "namespace")
		if argErr != nil {
			return mcpToolError(ErrCodeInvalidArgument, argErr.Error(), map[string]any{"argument": "namespace"}), nil
		}
		clusterScoped := false
		if raw := args["cluster_scoped"]; raw != nil {
			var valid bool
			clusterScoped, valid = raw.(bool)
			if !valid {
				return mcpToolError(ErrCodeInvalidArgument, "cluster_scoped must be a boolean", map[string]any{"argument": "cluster_scoped"}), nil
			}
		}
		rawOp, argErr := optionalStringArg(args, "operation")
		if argErr != nil {
			return mcpToolError(ErrCodeInvalidArgument, argErr.Error(), map[string]any{"argument": "operation"}), nil
		}

		// A subresource is one path segment: "status", not "pods/status". A
		// caller repeating the parent would otherwise match no rule at all and
		// read as "nothing mutates this".
		subresource, subresourceErr := optionalStringArg(args, "subresource")
		if subresourceErr != nil {
			return mcpToolError(ErrCodeInvalidArgument, subresourceErr.Error(), map[string]any{"argument": "subresource"}), nil
		}
		if strings.Contains(subresource, "/") {
			return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("subresource must name one subresource without the parent resource (got %q, want e.g. %q)", subresource, "status"), map[string]any{"argument": "subresource"}), nil
		}

		// A Namespace object is itself cluster-scoped ("Namespace API
		// objects are cluster-scoped", per Rule.Scope's own doc comment)
		// regardless of what the caller passed for cluster_scoped, and its
		// namespaceSelector matching is special (see mapreconcile.ObjectInfo
		// .IsNamespaceObject) -- so this is derived from the real API shape,
		// not trusted from the argument.
		isNamespaceResource := apiGroup == "" && resource == "namespaces"
		effectiveClusterScoped := clusterScoped || isNamespaceResource

		if !effectiveClusterScoped && namespace == "" {
			return mcpToolError(ErrCodeInvalidArgument, "namespace is required unless cluster_scoped is true", map[string]any{"argument": "namespace"}), nil
		}

		operation := admissionregistrationv1alpha1.Create
		if rawOp != "" {
			normalized := strings.ToUpper(rawOp)
			op, known := mutatingAdmissionPolicyOperations[normalized]
			if !known {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("operation must be one of CREATE, UPDATE, CONNECT (got %q)", rawOp), map[string]any{"argument": "operation", "supported_values": []string{"CREATE", "UPDATE", "CONNECT"}}), nil
			}
			operation = op
		}

		params := url.Values{
			"namespace":      {namespace},
			"name":           {name},
			"api_group":      {apiGroup},
			"api_version":    {apiVersion},
			"resource":       {resource},
			"subresource":    {subresource},
			"operation":      {string(operation)},
			"cluster_scoped": {strconv.FormatBool(effectiveClusterScoped)},
		}
		return ksServer.doAnalysis(ctx, "analyze_mutating_admission_policy_impact", params, func(ctx context.Context) *mcp.CallToolResult {
			k8sClient, err := ksServer.getDynamicK8sClient()
			if err != nil {
				return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to get k8s client: %v", err), nil)
			}

			policies, bindings, decodeErrs, err := mapreconcile.Collect(ctx, k8sClient)
			if err != nil {
				if errors.Is(err, mapreconcile.ErrUnsupported) {
					return mcp.NewToolResultText(`{"supported":false,"reason":"cluster does not serve MutatingAdmissionPolicy resources"}`)
				}
				return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to collect MutatingAdmissionPolicy resources: %v", err), nil)
			}

			gvr := schema.GroupVersionResource{Group: apiGroup, Version: apiVersion, Resource: resource}
			dynClient := k8sClient.DynamicClient

			resourceInterface := dynClient.Resource(gvr)
			var getSubresources []string
			if subresource == "scale" {
				// Scale has its own metadata; parent labels do not establish a selector match.
				getSubresources = []string{subresource}
			}
			var obj *unstructured.Unstructured
			var getErr error
			if effectiveClusterScoped {
				obj, getErr = resourceInterface.Get(ctx, name, metav1.GetOptions{}, getSubresources...)
			} else {
				obj, getErr = resourceInterface.Namespace(namespace).Get(ctx, name, metav1.GetOptions{}, getSubresources...)
			}
			if getErr != nil {
				if apierrors.IsNotFound(getErr) {
					// ErrCodeResourceNotFound: the requested target object does not exist in the cluster.
					// Semantics align with classifyScanError: agent recovery action is to verify kind/name/ns.
					return mcpToolError(ErrCodeResourceNotFound, fmt.Sprintf("resource %s/%s (%s) not found: %v", namespace, name, gvr.String(), getErr), map[string]any{"resource_type": resource, "namespace": namespace, "name": name})
				}
				return mcpToolError(classifyScanError(getErr), fmt.Sprintf("failed to get resource %s/%s (%s): %v", namespace, name, gvr.String(), getErr), map[string]any{"resource_type": resource, "namespace": namespace, "name": name})
			}

			info := mapreconcile.ObjectInfo{
				Group:             apiGroup,
				Version:           apiVersion,
				Resource:          resource,
				Subresource:       subresource,
				Name:              name,
				Namespace:         namespace,
				Labels:            obj.GetLabels(),
				Operation:         operation,
				ClusterScoped:     effectiveClusterScoped,
				IsNamespaceObject: isNamespaceResource,
			}

			if !effectiveClusterScoped {
				nsObj, nsErr := dynClient.Resource(namespaceGVR).Get(ctx, namespace, metav1.GetOptions{})
				if nsErr == nil {
					info.NamespaceLabels = nsObj.GetLabels()
					info.NamespaceLabelsKnown = true
				} else if !apierrors.IsNotFound(nsErr) {
					return mcpToolError(classifyScanError(nsErr), fmt.Sprintf("failed to get namespace %s: %v", namespace, nsErr), map[string]any{"namespace": namespace})
				}
			}

			idx, indexErrs := mapreconcile.NewIndex(policies, bindings)
			matches := idx.Matches(info)

			result := map[string]any{
				"supported": true,
				"matches":   buildMatchSummaries(matches),
			}
			allWarnings := append(append([]error{}, decodeErrs...), indexErrs...)
			if len(allWarnings) > 0 {
				msgs := make([]string, len(allWarnings))
				for i, e := range allWarnings {
					msgs[i] = e.Error()
				}
				result["decode_warnings"] = msgs
			}

			resBytes, err := json.Marshal(result)
			if err != nil {
				return mcpToolError(ErrCodeMarshalError, fmt.Sprintf("failed to marshal result: %v", err), nil)
			}
			return mcp.NewToolResultText(string(resBytes))
		}), nil
	})
}

// optionalStringArg reads one optional string tool argument. The server runs
// without input schema validation, so a wrong type arrives here untouched and
// asserting it away would coerce it to "". For an argument that narrows a
// query that silently widens the answer instead of refusing it, so a present
// non-string is an error. An explicit null counts as absent.
func optionalStringArg(args map[string]any, key string) (string, error) {
	raw, present := args[key]
	if !present || raw == nil {
		return "", nil
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string (got %T)", key, raw)
	}
	return value, nil
}

func buildMatchSummaries(matches []mapreconcile.MatchedPolicy) []map[string]any {
	out := make([]map[string]any, 0, len(matches))
	for _, m := range matches {
		mutations := make([]map[string]any, 0, len(m.Mutations))
		for _, mut := range m.Mutations {
			mutations = append(mutations, map[string]any{
				"patch_type": string(mut.PatchType),
				"expression": mut.Expression,
			})
		}
		conditions := make([]map[string]any, 0, len(m.MatchConditions))
		for _, cond := range m.MatchConditions {
			conditions = append(conditions, map[string]any{
				"name":       cond.Name,
				"expression": cond.Expression,
			})
		}
		out = append(out, map[string]any{
			"policy_name":      m.PolicyName,
			"binding_name":     m.BindingName,
			"mutations":        mutations,
			"failure_policy":   string(m.FailurePolicy),
			"has_params":       m.HasParams,
			"match_conditions": conditions,
			"determinable":     m.Determinable,
		})
	}
	return out
}
