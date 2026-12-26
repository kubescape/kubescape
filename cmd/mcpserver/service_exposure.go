package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/mark3labs/mcp-go/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var serviceGVR = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "services"}
var ingressGVR = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"}
var httpRouteGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
var httpRouteGVRv1beta1 = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "httproutes"}
var grpcRouteGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"}
var tcpRouteGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "tcproutes"}
var udpRouteGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "udproutes"}

// grpcRouteGVRv1alpha2 is the legacy GRPCRoute candidate: upstream served
// GRPCRoute as v1alpha2 through Gateway API v1.0 and promoted it directly
// to v1 in v1.1 -- no v1beta1 GRPCRoute ever existed. HTTPRoute and Gateway
// did serve as v1beta1 pre-v1, so their v1beta1 candidates stay.
var grpcRouteGVRv1alpha2 = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "grpcroutes"}
var gatewayGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
var gatewayGVRv1beta1 = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "gateways"}

// createServiceExposureTools registers analyze_service_exposure, which
// reports whether a Service (or every Service in a namespace) is reachable
// from outside the cluster, and by what mechanism -- a Service of type
// LoadBalancer/NodePort directly, or a networking.k8s.io/v1 Ingress or
// Gateway API HTTPRoute/GRPCRoute/TCPRoute/UDPRoute naming it as a backend. See core/pkg/exposure for
// the matching model and its documented trust model (existence of an
// exposing object is treated as intent, the same way this repo's
// NetworkPolicy reachability engine treats a NetworkPolicy's existence).
func createServiceExposureTools(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool(
		"analyze_service_exposure",


		mcp.WithDescription("Determine whether a Service (or every Service in a namespace, if service_name is omitted) is reachable from outside the cluster, and by what mechanism: the Service itself being type LoadBalancer or NodePort, spec.externalIPs being set, a networking.k8s.io/v1 Ingress naming it as a backend, or a Gateway API HTTPRoute, GRPCRoute, TCPRoute or UDPRoute naming it as a backend through an attached Gateway. Existence of an exposing object is treated as intent to expose -- this does not verify an Ingress controller or Gateway implementation is actually running. Each Service's result carries an 'unclear' note when a cross-namespace HTTPRoute/GRPCRoute/TCPRoute/UDPRoute backendRef names it and its authorization cannot be determined (ReferenceGrant objects could not be collected); an empty paths list is then not a confirmed all-clear. Cross-namespace references are evaluated against the cluster's ReferenceGrants (requires list permission on referencegrants.gateway.networking.k8s.io): a matching grant makes the Service exposed, and without one the reference is not exposure."),

		mcp.WithDescription("Determine whether a Service (or every Service in a namespace, if service_name is omitted) is reachable from outside the cluster, and by what mechanism: the Service itself being type LoadBalancer or NodePort, spec.externalIPs being set, a networking.k8s.io/v1 Ingress naming it as a backend, or a Gateway API HTTPRoute or GRPCRoute naming it as a backend through an attached Gateway. Existence of an exposing object is treated as intent to expose -- this does not verify an Ingress controller or Gateway implementation is actually running. Each Service's result carries an 'unclear' note when a cross-namespace HTTPRoute/GRPCRoute backendRef names it and its authorization cannot be determined (ReferenceGrant objects could not be collected), or when a route referencing it was left out because a route or listener hostname is not valid as written; the note says which, and an empty paths list is then not a confirmed all-clear. Cross-namespace references are evaluated against the cluster's ReferenceGrants (requires list permission on referencegrants.gateway.networking.k8s.io): a matching grant makes the Service exposed, and without one the reference is not exposure."),

		mcp.WithDescription("Determine whether a Service (or every Service in a namespace, if service_name is omitted) is reachable from outside the cluster, and by what mechanism: the Service itself being type LoadBalancer or NodePort, spec.externalIPs being set, a networking.k8s.io/v1 Ingress naming it as a backend, or a Gateway API HTTPRoute or GRPCRoute naming it as a backend through an attached Gateway. Existence of an exposing object is treated as intent to expose -- this does not verify an Ingress controller or Gateway implementation is actually running. Each Service's result carries an 'unclear' note when a cross-namespace HTTPRoute/GRPCRoute backendRef names it and its authorization cannot be determined (ReferenceGrant objects could not be collected), when a route mirrors requests to it from such a backend, or when a route referencing it was left out because a route or listener hostname is not valid as written; the note says which, and an empty paths list is then not a confirmed all-clear. Cross-namespace references are evaluated against the cluster's ReferenceGrants (requires list permission on referencegrants.gateway.networking.k8s.io): a matching grant makes the Service exposed, and without one the reference is not exposure."),

		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("namespace", mcp.Required(), mcp.Description("Namespace to analyze")),
		mcp.WithString("service_name", mcp.Description("Name of a specific Service to check (optional; omit to report on every Service in the namespace)")),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, toolErr := mcpObjectArgs(request.Params.Arguments)
		if toolErr != nil {
			return toolErr, nil
		}

		namespace, toolErr := mcpRequiredStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}
		serviceName, toolErr := mcpStringArg(args, "service_name")
		if toolErr != nil {
			return toolErr, nil
		}

		params := url.Values{
			"namespace":    {namespace},
			"service_name": {serviceName},
		}
		return ksServer.doAnalysis(ctx, "analyze_service_exposure", params, func(ctx context.Context) *mcp.CallToolResult {
			dynClient, err := ksServer.getDynamicClient()
			if err != nil {
				return mcpToolError(ErrCodeK8sClientError, fmt.Sprintf("failed to get k8s client: %v", err), nil)
			}

			serviceList, err := dynClient.Resource(serviceGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list Service objects: %v", err), map[string]any{"resource_type": "Service"})
			}
			ingressList, err := dynClient.Resource(ingressGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list Ingress objects: %v", err), map[string]any{"resource_type": "Ingress"})
			}
			namespaceList, err := dynClient.Resource(namespaceGVR).List(ctx, metav1.ListOptions{})
			if err != nil {
				return mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list Namespace objects: %v", err), map[string]any{"resource_type": "Namespace"})
			}

			resources := make(map[string]workloadinterface.IMetadata, len(serviceList.Items)+len(ingressList.Items)+len(namespaceList.Items))
			for i := range serviceList.Items {
				w := workloadinterface.NewWorkloadObj(serviceList.Items[i].Object)
				resources[w.GetID()] = w
			}
			for i := range ingressList.Items {
				w := workloadinterface.NewWorkloadObj(ingressList.Items[i].Object)
				resources[w.GetID()] = w
			}
			for i := range namespaceList.Items {
				w := workloadinterface.NewWorkloadObj(namespaceList.Items[i].Object)
				resources[w.GetID()] = w
			}

			services, ingresses, namespaces, decodeErrs := exposure.FromResources(resources)

			// The Gateway API CRDs may not be installed on this cluster at all;
			// that is not a tool error, just an empty set of routes/gateways --
			// every service simply reports no route paths.
			//
			// Routes are listed cluster-wide, not scoped to namespace, same as
			// Gateways below: a Service is exposed via any route naming it as
			// a backend, including one that lives in another namespace and
			// reaches in via a ReferenceGrant, which Index.ServiceExposure evaluates
			// against the grants collected below. Collecting only the queried
			// namespace would make those routes invisible.
			gatewayResources := map[string]workloadinterface.IMetadata{}
			routeList, routeErr := listGatewayKind(ctx, dynClient, httpRouteGVR, httpRouteGVRv1beta1)
			if routeErr != nil {
				return mcpToolError(classifyScanError(routeErr), fmt.Sprintf("failed to list HTTPRoute objects: %v", routeErr), map[string]any{"resource_type": "HTTPRoute"})
			}
			for i := range routeList.Items {
				w := workloadinterface.NewWorkloadObj(routeList.Items[i].Object)
				gatewayResources[w.GetID()] = w
			}
			grpcRouteList, grpcRouteErr := listGatewayKind(ctx, dynClient, grpcRouteGVR, grpcRouteGVRv1alpha2)
			if grpcRouteErr != nil {
				return mcpToolError(classifyScanError(grpcRouteErr), fmt.Sprintf("failed to list GRPCRoute objects: %v", grpcRouteErr), map[string]any{"resource_type": "GRPCRoute"})
			}
			for i := range grpcRouteList.Items {
				w := workloadinterface.NewWorkloadObj(grpcRouteList.Items[i].Object)
				gatewayResources[w.GetID()] = w
			}
			tcpRouteList, tcpRouteErr := listGatewayKind(ctx, dynClient, tcpRouteGVR)
			if tcpRouteErr != nil {
				return mcpToolError(classifyScanError(tcpRouteErr), fmt.Sprintf("failed to list TCPRoute objects: %v", tcpRouteErr), map[string]any{"resource_type": "TCPRoute"})
			}
			for i := range tcpRouteList.Items {
				w := workloadinterface.NewWorkloadObj(tcpRouteList.Items[i].Object)
				gatewayResources[w.GetID()] = w
			}
			udpRouteList, udpRouteErr := listGatewayKind(ctx, dynClient, udpRouteGVR)
			if udpRouteErr != nil {
				return mcpToolError(classifyScanError(udpRouteErr), fmt.Sprintf("failed to list UDPRoute objects: %v", udpRouteErr), map[string]any{"resource_type": "UDPRoute"})
			}
			for i := range udpRouteList.Items {
				w := workloadinterface.NewWorkloadObj(udpRouteList.Items[i].Object)
				gatewayResources[w.GetID()] = w
			}
			// Gateways are listed cluster-wide, not scoped to namespace: the
			// dominant real-world topology puts the Gateway in an infra
			// namespace (e.g. istio-system) with a route in an app
			// namespace referencing it cross-namespace via parentRefs, and
			// AllowedRoutes deciding whether that attachment is admitted.
			// Scoping this list to namespace would make every such Gateway
			// invisible to idx.routeAttachesToAGateway.
			gwList, gwErr := listGatewayKind(ctx, dynClient, gatewayGVR, gatewayGVRv1beta1)
			if gwErr != nil {
				return mcpToolError(classifyScanError(gwErr), fmt.Sprintf("failed to list Gateway objects: %v", gwErr), map[string]any{"resource_type": "Gateway"})
			}
			for i := range gwList.Items {
				w := workloadinterface.NewWorkloadObj(gwList.Items[i].Object)
				gatewayResources[w.GetID()] = w
			}
			httpRoutes, gateways, gwDecodeErrs := exposure.FromUnstructuredGatewayAPI(gatewayResources)
			decodeErrs = append(decodeErrs, gwDecodeErrs...)

			// A failed or unavailable collection is not an empty one: without
			// the option the Index reports cross-namespace references as
			// unclear instead of denying them.
			var indexOpts []exposure.Option
			grantOpt, grantsUnavailable := collectReferenceGrants(ctx, dynClient)
			if grantOpt != nil {
				indexOpts = append(indexOpts, grantOpt)
			}

			idx := exposure.NewIndex(services, ingresses, httpRoutes, gateways, namespaces, indexOpts...)

			var targets []string
			if serviceName != "" {
				targets = []string{serviceName}
			} else {
				for _, s := range services {
					targets = append(targets, s.Name)
				}
			}

			findings := make(map[string]any, len(targets))
			for _, name := range targets {
				paths, why := idx.ServiceExposureWithCause(exposure.ServiceRef{Namespace: namespace, Name: name})
				finding := map[string]any{"paths": buildExposurePathSummaries(paths)}
				if why.Any() {
					finding["unclear"] = exposureUnclearNote(why, grantsUnavailable)
				}
				findings[name] = finding
			}

			result := map[string]any{
				"namespace": namespace,
				"services":  findings,
			}
			if grantsUnavailable != "" {
				result["reference_grants_unavailable"] = grantsUnavailable
			}
			if len(decodeErrs) > 0 {
				msgs := make([]string, len(decodeErrs))
				for i, e := range decodeErrs {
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

// listGatewayKind lists a Gateway API kind trying its candidate versions
// in preferred-to-legacy order and returning the first list the API server
// actually serves. Only a missing-API response moves the attempt to the next
// candidate -- a genuine list failure (RBAC, connectivity) is returned
// as-is rather than silently degrading. When no candidate is served at
// all, an empty list is returned: that is the "CRDs not installed" case,
// not an error. The decoded objects' spec shape is identical across
// versions, so callers stay version-blind.
func listGatewayKind(ctx context.Context, dynClient dynamic.Interface, candidates ...schema.GroupVersionResource) (*unstructured.UnstructuredList, error) {
	for _, gvr := range candidates {
		list, err := dynClient.Resource(gvr).List(ctx, metav1.ListOptions{})
		if err == nil {
			return list, nil
		}
		if !isMissingAPIErr(err) {
			return nil, err
		}
	}
	// No candidate is served: the CRDs are not installed, which is the
	// "nothing collected" case, not an error.
	return &unstructured.UnstructuredList{}, nil
}

// isMissingAPIErr reports whether err indicates the API group/resource
// itself is not served (e.g. the Gateway API CRDs are not installed on this
// cluster), as opposed to a real query failure. A List against a resource
// the API server does not serve at all returns a NotFound; a List against a
// GVR the dynamic client's RESTMapper has no discovery data for at all
// returns a meta.NoMatchError instead, which does not implement the
// apierrors.APIStatus interface IsNotFound checks.
func isMissingAPIErr(err error) bool {
	return apierrors.IsNotFound(err) || meta.IsNoMatchError(err)
}

func buildExposurePathSummaries(paths []exposure.ExposurePath) []map[string]any {
	out := make([]map[string]any, 0, len(paths))
	for _, p := range paths {
		out = append(out, map[string]any{
			"kind":   p.Kind.String(),
			"source": p.Source,
			"host":   p.Host,
		})
	}
	return out
}
