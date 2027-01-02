package mcpserver

import (
	"context"
	"fmt"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// exposureCorrelation is what correlateExposure found: the (workload,
// vulnerability) findings joined with NetworkPolicy and external exposure,
// plus everything the callers need to explain gaps in that answer.
type exposureCorrelation struct {
	dynClient dynamic.Interface
	findings  []vulnexposure.Finding
	// externalExposure is every external path found per workload.
	externalExposure map[vulnexposure.Workload][]exposure.ExposurePath
	// externalIncomplete is true when a source of external exposure
	// (Services, Ingresses, Gateway API routes) could not be read, so a
	// workload with no path found is not known to be unexposed.
	externalIncomplete bool
	// externalUnclear says, per workload, why a path may exist that is not in
	// externalExposure.
	externalUnclear map[vulnexposure.Workload]exposure.Uncertainty
	// externalUnconfirmed holds, per StatefulSet with no live Pods, the
	// paths in externalExposure that only one PodIndexLabel generation mode
	// reaches: possible, not confirmed.
	externalUnconfirmed map[vulnexposure.Workload][]exposure.ExposurePath
	// statefulSetIngressVariants holds, per StatefulSet with no live Pods,
	// its ingress exposure with and without a generated PodIndexLabel.
	statefulSetIngressVariants map[vulnexposure.Workload][]networkpolicy.Exposure
	// workloadObjects and workloadGetErrors keep what each live Get
	// returned, so the identity analysis reads the very objects the
	// endpoints were resolved from rather than fetching again.
	workloadObjects             map[vulnexposure.Workload]map[string]any
	workloadGetErrors           map[vulnexposure.Workload]string
	unresolvedWorkloads         []vulnexposure.Workload
	controllerUIDMismatches     map[vulnexposure.Workload]bool
	uncertainStatefulSets       map[vulnexposure.Workload]bool
	uncertainEgressStatefulSets map[vulnexposure.Workload]bool
	decodeErrs                  []error
	indexErrs                   []error
	exposureWarnings            []string
}

// exposureReadFailed reports whether a failed read, rather than what the
// cluster holds, left the exposure of some workload unsettled: a Service,
// Ingress or Gateway API list, the ReferenceGrants a cross-namespace route
// needs, or a network policy source. A route hostname that is not valid, or a
// policy kind that is not modelled, also makes exposure unknown, but the next
// run gives the same answer, so it is not counted.
func (c *exposureCorrelation) exposureReadFailed() bool {
	if c.externalIncomplete {
		return true
	}
	for _, u := range c.externalUnclear {
		if u.Unavailable || u.ReferenceGrant || u.MirrorBackendGrant {
			return true
		}
	}
	for _, f := range c.findings {
		if f.Exposure.Uncertainty.Code == networkpolicy.UncertaintySourceNotVerified {
			return true
		}
	}
	return false
}

// correlateExposure resolves each vulnerable workload's pod template live,
// classifies its NetworkPolicy ingress and egress exposure and its external
// exposure through Services, Ingresses and Gateway routes, and joins them
// with the workload's vulnerabilities. analyze_vulnerability_exposure and
// what_to_fix_first share it, so both read exposure the same way.
func correlateExposure(ctx context.Context, k8sClient *k8sinterface.KubernetesApi, namespace string, vulnsByWorkload map[vulnexposure.Workload][]storagev1beta1.Vulnerability, minSeverity vulnexposure.Severity) (*exposureCorrelation, *mcp.CallToolResult) {
	if k8sClient == nil || k8sClient.DynamicClient == nil {
		return nil, mcpToolError(ErrCodeK8sClientError, "failed to get k8s client: kubernetes dynamic client is nil", nil)
	}
	dynClient := k8sClient.DynamicClient
	endpoints := make(map[vulnexposure.Workload]networkpolicy.Endpoint, len(vulnsByWorkload))
	var unresolvedWorkloads []vulnexposure.Workload
	// workloadObjects and workloadGetErrors keep what each live Get
	// returned, so the identity section reads the very objects the
	// endpoints were resolved from rather than fetching again.
	workloadObjects := make(map[vulnexposure.Workload]map[string]any, len(vulnsByWorkload))
	workloadGetErrors := map[vulnexposure.Workload]string{}
	for w := range vulnsByWorkload {
		obj, getErr := getWorkloadObject(ctx, dynClient, w)
		if getErr != nil {
			unresolvedWorkloads = append(unresolvedWorkloads, w)
			workloadGetErrors[w] = getErr.Error()
			continue
		}
		workloadObjects[w] = obj.Object
		endpoints[w] = endpointFromObject(w, obj)
	}

	npGVR := schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
	npList, err := dynClient.Resource(npGVR).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list NetworkPolicy objects: %v", err), map[string]any{"resource_type": "NetworkPolicy"})
	}
	nsList, err := dynClient.Resource(namespaceGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, mcpToolError(classifyScanError(err), fmt.Sprintf("failed to list Namespace objects: %v", err), map[string]any{"resource_type": "Namespace"})
	}

	resources := make(map[string]workloadinterface.IMetadata, len(npList.Items)+len(nsList.Items))
	for i := range npList.Items {
		w := workloadinterface.NewWorkloadObj(npList.Items[i].Object)
		resources[w.GetID()] = w
	}
	for i := range nsList.Items {
		w := workloadinterface.NewWorkloadObj(nsList.Items[i].Object)
		resources[w.GetID()] = w
	}

	policies, namespaces, decodeErrs := networkpolicy.FromResources(resources)
	idx, indexErrs := networkpolicy.NewIndex(policies, namespaces)
	idx = withLiveCNIPolicies(ctx, idx, k8sClient, namespace)
	statefulSetPods, controllerUIDMismatches, err := listStatefulSetPods(ctx, dynClient, namespace, endpoints, workloadObjects)
	if err != nil {
		return nil, mcpToolError(classifyScanError(err), fmt.Sprintf("failed to resolve live StatefulSet Pods: %v", err), map[string]any{"resource_type": "Pod"})
	}
	statefulSetWidestEgress := map[vulnexposure.Workload]networkpolicy.Exposure{}
	uncertainStatefulSets := map[vulnexposure.Workload]bool{}
	uncertainEgressStatefulSets := map[vulnexposure.Workload]bool{}
	statefulSetIngressVariants := map[vulnexposure.Workload][]networkpolicy.Exposure{}
	for w, ep := range endpoints {
		resolved, widestEgress, ingressVariants, egressUncertain := statefulSetExposureEndpoint(idx, policies, w, ep, workloadObjects[w], statefulSetPods[w])
		ingressUncertain := len(ingressVariants) == 2 && ingressVariants[0] != ingressVariants[1]
		if ingressVariants != nil {
			statefulSetIngressVariants[w] = ingressVariants
		}
		endpoints[w] = resolved
		if w.Kind == "StatefulSet" {
			statefulSetWidestEgress[w] = widestEgress
		}
		if ingressUncertain {
			uncertainStatefulSets[w] = true
		}
		if egressUncertain {
			uncertainEgressStatefulSets[w] = true
		}
	}

	externalExposure, exposureWarnings, externalIncomplete, externalUnclear, externalUnconfirmed := resolveExternalExposure(ctx, dynClient, namespace, nsList, endpoints, workloadObjects, statefulSetPods)

	// endpoints only ever contains workloads getWorkloadObject succeeded
	// for, so Correlate's own skipped return would just be
	// unresolvedWorkloads again under a less specific message -- that
	// warning is already produced below from unresolvedWorkloads
	// directly, with the actual resolution failure reason.
	findings, _ := vulnexposure.Correlate(idx, endpoints, vulnsByWorkload, minSeverity, externalExposure)
	reSortFindings := false
	for i := range findings {
		w := findings[i].Workload
		if widestEgress, ok := statefulSetWidestEgress[w]; ok && widestEgress.Level > findings[i].EgressExposure.Level {
			findings[i].EgressExposure = widestEgress
			reSortFindings = true
		}
		if controllerUIDMismatches[w] {
			findings[i].Exposure.Reason = statefulSetControllerUIDUncertainty + "; " + findings[i].Exposure.Reason
		}
		if uncertainStatefulSets[w] {
			findings[i].Exposure.Reason = statefulSetPodIndexUncertainty + "; " + findings[i].Exposure.Reason
		}
		if uncertainEgressStatefulSets[w] {
			findings[i].EgressExposure.Reason = statefulSetPodIndexUncertainty + "; " + findings[i].EgressExposure.Reason
		}
	}
	if reSortFindings {
		vulnexposure.SortFindings(findings)
	}

	return &exposureCorrelation{
		dynClient:                   dynClient,
		findings:                    findings,
		externalExposure:            externalExposure,
		externalIncomplete:          externalIncomplete,
		externalUnclear:             externalUnclear,
		externalUnconfirmed:         externalUnconfirmed,
		statefulSetIngressVariants:  statefulSetIngressVariants,
		workloadObjects:             workloadObjects,
		workloadGetErrors:           workloadGetErrors,
		unresolvedWorkloads:         unresolvedWorkloads,
		controllerUIDMismatches:     controllerUIDMismatches,
		uncertainStatefulSets:       uncertainStatefulSets,
		uncertainEgressStatefulSets: uncertainEgressStatefulSets,
		decodeErrs:                  decodeErrs,
		indexErrs:                   indexErrs,
		exposureWarnings:            exposureWarnings,
	}, nil
}
