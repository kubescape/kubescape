package resourcehandler

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	cloudsupportv1 "github.com/kubescape/k8s-interface/cloudsupport/v1"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	reportv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"go.opentelemetry.io/otel"
)

// ErrNamespaceFilterLeftNothing is wrapped by the error for a scan whose
// --include-namespaces or --exclude-namespaces filter leaves out every scan
// target. The scan fails, but the input is what is wrong: an edit to a manifest
// can bring a target back into scope, so a watch keeps watching.
var ErrNamespaceFilterLeftNothing = errors.New("no resources found to scan")

// ErrKindFilterLeftNothing is the same for a scan whose --include-kinds or
// --exclude-kinds filter leaves out every scan target.
var ErrKindFilterLeftNothing = errors.New("no resources found to scan")

// ErrNoScanTargets is the same for a scan that no filter narrowed: the input
// holds no resource that the selected controls read.
var ErrNoScanTargets = errors.New("no resources found to scan")

func CollectResources(ctx context.Context, rsrcHandler IResourceHandler, opaSessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) error {
	ctx, span := otel.Tracer("").Start(ctx, "resourcehandler.CollectResources")
	defer span.End()
	CollectClusterMetadata(ctx, rsrcHandler, opaSessionObj)
	if err := cautils.CheckRequestedControlsScope(ctx, opaSessionObj, scanInfo); err != nil {
		return err
	}

	resourcesMap, allResources, externalResources, excludedRulesMap, getErr := rsrcHandler.GetResources(ctx, opaSessionObj, scanInfo)

	// Assign maps and build coverage before returning any error: GetResources
	// mutates opaSessionObj.InfoMap and ResourceToControlsMap even on the
	// all-pulls-failed path, so coverage data is available here regardless of
	// whether getErr is set.
	opaSessionObj.K8SResources = resourcesMap
	opaSessionObj.AllResources = allResources
	opaSessionObj.ExternalResources = externalResources
	opaSessionObj.ExcludedRules = excludedRulesMap
	opaSessionObj.ScanCoverage = cautils.BuildScanCoverage(opaSessionObj.InfoMap, opaSessionObj.ResourceToControlsMap, nil, opaSessionObj.PartialGVRFailures, opaSessionObj.PolicyDegradations, opaSessionObj.SkippedManifests)

	if getErr != nil {
		return getErr
	}

	return checkScanTargets(scanInfo, resourcesMap, allResources, externalResources, opaSessionObj.KindFilterContext)
}

// checkScanTargets returns an error when the collected resources hold nothing to
// scan, naming the filter that left nothing. Without it every control would pass
// vacuously. The eager path and the streamed file scan share it, so they reject
// the same input.
func checkScanTargets(scanInfo *cautils.ScanInfo, k8sResources cautils.K8SResources, allResources map[string]workloadinterface.IMetadata, externalResources cautils.ExternalResources, contextOnly map[string]struct{}) error {
	// Objects kept only as evaluation context are not scan targets: a run that
	// collected nothing but those still has nothing to report.
	scannedResources := len(allResources) - len(contextOnly)
	if len(k8sResources) == 0 && len(externalResources) == 0 || scannedResources == 0 {
		if hint := kindFilterHint(scanInfo); hint != "" {
			return fmt.Errorf("%w: the kind filter (%s) left nothing to evaluate", ErrKindFilterLeftNothing, hint)
		}
		return ErrNoScanTargets
	}
	if hint := namespaceFilterLeftNothing(scanInfo, allResources, contextOnly); hint != "" {
		return fmt.Errorf("%w: the namespace filter (%s) left nothing to evaluate", ErrNamespaceFilterLeftNothing, hint)
	}
	return nil
}

// namespaceFilterLeftNothing returns the active namespace filter flags when they
// leave out every scan target in resources, and "" otherwise. A cluster scan
// applies the filters while collecting, so the check above already sees an
// empty scan. A file scan collects every manifest and applies the filters only
// while evaluating, so without this check every control would pass vacuously.
func namespaceFilterLeftNothing(scanInfo *cautils.ScanInfo, resources map[string]workloadinterface.IMetadata, contextOnly map[string]struct{}) string {
	if scanInfo == nil {
		return ""
	}
	include := splitNamespaces(scanInfo.IncludeNamespaces)
	exclude := splitNamespaces(scanInfo.ExcludedNamespaces)
	if len(include) == 0 && len(exclude) == 0 {
		return ""
	}
	targets := 0
	for id, obj := range resources {
		if _, ok := contextOnly[id]; ok || obj == nil {
			continue
		}
		if !cautils.NamespaceFilterSkips(obj, include, exclude) {
			return ""
		}
		targets++
	}
	if targets == 0 {
		return ""
	}
	if len(include) > 0 {
		return "--include-namespaces " + strings.TrimSpace(scanInfo.IncludeNamespaces)
	}
	return "--exclude-namespaces " + strings.TrimSpace(scanInfo.ExcludedNamespaces)
}

// CollectClusterMetadata initializes the report metadata that is also used as
// policy input. Resource collection modes must call it before policy
// evaluation so eager and streaming scans evaluate with the same cluster
// context.
func CollectClusterMetadata(ctx context.Context, rsrcHandler IResourceHandler, opaSessionObj *cautils.OPASessionObj) {
	opaSessionObj.Report.ClusterAPIServerInfo = rsrcHandler.GetClusterAPIServerInfo(ctx)

	if provider := rsrcHandler.GetCloudProvider(); provider != "" {
		setCloudMetadata(opaSessionObj, provider)
	}
}

func setCloudMetadata(opaSessionObj *cautils.OPASessionObj, provider string) {
	var contextName string
	if clusterMetadata := opaSessionObj.Metadata.ContextMetadata.ClusterContextMetadata; clusterMetadata != nil && clusterMetadata.ContextName != "" {
		contextName = clusterMetadata.ContextName
	}
	if contextName == "" {
		contextName = k8sinterface.GetContextName()
	}
	iCloudMetadata := newCloudMetadata(provider, contextName)
	if iCloudMetadata == nil {
		return
	}
	cloudMetadata := reportv2.NewCloudMetadata(iCloudMetadata)
	if opaSessionObj.Metadata.ContextMetadata.ClusterContextMetadata == nil {
		opaSessionObj.Metadata.ContextMetadata.ClusterContextMetadata = &reportv2.ClusterMetadata{}
	}
	opaSessionObj.Metadata.ContextMetadata.ClusterContextMetadata.CloudMetadata = cloudMetadata
	opaSessionObj.Metadata.ClusterMetadata.CloudMetadata = cloudMetadata             // deprecated - fallback
	opaSessionObj.Report.ClusterCloudProvider = iCloudMetadata.Provider().ToString() // deprecated - fallback

	logger.L().Debug("Cloud metadata", helpers.String("provider", iCloudMetadata.Provider().ToString()), helpers.String("name", iCloudMetadata.GetName()))
}

// getCloudMetadata - get cloud metadata from kubeconfig or API server
// There are 3 options:
// 1. Get cloud provider from API server git version (EKS, GKE)
// 2. Get cloud provider from kubeconfig by parsing the cluster context (EKS, GKE)
// 3. Get cloud provider from kubeconfig by parsing the server URL (AKS)
func newCloudMetadata(provider, contextName string) apis.ICloudParser {
	switch provider {
	case cloudsupportv1.AKS:
		return helpersv1.NewAKSMetadata(contextName)
	case cloudsupportv1.EKS:
		return helpersv1.NewEKSMetadata(contextName)
	case cloudsupportv1.GKE:
		return helpersv1.NewGKEMetadata(contextName)
	default:
		return nil
	}
}
