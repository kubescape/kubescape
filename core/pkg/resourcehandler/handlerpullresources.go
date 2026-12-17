package resourcehandler

import (
	"context"
	"fmt"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	cloudsupportv1 "github.com/kubescape/k8s-interface/cloudsupport/v1"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	helpersv1 "github.com/kubescape/opa-utils/reporthandling/helpers/v1"
	reportv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"go.opentelemetry.io/otel"
)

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

	// Objects kept only as evaluation context are not scan targets: a run that
	// collected nothing but those still has nothing to report.
	scannedResources := len(opaSessionObj.AllResources) - len(opaSessionObj.KindFilterContext)
	if len(opaSessionObj.K8SResources) == 0 && len(opaSessionObj.ExternalResources) == 0 || scannedResources == 0 {
		if hint := kindFilterHint(scanInfo); hint != "" {
			return fmt.Errorf("no resources found to scan: the kind filter (%s) left nothing to evaluate", hint)
		}
		return fmt.Errorf("no resources found to scan")
	}

	return nil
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
