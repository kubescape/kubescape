package resourcehandler

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http/httptrace"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/cloudsupport"
	cloudapis "github.com/kubescape/k8s-interface/cloudsupport/apis"
	cloudv1 "github.com/kubescape/k8s-interface/cloudsupport/v1"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/metrics"
	"github.com/kubescape/kubescape/v4/core/pkg/hostsensorutils"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler/partitionstore"
	"github.com/kubescape/kubescape/v4/core/pkg/vapreconcile"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/pager"
)

type cloudResourceGetter func(string, string) (workloadinterface.IMetadata, error)

var cloudResourceGetterMapping = map[string]cloudResourceGetter{
	cloudapis.CloudProviderDescribeKind:                cloudsupport.GetDescriptiveInfoFromCloudProvider,
	cloudapis.CloudProviderDescribeRepositoriesKind:    cloudsupport.GetDescribeRepositoriesFromCloudProvider,
	cloudapis.CloudProviderListEntitiesForPoliciesKind: cloudsupport.GetListEntitiesForPoliciesFromCloudProvider,
	cloudapis.CloudProviderPolicyVersionKind:           cloudsupport.GetPolicyVersionFromCloudProvider,
}

// Sentinel errors for single-resource scan outcomes. The MCP server's
// error classifier (cmd/mcpserver/mcperror_classify.go) uses errors.Is
// against these values to produce machine-readable error codes.
//
// If you rename, remove, or stop wrapping one of these sentinels,
// TestResourceHandlerSentinels_WrappingSitesExist will fail.
var (
	ErrResourceNotFound       = errors.New("resource not found")
	ErrAmbiguousResource      = errors.New("ambiguous resource")
	ErrResourceHasParent      = errors.New("resource has parent")
	ErrNotWorkload            = errors.New("not a workload")
	ErrSecretScanDenied       = errors.New("secret scan denied")
	ErrResourceNotInDiscovery = errors.New("resource not in discovery")
)

var _ IResourceHandler = &K8sResourceHandler{}

type K8sResourceHandler struct {
	clusterName       string
	cloudProvider     string
	k8s               *k8sinterface.KubernetesApi
	hostSensorHandler hostsensorutils.IHostSensor
	rbacObjectsAPI    *cautils.RBACObjects
	storeFactory      func() (partitionstore.Store, error)
	// componentVulnSources overrides how the vulnerability DB and CVE
	// applicability index are loaded; nil uses loadComponentVulnSources.
	componentVulnSources func(context.Context, *cautils.ScanInfo) (componentVulnSources, error)
	// apiAnswered records whether the API server responded to any List request
	// in the current collection. A query that succeeded with nothing to collect,
	// that returned NotFound, or whose response client-go retried past leaves no
	// other trace.
	apiAnswered atomic.Bool
	// maxParallelResourcePulls limits concurrent queries when pulling resources.
	maxParallelResourcePulls int
	// retrySleep overrides the backoff delay during rate-limit retries for testing.
	retrySleep func(context.Context, time.Duration) error
}

// SetMaxParallelResourcePulls configures the maximum concurrent resource pulls.
func (k8sHandler *K8sResourceHandler) SetMaxParallelResourcePulls(limit int) {
	k8sHandler.maxParallelResourcePulls = limit
}

func (k8sHandler *K8sResourceHandler) getMaxParallelPulls() int {
	if k8sHandler.maxParallelResourcePulls > 0 {
		return k8sHandler.maxParallelResourcePulls
	}
	if v := strings.TrimSpace(os.Getenv("KUBESCAPE_MAX_PARALLEL_PULLS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxParallelResourcePulls
}

// SetStoreFactory overrides the default DiskStore factory for testing or memory-only environments.
func (k8sHandler *K8sResourceHandler) SetStoreFactory(factory func() (partitionstore.Store, error)) {
	k8sHandler.storeFactory = factory
}

func (k8sHandler *K8sResourceHandler) newStore() (partitionstore.Store, error) {
	if k8sHandler.storeFactory != nil {
		return k8sHandler.storeFactory()
	}
	if v := strings.TrimSpace(os.Getenv("KUBESCAPE_PARTITION_STORE")); v != "" {
		if strings.EqualFold(v, "memory") {
			logger.L().Info("using in-memory partition store (configured by KUBESCAPE_PARTITION_STORE)")
			return partitionstore.NewMemoryStore(), nil
		}
		if !strings.EqualFold(v, "disk") {
			logger.L().Warning("unknown KUBESCAPE_PARTITION_STORE value, defaulting to disk", helpers.String("value", v))
		}
	}
	var opts []partitionstore.Option
	if baseDir := strings.TrimSpace(os.Getenv("KUBESCAPE_SPILL_DIR")); baseDir != "" {
		opts = append(opts, partitionstore.WithBaseDir(baseDir))
	}
	store, err := partitionstore.NewDiskStore(opts...)
	if err != nil {
		logger.L().Warning("failed to create disk partition store, falling back to in-memory store", helpers.Error(err))
		return partitionstore.NewMemoryStore(), nil
	}
	return store, nil
}

func NewK8sResourceHandler(ctx context.Context, k8s *k8sinterface.KubernetesApi, hostSensorHandler hostsensorutils.IHostSensor, rbacObjects *cautils.RBACObjects, clusterName string) *K8sResourceHandler {
	k8sHandler := &K8sResourceHandler{
		clusterName:       clusterName,
		k8s:               k8s,
		hostSensorHandler: hostSensorHandler,
		rbacObjectsAPI:    rbacObjects,
	}
	if err := k8sHandler.setCloudProvider(ctx); err != nil {
		logger.L().Warning("failed to set cloud provider", helpers.Error(err))
	}
	return k8sHandler
}

func (k8sHandler *K8sResourceHandler) GetResources(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (cautils.K8SResources, map[string]workloadinterface.IMetadata, cautils.ExternalResources, map[string]bool, error) {
	logger.L().Start("Accessing Kubernetes objects...")
	var err error

	if scanInfo != nil && scanInfo.MaxParallelResourcePulls > 0 {
		k8sHandler.maxParallelResourcePulls = scanInfo.MaxParallelResourcePulls
	}

	globalFieldSelectors := getFieldSelectorFromScanInfo(scanInfo)
	resolver, discoveryFailures, discoveredResources := k8sHandler.discoverScanResources(ctx, sessionObj, scanInfo)
	sessionObj.PartialGVRFailures = append(sessionObj.PartialGVRFailures, discoveryFailures...)

	if scanInfo.IsDeletedScanObject {
		sessionObj.SingleResourceScan, err = getWorkloadFromScanObject(scanInfo.ScanObject)
	} else {
		sessionObj.SingleResourceScan, err = k8sHandler.findScanObjectResource(ctx, scanInfo.ScanObject, globalFieldSelectors, resolver)
	}

	if err != nil {
		return nil, nil, nil, nil, err
	}

	scanningScope := cautils.GetScanningScope(sessionObj.Metadata.ContextMetadata)

	resourceToControl := make(map[string][]string)
	// build resources map
	// map resources based on framework required resources: map["/group/version/kind"][]<k8s workloads ids>
	policyWarnings := make(map[string]struct{})
	queryableResources, excludedRulesMap := getQueryableResourceMapFromPoliciesWithWarned(sessionObj.Policies, sessionObj.SingleResourceScan, scanningScope, resolver, policyWarnings)
	// Computed against the policy-derived query set before --include-kinds/
	// --exclude-kinds narrow it, so a deliberate scan-scope flag is not
	// misreported as a policy coverage gap. A single-resource scan is
	// narrowed to one object at the source (see resourcesFilterMap in
	// getQueryableResourceMapFromPoliciesWithWarned) and has no cluster-wide
	// coverage question to answer, so it is skipped.
	if sessionObj.SingleResourceScan == nil {
		sessionObj.UnexaminedKinds = computeUnexaminedKinds(discoveredResources, queryableResources)
	}
	filterQueryableResourcesByKind(queryableResources, scanInfo)
	sessionObj.ListedGVRs = queryableResources.ListedGVRs()
	ksResourceMap := setKSResourceMap(sessionObj.Policies, resourceToControl, resolver)
	recordDiscoveryFailureDependencies(sessionObj.Policies, sessionObj.SingleResourceScan, scanningScope, resolver, discoveryFailures, resourceToControl, policyWarnings)

	// map of Kubescape resources to control_ids
	sessionObj.ResourceToControlsMap = resourceToControl

	// pull k8s resources
	k8sHandler.apiAnswered.Store(false)
	k8sResourcesMap, allResources, failedQueries := k8sHandler.pullResourcesForScan(ctx, queryableResources, globalFieldSelectors, scanInfo.LabelSelector, sessionObj.SingleResourceScan != nil)

	// Record failed GVR statuses before any early return so BuildScanCoverage
	// has data even when every pull fails (severe RBAC restrictions).
	// Partial failures (some selectors succeeded for the GVR) are returned
	// separately so they can be surfaced without overriding the whole-GVR status.
	partialFailures := recordFailedQueryStatuses(failedQueries, k8sResourcesMap, sessionObj.InfoMap)
	appendPartialPullsToSession(ctx, sessionObj, partialFailures, "partial resource collection: some resources may be missing from scan results")

	if len(allResources) == 0 && len(failedQueries) > 0 {
		// Every query failed — nothing was collected; treat as fatal.
		// If the context was cancelled (e.g. scan timeout expired or Ctrl-C),
		// report that explicitly so users understand why the scan stopped rather
		// than seeing a confusing "failed to pull resources" message.
		if ctxErr := ctx.Err(); ctxErr != nil {
			cautils.StopSpinner()
			return k8sResourcesMap, allResources, ksResourceMap, excludedRulesMap, fmt.Errorf("scan aborted: %w", ctxErr)
		}
		cautils.StopSpinner()
		return k8sResourcesMap, allResources, ksResourceMap, excludedRulesMap, newAllQueriesFailedError(failedQueries, k8sHandler.apiAnswered.Load())
	}
	for _, f := range failedQueries {
		logger.L().Ctx(ctx).Warning("failed to pull resource type",
			helpers.String("gvr", f.gvr), helpers.Error(f.err))
	}

	// add single resource to k8s resources map (for single resource scan)
	if !scanInfo.IsDeletedScanObject {
		addSingleResourceToResourceMaps(k8sResourcesMap, allResources, sessionObj.SingleResourceScan, resolver)
	}

	// Apply kind filter before external resource collection (host, RBAC, cloud)
	// so that external control-plane data added below is never discarded.
	// Pass the single-resource-scan target so the filter can fail fast instead
	// of silently dropping the explicitly requested workload.
	context, err := applyKindFilter(k8sResourcesMap, allResources, scanInfo, sessionObj.SingleResourceScan)
	if err != nil {
		cautils.StopSpinner()
		return nil, nil, nil, nil, err
	}
	// Context kinds were listed without --label-selector; the ones it does not
	// match are evaluated but not reported.
	context, err = applyLabelSelectorContext(allResources, scanInfo.LabelSelector, context)
	if err != nil {
		cautils.StopSpinner()
		return nil, nil, nil, nil, err
	}
	sessionObj.KindFilterContext = context
	sessionObj.ControllerCandidates = make(map[string]string)
	recordControllerCandidates(sessionObj.ControllerCandidates, allResources, queryableResources.workloadRules())
	metrics.UpdateKubernetesResourcesCount(ctx, int64(len(allResources)))
	if needsSupplementalCELNamespaces(scanInfo, sessionObj.Policies) {
		context, err := k8sHandler.collectSupplementalCELNamespaces(ctx, globalFieldSelectors, namespaceContextTargets(allResources))
		if err != nil {
			return k8sResourcesMap, allResources, ksResourceMap, excludedRulesMap, err
		}
		sessionObj.CELNamespaceContext = context
	}

	numberOfWorkerNodes, err := k8sHandler.pullWorkerNodesNumber(ctx)

	if err != nil {
		logger.L().Debug("failed to collect worker nodes number", helpers.Error(err))
	} else {
		sessionObj.SetNumberOfWorkerNodes(numberOfWorkerNodes)
		metrics.UpdateWorkerNodesCount(ctx, int64(numberOfWorkerNodes))
	}

	logger.L().StopSuccess("Accessed Kubernetes objects")

	hostResources := cautils.MapHostResources(ksResourceMap)
	// check that controls use host sensor resources
	if len(hostResources) > 0 {
		if sessionObj.Metadata.ScanMetadata.HostScanner {
			logger.L().Info("Requesting Host scanner data")
			cautils.StartSpinner()
			if k8sHandler.hostSensorHandler == nil {
				// using hostSensor mock
				cautils.SetInfoMapForResources("failed to init host scanner", hostResources, sessionObj.InfoMap)
			} else {
				infoMap, partialPulls, err := k8sHandler.collectHostResources(ctx, allResources, ksResourceMap)
				if err != nil {
					logger.L().Ctx(ctx).Warning("failed to collect host scanner resources", helpers.Error(err))
					cautils.SetInfoMapForResources(err.Error(), hostResources, sessionObj.InfoMap)
				} else {
					maps.Copy(sessionObj.InfoMap, infoMap)
					appendHostSensorPartialPulls(ctx, sessionObj, partialPulls, effectiveHostGapAllowlist(sessionObj))
				}
			}
			cautils.StopSpinner()
			logger.L().Success("Requested Host scanner data")
		} else {
			cautils.SetInfoMapForResources("This control is scanned exclusively by the Kubescape operator, not the Kubescape CLI. Install the Kubescape operator:\n     https://kubescape.io/docs/install-operator/.", hostResources, sessionObj.InfoMap)
		}
	}

	sessionObj.KindFilterContext, err = k8sHandler.collectRbacResources(allResources, scanInfo, sessionObj.KindFilterContext)
	if err != nil {
		logger.L().Ctx(ctx).Warning("failed to collect rbac resources", helpers.Error(err))
	}
	// After the last list of bindings: a namespace created in between is not missing.
	if needsClusterNamespaces(scanInfo, sessionObj) {
		sessionObj.ClusterNamespaces = k8sHandler.collectClusterNamespaces(ctx)
	}
	cloudResources := cautils.MapCloudResources(ksResourceMap)

	setMapNamespaceToNumOfResources(ctx, allResources, sessionObj)

	cloudResources = k8sHandler.collectRequiredAPIServerInfo(ctx, sessionObj, allResources, ksResourceMap, cloudResources)

	// check that controls use cloud resources
	if len(cloudResources) > 0 {
		err := k8sHandler.collectCloudResources(ctx, sessionObj, allResources, ksResourceMap, cloudResources)
		if err != nil {
			cautils.SetInfoMapForResources(err.Error(), cloudResources, sessionObj.InfoMap)
			logger.L().Debug("failed to collect cloud data", helpers.Error(err))
		}
	}

	k8sHandler.collectComponentVulnerabilities(ctx, sessionObj, scanInfo, allResources, ksResourceMap)

	if scanInfo.GetScanningContext() == cautils.ContextCluster {
		k8sHandler.collectVAPResources(ctx, sessionObj)
		k8sHandler.collectWebhookConfigurations(ctx, sessionObj)
	}

	return k8sResourcesMap, allResources, ksResourceMap, excludedRulesMap, nil
}

func (k8sHandler *K8sResourceHandler) discoverScanResources(ctx context.Context, session *cautils.OPASessionObj, info *cautils.ScanInfo) (resourceResolver, []cautils.PartialGVRPull, []discoveredAPIResource) {
	lists, err := discoverResources(k8sHandler.k8s.DiscoveryClient)
	if info.GetScanningContext() == cautils.ContextCluster {
		session.UnsupportedPolicies = networkpolicy.CollectUnsupportedPolicies(ctx, k8sHandler.k8s.DynamicClient, lists, err, "")
	}
	return resolverFromDiscovery(lists, err)
}

// collectVAPResources records the cluster's admission enforcement state on the
// session. Clusters that do not serve the VAP API, and credentials that may not
// read it, are skipped without a warning: enforcement state enriches the report
// and its absence is not a scan failure.
func (k8sHandler *K8sResourceHandler) collectVAPResources(ctx context.Context, sessionObj *cautils.OPASessionObj) {
	if k8sHandler.k8s == nil {
		return
	}

	policies, bindings, err := vapreconcile.Collect(ctx, k8sHandler.k8s)
	switch {
	case errors.Is(err, vapreconcile.ErrUnsupported):
		logger.L().Debug("skipping VAP reconciliation, cluster does not serve the API")
	case errors.Is(err, vapreconcile.ErrForbidden):
		logger.L().Debug("skipping VAP reconciliation, credentials may not list admission policies", helpers.Error(err))
	case err != nil:
		logger.L().Ctx(ctx).Warning("failed to collect VAP resources", helpers.Error(err))
	default:
		sessionObj.VAPPolicies = policies
		sessionObj.VAPBindings = bindings
		if bindingsUseParamRef(bindings) {
			params, err := vapreconcile.CollectControlConfigurations(ctx, k8sHandler.k8s)
			switch {
			case errors.Is(err, vapreconcile.ErrUnsupported):
				logger.L().Debug("skipping ControlConfiguration collection, cluster does not serve the API")
			case errors.Is(err, vapreconcile.ErrForbidden):
				logger.L().Ctx(ctx).Warning("credentials may not list controlconfigurations.kubescape.io, so a binding that references one cannot be resolved and its control may fail every resource", helpers.Error(err))
			case err != nil:
				logger.L().Ctx(ctx).Warning("failed to collect ControlConfiguration resources", helpers.Error(err))
			default:
				sessionObj.VAPParamObjects = params
			}
		}
	}
}

// collectWebhookConfigurations records the cluster's validating and mutating
// admission webhook configurations on the session. Like VAP state, they only
// enrich the report, so a list that cannot be read is logged and the failure is
// kept on the collection (never as an empty list) for the analysis to report.
func (k8sHandler *K8sResourceHandler) collectWebhookConfigurations(ctx context.Context, sessionObj *cautils.OPASessionObj) {
	if k8sHandler.k8s == nil {
		return
	}
	collection, err := webhookcoverage.Collect(ctx, k8sHandler.k8s)
	if err != nil {
		logger.L().Debug("skipping admission webhook analysis", helpers.Error(err))
		return
	}
	for _, source := range []struct {
		kind string
		webhookcoverage.Source
	}{{"validating", collection.ValidatingSource}, {"mutating", collection.MutatingSource}} {
		switch {
		case errors.Is(source.Err, webhookcoverage.ErrUnsupported), errors.Is(source.Err, webhookcoverage.ErrForbidden):
			logger.L().Debug("admission webhook analysis is partial: "+source.kind+" webhook configurations unavailable", helpers.Error(source.Err))
		case source.Err != nil:
			logger.L().Ctx(ctx).Warning("failed to collect "+source.kind+" admission webhook configurations", helpers.Error(source.Err))
		}
		for _, decErr := range source.DecodeErrs {
			logger.L().Ctx(ctx).Warning("skipping undecodable admission webhook configuration", helpers.Error(decErr))
		}
	}
	sessionObj.WebhookConfigurations = collection
}

// bindingsUseParamRef reports whether any binding names a parameter object via
// spec.paramRef.name, the only form that needs the referenced object collected.
func bindingsUseParamRef(bindings []unstructured.Unstructured) bool {
	for i := range bindings {
		if bindings[i].Object == nil {
			continue
		}
		name, _, _ := unstructured.NestedString(bindings[i].Object, "spec", "paramRef", "name")
		if name != "" {
			return true
		}
	}
	return false
}

func (k8sHandler *K8sResourceHandler) GetCloudProvider() string {
	return k8sHandler.cloudProvider
}

// StreamResourcesBatches streams resources in batches so the OPA processor can
// evaluate one namespace batch at a time, bounding the evaluation input instead
// of holding the whole cluster in it. This method implements a two-phase
// approach:
// 1. First, it collects all cluster-scoped and external resources into a resident batch
// 2. Then, it streams namespace-scoped resources in batches
// The resident batch is sent first, followed by namespace batches in sorted order.
// The producer goroutine never mutates sessionObj's K8SResources,
// ExternalResources, or AllResources — the collected maps are carried on the
// resident batch and copied into the session by ProcessWithStreaming once it
// receives the batch, so NewOPAProcessor (which runs concurrently with the
// producer) never reads maps another goroutine is writing.
// Returns the batch channel, error channel, expected number of namespace batches, and any setup error.
func (k8sHandler *K8sResourceHandler) StreamResourcesBatches(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (<-chan *cautils.ResourceBatch, <-chan error, int, error) {
	logger.L().Start("Streaming Kubernetes objects in batches...")

	batchChan := make(chan *cautils.ResourceBatch, 2)
	errChan := make(chan error, 1)

	if scanInfo != nil && scanInfo.MaxParallelResourcePulls > 0 {
		k8sHandler.maxParallelResourcePulls = scanInfo.MaxParallelResourcePulls
	}

	// Setup phase: collect metadata and queryable resources
	globalFieldSelectors := getFieldSelectorFromScanInfo(scanInfo)
	resolver, discoveryFailures, discoveredResources := k8sHandler.discoverScanResources(ctx, sessionObj, scanInfo)
	sessionObj.PartialGVRFailures = append(sessionObj.PartialGVRFailures, discoveryFailures...)

	var setupErr error
	if scanInfo.IsDeletedScanObject {
		sessionObj.SingleResourceScan, setupErr = getWorkloadFromScanObject(scanInfo.ScanObject)
	} else {
		sessionObj.SingleResourceScan, setupErr = k8sHandler.findScanObjectResource(ctx, scanInfo.ScanObject, globalFieldSelectors, resolver)
	}

	if setupErr != nil {
		return nil, nil, 0, setupErr
	}

	scanningScope := cautils.GetScanningScope(sessionObj.Metadata.ContextMetadata)
	resourceToControl := make(map[string][]string)
	policyWarnings := make(map[string]struct{})
	queryableResources, excludedRulesMap := getQueryableResourceMapFromPoliciesWithWarned(sessionObj.Policies, sessionObj.SingleResourceScan, scanningScope, resolver, policyWarnings)
	// See the matching comment in GetResources: computed before kind
	// filtering narrows queryableResources, and skipped for single-resource
	// scans, so a deliberate scan-scope narrowing is never reported as a
	// policy coverage gap.
	if sessionObj.SingleResourceScan == nil {
		sessionObj.UnexaminedKinds = computeUnexaminedKinds(discoveredResources, queryableResources)
	}
	filterQueryableResourcesByKind(queryableResources, scanInfo)
	sessionObj.ListedGVRs = queryableResources.ListedGVRs()
	ksResourceMap := setKSResourceMap(sessionObj.Policies, resourceToControl, resolver)
	recordDiscoveryFailureDependencies(sessionObj.Policies, sessionObj.SingleResourceScan, scanningScope, resolver, discoveryFailures, resourceToControl, policyWarnings)
	sessionObj.ResourceToControlsMap = resourceToControl
	sessionObj.ExcludedRules = excludedRulesMap

	// Compute expected namespace count synchronously before launching
	// the goroutine so the caller has it at return time.
	expectedNamespaceBatches := k8sHandler.countNamespaces(ctx, scanInfo)

	// Start streaming goroutine
	go func() {
		defer close(errChan)
		defer close(batchChan)
		defer logger.L().StopSuccess("Done streaming Kubernetes objects")

		if err := k8sHandler.collectAndStreamBatches(ctx, queryableResources, globalFieldSelectors, sessionObj, scanInfo, ksResourceMap, batchChan, resolver); err != nil {
			errChan <- err
			return
		}
	}()

	return batchChan, errChan, expectedNamespaceBatches, nil
}

// streamingResourceScope returns the batch scope for an object. A non-nil
// namespaced value comes from Kubernetes discovery and is authoritative. The
// core/v1 Namespace exception preserves the existing evaluation contract: a
// Namespace object joins the batch for the namespace it describes.
func streamingResourceScope(obj workloadinterface.IMetadata, namespaced *bool) string {
	if obj.GetApiVersion() == "v1" && obj.GetKind() == "Namespace" {
		return cautils.ResourceScope(obj)
	}
	if namespaced == nil {
		return cautils.ResourceScope(obj)
	}
	if !*namespaced {
		return cautils.ClusterScope
	}
	if namespace := obj.GetNamespace(); namespace != "" {
		return namespace
	}
	return cautils.ClusterScope
}

// collectAndStreamBatches pulls every queryable GVR exactly once, partitions
// the results into a single resident batch (cluster-scoped and external
// resources) and one batch per namespace, then streams the resident batch
// followed by each namespace batch in deterministic order.
//
// This replaces the previous two-phase approach (collectResidentBatch +
// streamNamespaceBatches) which re-listed every GVR once per namespace,
// resulting in O(L × N) API-server LIST calls on large clusters.
//
// What this bounds is both the evaluation input and the collection peak: every
// GVR is traversed in a single pass, with namespaced objects written to an
// on-disk partition store as the pager yields them rather than held on the Go
// heap. The resident batch is emitted first, followed by each namespace batch
// loaded and streamed one at a time from disk in deterministic sorted order.
func (k8sHandler *K8sResourceHandler) collectAndStreamBatches(ctx context.Context, queryableResources QueryableResources, globalFieldSelectors IFieldSelector, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo, ksResourceMap cautils.ExternalResources, batchChan chan<- *cautils.ResourceBatch, resolver resourceResolver) error {
	store, err := k8sHandler.newStore()
	if err != nil {
		return fmt.Errorf("failed to create partition store: %w", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			logger.L().Ctx(ctx).Warning("failed to clean up partition store", helpers.Error(closeErr))
		}
	}()

	resident := cautils.NewResourceBatch(cautils.ClusterScope)
	mapNamespaceToNumberOfResources := make(map[string]int)
	committedSingleResourceInStore := false
	collectedK8sResources := queryableResources.ToK8sResourceMap()
	failedQueries := make(map[string]queryFailure)
	collectedAnyResource := false
	k8sHandler.apiAnswered.Store(false)

	// Single pass: pull each GVR once, partition by scope.
	for key := range queryableResources {
		qr := queryableResources[key]
		apiGroup, apiVersion, resource := k8sinterface.StringToResourceGroup(qr.GroupVersionResourceTriplet)
		gvr := schema.GroupVersionResource{Group: apiGroup, Version: apiVersion, Resource: resource}

		if err := store.BeginGVR(ctx, qr.GroupVersionResourceTriplet); err != nil {
			return fmt.Errorf("failed to begin partition store transaction for %s: %w", qr.GroupVersionResourceTriplet, err)
		}

		var firstResourceID string
		collectedFromGVR := false
		stagedSingleResourceInStore := false

		// Partition each object as the pager yields it: cluster-scoped objects
		// land in the resident batch, while namespaced objects are spilled to
		// the partition store rather than held on the Go heap.
		selectorErrs, sinkErr := k8sHandler.pullSingleResourceInto(ctx, &gvr, labelSelectorForQuery(qr, scanInfo.LabelSelector), qr.FieldSelectors, globalFieldSelectors, qr.Namespaced, func(obj *unstructured.Unstructured) error {
			if sessionObj.SingleResourceScan != nil && isOwnedScanWorkload(obj) {
				return nil
			}
			metaObj := objectsenvelopes.NewObject(obj.Object)
			if metaObj == nil {
				// Same drop as ConvertMapListToMeta: an object no envelope
				// recognizes is not a scannable resource.
				return nil
			}
			if !collectedFromGVR {
				firstResourceID = metaObj.GetID()
				collectedFromGVR = true
			}

			scope := streamingResourceScope(metaObj, qr.Namespaced)
			if scope == cautils.ClusterScope {
				resident.K8SResources[qr.GroupVersionResourceTriplet] = append(resident.K8SResources[qr.GroupVersionResourceTriplet], metaObj.GetID())
				resident.AllResources[metaObj.GetID()] = metaObj
			} else {
				if sessionObj.SingleResourceScan != nil && metaObj.GetID() == sessionObj.SingleResourceScan.GetID() {
					stagedSingleResourceInStore = true
				}
				if err := store.Put(ctx, scope, metaObj); err != nil {
					return err
				}
			}
			return nil
		})

		for k, v := range classifySelectorFailures(qr.GroupVersionResourceTriplet, selectorErrs) {
			failedQueries[k] = v
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			_ = store.RollbackGVR(context.WithoutCancel(ctx), qr.GroupVersionResourceTriplet)
			return ctxErr
		}

		if sinkErr != nil {
			if rbErr := store.RollbackGVR(context.WithoutCancel(ctx), qr.GroupVersionResourceTriplet); rbErr != nil {
				combined := errors.Join(sinkErr, fmt.Errorf("failed to rollback GVR %s: %w", qr.GroupVersionResourceTriplet, rbErr))
				failedQueries[qr.GroupVersionResourceTriplet] = queryFailure{
					gvr: qr.GroupVersionResourceTriplet,
					err: combined,
				}
				return fmt.Errorf("failed to rollback GVR transaction for %s: %w", qr.GroupVersionResourceTriplet, combined)
			}
			failedQueries[qr.GroupVersionResourceTriplet] = queryFailure{
				gvr: qr.GroupVersionResourceTriplet,
				err: sinkErr,
			}
		} else if len(selectorErrs) > 0 && !collectedFromGVR {
			if rbErr := store.RollbackGVR(context.WithoutCancel(ctx), qr.GroupVersionResourceTriplet); rbErr != nil {
				origErrs := make([]error, 0, len(selectorErrs)+1)
				for _, se := range selectorErrs {
					origErrs = append(origErrs, se.err)
				}
				origErrs = append(origErrs, fmt.Errorf("failed to rollback GVR %s: %w", qr.GroupVersionResourceTriplet, rbErr))
				combined := errors.Join(origErrs...)
				failedQueries[qr.GroupVersionResourceTriplet] = queryFailure{
					gvr: qr.GroupVersionResourceTriplet,
					err: combined,
				}
				return fmt.Errorf("failed to rollback GVR transaction for %s: %w", qr.GroupVersionResourceTriplet, combined)
			}
		} else {
			if err := store.CommitGVR(ctx, qr.GroupVersionResourceTriplet); err != nil {
				if rbErr := store.RollbackGVR(context.WithoutCancel(ctx), qr.GroupVersionResourceTriplet); rbErr != nil {
					return fmt.Errorf("failed to commit GVR transaction for %s (%w) and rollback failed: %w", qr.GroupVersionResourceTriplet, err, rbErr)
				}
				return fmt.Errorf("failed to commit GVR transaction for %s: %w", qr.GroupVersionResourceTriplet, err)
			}
			if stagedSingleResourceInStore {
				committedSingleResourceInStore = true
			}
		}

		if collectedFromGVR && sinkErr == nil {
			// recordFailedQueryStatuses only distinguishes an empty GVR from a
			// non-empty one. Keep one representative ID instead of duplicating
			// every ID already retained in the streaming batches.
			collectedK8sResources[qr.GroupVersionResourceTriplet] = []string{firstResourceID}
			collectedAnyResource = true
		}
	}

	// A resource served at several API versions is scoped identically under
	// every version (same metadata.namespace), so its aliases always land in
	// the same batch and can be deduplicated per batch. Resident aliases are
	// collapsed here; namespaced aliases are collapsed per partition as each
	// batch is loaded from the store during streaming.
	dedupeServedVersionAliases(resident.K8SResources, resident.AllResources)

	// Preserve the eager collector's failure contract. Whole-GVR failures feed
	// InfoMap, while selector failures for a GVR that returned some resources
	// remain non-fatal and are surfaced as partial coverage.
	partialFailures := recordFailedQueryStatuses(failedQueries, collectedK8sResources, sessionObj.InfoMap)
	if len(partialFailures) > 0 {
		sessionObj.PartialGVRFailures = append(sessionObj.PartialGVRFailures, partialFailures...)
		for _, p := range partialFailures {
			logger.L().Ctx(ctx).Warning("partial resource collection: some resources may be missing from scan results",
				helpers.String("gvr", p.GVR),
				helpers.String("selector", p.Selector),
				helpers.String("error", p.Error))
		}
	}
	if !collectedAnyResource && len(failedQueries) > 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("scan aborted: %w", ctxErr)
		}
		return newAllQueriesFailedError(failedQueries, k8sHandler.apiAnswered.Load())
	}
	for _, f := range failedQueries {
		logger.L().Ctx(ctx).Warning("failed to pull resource type",
			helpers.String("gvr", f.gvr), helpers.Error(f.err))
	}

	if err := store.Seal(ctx); err != nil {
		return fmt.Errorf("failed to seal partition store: %w", err)
	}

	// Collect external resources (host, cloud, RBAC, VAP) into the resident batch.
	allResources := resident.AllResources

	singleResourceAlreadyCollected := committedSingleResourceInStore
	if sessionObj.SingleResourceScan != nil {
		if _, inResident := resident.AllResources[sessionObj.SingleResourceScan.GetID()]; inResident {
			singleResourceAlreadyCollected = true
		}
	}

	if !scanInfo.IsDeletedScanObject &&
		sessionObj.SingleResourceScan != nil &&
		!singleResourceAlreadyCollected {
		addSingleResourceToResourceMaps(resident.K8SResources, allResources, sessionObj.SingleResourceScan, resolver)
	}

	residentContext, err := applyKindFilter(resident.K8SResources, resident.AllResources, scanInfo, sessionObj.SingleResourceScan)
	if err != nil {
		return err
	}
	residentContext, err = applyLabelSelectorContext(resident.AllResources, scanInfo.LabelSelector, residentContext)
	if err != nil {
		return err
	}
	resident.KindFilterContext = residentContext
	residentK8sCount := len(resident.AllResources) - len(residentContext)
	if committedSingleResourceInStore && sessionObj.SingleResourceScan != nil {
		if _, inResident := resident.AllResources[sessionObj.SingleResourceScan.GetID()]; inResident {
			residentK8sCount--
		}
	}
	if needsSupplementalCELNamespaces(scanInfo, sessionObj.Policies) {
		needed := namespaceContextTargets(resident.AllResources)
		for _, namespace := range store.Namespaces() {
			if namespace != cautils.ClusterScope {
				needed[namespace] = struct{}{}
			}
		}
		context, err := k8sHandler.collectSupplementalCELNamespaces(ctx, globalFieldSelectors, needed)
		if err != nil {
			return err
		}
		resident.CELNamespaceContext = context
	}

	if k8sHandler.k8s != nil {
		numberOfWorkerNodes, err := k8sHandler.pullWorkerNodesNumber(ctx)
		if err != nil {
			logger.L().Debug("failed to collect worker nodes number", helpers.Error(err))
		} else {
			sessionObj.SetNumberOfWorkerNodes(numberOfWorkerNodes)
			metrics.UpdateWorkerNodesCount(ctx, int64(numberOfWorkerNodes))
		}
	}

	hostResources := cautils.MapHostResources(ksResourceMap)
	// check that controls use host sensor resources
	if len(hostResources) > 0 {
		if sessionObj.Metadata.ScanMetadata.HostScanner {
			logger.L().Info("Requesting Host scanner data")
			if k8sHandler.hostSensorHandler == nil {
				cautils.SetInfoMapForResources("failed to init host scanner", hostResources, sessionObj.InfoMap)
			} else {
				infoMap, partialPulls, err := k8sHandler.collectHostResources(ctx, allResources, ksResourceMap)
				if err != nil {
					logger.L().Ctx(ctx).Warning("failed to collect host scanner resources", helpers.Error(err))
					cautils.SetInfoMapForResources(err.Error(), hostResources, sessionObj.InfoMap)
				} else {
					maps.Copy(sessionObj.InfoMap, infoMap)
					appendHostSensorPartialPulls(ctx, sessionObj, partialPulls, effectiveHostGapAllowlist(sessionObj))
				}
			}
			logger.L().Success("Requested Host scanner data")
		} else {
			cautils.SetInfoMapForResources("This control is scanned exclusively by the Kubescape operator, not the Kubescape CLI. Install the Kubescape operator:\n     https://kubescape.io/docs/install-operator/.", hostResources, sessionObj.InfoMap)
		}
	}

	residentContext, err = k8sHandler.collectRbacResources(allResources, scanInfo, residentContext)
	if err != nil {
		logger.L().Ctx(ctx).Warning("failed to collect rbac resources", helpers.Error(err))
	}
	resident.KindFilterContext = residentContext
	// After the last list of bindings: a namespace created in between is not missing.
	if needsClusterNamespaces(scanInfo, sessionObj) {
		sessionObj.ClusterNamespaces = k8sHandler.collectClusterNamespaces(ctx)
	}

	cloudResources := cautils.MapCloudResources(ksResourceMap)

	// Accumulate resident top-level resources into mapNamespaceToNumberOfResources,
	// skipping SingleResourceScan if it was already ingested and counted in the store.
	// Track counted IDs to prevent double counting RBAC-injected or resident namespaced
	// resources when partition batches are streamed.
	residentCountedIDs := make(map[string]struct{})
	for resourceID, resource := range allResources {
		if committedSingleResourceInStore && sessionObj.SingleResourceScan != nil && resourceID == sessionObj.SingleResourceScan.GetID() {
			continue
		}
		// Objects kept only as kind-filter context are not scan targets.
		if _, contextOnly := residentContext[resourceID]; contextOnly {
			continue
		}
		if obj := workloadinterface.NewWorkloadObj(resource.GetObject()); obj != nil {
			ownerReferences, err := obj.GetOwnerReferences()
			if err == nil {
				if len(ownerReferences) == 0 {
					if ns := resource.GetNamespace(); ns != "" {
						if obj.GetKind() != "Job" {
							mapNamespaceToNumberOfResources[ns]++
							residentCountedIDs[resourceID] = struct{}{}
						}
					}
				}
			} else {
				logger.L().Ctx(ctx).Warning(fmt.Sprintf("failed to get owner references. Resource %s will not be counted", obj.GetName()), helpers.Error(err))
			}
		}
	}

	cloudResources = k8sHandler.collectRequiredAPIServerInfo(ctx, sessionObj, allResources, ksResourceMap, cloudResources)
	if len(cloudResources) > 0 {
		if err := k8sHandler.collectCloudResources(ctx, sessionObj, allResources, ksResourceMap, cloudResources); err != nil {
			cautils.SetInfoMapForResources(err.Error(), cloudResources, sessionObj.InfoMap)
		}
	}

	k8sHandler.collectComponentVulnerabilities(ctx, sessionObj, scanInfo, allResources, ksResourceMap)

	if scanInfo.GetScanningContext() == cautils.ContextCluster {
		k8sHandler.collectVAPResources(ctx, sessionObj)
		k8sHandler.collectWebhookConfigurations(ctx, sessionObj)
	}

	for groupResource, ids := range ksResourceMap {
		for _, id := range ids {
			if _, ok := allResources[id]; ok {
				resident.ExternalResources[groupResource] = append(resident.ExternalResources[groupResource], id)
			}
		}
	}

	// Note: the resident batch deliberately carries K8SResources,
	// ExternalResources, and AllResources instead of the producer writing them
	// to sessionObj. This goroutine runs concurrently with the caller's
	// NewOPAProcessor, which snapshots len(sessionObj.AllResources) at
	// construction; writing those fields here would be an unsynchronised
	// concurrent write against that read. ProcessWithStreaming copies the
	// resident batch into the processor (sessionObj) after receiving it, so the
	// maps still land on the session by the time downstream stages run.

	// Stream resident batch first.
	select {
	case batchChan <- resident:
	case <-ctx.Done():
		return ctx.Err()
	}

	// Stream namespace batches in deterministic sorted order, loading one
	// partition at a time and purging it from disk to bound storage.
	sessionObj.ControllerCandidates = make(map[string]string)
	rules := queryableResources.workloadRules()
	deduplicatedStoredResources := 0
	for _, ns := range store.Namespaces() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		batch, err := store.LoadBatch(ctx, ns)
		if err != nil {
			return fmt.Errorf("failed to load partition for namespace %s: %w", ns, err)
		}

		dedupeServedVersionAliases(batch.K8SResources, batch.AllResources)
		batchContext, err := applyKindFilter(batch.K8SResources, batch.AllResources, scanInfo, sessionObj.SingleResourceScan)
		if err != nil {
			return err
		}
		batchContext, err = applyLabelSelectorContext(batch.AllResources, scanInfo.LabelSelector, batchContext)
		if err != nil {
			return err
		}
		recordControllerCandidates(sessionObj.ControllerCandidates, batch.AllResources, rules)
		batch.KindFilterContext = batchContext

		addNamespaceResourceCounts(ctx, batch.AllResources, mapNamespaceToNumberOfResources, residentCountedIDs, batchContext)
		deduplicatedStoredResources += len(batch.AllResources) - len(batchContext)

		select {
		case batchChan <- batch:
		case <-ctx.Done():
			return ctx.Err()
		}

		if err := store.PurgeNamespace(ns); err != nil {
			logger.L().Ctx(ctx).Warning("failed to purge partition for namespace", helpers.String("namespace", ns), helpers.Error(err))
		}
		batch = nil
	}

	sessionObj.SetMapNamespaceToNumberOfResources(mapNamespaceToNumberOfResources)
	totalK8sResources := residentK8sCount + deduplicatedStoredResources
	metrics.UpdateKubernetesResourcesCount(ctx, int64(totalK8sResources))

	return nil
}

// findScanObjectResource pulls the requested k8s object to be scanned from the api server
func (k8sHandler *K8sResourceHandler) findScanObjectResource(ctx context.Context, resource *objectsenvelopes.ScanObject, globalFieldSelector IFieldSelector, resolver resourceResolver) (workloadinterface.IWorkload, error) {
	if resource == nil {
		return nil, nil
	}

	logger.L().Debug("Single resource scan", helpers.String("resource", resource.GetID()))

	var resolved []resolvedResource
	if resource.GetApiVersion() == "" {
		// Keep the legacy single-resource behavior for built-in objects whose
		// callers omit apiVersion. CRDs still require their declared apiVersion
		// so discovery can select an unambiguous GVR.
		groupVersionResource, err := k8sinterface.GetGroupVersionResource(cautils.NormalizeWorkloadKind(resource.GetKind()))
		if err == nil {
			resolved = []resolvedResource{{
				groupVersionResourceTriplet: k8sinterface.GroupVersionResourceToString(&groupVersionResource),
			}}
		} else {
			return nil, fmt.Errorf("apiVersion is required to resolve non-built-in resource %q for a single-resource scan", resource.GetKind())
		}
	} else {
		g, v := k8sinterface.SplitApiVersion(resource.GetApiVersion())
		resolved = resolver(g, v, resource.GetKind())
	}
	if len(resolved) != 1 {
		// mcpserver-sentinel: ErrResourceNotInDiscovery — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("resource not found in Kubernetes discovery: %s: %w", k8sinterface.GetReadableID(resource), ErrResourceNotInDiscovery)
	}
	apiGroup, apiVersion, resourceName := k8sinterface.StringToResourceGroup(resolved[0].groupVersionResourceTriplet)
	if apiGroup == "" && resourceName == "secrets" {
		// Defense in depth: a Secret is not a useful single-resource scan
		// target, so reject it here instead of fetching it and discarding it
		// later. Rejecting before pullSingleResource avoids an unnecessary
		// Kubernetes API call (and the RBAC it requires) and guarantees Secret
		// objects are never retrieved from the cluster in single-resource scan
		// mode, rather than relying solely on downstream sanitization
		// (removeData()/removeSecretData(), which redacts "data" and
		// "stringData" to "XXXXXX").
		//
		// The GVR is resolved from cluster discovery, not from the
		// client-supplied kind string, so this check cannot be sidestepped with
		// casing or aliasing tricks.
		// mcpserver-sentinel: ErrSecretScanDenied — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("scanning Secret resources via single resource scan is not supported: %s: %w", k8sinterface.GetReadableID(resource), ErrSecretScanDenied)
	}
	gvr := schema.GroupVersionResource{Group: apiGroup, Version: apiVersion, Resource: resourceName}
	isNamespaced := (resolved[0].namespaced != nil && *resolved[0].namespaced) || (resolved[0].namespaced == nil && k8sinterface.IsNamespaceScope(&gvr))

	// When the target resource's namespace is known (or the resource is cluster-scoped),
	// retrieve it directly via Get. This adheres to least-privilege RBAC (requires only 'get',
	// not 'list') and respects RBAC resourceNames restrictions.
	if !isNamespaced || resource.GetNamespace() != "" {
		targetNS := resource.GetNamespace()
		if targetNS == "" && isCoreNamespaceResource(&gvr) {
			targetNS = resource.GetName()
		}
		if globalFieldSelector != nil && !globalFieldSelector.AllowsNamespace(&gvr, targetNS, resolved[0].namespaced) {
			// mcpserver-sentinel: ErrResourceNotFound — do not change without updating cmd/mcpserver/mcperror_classify.go
			return nil, fmt.Errorf("resource %s was not found: %w", k8sinterface.GetReadableID(resource), ErrResourceNotFound)
		}

		var clientResource dynamic.ResourceInterface = k8sHandler.k8s.DynamicClient.Resource(gvr)
		if isNamespaced {
			clientResource = k8sHandler.k8s.DynamicClient.Resource(gvr).Namespace(resource.GetNamespace())
		}
		uObj, err := clientResource.Get(ctx, resource.GetName(), metav1.GetOptions{})
		if err == nil {
			if globalFieldSelector != nil {
				objNS := uObj.GetNamespace()
				if objNS == "" && isCoreNamespaceResource(&gvr) {
					objNS = uObj.GetName()
				}
				if !globalFieldSelector.AllowsNamespace(&gvr, objNS, resolved[0].namespaced) {
					// mcpserver-sentinel: ErrResourceNotFound — do not change without updating cmd/mcpserver/mcperror_classify.go
					return nil, fmt.Errorf("resource %s was not found: %w", k8sinterface.GetReadableID(resource), ErrResourceNotFound)
				}
			}
			if isTypeWorkload(uObj.Object) && workloadHasParent(uObj.Object) {
				// mcpserver-sentinel: ErrResourceHasParent — do not change without updating cmd/mcpserver/mcperror_classify.go
				return nil, fmt.Errorf("resource %s has a parent and cannot be scanned: %w", k8sinterface.GetReadableID(resource), ErrResourceHasParent)
			}
			if !isTypeWorkload(uObj.Object) {
				// mcpserver-sentinel: ErrNotWorkload — do not change without updating cmd/mcpserver/mcperror_classify.go
				return nil, fmt.Errorf("%s is not a valid Kubernetes workload: %w", k8sinterface.GetReadableID(resource), ErrNotWorkload)
			}
			return workloadinterface.NewWorkloadObj(uObj.Object), nil
		}
		if apierrors.IsNotFound(err) {
			// mcpserver-sentinel: ErrResourceNotFound — do not change without updating cmd/mcpserver/mcperror_classify.go
			return nil, fmt.Errorf("resource %s was not found: %w", k8sinterface.GetReadableID(resource), ErrResourceNotFound)
		}
		// If Get failed with another error (e.g. Forbidden if the account was granted
		// 'list' but not 'get', or an unexpected API issue), log and fall back to
		// pullSingleResource for backwards compatibility.
		logger.L().Debug("direct get failed, falling back to list",
			helpers.String("resource", k8sinterface.GetReadableID(resource)),
			helpers.Error(err))
	}

	// For namespaced resources where namespace is omitted (cluster-wide search across all namespaces),
	// or as a fallback if Get failed, search via List using field selectors.
	fieldSelectors := getNameFieldSelectorString(resource.GetName(), FieldSelectorsEqualsOperator)
	listSelector, listScope := globalFieldSelector, resolved[0].namespaced
	if namespace := resource.GetNamespace(); namespace != "" && isNamespaced {
		// The target passed the namespace eligibility check above. Use its
		// namespaced endpoint so LIST is authorized in that namespace.
		listSelector = NewIncludeSelector(namespace)
		listScope = &isNamespaced
	}
	result, selectorErrs := k8sHandler.pullSingleResource(ctx, &gvr, "", fieldSelectors, listSelector, listScope)
	// Keep the same explicit-target semantics as the direct GET above.
	result = slices.DeleteFunc(result, func(obj unstructured.Unstructured) bool {
		return isOwnedScanWorkload(&obj)
	})

	if len(result) == 0 && len(selectorErrs) > 0 {
		return nil, fmt.Errorf("failed to get resource %s, reason: %w", k8sinterface.GetReadableID(resource), selectorErrs[0].err)
	}
	for _, se := range selectorErrs {
		logger.L().Warning("partial collection during single resource scan",
			helpers.String("resource", k8sinterface.GetReadableID(resource)),
			helpers.String("selector", se.selector),
			helpers.Error(se.err))
	}

	if len(result) == 0 {
		// mcpserver-sentinel: ErrResourceNotFound — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("resource %s was not found: %w", k8sinterface.GetReadableID(resource), ErrResourceNotFound)
	}

	metaObjs := ConvertMapListToMeta(k8sinterface.ConvertUnstructuredSliceToMap(result))
	if len(metaObjs) == 0 {
		// mcpserver-sentinel: ErrResourceHasParent — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("resource %s has a parent and cannot be scanned: %w", k8sinterface.GetReadableID(resource), ErrResourceHasParent)
	}

	if len(metaObjs) > 1 {
		// mcpserver-sentinel: ErrAmbiguousResource — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("more than one resource found for %s: %w", k8sinterface.GetReadableID(resource), ErrAmbiguousResource)
	}

	if !isTypeWorkload(metaObjs[0].GetObject()) {
		// mcpserver-sentinel: ErrNotWorkload — do not change without updating cmd/mcpserver/mcperror_classify.go
		return nil, fmt.Errorf("%s is not a valid Kubernetes workload: %w", k8sinterface.GetReadableID(resource), ErrNotWorkload)
	}

	wl := workloadinterface.NewWorkloadObj(metaObjs[0].GetObject())
	return wl, nil
}

func isTypeWorkload(obj map[string]interface{}) bool {
	if k8sinterface.IsTypeWorkload(obj) {
		return true
	}
	if obj == nil {
		return false
	}
	apiVersion, ok := obj["apiVersion"].(string)
	if !ok {
		return false
	}
	kind, ok := obj["kind"].(string)
	if !ok {
		return false
	}
	return cautils.IsOfficialEvent(kind, apiVersion)
}

func (k8sHandler *K8sResourceHandler) collectCloudResources(ctx context.Context, sessionObj *cautils.OPASessionObj, allResources map[string]workloadinterface.IMetadata, externalResourceMap cautils.ExternalResources, cloudResources []string) error {

	if k8sHandler.cloudProvider == "" {
		return fmt.Errorf("failed to get cloud provider, cluster: %s", k8sHandler.clusterName)
	}

	logger.L().Start("Downloading cloud resources...")

	if sessionObj.Metadata != nil && sessionObj.Metadata.ContextMetadata.ClusterContextMetadata != nil {
		sessionObj.Metadata.ContextMetadata.ClusterContextMetadata.CloudProvider = k8sHandler.cloudProvider
	}

	logger.L().Debug("cloud", helpers.String("clusterName", k8sHandler.clusterName), helpers.String("provider", k8sHandler.cloudProvider))

	for resourceKind, resourceGetter := range cloudResourceGetterMapping {
		if !cloudResourceRequired(cloudResources, resourceKind) {
			continue
		}

		logger.L().Debug("Collecting cloud data ", helpers.String("resourceKind", resourceKind))
		wl, err := resourceGetter(k8sHandler.clusterName, k8sHandler.cloudProvider)
		if err != nil {
			var reason string
			switch {
			case strings.Contains(err.Error(), cloudv1.NotSupportedMsg):
				// silently skip unsupported providers
				continue
			case errors.Is(err, cloudsupport.ErrCloudDescribeUnavailable):
				logger.L().Debug("cloud describe unavailable, continuing scan", helpers.String("resourceKind", resourceKind), helpers.Error(err))
				reason = "cloud-describe-unavailable"
			default:
				logger.L().Debug("failed to get cloud data", helpers.String("resourceKind", resourceKind), helpers.Error(err))
				reason = fmt.Sprintf("failed to get %s descriptive information. Read more: https://kubescape.io/docs/integrations/kubescape-integration-with-cloud-providers/", strings.ToUpper(k8sHandler.cloudProvider))
			}

			var failedResources []string
			for _, resource := range cloudResources {
				if strings.Contains(resource, resourceKind) {
					failedResources = append(failedResources, resource)
				}
			}
			cautils.SetInfoMapForResources(reason, failedResources, sessionObj.InfoMap)
			continue
		}

		allResources[wl.GetID()] = wl
		externalResourceMap[fmt.Sprintf("%s/%s", wl.GetApiVersion(), wl.GetKind())] = []string{wl.GetID()}
	}
	logger.L().StopSuccess("Downloaded cloud resources")

	return nil
}

// collectRequiredAPIServerInfo collects the APIServerInfo resource when a
// control needs it, and returns the remaining cloud resources. APIServerInfo
// comes from the API server's version endpoint, so it is collected whether or
// not the cluster runs on a known cloud provider; collectCloudResources stops
// early without one. On failure its entries are marked in the InfoMap, the
// same way failed cloud resources are.
func (k8sHandler *K8sResourceHandler) collectRequiredAPIServerInfo(ctx context.Context, sessionObj *cautils.OPASessionObj, allResources map[string]workloadinterface.IMetadata, externalResourceMap cautils.ExternalResources, cloudResources []string) []string {
	var apiServerInfo, remaining []string
	for _, resource := range cloudResources {
		if strings.Contains(resource, string(cloudsupport.TypeApiServerInfo)) {
			apiServerInfo = append(apiServerInfo, resource)
		} else {
			remaining = append(remaining, resource)
		}
	}
	if len(apiServerInfo) == 0 {
		return cloudResources
	}
	if err := k8sHandler.collectAPIServerInfoResource(allResources, externalResourceMap); err != nil {
		logger.L().Ctx(ctx).Warning("failed to collect api server info resource", helpers.Error(err))
		cautils.SetInfoMapForResources(err.Error(), apiServerInfo, sessionObj.InfoMap)
	}
	return remaining
}

func cloudResourceRequired(cloudResources []string, resource string) bool {
	for _, cresource := range cloudResources {
		if strings.Contains(cresource, resource) {
			return true
		}
	}
	return false
}

func (k8sHandler *K8sResourceHandler) collectAPIServerInfoResource(allResources map[string]workloadinterface.IMetadata, externalResourceMap cautils.ExternalResources) error {
	clusterAPIServerInfo, err := k8sHandler.k8s.DiscoveryClient.ServerVersion()
	if err != nil {
		return err
	}
	resource := cloudsupport.NewApiServerVersionInfo(clusterAPIServerInfo)
	allResources[resource.GetID()] = resource
	externalResourceMap[fmt.Sprintf("%s/%s", resource.GetApiVersion(), resource.GetKind())] = []string{resource.GetID()}

	return nil
}

func (k8sHandler *K8sResourceHandler) GetClusterAPIServerInfo(ctx context.Context) *version.Info {
	clusterAPIServerInfo, err := k8sHandler.k8s.DiscoveryClient.ServerVersion()
	if err != nil {
		logger.L().Ctx(ctx).Warning("failed to discover API server information", helpers.Error(err))
		return nil
	}
	return clusterAPIServerInfo
}

// set  namespaceToNumOfResources map in report
func setMapNamespaceToNumOfResources(ctx context.Context, allResources map[string]workloadinterface.IMetadata, sessionObj *cautils.OPASessionObj) {
	mapNamespaceToNumberOfResources := make(map[string]int)
	addNamespaceResourceCounts(ctx, allResources, mapNamespaceToNumberOfResources, nil, sessionObj.KindFilterContext)
	sessionObj.SetMapNamespaceToNumberOfResources(mapNamespaceToNumberOfResources)
}

// addNamespaceResourceCounts accumulates reportable top-level resources into
// mapNamespaceToNumberOfResources (workloads without ownerReferences, excluding
// Jobs). If alreadyCounted is non-nil, a resource whose ID is present in alreadyCounted
// is skipped; callers with unique maps can pass nil. skip holds IDs that are not
// scan targets (kind-filter evaluation context) and is skipped as well.
func addNamespaceResourceCounts(ctx context.Context, allResources map[string]workloadinterface.IMetadata, mapNamespaceToNumberOfResources map[string]int, alreadyCounted, skip map[string]struct{}) {
	for resourceID, resource := range allResources {
		if alreadyCounted != nil {
			if _, counted := alreadyCounted[resourceID]; counted {
				continue
			}
		}
		if skip != nil {
			if _, contextOnly := skip[resourceID]; contextOnly {
				continue
			}
		}
		if obj := workloadinterface.NewWorkloadObj(resource.GetObject()); obj != nil {
			ownerReferences, err := obj.GetOwnerReferences()
			if err == nil {
				// Add an object to the map if the object does not have a parent but is contained within a namespace (except Job)
				if len(ownerReferences) == 0 {
					if ns := resource.GetNamespace(); ns != "" {
						if obj.GetKind() != "Job" {
							mapNamespaceToNumberOfResources[ns]++
						}
					}
				}
			} else {
				logger.L().Ctx(ctx).Warning(fmt.Sprintf("failed to get owner references. Resource %s will not be counted", obj.GetName()), helpers.Error(err))
			}
		}
	}
}

// queryFailure records a failed pull at query granularity (GVR + field selectors).
type queryFailure struct {
	gvr      string
	selector string // the field selector that failed; empty for whole-GVR failures
	err      error
}

// ErrNoResourcesCollected matches the error returned when every Kubernetes
// resource query failed, so a caller can tell a failure to collect from the
// cluster apart from any other scan error.
var ErrNoResourcesCollected = errors.New("failed to pull any Kubernetes resources")

// allQueriesFailedError keeps every query's error reachable through Unwrap, so
// a caller can tell a cluster that could not be reached from one that answered
// and refused.
type allQueriesFailedError struct {
	message  string
	failures []error
	answered bool
}

func newAllQueriesFailedError(failedQueries map[string]queryFailure, answered bool) error {
	combined := make([]string, 0, len(failedQueries))
	failures := make([]error, 0, len(failedQueries))
	for _, f := range failedQueries {
		combined = append(combined, fmt.Sprintf("%s: %s", f.gvr, f.err.Error()))
		failures = append(failures, f.err)
	}
	return &allQueriesFailedError{
		message:  ErrNoResourcesCollected.Error() + ": " + strings.Join(combined, "; "),
		failures: failures,
		answered: answered,
	}
}

func (e *allQueriesFailedError) Error() string { return e.message }

func (e *allQueriesFailedError) Unwrap() []error { return e.failures }

func (e *allQueriesFailedError) Is(target error) bool { return target == ErrNoResourcesCollected }

// APIServerAnswered reports whether the API server responded to any query in
// the collection, which the failures alone cannot show.
func (e *allQueriesFailedError) APIServerAnswered() bool { return e.answered }

// apiServerResponded reports whether a List call got a response from the API
// server: a result, or an error status such as NotFound or Forbidden.
func apiServerResponded(err error) bool {
	var status apierrors.APIStatus
	return err == nil || errors.As(err, &status)
}

// selectorFailure records a single per-field-selector LIST error inside pullSingleResource.
type selectorFailure struct {
	selector string
	err      error
}

// classifySelectorFailures keys selectorErrs by "<gvrTriplet>/<selector>" for
// a caller's failedQueries map, dropping failures whose wrapped cause is a
// missing-resource 404: controls may reference optional CRDs that are not
// installed, so a missing resource is not a scan coverage failure. Using the
// typed API status (rather than matching the error message text) avoids
// missing a NotFound whose message differs, and avoids silently swallowing an
// unrelated transport/proxy error that happens to contain the same sentence.
func classifySelectorFailures(gvrTriplet string, selectorErrs []selectorFailure) map[string]queryFailure {
	if len(selectorErrs) == 0 {
		return nil
	}

	failures := make(map[string]queryFailure, len(selectorErrs))
	for _, se := range selectorErrs {
		if apierrors.IsNotFound(se.err) {
			continue
		}
		qualifiedKey := gvrTriplet + "/" + se.selector
		failures[qualifiedKey] = queryFailure{
			gvr:      gvrTriplet,
			selector: se.selector,
			err:      se.err,
		}
	}
	return failures
}

const (
	defaultMaxParallelResourcePulls = 8
	maxParallelResourcePulls        = defaultMaxParallelResourcePulls
)

// isOwnedScanWorkload identifies workloads omitted from named-scan LIST context.
// The explicitly selected workload is added independently of this filter.
func isOwnedScanWorkload(obj *unstructured.Unstructured) bool {
	return k8sinterface.IsTypeWorkload(obj.Object) && workloadHasParent(obj.Object)
}

func (k8sHandler *K8sResourceHandler) pullResources(ctx context.Context, queryableResources QueryableResources, globalFieldSelectors IFieldSelector, labelSelector string) (cautils.K8SResources, map[string]workloadinterface.IMetadata, map[string]queryFailure) {
	return k8sHandler.pullResourcesForScan(ctx, queryableResources, globalFieldSelectors, labelSelector, false)
}

func (k8sHandler *K8sResourceHandler) pullResourcesForScan(ctx context.Context, queryableResources QueryableResources, globalFieldSelectors IFieldSelector, labelSelector string, namedScan bool) (cautils.K8SResources, map[string]workloadinterface.IMetadata, map[string]queryFailure) {
	k8sResources := queryableResources.ToK8sResourceMap()
	allResources := map[string]workloadinterface.IMetadata{}

	failedQueries := map[string]queryFailure{}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	recordCanceled := func(qr QueryableResource, err error) {
		mu.Lock()
		failedQueries[qr.GroupVersionResourceTriplet] = queryFailure{gvr: qr.GroupVersionResourceTriplet, err: err}
		mu.Unlock()
	}
	pull := func(qr QueryableResource) {
		if err := ctx.Err(); err != nil {
			recordCanceled(qr, err)
			return
		}
		apiGroup, apiVersion, resource := k8sinterface.StringToResourceGroup(qr.GroupVersionResourceTriplet)
		gvr := schema.GroupVersionResource{Group: apiGroup, Version: apiVersion, Resource: resource}
		result, selectorErrs := k8sHandler.pullSingleResource(ctx, &gvr, labelSelectorForQuery(qr, labelSelector), qr.FieldSelectors, globalFieldSelectors, qr.Namespaced)
		if err := ctx.Err(); err != nil {
			recordCanceled(qr, err)
			return
		}

		if failures := classifySelectorFailures(qr.GroupVersionResourceTriplet, selectorErrs); len(failures) > 0 {
			mu.Lock()
			for k, v := range failures {
				failedQueries[k] = v
			}
			mu.Unlock()
		}

		if len(result) == 0 && len(selectorErrs) > 0 {
			return
		}

		if namedScan {
			result = slices.DeleteFunc(result, func(obj unstructured.Unstructured) bool { return isOwnedScanWorkload(&obj) })
		}

		metaObjs := ConvertMapListToMeta(k8sinterface.ConvertUnstructuredSliceToMap(result))
		ids := workloadinterface.ListMetaIDs(metaObjs)

		mu.Lock()
		for j := range metaObjs {
			allResources[metaObjs[j].GetID()] = metaObjs[j]
		}
		gvrKey := qr.GroupVersionResourceTriplet
		if _, ok := k8sResources[gvrKey]; !ok {
			k8sResources[gvrKey] = ids
		} else {
			k8sResources[gvrKey] = append(k8sResources[gvrKey], ids...)
		}
		mu.Unlock()
	}

	// Bound the workers as well as the simultaneous LIST calls. The unbuffered
	// channel leaves queued resource types in the existing query map.
	jobs := make(chan QueryableResource)
	for range min(k8sHandler.getMaxParallelPulls(), len(queryableResources)) {
		wg.Go(func() {
			for qr := range jobs {
				pull(qr)
			}
		})
	}
	for _, qr := range queryableResources {
		select {
		case jobs <- qr:
		case <-ctx.Done():
			recordCanceled(qr, ctx.Err())
		}
	}
	close(jobs)

	wg.Wait()
	dedupeServedVersionAliases(k8sResources, allResources)
	return k8sResources, allResources, failedQueries
}

// dedupeServedVersionAliases collapses objects the API server returned under
// more than one served version of the same resource. A CRD served at both
// v1alpha1 and v1beta1 answers each LIST with the same objects converted to the
// requested version, so a control matching both versions collects, counts and
// reports one custom resource twice.
//
// metadata.uid is the join key: Kubernetes keeps it stable across versions and
// unique across the cluster, so equal uids are the same object and no two
// distinct objects can be merged by mistake. Objects without one (offline and
// synthetic resources) are left alone.
//
// Every GVR keeps pointing at the surviving object, so a rule declaring either
// version still matches it.
func dedupeServedVersionAliases(k8sResources cautils.K8SResources, allResources map[string]workloadinterface.IMetadata) {
	if len(allResources) < 2 {
		return
	}

	// Quick check if any UID collision exists before doing full group-by and sorting.
	seenUIDs := make(map[string]struct{}, len(allResources))
	hasCollision := false
	for _, res := range allResources {
		if uid := resourceUID(res); uid != "" {
			if _, exists := seenUIDs[uid]; exists {
				hasCollision = true
				break
			}
			seenUIDs[uid] = struct{}{}
		}
	}
	if !hasCollision {
		return
	}

	byUID := make(map[string][]string, len(allResources))
	for id, res := range allResources {
		if uid := resourceUID(res); uid != "" {
			byUID[uid] = append(byUID[uid], id)
		}
	}

	// For determinism when selecting survivor among equal-ranked versions, sort the IDs per colliding UID.
	alias := map[string]string{} // dropped resource ID -> surviving one
	for _, ids := range byUID {
		if len(ids) < 2 {
			continue
		}
		slices.Sort(ids)
		survivor := ids[0]
		for _, id := range ids[1:] {
			if preferServedVersion(allResources[id], allResources[survivor]) {
				survivor = id
			}
		}
		for _, id := range ids {
			if id != survivor {
				alias[id] = survivor
			}
		}
	}
	if len(alias) == 0 {
		return
	}

	for dropped := range alias {
		delete(allResources, dropped)
	}
	for gvr, resourceIDs := range k8sResources {
		seen := make(map[string]struct{}, len(resourceIDs))
		deduped := make([]string, 0, len(resourceIDs))
		for _, id := range resourceIDs {
			if survivor, dropped := alias[id]; dropped {
				id = survivor
			}
			if _, duplicate := seen[id]; duplicate {
				continue
			}
			seen[id] = struct{}{}
			deduped = append(deduped, id)
		}
		k8sResources[gvr] = deduped
	}
}

// resourceUID reads metadata.uid off a collected object.
func resourceUID(resource workloadinterface.IMetadata) string {
	if resource == nil {
		return ""
	}
	uid, _, err := unstructured.NestedString(resource.GetObject(), "metadata", "uid")
	if err != nil {
		return ""
	}
	return uid
}

// preferServedVersion reports whether candidate is the better copy to keep of
// two aliases of one object. It follows the API server's own version ranking
// (GA over beta over alpha, newest first), so a scan reports the version a
// client would get by default. The ID comparison keeps the choice stable when
// the ranking cannot separate them, since the pulls complete in any order.
func preferServedVersion(candidate, current workloadinterface.IMetadata) bool {
	_, candidateVersion := k8sinterface.SplitApiVersion(candidate.GetApiVersion())
	_, currentVersion := k8sinterface.SplitApiVersion(current.GetApiVersion())
	if ranking := version.CompareKubeAwareVersionStrings(candidateVersion, currentVersion); ranking != 0 {
		return ranking > 0
	}
	return candidate.GetID() < current.GetID()
}

func recordFailedQueryStatuses(failedQueries map[string]queryFailure, k8sResources cautils.K8SResources, infoMap map[string]apis.StatusInfo) []cautils.PartialGVRPull {
	var partials []cautils.PartialGVRPull
	for _, f := range failedQueries {
		if len(k8sResources[f.gvr]) > 0 {
			partials = append(partials, cautils.PartialGVRPull{
				GVR:      f.gvr,
				Selector: f.selector,
				Error:    f.err.Error(),
			})
			continue
		}
		infoMap[f.gvr] = apis.StatusInfo{
			InnerInfo:   f.err.Error(),
			InnerStatus: apis.StatusSkipped,
			SubStatus:   apis.SubStatusNotEvaluated,
		}
	}
	return partials
}

// resourceSink receives every object a paginated LIST traversal yields, in
// page order, before any per-GVR slice is built. The pointer handed to a sink
// aims into the page the pager is currently holding and is only valid for the
// duration of the call: a sink that needs to keep an object must keep
// obj.Object (which the page's backing array does not own) or a copy, never
// obj itself. Returning an error abandons the traversal of the selector being
// walked; see pullSingleResourceInto.
type resourceSink func(obj *unstructured.Unstructured) error

// pullSingleResource walks every field-selector query for a resource and
// returns the objects that survive parent filtering, together with the
// per-selector failures. It is the eager collector's entry point; the
// streaming collector uses pullSingleResourceInto so it never materializes
// this slice.
func (k8sHandler *K8sResourceHandler) pullSingleResource(ctx context.Context, resource *schema.GroupVersionResource, labelSelector string, fields string, fieldSelector IFieldSelector, namespaced *bool) ([]unstructured.Unstructured, []selectorFailure) {
	var resourceList []unstructured.Unstructured
	selectorErrs, _ := k8sHandler.pullSingleResourceInto(ctx, resource, labelSelector, fields, fieldSelector, namespaced, func(obj *unstructured.Unstructured) error {
		resourceList = append(resourceList, *obj)
		return nil
	})
	return resourceList, selectorErrs
}

// pullSingleResourceInto is the collection core shared by both collectors: it
// runs one paginated LIST traversal per field selector and hands each object
// to the sink as it arrives.
//
// The traversal contract the callers depend on is unchanged from when this
// function accumulated a slice itself:
//
//   - client-go's pager.EachListItem does not retry an expired continuation
//     token (only pager.List falls back to a full re-list), so a selector's
//     objects are always one API-server snapshot and a sink never sees the
//     same page twice.
//   - A selector that fails part-way keeps the objects it already yielded and
//     records a selectorFailure, which the callers surface as partial coverage
//     rather than as a missing GVR. Remaining selectors are still walked.
//   - A sink error terminates the current selector immediately and is returned
//     separately from selectorErrs so that writes are not committed as partial
//     coverage.
func (k8sHandler *K8sResourceHandler) pullSingleResourceInto(ctx context.Context, resource *schema.GroupVersionResource, labelSelector string, fields string, fieldSelector IFieldSelector, namespaced *bool, sink resourceSink) ([]selectorFailure, error) {
	var selectorErrs []selectorFailure

	// A namespaced query addresses the namespace's own endpoint, which already
	// restricts the result set, so it carries no metadata.namespace selector of
	// its own. When there are none, collection stays cluster-scoped and narrows
	// by field selector as before.
	queryNamespaces := fieldSelector.GetNamespaceScopedQueries(resource, namespaced)
	fieldSelectors := make([]string, len(queryNamespaces))
	if len(queryNamespaces) == 0 {
		fieldSelectors = fieldSelector.GetNamespacesSelectors(resource, namespaced)
		if len(fieldSelectors) == 0 {
			return []selectorFailure{{err: fmt.Errorf("cannot apply namespace filters to %s: unknown resource scope", resource)}}, nil
		}
	}

	for i := range fieldSelectors {
		listOptions := metav1.ListOptions{}

		if labelSelector != "" {
			listOptions.LabelSelector = labelSelector
		}

		if fieldSelectors[i] != "" {
			listOptions.FieldSelector = combineFieldSelectors(fieldSelectors[i], fields)
		} else if fields != "" {
			listOptions.FieldSelector = fields
		} else {
			listOptions.FieldSelector = ""
		}

		var clientResource dynamic.ResourceInterface = k8sHandler.k8s.DynamicClient.Resource(*resource)
		if len(queryNamespaces) > 0 {
			clientResource = k8sHandler.k8s.DynamicClient.Resource(*resource).Namespace(queryNamespaces[i])
		}

		collected := 0
		var sinkErr error

		if err := pager.New(func(pCtx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
			const maxRetries = 5
			backoff := 100 * time.Millisecond
			for attempt := 0; ; attempt++ {
				// Responses are recorded as they arrive rather than read from the
				// result, because client-go retries a 429 or 5xx and can return only
				// the error from a later attempt. The result still covers clients
				// that do not go over HTTP.
				list, err := clientResource.List(httptrace.WithClientTrace(pCtx, &httptrace.ClientTrace{
					GotFirstResponseByte: func() { k8sHandler.apiAnswered.Store(true) },
				}), opts)
				if apiServerResponded(err) {
					k8sHandler.apiAnswered.Store(true)
				}
				if err != nil && apierrors.IsTooManyRequests(err) && attempt < maxRetries {
					logger.L().Ctx(pCtx).Warning("API server rate limit (429) hit, retrying with backoff",
						helpers.String("resource", resource.String()),
						helpers.Int("retry", attempt+1))

					delayDuration := backoff
					if delay, ok := apierrors.SuggestsClientDelay(err); ok && delay > 0 {
						delayDuration = time.Duration(delay) * time.Second
					}
					const maxRetryDelay = 30 * time.Second
					if delayDuration > maxRetryDelay {
						delayDuration = maxRetryDelay
					}

					sleepFn := k8sHandler.retrySleep
					if sleepFn == nil {
						sleepFn = func(ctx context.Context, d time.Duration) error {
							timer := time.NewTimer(d)
							select {
							case <-ctx.Done():
								timer.Stop()
								return ctx.Err()
							case <-timer.C:
								return nil
							}
						}
					}
					if sleepErr := sleepFn(pCtx, delayDuration); sleepErr != nil {
						return nil, sleepErr
					}
					backoff *= 2
					if backoff > 5*time.Second {
						backoff = 5 * time.Second
					}
					continue
				}
				return list, err
			}
		}).EachListItem(ctx, listOptions, func(obj runtime.Object) error {

			uObject := obj.(*unstructured.Unstructured)

			if err := sink(uObject); err != nil {
				sinkErr = err
				return err
			}
			collected++
			return nil

		}); err != nil {
			if sinkErr != nil {
				return selectorErrs, sinkErr
			}
			selectorErrs = append(selectorErrs, selectorFailure{
				selector: listOptions.FieldSelector,
				err:      fmt.Errorf("failed to get resource: %v, labelSelector: %v, fieldSelector: %v, reason: %w", resource, listOptions.LabelSelector, listOptions.FieldSelector, err),
			})
			logger.L().Warning("failed to list resource for selector",
				helpers.String("resource", resource.String()),
				helpers.String("fieldSelector", listOptions.FieldSelector),
				helpers.Error(err))
			continue
		}

		logger.L().Debug(
			"Pulled resources",
			helpers.String("resource", resource.String()),
			helpers.String("fieldSelector", listOptions.FieldSelector),
			helpers.String("labelSelector", listOptions.LabelSelector),
			helpers.Int("count", collected),
		)
	}

	return selectorErrs, nil
}
func ConvertMapListToMeta(resourceMap []map[string]any) []workloadinterface.IMetadata {
	var workloads []workloadinterface.IMetadata
	for i := range resourceMap {
		r := resourceMap[i]
		if w := objectsenvelopes.NewObject(r); w != nil {
			workloads = append(workloads, w)
		}
	}
	return workloads
}

func (k8sHandler *K8sResourceHandler) collectHostResources(ctx context.Context, allResources map[string]workloadinterface.IMetadata, externalResourceMap cautils.ExternalResources) (map[string]apis.StatusInfo, []cautils.PartialGVRPull, error) {
	logger.L().Debug("Collecting host scanner resources")
	hostResources, infoMap, partialPulls, err := k8sHandler.hostSensorHandler.CollectResources(ctx)
	if err != nil {
		return nil, nil, err
	}

	for rscIdx := range hostResources {
		g, v := getGroupNVersion(hostResources[rscIdx].GetApiVersion())
		allResources[hostResources[rscIdx].GetID()] = &hostResources[rscIdx]

		// Host envelopes are virtual v1beta0 resources, distinct from the
		// v1beta1 CRDs transporting them. Discovery must not rewrite their keys.
		groupResource := k8sinterface.JoinResourceTriplets(g, v, hostResources[rscIdx].GetKind())
		externalResourceMap[groupResource] = append(externalResourceMap[groupResource], hostResources[rscIdx].GetID())
	}
	return infoMap, partialPulls, nil
}

// appendPartialPullsToSession records partial-collection gaps on the session
// (surfaced as ScanCoverage.partialGVRPulls) with one warning per gap. It is
// a no-op for empty input.
func appendPartialPullsToSession(ctx context.Context, sessionObj *cautils.OPASessionObj, partialPulls []cautils.PartialGVRPull, message string) {
	if len(partialPulls) == 0 {
		return
	}
	sessionObj.PartialGVRFailures = append(sessionObj.PartialGVRFailures, partialPulls...)
	for _, p := range partialPulls {
		logger.L().Ctx(ctx).Warning(message,
			helpers.String("gvr", p.GVR),
			helpers.String("selector", p.Selector),
			helpers.String("error", p.Error))
	}
}

// collectRbacResources adds the cluster's RBAC objects to allResources. It runs
// after applyKindFilter, so the objects whose kind the filter rejects are added
// to kindFilterContext, which is returned: controls can still read them, but
// they are not counted or reported.
func (k8sHandler *K8sResourceHandler) collectRbacResources(allResources map[string]workloadinterface.IMetadata, scanInfo *cautils.ScanInfo, kindFilterContext map[string]struct{}) (map[string]struct{}, error) {
	if k8sHandler.rbacObjectsAPI == nil {
		return kindFilterContext, nil
	}

	logger.L().Start("Collecting RBAC resources...")
	allRbacResources, err := k8sHandler.rbacObjectsAPI.ListAllResources()
	if err != nil {
		return kindFilterContext, err
	}
	maps.Copy(allResources, allRbacResources)

	filters := newKindFilters(scanInfo)
	for id, resource := range allRbacResources {
		if filters.allows(resource.GetKind()) {
			continue
		}
		if kindFilterContext == nil {
			kindFilterContext = make(map[string]struct{})
		}
		kindFilterContext[id] = struct{}{}
	}

	logger.L().StopSuccess("Collected RBAC resources")

	return kindFilterContext, nil
}

// countNamespaces returns the number of namespaces that can contribute a
// namespace batch to the streaming scan, used as the expected-batch count for
// progress reporting. It honours the scan's include/exclude namespace filters
// (mirroring skipNamespace in the OPA processor: include takes precedence).
// The result is deliberately an upper bound: a namespace batch is only created
// once a namespace actually holds a queryable resource, so sparse or filtered
// clusters progress faster than the estimate suggests.
func (k8sHandler *K8sResourceHandler) countNamespaces(ctx context.Context, scanInfo *cautils.ScanInfo) int {
	if k8sHandler.k8s == nil || k8sHandler.k8s.KubernetesClient == nil {
		return 0
	}

	include := splitNamespaces(scanInfo.IncludeNamespaces)
	exclude := splitNamespaces(scanInfo.ExcludedNamespaces)
	var includeSet map[string]struct{}
	if len(include) > 0 {
		includeSet = make(map[string]struct{}, len(include))
		for _, namespace := range include {
			includeSet[namespace] = struct{}{}
		}
	}
	var excludeSet map[string]struct{}
	if len(include) == 0 && len(exclude) > 0 {
		excludeSet = make(map[string]struct{}, len(exclude))
		for _, namespace := range exclude {
			excludeSet[namespace] = struct{}{}
		}
	}
	count := 0

	if err := getter.ListWithPagination(ctx, func(opts metav1.ListOptions) (string, error) {
		chunk, err := k8sHandler.k8s.KubernetesClient.CoreV1().Namespaces().List(ctx, opts)
		if err != nil {
			return "", err
		}
		for _, ns := range chunk.Items {
			if len(include) > 0 {
				if _, included := includeSet[ns.Name]; !included {
					continue
				}
			} else if _, excluded := excludeSet[ns.Name]; excluded {
				continue
			}
			count++
		}
		return chunk.GetContinue(), nil
	}); err != nil {
		logger.L().Ctx(ctx).Debug("failed to list namespaces for progress estimate", helpers.Error(err))
		return 0
	}

	return count
}

func (k8sHandler *K8sResourceHandler) pullWorkerNodesNumber(ctx context.Context) (int, error) {
	schedulableCount := 0
	err := getter.ListWithPagination(ctx, func(opts metav1.ListOptions) (string, error) {
		chunk, err := k8sHandler.k8s.KubernetesClient.CoreV1().Nodes().List(ctx, opts)
		if err != nil {
			return "", err
		}
		if chunk != nil {
			for _, node := range chunk.Items {
				if len(node.Spec.Taints) == 0 || !isMasterNodeTaints(node.Spec.Taints) {
					schedulableCount++
				}
			}
			return chunk.GetContinue(), nil
		}
		return "", nil
	})
	if err != nil {
		return 0, err
	}
	return schedulableCount, nil
}

// namespacedResourcesToEstimate is the set of common namespaced GVRs used to
// estimate cluster size. These cover the vast majority of resources in a
// typical cluster and keep the unfiltered estimate cheap (one limit=1 LIST per type).
var namespacedResourcesToEstimate = []schema.GroupVersionResource{
	{Group: "", Version: "v1", Resource: "pods"},
	{Group: "", Version: "v1", Resource: "services"},
	{Group: "", Version: "v1", Resource: "configmaps"},
	{Group: "", Version: "v1", Resource: "serviceaccounts"},
	{Group: "", Version: "v1", Resource: "persistentvolumeclaims"},
	{Group: "apps", Version: "v1", Resource: "deployments"},
	{Group: "apps", Version: "v1", Resource: "replicasets"},
	{Group: "apps", Version: "v1", Resource: "statefulsets"},
	{Group: "apps", Version: "v1", Resource: "daemonsets"},
	{Group: "batch", Version: "v1", Resource: "jobs"},
	{Group: "batch", Version: "v1", Resource: "cronjobs"},
	{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"},
	{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"},
}

// EstimateClusterSize estimates the number of namespaced resources in the scan
// scope using limit=1 LIST requests and remainingItemCount. A failed LIST is
// tolerated unless no representative resource could be listed at all.
func (k8sHandler *K8sResourceHandler) EstimateClusterSize(ctx context.Context, scanInfo *cautils.ScanInfo) (int, error) {
	if k8sHandler.k8s == nil || k8sHandler.k8s.DynamicClient == nil {
		return 0, fmt.Errorf("kubernetes client not available")
	}

	namespaces := splitNamespaces(scanInfo.IncludeNamespaces)
	var excluded []string
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
		excluded = splitNamespaces(scanInfo.ExcludedNamespaces)
	}

	var total int
	var ok int
	for _, gvr := range namespacedResourcesToEstimate {
		resource := k8sHandler.k8s.DynamicClient.Resource(gvr)
		for _, ns := range namespaces {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			result, err := resource.Namespace(ns).List(ctx, metav1.ListOptions{Limit: 1})
			if err != nil {
				logger.L().Ctx(ctx).Debug("estimate: LIST failed",
					helpers.String("gvr", gvr.Resource),
					helpers.String("namespace", ns),
					helpers.Error(err))
				continue
			}
			ok++
			count, complete := estimateListCount(result)
			if len(excluded) > 0 && complete && count > 0 {
				count = subtractExcludedResourceCounts(ctx, resource, excluded, result.GetResourceVersion(), count)
			}
			total += min(count, math.MaxInt-total)
		}
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if ok == 0 {
		return 0, fmt.Errorf("no resource types could be listed for cluster size estimate")
	}

	return total, nil
}

// estimateListCount reports whether the page accounts for the entire list.
func estimateListCount(list *unstructured.UnstructuredList) (int, bool) {
	count := len(list.Items)
	hasMore := list.GetContinue() != ""
	remaining := list.GetRemainingItemCount()
	if remaining == nil || *remaining < 0 {
		return count, remaining == nil && !hasMore
	}
	if *remaining > int64(math.MaxInt-count) {
		return math.MaxInt, false
	}
	return count + int(*remaining), (*remaining > 0) == hasMore
}

// Subtraction adds at most one limit=1 LIST per excluded namespace for this
// resource type. Read the same snapshot and keep the original estimate if
// any exclusion count cannot be established.
func subtractExcludedResourceCounts(ctx context.Context, resource dynamic.NamespaceableResourceInterface, excluded []string, version string, count int) int {
	if version == "" || version == "0" {
		return count
	}
	opts := metav1.ListOptions{
		Limit:                1,
		ResourceVersion:      version,
		ResourceVersionMatch: metav1.ResourceVersionMatchExact,
	}
	scopedCount := count
	for _, ns := range excluded {
		if ctx.Err() != nil {
			return count
		}
		result, err := resource.Namespace(ns).List(ctx, opts)
		if err != nil || result.GetResourceVersion() != version {
			return count
		}
		excludedCount, complete := estimateListCount(result)
		if !complete || excludedCount > scopedCount {
			return count
		}
		scopedCount -= excludedCount
	}
	return scopedCount
}

func (k8sHandler *K8sResourceHandler) setCloudProvider(ctx context.Context) error {
	var provider string
	err := getter.ListWithPagination(ctx, func(opts metav1.ListOptions) (string, error) {
		chunk, err := k8sHandler.k8s.KubernetesClient.CoreV1().Nodes().List(ctx, opts)
		if err != nil {
			return "", err
		}
		if chunk != nil {
			provider = cloudsupport.GetCloudProvider(chunk)
			if provider != "" {
				return "", nil
			}
			return chunk.GetContinue(), nil
		}
		return "", nil
	})
	if err != nil {
		return err
	}
	k8sHandler.cloudProvider = provider
	return nil
}

// NoSchedule taint with empty value is usually applied to controlplane
func isMasterNodeTaints(taints []v1.Taint) bool {
	for _, taint := range taints {
		if taint.Effect != v1.TaintEffectNoSchedule {
			continue
		}
		switch taint.Key {
		case "node-role.kubernetes.io/master",
			"node-role.kubernetes.io/control-plane":
			return true
		}
	}

	return false
}
