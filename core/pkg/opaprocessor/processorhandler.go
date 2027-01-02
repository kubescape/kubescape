// Package opaprocessor evaluates Open Policy Agent (OPA) Rego rules and
// dispatches CEL rules against scanned Kubernetes resources. CEL evaluation is
// not yet implemented. It is the engine that consumes the rules defined in the
// kubescape/regolibrary repository and produces Kubescape's misconfiguration
// results.
package opaprocessor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/kubescape/v4/core/pkg/scancache"
	"github.com/kubescape/kubescape/v4/core/pkg/score"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/kubescape/opa-utils/resources"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"
	opaprint "github.com/open-policy-agent/opa/v1/topdown/print"
	"go.opentelemetry.io/otel"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1unstructured "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/record"
)

var astEvalBufferPool = sync.Pool{
	New: func() any {
		b := make([]map[string]any, 0, 1024)
		return &b
	},
}

const ScoreConfigPath = "/resources/config"

// ControlAttributeRequiresWholeClusterInput marks a control whose rules join
// objects that live in different namespaces. Such a control must be evaluated
// once against the whole cluster — after per-namespace evaluation has merged
// every batch — rather than once per namespace, or the join silently
// disappears and the control passes resources it should flag. The value is a
// boolean (or the string "true").
const ControlAttributeRequiresWholeClusterInput = "requiresWholeClusterInput"

// wholeClusterControlIDsFallback lists the shipped controls known to require
// whole-cluster input until the regolibrary ships the
// requiresWholeClusterInput attribute on them. Keep it in sync with the
// regolibrary: remove an ID once its control carries the attribute.
var wholeClusterControlIDsFallback = map[string]struct{}{
	"C-0261": {}, // SA token auto-mount bound via RoleBinding/ClusterRoleBinding in another namespace
	"C-0266": {}, // Exposure to internet via Gateway API or Istio Ingress (Gateway/Service/VirtualService across namespaces)
	"C-0267": {}, // Workload with cluster takeover roles (RoleBinding -> ServiceAccount in another namespace)
	"C-0272": {}, // Workload with administrative roles (RoleBinding -> ServiceAccount in another namespace)
	"C-0302": {}, // Dangling Gateway API backend (HTTPRoute backendRef.namespace -> Service in another namespace)
}

type IJobProgressNotificationClient interface {
	Start(allSteps int)
	ProgressJob(step int, message string)
	Stop()
}

// compiledRule pairs a compiled rule with the Rego version it was actually
// compiled under, so evaluation (regoEval) can be run at the matching
// version rather than assuming RegoV1.
type compiledRule struct {
	compiler *ast.Compiler
	version  ast.RegoVersion
}

// OPAProcessor processes Open Policy Agent rules.
type OPAProcessor struct {
	clusterName          string
	regoDependenciesData *resources.RegoDependenciesData
	*cautils.OPASessionObj
	exceptionEventRecorder record.EventRecorder
	excludeNamespaces      []string
	includeNamespaces      []string
	printEnabled           bool
	ShowSecrets            bool
	compiledModules        map[string]compiledRule
	compiledMu             sync.RWMutex
	preparedQueries        map[string]rego.PreparedEvalQuery
	preparedMu             sync.RWMutex
	mu                     sync.Mutex
	evaluated              bool // set once evaluation/finalization begins
	// ControlTimeout, when non-zero, bounds the evaluation time of a single
	// control. If exceeded, the control is recorded as not evaluated instead
	// of stalling or aborting the whole scan.
	ControlTimeout time.Duration
	// TimedOutControls maps controlID to the reason its evaluation was
	// aborted after exceeding ControlTimeout.
	TimedOutControls map[string]string
	// ErroredControls maps controlID to the error that stopped its
	// evaluation. Like a timed-out control, such a control is reported as not
	// evaluated instead of failing the whole scan.
	ErroredControls map[string]string
	// missingNamespaceControls records controls with at least one applicable
	// validation left unresolved by missing Namespace data. It does not
	// suppress later scopes or overwrite the control's known verdicts.
	missingNamespaceControls map[string]struct{}
	// celEvaluator is the CEL engine shared across the whole scan, built once
	// via celEvaluatorOnce. One evaluator (and its compiled-program cache) is
	// reused for every control and object because building the CEL env is far
	// more expensive than evaluating with it.
	celEvaluator     *cel.Evaluator
	celEvaluatorOnce sync.Once
	celEvaluatorErr  error
	// celNamespaceIndex maps namespace name -> the scan's Namespace object, so
	// CEL evaluation can bind namespaceObject the way the apiserver does. In the
	// non-streaming path it is built at construction (see indexNamespaces), where
	// AllResources is already fully collected, so the snapshot is structurally
	// independent of whatever rules write into AllResources mid-scan instead of
	// depending on when the first CEL rule happens to run. The streaming path has
	// no such snapshot to take, so it extends the index batch by batch via
	// indexNamespacesFrom, always before the batch is evaluated.
	celNamespaceIndex map[string]map[string]any
	// initialResourceCount is the size of AllResources snapshotted once at
	// construction, so the large-cluster namespace-bucketing decision (see
	// getNamespaceName) is made once per scan instead of drifting mid-scan as
	// rules write aggregator-produced resources back into AllResources.
	initialResourceCount int
	// largeClusterSizeThreshold is the cluster size above which a scan is
	// evaluated one namespace at a time. It is read from the LARGE_CLUSTER_SIZE
	// environment variable once at construction so that the decision does not
	// race on a package-level global.
	largeClusterSizeThreshold int
	// incrementalCache holds cached per-resource-per-control verdicts when
	// --incremental is enabled. nil when the flag is off.
	incrementalCache *scancache.Store
	// wholeClusterPolicy defines how controls requiring whole-cluster input are evaluated
	wholeClusterPolicy cautils.WholeClusterExecutionPolicy
	// skippedWholeClusterControls tracks whole-cluster controls skipped by policy
	skippedWholeClusterControls map[string]string
	// cleanedResourcesMu guards cleanedResources and PreservedEvidenceValues independently of mu to prevent deadlocks
	cleanedResourcesMu sync.Mutex
	// cleanedResources tracks cleaned resources by ID and object reference to bound memory while ensuring replacements are cleaned
	cleanedResources        map[string]workloadinterface.IMetadata
	onBatchProcessed        func(batch *cautils.ResourceBatch)
	onWholeClusterProcessed func(projectedBatch *cautils.ResourceBatch)
}

// NewOPAProcessor snapshots len(sessionObj.AllResources) at construction for
// the large-cluster bucketing decision. In the non-streaming path AllResources
// must therefore already be fully collected (CollectResources must have run).
// The streaming path populates AllResources asynchronously, so it calls
// SetInitialResourceCount with the pre-scan cluster-size estimate instead.
func NewOPAProcessor(sessionObj *cautils.OPASessionObj, regoDependenciesData *resources.RegoDependenciesData, clusterName string, excludeNamespaces string, includeNamespaces string, enableRegoPrint bool, exceptionEventRecorder record.EventRecorder) *OPAProcessor {
	if regoDependenciesData != nil && sessionObj != nil {
		regoDependenciesData.PostureControlInputs = sessionObj.RegoInputData.PostureControlInputs
		regoDependenciesData.DataControlInputs = sessionObj.RegoInputData.DataControlInputs
	}

	initialResourceCount := 0
	showSecrets := false
	if sessionObj != nil {
		initialResourceCount = sessionObj.ResourceCount()
		showSecrets = sessionObj.ShowSecrets
	}

	return &OPAProcessor{
		OPASessionObj:               sessionObj,
		ShowSecrets:                 showSecrets,
		regoDependenciesData:        regoDependenciesData,
		clusterName:                 clusterName,
		exceptionEventRecorder:      exceptionEventRecorder,
		excludeNamespaces:           split(excludeNamespaces),
		includeNamespaces:           split(includeNamespaces),
		printEnabled:                enableRegoPrint,
		compiledModules:             make(map[string]compiledRule),
		preparedQueries:             make(map[string]rego.PreparedEvalQuery),
		TimedOutControls:            make(map[string]string),
		ErroredControls:             make(map[string]string),
		initialResourceCount:        initialResourceCount,
		celNamespaceIndex:           indexNamespaces(sessionObj),
		largeClusterSizeThreshold:   cautils.LargeClusterSize(),
		wholeClusterPolicy:          cautils.WholeClusterPolicyProjected,
		skippedWholeClusterControls: make(map[string]string),
		cleanedResources:            make(map[string]workloadinterface.IMetadata),
	}
}

// indexNamespaces maps namespace name -> Namespace object out of the session's
// collected resources, for the CEL namespaceObject binding (see
// celNamespaceObjectFor). Nil-safe by returning an empty index: a nil session
// or a scan that never collected Namespaces (file scans, frameworks with no
// Namespace-matching control) just resolves every lookup to nil.
//
// In the streaming path AllResources is still empty here, so this yields an
// empty index and ProcessWithStreaming fills it in per batch via
// indexNamespacesFrom instead.
func indexNamespaces(sessionObj *cautils.OPASessionObj) map[string]map[string]any {
	if sessionObj == nil {
		return nil
	}
	index := make(map[string]map[string]any)
	sessionObj.GetCatalog().ForEach(func(_ string, res workloadinterface.IMetadata) bool {
		if res != nil && res.GetKind() == "Namespace" && res.GetApiVersion() == "v1" && res.GetName() != "" {
			index[res.GetName()] = res.GetObject()
		}
		return true
	})
	addNamespacesToIndex(index, sessionObj.CELNamespaceContext)
	return index
}

// indexNamespacesFrom merges the Namespace objects in resources into the CEL
// namespace index. The streaming path calls it for every batch before the batch
// is evaluated, because AllResources is empty at construction time: a Namespace
// object is scoped to its own name by cautils.ResourceScope, so it arrives in
// that namespace's batch alongside the resources it contains, which is exactly
// the batch whose objects need it bound. Without this, celNamespaceObjectFor
// would resolve every namespace to nil under --enable-streaming and
// admission-scoped CEL rules would diverge from the non-streaming path.
func (opap *OPAProcessor) indexNamespacesFrom(resources map[string]workloadinterface.IMetadata) {
	if len(resources) == 0 {
		return
	}
	if opap.celNamespaceIndex == nil {
		opap.celNamespaceIndex = make(map[string]map[string]any)
	}
	addNamespacesToIndex(opap.celNamespaceIndex, resources)
}

// addNamespacesToIndex indexes every v1 Namespace object in resources by name.
func addNamespacesToIndex(index map[string]map[string]any, resources map[string]workloadinterface.IMetadata) {
	for _, resource := range resources {
		if resource == nil || resource.GetKind() != "Namespace" || resource.GetApiVersion() != "v1" {
			continue
		}
		index[resource.GetName()] = resource.GetObject()
	}
}

// SetInitialResourceCount overrides the frozen resource count used for the
// large-cluster namespace-bucketing decision (see initialResourceCount). The
// streaming path sets it to the pre-scan cluster-size estimate because
// sessionObj.AllResources is populated asynchronously by the producer goroutine
// after construction, so the snapshot taken in NewOPAProcessor would otherwise
// be 0 and evaluationScopes() would never partition.
func (opap *OPAProcessor) SetInitialResourceCount(count int) {
	opap.initialResourceCount = count
}

// SetIncrementalCache enables incremental-scan caching for this processor.
// Rules and controls that could be affected by a resource other than the one
// being verdicted (see ruleCacheEligible/controlCacheEligible) are never
// served from cache, regardless of this being set.
func (opap *OPAProcessor) SetIncrementalCache(cache *scancache.Store) {
	opap.incrementalCache = cache
}

// effectivePolicies returns the session's frameworks with the
// --skip-controls and --include-controls filters applied. Both the eager and
// the streaming entry point build AllPolicies from it, so the same cluster is
// scanned against the same control set whichever path a scan takes.
// It returns a hard error when the filter leaves nothing to scan, preventing
// a 0-control, exit-0 result that would silently pass a CI gate.
func (opap *OPAProcessor) effectivePolicies() ([]reporthandling.Framework, error) {
	if opap.SkipControls == "" && opap.IncludeControls == "" {
		return opap.Policies, nil
	}
	return filterFrameworkControls(opap.Policies, split(opap.SkipControls), split(opap.IncludeControls))
}

// HasEvaluated reports whether evaluation/finalization has run. A
// policy-selection failure (effectivePolicies) returns before it is set,
// which lets callers tell "evaluated nothing" apart from "evaluated, then
// failed" without inspecting report internals.
func (opap *OPAProcessor) HasEvaluated() bool { return opap.evaluated }

func (opap *OPAProcessor) ProcessRulesListener(ctx context.Context, progressListener IJobProgressNotificationClient) error {
	scanningScope := cautils.GetScanningScope(opap.Metadata.ContextMetadata)

	frameworks, err := opap.effectivePolicies()
	if err != nil {
		return err
	}
	opap.evaluated = true
	opap.AllPolicies = convertFrameworksToPolicies(frameworks, opap.ExcludedRules, scanningScope)

	ConvertFrameworksToSummaryDetails(&opap.Report.SummaryDetails, frameworks, opap.AllPolicies)

	// process
	processErr := opap.Process(ctx, opap.AllPolicies, progressListener)
	if processErr != nil {
		logger.L().Ctx(ctx).Warning(processErr.Error())
	}

	// rebuild ScanCoverage so controls that timed out or errored during
	// evaluation (recorded by markControlTimedOut and markControlErrored) are
	// reflected in NotEvaluatedControls alongside any collection-phase failures
	opap.ScanCoverage = cautils.BuildScanCoverage(opap.InfoMap, opap.ResourceToControlsMap, opap.notEvaluatedReasons(), opap.PartialGVRFailures, opap.PolicyDegradations, opap.SkippedManifests, opap.inScopeControlIDs())
	opap.markFailedEvaluationsInCoverage()
	opap.appendSkippedWholeClusterControlsToCoverage()
	opap.ScanCoverage.MissingNamespaceControls = opap.missingNamespaceControlIDs()
	opap.ScanCoverage.ComputeCoverageScore(len(opap.Report.SummaryDetails.Controls))

	// edit results
	opap.updateResults(ctx)

	opap.markNotEvaluatedControlsSkipped()
	opap.ScanCoverage.VacuousFrameworks = cautils.DetectVacuousFrameworks(opap.Report.SummaryDetails.Frameworks)
	opap.ScanCoverage.UnexaminedKinds = opap.UnexaminedKinds

	scorewrapper := score.NewScoreWrapper(opap.OPASessionObj)
	if err := scorewrapper.Calculate(score.EPostureReportV2); err != nil {
		logger.L().Ctx(ctx).Warning("failed to calculate score", helpers.Error(err))
	}

	// BuildNamespaceSummaries relies on ControlSummary.ComplianceScore for
	// controls it has no resource for in a given namespace, so it must run
	// after scorewrapper.Calculate has populated that field.
	opap.NamespaceSummaries = cautils.BuildNamespaceSummariesFromCatalog(opap.Report.SummaryDetails.Controls, opap.GetCatalog())

	opap.reweightComplianceScores()

	return processErr
}

// countScanTargets counts the objects in a batch that are scan targets: every
// collected object except the ones kept only as kind-filter context.
func countScanTargets(batch *cautils.ResourceBatch) int {
	n := 0
	for id := range batch.AllResources {
		if _, contextOnly := batch.KindFilterContext[id]; !contextOnly {
			n++
		}
	}
	return n
}

// ProcessWithStreaming processes OPA policies using streaming resource batches.
// It processes batches incrementally, keeping the resident (cluster-scoped)
// batch in memory throughout.
//
// The streaming approach:
//  1. Receives batches via a channel (resident batch first, then namespace batches)
//  2. Keeps the resident batch in memory for the entire scan
//  3. Processes each namespace batch against the resident batch as it arrives
//  4. Merges each namespace batch's resources into the session-wide maps so
//     downstream stages (exceptions, printers, image scanning) can access them
//  5. Merges results from all batches
//
// Note: Streaming bounds the OPA evaluation input (resident batch plus one
// namespace batch at a time), not total memory: the producer holds the whole
// cluster while collecting, and this method retains every resource in
// AllResources for downstream stages.
// ResourceStreamError marks an error sent by the asynchronous resource
// producer, so callers can tell a collection failure from an evaluation
// failure after streaming has started.
type ResourceStreamError struct {
	Err error
}

func (e *ResourceStreamError) Error() string {
	if e == nil || e.Err == nil {
		return "resource streaming failed"
	}
	return e.Err.Error()
}

func (e *ResourceStreamError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (opap *OPAProcessor) ProcessWithStreaming(ctx context.Context, batchChan <-chan *cautils.ResourceBatch, errChan <-chan error, progressListener IJobProgressNotificationClient, expectedNamespaceBatches int) error {
	ctx, span := otel.Tracer("").Start(ctx, "OPAProcessor.ProcessWithStreaming")
	defer span.End()
	opap.loggerStartScanning()
	defer opap.loggerDoneScanning()

	frameworks, err := opap.effectivePolicies()
	if err != nil {
		return err
	}
	opap.AllPolicies = convertFrameworksToPolicies(frameworks, opap.ExcludedRules, cautils.GetScanningScope(opap.Metadata.ContextMetadata))
	ConvertFrameworksToSummaryDetails(&opap.Report.SummaryDetails, frameworks, opap.AllPolicies)

	scopeControlIDs, wholeClusterControlIDs := splitWholeClusterControls(opap.AllPolicies, sortedControlIDs(opap.AllPolicies))

	// Calculate total progress steps: per-scope controls × (resident scope +
	// namespace scopes), plus one whole-cluster pass per deferred control.
	totalSteps := len(scopeControlIDs)*(1+expectedNamespaceBatches) + len(wholeClusterControlIDs)
	if progressListener != nil {
		progressListener.Start(totalSteps)
		defer progressListener.Stop()
	}

	// Track the resident batch (cluster-scoped resources)
	var residentBatch *cautils.ResourceBatch

	// First, wait for the resident batch
	for {
		select {
		case batch, ok := <-batchChan:
			if !ok {
				// Channel closed without sending a batch.
				// Check if the producer left an error.
				select {
				case err, ok := <-errChan:
					if ok && err != nil {
						return fmt.Errorf("batch channel closed without resident batch: %w", &ResourceStreamError{Err: err})
					}
					// errChan closed without error — no resident batch was ever sent.
					return fmt.Errorf("batch channel closed without resident batch")
				default:
					return fmt.Errorf("batch channel closed without resident batch")
				}
			}
			if batch.Scope == cautils.ClusterScope {
				residentBatch = batch
			} else {
				// First batch must be resident
				return fmt.Errorf("first batch must be resident (cluster-scoped), got: %s", batch.Scope)
			}
			goto haveResident
		case err, ok := <-errChan:
			if !ok {
				errChan = nil
				continue
			}
			return &ResourceStreamError{Err: err}
		case <-ctx.Done():
			// No batch arrived yet, so cancellation happened during collection:
			// mark it a resource-stream failure rather than a processing one.
			return &ResourceStreamError{Err: ctx.Err()}
		}
	}
haveResident:

	if residentBatch == nil {
		return fmt.Errorf("no resident batch received")
	}

	// Set up session with resident resources
	// Initialize AllResources with resident resources, we'll merge namespace resources as we process them
	opap.K8SResources = make(cautils.K8SResources)
	for k, v := range residentBatch.K8SResources {
		opap.K8SResources[k] = v
	}
	opap.ExternalResources = residentBatch.ExternalResources
	opap.GetCatalog().AddAll(residentBatch.AllResources)
	opap.addKindFilterContext(residentBatch.KindFilterContext)
	scanTargets := countScanTargets(residentBatch)

	// Index scanned and supplemental Namespace objects before evaluating, while
	// keeping the supplemental objects out of the report catalog.
	opap.indexNamespacesFrom(residentBatch.AllResources)
	opap.indexNamespacesFrom(residentBatch.CELNamespaceContext)

	// Index the resident batch once: every namespace scope below is evaluated
	// together with it and reads the same index.
	residentGroups := newResidentIndex(residentBatch)

	var wholeClusterMatchers []reporthandling.RuleMatchObjects
	var projectedBatch *cautils.ResourceBatch
	policy := opap.GetWholeClusterPolicy()
	if len(wholeClusterControlIDs) > 0 && (policy == cautils.WholeClusterPolicyProjected || policy == cautils.WholeClusterPolicyVerify) {
		wholeClusterMatchers = compileWholeClusterMatchers(opap.AllPolicies, wholeClusterControlIDs)
		projectedBatch = cautils.NewResourceBatch(cautils.ClusterScope)
		if len(wholeClusterMatchers) > 0 {
			appendProjectedResources(residentBatch.K8SResources, residentBatch.ExternalResources, residentBatch.AllResources, wholeClusterMatchers, projectedBatch)
		}
	}

	// Process resident batch first
	residentScope := newEvaluationScope(residentBatch.Scope, nil, residentGroups)
	if err := opap.processScope(ctx, opap.AllPolicies, scopeControlIDs, residentScope, progressListener); err != nil {
		return err
	}

	// Process namespace batches as they arrive
	for {
		select {
		case batch, ok := <-batchChan:
			if !ok {
				// Channel closed, no more batches
				goto done
			}
			if batch.Scope == cautils.ClusterScope {
				return fmt.Errorf("received duplicate resident batch")
			}

			// A namespace's own Namespace object is scoped to this batch, so
			// index it before evaluating the batch that needs it bound.
			opap.indexNamespacesFrom(batch.AllResources)

			// Process this namespace batch
			namespaceScope := newEvaluationScope(batch.Scope, batch, residentGroups)
			if err := opap.processScope(ctx, opap.AllPolicies, scopeControlIDs, namespaceScope, progressListener); err != nil {
				return err
			}

			// Merge namespace batch resources into the session-wide catalog so
			// downstream stages (exception matching, printers, image scanning,
			// prioritisation) can access them.
			opap.GetCatalog().AddAll(batch.AllResources)
			opap.addKindFilterContext(batch.KindFilterContext)
			scanTargets += countScanTargets(batch)
			for gvr, ids := range batch.K8SResources {
				opap.K8SResources[gvr] = append(opap.K8SResources[gvr], ids...)
			}
			if len(wholeClusterMatchers) > 0 && projectedBatch != nil {
				appendProjectedResources(batch.K8SResources, nil, batch.AllResources, wholeClusterMatchers, projectedBatch)
			}

			// Early cleanup: strip raw metadata and sensitive payloads from
			// namespace resources whose rule evaluation is finished and that are not
			// needed for deferred whole-cluster controls.
			if projectedBatch != nil {
				for id, res := range batch.AllResources {
					if _, needed := projectedBatch.AllResources[id]; !needed {
						opap.cleanProcessedResource(id, res)
					}
				}
			} else if policy == cautils.WholeClusterPolicySkip || len(wholeClusterControlIDs) == 0 {
				for id, res := range batch.AllResources {
					opap.cleanProcessedResource(id, res)
				}
			}

			if opap.onBatchProcessed != nil {
				opap.onBatchProcessed(batch)
			}

		case err, ok := <-errChan:
			if !ok {
				errChan = nil
				continue
			}
			return &ResourceStreamError{Err: err}
		case <-ctx.Done():
			return ctx.Err()
		}
	}

done:
	// Drain any remaining error (non-blocking; errChan may already be closed).
	select {
	case err, ok := <-errChan:
		if ok && err != nil {
			return &ResourceStreamError{Err: err}
		}
	default:
	}

	// A scan that collected only objects kept as kind-filter context has no
	// scan targets. The eager path rejects the same input instead of writing an
	// empty report, so keep the two paths consistent. The targets are counted as
	// the batches arrived: rule evaluation adds aggregated objects to
	// AllResources, so comparing map sizes here would miss this case. A scan
	// that collected nothing at all is left alone: it still reports the failed
	// pulls.
	if len(opap.KindFilterContext) > 0 && scanTargets == 0 {
		return fmt.Errorf("no resources found to scan")
	}

	// Every namespace batch has been merged into the session resource maps, so
	// the whole-cluster controls can now be evaluated once against the full
	// input. Doing this after the merge (rather than per namespace) keeps their
	// cross-namespace joins intact.
	if len(wholeClusterControlIDs) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := opap.evaluateWholeClusterControls(ctx, opap.AllPolicies, wholeClusterControlIDs, projectedBatch, progressListener); err != nil {
			sortAssociatedControls(opap.ResourcesResult)
			return err
		}
	}

	// Sort once, after every namespace and the whole-cluster pass, so identical
	// scans produce identically ordered results.
	sortAssociatedControls(opap.ResourcesResult)

	// Once whole-cluster controls have completed, clean remaining projected resources.
	if projectedBatch != nil {
		for id, res := range projectedBatch.AllResources {
			opap.cleanProcessedResource(id, res)
		}
	}
	if opap.onWholeClusterProcessed != nil {
		opap.onWholeClusterProcessed(projectedBatch)
	}

	// Rebuild scan coverage
	opap.ScanCoverage = cautils.BuildScanCoverage(opap.InfoMap, opap.ResourceToControlsMap, opap.notEvaluatedReasons(), opap.PartialGVRFailures, opap.PolicyDegradations, opap.SkippedManifests, opap.inScopeControlIDs())
	opap.markFailedEvaluationsInCoverage()
	opap.appendSkippedWholeClusterControlsToCoverage()
	opap.ScanCoverage.MissingNamespaceControls = opap.missingNamespaceControlIDs()
	opap.ScanCoverage.ComputeCoverageScore(len(opap.Report.SummaryDetails.Controls))

	// Update results
	opap.updateResults(ctx)
	opap.markNotEvaluatedControlsSkipped()
	opap.ScanCoverage.VacuousFrameworks = cautils.DetectVacuousFrameworks(opap.Report.SummaryDetails.Frameworks)
	opap.ScanCoverage.UnexaminedKinds = opap.UnexaminedKinds

	scorewrapper := score.NewScoreWrapper(opap.OPASessionObj)
	if err := scorewrapper.Calculate(score.EPostureReportV2); err != nil {
		logger.L().Ctx(ctx).Warning("failed to calculate score", helpers.Error(err))
	}

	// BuildNamespaceSummaries relies on ControlSummary.ComplianceScore for
	// controls it has no resource for in a given namespace, so it must run
	// after scorewrapper.Calculate has populated that field.
	opap.NamespaceSummaries = cautils.BuildNamespaceSummariesFromCatalog(opap.Report.SummaryDetails.Controls, opap.GetCatalog())

	opap.reweightComplianceScores()

	return nil
}

// processScope processes all controls for a single evaluation scope.
// Each scope gets the full ControlTimeout budget — the timeout is not shared
// across scopes, so a control that completes in earlier scopes keeps its
// accumulated results even if a later scope exceeds the budget.
//
// Workers finish in any order, so callers must call sortAssociatedControls after
// the last scope. Sorting here would sort every earlier scope's results again.
func (opap *OPAProcessor) processScope(ctx context.Context, policies *cautils.Policies, controlIDs []string, scope evaluationScope, progressListener IJobProgressNotificationClient) error {
	scope.aggregations = &aggregationCache{}

	var processErrs []error
	var processErrsMu sync.Mutex

	numWorkers := runtime.GOMAXPROCS(0)
	controlChan := make(chan string, len(controlIDs))
	for _, id := range controlIDs {
		controlChan <- id
	}
	close(controlChan)

	var wg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for controlID := range controlChan {
				if err := ctx.Err(); err != nil {
					processErrsMu.Lock()
					processErrs = append(processErrs, err)
					processErrsMu.Unlock()
					return // exit worker early on context cancellation
				}

				if progressListener != nil {
					opap.mu.Lock()
					progressListener.ProgressJob(1, fmt.Sprintf("Control: %s", controlID))
					opap.mu.Unlock()
				}

				if opap.controlNotEvaluated(controlID) {
					continue
				}

				control := policies.Controls[controlID]

				var resourcesAssociatedControl map[string]resourcesresults.ResourceAssociatedControl
				var err error

				// The control's cache candidate is verified and stored after its
				// timed window, so verification does not count against
				// ControlTimeout. It still completes before this worker takes
				// another control, and every control of this scope completes
				// before the next scope starts, so a later read of the cache never
				// sees an unverified verdict.
				cacheWrite := &cacheWriteState{deferred: true}
				controlScope := scope
				controlScope.cacheWrite = cacheWrite

				if opap.ControlTimeout > 0 {
					cctx, cancel := context.WithTimeout(ctx, opap.ControlTimeout)
					resourcesAssociatedControl, err = opap.processControl(cctx, &control, controlScope)
					if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
						opap.markControlTimedOut(&control, opap.ControlTimeout)
						// Keep results accumulated from earlier scopes; only discard
						// the current scope's verdicts since the control did not finish.
						err = nil
						resourcesAssociatedControl = nil
						cacheWrite.candidate = nil
					}
					cancel()
				} else {
					resourcesAssociatedControl, err = opap.processControl(ctx, &control, controlScope)
				}

				if err != nil {
					if ctx.Err() != nil {
						// The scan itself was cancelled: that still fails the scan.
						processErrsMu.Lock()
						processErrs = append(processErrs, fmt.Errorf("control %q: %w", control.ControlID, err))
						processErrsMu.Unlock()
					} else {
						// One control could not be evaluated: record why and keep
						// scanning, the same way a timed-out control is handled.
						logger.L().Ctx(ctx).Warning("control not evaluated",
							helpers.String("controlID", control.ControlID),
							helpers.Error(err))
						opap.markControlErrored(&control, err)
						resourcesAssociatedControl = nil
						cacheWrite.candidate = nil
					}
				}

				// Update resources with latest results
				if len(resourcesAssociatedControl) > 0 {
					opap.mu.Lock()
					for resourceID, controlResult := range resourcesAssociatedControl {
						t, ok := opap.ResourcesResult[resourceID]
						if !ok {
							t = resourcesresults.Result{ResourceID: resourceID}
						}
						t.AssociatedControls = mergeAssociatedControls(t.AssociatedControls, controlResult, opap.AllPolicies)
						opap.ResourcesResult[resourceID] = t
					}
					opap.mu.Unlock()
				}

				if cacheWrite.candidate != nil && ctx.Err() == nil {
					opap.storeVerifiedCandidate(ctx, cacheWrite.candidate)
				}
			}
		}()
	}
	wg.Wait()

	return errors.Join(processErrs...)
}

// Process OPA policies (rules) on all configured controls.
//
// Resources are evaluated one scope at a time: first the resident scope
// (cluster-scoped and external objects), then one scope per namespace, each
// evaluated together with the resident scope. On clusters at or below the
// large-cluster threshold there is a single scope holding everything, so the
// evaluation input is unchanged.
//
// The scope loop is the outer loop so that a scope's resources are needed only
// while that scope is being evaluated. A resource that belongs to several
// scopes — anything resident — is therefore evaluated once per scope, and its
// per-scope verdicts are merged (see mergeAssociatedControls). This reproduces
// the accumulation the previous rule-outer/namespace-inner loop performed
// inside a single result map.
func (opap *OPAProcessor) Process(ctx context.Context, policies *cautils.Policies, progressListener IJobProgressNotificationClient) error {
	ctx, span := otel.Tracer("").Start(ctx, "OPAProcessor.Process")
	defer span.End()
	opap.loggerStartScanning()
	defer opap.loggerDoneScanning()

	scopes := opap.evaluationScopes()
	scopeControlIDs, wholeClusterControlIDs := splitWholeClusterControls(policies, sortedControlIDs(policies))

	if progressListener != nil {
		progressListener.Start(len(scopeControlIDs)*len(scopes) + len(wholeClusterControlIDs))
		defer progressListener.Stop()
	}

	// Delegate to processScope so the timeout and evaluation logic lives in
	// one place instead of two near-identical loops that have already drifted.
	var processErrs []error
	for _, scope := range scopes {
		if err := ctx.Err(); err != nil {
			processErrs = append(processErrs, err)
			break
		}
		if err := opap.processScope(ctx, policies, scopeControlIDs, scope, progressListener); err != nil {
			processErrs = append(processErrs, err)
		}
	}

	// Whole-cluster controls are evaluated once against the full input, after
	// the per-scope pass, so a cross-namespace join is never lost to
	// partitioning.
	if len(wholeClusterControlIDs) > 0 {
		if err := ctx.Err(); err != nil {
			processErrs = append(processErrs, err)
		} else {
			var projectedBatch *cautils.ResourceBatch
			policy := opap.GetWholeClusterPolicy()
			if policy == cautils.WholeClusterPolicyProjected || policy == cautils.WholeClusterPolicyVerify {
				matchers := compileWholeClusterMatchers(policies, wholeClusterControlIDs)
				projectedBatch = filterProjectedBatch(opap.K8SResources, opap.ExternalResources, opap.snapshotAllResources(), matchers)
			}
			if err := opap.evaluateWholeClusterControls(ctx, policies, wholeClusterControlIDs, projectedBatch, progressListener); err != nil {
				processErrs = append(processErrs, err)
			}
		}
	}

	// Same deterministic-layout guarantee as the streaming path: sort only
	// after every scope and the whole-cluster pass have finished appending.
	sortAssociatedControls(opap.ResourcesResult)

	return errors.Join(processErrs...)
}

// evaluationScope is one unit of evaluation input: a batch of resources plus
// the resident batch every scope depends on.
type evaluationScope struct {
	name string
	// ownBatch reports whether the scope brings resources of its own. It is
	// false for the resident scope, which is evaluated on its own so that
	// cluster-scoped resources are still assessed on clusters with no namespaced
	// resources at all.
	ownBatch bool
	// batchGroups indexes the scope's own batch, zero when ownBatch is false.
	batchGroups resourceGroupIndex
	// residentGroups indexes the resident batch, shared by every scope.
	residentGroups *residentIndex
	// cacheWrite collects, for the processControl call evaluating this scope,
	// what its rule evaluations may contribute to the incremental cache: the
	// hash each object was looked up with, the records verification needs,
	// whether a rule's results must not be stored at all, and the resulting
	// candidate (see cacheWriteState). nil outside processControl.
	cacheWrite *cacheWriteState
	// aggregations shares aggregated rule inputs between the controls of the
	// scope. nil outside processScope.
	aggregations *aggregationCache
}

// residentIndex holds the resident batch indexed for matching. Every scope is
// evaluated together with the resident batch, so it is built once per scan and
// shared, rather than re-indexed once per namespace.
type residentIndex struct {
	k8s      resourceGroupIndex
	external resourceGroupIndex
}

func newResidentIndex(resident *cautils.ResourceBatch) *residentIndex {
	return &residentIndex{
		k8s:      newResourceGroupIndex(resident.K8SResources, resident.AllResources),
		external: newResourceGroupIndex(cautils.K8SResources(resident.ExternalResources), resident.AllResources),
	}
}

// newEvaluationScope builds a scope and the index its rule matching reads,
// keeping that work off the per-rule path (see resourceGroupIndex). batch is nil
// for the resident scope, which is already indexed in residentGroups.
func newEvaluationScope(name string, batch *cautils.ResourceBatch, residentGroups *residentIndex) evaluationScope {
	scope := evaluationScope{
		name:           name,
		residentGroups: residentGroups,
	}
	if batch != nil {
		scope.ownBatch = true
		scope.batchGroups = newResourceGroupIndex(batch.K8SResources, batch.AllResources)
	}
	return scope
}

// matchedObjects returns the rule's input for this scope: the scope's own
// matching objects, then the resident ones. The ordering matters because Rego
// rules see the input as an array.
//
// A namespace scope that matches nothing of its own contributes no input at
// all: evaluating it would re-run the rule on the resident objects alone,
// which the resident scope already did.
//
// In manifests it also matches the workloads whose Pod template the rule checks
// (see podTemplateObjects).
func (scope evaluationScope) matchedObjects(rule *reporthandling.PolicyRule, manifests bool) []workloadinterface.IMetadata {
	match := func(index resourceGroupIndex) []workloadinterface.IMetadata {
		objects := getKubernetesObjects(index, rule.Match)
		if manifests {
			objects = append(objects, podTemplateObjects(index, rule)...)
		}
		return objects
	}

	var objects []workloadinterface.IMetadata
	if scope.ownBatch {
		objects = match(scope.batchGroups)
		if len(objects) == 0 {
			return nil
		}
	}
	objects = append(objects, match(scope.residentGroups.k8s)...)
	objects = append(objects, getKubernetesObjects(scope.residentGroups.external, rule.DynamicMatch)...)
	return objects
}

// evaluationScopes partitions the session's resources into the scopes to
// evaluate, resident scope first and namespaces in sorted order. The
// large-cluster bucketing decision is made from initialResourceCount — the
// count frozen at construction — rather than the live size of AllResources,
// so aggregator write-back during evaluation cannot re-bucket namespaces
// mid-scan.
func (opap *OPAProcessor) evaluationScopes() []evaluationScope {
	resident, batches := cautils.PartitionResources(opap.initialResourceCount, opap.K8SResources, opap.ExternalResources, opap.snapshotAllResources(), opap.largeClusterSizeThreshold)

	residentGroups := newResidentIndex(resident)

	scopes := make([]evaluationScope, 0, len(batches)+1)
	scopes = append(scopes, newEvaluationScope(resident.Scope, nil, residentGroups))
	for _, batch := range batches {
		scopes = append(scopes, newEvaluationScope(batch.Scope, batch, residentGroups))
	}

	logger.L().Debug("partitioned resources for evaluation",
		helpers.Int("scopes", len(scopes)),
		helpers.Int("residentResources", resident.Len()))

	return scopes
}

// wholeClusterScope returns a scope whose input is every resource the scan
// collected, independent of namespace. It is the scope used to evaluate
// whole-cluster controls once, after per-namespace evaluation has merged every
// batch, reproducing the single-input behaviour of clusters below the
// large-cluster threshold. Indexing everything as the resident batch means
// matchedObjects returns all matching objects, mirroring the small-cluster
// eager path exactly.
func (opap *OPAProcessor) wholeClusterScope() evaluationScope {
	batch := &cautils.ResourceBatch{
		Scope:             cautils.ClusterScope,
		K8SResources:      opap.K8SResources,
		ExternalResources: opap.ExternalResources,
		AllResources:      opap.snapshotAllResources(),
	}
	return newEvaluationScope(cautils.ClusterScope, nil, newResidentIndex(batch))
}

// snapshotAllResources returns a shallow copy of the catalog's resources.
// The catalog's internal RWMutex decouples scope reads from concurrent aggregator write-backs.
func (opap *OPAProcessor) snapshotAllResources() map[string]workloadinterface.IMetadata {
	return opap.GetCatalog().All()
}

// SetWholeClusterPolicy configures the execution policy for whole-cluster controls.
func (opap *OPAProcessor) SetWholeClusterPolicy(policy cautils.WholeClusterExecutionPolicy) {
	opap.wholeClusterPolicy = policy
}

// SetResource stores or updates a resource in the session's catalog, invalidating
// any prior early-cleanup record and preserved evidence values for this resource ID
// so replacement objects are stripped of sensitive fields before report publication
// and do not inherit evidence from the replaced object.
func (opap *OPAProcessor) SetResource(resource workloadinterface.IMetadata) {
	if resource != nil {
		opap.cleanedResourcesMu.Lock()
		if opap.cleanedResources != nil {
			delete(opap.cleanedResources, resource.GetID())
		}
		if opap.OPASessionObj != nil && opap.PreservedEvidenceValues != nil {
			delete(opap.PreservedEvidenceValues, resource.GetID())
		}
		opap.cleanedResourcesMu.Unlock()
	}
	opap.OPASessionObj.SetResource(resource)
}

// GetWholeClusterPolicy returns the configured WholeClusterExecutionPolicy,
// resolving from environment or default if not set.
func (opap *OPAProcessor) GetWholeClusterPolicy() cautils.WholeClusterExecutionPolicy {
	if opap.wholeClusterPolicy == "" {
		p, _ := cautils.ResolveWholeClusterPolicy("")
		return p
	}
	return opap.wholeClusterPolicy
}

// inScopeControlIDs returns a set of control IDs that are in scope for this scan,
// derived from SummaryDetails.Controls (or AllPolicies.Controls as fallback).
// Returns nil if no controls are tracked, leaving coverage unconstrained.
func (opap *OPAProcessor) inScopeControlIDs() map[string]struct{} {
	if opap == nil {
		return nil
	}
	if len(opap.Report.SummaryDetails.Controls) > 0 {
		ids := make(map[string]struct{}, len(opap.Report.SummaryDetails.Controls))
		for id := range opap.Report.SummaryDetails.Controls {
			ids[id] = struct{}{}
		}
		return ids
	}
	if opap.AllPolicies != nil && len(opap.AllPolicies.Controls) > 0 {
		ids := make(map[string]struct{}, len(opap.AllPolicies.Controls))
		for id := range opap.AllPolicies.Controls {
			ids[id] = struct{}{}
		}
		return ids
	}
	return nil
}

// appendSkippedWholeClusterControlsToCoverage appends skipped whole-cluster controls
// that are not already recorded, keeping coverage sorted by ControlID.
func (opap *OPAProcessor) appendSkippedWholeClusterControlsToCoverage() {
	if opap.OPASessionObj == nil || len(opap.skippedWholeClusterControls) == 0 {
		return
	}
	recorded := make(map[string]struct{}, len(opap.ScanCoverage.NotEvaluatedControls))
	for _, control := range opap.ScanCoverage.NotEvaluatedControls {
		recorded[control.ControlID] = struct{}{}
	}
	inScope := opap.inScopeControlIDs()
	sortedIDs := make([]string, 0, len(opap.skippedWholeClusterControls))
	for id := range opap.skippedWholeClusterControls {
		if _, ok := recorded[id]; ok {
			continue
		}
		if inScope != nil {
			if _, ok := inScope[id]; !ok {
				continue
			}
		}
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	for _, controlID := range sortedIDs {
		opap.ScanCoverage.NotEvaluatedControls = append(opap.ScanCoverage.NotEvaluatedControls, cautils.NotEvaluatedControl{
			ControlID: controlID,
			Reason:    opap.skippedWholeClusterControls[controlID],
		})
	}
	sort.Slice(opap.ScanCoverage.NotEvaluatedControls, func(i, j int) bool {
		return opap.ScanCoverage.NotEvaluatedControls[i].ControlID < opap.ScanCoverage.NotEvaluatedControls[j].ControlID
	})
}

// filterControlsWithMatcherEvidence filters out whole-cluster controls that do not declare
// any Match or DynamicMatch objects across their rules. Under projected or verify execution
// policies, evaluating such controls against a projected batch risks false-pass results.
// Controls lacking matcher evidence are marked skipped and recorded in skippedWholeClusterControls (fail closed).
func (opap *OPAProcessor) filterControlsWithMatcherEvidence(
	ctx context.Context,
	policies *cautils.Policies,
	controlIDs []string,
	policy cautils.WholeClusterExecutionPolicy,
	progressListener IJobProgressNotificationClient,
) []string {
	var evalIDs []string
	var unmatchableIDs []string

	for _, id := range controlIDs {
		var ctrl *reporthandling.Control
		if policies != nil {
			if c, ok := policies.Controls[id]; ok {
				ctrl = &c
			}
		}
		if controlHasMatcherEvidence(ctrl) {
			evalIDs = append(evalIDs, id)
		} else {
			unmatchableIDs = append(unmatchableIDs, id)
		}
	}

	if len(unmatchableIDs) > 0 {
		logger.L().Ctx(ctx).Warning("Skipping whole-cluster controls without matcher evidence under projected evaluation",
			helpers.String("controls", strings.Join(unmatchableIDs, ",")),
			helpers.String("policy", string(policy)))

		if opap.skippedWholeClusterControls == nil {
			opap.skippedWholeClusterControls = make(map[string]string)
		}
		for _, id := range unmatchableIDs {
			if progressListener != nil {
				progressListener.ProgressJob(1, fmt.Sprintf("Control: %s (skipped)", id))
			}
			reason := fmt.Sprintf("whole-cluster control skipped: no Match or DynamicMatch declared for projected evaluation (policy: %s)", policy)
			opap.skippedWholeClusterControls[id] = reason
			opap.setControlStatus(id, &apis.StatusInfo{
				InnerStatus: apis.StatusSkipped,
				SubStatus:   apis.SubStatusNotEvaluated,
				InnerInfo:   reason,
			})
		}
	}

	return evalIDs
}

// evaluateWholeClusterControls dispatches whole-cluster control evaluation according to
// the configured WholeClusterExecutionPolicy (projected, fallback, skip, or verify).
func (opap *OPAProcessor) evaluateWholeClusterControls(
	ctx context.Context,
	policies *cautils.Policies,
	wholeClusterControlIDs []string,
	projectedBatch *cautils.ResourceBatch,
	progressListener IJobProgressNotificationClient,
) error {
	if len(wholeClusterControlIDs) == 0 {
		return nil
	}

	policy := opap.GetWholeClusterPolicy()
	switch policy {
	case cautils.WholeClusterPolicySkip:
		logger.L().Ctx(ctx).Warning("Skipping whole-cluster controls due to execution policy",
			helpers.String("controls", strings.Join(wholeClusterControlIDs, ",")))
		for _, id := range wholeClusterControlIDs {
			if progressListener != nil {
				progressListener.ProgressJob(1, fmt.Sprintf("Control: %s (skipped)", id))
			}
			reason := fmt.Sprintf("whole-cluster control skipped by execution policy (policy: %s)", policy)
			if opap.skippedWholeClusterControls == nil {
				opap.skippedWholeClusterControls = make(map[string]string)
			}
			opap.skippedWholeClusterControls[id] = reason
			opap.setControlStatus(id, &apis.StatusInfo{
				InnerStatus: apis.StatusSkipped,
				SubStatus:   apis.SubStatusNotEvaluated,
				InnerInfo:   reason,
			})
		}
		return nil

	case cautils.WholeClusterPolicyFallback:
		logger.L().Ctx(ctx).Info("Evaluating whole-cluster controls with full-memory fallback",
			helpers.Int("controls", len(wholeClusterControlIDs)),
			helpers.Int("resources", opap.ResourceCount()))
		return opap.processScope(ctx, policies, wholeClusterControlIDs, opap.wholeClusterScope(), progressListener)

	case cautils.WholeClusterPolicyVerify:
		logger.L().Ctx(ctx).Info("Evaluating whole-cluster controls in debug parity verification mode")
		evalIDs := opap.filterControlsWithMatcherEvidence(ctx, policies, wholeClusterControlIDs, policy, progressListener)
		if len(evalIDs) == 0 {
			return nil
		}
		fallbackScope := opap.wholeClusterScope()
		if projectedBatch == nil {
			matchers := compileWholeClusterMatchers(policies, evalIDs)
			projectedBatch = filterProjectedBatch(opap.K8SResources, opap.ExternalResources, opap.snapshotAllResources(), matchers)
		}
		projectedScope := newEvaluationScope(cautils.ClusterScope, nil, newResidentIndex(projectedBatch))
		return opap.verifyAndProcessWholeCluster(ctx, policies, evalIDs, projectedScope, fallbackScope, progressListener)

	case cautils.WholeClusterPolicyProjected:
		fallthrough
	default:
		evalIDs := opap.filterControlsWithMatcherEvidence(ctx, policies, wholeClusterControlIDs, policy, progressListener)
		if len(evalIDs) == 0 {
			return nil
		}
		if projectedBatch == nil {
			matchers := compileWholeClusterMatchers(policies, evalIDs)
			projectedBatch = filterProjectedBatch(opap.K8SResources, opap.ExternalResources, opap.snapshotAllResources(), matchers)
		}
		projectedScope := newEvaluationScope(cautils.ClusterScope, nil, newResidentIndex(projectedBatch))
		return opap.processScope(ctx, policies, evalIDs, projectedScope, progressListener)
	}
}

// verifyAndProcessWholeCluster runs whole-cluster controls against both projectedScope and fallbackScope,
// diffs verdicts across all evaluated resources to detect any parity regressions, and merges the results.
func (opap *OPAProcessor) verifyAndProcessWholeCluster(
	ctx context.Context,
	policies *cautils.Policies,
	wholeClusterControlIDs []string,
	projectedScope evaluationScope,
	fallbackScope evaluationScope,
	progressListener IJobProgressNotificationClient,
) error {
	var verifyErrs []error
	for _, controlID := range wholeClusterControlIDs {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(verifyErrs, err)...)
		}
		if progressListener != nil {
			opap.mu.Lock()
			progressListener.ProgressJob(1, fmt.Sprintf("Control: %s", controlID))
			opap.mu.Unlock()
		}
		control := policies.Controls[controlID]

		evalScope := func(scope evaluationScope) (map[string]resourcesresults.ResourceAssociatedControl, error) {
			if opap.ControlTimeout > 0 {
				cctx, cancel := context.WithTimeout(ctx, opap.ControlTimeout)
				defer cancel()
				res, err := opap.processControl(cctx, &control, scope)
				if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
					opap.markControlTimedOut(&control, opap.ControlTimeout)
					return nil, nil
				}
				return res, err
			}
			return opap.processControl(ctx, &control, scope)
		}

		resProjected, errP := evalScope(projectedScope)
		resFallback, errF := evalScope(fallbackScope)

		if errP != nil || errF != nil {
			evalErr := errors.Join(errP, errF)
			if ctx.Err() != nil {
				return errors.Join(append(verifyErrs, evalErr)...)
			}
			logger.L().Ctx(ctx).Warning("Whole-cluster evaluation error during verification",
				helpers.String("controlID", controlID),
				helpers.Error(evalErr))
			opap.markControlErrored(&control, evalErr)
			continue
		}

		opap.mu.Lock()
		_, timedOut := opap.TimedOutControls[control.ControlID]
		opap.mu.Unlock()
		if timedOut {
			continue
		}

		allResIDs := make(map[string]struct{})
		for id := range resProjected {
			allResIDs[id] = struct{}{}
		}
		for id := range resFallback {
			allResIDs[id] = struct{}{}
		}

		var diffErrors []string
		for resID := range allResIDs {
			ctrlP, okP := resProjected[resID]
			ctrlF, okF := resFallback[resID]
			statusP := ""
			if okP {
				statusP = string(ctrlP.GetStatus(nil).Status())
			}
			statusF := ""
			if okF {
				statusF = string(ctrlF.GetStatus(nil).Status())
			}
			if statusP != statusF {
				diffMsg := fmt.Sprintf("control %s on resource %s: projected status %q != fallback status %q", controlID, resID, statusP, statusF)
				diffErrors = append(diffErrors, diffMsg)
				logger.L().Ctx(ctx).Error("Whole-cluster parity mismatch detected",
					helpers.String("controlID", controlID),
					helpers.String("resourceID", resID),
					helpers.String("projectedStatus", statusP),
					helpers.String("fallbackStatus", statusF))
			}
		}

		// Fail closed: a parity mismatch means the projection is untrusted for
		// this control. Record it as an error (non-zero exit via Process →
		// ScanContext → RunE) and merge the fallback verdicts, which observed
		// the full cluster, so even callers that inspect ResourcesResult
		// despite the error see the authoritative statuses.
		merged := resProjected
		if len(diffErrors) > 0 {
			logger.L().Ctx(ctx).Error(fmt.Sprintf("Whole-cluster parity verification failed with %d mismatches for control %s", len(diffErrors), controlID))
			verifyErrs = append(verifyErrs, fmt.Errorf("whole-cluster parity verification failed for control %s: %d mismatch(es): %s", controlID, len(diffErrors), strings.Join(diffErrors, "; ")))
			merged = resFallback
		}

		if len(merged) > 0 {
			opap.mu.Lock()
			for resourceID, controlResult := range merged {
				t, ok := opap.ResourcesResult[resourceID]
				if !ok {
					t = resourcesresults.Result{ResourceID: resourceID}
				}
				t.AssociatedControls = mergeAssociatedControls(t.AssociatedControls, controlResult, opap.AllPolicies)
				opap.ResourcesResult[resourceID] = t
			}
			opap.mu.Unlock()
		}
	}
	return errors.Join(verifyErrs...)
}

type policyControl struct {
	key     string
	control reporthandling.Control
}

// sortedControlIDs returns the keys of the controls to evaluate in a stable
// order. The order determines how a resource's AssociatedControls are laid out,
// which used to depend on Go's map iteration order. Keys (rather than
// ControlIDs) are returned because the scope loops look controls back up in
// policies.Controls, which is keyed by name, and because a control with an
// empty ControlID must still be addressable.
func sortedControlIDs(policies *cautils.Policies) []string {
	items := sortedPolicyControls(policies.Controls)
	keys := make([]string, 0, len(items))
	for _, item := range items {
		keys = append(keys, item.key)
	}
	return keys
}

// sortedPolicyControls orders controls by ControlID, falling back to the map
// key for controls that have no ControlID, and breaks ties on the key so the
// order is total. Sorting on ControlID rather than the map key keeps the
// evaluation order aligned with the user-visible control identity.
func sortedPolicyControls(controls map[string]reporthandling.Control) []policyControl {
	out := make([]policyControl, 0, len(controls))
	for key, control := range controls {
		out = append(out, policyControl{key: key, control: control})
	}
	slices.SortFunc(out, func(a, b policyControl) int {
		if c := strings.Compare(policyControlSortKey(a), policyControlSortKey(b)); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key)
	})
	return out
}

func policyControlSortKey(item policyControl) string {
	if item.control.ControlID != "" {
		return item.control.ControlID
	}
	return item.key
}

// sortAssociatedControls orders each resource's controls by ControlID so
// identical scans produce identically ordered reports. processScope dispatches
// controls in sorted order, but its workers append verdicts in completion
// order; this restores a stable layout once evaluation has finished.
func sortAssociatedControls(resourcesResult map[string]resourcesresults.Result) {
	for id := range resourcesResult {
		result := resourcesResult[id]
		slices.SortFunc(result.AssociatedControls, func(a, b resourcesresults.ResourceAssociatedControl) int {
			return strings.Compare(a.ControlID, b.ControlID)
		})
		resourcesResult[id] = result
	}
}

// controlRequiresWholeClusterInput reports whether a control joins objects
// across namespaces and therefore must see the whole cluster as one input.
func controlRequiresWholeClusterInput(control *reporthandling.Control) bool {
	if control == nil {
		return false
	}
	if flag, ok := control.Attributes[ControlAttributeRequiresWholeClusterInput]; ok {
		switch v := flag.(type) {
		case bool:
			return v
		case string:
			return strings.EqualFold(v, "true")
		}
	}
	_, ok := wholeClusterControlIDsFallback[control.ControlID]
	return ok
}

// splitWholeClusterControls partitions controlIDs into the controls evaluated
// once per scope and the controls deferred to a single whole-cluster pass. The
// order within each returned slice follows the input order, so the evaluation
// order remains deterministic.
func splitWholeClusterControls(policies *cautils.Policies, controlIDs []string) (scopeControlIDs, wholeClusterControlIDs []string) {
	for _, id := range controlIDs {
		control, ok := policies.Controls[id]
		if ok && controlRequiresWholeClusterInput(&control) {
			wholeClusterControlIDs = append(wholeClusterControlIDs, id)
			continue
		}
		scopeControlIDs = append(scopeControlIDs, id)
	}
	return scopeControlIDs, wholeClusterControlIDs
}

// ruleCacheEligible reports whether a rule's verdict for one resource can be
// safely cached keyed on that resource's own hash.
//
// len(rule.Match) is not the right signal for "matches more than one
// resource kind": a single RuleMatchObjects entry can itself list several
// kinds in its own Resources field (e.g. rules/bind-roles-clusterroles-v1
// matches RoleBinding, ClusterRoleBinding, Role, and ClusterRole in one
// match block via resourcesAggregator). Any of those kinds can end up in the
// same OPA input array, and a static Rego rule is free to derive one
// resource's verdict from another resource in that array (e.g. pairing a
// RoleBinding with its Role). So this counts the union of resource kinds
// across every Match entry, and separately excludes any rule carrying the
// resourcesAggregator attribute outright, since that attribute is the
// authoritative signal a rule is designed to correlate resources even in
// the edge case where it's paired with a single wildcard/degenerate kind
// list that this counting wouldn't otherwise catch.
//
// Rules reading a resource's status are excluded too, because ResourceHash
// leaves status out of the cache key: a node upgrade changes only
// status.nodeInfo, which would otherwise keep serving the pre-upgrade verdict.
//
// Counting kinds is not enough on its own: a single-kind rule can still
// compare two objects of that kind (etcd-unique-ca pairs the etcd Pod with
// the kube-apiserver Pod). Cache hits are removed from the rule's input, so
// such a rule would be evaluated without the peer it compares against.
// ruleCorrelatesInput keeps those rules out of the cache.
func ruleCacheEligible(control *reporthandling.Control, rule *reporthandling.PolicyRule) bool {
	if controlRequiresWholeClusterInput(control) {
		return false
	}
	if rule.DynamicMatch != nil {
		return false
	}
	if _, hasAggregator := rule.Attributes["resourcesAggregator"]; hasAggregator {
		return false
	}
	if ruleReadsStatus(rule.Rule) {
		return false
	}
	if ruleCorrelatesInput(rule.Rule) {
		return false
	}
	kinds := make(map[string]struct{})
	for _, m := range rule.Match {
		for _, resource := range m.Resources {
			kinds[strings.ToLower(resource)] = struct{}{}
		}
	}
	if len(kinds) > 1 {
		return false
	}
	if rule.RuleLanguage == reporthandling.CELLanguage {
		return false
	}
	// A verdict keyed on the resource's own hash is only reusable when nothing
	// else the rule can reach affects it: no clock, network, registry or other
	// external state, including through library functions.
	if !regoSourceIsHermetic(rule.Rule) {
		return false
	}
	// The enumerator runs over the same input before the rule and decides which
	// objects the rule may report and which ones pass. It must meet the same
	// conditions as the rule itself.
	if enumerator := ruleEnumeratorData(rule); enumerator != "" {
		if ruleCorrelatesInput(enumerator) || ruleReadsStatus(enumerator) || !regoSourceIsHermetic(enumerator) {
			return false
		}
	}
	return true
}

// statusReaders memoises ruleReadsStatus, which parses the rule. Rules repeat
// across every evaluation scope, so without this a namespace-batched scan would
// reparse the whole policy set once per namespace.
var statusReaders sync.Map

// ruleReadsStatus reports whether rego reads a resource's status. It works on
// parsed syntax rather than the rule text, so whitespace inside an index or an
// object.get path cannot hide a read, and the word appearing in a string
// literal or a message is not mistaken for one. A rule that fails to parse is
// reported as reading status, since an unparseable rule cannot be cleared.
func ruleReadsStatus(rego string) bool {
	if memoised, ok := statusReaders.Load(rego); ok {
		return memoised.(bool)
	}

	reads := true
	if module, err := ast.ParseModule("", rego); err == nil {
		reads = moduleReadsStatus(module)
	}

	statusReaders.Store(rego, reads)
	return reads
}

// statusAliases collects the variables bound to the literal "status", so that
// an indirect read through them is recognised as well as a direct one.
func statusAliases(module *ast.Module) map[ast.Var]struct{} {
	aliases := map[ast.Var]struct{}{}
	ast.WalkExprs(module, func(expr *ast.Expr) bool {
		if !expr.IsAssignment() && !expr.IsEquality() {
			return false
		}
		operands := expr.Operands()
		if len(operands) != 2 {
			return false
		}
		for i, operand := range operands {
			name, isVar := operand.Value.(ast.Var)
			if !isVar {
				continue
			}
			if literal, ok := operands[1-i].Value.(ast.String); ok && literal == "status" {
				aliases[name] = struct{}{}
			}
		}
		return false
	})
	return aliases
}

// objectGetMayReadStatus clears only literal, nonempty paths that cannot
// name status. Computed keys and an empty path can expose the unhashed
// status field, so their rules must be evaluated rather than replayed.
// This intentionally excludes variable keys even when they look constant:
// proving their values would require scope-aware propagation, including
// shadowed bindings and function arguments.
func objectGetMayReadStatus(key *ast.Term) bool {
	switch value := key.Value.(type) {
	case ast.String:
		return value == "status"
	case *ast.Array:
		if value.Len() == 0 {
			return true // object.get(object, [], default) returns the object
		}
		for i := 0; i < value.Len(); i++ {
			if objectGetMayReadStatus(value.Elem(i)) {
				return true
			}
		}
		return false
	default:
		return true // runtime keys cannot be proven independent of status
	}
}

func moduleReadsStatus(module *ast.Module) bool {
	aliases := statusAliases(module)
	isStatus := func(term *ast.Term) bool {
		switch value := term.Value.(type) {
		case ast.String:
			return value == "status"
		case ast.Var:
			_, aliased := aliases[value]
			return aliased
		}
		return false
	}

	reads := false
	// A call used as a standalone body expression is held in Expr.Terms, not
	// as an ast.Call term. Inspect it separately so object.get(obj, "status",
	// ...) cannot leave a status-reading rule eligible for the cache.
	ast.WalkExprs(module, func(expr *ast.Expr) bool {
		if !expr.IsCall() || expr.Operator().String() != "object.get" {
			return false
		}
		operands := expr.Operands()
		if len(operands) >= 2 && objectGetMayReadStatus(operands[1]) {
			reads = true
		}
		return reads
	})
	if reads {
		return true
	}
	ast.WalkTerms(module, func(term *ast.Term) bool {
		if reads {
			return true
		}
		switch value := term.Value.(type) {
		case ast.Call:
			// Calls nested in assignments/comparisons are terms rather than
			// expressions. object.get's second argument is a direct key here.
			if len(value) >= 3 && value[0].String() == "object.get" && objectGetMayReadStatus(value[2]) {
				reads = true
			}
		case ast.Ref:
			for _, part := range value {
				if isStatus(part) {
					reads = true
				}
			}
		case *ast.Array:
			for i := 0; i < value.Len(); i++ {
				if isStatus(value.Elem(i)) {
					reads = true
				}
			}
		}
		return false
	})
	return reads
}

// inputCorrelators memoises ruleCorrelatesInput for the same reason
// statusReaders memoises ruleReadsStatus.
var inputCorrelators sync.Map

// ruleCorrelatesInput reports whether a resource's verdict under rego can
// depend on any other object in the rule's input. The incremental cache keys a
// verdict on the resource's own hash and leaves cache hits out of the input,
// so only rules that judge each object on its own can be cached.
//
// A rule is cleared only when every rule body binds at most one element of
// input, through input[_] or some x in input, and input appears nowhere else:
// not in a comprehension or every block, not in a rule head, not in a function
// and not as a whole value (count(input), x in input, input[0]). Anything
// else, including a rule that fails to parse, is reported as correlating.
//
// The element's position counts as another object's data. Leaving a cache hit
// out of the input moves every later object down, so a rule that can see an
// index (input[i], some i, x in input) would select or report a different
// object than it does on a full input. Only the anonymous input[_] is cleared.
func ruleCorrelatesInput(rego string) bool {
	if memoised, ok := inputCorrelators.Load(rego); ok {
		return memoised.(bool)
	}

	correlates := true
	if module, err := ast.ParseModule("", rego); err == nil {
		correlates = moduleCorrelatesInput(module)
	}

	inputCorrelators.Store(rego, correlates)
	return correlates
}

func moduleCorrelatesInput(module *ast.Module) bool {
	for _, imported := range module.Imports {
		// import input as pods, or import input.x, gives input another name
		// that the walk below would not recognise. Such a rule is not cleared
		// rather than tracking the name through every scope that may shadow it.
		if importsInput(imported) {
			return true
		}
	}
	for _, rule := range module.Rules {
		for r := rule; r != nil; r = r.Else {
			if r.Head != nil && referencesInput(r.Head) {
				return true
			}
			if r.Head != nil && len(r.Head.Args) > 0 {
				// A function sees input regardless of its arguments, so one
				// that reads input cannot be tied to the caller's element.
				if referencesInput(r.Body) {
					return true
				}
				continue
			}
			if !isDenyRule(r) {
				// A helper rule such as has_x if { input[_].kind == "X" } is
				// evaluated over the whole input, whichever element deny bound.
				if referencesInput(r.Body) {
					return true
				}
				continue
			}
			if bodyCorrelatesInput(r.Body) {
				return true
			}
		}
	}
	return false
}

// importsInput reports whether imported brings input, or a part of it, into
// the module. An import this cannot read is reported as importing input.
func importsInput(imported *ast.Import) bool {
	if imported == nil || imported.Path == nil {
		return true
	}
	switch path := imported.Path.Value.(type) {
	case ast.Ref:
		return len(path) == 0 || isInputVar(path[0])
	case ast.Var:
		return isInputVar(imported.Path)
	}
	return true
}

// isDenyRule reports whether r is a body of the deny rule, which produces the
// verdicts; every other rule only feeds it.
func isDenyRule(r *ast.Rule) bool {
	if r.Head == nil {
		return false
	}
	ref := r.Head.Ref()
	return len(ref) == 1 && ref[0].Value.Compare(ast.Var("deny")) == 0
}

// bodyCorrelatesInput reports whether body can bind more than one element of
// input, or reads input other than through a single anonymous iteration.
func bodyCorrelatesInput(body ast.Body) bool {
	iterations := 0
	correlates := false
	ast.NewGenericVisitor(func(x any) bool {
		if correlates {
			return true
		}
		switch v := x.(type) {
		case *ast.SomeDecl:
			// some x in input binds one element per solution, the same as
			// x := input[_]. some i, x in input also binds its position, so it
			// is left to the walk below, which reports input as a whole value.
			if len(v.Symbols) != 1 {
				return false
			}
			call, isCall := v.Symbols[0].Value.(ast.Call)
			if !isCall || len(call) != 3 || !isInputVar(call[len(call)-1]) {
				return false
			}
			if call[0].Value.Compare(ast.Member.Ref()) != 0 {
				return false
			}
			iterations++
			correlates = referencesInput(call[1 : len(call)-1])
			return true
		case *ast.ArrayComprehension, *ast.SetComprehension, *ast.ObjectComprehension, *ast.Every:
			// Each of these can gather several elements of input at once.
			correlates = referencesInput(v)
			return true
		case ast.Ref:
			if !isInputVar(v[0]) {
				return false
			}
			iterations++
			if len(v) < 2 {
				correlates = true // input as a whole value
				return true
			}
			if index, isVar := v[1].Value.(ast.Var); !isVar || !index.IsWildcard() {
				// A fixed position, such as input[0], or a named index, such
				// as input[i]. A named index can be bound, compared or
				// reported elsewhere in the rule, and every such use makes the
				// verdict depend on where the object sits in input.
				correlates = true
				return true
			}
			correlates = referencesInput(v[1:])
			return true
		case ast.Var:
			correlates = v.Equal(ast.InputRootDocument.Value)
		}
		return false
	}).Walk(body)
	return correlates || iterations > 1
}

func referencesInput(x any) bool {
	found := false
	ast.NewGenericVisitor(func(node any) bool {
		if found {
			return true
		}
		if term, ok := node.(*ast.Term); ok && isInputVar(term) {
			found = true
		}
		return found
	}).Walk(x)
	return found
}

// isInputVar reports whether term is input itself, as a variable or as the
// single-element reference the parser produces for a bare input operand.
func isInputVar(term *ast.Term) bool {
	if term == nil {
		return false
	}
	if ref, ok := term.Value.(ast.Ref); ok && len(ref) == 1 {
		term = ref[0]
	}
	return term.Equal(ast.InputRootDocument)
}

// controlCacheEligible reports whether every rule in control is safe to cache.
func controlCacheEligible(control *reporthandling.Control) bool {
	if controlRequiresWholeClusterInput(control) {
		return false
	}
	for i := range control.Rules {
		if !ruleCacheEligible(control, &control.Rules[i]) {
			return false
		}
	}
	return true
}

func (opap *OPAProcessor) loggerStartScanning() {
	targetScan := opap.Metadata.ScanMetadata.ScanningTarget
	if reporthandlingv2.Cluster == targetScan {
		logger.L().Start("Scanning", helpers.String(targetScan.String(), opap.clusterName))
	} else {
		logger.L().Start("Scanning " + targetScan.String())
	}
}

func (opap *OPAProcessor) loggerDoneScanning() {
	targetScan := opap.Metadata.ScanMetadata.ScanningTarget
	if reporthandlingv2.Cluster == targetScan {
		logger.L().StopSuccess("Done scanning", helpers.String(targetScan.String(), opap.clusterName))
	} else {
		logger.L().StopSuccess("Done scanning " + targetScan.String())
	}
}

// processControl processes all the rules for a given control, on a single
// scope.
//
// NOTE: the call to processControl no longer mutates the state of the current OPAProcessor instance,
// but returns a map instead, to be merged by the caller.
func (opap *OPAProcessor) processControl(ctx context.Context, control *reporthandling.Control, scope evaluationScope) (map[string]resourcesresults.ResourceAssociatedControl, error) {
	resourcesAssociatedControl := make(map[string]resourcesresults.ResourceAssociatedControl)
	// processScope passes its own state to verify and store the control's
	// cache candidate after the control's timed window; other callers get one
	// that is verified and stored before processControl returns.
	cacheWrite := scope.cacheWrite
	if cacheWrite == nil {
		cacheWrite = &cacheWriteState{}
		scope.cacheWrite = cacheWrite
	}

	var ruleErrs []error
	for i := range control.Rules {
		if err := ctx.Err(); err != nil {
			ruleErrs = append(ruleErrs, err)
			break
		}
		resourceAssociatedRule, err := opap.processRule(ctx, &control.Rules[i], control.FixedInput, scope, control)
		if err != nil {
			ruleErrs = append(ruleErrs, fmt.Errorf("rule %q: %w", control.Rules[i].Name, err))
		}

		// append failed rules to controls
		for resourceID, ruleResponse := range resourceAssociatedRule {
			var controlResult resourcesresults.ResourceAssociatedControl
			controlResult.SetID(control.ControlID)
			controlResult.SetName(control.Name)

			if associatedControl, ok := resourcesAssociatedControl[resourceID]; ok {
				controlResult.ResourceAssociatedRules = associatedControl.ResourceAssociatedRules
			}

			if ruleResponse != nil {
				controlResult.ResourceAssociatedRules = append(controlResult.ResourceAssociatedRules, *ruleResponse)
			}

			if control, ok := opap.AllPolicies.Controls[control.ControlID]; ok {
				controlResult.SetStatus(control)
			}
			resourcesAssociatedControl[resourceID] = controlResult
		}
	}

	if len(ruleErrs) == 0 && opap.incrementalCache != nil && !cacheWrite.isUnsafe() && controlCacheEligible(control) {
		candidate := opap.newCacheCandidate(control.ControlID, cacheWrite, resourcesAssociatedControl)
		if cacheWrite.deferred {
			cacheWrite.candidate = candidate
		} else {
			opap.storeVerifiedCandidate(ctx, candidate)
		}
	}
	return resourcesAssociatedControl, errors.Join(ruleErrs...)
}

// processRule processes a single policy rule. When scope is provided
// (scope.name != ""), it evaluates the rule against that scope only. When
// scope is empty, it loops over every scope — this is the path used by the
// parity harness; Process and ProcessWithStreaming always pass a concrete
// scope.
//
// controlID is threaded to enumerateData and runOPAOnSingleRule for CEL
// policy support (VAP binding lookups).
//
// NOTE: processRule no longer mutates the state of the current OPAProcessor instance,
// and returns a map instead, to be merged by the caller.
func (opap *OPAProcessor) processRule(ctx context.Context, rule *reporthandling.PolicyRule, fixedControlInputs map[string][]string, scope evaluationScope, control *reporthandling.Control) (map[string]*resourcesresults.ResourceAssociatedRule, error) {
	if scope.name != "" {
		return opap.processRuleOnScope(ctx, rule, fixedControlInputs, scope, control)
	}

	// No explicit scope — loop over all scopes (parity harness path).
	merged := make(map[string]*resourcesresults.ResourceAssociatedRule)
	var evalErrs []error
	for _, s := range opap.evaluationScopes() {
		s.cacheWrite = scope.cacheWrite
		scoped, err := opap.processRuleOnScope(ctx, rule, fixedControlInputs, s, control)
		if err != nil {
			evalErrs = append(evalErrs, err)
		}
		for resourceID, ruleResult := range scoped {
			merged[resourceID] = mergeAssociatedRule(merged[resourceID], ruleResult)
		}
	}
	return merged, errors.Join(evalErrs...)
}

// processRuleOnScope evaluates a single policy rule against a single scope,
// with some extra fixed control inputs.
//
// With the incremental cache, the verdicts of unchanged objects are replayed
// and only the other objects are evaluated. When a finding names an object
// that was not evaluated (see precheckCacheAttribution), the control's
// results for this scope are kept out of the cache, and if replayed verdicts
// were mixed in, the rule alone is evaluated again without the cache. A
// violation is only reported for an evaluation that returned no error, and
// such an evaluation writes nothing to InfoMap, so the second evaluation
// leaves no state of the first one behind. If the second evaluation fails,
// its error outcome is returned: the first results are never. Otherwise the
// evaluation is recorded for the per-object verification that decides what is
// stored (see storeVerifiedCandidate).
func (opap *OPAProcessor) processRuleOnScope(ctx context.Context, rule *reporthandling.PolicyRule, fixedControlInputs map[string][]string, scope evaluationScope, control *reporthandling.Control) (map[string]*resourcesresults.ResourceAssociatedRule, error) {
	useCache := opap.incrementalCache != nil && ruleCacheEligible(control, rule)
	results, attribution, err := opap.evaluateRuleOnScope(ctx, rule, fixedControlInputs, scope, control, useCache)
	if err != nil || !attribution.unsafe {
		return results, err
	}

	scope.cacheWrite.markUnsafe()
	logCacheAttributionViolation(ctx, control.ControlID, rule, attribution)
	if attribution.cacheHits == 0 {
		// Every matched object was evaluated, so the results are exact; only
		// storing them per object is unsafe.
		return results, nil
	}
	results, _, err = opap.evaluateRuleOnScope(ctx, rule, fixedControlInputs, scope, control, false)
	return results, err
}

// evaluateRuleOnScope evaluates a rule against a scope, replaying cached
// verdicts for unchanged objects when useCache is set and then checking that
// the evaluated results can be stored per object.
func (opap *OPAProcessor) evaluateRuleOnScope(ctx context.Context, rule *reporthandling.PolicyRule, fixedControlInputs map[string][]string, scope evaluationScope, control *reporthandling.Control, useCache bool) (map[string]*resourcesresults.ResourceAssociatedRule, ruleAttribution, error) {
	resources := make(map[string]*resourcesresults.ResourceAssociatedRule)
	controlID := control.ControlID
	var attribution ruleAttribution

	ruleRegoDependenciesData := opap.makeRegoDeps(rule.ControlConfigInputs, fixedControlInputs)

	resourceToScan := scope.matchedObjects(rule, opap.scansManifests())
	if useCache {
		collects, err := opap.collectsRules(ctx, rule, resourceToScan)
		if err != nil {
			opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, resourceToScan, err)
			return resources, attribution, fmt.Errorf("aggregator failed for namespace %q: %w", scope.name, err)
		}
		if collects {
			// The cache knows an object by its own content only.
			useCache = false
			scope.cacheWrite.markUnsafe()
		}
	}

	var cacheHitIDs map[string]struct{}
	if useCache {
		var toEvaluate []workloadinterface.IMetadata
		cacheHitIDs = make(map[string]struct{})
		for _, r := range resourceToScan {
			if opap.skipObject(r) {
				continue
			}
			hash := scancache.ResourceHash(r.GetObject())
			// Recorded for every object, hit or not, before the return below
			// when everything is a hit: a stored verdict is bound to it.
			scope.cacheWrite.observeLookup(r.GetID(), hash)
			if cached, ok := opap.incrementalCache.Get(controlID, r.GetID(), hash); ok {
				for _, cr := range cached.ResourceAssociatedRules {
					if cr.Name == rule.Name {
						rr := cr
						// A restored verdict predates the current scan's
						// coverage state: recompute the incomplete-coverage
						// marker instead of replaying it. A pass stored while
						// a dependency was partially missing must not survive
						// collection recovery as IncompleteCoverage, and a
						// pass stored while complete must gain the marker when
						// the current scan has gaps. Failures and skips are
						// left exactly as stored.
						if rr.Status == apis.StatusPassed {
							if opap.hasUnreachableDependency(controlID) {
								rr.SubStatus = apis.SubStatusIncompleteCoverage
							} else if rr.SubStatus == apis.SubStatusIncompleteCoverage {
								rr.SubStatus = ""
							}
						}
						resources[r.GetID()] = &rr
					}
				}
				cacheHitIDs[r.GetID()] = struct{}{}
				continue
			}
			toEvaluate = append(toEvaluate, r)
		}
		resourceToScan = toEvaluate
		attribution.cacheHits = len(cacheHitIDs)
		if len(resourceToScan) == 0 {
			return resources, attribution, nil
		}
	}
	aggregations := scope.aggregations
	if useCache {
		// Cache hits were removed from the input, so it is not the whole selection.
		aggregations = nil
	}
	inputResources, err := aggregations.get(ctx, rule, func() ([]workloadinterface.IMetadata, error) {
		// NOTE: this uses the initial snapshot of AllResources
		return aggregateRuleInput(ctx, rule, resourceToScan, opap.scansManifests())
	})
	if err != nil {
		opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, resourceToScan, err)
		return resources, attribution, fmt.Errorf("aggregator failed for namespace %q: %w", scope.name, err)
	}

	if len(inputResources) == 0 {
		return resources, attribution, nil // no resources found for testing
	}

	bufPtr := astEvalBufferPool.Get().(*[]map[string]any)
	inputRawResources := (*bufPtr)[:0]
	for _, ir := range inputResources {
		inputRawResources = append(inputRawResources, ir.GetObject())
	}
	defer func() {
		for i := range inputRawResources {
			inputRawResources[i] = nil
		}
		*bufPtr = inputRawResources
		astEvalBufferPool.Put(bufPtr)
	}()

	// The enumerator and the rule evaluate the same objects.
	evaluatedObjects, resolvedRoles, err := evaluationInput(ctx, rule, inputRawResources, opap.scansManifests())
	if err != nil {
		opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, inputResources, err)
		return resources, attribution, fmt.Errorf("aggregator failed for namespace %q: %w", scope.name, err)
	}

	// the failed resources are a subgroup of the enumeratedData, so we store the enumeratedData like it was the input data
	enumeratedData, err := opap.enumerateData(ctx, rule, evaluatedObjects, controlID)
	if err != nil {
		opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, inputResources, err)
		return resources, attribution, fmt.Errorf("enumerator failed for namespace %q: %w", scope.name, err)
	}

	var candidates manifestCandidates
	if opap.scansManifests() && opap.SingleResourceScan == nil && rule.RuleLanguage != reporthandling.CELLanguage {
		candidates.inputs = inputResources
		candidates.rule = rule
	}
	if len(opap.ResourceSource) > 0 && opap.SingleResourceScan == nil {
		candidates.generated = generatedManifestCandidates(inputResources, opap.ResourceSource)
	}
	inputResources = withManifests(opap.policyResources(enumeratedData), opap.policyResources(resolvedRoles))

	// An enumerator may project away sourcePath just like the rule itself.
	// Restore identity before building the scope or writing back to the catalog.
	var ambiguousSelections []workloadinterface.IMetadata
	if (len(candidates.generated) > 0 || len(candidates.inputs) > 0) && ruleEnumeratorData(rule) != "" {
		resolved := inputResources[:0]
		for _, selected := range inputResources {
			if group := candidates.forResult(selected); len(group) > 0 {
				matches := matchingManifests(selected, group)
				if len(matches) != 1 {
					if len(matches) == 0 {
						matches = group
					}
					ambiguousSelections = append(ambiguousSelections, matches...)
					continue
				}
				selected = matches[0]
			}
			resolved = append(resolved, selected)
		}
		inputResources = resolved
	}

	// enumeratedIDs scopes which failed resources get reported, without
	// scoping what the rule evaluates against below (that stays
	// evaluatedObjects, the full aggregated input, so a rule that joins
	// across kinds still sees every kind it matched).
	enumeratedIDs := enumeratedScope(rule, inputResources)
	// An ambiguous selection cannot undo a definite one, regardless of
	// enumerator order. Ambiguous rule failures are handled separately below.
	for _, candidate := range ambiguousSelections {
		if _, selected := enumeratedIDs[candidate.GetID()]; !selected {
			opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, []workloadinterface.IMetadata{candidate}, errors.New("ambiguous manifest in enumerator result"))
		}
	}

	var addedResources []workloadinterface.IMetadata
	for _, inputResource := range inputResources {
		if opap.skipObject(inputResource) {
			continue
		}
		addedResources = append(addedResources, inputResource)
	}

	if len(addedResources) > 0 {
		for _, inputResource := range addedResources {
			// AllResources is also the partitioning input (evaluationScopes →
			// PartitionResources), so this aggregator write-back grows the catalog
			// mid-scan (synchronized via the catalog's RWMutex). Bucketing must keep
			// using the frozen initialResourceCount, not the live length, or later
			// rules could see per-namespace scopes.
			opap.SetResource(inputResource)
		}
	}

	ruleResponses, celOut, err := opap.runOPAOnSingleRule(ctx, rule, evaluatedObjects, ruleData, ruleRegoDependenciesData, controlID)
	if err != nil {
		opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, inputResources, err)
		return resources, attribution, fmt.Errorf("%s eval failed for namespace %q: %w", ruleEvalLanguage(rule), scope.name, err)
	}

	if celOut.missingNamespace {
		opap.mu.Lock()
		if opap.missingNamespaceControls == nil {
			opap.missingNamespaceControls = make(map[string]struct{})
		}
		opap.missingNamespaceControls[controlID] = struct{}{}
		opap.mu.Unlock()
	}

	// Record CEL resources with unknown verdicts as skipped before pass-inference.
	opap.seedCELSkips(resources, rule, ruleRegoDependenciesData, celOut.skipped)

	// incompleteCoverage is computed once per rule-scope call (not per
	// resource, it's the same answer for all of them) so a Passed verdict
	// below can be tagged with apis.SubStatusIncompleteCoverage when at least one
	// of this control's dependency GVRs failed to collect in this scope.
	incompleteCoverage := opap.hasUnreachableDependency(controlID)

	// Build the set of failed IDs so we can correctly mark the remainder as passed.
	// Resources are only written to the result map after a successful OPA evaluation,
	// preventing stale StatusPassed entries when evaluation fails.
	// Failed entries are pre-seeded with rule metadata so the loop below can
	// find them and attach paths/status without losing Name/ControlConfigurations.
	failedIDs := make(map[string]struct{})
	failures := make([][]workloadinterface.IMetadata, len(ruleResponses))
	for i, ruleResponse := range ruleResponses {
		// Resolve a projected object's identity against all evaluated inputs
		// before filtering by the IDs selected by the enumerator.
		attributed := opap.attributedFailedResources(ruleResponse, nil)
		failures[i] = attributed[:0]
		for _, failedResource := range attributed {
			if group := candidates.forResult(failedResource); len(group) > 0 {
				matches := matchingManifests(failedResource, group)
				if len(matches) != 1 {
					// A partial result can lose the source path. Never infer a pass
					// for any candidate whose verdict is still unknown.
					if len(matches) == 0 {
						matches = group
					}
					for _, candidate := range matches {
						if inEnumeratedScope(enumeratedIDs, candidate, candidate.GetID()) {
							opap.markResourcesSkipped(resources, rule, ruleRegoDependenciesData, []workloadinterface.IMetadata{candidate}, errors.New("ambiguous manifest in policy result"))
						}
					}
					continue
				}
				failedResource = matches[0]
			}
			id := failedResource.GetID()
			if !inEnumeratedScope(enumeratedIDs, failedResource, id) {
				continue
			}
			failures[i] = append(failures[i], failedResource)
			failedIDs[id] = struct{}{}
			if _, exists := resources[id]; exists {
				continue
			}
			resources[id] = &resourcesresults.ResourceAssociatedRule{
				Name:                  rule.Name,
				ControlConfigurations: ruleRegoDependenciesData.PostureControlInputs,
			}
		}
	}
	for _, inputResource := range inputResources {
		if opap.skipObject(inputResource) {
			continue
		}
		id := inputResource.GetID()
		if _, failed := failedIDs[id]; failed {
			continue
		}
		if _, excluded := celOut.excluded[id]; excluded {
			continue // outside the CEL policy's scope: not evaluated, so not a pass
		}
		if existing, ok := resources[id]; ok && (existing.Status == apis.StatusFailed || existing.Status == apis.StatusSkipped) {
			continue
		}
		passResult := &resourcesresults.ResourceAssociatedRule{
			Name:                  rule.Name,
			ControlConfigurations: ruleRegoDependenciesData.PostureControlInputs,
			Status:                apis.StatusPassed,
		}
		if incompleteCoverage {
			passResult.SubStatus = apis.SubStatusIncompleteCoverage
		}
		resources[id] = passResult
	}

	// ruleResponse to ruleResult
	for i, ruleResponse := range ruleResponses {
		for _, failedResource := range failures[i] {
			var ruleResult *resourcesresults.ResourceAssociatedRule
			if r, found := resources[failedResource.GetID()]; found {
				ruleResult = r
			} else {
				ruleResult = &resourcesresults.ResourceAssociatedRule{
					Paths: make([]armotypes.PosturePaths, 0, len(ruleResponse.FailedPaths)+len(ruleResponse.FixPaths)+1),
				}
			}

			ruleResult.SetStatus(apis.StatusFailed, nil)
			ruleResult.Paths = appendPaths(ruleResult.Paths, ruleResponse.AssistedRemediation, failedResource.GetID())
			// if ruleResponse has relatedObjects, add it to ruleResult
			if len(ruleResponse.RelatedObjects) > 0 {
				relatedResourcesSet := mapset.NewSet[string](ruleResult.RelatedResourcesIDs...)
				for _, relatedObject := range ruleResponse.RelatedObjects {
					wl := objectsenvelopes.NewObject(relatedObject.Object)
					if wl != nil {
						id := opap.resolveSelectedManifest(wl).GetID()
						if !relatedResourcesSet.Contains(id) {
							ruleResult.RelatedResourcesIDs = append(ruleResult.RelatedResourcesIDs, id)
						}
						relatedResourcesSet.Add(id)
						ruleResult.Paths = appendPaths(ruleResult.Paths, relatedObject.AssistedRemediation, id)
					}
				}
			}

			resources[failedResource.GetID()] = ruleResult
		}
	}

	if useCache {
		// inputRawResources is what Rego evaluated: the matched objects without
		// the cache hits, before the enumerator. The per-object verification
		// of these results runs later, outside the control's timed window.
		evaluated, ok, reason := opap.precheckCacheAttribution(inputRawResources, ruleResponses)
		if ok {
			scope.cacheWrite.addRecord(newRuleEvaluationRecord(rule, ruleRegoDependenciesData, evaluated, cacheHitIDs, resources))
		} else {
			attribution.unsafe = true
			attribution.reason = reason
		}
	}
	return resources, attribution, nil
}

// hasUnreachableDependency reports whether controlID depends (per
// ResourceToControlsMap, built from the control's declared rule.Match/
// DynamicMatch resources) on at least one GVR that failed to collect this
// scan — totally (InfoMap pull failure) or partially (a PartialGVRFailures
// entry, e.g. host-sensor envelopes that converted for some nodes but not
// all). opap.InfoMap is mixed-purpose (whole-GVR pull failures keyed by GVR
// string, plus per-resource eval skips keyed by resource ID); checking that
// the key is also present in ResourceToControlsMap, the same guard
// cautils.BuildScanCoverage uses, is what keeps this from matching a
// per-resource skip as if it were a GVR pull failure. Partial entries carry
// their own GVR strings, so the same guard applies to them directly.
//
// This runs once per rule-scope evaluation (not once per resource), so its
// O(len(ResourceToControlsMap)) cost is paid a small, bounded number of times
// per scan rather than once per resource. It runs on processScope's worker
// goroutines concurrently with markResourcesSkipped/seedCELSkips, which write
// InfoMap under mu, so the read must hold mu as well. PartialGVRFailures is
// only appended during resource collection (before evaluation starts), so
// reading it under the same lock is consistent.
func (opap *OPAProcessor) hasUnreachableDependency(controlID string) bool {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	for gvr, controlIDs := range opap.ResourceToControlsMap {
		if !slices.Contains(controlIDs, controlID) {
			continue
		}
		if info, ok := opap.InfoMap[gvr]; ok && info.InnerStatus == apis.StatusSkipped {
			return true
		}
		for _, partial := range opap.PartialGVRFailures {
			if partial.GVR == gvr {
				return true
			}
		}
	}
	return false
}

// markResourcesSkipped seeds the result map with StatusSkipped entries for every
// in-scope input resource and records the OPA error in opap.InfoMap. Without
// this, an evaluation failure would leave the resources absent from the rule's
// output: a sibling rule that passed could then drive the parent control to
// StatusPassed, masking the fact that this rule never completed.
func (opap *OPAProcessor) markResourcesSkipped(out map[string]*resourcesresults.ResourceAssociatedRule, rule *reporthandling.PolicyRule, deps resources.RegoDependenciesData, inputResources []workloadinterface.IMetadata, evalErr error) {
	statusInfo := apis.StatusInfo{
		InnerInfo:   evalErr.Error(),
		InnerStatus: apis.StatusSkipped,
		SubStatus:   apis.SubStatusUnknown,
	}
	for _, inputResource := range inputResources {
		if opap.skipObject(inputResource) {
			continue
		}
		id := inputResource.GetID()
		if existing, ok := out[id]; ok && existing.Status == apis.StatusFailed {
			continue // don't downgrade a definitive failure to skipped
		}
		out[id] = &resourcesresults.ResourceAssociatedRule{
			Name:                  rule.Name,
			ControlConfigurations: deps.PostureControlInputs,
			Status:                apis.StatusSkipped,
			SubStatus:             apis.SubStatusUnknown,
		}
		if opap.InfoMap != nil {
			opap.mu.Lock()
			opap.InfoMap[id] = statusInfo
			opap.mu.Unlock()
		}
	}
}

func (opap *OPAProcessor) setControlStatus(controlID string, status *apis.StatusInfo) {
	if opap.AllPolicies != nil {
		if _, inPolicies := opap.AllPolicies.Controls[controlID]; !inPolicies {
			return
		}
	}
	if opap.Report.SummaryDetails.Controls == nil {
		opap.Report.SummaryDetails.Controls = make(reportsummary.ControlSummaries)
	}
	ctrl, ok := opap.Report.SummaryDetails.Controls[controlID]
	if !ok {
		if opap.AllPolicies == nil {
			return
		}
		policyCtrl, inPolicies := opap.AllPolicies.Controls[controlID]
		if !inPolicies {
			return
		}
		ctrl = reportsummary.ControlSummary{
			Name:        policyCtrl.Name,
			ControlID:   controlID,
			ScoreFactor: policyCtrl.BaseScore,
			Description: policyCtrl.Description,
			Remediation: policyCtrl.Remediation,
			Category:    policyCtrl.Category,
		}
	}
	ctrl.SetStatus(status)
	opap.Report.SummaryDetails.Controls[controlID] = ctrl

	for i := range opap.Report.SummaryDetails.Frameworks {
		if ctrl, ok := opap.Report.SummaryDetails.Frameworks[i].Controls[controlID]; ok {
			ctrl.SetStatus(status)
			opap.Report.SummaryDetails.Frameworks[i].Controls[controlID] = ctrl
		}
	}
}

func (opap *OPAProcessor) markNotEvaluatedControlsSkipped() {
	if len(opap.ScanCoverage.NotEvaluatedControls) == 0 {
		return
	}
	for _, notEvaluated := range opap.ScanCoverage.NotEvaluatedControls {
		status := &apis.StatusInfo{
			InnerStatus: apis.StatusSkipped,
			SubStatus:   apis.SubStatusNotEvaluated,
			InnerInfo:   notEvaluated.ReasonString(),
		}
		opap.setControlStatus(notEvaluated.ControlID, status)
	}
}

// markTimedOutControlsSkipped is retained for callers and focused tests that
// operate before ScanCoverage is rebuilt. Normal processing uses
// markNotEvaluatedControlsSkipped so collection failures and timeouts share the
// same final-summary behavior.
func (opap *OPAProcessor) markTimedOutControlsSkipped() {
	if len(opap.TimedOutControls) == 0 {
		return
	}
	for controlID, reason := range opap.TimedOutControls {
		status := &apis.StatusInfo{
			InnerStatus: apis.StatusSkipped,
			SubStatus:   apis.SubStatusNotEvaluated,
			InnerInfo:   reason,
		}
		opap.setControlStatus(controlID, status)
	}
}

func (opap *OPAProcessor) reweightComplianceScores() {
	notEvaluated := opap.notEvaluatedReasons()
	if len(notEvaluated) == 0 {
		return
	}
	opap.ZeroScoredControls = make(map[string]struct{}, len(notEvaluated))
	for ctrlID := range notEvaluated {
		opap.ZeroScoredControls[ctrlID] = struct{}{}
	}
	// Controls that were not evaluated count as 0, and so does any control
	// without a positive score.
	scored := func(controls reportsummary.ControlSummaries) func(string) float32 {
		return func(ctrlID string) float32 {
			if _, ok := notEvaluated[ctrlID]; ok {
				return 0
			}
			if ctrl := controls.GetControl(reportsummary.EControlCriteriaID, ctrlID); ctrl != nil {
				if score := ctrl.GetComplianceScore(); score > 0 {
					return score
				}
			}
			return 0
		}
	}
	controlIDs := func(controls reportsummary.ControlSummaries) []string {
		ids := make([]string, 0, len(controls))
		for ctrlID := range controls {
			ids = append(ids, ctrlID)
		}
		return ids
	}
	opap.Report.SummaryDetails.ComplianceScore = cautils.MeanScore(
		controlIDs(opap.Report.SummaryDetails.Controls), scored(opap.Report.SummaryDetails.Controls))
	for i := range opap.Report.SummaryDetails.Frameworks {
		controls := opap.Report.SummaryDetails.Frameworks[i].Controls
		opap.Report.SummaryDetails.Frameworks[i].ComplianceScore = cautils.MeanScore(controlIDs(controls), scored(controls))
	}
}

// markControlTimedOut records in opap.TimedOutControls that a control's
// evaluation was aborted after exceeding ControlTimeout, so it surfaces as a
// not-evaluated control instead of silently stalling the scan.
func (opap *OPAProcessor) markControlTimedOut(control *reporthandling.Control, timeout time.Duration) {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	if opap.TimedOutControls == nil {
		opap.TimedOutControls = make(map[string]string)
	}
	opap.TimedOutControls[control.ControlID] = fmt.Sprintf("control evaluation timed out after %s", timeout)
}

// markControlErrored records in opap.ErroredControls that a control's
// evaluation returned an error, so it is reported as not evaluated with that
// error as the reason instead of failing the whole scan. The first error
// recorded for a control is kept, and a control that already timed out keeps
// its timeout reason.
func (opap *OPAProcessor) markControlErrored(control *reporthandling.Control, err error) {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	if _, timedOut := opap.TimedOutControls[control.ControlID]; timedOut {
		return
	}
	if opap.ErroredControls == nil {
		opap.ErroredControls = make(map[string]string)
	}
	if _, ok := opap.ErroredControls[control.ControlID]; ok {
		return
	}
	opap.ErroredControls[control.ControlID] = fmt.Sprintf("control evaluation failed: %s", err)
}

// markFailedEvaluationsInCoverage flags the not-evaluated controls that have an
// evaluation error, so the severity gate can tell them from controls that were
// skipped on purpose.
func (opap *OPAProcessor) markFailedEvaluationsInCoverage() {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	for i := range opap.ScanCoverage.NotEvaluatedControls {
		control := &opap.ScanCoverage.NotEvaluatedControls[i]
		_, control.EvaluationFailed = opap.ErroredControls[control.ControlID]
	}
}

// controlNotEvaluated reports whether a control already timed out or errored
// in an earlier scope, so later scopes do not evaluate it again.
func (opap *OPAProcessor) controlNotEvaluated(controlID string) bool {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	_, timedOut := opap.TimedOutControls[controlID]
	_, errored := opap.ErroredControls[controlID]
	return timedOut || errored
}

// notEvaluatedReasons merges the timed-out and errored controls, keyed by
// control ID. A control in both keeps its timeout reason.
func (opap *OPAProcessor) notEvaluatedReasons() map[string]string {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	merged := make(map[string]string, len(opap.TimedOutControls)+len(opap.ErroredControls))
	for id, reason := range opap.ErroredControls {
		merged[id] = reason
	}
	for id, reason := range opap.TimedOutControls {
		merged[id] = reason
	}
	return merged
}

func (opap *OPAProcessor) missingNamespaceControlIDs() []string {
	opap.mu.Lock()
	defer opap.mu.Unlock()
	return slices.Sorted(maps.Keys(opap.missingNamespaceControls))
}

// enumeratedScope returns the IDs a rule may report a failure for, or nil when
// reporting is not restricted. resources is what the enumerator returned. The
// scope only applies to rules that actually declare a ResourceEnumerator: for
// every other rule, enumerateData returns its input unchanged, which is not a
// selection to scope reporting by, and a rule that reports through its own
// synthesized ExternalObjects (e.g. audit-policy-content) has an identity that
// was never going to appear in that unchanged set anyway.
//
// When a rule does declare one, the scope is built only from its real,
// stable-ID objects (K8sApiObjects), never from a RegoResponseVectorObject: a
// vector's GetID is a composite of its own fields, not the underlying
// resource's ID, so it can never match the ID a k8sApiObjects-reporting rule
// fails with, and an enumerator that reports purely through ExternalObjects
// (e.g. C-0042, C-0053) is meant to leave reporting unrestricted, not
// restricted to nothing. An enumerator that matched nothing at all yields an
// empty, non-nil set so nothing gets reported.
func enumeratedScope(rule *reporthandling.PolicyRule, resources []workloadinterface.IMetadata) map[string]struct{} {
	if ruleEnumeratorData(rule) == "" {
		return nil
	}
	if len(resources) == 0 {
		return map[string]struct{}{}
	}
	var ids map[string]struct{}
	for _, r := range resources {
		if objectsenvelopes.GetObjectType(r.GetObject()) == objectsenvelopes.TypeRegoResponseVectorObject {
			continue
		}
		if ids == nil {
			ids = make(map[string]struct{}, len(resources))
		}
		ids[r.GetID()] = struct{}{}
	}
	return ids
}

type manifestCandidates struct {
	rule      *reporthandling.PolicyRule
	inputs    []workloadinterface.IMetadata
	generated map[string][]workloadinterface.IMetadata
	named     map[string][]workloadinterface.IMetadata
	byName    map[[3]string][]workloadinterface.IMetadata
}

// A metadata-only Rego response has the Kubernetes ID without the file path.
// Index the evaluated inputs only when such a response occurs, before any
// enumerator filtering. A path-bearing or synthetic response keeps its own ID.
func (c *manifestCandidates) forResult(result workloadinterface.IMetadata) []workloadinterface.IMetadata {
	if len(c.generated) > 0 {
		if group := c.generated[result.GetID()]; len(group) > 1 {
			return group
		}
	}
	if len(c.inputs) == 0 {
		return nil
	}
	switch result.(type) {
	case *workloadinterface.Workload, *workloadinterface.BaseObject:
	default:
		return nil
	}
	obj := result.GetObject()
	if len(obj) != 3 || obj["apiVersion"] == nil || obj["kind"] == nil || result.GetName() == "" {
		return nil
	}
	if c.named == nil {
		c.named = make(map[string][]workloadinterface.IMetadata)
		for _, input := range c.inputs {
			if local, ok := input.(*localworkload.LocalWorkload); ok {
				id := local.BaseObject.GetID()
				c.named[id] = append(c.named[id], local)
			}
		}
		// A nil group reserves an exact pathless ID over any inferred match.
		for _, input := range c.inputs {
			if _, local := input.(*localworkload.LocalWorkload); !local {
				c.named[input.GetID()] = nil
			}
		}
	}
	group, exact := c.named[result.GetID()]
	metadata, _ := obj["metadata"].(map[string]any)
	if _, present := metadata["namespace"]; present || (exact && group == nil) {
		return group
	}

	// An omitted namespace leaves every namespace eligible for projected-field matching.
	key := func(r workloadinterface.IMetadata) [3]string {
		return [3]string{r.GetApiVersion(), r.GetKind(), r.GetName()}
	}
	if c.byName == nil {
		c.byName = make(map[[3]string][]workloadinterface.IMetadata)
		templates := cautils.ChecksPodTemplates(c.rule)
		for _, input := range c.inputs {
			if local, ok := input.(*localworkload.LocalWorkload); ok {
				k := key(local)
				c.byName[k] = append(c.byName[k], local)
				// Without a namespace, restoreObject may not recover the original
				// kind. Also index the identity the rule saw in asDeployments.
				if templates && cautils.HasPodTemplate(local.GetObject()) && !cautils.RuleNamesObject(c.rule, local.GetObject()) {
					alias := [3]string{"apps/v1", "Deployment", local.GetName()}
					c.byName[alias] = append(c.byName[alias], local)
				}
			}
		}
	}
	return c.byName[key(result)]
}

// A bulk manifest scan keeps the last generated object's bare ID and
// disambiguates earlier ones with source paths. Index both forms together.
func generatedManifestCandidates(inputs []workloadinterface.IMetadata, sources map[string]reporthandling.Source) map[string][]workloadinterface.IMetadata {
	var groups map[string][]workloadinterface.IMetadata
	for _, input := range inputs {
		if input.GetName() != "" {
			continue
		}
		metadata, _ := input.GetObject()["metadata"].(map[string]any)
		if prefix, _ := metadata["generateName"].(string); prefix == "" {
			continue
		}
		id := input.GetID()
		if local, ok := input.(*localworkload.LocalWorkload); ok {
			id = local.BaseObject.GetID()
			if _, hasBareID := sources[id]; !hasBareID {
				continue
			}
		}
		if groups == nil {
			groups = make(map[string][]workloadinterface.IMetadata)
		}
		groups[id] = append(groups[id], input)
	}
	return groups
}

// Compare only fields the policy returned. An omitted spec cannot distinguish
// two Jobs that have the same metadata.
func matchingManifests(result workloadinterface.IMetadata, group []workloadinterface.IMetadata) []workloadinterface.IMetadata {
	var matches []workloadinterface.IMetadata
	deployment := result.GetApiVersion() == "apps/v1" && result.GetKind() == "Deployment" && result.GetName() != ""
	for _, candidate := range group {
		actual := candidate.GetObject()
		if deployment && cautils.HasPodTemplate(actual) {
			// Compare the alias as evaluated, but return the original file.
			actual = maps.Clone(actual)
			actual["apiVersion"], actual["kind"] = "apps/v1", "Deployment"
		}
		if matchesProjectedFields(result.GetObject(), actual) {
			matches = append(matches, candidate)
		}
	}
	return matches
}

// Policies can project nested maps such as metadata without returning labels.
// Keep absent keys distinct from explicit nulls and compare arrays as a whole.
func matchesProjectedFields(projected, actual map[string]any) bool {
	for key, value := range projected {
		field, present := actual[key]
		if !present {
			return false
		}
		if nested, ok := value.(map[string]any); ok {
			obj, ok := field.(map[string]any)
			if !ok || !matchesProjectedFields(nested, obj) {
				return false
			}
		} else if !reflect.DeepEqual(value, field) {
			// Rego returns JSON numbers as float64, including inside arrays.
			// Compare their JSON forms without rounding YAML integers to float64.
			left, err := json.Marshal(value)
			if err != nil {
				return false
			}
			right, err := json.Marshal(field)
			if err != nil || !bytes.Equal(left, right) {
				return false
			}
		}
	}
	return true
}

// policyResources restores the selected workload's manifest identity when
// policy output uses the Kubernetes object without the loader's source path.
func (opap *OPAProcessor) policyResources(objects []map[string]any) []workloadinterface.IMetadata {
	resources := objectsenvelopes.ListMapToMeta(objects)
	if opap.OPASessionObj != nil && opap.SingleResourceScan != nil && len(opap.ResourceSource) > 0 {
		for i, resource := range resources {
			resources[i] = opap.resolveSelectedManifest(resource)
		}
	}
	return resources
}

func (opap *OPAProcessor) resolveSelectedManifest(resource workloadinterface.IMetadata) workloadinterface.IMetadata {
	if opap.OPASessionObj == nil || len(opap.ResourceSource) == 0 {
		return resource
	}
	// Synthetic policy results can have an ID that looks like a workload's.
	switch resource.(type) {
	case *workloadinterface.Workload, *workloadinterface.BaseObject:
	default:
		return resource
	}
	selected := opap.SingleResourceScan
	if selected == nil || resource.GetID() != selected.GetID() {
		return resource
	}
	object := selected.GetObject()
	if path, ok := object[localworkload.PathKey].(string); !ok || path == "" {
		return resource
	}
	// The policy may return only metadata, so keep the loaded manifest's body.
	local := localworkload.NewLocalWorkload(object)
	if _, found := opap.ResourceSource[local.GetID()]; found {
		return local
	}
	return resource
}

// appendPaths appends the deletePaths, reviewPaths, fixPaths and fixCommand to the
// paths slice with the resourceID. Unquoted digit brackets that overflow int are
// quoted as map keys at ingestion: rules that emit map keys as "data[%v]" still
// produce paths that ParsePath accepts, while ParsePath itself stays strict.
func appendPaths(paths []armotypes.PosturePaths, assistedRemediation reporthandling.AssistedRemediation, resourceID string) []armotypes.PosturePaths {

	for _, deletePath := range assistedRemediation.DeletePaths {
		paths = append(paths, armotypes.PosturePaths{ResourceID: resourceID, DeletePath: pathparse.QuoteOverflowingDigits(deletePath)})
	}
	for _, reviewPath := range assistedRemediation.ReviewPaths {
		paths = append(paths, armotypes.PosturePaths{ResourceID: resourceID, ReviewPath: pathparse.QuoteOverflowingDigits(reviewPath)})
	}
	for _, fixPath := range assistedRemediation.FixPaths {
		fixPath.Path = pathparse.QuoteOverflowingDigits(fixPath.Path)
		paths = append(paths, armotypes.PosturePaths{ResourceID: resourceID, FixPath: fixPath})
	}
	if assistedRemediation.FixCommand != "" {
		paths = append(paths, armotypes.PosturePaths{ResourceID: resourceID, FixCommand: assistedRemediation.FixCommand})
	}
	return paths
}

func (opap *OPAProcessor) runOPAOnSingleRule(ctx context.Context, rule *reporthandling.PolicyRule, k8sObjects []map[string]any, getRuleData func(*reporthandling.PolicyRule) string, ruleRegoDependenciesData resources.RegoDependenciesData, controlID string) ([]reporthandling.RuleResponse, celOutcome, error) {
	switch rule.RuleLanguage {
	case reporthandling.RegoLanguage, reporthandling.RegoLanguage2:
		input, restore := asDeployments(rule, k8sObjects)
		responses, err := opap.runRegoOnK8s(ctx, rule, input, getRuleData, ruleRegoDependenciesData, controlID)
		restore(responses)
		return responses, celOutcome{}, err
	case reporthandling.CELLanguage:
		return opap.runCELOnK8s(ctx, rule, k8sObjects, getRuleData, controlID)
	default:
		return nil, celOutcome{}, fmt.Errorf("rule: '%s', language '%v' not supported", rule.Name, rule.RuleLanguage)
	}
}

// ruleEvalLanguage names the engine that evaluated rule, for error messages.
func ruleEvalLanguage(rule *reporthandling.PolicyRule) string {
	if rule.RuleLanguage == reporthandling.CELLanguage {
		return "cel"
	}
	return "rego"
}

// celOutcome carries the per-resource results of a CEL rule that are not
// violations: resources whose verdict is unknown (skipped) and resources the
// policy does not cover (excluded). processRule applies these so neither kind is
// misreported as passed. The Rego path returns a zero celOutcome.
type celOutcome struct {
	// skipped holds resources with an unknown verdict (a validation errored on
	// them): they must land as StatusSkipped, not passed.
	skipped []skippedCELResource
	// excluded holds the IDs of resources outside the policy's matchConstraints:
	// admission would never match them, so they must not appear in the rule's
	// results at all.
	excluded map[string]struct{}
	// missingNamespace tracks incomplete validation even if a different
	// validation established a failure and the resource is not skipped.
	missingNamespace bool
}

type skippedCELResource struct {
	obj map[string]any
	err error
}

// ruleTextIsRego reports whether rule text is Rego rather than a policy
// document: its first statement is a package clause. A control downloaded from
// regolibrary and marked ruleLanguage CEL still carries its Rego in the rule
// text, so that text selects the bundled policy for the control, as an empty
// rule does, instead of being parsed as an inline ValidatingAdmissionPolicy.
func ruleTextIsRego(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		return len(fields) > 1 && fields[0] == "package"
	}
	return false
}

// runCELOnK8s evaluates a CEL-based PolicyRule against k8s objects by loading
// the control's ValidatingAdmissionPolicy from the embedded bundle and running
// its validations. controlID is threaded down from processControl (not read off
// the rule) and selects which policy to load.
//
// getRuleData is part of the shared dispatch signature but unused here: CEL
// expressions come from the loaded VAP, not from the rule's Rego text.
//
// Verdicts map to the Rego path's shape (processRule infers the passing
// resources as the input minus everything else), but per resource rather than
// per batch, so one odd object cannot bury the rest:
//   - a violation produces a RuleResponse (a failure);
//   - an object outside the policy's matchConstraints is excluded, matching
//     admission where it is never matched;
//   - an expression error under failurePolicy Fail produces a failure;
//   - an offline evaluation error with no confirmed violation is skipped,
//     never inferred as a pass;
//   - anything else passes (no entry; processRule infers it).
//
// A control-wide failure (the evaluator or policy will not load, or a live
// binding the offline engine refuses) is returned as a rule-level error. The
// processor then reports the whole control as not evaluated, with the error
// as the reason, and the rest of the scan carries on.
func (opap *OPAProcessor) runCELOnK8s(ctx context.Context, rule *reporthandling.PolicyRule, k8sObjects []map[string]any, _ func(*reporthandling.PolicyRule) string, controlID string) ([]reporthandling.RuleResponse, celOutcome, error) {
	evaluator, err := opap.getCELEvaluator()
	if err != nil {
		return nil, celOutcome{}, fmt.Errorf("rule: '%s', %w", rule.Name, err)
	}

	var vap *cel.VAP
	if rule.Rule != "" && !ruleTextIsRego(rule.Rule) {
		vap, err = cel.ParseVAP([]byte(rule.Rule))
	} else {
		vap, err = cel.LoadVAP(controlID)
	}
	if err != nil {
		return nil, celOutcome{}, fmt.Errorf("rule: '%s', %w", rule.Name, err)
	}

	bindings := opap.celBindingsFor(vap.PolicyName)
	var bindingParamRef *admissionregistrationv1.ParamRef
	var bindingScope *cel.BindingScope
	switch len(bindings) {
	case 0:
		// no live binding: fall back to the bundled ControlConfiguration
	case 1:
		if vap.TakesParams() && celBindingSelectsParams(bindings[0]) {
			return nil, celOutcome{}, fmt.Errorf("rule: '%s', binding for policy %q selects its params with spec.paramRef.selector, which the offline engine does not resolve yet; refusing it to preserve scan/admission parity", rule.Name, vap.PolicyName)
		}
		bindingScope, err = cel.ParseBindingScope(bindings[0].Object)
		if err != nil {
			return nil, celOutcome{}, fmt.Errorf("rule: '%s', binding for policy %q: %w", rule.Name, vap.PolicyName, err)
		}
		bindingParamRef = celParamRefForBinding(bindings[0])
	default:
		// A binding steers a scan only through the params it supplies, so several
		// bindings that supply none give every object the same verdict as no
		// binding does, and there is nothing to refuse. Several that supply
		// params would need each object matched to the right one.
		if vap.TakesParams() && anyBindingSuppliesParams(bindings) {
			return nil, celOutcome{}, fmt.Errorf("rule: '%s', policy %q is matched by %d live bindings; the offline engine does not yet select per-binding paramRefs, so refusing it to preserve scan/admission parity", rule.Name, vap.PolicyName, len(bindings))
		}
	}
	findParam := opap.celParamObjectFinder()
	readsNamespaceObject := evaluator.ReadsNamespaceObjectInValidations(vap)
	var withoutNamespace *cel.VAP

	var responses []reporthandling.RuleResponse
	outcome := celOutcome{excluded: make(map[string]struct{})}
	for _, obj := range k8sObjects {
		if err := ctx.Err(); err != nil {
			return nil, celOutcome{}, err
		}

		// Skip objects the policy's matchConstraints do not cover before doing any
		// work that could fail for an object the policy never applies to.
		if !vap.AppliesTo(obj) {
			resID := celResourceID(obj)
			outcome.excluded[resID] = struct{}{}
			continue
		}

		// The binding's paramRef reaches only the objects its matchResources bind;
		// any other object the policy matches is evaluated against the bundled
		// defaults, as when there is no binding. When the binding supplies no
		// params the choice is the same either way, so its scope is not read.
		paramRef := bindingParamRef
		if paramRef != nil && vap.TakesParams() {
			covered, err := bindingScope.Covers(obj, opap.celNamespaceObjectFor(obj))
			if err != nil {
				outcome.skipped = append(outcome.skipped, skippedCELResource{obj: obj, err: fmt.Errorf("cannot tell whether the binding for policy %q binds this resource: %w", vap.PolicyName, err)})
				continue
			}
			if !covered {
				paramRef = nil
			}
		}

		// Resolve the params for this object: a binding's paramRef may point to a
		// namespaced or cluster-scoped object the scan collected. If the object is
		// missing and the binding says Allow, the policy does not apply; otherwise
		// it denies the object, exactly as admission does.
		params, err := cel.ResolveParamObject(vap, paramRef, celResourceNamespace(obj), findParam)
		if err != nil {
			if errors.Is(err, cel.ErrParamNotFound) {
				resID := celResourceID(obj)
				if paramRef != nil && paramRef.ParameterNotFoundAction != nil && string(*paramRef.ParameterNotFoundAction) == "Allow" {
					outcome.excluded[resID] = struct{}{}
					continue
				}
				// parameterNotFoundAction is Deny (or unset, which defaults to Deny).
				responses = append(responses, celErrorRuleResponse(rule, obj, err))
				continue
			}
			return nil, celOutcome{}, fmt.Errorf("rule: '%s', %w", rule.Name, err)
		}

		// Match conditions decide admission applicability before validations use
		// namespaceObject. Preserve an exclusion even when the Namespace was not collected.
		eval, err := evaluator.EvaluateVAPGate(ctx, vap, obj, params)
		if err != nil {
			return nil, celOutcome{}, fmt.Errorf("rule: '%s', %w", rule.Name, err)
		}
		if !eval.Applicable {
			outcome.excluded[celResourceID(obj)] = struct{}{}
			continue
		}
		var namespaceErr error
		if len(eval.Results) == 0 {
			namespaceObject := opap.celNamespaceObjectFor(obj)
			validationPolicy := vap
			namespaceErr = namespaceObjectError(readsNamespaceObject, obj, namespaceObject)
			if namespaceErr != nil {
				if withoutNamespace == nil {
					withoutNamespace = evaluator.WithoutNamespaceValidations(vap)
				}
				validationPolicy = withoutNamespace
				if meta := objectsenvelopes.NewObject(obj); meta != nil && !opap.skipObject(meta) {
					outcome.missingNamespace = true
				}
			}
			eval, err = evaluator.EvaluateVAPValidations(ctx, validationPolicy, obj, namespaceObject, params)
			if err != nil {
				return nil, celOutcome{}, fmt.Errorf("rule: '%s', %w", rule.Name, err)
			}
		}

		violated := false
		var messages []string
		var hints []cel.PathHint
		var objErrs []error
		var denyErrs []error
		for _, res := range eval.Results {
			if res.Err != nil {
				objErrs = append(objErrs, res.Err)
				// Under failurePolicy Fail, a validation whose expression
				// errored denies the object at admission. Compile errors, budget
				// exhaustion and cancellation stay unknown verdicts: the cluster
				// never produces them, so failurePolicy does not apply.
				if eval.FailOnError && cel.IsExpressionError(res.Err) {
					denyErrs = append(denyErrs, res.Err)
				}
				continue
			}
			if !res.Passed {
				violated = true
				messages = append(messages, res.Message)
				hints = append(hints, res.Paths...)
			}
		}

		// Scan results do not retain RuleResponse.AlertMessage. Surface errors
		// before choosing the verdict, including when a confirmed violation wins
		// over an errored sibling validation or an offline error causes a skip.
		if len(objErrs) > 0 {
			logger.L().Ctx(ctx).Warning("CEL evaluation error",
				helpers.String("control", controlID),
				helpers.String("rule", rule.Name),
				helpers.String("resource", celResourceID(obj)),
				helpers.Error(errors.Join(objErrs...)))
		}

		// Missing offline input is not an admission expression error and
		// cannot become a denial via failurePolicy. A known failure still wins.
		if namespaceErr != nil {
			objErrs = append(objErrs, namespaceErr)
		}

		switch {
		case violated:
			responses = append(responses, celRuleResponse(rule, obj, messages, hints))
		case len(denyErrs) > 0:
			// failurePolicy Fail turned the eval error into a deny, exactly as
			// admission would. Keep the failure status; the warning above exposes
			// the error even though scan results do not carry AlertMessage.
			responses = append(responses, celErrorRuleResponse(rule, obj, errors.Join(denyErrs...)))
		case len(objErrs) > 0:
			outcome.skipped = append(outcome.skipped, skippedCELResource{obj: obj, err: errors.Join(objErrs...)})
		}
	}

	return responses, outcome, nil
}

// namespaceObjectError distinguishes missing Namespace context from the
// legitimate null binding for a cluster-scoped object.
func namespaceObjectError(policyReadsNamespace bool, obj, namespaceObject map[string]any) error {
	if !policyReadsNamespace || namespaceObject != nil {
		return nil
	}
	if ns := celResourceNamespace(obj); ns != "" {
		return fmt.Errorf("namespace %q was not collected; cannot evaluate namespaceObject", ns)
	}
	if cel.IsKnownNamespaced(obj) {
		return errors.New("destination namespace is unknown; cannot evaluate namespaceObject")
	}
	return nil
}

// seedCELSkips records the CEL rule's unknown-verdict resources as StatusSkipped
// (with their eval error in InfoMap) before pass-inference, so they are not
// later mistaken for passes. It mirrors markResourcesSkipped but per resource,
// each with its own error, and never downgrades a confirmed failure.
func (opap *OPAProcessor) seedCELSkips(out map[string]*resourcesresults.ResourceAssociatedRule, rule *reporthandling.PolicyRule, deps resources.RegoDependenciesData, skipped []skippedCELResource) {
	for _, s := range skipped {
		meta := objectsenvelopes.NewObject(s.obj)
		if meta == nil {
			continue
		}
		if opap.skipObject(meta) {
			continue
		}
		id := meta.GetID()
		if existing, ok := out[id]; ok && existing.Status == apis.StatusFailed {
			continue
		}
		out[id] = &resourcesresults.ResourceAssociatedRule{
			Name:                  rule.Name,
			ControlConfigurations: deps.PostureControlInputs,
			Status:                apis.StatusSkipped,
			SubStatus:             apis.SubStatusUnknown,
		}
		if opap.InfoMap != nil {
			opap.mu.Lock()
			opap.InfoMap[id] = apis.StatusInfo{
				InnerInfo:   s.err.Error(),
				InnerStatus: apis.StatusSkipped,
				SubStatus:   apis.SubStatusUnknown,
			}
			opap.mu.Unlock()
		}
	}
}

// getCELEvaluator lazily builds the CEL evaluator shared across the whole scan
// (see the celEvaluator field).
func (opap *OPAProcessor) getCELEvaluator() (*cel.Evaluator, error) {
	opap.celEvaluatorOnce.Do(func() {
		opap.celEvaluator, opap.celEvaluatorErr = cel.NewEvaluator()
	})
	return opap.celEvaluator, opap.celEvaluatorErr
}

// celNamespaceObjectFor returns the collected Namespace, if any.
// namespaceObjectError decides whether a validation can proceed without it.
func (opap *OPAProcessor) celNamespaceObjectFor(obj map[string]any) map[string]any {
	meta := objectsenvelopes.NewObject(obj)
	if meta == nil || meta.GetNamespace() == "" {
		return nil
	}
	return opap.celNamespaceIndex[meta.GetNamespace()]
}

// celRuleResponse builds the RuleResponse for one object that violated a CEL
// policy, shaped like the Rego path's failure responses so downstream result
// handling (processRule) treats CEL and Rego violations identically: a
// RuleResponse with no Exception is a failure (opa-utils RuleResponse.Failed),
// and GetFailedResources reads the object back out of AlertObject.K8SApiObjects.
func celRuleResponse(rule *reporthandling.PolicyRule, obj map[string]any, messages []string, hints []cel.PathHint) reporthandling.RuleResponse {
	return reporthandling.RuleResponse{
		AlertMessage:        strings.Join(messages, "; "),
		AssistedRemediation: celRemediation(hints),
		RuleStatus:          reporthandling.StatusFailed,
		PackageName:         rule.Name,
		Rulename:            rule.Name,
		AlertObject: reporthandling.AlertObject{
			K8SApiObjects: []map[string]any{obj},
		},
	}
}

// celErrorRuleResponse builds the failure a validation's eval error produces
// under failurePolicy Fail: the object is denied with the error as the message,
// matching what admission does. There is no remediation to offer — the
// expression never reached a verdict — so the finding carries no paths and is
// informational rather than fixable.
func celErrorRuleResponse(rule *reporthandling.PolicyRule, obj map[string]any, err error) reporthandling.RuleResponse {
	return reporthandling.RuleResponse{
		AlertMessage: err.Error(),
		RuleStatus:   reporthandling.StatusFailed,
		PackageName:  rule.Name,
		Rulename:     rule.Name,
		AlertObject: reporthandling.AlertObject{
			K8SApiObjects: []map[string]any{obj},
		},
	}
}

// celRemediation maps the evaluator's neutral path hints onto the report
// model's remediation fields, so appendPaths gives a CEL failure the same
// ResourceAssociatedRule.Paths a Rego failure carries.
//
// A hint with a value says what the policy requires at that path, which is a
// fix `kubescape fix` can write into the YAML. A hint without one only says
// where the policy looked, so it becomes a review path: naming the field is
// useful, but inventing the value to put there would let `kubescape fix` write
// something the policy never asked for.
//
// Paths repeat across a policy's validations (the bundle guards each kind with
// its own validation, and several can name the same field), so they are
// deduplicated by path to keep one finding from listing the same path twice.
// The dedup is keyed on the path alone, not the whole hint: if the same path
// arrives once with a value and once without, it must land in exactly one of
// FixPaths or ReviewPaths, so the valued hint wins and the bare one is dropped.
func celRemediation(hints []cel.PathHint) reporthandling.AssistedRemediation {
	byPath := make(map[string]string, len(hints))
	order := make([]string, 0, len(hints))
	for _, hint := range hints {
		if existing, seen := byPath[hint.Path]; !seen {
			byPath[hint.Path] = hint.Value
			order = append(order, hint.Path)
		} else if existing == "" {
			byPath[hint.Path] = hint.Value // a valued hint supersedes a bare one
		}
	}

	var remediation reporthandling.AssistedRemediation
	for _, path := range order {
		if value := byPath[path]; value != "" {
			remediation.FixPaths = append(remediation.FixPaths, armotypes.FixPath{Path: path, Value: value})
			continue
		}
		remediation.ReviewPaths = append(remediation.ReviewPaths, path)
	}
	return remediation
}

// celResourceID labels an object in an eval-error message; it falls back to a
// placeholder when the object is not a recognizable envelope.
func celResourceID(obj map[string]any) string {
	if meta := objectsenvelopes.NewObject(obj); meta != nil {
		return meta.GetID()
	}
	return "<unknown>"
}

// celResourceNamespace returns the object's metadata.namespace, or "" when it
// is cluster-scoped or not a recognizable envelope. It is used to resolve a
// binding's paramRef whose own namespace is empty (admission uses the object's
// namespace in that case).
func celResourceNamespace(obj map[string]any) string {
	if meta := objectsenvelopes.NewObject(obj); meta != nil {
		return meta.GetNamespace()
	}
	return ""
}

// celBindingsFor returns all live ValidatingAdmissionPolicyBindings that name
// the policy. The caller decides how to handle multiple or scoped bindings.
func (opap *OPAProcessor) celBindingsFor(policyName string) []metav1unstructured.Unstructured {
	if opap.OPASessionObj == nil {
		return nil
	}
	var matches []metav1unstructured.Unstructured
	for _, b := range opap.VAPBindings {
		if b.Object == nil {
			continue
		}
		pn, _, _ := metav1unstructured.NestedString(b.Object, "spec", "policyName")
		if pn == policyName {
			matches = append(matches, b)
		}
	}
	return matches
}

// celBindingSelectsParams reports whether the binding picks its params with
// spec.paramRef.selector rather than naming one. celParamRefForBinding reads
// only the name, so such a binding used to arrive as no paramRef at all and the
// policy was evaluated against the bundled defaults instead of the objects the
// binding selects. An empty selector is still a selection (it matches every
// object of the paramKind), so presence is what counts, not length.
func celBindingSelectsParams(binding metav1unstructured.Unstructured) bool {
	if binding.Object == nil {
		return false
	}
	_, found, err := metav1unstructured.NestedMap(binding.Object, "spec", "paramRef", "selector")
	return err == nil && found
}

// anyBindingSuppliesParams reports whether any binding names params, by
// paramRef name or by paramRef selector.
func anyBindingSuppliesParams(bindings []metav1unstructured.Unstructured) bool {
	for _, binding := range bindings {
		if celParamRefForBinding(binding) != nil || celBindingSelectsParams(binding) {
			return true
		}
	}
	return false
}

// celParamRefForBinding extracts the binding's spec.paramRef, if any. Missing
// or empty paramRefs are returned as nil so ResolveParamObject falls back to
// the bundled ControlConfiguration.
func celParamRefForBinding(binding metav1unstructured.Unstructured) *admissionregistrationv1.ParamRef {
	if binding.Object == nil {
		return nil
	}
	name, _, _ := metav1unstructured.NestedString(binding.Object, "spec", "paramRef", "name")
	if name == "" {
		return nil
	}
	ns, _, _ := metav1unstructured.NestedString(binding.Object, "spec", "paramRef", "namespace")
	action, _, _ := metav1unstructured.NestedString(binding.Object, "spec", "paramRef", "parameterNotFoundAction")
	ref := &admissionregistrationv1.ParamRef{
		Name:      name,
		Namespace: ns,
	}
	if action != "" {
		act := admissionregistrationv1.ParameterNotFoundActionType(action)
		ref.ParameterNotFoundAction = &act
	}
	return ref
}

// celParamObjectFinder returns a lookup that ResolveParamObject can use to find
// a binding's parameter object in the offline input. The first lookup builds an
// index of all scanned objects by apiVersion/kind/namespace/name. Most policies
// never look one up, and this runs for every CEL rule in every scope.
func (opap *OPAProcessor) celParamObjectFinder() func(apiVersion, kind, namespace, name string) (map[string]any, bool) {
	if opap.OPASessionObj == nil {
		return func(apiVersion, kind, namespace, name string) (map[string]any, bool) { return nil, false }
	}

	// AllResources is grown concurrently mid-scan by other rules' aggregator
	// write-back (processRuleOnScope, guarded by the catalog's RWMutex) while this rule's CEL
	// evaluation snapshots it in the first lookup. Without catalog synchronization this would be an
	// unsynchronized concurrent map read/write, which Go's runtime can turn
	// into a process-wide crash (fatal error: concurrent map iteration and map
	// write), not just a race-detector warning.
	index := sync.OnceValue(func() map[string]map[string]any {
		catalog := opap.GetCatalog()
		idx := make(map[string]map[string]any, catalog.Len())
		catalog.ForEach(func(_ string, res workloadinterface.IMetadata) bool {
			if res != nil {
				key := res.GetApiVersion() + "/" + res.GetKind() + "/" + res.GetNamespace() + "/" + res.GetName()
				idx[key] = res.GetObject()
			}
			return true
		})

		// Param objects collected from the cluster for binding paramRefs are not
		// scanned resources, so they live outside the catalog. Index them the same
		// way so ResolveParamObject finds a cluster-scoped object via the empty
		// namespace candidate.
		for i := range opap.VAPParamObjects {
			obj := &opap.VAPParamObjects[i]
			if obj.Object == nil {
				continue
			}
			key := obj.GetAPIVersion() + "/" + obj.GetKind() + "/" + obj.GetNamespace() + "/" + obj.GetName()
			idx[key] = obj.Object
		}
		return idx
	})

	return func(apiVersion, kind, namespace, name string) (map[string]any, bool) {
		obj, ok := index()[apiVersion+"/"+kind+"/"+namespace+"/"+name]
		return obj, ok
	}
}

// opaRegisterOnce guards rego.RegisterBuiltin1/2 below. Those calls mutate
// OPA's process-global builtin registry (ast.Builtins/ast.BuiltinMap), which
// the OPA docs call out as not thread-safe and unsupported to call more than
// once per process. This must stay a package-level sync.Once: a field on
// OPAProcessor would give every new instance (i.e. every scan) its own,
// never-fired Once, defeating the "only once" guarantee it exists to provide.
var opaRegisterOnce sync.Once

// registerOPABuiltins registers kubescape's custom Rego builtins with the OPA
// runtime exactly once for the lifetime of the process, regardless of how
// many OPAProcessor instances (scans) are created. It stays idempotent (via
// opaRegisterOnce) even though init() below already calls it eagerly,
// because runRegoOnK8s and tests also call it directly.
func registerOPABuiltins() {
	opaRegisterOnce.Do(func() {
		rego.RegisterBuiltin2(cosignVerifySignatureDeclaration, cosignVerifySignatureDefinition)
		rego.RegisterBuiltin1(cosignVerifyKeylessDeclaration, cosignVerifyKeylessDefinition)
		rego.RegisterBuiltin1(cosignHasSignatureDeclaration, cosignHasSignatureDefinition)
		rego.RegisterBuiltin1(imageNameNormalizeDeclaration, imageNameNormalizeDefinition)
		// Preserve Kubernetes-compatible YAML 1.1 boolean semantics (e.g., yes/no/on/off)
		// for host-config and policy rules that decode raw Kubernetes YAML files via
		// yaml.unmarshal. OPA 1.21+ switched its default yaml.unmarshal to YAML 1.2
		// (go.yaml.in/yaml/v3), which decodes unquoted yes/on/no/off as strings,
		// whereas Kubernetes (k8s.io/apimachinery -> sigs.k8s.io/yaml) still accepts
		// them as booleans. Overriding the topdown implementation in-place avoids
		// duplicating ast.YAMLUnmarshal in ast.Builtins while keeping its CanSkipBctx
		// metadata intact.
		topdown.RegisterBuiltinFunc(ast.YAMLUnmarshal.Name, k8sYAMLUnmarshal)
	})
}

// Registering eagerly at package init, rather than lazily on the first scan,
// removes the (currently unused, but latent) window where a concurrent
// scan-triggering path could race the first call to registerOPABuiltins.
// The declarations/definitions it references are plain package-level vars
// with no runtime dependency, so they are already initialized by the time
// any init() func runs.
func init() {
	registerOPABuiltins()
}

// runRegoOnK8s compiles an OPA PolicyRule and evaluates its against k8s
func (opap *OPAProcessor) runRegoOnK8s(ctx context.Context, rule *reporthandling.PolicyRule, k8sObjects []map[string]any, getRuleData func(*reporthandling.PolicyRule) string, ruleRegoDependenciesData resources.RegoDependenciesData, controlID string) ([]reporthandling.RuleResponse, error) {
	registerOPABuiltins()

	ruleData := getRuleData(rule)
	pq, err := opap.getPreparedQuery(ctx, rule.Name, ruleData, ruleRegoDependenciesData)
	if err != nil {
		return nil, err
	}

	ctx = withCosignPolicy(ctx, ruleRegoDependenciesData.PostureControlInputs)
	results, err := opap.regoEval(ctx, k8sObjects, pq)
	if err != nil {
		return nil, fmt.Errorf("rule '%s': rego eval failed: %w", rule.Name, err)
	}

	return results, nil
}

func (opap *OPAProcessor) Print(ctx opaprint.Context, str string) error {
	msg := fmt.Sprintf("opa-print: {%v} - %s", ctx.Location, str)
	logger.L().Ctx(ctx.Context).Debug(msg)
	return nil
}

func (opap *OPAProcessor) regoEval(ctx context.Context, inputObj []map[string]any, pq rego.PreparedEvalQuery) ([]reporthandling.RuleResponse, error) {
	// Run evaluation
	resultSet, err := pq.Eval(ctx, rego.EvalInput(inputObj))
	if err != nil {
		return nil, err
	}
	results, err := reporthandling.ParseRegoResult(&resultSet)
	if err != nil {
		return results, err
	}

	return results, nil
}

// enumerateData resolves a rule's ResourceEnumerator. A CEL rule must not carry
// one (it scopes via the VAP's matchConstraints); the guard below enforces that
// rather than trusting it, because routing a CEL rule through the enumerator
// would run its validations as the enumerator and silently drop every compliant
// resource. So the enumerator path here is provably the Rego path, and controlID
// is unused on it.
func (opap *OPAProcessor) enumerateData(ctx context.Context, rule *reporthandling.PolicyRule, k8sObjects []map[string]any, controlID string) ([]map[string]any, error) {
	if ruleEnumeratorData(rule) == "" {
		return k8sObjects, nil
	}
	if rule.RuleLanguage == reporthandling.CELLanguage {
		return nil, fmt.Errorf("rule: '%s', CEL rules must not declare a ResourceEnumerator; they scope via the policy's matchConstraints", rule.Name)
	}

	ruleRegoDependenciesData := opap.makeRegoDeps(rule.ControlConfigInputs, nil)
	ruleResponse, _, err := opap.runOPAOnSingleRule(ctx, rule, k8sObjects, ruleEnumeratorData, ruleRegoDependenciesData, controlID)
	if err != nil {
		return nil, err
	}

	failedResources := make([]map[string]any, 0, len(ruleResponse))
	for _, ruleResponse := range ruleResponse {
		failedResources = append(failedResources, ruleResponse.GetFailedResources()...)
	}

	return failedResources, nil
}

// makeRegoDeps builds a resources.RegoDependenciesData struct for the current cloud provider.
//
// If some extra fixedControlInputs are provided, they are merged into the "posture" control inputs.
func (opap *OPAProcessor) makeRegoDeps(configInputs []reporthandling.ControlConfigInputs, fixedControlInputs map[string][]string) resources.RegoDependenciesData {
	postureControlInputs := opap.regoDependenciesData.GetFilteredPostureControlConfigInputs(configInputs)

	clonedPostureInputs := make(map[string][]string, len(postureControlInputs)+len(fixedControlInputs))

	for k, v := range postureControlInputs {
		clonedPostureInputs[k] = slices.Clone(v)
	}

	for k, v := range fixedControlInputs {
		clonedPostureInputs[k] = slices.Clone(v)
	}

	dataControlInputs := map[string]string{
		"cloudProvider": opap.Report.ClusterCloudProvider,
	}

	return resources.RegoDependenciesData{
		DataControlInputs:    dataControlInputs,
		PostureControlInputs: clonedPostureInputs,
	}
}

// skipObject reports whether the namespace selectors leave obj out of the scan;
// see cautils.NamespaceFilterSkips.
func (opap *OPAProcessor) skipObject(obj workloadinterface.IMetadata) bool {
	return cautils.NamespaceFilterSkips(obj, opap.includeNamespaces, opap.excludeNamespaces)
}

func split(namespaces string) []string {
	parts := strings.Split(namespaces, ",")
	result := make([]string, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}

	return result
}

// getCompiledRule compiles ruleName+ruleData together with the shared rule
// dependencies, preferring Rego v1. Policy sources that predate the
// regolibrary/opa-utils v1 migration - a pinned --controls-version release,
// a --use-from/--use-default air-gapped bundle, or a tenant-authored custom
// control from the cloud backend - are plain v0 syntax with no "import
// rego.v1" marker, so the v1 parse fails outright; falling back to v0 keeps
// those inputs scannable instead of producing a fatal, empty-report exit.
// Modules that do declare "import rego.v1" parse identically under either
// default, so this only changes behavior for genuinely legacy v0 rules.
func (opap *OPAProcessor) getCompiledRule(ctx context.Context, ruleName, ruleData string, printEnabled bool) (*ast.Compiler, ast.RegoVersion, error) {
	cacheKey := ruleName + "|" + ruleData

	opap.compiledMu.RLock()
	if entry, ok := opap.compiledModules[cacheKey]; ok {
		opap.compiledMu.RUnlock()
		return entry.compiler, entry.version, nil
	}
	opap.compiledMu.RUnlock()

	opap.compiledMu.Lock()
	defer opap.compiledMu.Unlock()

	if entry, ok := opap.compiledModules[cacheKey]; ok {
		return entry.compiler, entry.version, nil
	}

	compiled, version, err := compileWithRuleDependencies(ctx, ruleName, ruleData, printEnabled)
	if err != nil {
		return nil, 0, err
	}
	if version == ast.RegoV0 {
		logger.L().Ctx(ctx).Warning("rule uses deprecated Rego v0 syntax; v0 support will be removed in a future release",
			helpers.String("rule", ruleName))
	}

	opap.compiledModules[cacheKey] = compiledRule{compiler: compiled, version: version}
	return compiled, version, nil
}

// controlCapabilities keeps the registered Kubescape builtins and the language
// features for this Rego version while limiting what control policies can call.
func controlCapabilities(version ast.RegoVersion) *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion(ast.CapabilitiesRegoVersion(version))
	caps.Builtins = slices.DeleteFunc(caps.Builtins, func(b *ast.Builtin) bool {
		return b.Name == "http.send" || strings.HasPrefix(b.Name, "net.") || b.Name == "opa.runtime"
	})
	return caps
}

// compileWithRuleDependencies compiles source, registered as moduleName,
// together with the shared rule dependencies, preferring Rego v1 and falling
// back to v0 (see getCompiledRule). Rule evaluation and the incremental-cache
// hermeticity analysis both compile through this function, so the analysis
// inspects the same assembled module set that evaluation runs.
func compileWithRuleDependencies(ctx context.Context, moduleName, source string, printEnabled bool) (*ast.Compiler, ast.RegoVersion, error) {
	baseModules, err := getRuleDependencies(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get rule dependencies: %w", err)
	}

	modules := make(map[string]string, len(baseModules)+1)
	maps.Copy(modules, baseModules)
	modules[moduleName] = source

	compile := func(version ast.RegoVersion) (*ast.Compiler, error) {
		return ast.CompileModulesWithOpt(modules, ast.CompileOpts{
			EnablePrintStatements: printEnabled,
			ParserOptions:         ast.ParserOptions{RegoVersion: version, Capabilities: controlCapabilities(version)},
		})
	}
	compiled, v1Err := compile(ast.RegoV1)
	if v1Err == nil {
		return compiled, ast.RegoV1, nil
	}
	compiled, v0Err := compile(ast.RegoV0)
	if v0Err != nil {
		return nil, 0, fmt.Errorf("failed to compile rule '%s': %w", moduleName, v1Err)
	}
	return compiled, ast.RegoV0, nil
}

// canonicalDepsKey returns a deterministic, unambiguous JSON representation of RegoDependenciesData.
// json.Marshal automatically sorts map keys and safely encodes delimiters while preserving posture
// value list order, which is required because stored data preserves slice order.
func canonicalDepsKey(deps resources.RegoDependenciesData) (string, error) {
	if len(deps.DataControlInputs) == 0 && len(deps.PostureControlInputs) == 0 {
		return "", nil
	}
	b, err := json.Marshal(struct {
		D map[string]string   `json:"d,omitempty"`
		P map[string][]string `json:"p,omitempty"`
	}{
		D: deps.DataControlInputs,
		P: deps.PostureControlInputs,
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// getPreparedQuery returns a cached rego.PreparedEvalQuery for the rule and dependencies,
// or compiles and prepares one on demand.
func (opap *OPAProcessor) getPreparedQuery(ctx context.Context, ruleName, ruleData string, ruleRegoDependenciesData resources.RegoDependenciesData) (rego.PreparedEvalQuery, error) {
	depsKey, depsErr := canonicalDepsKey(ruleRegoDependenciesData)
	canCache := (depsErr == nil)
	var cacheKey string
	if canCache {
		cacheKey = ruleName + "|" + ruleData + "|" + depsKey

		opap.preparedMu.RLock()
		if opap.preparedQueries != nil {
			if pq, ok := opap.preparedQueries[cacheKey]; ok {
				opap.preparedMu.RUnlock()
				return pq, nil
			}
		}
		opap.preparedMu.RUnlock()
	}

	if err := ctx.Err(); err != nil {
		return rego.PreparedEvalQuery{}, err
	}

	compiled, regoVersion, err := opap.getCompiledRule(ctx, ruleName, ruleData, opap.printEnabled)
	if err != nil {
		return rego.PreparedEvalQuery{}, fmt.Errorf("rule: '%s', %w", ruleName, err)
	}

	store, err := ruleRegoDependenciesData.TOStorage()
	if err != nil {
		return rego.PreparedEvalQuery{}, err
	}

	regoInst := rego.New(
		rego.SetRegoVersion(regoVersion),
		rego.Query("data.armo_builtins"),
		rego.Compiler(compiled),
		rego.Capabilities(compiled.Capabilities()),
		rego.Store(store),
		rego.EnablePrintStatements(opap.printEnabled),
		rego.PrintHook(opap),
	)

	pq, err := regoInst.PrepareForEval(ctx)
	if err != nil {
		return rego.PreparedEvalQuery{}, fmt.Errorf("rule '%s': failed to prepare query: %w", ruleName, err)
	}

	if canCache {
		opap.preparedMu.Lock()
		if opap.preparedQueries == nil {
			opap.preparedQueries = make(map[string]rego.PreparedEvalQuery)
		}
		if existing, ok := opap.preparedQueries[cacheKey]; ok {
			opap.preparedMu.Unlock()
			return existing, nil
		}
		opap.preparedQueries[cacheKey] = pq
		opap.preparedMu.Unlock()
	}

	return pq, nil
}

// createLightweightResource is intentionally removed. Stripping spec/status/data
// from resources stored in opap.AllResources broke downstream stages (printers,
// image scanning, prioritisation, exception matching) that read the full object.
// The streaming path now stores the original resource, matching the non-streaming
// path's behaviour.
