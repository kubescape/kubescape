package policyhandler

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"go.opentelemetry.io/otel"
)

const (
	PoliciesCacheTtlEnvVar = "POLICIES_CACHE_TTL"
)

type cachedPoliciesEntry struct {
	identifiers []string
	frameworks  []reporthandling.Framework
}

type cachedExceptionsEntry struct {
	exceptions  []armotypes.PostureExceptionPolicy
	runnerInput reporthandlingv2.ScanContractRunnerInput
	// source is the getter.CacheSourceOf the getter the exceptions were read
	// from, including whether the cluster's SecurityException CRDs were merged in.
	source string
}

type cachedControlInputsEntry struct {
	controlInputs map[string][]string
	runnerInput   reporthandlingv2.ScanContractRunnerInput
	// source is the getter.CacheSourceOf the getter the inputs were read from.
	source string
}

type policyArtifactPersistence interface {
	ShouldPersistPolicyArtifacts() bool
}

// PolicyHandler
type PolicyHandler struct {
	clusterName         string
	cachedPolicies      *TimedCache[cachedPoliciesEntry]
	cachedExceptions    *TimedCache[cachedExceptionsEntry]
	cachedControlInputs *TimedCache[cachedControlInputsEntry]
}

// NewPolicyHandler returns the shared, cluster-isolated *PolicyHandler for
// clusterName from the process-wide registry (see registry.go). Callers that
// repeatedly scan the same cluster (the httphandler HTTP service, in
// particular - see core/core/scan.go) keep the POLICIES_CACHE_TTL caching
// benefit across calls; callers for a different cluster get a completely
// separate instance, so a later call never silently reuses an earlier
// cluster's exception/control-input caches. Handlers with nothing actively
// using them are reclaimed by an idle sweep rather than requiring callers to
// release them, so this stays memory-bounded even in a long-running process
// that sees many distinct cluster names over its lifetime.
// Shared handlers are owned and managed by globalRegistry; callers MUST NOT call Close() directly.
func NewPolicyHandler(clusterName string) *PolicyHandler {
	return globalRegistry.getHandler(clusterName)
}

// NewPolicyHandlerWithRelease returns the shared PolicyHandler for
// clusterName and a release function that must be deferred. Intended for
// orchestration paths - e.g. the fleet work in issue #1990 - that scan the
// same cluster sequentially in one goroutine and want the cache reuse
// guaranteed for that duration rather than left to the idle sweep.
func NewPolicyHandlerWithRelease(clusterName string) (*PolicyHandler, func()) {
	return globalRegistry.acquireHandler(clusterName)
}

// NewRequestScopedPolicyHandler creates and returns a new, independent instance of the `PolicyHandler`.
// The returned instance is unmanaged and request-scoped; callers ARE responsible for calling Close() when finished.
func NewRequestScopedPolicyHandler(clusterName string) *PolicyHandler {
	cacheTtl := getPoliciesCacheTtl()
	return &PolicyHandler{
		clusterName:         clusterName,
		cachedPolicies:      NewTimedCache[cachedPoliciesEntry](cacheTtl),
		cachedExceptions:    NewTimedCache[cachedExceptionsEntry](cacheTtl),
		cachedControlInputs: NewTimedCache[cachedControlInputsEntry](cacheTtl),
	}
}

// Close stops all internal caches and background goroutines to prevent leaks.
func (policyHandler *PolicyHandler) Close() {
	if policyHandler == nil {
		return
	}
	if policyHandler.cachedPolicies != nil {
		policyHandler.cachedPolicies.Stop()
	}
	if policyHandler.cachedExceptions != nil {
		policyHandler.cachedExceptions.Stop()
	}
	if policyHandler.cachedControlInputs != nil {
		policyHandler.cachedControlInputs.Stop()
	}
}

func (policyHandler *PolicyHandler) CollectPolicies(ctx context.Context, policyIdentifier []cautils.PolicyIdentifier, scanInfo *cautils.ScanInfo, getters *cautils.Getters) (*cautils.OPASessionObj, error) {
	if policyHandler == nil {
		return nil, fmt.Errorf("failed to collect policies: policy handler is nil")
	}
	// get policies, exceptions and controls inputs
	policies, exceptions, controlInputs, degradations, err := policyHandler.getPolicies(ctx, policyIdentifier, scanInfo, getters)
	if err != nil {
		return cautils.NewOPASessionObj(ctx, nil, nil, scanInfo, policyIdentifier), err
	}
	if controlInputs == nil {
		controlInputs = map[string][]string{}
	}
	// An operator policy error must stop the scan, not trigger the normal
	// control-input fallback to bundled defaults.
	controlInputs, digest, err := getter.ApplyCosignPolicyWithDigest(controlInputs)
	if err != nil {
		return cautils.NewOPASessionObj(ctx, nil, nil, scanInfo, policyIdentifier), err
	}
	// Session creation finalizes the run digest. Never record the operator's path.
	cautils.RecordCachedScanContractRunnerInput(scanInfo, reporthandlingv2.ScanContractRunnerInput{
		Role: "cosignPolicy", Digest: digest,
	})
	opaSessionObj := cautils.NewOPASessionObj(ctx, nil, nil, scanInfo, policyIdentifier)

	// load user-authored custom rules, if any; defer Rego package validation
	// until after --exclude-controls so an explicitly excluded custom control
	// does not block the rest of the scan.
	var loadedCustom *getter.LoadedCustomRules
	customIdx := -1
	if scanInfo != nil && scanInfo.CustomRules != "" {
		loadedCustom, err = getter.LoadCustomRulesDeferred(scanInfo.CustomRules)
		if err != nil {
			return opaSessionObj, err
		}
		if loadedCustom != nil && loadedCustom.Framework != nil {
			customIdx = len(policies)
			policies = append(policies, *loadedCustom.Framework)
		}
	}

	if scanInfo != nil && len(scanInfo.ExcludeControls) > 0 {
		result, err := excludeControls(policies, scanInfo.ExcludeControls)
		if err != nil {
			return opaSessionObj, err
		}
		if len(result.unmatched) > 0 {
			logger.L().Ctx(ctx).Warning("--exclude-controls matched no control",
				helpers.String("controls", quoteIdentifiers(result.unmatched)))
		}
		logger.L().Info("Controls excluded from the scan", helpers.Int("count", result.excluded))
		policies = result.policies
	}

	if loadedCustom != nil && customIdx >= 0 && customIdx < len(policies) {
		if err := loadedCustom.ValidatePackages(policies[customIdx]); err != nil {
			return opaSessionObj, err
		}
	}

	opaSessionObj.Policies = policies
	opaSessionObj.Exceptions = exceptions
	opaSessionObj.RegoInputData.PostureControlInputs = controlInputs
	opaSessionObj.PolicyDegradations = degradations

	return opaSessionObj, nil
}

func (policyHandler *PolicyHandler) getPolicies(ctx context.Context, policyIdentifier []cautils.PolicyIdentifier, scanInfo *cautils.ScanInfo, getters *cautils.Getters) (policies []reporthandling.Framework, exceptions []armotypes.PostureExceptionPolicy, controlInputs map[string][]string, degradations []cautils.PolicyDegradation, err error) {
	ctx, span := otel.Tracer("").Start(ctx, "policyHandler.getPolicies")
	defer span.End()

	logger.L().Start("Loading policies...")

	// get policies
	policies, err = policyHandler.getScanPolicies(ctx, policyIdentifier, getters)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(policies) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("failed to download policies: '%s'. Make sure the policy exist and you spelled it correctly. For more information, please feel free to contact ARMO team", strings.Join(policyIdentifierToSlice(policyIdentifier), ", "))
	}

	logger.L().StopSuccess("Loaded policies")
	logger.L().Start("Loading exceptions...")

	// get exceptions
	if exceptions, err = policyHandler.getExceptions(ctx, scanInfo, getters); err != nil {
		logger.L().Ctx(ctx).StopError("Failed to load exceptions", helpers.Error(err))
		degradations = append(degradations, cautils.PolicyDegradation{Component: "exceptions", Reason: err.Error(), Fallback: "no exceptions were applied"})
		exceptions = []armotypes.PostureExceptionPolicy{}
	} else {
		logger.L().StopSuccess("Loaded exceptions")
		if names := controlNameOnlyExceptions(exceptions); len(names) > 0 {
			logger.L().Ctx(ctx).Warning("exceptions select a control by controlName, which is not supported; use controlID instead",
				helpers.String("exceptions", quoteIdentifiers(names)))
		}
	}

	logger.L().Start("Loading account configurations...")

	// get account configuration
	if controlInputs, err = policyHandler.getControlInputs(ctx, scanInfo, getters); err != nil {
		logger.L().Ctx(ctx).StopError("Failed to load account configurations", helpers.Error(err))
		degradations = append(degradations, cautils.PolicyDegradation{Component: "controlInputs", Reason: err.Error(), Fallback: "bundled default configuration"})

		if defaultInputs, defaultErr := getter.DefaultControlInputs(); defaultErr == nil {
			controlInputs = defaultInputs
		} else {
			logger.L().Ctx(ctx).Warning("failed to load bundled default control inputs", helpers.Error(defaultErr))
			degradations = append(degradations, cautils.PolicyDegradation{Component: "controlInputs", Reason: defaultErr.Error(), Fallback: "no control inputs were applied"})
		}
	} else {
		logger.L().StopSuccess("Loaded account configurations")
	}

	return policies, exceptions, controlInputs, degradations, nil
}

// getScanPolicies - get policies from cache or downloads them. The function returns an error if the policies could not be downloaded.
func (policyHandler *PolicyHandler) getScanPolicies(ctx context.Context, policyIdentifier []cautils.PolicyIdentifier, getters *cautils.Getters) ([]reporthandling.Framework, error) {
	policyIdentifiersSlice := policyIdentifierToSlice(policyIdentifier)
	_, isLocalPolicy := getters.PolicyGetter.(*getter.LoadPolicy)
	// Explicit local policy sources are request-scoped inputs. They must not be
	// shadowed by, or replace, a shared cache entry for the same identifiers.
	if !isLocalPolicy {
		// check if policies are cached atomically
		if entry, exist := policyHandler.cachedPolicies.Get(); exist {
			// check if the cached policies match the requested policy identifiers
			if cautils.StringSlicesAreEqual(entry.identifiers, policyIdentifiersSlice) {
				logger.L().Info("Using cached policies")
				return deepCopyPolicies(entry.frameworks)
			}

			logger.L().Debug("Cached policies are not the same as the requested policies")
			policyHandler.cachedPolicies.Invalidate()
		}
	}

	policies, err := policyHandler.downloadScanPolicies(ctx, policyIdentifier, getters)
	if err == nil && !isLocalPolicy && policyHandler.cachedPolicies.enabled() {
		if copied, copyErr := deepCopyPolicies(policies); copyErr == nil {
			policyHandler.cachedPolicies.Set(cachedPoliciesEntry{
				identifiers: policyIdentifiersSlice,
				frameworks:  copied,
			})
		} else {
			logger.L().Ctx(ctx).Warning("failed to clone policies for cache", helpers.Error(copyErr))
		}
	}

	return policies, err
}

func deepCopyPolicies(src []reporthandling.Framework) ([]reporthandling.Framework, error) {
	data, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var dst []reporthandling.Framework
	err = json.Unmarshal(data, &dst)
	if err != nil {
		return nil, err
	}

	return dst, nil
}

func (policyHandler *PolicyHandler) downloadScanPolicies(ctx context.Context, policyIdentifier []cautils.PolicyIdentifier, getters *cautils.Getters) ([]reporthandling.Framework, error) {
	frameworks := []reporthandling.Framework{}
	persistPolicyArtifacts := true
	if persistence, ok := getters.PolicyGetter.(policyArtifactPersistence); ok {
		persistPolicyArtifacts = persistence.ShouldPersistPolicyArtifacts()
	}

	// Requests can mix Framework and Control identifiers in the same slice (e.g. a
	// ScanAll request appends both, see core/core/scan.go). Switch on each rule's own
	// Kind rather than assuming the whole batch shares policyIdentifier[0]'s kind -
	// otherwise control identifiers get downloaded via GetFramework and fail with a
	// misleading "framework '<control-id>' not found" error.
	controlsFramework := reporthandling.Framework{}
	var hasControls bool
	// A control can be requested by its control ID and by its framework
	// section number; it must still be scanned once.
	seenControls := map[string]struct{}{}
	for _, rule := range policyIdentifier {
		switch rule.Kind {
		case apisv1.KindFramework: // Download framework
			logger.L().Debug("Downloading framework", helpers.String("framework", rule.Identifier))
			receivedFramework, err := getters.PolicyGetter.GetFramework(rule.Identifier)
			if err != nil {
				return frameworks, frameworkDownloadError(err, rule.Identifier)
			}
			if err := validateFramework(receivedFramework); err != nil {
				return frameworks, err
			}
			if receivedFramework != nil {
				frameworks = append(frameworks, *receivedFramework)
				if !persistPolicyArtifacts {
					continue
				}
				cache, err := getter.PolicyCachePath(rule.Identifier)
				if err != nil {
					logger.L().Ctx(ctx).Warning("skipping framework cache write", helpers.String("identifier", rule.Identifier), helpers.Error(err))
					continue
				}
				if err := getter.SaveInFile(receivedFramework, cache); err != nil {
					logger.L().Ctx(ctx).Warning("failed to cache framework", helpers.String("file", cache), helpers.Error(err))
				}
			}
		case apisv1.KindControl: // Download control
			logger.L().Debug("Downloading control", helpers.String("control", rule.Identifier))
			receivedControl, err := getter.ResolveControl(getters.PolicyGetter, rule.Identifier)
			if err != nil {
				return frameworks, controlDownloadError(err, rule.Identifier)
			}
			if receivedControl != nil {
				// Only the append is deduplicated: every requested identifier
				// still gets its own cache file, which is what an offline
				// lookup by that identifier reads.
				if _, dup := seenControls[strings.ToLower(receivedControl.ControlID)]; !dup {
					seenControls[strings.ToLower(receivedControl.ControlID)] = struct{}{}
					hasControls = true
					controlsFramework.Controls = append(controlsFramework.Controls, *receivedControl)
				}
				if !persistPolicyArtifacts {
					continue
				}
				cache, err := getter.PolicyCachePath(rule.Identifier)
				if err != nil {
					logger.L().Ctx(ctx).Warning("skipping control cache write", helpers.String("identifier", rule.Identifier), helpers.Error(err))
					continue
				}
				if err := getter.SaveInFile(receivedControl, cache); err != nil {
					logger.L().Ctx(ctx).Warning("failed to cache control", helpers.String("file", cache), helpers.Error(err))
				}
			}
		default:
			return frameworks, fmt.Errorf("unknown policy kind")
		}
	}
	if hasControls {
		frameworks = append(frameworks, controlsFramework)
	}
	return frameworks, nil
}

func (policyHandler *PolicyHandler) getExceptions(ctx context.Context, scanInfo *cautils.ScanInfo, getters *cautils.Getters) ([]armotypes.PostureExceptionPolicy, error) {
	// Scans that resolve the same cluster name share this handler but can read
	// different sources: an --exceptions file or REST request body, the
	// release, the backend, with or without the cluster's SecurityException
	// CRDs. An entry cached from one source is a miss for every other: reusing
	// it would apply exceptions the scan never selected, or drop its own. Local
	// files are identified by their contents (see getter.CacheSourceOf), so the
	// source is only computed when there is an entry to compare it with.
	cache := policyHandler.cachedExceptions
	if cachedExceptions, exist := cache.Get(); exist && cachedExceptions.source == getter.CacheSourceOf(getters.ExceptionsGetter) {
		logger.L().Info("Using cached exceptions")
		cautils.RecordCachedScanContractRunnerInputFor(scanInfo, cachedExceptions.runnerInput, getters.ExceptionsGetter)
		return cloneExceptions(cachedExceptions.exceptions), nil
	}

	exceptions, complete, err := getter.GetExceptionsWithCompleteness(ctx, getters.ExceptionsGetter, policyHandler.clusterName)
	if err == nil {
		runnerInput, _ := cautils.RecordScanContractRunnerInput(scanInfo, "exceptions", getters.ExceptionsGetter)
		// Key the entry by what the load read, not by the source as it was
		// before the load: a file can change in between.
		if complete && cache.enabled() {
			if source, ok := getter.LoadedCacheSourceOf(getters.ExceptionsGetter); ok {
				cache.Set(cachedExceptionsEntry{exceptions: cloneExceptions(exceptions), runnerInput: runnerInput, source: source})
			}
		}
	}

	return exceptions, err
}

func (policyHandler *PolicyHandler) getControlInputs(ctx context.Context, scanInfo *cautils.ScanInfo, getters *cautils.Getters) (map[string][]string, error) {
	// As with exceptions, only a scan reading the same source (a
	// --controls-config file, the ControlInput CRD, the release or the backend)
	// may reuse the cached inputs.
	cache := policyHandler.cachedControlInputs
	if cachedControlInputs, exist := cache.Get(); exist && cachedControlInputs.source == getter.CacheSourceOf(getters.ControlsInputsGetter) {
		logger.L().Info("Using cached control inputs")
		cautils.RecordCachedScanContractRunnerInputFor(scanInfo, cachedControlInputs.runnerInput, getters.ControlsInputsGetter)
		return cloneControlInputs(cachedControlInputs.controlInputs), nil
	}

	controlInputs, err := getters.ControlsInputsGetter.GetControlsInputs(ctx, policyHandler.clusterName)
	if err != nil {
		return nil, err
	}
	if len(controlInputs) == 0 {
		return nil, fmt.Errorf("no control configuration inputs available")
	}

	runnerInput, _ := cautils.RecordScanContractRunnerInput(scanInfo, "controlsConfig", getters.ControlsInputsGetter)
	if cache.enabled() {
		if source, ok := getter.LoadedCacheSourceOf(getters.ControlsInputsGetter); ok {
			cache.Set(cachedControlInputsEntry{controlInputs: cloneControlInputs(controlInputs), runnerInput: runnerInput, source: source})
		}
	}
	return controlInputs, nil
}

func cloneExceptions(src []armotypes.PostureExceptionPolicy) []armotypes.PostureExceptionPolicy {
	if src == nil {
		return nil
	}
	dst := make([]armotypes.PostureExceptionPolicy, len(src))
	for i, ex := range src {
		ex.Attributes = cloneAnyMap(ex.Attributes)
		ex.PosturePolicies = slices.Clone(ex.PosturePolicies)
		ex.Actions = slices.Clone(ex.Actions)
		if ex.Reason != nil {
			reason := *ex.Reason
			ex.Reason = &reason
		}
		if ex.ExpirationDate != nil {
			exp := *ex.ExpirationDate
			ex.ExpirationDate = &exp
		}
		if ex.Resources != nil {
			resources := make([]identifiers.PortalDesignator, len(ex.Resources))
			for j, r := range ex.Resources {
				r.Attributes = maps.Clone(r.Attributes)
				resources[j] = r
			}
			ex.Resources = resources
		}
		if ex.ObjectSelector != nil {
			sel := *ex.ObjectSelector
			sel.MatchLabels = maps.Clone(sel.MatchLabels)
			if sel.MatchExpressions != nil {
				exprs := make([]armotypes.LabelSelectorRequirement, len(sel.MatchExpressions))
				for j, expr := range sel.MatchExpressions {
					expr.Values = slices.Clone(expr.Values)
					exprs[j] = expr
				}
				sel.MatchExpressions = exprs
			}
			ex.ObjectSelector = &sel
		}
		dst[i] = ex
	}
	return dst
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneAnyValue(v)
	}
	return dst
}

func cloneAnyValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return cloneAnyMap(typed)
	case []any:
		dst := make([]any, len(typed))
		for i, item := range typed {
			dst[i] = cloneAnyValue(item)
		}
		return dst
	default:
		return v
	}
}

func cloneControlInputs(src map[string][]string) map[string][]string {
	if src == nil {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for k, v := range src {
		dst[k] = slices.Clone(v)
	}
	return dst
}
