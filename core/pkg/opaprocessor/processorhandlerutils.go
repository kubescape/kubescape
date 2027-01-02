package opaprocessor

import (
	"context"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/kubescape/v4/core/pkg/webhookcoverage"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	resources "github.com/kubescape/opa-utils/resources"
	"go.opentelemetry.io/otel"
	corev1 "k8s.io/api/core/v1"
)

// addKindFilterContext records the IDs of resources a batch kept only because a
// control may join on them (see resourcehandler.applyKindFilter), so they can
// be dropped from the report once evaluation is done.
func (opap *OPAProcessor) addKindFilterContext(ids map[string]struct{}) {
	if len(ids) == 0 {
		return
	}
	if opap.KindFilterContext == nil {
		opap.KindFilterContext = make(map[string]struct{}, len(ids))
	}
	for id := range ids {
		opap.KindFilterContext[id] = struct{}{}
	}
}

// dropKindFilterContext removes evaluation-only resources from everything that
// reaches the report: their results, the catalog and the GVR index. They were
// kept so a scan narrowed by --include-kinds/--exclude-kinds or
// --label-selector still evaluates controls such as C-0272, but the flags
// filtered them out, so listing them as scanned resources would contradict
// the flags and inflate the namespace rollups. RBAC subjects built only from
// such resources are dropped with them (see contextOnlyVectors).
func (opap *OPAProcessor) dropKindFilterContext() {
	if len(opap.KindFilterContext) == 0 {
		return
	}

	// A subject that stays can have a copy of the rules of a role that goes.
	redactRulesInFindings(opap.OPASessionObj)

	for _, id := range opap.contextOnlyVectors() {
		opap.KindFilterContext[id] = struct{}{}
	}

	logger.L().Debug("scan filters dropped evaluation-only resources",
		helpers.Int("count", len(opap.KindFilterContext)))

	opap.dropResourceIDs(opap.KindFilterContext)
}

func (opap *OPAProcessor) dropResourceIDs(idsToDrop map[string]struct{}) {
	catalog := opap.GetCatalog()
	for id := range idsToDrop {
		delete(opap.ResourcesResult, id)
		delete(opap.AllResources, id)
		catalog.Remove(id)
	}

	for gvr, ids := range opap.K8SResources {
		kept := ids[:0]
		for _, id := range ids {
			if _, removed := idsToDrop[id]; removed {
				continue
			}
			kept = append(kept, id)
		}
		if len(kept) == 0 {
			delete(opap.K8SResources, gvr)
			continue
		}
		opap.K8SResources[gvr] = kept
	}
}

// contextOnlyVectors returns the IDs of the RegoResponseVectorObjects in the
// results whose related objects are all evaluation-only context. RBAC rules
// report a subject joined to its role and binding as such a vector; its ID is
// a composite, never a collected object's, so it is not in KindFilterContext
// itself. When every role and binding behind it is context, the subject
// describes only objects the scan flags left out, so it is not reported either.
func (opap *OPAProcessor) contextOnlyVectors() []string {
	catalog := opap.GetCatalog()
	var ids []string
	for id := range opap.ResourcesResult {
		if _, contextOnly := opap.KindFilterContext[id]; contextOnly {
			continue
		}
		obj, ok := catalog.Get(id)
		if !ok {
			obj, ok = opap.AllResources[id]
		}
		if !ok || obj == nil || objectsenvelopes.GetObjectType(obj.GetObject()) != objectsenvelopes.TypeRegoResponseVectorObject {
			continue
		}
		related := objectsenvelopes.NewRegoResponseVectorObject(obj.GetObject()).GetRelatedObjects()
		if len(related) == 0 {
			continue
		}
		allContext := true
		for _, r := range related {
			if _, contextOnly := opap.KindFilterContext[r.GetID()]; !contextOnly {
				allContext = false
				break
			}
		}
		if allContext {
			ids = append(ids, id)
		}
	}
	return ids
}

// updateResults updates the results objects and report objects. This is a critical function - DO NOT CHANGE
//
// The function:
//   - removes sensible data
//   - adds exceptions (and updates controls status)
//   - summarizes results
func (opap *OPAProcessor) updateResults(ctx context.Context) {
	_, span := otel.Tracer("").Start(ctx, "OPAProcessor.updateResults")
	defer span.End()
	defer logger.L().Ctx(ctx).Success("Done aggregating results")

	// Objects the kind filter kept only as evaluation context must not reach
	// the summary, the catalog or any printer: the flags decide what is scanned
	// and reported.
	opap.dropKindFilterContext()

	cautils.StartSpinner()
	defer cautils.StopSpinner()

	// remove data from any remaining objects (such as resident resources)
	opap.GetCatalog().ForEach(func(i string, res workloadinterface.IMetadata) bool {
		opap.cleanProcessedResource(i, res)
		return true
	})

	processor := exceptions.NewProcessor()

	// synthesise inline exceptions from resource annotations before filtering
	// (only when the caller has opted in; disabled by default for cluster scans)
	if opap.HonorInlineExceptions {
		opap.Exceptions = append(opap.Exceptions, opap.gatherInlineExceptions()...)
	}
	// The audit traces matches back to loaded exceptions through a source index that
	// is removed again once the audit is built.
	originalExceptions := opap.Exceptions
	if opap.AuditExceptions {
		opap.Exceptions = tagExceptionAuditSources(opap.Exceptions)
	}
	loadedExceptions := append([]armotypes.PostureExceptionPolicy(nil), opap.Exceptions...)

	// filter expired exceptions before applying them
	opap.Exceptions = filterExpiredExceptions(opap.Exceptions)

	// set exceptions
	index := newExceptionIndex(opap.Exceptions)
	summarized := make([]*resourcesresults.Result, 0, len(opap.ResourcesResult))
	for i := range opap.ResourcesResult {
		t := opap.ResourcesResult[i]

		// first set exceptions (reuse the same exceptions processor)
		if resource, ok := opap.GetResource(i); ok {
			// Scope-less exceptions need no rewriting: opa-utils natively treats empty Resources
			// as scope-less across both regular workloads and RegoResponseVector objects
			// (without compiling unescaped resourceID regexes or breaking ObjectSelector).
			t.SetExceptions(
				resource,
				narrowExceptions(processor, index.candidates(resource), resource, t.AssociatedControls, opap.clusterName),
				opap.clusterName,
				opap.AllPolicies.Controls, // update status depending on action required
				resourcesresults.WithExceptionsProcessor(processor),
			)
			// Resolve source precedence only after the full workload matcher has
			// identified the overlap. This leaves broader CRDs effective on other
			// resources and prevents shadowed matches reaching summaries/audit/events.
			for ci := range t.AssociatedControls {
				control := &t.AssociatedControls[ci]
				hasMatches := false
				for ri := range control.ResourceAssociatedRules {
					rule := &control.ResourceAssociatedRules[ri]
					hasMatches = hasMatches || len(rule.Exception) > 0
					rule.Exception = getter.FilterMatchedExceptions(rule.Exception)
				}
				if hasMatches {
					control.SetStatus(opap.AllPolicies.Controls[control.GetID()])
				}
			}
			opap.emitExceptionMatchEvents(resource, t)
		}

		summarized = append(summarized, &t)

		// save changes
		opap.ResourcesResult[i] = t
	}

	// Compare completed verdicts, including resource-specific exceptions,
	// before the summary and score count a child alongside its controller.
	dropped := opap.representedControllerChildren()
	if len(dropped) > 0 {
		if opap.WebhookConfigurations != nil {
			for id := range dropped {
				if resource, ok := opap.GetResource(id); ok && resource != nil {
					opap.WebhookDeduplicatedSubjects = append(opap.WebhookDeduplicatedSubjects, webhookcoverage.SubjectFromResource(resource))
				}
			}
		}
		for id := range dropped {
			opap.RetainDeduplicatedVAPResource(id)
		}
		summarized = slices.DeleteFunc(summarized, func(result *resourcesresults.Result) bool {
			_, removed := dropped[result.ResourceID]
			return removed
		})
	}

	// summarize the resources in one batch: appending them one by one recounts every resource each time
	opap.Report.SummaryDetails.AppendResourceResults(summarized...)

	// manual controls have no resource results, so exceptions must be applied directly on the summary.
	manualControlMatches := applyExceptionsToManualControls(&opap.Report.SummaryDetails, opap.Exceptions, opap.clusterName, processor)

	// set result summary
	// map control to error
	controlToInfoMap := mapControlToInfo(opap.ResourceToControlsMap, opap.InfoMap, opap.Report.SummaryDetails.Controls)
	opap.Report.SummaryDetails.InitResourcesSummary(controlToInfoMap)

	if opap.AuditExceptions {
		opap.ExceptionAudit = buildExceptionAudit(loadedExceptions, opap.Exceptions, opap.ResourcesResult, opap.GetCatalog(), opap.AllPolicies, processor, manualControlMatches, &opap.Report.SummaryDetails)
		opap.untagExceptionAuditSources(originalExceptions)
	}

	// Keep the evaluated results and their resource identities available until
	// the audit has recorded each applied exception. They were already omitted
	// from the compliance summary above.
	if len(dropped) > 0 {
		opap.dropResourceIDs(dropped)
	}
}

// narrowExceptions drops the policies whose resources cannot match resource.
// SetExceptions compares every policy it is given with the resource again for
// each failed control, and most policies, such as the published ones for system
// components, name other resources.
func narrowExceptions(processor *exceptions.Processor, policies []armotypes.PostureExceptionPolicy, resource workloadinterface.IMetadata, controls []resourcesresults.ResourceAssociatedControl, clusterName string) []armotypes.PostureExceptionPolicy {
	// SetExceptions leaves passed controls alone, so it needs no policies here.
	if !slices.ContainsFunc(controls, func(control resourcesresults.ResourceAssociatedControl) bool {
		return !control.GetStatus(nil).IsPassed()
	}) {
		return nil
	}

	// A containerName exception on an RBAC subject depends on the containers a
	// finding's paths point at in any related object, which are not known here.
	if len(policies) == 0 || objectsenvelopes.GetObjectType(resource.GetObject()) == objectsenvelopes.TypeRegoResponseVectorObject {
		return policies
	}

	// Without a finding's paths, containerName is not compared with a container
	// list that fails to decode, although a path can still resolve to a container
	// in it. Leave such a resource to the check that knows the paths.
	workload := workloadinterface.NewWorkloadObj(resource.GetObject())
	if _, err := workload.GetContainers(); err != nil {
		return policies
	}
	if _, err := workload.GetInitContainers(); err != nil {
		return policies
	}

	var narrowed []armotypes.PostureExceptionPolicy
	for i := range policies {
		// One at a time: a policy is returned once per matching designator.
		if len(processor.GetResourceExceptions(policies[i:i+1], resource, clusterName)) > 0 {
			narrowed = append(narrowed, policies[i])
		}
	}
	if len(narrowed) == 0 {
		// SetExceptions also refreshes the control statuses, but does nothing
		// for an empty list. Keep one policy, which is known not to match.
		return policies[:1]
	}
	return narrowed
}

// untagExceptionAuditSources restores the original attributes on the active
// exceptions and on every copy attached to a rule result.
func (opap *OPAProcessor) untagExceptionAuditSources(originals []armotypes.PostureExceptionPolicy) {
	for i := range opap.Exceptions {
		untagExceptionAuditSource(&opap.Exceptions[i], originals)
	}
	for _, result := range opap.ResourcesResult {
		for ci := range result.AssociatedControls {
			rules := result.AssociatedControls[ci].ResourceAssociatedRules
			for ri := range rules {
				for ei := range rules[ri].Exception {
					untagExceptionAuditSource(&rules[ri].Exception[ei], originals)
				}
			}
		}
	}
}

// manualControlExceptionMatch records that exception matched controlID via the
// manual-control exception path, so buildExceptionAudit can count it as a match the
// same way it already counts a resource-backed one - manual controls never appear in
// opap.ResourcesResult, so without this the audit reports such an exception as unused
// even while it is actively suppressing the control.
type manualControlExceptionMatch struct {
	exception armotypes.PostureExceptionPolicy
	controlID string
}

// applyExceptionsToManualControls marks manual controls as passed+w/exceptions when
// an explicit exception exists for them. Updates both the top-level and per-framework
// control maps since manual controls produce no resource results for the normal exception loop.
// Returns the exceptions that matched a manual control, for exception-audit bookkeeping.
func applyExceptionsToManualControls(
	summaryDetails *reportsummary.SummaryDetails,
	exceptionPolicies []armotypes.PostureExceptionPolicy,
	clusterName string,
	processor *exceptions.Processor,
) []manualControlExceptionMatch {
	if len(exceptionPolicies) == 0 {
		return nil
	}

	var matches []manualControlExceptionMatch
	for i := range summaryDetails.Frameworks {
		framework := &summaryDetails.Frameworks[i]
		var names []string
		if framework.GetName() != "" {
			names = []string{framework.GetName()}
		}
		matches = append(matches, applyExceptionsToControlSummaries(framework.Controls, exceptionPolicies, clusterName, processor, names)...)
	}

	for controlID, ctrl := range summaryDetails.Controls {
		if ctrl.GetSubStatus() != apis.SubStatusManualReview {
			continue
		}
		found, allExcepted := false, true
		for _, framework := range summaryDetails.Frameworks {
			if occurrence, ok := framework.Controls[controlID]; ok {
				found = true
				allExcepted = allExcepted && occurrence.GetStatus().IsPassed() && occurrence.GetSubStatus() == apis.SubStatusException
			}
		}
		if !found {
			// Without framework context only framework-agnostic exceptions apply.
			controls := reportsummary.ControlSummaries{controlID: ctrl}
			matches = append(matches, applyExceptionsToControlSummaries(controls, exceptionPolicies, clusterName, processor, nil)...)
			summaryDetails.Controls[controlID] = controls[controlID]
		} else if allExcepted {
			ctrl.SetStatus(&apis.StatusInfo{InnerStatus: apis.StatusPassed, SubStatus: apis.SubStatusException})
			summaryDetails.Controls[controlID] = ctrl
		}
	}

	return matches
}

// applyExceptionsToControlSummaries updates manual controls in a single ControlSummaries map.
// Returns the exceptions that matched, for exception-audit bookkeeping.
func applyExceptionsToControlSummaries(
	controlSummaries reportsummary.ControlSummaries,
	exceptionPolicies []armotypes.PostureExceptionPolicy,
	clusterName string,
	processor *exceptions.Processor,
	frameworkNames []string,
) []manualControlExceptionMatch {
	var matches []manualControlExceptionMatch
	for controlID, ctrl := range controlSummaries {
		if ctrl.GetSubStatus() != apis.SubStatusManualReview {
			continue
		}

		matchingExceptions := matchingControlExceptions(exceptionPolicies, controlID, clusterName, processor, frameworkNames)
		if len(matchingExceptions) == 0 {
			continue
		}

		ctrl.SetStatus(&apis.StatusInfo{
			InnerStatus: apis.StatusPassed,
			SubStatus:   apis.SubStatusException,
		})
		controlSummaries[controlID] = ctrl

		for _, exception := range matchingExceptions {
			matches = append(matches, manualControlExceptionMatch{exception: exception, controlID: controlID})
		}
	}
	return matches
}

// requiresResourceMatch reports whether the designator has constraints
// (namespace, name, kind, labels, path, resourceID, WLID/WildWLID) that
// require a real workload — manual controls have none.
func requiresResourceMatch(designator identifiers.PortalDesignator) bool {
	if designator.WLID != "" || designator.WildWLID != "" {
		return true
	}
	return designator.GetNamespace() != "" ||
		designator.GetName() != "" ||
		designator.GetKind() != "" ||
		designator.GetPath() != "" ||
		designator.GetResourceID() != "" ||
		len(designator.GetLabels()) != 0
}

// filterExpiredExceptions removes exception policies whose ExpirationDate has passed.
// Policies with a nil ExpirationDate (no expiration) are kept.
func filterExpiredExceptions(exceptions []armotypes.PostureExceptionPolicy) []armotypes.PostureExceptionPolicy {
	if len(exceptions) == 0 {
		return exceptions
	}
	now := time.Now()
	var valid []armotypes.PostureExceptionPolicy
	for _, e := range exceptions {
		if e.ExpirationDate == nil || e.ExpirationDate.After(now) {
			valid = append(valid, e)
		}
	}
	return valid
}

const (
	skipControlsAnnotation = "kubescape.io/skip-controls"
	skipReasonAnnotation   = "kubescape.io/skip-reason"
	skipExpiryAnnotation   = "kubescape.io/skip-expiry"
)

// getAnnotation returns the value of a Kubernetes annotation from a workload.
// An annotation on the object's own metadata takes precedence over one on its
// pod template, which is where pod-level annotations are normally placed. It
// prefers the typed accessor when available, and falls back to a manual map
// inspection for non-workload implementations of IMetadata. The final bool
// reports whether a present value is a string; a present non-string value is
// still authoritative over the pod template.
func getAnnotation(obj workloadinterface.IMetadata, key string) (string, bool, bool) {
	if w, ok := obj.(interface {
		GetAnnotation(string) (string, bool)
	}); ok {
		if value, found := w.GetAnnotation(key); found {
			return value, true, true
		}
	}

	if value, found, valid := inspectAnnotation(obj.GetObject(), key, []string{"metadata", "annotations"}); found {
		return value, found, valid
	}

	podMetadata, ok := podTemplateMetadataPath(obj.GetApiVersion(), obj.GetKind())
	if !ok {
		return "", false, false
	}
	return inspectAnnotation(obj.GetObject(), key, append(podMetadata, "annotations"))
}

func inspectAnnotation(object map[string]any, key string, path []string) (string, bool, bool) {
	node := object
	for _, segment := range path {
		next, ok := node[segment].(map[string]any)
		if !ok {
			return "", false, false
		}
		node = next
	}
	raw, present := node[key]
	if !present {
		return "", false, false
	}
	value, ok := raw.(string)
	if !ok {
		// The key is present even though its value is invalid; report it as
		// found so a malformed top-level annotation still takes precedence.
		return "", true, false
	}
	return value, true, true
}

// parseControlList splits a comma-separated control ID list and trims whitespace.
func parseControlList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// inlineExceptionFromResource synthesises a PostureExceptionPolicy from the
// kubescape.io/skip-* annotations on a single resource.
func inlineExceptionFromResource(obj workloadinterface.IMetadata, clusterName string) []armotypes.PostureExceptionPolicy {
	raw, ok, valid := getAnnotation(obj, skipControlsAnnotation)
	if !ok || !valid || strings.TrimSpace(raw) == "" {
		return nil
	}

	controls := parseControlList(raw)
	if len(controls) == 0 {
		return nil
	}

	reason, _, _ := getAnnotation(obj, skipReasonAnnotation)
	expiry, expiryFound, expiryValid := getAnnotation(obj, skipExpiryAnnotation)

	var expirationDate *time.Time
	if expiryFound && !expiryValid {
		logger.L().Warning("ignoring kubescape.io/skip-expiry annotation: malformed timestamp; inline exception will not be created",
			helpers.String("resourceID", obj.GetID()),
			helpers.String("expiry", "<non-string>"))
		return nil
	}
	if expiry != "" {
		t, err := time.Parse(time.RFC3339, expiry)
		if err != nil {
			logger.L().Warning("ignoring kubescape.io/skip-expiry annotation: malformed timestamp; inline exception will not be created",
				helpers.String("resourceID", obj.GetID()),
				helpers.String("expiry", expiry),
				helpers.Error(err))
			return nil
		}
		expirationDate = &t
	}

	policies := make([]armotypes.PosturePolicy, 0, len(controls))
	for _, c := range controls {
		policies = append(policies, armotypes.PosturePolicy{ControlID: c})
	}

	// The exceptions processor matches designator attributes as anchored
	// regular expressions. These values are the resource's own literal
	// identity, so they must be quoted: a name containing a regex
	// metacharacter (a dot is legal in an RFC 1123 subdomain) would otherwise
	// also suppress the annotated control on sibling resources whose names
	// differ only where that metacharacter sits.
	attrs := map[string]string{}
	if name := obj.GetName(); name != "" {
		attrs["name"] = regexp.QuoteMeta(name)
	}
	if kind := obj.GetKind(); kind != "" {
		attrs["kind"] = regexp.QuoteMeta(kind)
	}
	if ns := obj.GetNamespace(); ns != "" {
		attrs["namespace"] = regexp.QuoteMeta(ns)
	}
	if id := obj.GetID(); id != "" {
		attrs["resourceID"] = regexp.QuoteMeta(id)
	}

	var reasonPtr *string
	if reason != "" {
		reasonPtr = &reason
	}

	return []armotypes.PostureExceptionPolicy{{
		PortalBase: armotypes.PortalBase{
			Name: "inline-" + obj.GetID(),
		},
		PolicyType:      "postureExceptionPolicy",
		PosturePolicies: policies,
		Resources: []identifiers.PortalDesignator{{
			DesignatorType: identifiers.DesignatorAttributes,
			Attributes:     attrs,
		}},
		Reason:         reasonPtr,
		ExpirationDate: expirationDate,
		Actions:        []armotypes.PostureExceptionPolicyActions{armotypes.Disable},
	}}
}

// gatherInlineExceptions scans all collected resources and returns exception
// policies synthesised from their kubescape.io/skip-* annotations.
func (opap *OPAProcessor) gatherInlineExceptions() []armotypes.PostureExceptionPolicy {
	serviceAccounts := map[string]int{}
	opap.GetCatalog().ForEach(func(_ string, resource workloadinterface.IMetadata) bool {
		if resource != nil && isCoreServiceAccount(resource) {
			serviceAccounts[serviceAccountIdentity(resource)]++
		}
		return true
	})

	var exceptions []armotypes.PostureExceptionPolicy
	opap.GetCatalog().ForEach(func(_ string, resource workloadinterface.IMetadata) bool {
		if resource == nil {
			return true
		}
		policies := inlineExceptionFromResource(resource, opap.clusterName)
		if len(policies) > 0 && isCoreServiceAccount(resource) {
			policies = withSubjectScope(policies, resource, serviceAccounts[serviceAccountIdentity(resource)])
		}
		exceptions = append(exceptions, policies...)
		return true
	})
	return exceptions
}

func isCoreServiceAccount(obj workloadinterface.IMetadata) bool {
	return obj.GetKind() == "ServiceAccount" && obj.GetApiVersion() == "v1"
}

func serviceAccountIdentity(obj workloadinterface.IMetadata) string {
	return obj.GetNamespace() + "/" + obj.GetName()
}

// withSubjectScope lets the exception of an annotated ServiceAccount cover the
// RBAC findings reported against it.
//
// The RBAC controls report a ServiceAccount subject under a composite ID made
// from the binding and the role, not the ServiceAccount's own ID, so the
// resourceID pin of the exception never matches those findings. The subject
// carries only a kind, a name, a namespace and an API group, and no source
// file, so it can be matched by identity only. That is safe when exactly one
// scanned ServiceAccount has that identity: the annotation cannot be mistaken
// for one on another file, so that identity selects the annotated object itself
// as well as its subject findings, and the findings on any other object stay
// pinned to their own resource. When the same ServiceAccount is declared more than once
// (alternative configurations scanned together), or when it has no name or
// namespace to match by, the exception keeps covering only the annotated
// object itself.
func withSubjectScope(policies []armotypes.PostureExceptionPolicy, obj workloadinterface.IMetadata, declarations int) []armotypes.PostureExceptionPolicy {
	if obj.GetName() == "" || obj.GetNamespace() == "" {
		return policies
	}
	if declarations != 1 {
		logger.L().Warning("a kubescape.io/skip-controls annotation on a ServiceAccount covers only that object, because the same ServiceAccount is declared more than once",
			helpers.String("namespace", obj.GetNamespace()),
			helpers.String("name", obj.GetName()))
		return policies
	}
	subject := identifiers.PortalDesignator{
		DesignatorType: identifiers.DesignatorAttributes,
		Attributes: map[string]string{
			"kind":                        "ServiceAccount",
			"name":                        regexp.QuoteMeta(obj.GetName()),
			"namespace":                   regexp.QuoteMeta(obj.GetNamespace()),
			identifiers.AttributeApiGroup: "",
		},
	}
	// The subject designator replaces the resourceID pin instead of joining it:
	// with a single declaration it identifies the annotated object just as
	// exactly, and two designators matching the same finding would be counted
	// twice by the exception audit.
	for i := range policies {
		policies[i].Resources = []identifiers.PortalDesignator{subject}
	}
	return policies
}

// matchingControlExceptions returns the exception policies that explicitly target
// controlID with a cluster-or-global-only designator matching clusterName. An exception
// object is returned at most once even if more than one of its PosturePolicies matches.
func matchingControlExceptions(exceptionPolicies []armotypes.PostureExceptionPolicy, controlID, clusterName string, processor *exceptions.Processor, frameworkNames []string) []armotypes.PostureExceptionPolicy {
	var matches []armotypes.PostureExceptionPolicy
policyLoop:
	for _, policy := range exceptionPolicies {
		// Filter tuples together, but return the original policy so audit identity
		// and metadata do not depend on which framework matched it.
		filtered := exceptions.FilterExceptionsByFrameworks([]armotypes.PostureExceptionPolicy{policy}, frameworkNames, controlID, "")
		if len(filtered) == 0 {
			continue
		}
		for _, pp := range filtered[0].PosturePolicies {
			if !processor.RegexCompareControlID(pp.ControlID, controlID) {
				continue
			}
			// no resources = no scope constraint, matches any cluster
			if len(policy.Resources) == 0 {
				matches = append(matches, policy)
				continue policyLoop
			}
			for _, resource := range policy.Resources {
				if requiresResourceMatch(resource) {
					continue
				}
				if processor.MatchesCluster(&resource, clusterName) {
					matches = append(matches, policy)
					continue policyLoop
				}
			}
		}
	}
	return matches
}

func mapControlToInfo(mapResourceToControls map[string][]string, infoMap map[string]apis.StatusInfo, controlSummary reportsummary.ControlSummaries) map[string]apis.StatusInfo {
	controlToInfoMap := make(map[string]apis.StatusInfo)
	for resource, statusInfo := range infoMap {
		controlIDs := mapResourceToControls[resource]
		for _, controlID := range controlIDs {
			ctrl := controlSummary.GetControl(reportsummary.EControlCriteriaID, controlID)
			if ctrl != nil {
				resources := ctrl.NumberOfResources()
				// Check that there are no K8s resources too
				if isEmptyResources(resources) {
					controlToInfoMap[controlID] = statusInfo
				}
			}

		}
	}
	return controlToInfoMap
}

func isEmptyResources(counters reportsummary.ICounters) bool {
	return counters.Failed() == 0 && counters.Skipped() == 0 && counters.Passed() == 0
}

// indexedObject is one resolved object in a resourceGroupIndex. kind is cached
// so matching does not re-read it, and ordinal is the object's slot in the
// index's de-duplicated ID space.
type indexedObject struct {
	object  workloadinterface.IMetadata
	kind    string
	ordinal int
}

// resourceGroup is one collected GVR key, parsed, with the objects under it.
type resourceGroup struct {
	group    string
	version  string
	resource string
	objects  []indexedObject
}

// resourceGroupIndex holds a scope's resources ready for matching: GVR keys
// parsed and sorted, IDs resolved to objects, ordinals assigned.
//
// Matching runs once per rule per scope, but none of that work depends on the
// rule, and a scope's resources do not change during a scan. Doing it per call
// made it the scan's dominant source of allocations on large clusters, so it is
// done once per scope instead (see newEvaluationScope).
type resourceGroupIndex struct {
	groups []resourceGroup
	// objectCount is the number of distinct objects, sizing the emitted bitset.
	objectCount int
	// podTemplates holds the objects with a Pod template of a kind that policies
	// don't name, in index order (see cautils.HasPodTemplate).
	podTemplates []workloadinterface.IMetadata
}

// newResourceGroupIndex parses and sorts a scope's GVR keys and resolves the IDs
// under them. Keys are sorted raw, the order the match loop used to establish,
// so a rule's input array keeps the same resource ordering. An ID that
// allResources does not hold is dropped, as the per-match lookup used to.
func newResourceGroupIndex(k8sResources cautils.K8SResources, allResources map[string]workloadinterface.IMetadata) resourceGroupIndex {
	keys := make([]string, 0, len(k8sResources))
	for key := range k8sResources {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	index := resourceGroupIndex{groups: make([]resourceGroup, 0, len(keys))}
	// One ID can be collected under several GVR keys, so ordinals are assigned
	// per ID rather than per slot, keeping the dedup in getKubernetesObjects.
	ordinals := make(map[string]int)

	for _, key := range keys {
		// Match the collected GVR keys directly. Re-resolving policy matches
		// through k8s-interface here would make file scans depend on its
		// discovery snapshot again and would lose manifest versions that the
		// snapshot does not contain.
		group, version, resource := k8sinterface.StringToResourceGroup(key)
		ids := k8sResources[key]

		objects := make([]indexedObject, 0, len(ids))
		for _, id := range ids {
			object, ok := allResources[id]
			if !ok || object == nil {
				continue
			}
			ordinal, seen := ordinals[id]
			if !seen {
				ordinal = index.objectCount
				ordinals[id] = ordinal
				index.objectCount++
				if cautils.HasPodTemplate(object.GetObject()) {
					index.podTemplates = append(index.podTemplates, object)
				}
			}
			objects = append(objects, indexedObject{
				object:  object,
				kind:    object.GetKind(),
				ordinal: ordinal,
			})
		}

		index.groups = append(index.groups, resourceGroup{
			group:    group,
			version:  version,
			resource: resource,
			objects:  objects,
		})
	}

	return index
}

// getKubernetesObjects returns the objects of a single scope that the rule
// matches, in match-declaration order. Callers evaluate one scope at a time,
// so no per-namespace bucketing happens here: the caller's batch already is
// the bucket (see cautils.PartitionResources).
func getKubernetesObjects(index resourceGroupIndex, match []reporthandling.RuleMatchObjects) []workloadinterface.IMetadata {
	k8sObjects := []workloadinterface.IMetadata{}
	// A match block often names the same object under several combinations, so
	// emitted objects are tracked by ordinal to keep the input free of
	// duplicates. Allocated on first emission: most rules match nothing in a
	// given scope, and those must not pay for a buffer sized to the index.
	var emitted []bool

	for m := range match {
		mt := &match[m]
		for _, groups := range mt.APIGroups {
			for _, version := range mt.APIVersions {
				for _, resource := range mt.Resources {
					for g := range index.groups {
						group := &index.groups[g]
						if !matchesKubernetesObjectValue(groups, group.group) || !matchesKubernetesObjectValue(version, group.version) {
							continue
						}

						directResourceMatch := resource == "*" || strings.EqualFold(resource, group.resource)
						for i := range group.objects {
							object := &group.objects[i]
							if len(emitted) != 0 && emitted[object.ordinal] {
								continue
							}
							if !directResourceMatch && !strings.EqualFold(resource, object.kind) {
								continue
							}
							if emitted == nil {
								emitted = make([]bool, index.objectCount)
							}
							k8sObjects = append(k8sObjects, object.object)
							emitted[object.ordinal] = true
						}
					}
				}
			}
		}
	}

	return k8sObjects
}

func matchesKubernetesObjectValue(policyValue, objectValue string) bool {
	if policyValue == "*" || policyValue == objectValue {
		return true
	}
	return policyValue == "core" && objectValue == ""
}

// matchesRuleObjects reports whether a resource identified by group, version, resource, and kind
// matches any RuleMatchObjects block.
func matchesRuleObjects(group, version, resource, kind string, matchers []reporthandling.RuleMatchObjects) bool {
	for m := range matchers {
		mt := &matchers[m]
		groupMatch := false
		for _, g := range mt.APIGroups {
			if matchesKubernetesObjectValue(g, group) {
				groupMatch = true
				break
			}
		}
		if !groupMatch {
			continue
		}

		versionMatch := false
		for _, v := range mt.APIVersions {
			if matchesKubernetesObjectValue(v, version) {
				versionMatch = true
				break
			}
		}
		if !versionMatch {
			continue
		}

		for _, r := range mt.Resources {
			if r == "*" || strings.EqualFold(r, resource) || strings.EqualFold(r, kind) {
				return true
			}
		}
	}
	return false
}

// controlHasMatcherEvidence reports whether control declares at least one rule and
// every rule declares at least one Match or DynamicMatch object with non-empty
// APIGroups, APIVersions, and Resources fields.
func controlHasMatcherEvidence(control *reporthandling.Control) bool {
	if control == nil || len(control.Rules) == 0 {
		return false
	}
	for i := range control.Rules {
		hasMatch := false
		for _, m := range control.Rules[i].Match {
			if len(m.APIGroups) > 0 && len(m.APIVersions) > 0 && len(m.Resources) > 0 {
				hasMatch = true
				break
			}
		}
		if !hasMatch {
			for _, m := range control.Rules[i].DynamicMatch {
				if len(m.APIGroups) > 0 && len(m.APIVersions) > 0 && len(m.Resources) > 0 {
					hasMatch = true
					break
				}
			}
		}
		if !hasMatch {
			return false
		}
	}
	return true
}

// compileWholeClusterMatchers extracts the union of RuleMatchObjects across all
// rules and dynamic rules of wholeClusterControlIDs.
func compileWholeClusterMatchers(policies *cautils.Policies, wholeClusterControlIDs []string) []reporthandling.RuleMatchObjects {
	if policies == nil || len(wholeClusterControlIDs) == 0 {
		return nil
	}
	var matchers []reporthandling.RuleMatchObjects
	for _, id := range wholeClusterControlIDs {
		ctrl, ok := policies.Controls[id]
		if !ok {
			continue
		}
		for i := range ctrl.Rules {
			matchers = append(matchers, ctrl.Rules[i].Match...)
			matchers = append(matchers, ctrl.Rules[i].DynamicMatch...)
		}
	}
	return matchers
}

// filterProjectedBatch creates a new ResourceBatch containing only the resources
// matching matchers from sourceK8s, sourceExternal, and sourceAll.
func filterProjectedBatch(sourceK8s cautils.K8SResources, sourceExternal cautils.ExternalResources, sourceAll map[string]workloadinterface.IMetadata, matchers []reporthandling.RuleMatchObjects) *cautils.ResourceBatch {
	batch := cautils.NewResourceBatch(cautils.ClusterScope)
	appendProjectedResources(sourceK8s, sourceExternal, sourceAll, matchers, batch)
	return batch
}

// appendProjectedResources filters resources from sourceK8s and sourceExternal against matchers
// and appends matching entries to target batch. Workloads with a Pod template are always
// kept, because rules can check them without naming their kind.
func appendProjectedResources(sourceK8s cautils.K8SResources, sourceExternal cautils.ExternalResources, sourceAll map[string]workloadinterface.IMetadata, matchers []reporthandling.RuleMatchObjects, target *cautils.ResourceBatch) {
	if target == nil || len(matchers) == 0 {
		return
	}
	for key, ids := range sourceK8s {
		group, version, resource := k8sinterface.StringToResourceGroup(key)
		for _, id := range ids {
			obj, ok := sourceAll[id]
			if !ok || obj == nil {
				continue
			}
			if matchesRuleObjects(group, version, resource, obj.GetKind(), matchers) || cautils.HasPodTemplate(obj.GetObject()) {
				target.K8SResources[key] = append(target.K8SResources[key], id)
				target.AllResources[id] = obj
			}
		}
	}
	for key, ids := range sourceExternal {
		group, version, resource := k8sinterface.StringToResourceGroup(key)
		for _, id := range ids {
			obj, ok := sourceAll[id]
			if !ok || obj == nil {
				continue
			}
			if matchesRuleObjects(group, version, resource, obj.GetKind(), matchers) {
				target.ExternalResources[key] = append(target.ExternalResources[key], id)
				target.AllResources[id] = obj
			}
		}
	}
}

func getRuleDependencies(ctx context.Context) (map[string]string, error) {
	modules := resources.LoadRegoModules()
	// OPA type-checks even unused modules. This API client uses http.send,
	// which is unavailable to control Rego.
	delete(modules, "kubernetes.api.client")
	if len(modules) == 0 {
		logger.L().Ctx(ctx).Warning("failed to load rule dependencies")
	}
	return modules, nil
}

// cleanProcessedResource strips sensitive and oversized fields (such as managedFields,
// last-applied-configuration, and sensitive data/env values via removeData) from obj as soon
// as its OPA rule evaluation is completed, bounding heap footprint during large cluster scans.
// When ShowSecrets is enabled, it first captures the unredacted values for failing DeletePath
// and ReviewPath entries so evidence printers can display them while keeping raw resources scrubbed.
// It is thread-safe and idempotent; each distinct resource object is cleaned at most once.
func (opap *OPAProcessor) cleanProcessedResource(resourceID string, res workloadinterface.IMetadata) {
	if res == nil {
		return
	}
	opap.cleanedResourcesMu.Lock()
	if opap.cleanedResources == nil {
		opap.cleanedResources = make(map[string]workloadinterface.IMetadata)
	}
	if cleaned, ok := opap.cleanedResources[resourceID]; ok && cleaned == res {
		opap.cleanedResourcesMu.Unlock()
		return
	}
	opap.cleanedResources[resourceID] = res
	opap.cleanedResourcesMu.Unlock()

	if opap.ShowSecrets {
		opap.preserveEvidenceValues(resourceID, res)
	}

	refs := map[string]map[string]map[string]struct{}{}
	if objectsenvelopes.IsTypeRegoResponseVector(res.GetObject()) {
		// A related object's reference-backed env var names are kept per
		// object, so --hide can still anonymize them once removeData has
		// cleared their references.
		for path, refsByContainer := range removeRelatedObjectsData(res.GetObject()) {
			refs[cautils.RelatedObjectEnvVarSecretRefsKey(resourceID, path)] = refsByContainer
		}
	} else if refsByContainer := removeData(res); len(refsByContainer) > 0 {
		refs[resourceID] = refsByContainer
	}
	if len(refs) > 0 {
		opap.mu.Lock()
		if opap.EnvVarSecretRefs == nil {
			opap.EnvVarSecretRefs = make(map[string]map[string]map[string]struct{})
		}
		for key, refsByContainer := range refs {
			opap.EnvVarSecretRefs[key] = refsByContainer
		}
		opap.mu.Unlock()
	}
}

// preserveEvidenceValues extracts and records unredacted string values for the
// DeletePath and ReviewPath fields of resourceID's evaluated controls before
// removeData scrubs the resource in place. Metadata identifier and parent paths
// (such as metadata.name, metadata["name"], metadata) are never scrubbed and are
// excluded so their values cannot leak past anonymization.
func (opap *OPAProcessor) preserveEvidenceValues(resourceID string, res workloadinterface.IMetadata) {
	if opap.OPASessionObj == nil || res == nil {
		return
	}
	opap.mu.Lock()
	result, ok := opap.ResourcesResult[resourceID]
	opap.mu.Unlock()
	if !ok || len(result.AssociatedControls) == 0 {
		return
	}

	var paths []string
	seen := make(map[string]struct{})
	addPath := func(p string) {
		if p == "" || pathparse.ClassifyMetadataPath(p) != pathparse.PathKindOther || pathparse.IsEnvVarNamePath(p) {
			return
		}
		if _, exists := seen[p]; exists {
			return
		}
		seen[p] = struct{}{}
		paths = append(paths, p)
	}
	for i := range result.AssociatedControls {
		ctrl := &result.AssociatedControls[i]
		for j := range ctrl.ResourceAssociatedRules {
			rule := &ctrl.ResourceAssociatedRules[j]
			for k := range rule.Paths {
				addPath(rule.Paths[k].DeletePath)
				addPath(rule.Paths[k].ReviewPath)
			}
		}
	}
	if len(paths) == 0 {
		return
	}

	obj := pathparse.NormalizeForPathExtraction(res.GetObject())
	var captured map[string]string
	for _, p := range paths {
		if val, isStructured, found := pathparse.ExtractRawValueResolved(obj, p); found {
			if isStructured && !pathparse.IsPayloadPath(p) && pathparse.HasObjectMetaIdentifiers(val) {
				continue
			}
			if captured == nil {
				captured = make(map[string]string, len(paths))
			}
			captured[p] = val
		}
	}
	if len(captured) == 0 {
		return
	}

	opap.cleanedResourcesMu.Lock()
	if opap.PreservedEvidenceValues == nil {
		opap.PreservedEvidenceValues = make(map[string]map[string]string)
	}
	existing := opap.PreservedEvidenceValues[resourceID]
	if existing == nil {
		opap.PreservedEvidenceValues[resourceID] = captured
	} else {
		for k, v := range captured {
			existing[k] = v
		}
	}
	opap.cleanedResourcesMu.Unlock()
}

func (opap *OPAProcessor) isResourceCleaned(resourceID string) bool {
	opap.cleanedResourcesMu.Lock()
	defer opap.cleanedResourcesMu.Unlock()
	if opap.cleanedResources == nil {
		return false
	}
	_, ok := opap.cleanedResources[resourceID]
	return ok
}

// removeData strips sensitive data from obj before it reaches results
// handling. For a Pod-shaped workload, it also returns, per container name,
// the names of that container's env vars that had a ValueFrom reference
// (SecretKeyRef, ConfigMapKeyRef, FieldRef, or ResourceFieldRef) before that
// reference was cleared — never the reference target itself, never the
// value, only the env var's own name. The anonymizer needs that name to keep
// anonymizing reference-backed env var names under --hide/--encrypt after
// this function has already cleared the reference it would otherwise
// inspect. Keyed by container name rather than merged across the whole pod,
// since a name shared by an ordinary env var in one container and a
// reference-backed one in another must not anonymize the ordinary one.
func removeData(obj workloadinterface.IMetadata) map[string]map[string]struct{} {
	if objectsenvelopes.IsTypeRegoResponseVector(obj.GetObject()) {
		removeRelatedObjectsData(obj.GetObject())
		return nil
	}
	if !k8sinterface.IsTypeWorkload(obj.GetObject()) {
		return nil // remove data only from kubernetes objects
	}
	workload := workloadinterface.NewWorkloadObj(obj.GetObject())
	redactAnnotations(workload)
	switch workload.GetKind() {
	case "Secret":
		removeSecretData(workload)
		return nil
	case "ConfigMap":
		removeConfigMapData(workload)
		return nil
	default:
		return removePodData(workload)
	}
}

// RedactForReport cleans obj in place as a scanned resource is cleaned before
// it is written to the report: secret values and references are masked, and
// pod containers are rewritten through their Kubernetes types, which adds
// fields such as an empty "resources" and canonicalizes quantities. Code that
// compares a freshly built object with a report resource must clean it the
// same way first, or every such difference reads as a mismatch.
func RedactForReport(obj map[string]any) {
	if obj == nil {
		return
	}
	removeData(workloadinterface.NewWorkloadObj(obj))
}

// removeRelatedObjectsData cleans the objects a RegoResponseVectorObject
// carries under relatedObjects, such as the Service that exposes a workload or
// the roles and bindings of an RBAC subject. They are copies made by the rule,
// not the catalog's own objects, and are written to the report with the
// vector, so each is cleaned as removeData cleans a reported object. Rules
// attach either one object or a list of them, and a related object may itself
// be a vector.
//
// It returns the reference-backed env var names removeData found in each
// related object, keyed by the object's path within the vector (see
// cautils.ForEachRelatedObject), so that same-named containers of two related
// objects stay apart.
func removeRelatedObjectsData(vector map[string]any) map[string]map[string]map[string]struct{} {
	refs := map[string]map[string]map[string]struct{}{}
	_ = cautils.ForEachRelatedObject(vector, func(path string, object map[string]any) error {
		if objectsenvelopes.IsTypeRegoResponseVector(object) {
			for nested, refsByContainer := range removeRelatedObjectsData(object) {
				refs[cautils.JoinRelatedObjectPath(path, nested)] = refsByContainer
			}
			return nil
		}
		if refsByContainer := removeData(workloadinterface.NewWorkloadObj(object)); len(refsByContainer) > 0 {
			refs[path] = refsByContainer
		}
		return nil
	})
	return refs
}

func removeConfigMapData(workload workloadinterface.IWorkload) {
	workload.RemoveAnnotation("kubectl.kubernetes.io/last-applied-configuration")
	workloadinterface.RemoveFromMap(workload.GetObject(), "metadata", "managedFields")
	overrideSensitiveData(workload)
	overrideMapField(workload, "binaryData")
}

func overrideSensitiveData(workload workloadinterface.IWorkload) {
	overrideMapField(workload, "data")
}

func overrideStringData(workload workloadinterface.IWorkload) {
	overrideMapField(workload, "stringData")
}

func overrideMapField(workload workloadinterface.IWorkload, field string) {
	dataInterface, ok := workloadinterface.InspectMap(workload.GetObject(), field)
	if !ok {
		return
	}
	data, ok := dataInterface.(map[string]any)
	if !ok {
		return
	}
	for key := range data {
		workloadinterface.SetInMap(workload.GetObject(), []string{field}, key, "XXXXXX")
	}
}

func removeSecretData(workload workloadinterface.IWorkload) {
	workload.RemoveAnnotation("kubectl.kubernetes.io/last-applied-configuration")
	workloadinterface.RemoveFromMap(workload.GetObject(), "metadata", "managedFields")
	overrideSensitiveData(workload)
	overrideStringData(workload)
}

func removePodData(workload workloadinterface.IWorkload) map[string]map[string]struct{} {
	workload.RemoveAnnotation("kubectl.kubernetes.io/last-applied-configuration")
	workloadinterface.RemoveFromMap(workload.GetObject(), "metadata", "managedFields")
	workloadinterface.RemoveFromMap(workload.GetObject(), "status")
	redactVolumes(workload)

	var refsByContainer map[string]map[string]struct{}
	addRefsByContainer := func(byContainer map[string]map[string]struct{}) {
		if len(byContainer) == 0 {
			return
		}
		if refsByContainer == nil {
			refsByContainer = make(map[string]map[string]struct{}, len(byContainer))
		}
		// Container names are unique across containers/initContainers/
		// ephemeralContainers within one pod (enforced by the API server),
		// so a name collision here would mean two container lists disagree
		// about who owns that name -- not something to silently merge.
		for name, refs := range byContainer {
			refsByContainer[name] = refs
		}
	}

	obj, kind := workload.GetObject(), workload.GetKind()

	// containers
	if containers, err := podContainers[corev1.Container](obj, kind, "containers"); err == nil && len(containers) > 0 {
		addRefsByContainer(removeContainersData(containers))
		workloadinterface.SetInMap(obj, podSpecPath(kind), "containers", containers)
	}

	// init containers
	if initContainers, err := podContainers[corev1.Container](obj, kind, "initContainers"); err == nil && len(initContainers) > 0 {
		addRefsByContainer(removeContainersData(initContainers))
		workloadinterface.SetInMap(obj, podSpecPath(kind), "initContainers", initContainers)
	}

	// ephemeral containers
	if ephemeralContainers, err := podContainers[corev1.EphemeralContainer](obj, kind, "ephemeralContainers"); err == nil && len(ephemeralContainers) > 0 {
		addRefsByContainer(removeEphemeralContainersData(ephemeralContainers))
		workloadinterface.SetInMap(obj, podSpecPath(kind), "ephemeralContainers", ephemeralContainers)
	}

	return refsByContainer
}

// redactEnvFrom drops the Secret and ConfigMap references of an envFrom list and
// leaves one reference-free entry marked with the redaction placeholder, so a
// container that had envFrom is still recognisable as redacted in the report.
// Without it a container using only envFrom ends up with no envFrom and no env,
// and kubescape fix cannot tell its manifest is incomplete.
func redactEnvFrom(envFrom []corev1.EnvFromSource) []corev1.EnvFromSource {
	if len(envFrom) == 0 {
		return nil
	}
	return []corev1.EnvFromSource{{Prefix: redactedValue}}
}

// removeContainersData clears each env var's value and reference, returning, per
// container name, the names of that container's env vars that had a reference
// before it was cleared.
func removeContainersData(containers []corev1.Container) map[string]map[string]struct{} {
	var refsByContainer map[string]map[string]struct{}
	for i := range containers {
		refsByContainer = removeContainerData(&containers[i], refsByContainer)
	}
	return refsByContainer
}

// removeEphemeralContainersData mirrors removeContainersData for ephemeral containers.
func removeEphemeralContainersData(containers []corev1.EphemeralContainer) map[string]map[string]struct{} {
	var refsByContainer map[string]map[string]struct{}
	for i := range containers {
		refsByContainer = removeContainerData((*corev1.Container)(&containers[i].EphemeralContainerCommon), refsByContainer)
	}
	return refsByContainer
}

// removeContainerData clears one container's data in place and adds the names of
// its env vars that had a reference to refsByContainer, which may be nil.
func removeContainerData(container *corev1.Container, refsByContainer map[string]map[string]struct{}) map[string]map[string]struct{} {
	var refs map[string]struct{}
	for j := range container.Env {
		if container.Env[j].ValueFrom != nil {
			if refs == nil {
				refs = make(map[string]struct{})
			}
			refs[container.Env[j].Name] = struct{}{}
		}
		container.Env[j].Value = "XXXXXX"
		container.Env[j].ValueFrom = nil
	}
	container.EnvFrom = redactEnvFrom(container.EnvFrom)
	redactContainerSecrets(container.Command, container.Args, container.Lifecycle,
		container.LivenessProbe, container.ReadinessProbe, container.StartupProbe)
	if len(refs) > 0 {
		if refsByContainer == nil {
			refsByContainer = make(map[string]map[string]struct{})
		}
		refsByContainer[container.Name] = refs
	}
	return refsByContainer
}

func ruleData(rule *reporthandling.PolicyRule) string {
	return rule.Rule
}

func ruleEnumeratorData(rule *reporthandling.PolicyRule) string {
	return rule.ResourceEnumerator
}

// inEnumeratedScope reports whether a failed resource may be reported, given
// the enumerator's reporting-scope restriction built in processRuleOnScope. A
// nil scope means unrestricted. A RegoResponseVectorObject is never checked
// against it: its GetID is a composite of its own fields, not the underlying
// resource's ID, so it can never legitimately match an enumeratedIDs entry
// (which only ever holds real, stable-ID objects) - restricting it would just
// drop every vector-reported failure, enumerator or not.
func inEnumeratedScope(enumeratedIDs map[string]struct{}, failedResource workloadinterface.IMetadata, id string) bool {
	if enumeratedIDs == nil {
		return true
	}
	if objectsenvelopes.GetObjectType(failedResource.GetObject()) == objectsenvelopes.TypeRegoResponseVectorObject {
		return true
	}
	_, inScope := enumeratedIDs[id]
	return inScope
}

// Control filtering (--skip-controls/--include-controls) lives in cautils so
// both the evaluation phase (here) and the collection phase (resourcehandler,
// which scopes host-gap coverage to effective selected-control dependencies)
// share one implementation. The unexported names below delegate to it so
// existing callers and tests keep working unchanged.
var (
	errIncludeControlsNoMatch = cautils.ErrIncludeControlsNoMatch
	errNoControlsAfterFilter  = cautils.ErrNoControlsAfterFilter
)

func controlIdentifiers(control *reporthandling.Control) []string {
	return cautils.ControlIdentifiers(control)
}

func filterFrameworkControls(frameworks []reporthandling.Framework, skip, include []string) ([]reporthandling.Framework, error) {
	return cautils.FilterFrameworkControls(frameworks, skip, include)
}
