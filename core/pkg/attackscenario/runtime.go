package attackscenario

import (
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attackpath"
	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
)

// ProviderReadiness reports whether a Kubescape-native fact provider can make
// complete decisions from the already-collected scan session. It never causes
// additional Kubernetes API requests.
type ProviderReadiness struct {
	Provider string `json:"provider"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
}

const (
	ProviderReady       = "READY"
	ProviderUnavailable = "UNAVAILABLE"
	// This is a coarse emergency ceiling at the untrusted session boundary.
	// Provider-specific limits remain much smaller; keeping this ceiling high
	// prevents an unrelated large-but-bounded inventory from hiding a later
	// conclusive match while still rejecting million-entry snapshots before any
	// adapter duplicates or indexes them.
	maxAttackScenarioResources           = 1 << 16
	maxAttackScenarioResourceObjectNodes = 1 << 18
	maxAttackScenarioResourceObjectDepth = 128
	// A minimal Kubernetes identity has apiVersion, kind, metadata, and
	// metadata.name map entries. This session-wide budget therefore admits the
	// maximum resource count when every object is minimal, while bounding the
	// aggregate traversal and adapter input before CollectInputs materializes it.
	maxAttackScenarioResourceObjectTotalNodes  = maxAttackScenarioResources * 4
	maxAttackScenarioRBACBindingSubjectEntries = 16384

	// Direct escalation can expand named targets into one edge each. Bound the
	// already-decoded RBAC input before invoking rbacgraph so one exceptionally
	// wide rule cannot amplify into an unbounded temporary edge slice.
	maxAttackScenarioRBACEscalationNodes = 16384
	maxAttackScenarioRBACDomainSubjects  = 16384
	maxAttackScenarioDomainEntries       = 16384
	maxRBACNameLimitedEvidence           = 16
	maxRBACResourceNamesPerEvidenceItem  = 16
)

type gvrRequirement struct{ group, resource string }

var (
	rbacRequirements = []gvrRequirement{
		{"rbac.authorization.k8s.io", "roles"},
		{"rbac.authorization.k8s.io", "clusterroles"},
		{"rbac.authorization.k8s.io", "rolebindings"},
		{"rbac.authorization.k8s.io", "clusterrolebindings"},
	}
	serviceAccountRequirement = gvrRequirement{"", "serviceaccounts"}
	serviceRequirement        = gvrRequirement{"", "services"}
	podRequirement            = gvrRequirement{"", "pods"}
	namespaceRequirement      = gvrRequirement{"", "namespaces"}
	ingressRequirement        = gvrRequirement{"networking.k8s.io", "ingresses"}
	networkPolicyRequirement  = gvrRequirement{"networking.k8s.io", "networkpolicies"}
	crdRequirement            = gvrRequirement{"apiextensions.k8s.io", "customresourcedefinitions"}
	httpRouteRequirement      = gvrRequirement{"gateway.networking.k8s.io", "httproutes"}
	grpcRouteRequirement      = gvrRequirement{"gateway.networking.k8s.io", "grpcroutes"}
	referenceGrantRequirement = gvrRequirement{"gateway.networking.k8s.io", "referencegrants"}
)

// KubescapeRuntime adapts a completed OPASessionObj to the generic #49
// Provider and Binder interfaces. Construction is pure: it only indexes the
// immutable objects already present in the session.
type KubescapeRuntime struct {
	session                    *cautils.OPASessionObj
	resources                  map[string]workloadinterface.IMetadata
	inventoryUnavailableReason string
	inputs                     attackpath.Inputs
	rbac                       *rbacgraph.Index
	rbacUnavailableReason      string
	network                    *networkpolicy.Index
	networkErrs                []error
	tokenBindings              map[string]attackpath.ServiceAccountBinding
	readiness                  map[string]ProviderReadiness
	vulnerabilities            VulnerabilitySource
	scanInfo                   *cautils.ScanInfo
	podInventoryComplete       bool
}

type RuntimeInputs struct {
	Vulnerabilities VulnerabilitySource
	// ScanInfo describes the collection scope that produced session. It is
	// required for conclusive negative results; a missing or filtered scope
	// keeps affected providers unavailable instead of treating absence as FALSE.
	ScanInfo *cautils.ScanInfo
	// PodInventoryComplete is an explicit assertion by the caller that the
	// session retained every Pod returned by collection, including Pods owned by
	// workload controllers. A successful Pod LIST alone is insufficient because
	// the legacy collector can discard owned Pods before populating AllResources.
	PodInventoryComplete bool
}

// NewKubescapeRuntime creates the provider and binder used by Evaluate. The
// returned runtime performs no collection and is safe to construct even for a
// nil or incomplete session; affected facts then return UNKNOWN.
func NewKubescapeRuntime(session *cautils.OPASessionObj) *KubescapeRuntime {
	return NewKubescapeRuntimeWithInputs(session, RuntimeInputs{})
}

// NewKubescapeRuntimeWithInputs adds analyzer results that live outside an
// OPASessionObj, such as CLI image scans or in-cluster vulnerability reports.
// The inputs are already-produced data; construction performs no collection.
func NewKubescapeRuntimeWithInputs(session *cautils.OPASessionObj, inputs RuntimeInputs) *KubescapeRuntime {
	r := &KubescapeRuntime{
		session: session, resources: map[string]workloadinterface.IMetadata{},
		tokenBindings:        map[string]attackpath.ServiceAccountBinding{},
		readiness:            map[string]ProviderReadiness{},
		vulnerabilities:      inputs.Vulnerabilities,
		podInventoryComplete: inputs.PodInventoryComplete,
	}
	if inputs.ScanInfo != nil {
		scanInfo := *inputs.ScanInfo
		r.scanInfo = &scanInfo
	}
	if session == nil || session.AllResources == nil {
		r.setAllUnavailable("scan_session_unavailable")
		return r
	}
	// Reject an oversized snapshot before any adapter copies, decodes, sorts, or
	// indexes its contents. Per-provider budgets cannot protect this boundary:
	// CollectInputs fans the same map out into several engine-specific indexes.
	if len(session.AllResources) > maxAttackScenarioResources {
		r.inventoryUnavailableReason = "resource_inventory_too_wide"
		r.setAllUnavailable("resource_inventory_too_wide")
		return r
	}
	if !resourceObjectsWithinBudget(session.AllResources) {
		r.inventoryUnavailableReason = "resource_object_inventory_too_wide"
		r.setAllUnavailable("resource_object_inventory_too_wide")
		return r
	}
	r.resources = session.AllResources
	r.inputs = attackpath.CollectInputs(r.resources)
	if r.inputs.ExposureIndex != nil {
		if complete, _ := r.collectionComplete(referenceGrantRequirement); complete {
			grantOption, grantErrs := exposure.ReferenceGrantsOption(r.resources)
			if len(grantErrs) > 0 {
				for _, err := range grantErrs {
					r.inputs.Warnings = append(r.inputs.Warnings, "exposure/referencegrant: "+err.Error())
				}
			} else if grantOption != nil {
				grantOption(r.inputs.ExposureIndex)
			}
		}
	}
	if _, complete := rbacgraph.BindingSubjectEntryCountBounded(r.inputs.RoleBindings, r.inputs.ClusterRoleBindings, maxAttackScenarioRBACBindingSubjectEntries); complete {
		r.rbac = rbacgraph.NewIndex(r.inputs.Roles, r.inputs.ClusterRoles, r.inputs.RoleBindings, r.inputs.ClusterRoleBindings, r.inputs.ServiceAccounts)
	} else {
		r.rbacUnavailableReason = "rbac_subject_inventory_too_wide"
	}
	if !r.inputs.NetworkPolicyUnavailable {
		r.network, r.networkErrs = networkpolicy.NewIndex(r.inputs.Policies, r.inputs.NpNS)
		if r.network != nil {
			unsupported := mergeUnsupportedPolicies(r.inputs.UnsupportedPolicies, session.UnsupportedPolicies)
			r.network = r.network.WithUnsupportedPolicies(unsupported).
				WithCiliumPolicies(r.inputs.CiliumPolicies).
				WithCalicoPolicies(r.inputs.CalicoPolicies)
		}
	}
	for _, binding := range attackpath.ResolveServiceAccountBindings(r.resources, attackpath.ServiceAccountAutomountIndex(r.inputs.ServiceAccounts)) {
		r.tokenBindings[workloadKey(binding.WorkloadRef.Kind, binding.WorkloadRef.Namespace, binding.WorkloadRef.Name)] = binding
	}
	r.computeReadiness()
	return r
}

// resourceObjectWithinBudget walks one already-collected Kubernetes object
// without copying keys, sorting maps, or materializing typed containers. Each
// container is length-checked against the remaining aggregate budget before
// visiting its children. The depth bound also fails closed on synthetic cyclic
// values, which valid JSON-shaped Kubernetes objects cannot contain.
func resourceObjectWithinBudget(object map[string]any) bool {
	aggregateRemaining := maxAttackScenarioResourceObjectTotalNodes
	return resourceObjectWithinBudgets(object, &aggregateRemaining)
}

func resourceObjectsWithinBudget(resources map[string]workloadinterface.IMetadata) bool {
	aggregateRemaining := maxAttackScenarioResourceObjectTotalNodes
	for _, resource := range resources {
		if resource == nil {
			continue
		}
		if !resourceObjectWithinBudgets(resource.GetObject(), &aggregateRemaining) {
			return false
		}
	}
	return true
}

func resourceObjectWithinBudgets(object map[string]any, aggregateRemaining *int) bool {
	objectRemaining := maxAttackScenarioResourceObjectNodes
	return visitResourceObject(reflect.ValueOf(object), &objectRemaining, aggregateRemaining, 0)
}

func visitResourceObject(value reflect.Value, objectRemaining, aggregateRemaining *int, depth int) bool {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return true
		}
		depth++
		if depth > maxAttackScenarioResourceObjectDepth {
			return false
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return true
	}
	if depth > maxAttackScenarioResourceObjectDepth {
		return false
	}

	switch value.Kind() {
	case reflect.Map:
		if value.IsNil() {
			return true
		}
		if value.Len() > *objectRemaining || value.Len() > *aggregateRemaining {
			return false
		}
		*objectRemaining -= value.Len()
		*aggregateRemaining -= value.Len()
		iterator := value.MapRange()
		for iterator.Next() {
			if !visitResourceObject(iterator.Value(), objectRemaining, aggregateRemaining, depth+1) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice && value.IsNil() {
			return true
		}
		if value.Len() > *objectRemaining || value.Len() > *aggregateRemaining {
			return false
		}
		*objectRemaining -= value.Len()
		*aggregateRemaining -= value.Len()
		for i := 0; i < value.Len(); i++ {
			if !visitResourceObject(value.Index(i), objectRemaining, aggregateRemaining, depth+1) {
				return false
			}
		}
	case reflect.Struct:
		// GetObject normally exposes JSON-shaped maps, but callers and tests can
		// retain typed Kubernetes values below those maps (for example PodSpec or
		// ObjectMeta). Count their JSON-visible fields just like map entries so a
		// typed wrapper cannot hide a wide nested slice or map from the boundary
		// budget. Unexported fields are skipped without calling Interface, which
		// also keeps reflection safe for types such as time.Time and Quantity.
		fieldCount := 0
		for i := 0; i < value.NumField(); i++ {
			field := value.Type().Field(i)
			fieldValue := value.Field(i)
			if !resourceObjectStructFieldIncluded(field, fieldValue) || resourceObjectStructFieldInline(field) {
				continue
			}
			fieldCount++
		}
		if fieldCount > *objectRemaining || fieldCount > *aggregateRemaining {
			return false
		}
		*objectRemaining -= fieldCount
		*aggregateRemaining -= fieldCount
		for i := 0; i < value.NumField(); i++ {
			field := value.Type().Field(i)
			fieldValue := value.Field(i)
			if !resourceObjectStructFieldIncluded(field, fieldValue) {
				continue
			}
			nextDepth := depth + 1
			if resourceObjectStructFieldInline(field) {
				nextDepth = depth
			}
			if !visitResourceObject(fieldValue, objectRemaining, aggregateRemaining, nextDepth) {
				return false
			}
		}
	}
	return true
}

func resourceObjectStructFieldIncluded(field reflect.StructField, value reflect.Value) bool {
	if field.PkgPath != "" { // unexported
		return false
	}
	tag := field.Tag.Get("json")
	if tag == "-" {
		return false
	}
	for _, option := range strings.Split(tag, ",")[1:] {
		if option == "omitempty" && resourceObjectJSONEmpty(value) {
			return false
		}
	}
	return true
}

func resourceObjectStructFieldInline(field reflect.StructField) bool {
	parts := strings.Split(field.Tag.Get("json"), ",")
	for _, option := range parts[1:] {
		if option == "inline" {
			return true
		}
	}
	return field.Anonymous && parts[0] == ""
}

// resourceObjectJSONEmpty mirrors encoding/json's Go 1.22 omitempty rules.
// In particular, zero-valued structs are not empty; their visible fields are
// still traversed and charged.
func resourceObjectJSONEmpty(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return value.Len() == 0
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64,
		reflect.Interface, reflect.Pointer:
		return value.IsZero()
	}
	return false
}

func mergeUnsupportedPolicies(values ...networkpolicy.UnsupportedPolicies) networkpolicy.UnsupportedPolicies {
	var merged networkpolicy.UnsupportedPolicies
	for _, value := range values {
		merged.Policies = append(merged.Policies, value.Policies...)
		merged.Sources = append(merged.Sources, value.Sources...)
	}
	return merged
}

func (r *KubescapeRuntime) setAllUnavailable(reason string) {
	for _, name := range []string{
		"rbac.directlyAllows", "rbac.directEscalationAllows", "rbac.anySubjectAllows",
		"workload.templateServiceAccountAllows",
		"identity.token", "exposure.service", "exposure.serviceWithBackend", "network.reaches",
		"posture.controlFailed", "crd.schemaField", "vulnerability.workload", "vulnerability.workloadAtOrAbove",
		"admission.mutationConfigured", "workload.templateCapability", "apiregistration.serviceBackend",
		"reference.crossNamespaceWithoutGrant", "controller.generatedIdentity", "controller.localResourceReference",
	} {
		r.readiness[name] = ProviderReadiness{Provider: name, Status: ProviderUnavailable, Reason: reason}
	}
}

func (r *KubescapeRuntime) computeReadiness() {
	r.readiness["rbac.directlyAllows"] = r.require("rbac.directlyAllows", rbacRequirements...)
	if r.inputs.RBACUnavailable {
		r.readiness["rbac.directlyAllows"] = ProviderReadiness{Provider: "rbac.directlyAllows", Status: ProviderUnavailable, Reason: "rbac_analysis_unavailable"}
	} else if r.rbacUnavailableReason != "" {
		r.readiness["rbac.directlyAllows"] = ProviderReadiness{Provider: "rbac.directlyAllows", Status: ProviderUnavailable, Reason: r.rbacUnavailableReason}
	} else if r.rbac == nil {
		r.readiness["rbac.directlyAllows"] = ProviderReadiness{Provider: "rbac.directlyAllows", Status: ProviderUnavailable, Reason: "rbac_analysis_unavailable"}
	}
	directEscalationReadiness := r.require("rbac.directEscalationAllows", rbacRequirements...)
	if directReadiness := r.readiness["rbac.directlyAllows"]; directReadiness.Status != ProviderReady {
		directEscalationReadiness.Status = directReadiness.Status
		directEscalationReadiness.Reason = directReadiness.Reason
	}
	r.readiness["rbac.directEscalationAllows"] = directEscalationReadiness
	r.readiness["workload.templateServiceAccountAllows"] = ProviderReadiness{
		Provider: "workload.templateServiceAccountAllows",
		Status:   r.readiness["rbac.directlyAllows"].Status,
		Reason:   r.readiness["rbac.directlyAllows"].Reason,
	}
	r.readiness["rbac.anySubjectAllows"] = r.require("rbac.anySubjectAllows", rbacRequirements...)
	if r.inputs.RBACUnavailable {
		r.readiness["rbac.anySubjectAllows"] = ProviderReadiness{Provider: "rbac.anySubjectAllows", Status: ProviderUnavailable, Reason: "rbac_analysis_unavailable"}
	}
	r.readiness["identity.token"] = r.require("identity.token", podRequirement, serviceAccountRequirement)
	r.readiness["crd.schemaField"] = r.require("crd.schemaField", crdRequirement)
	r.readiness["posture.controlFailed"] = r.require("posture.controlFailed", serviceRequirement)
	if r.session.Report == nil {
		r.readiness["posture.controlFailed"] = ProviderReadiness{Provider: "posture.controlFailed", Status: ProviderUnavailable, Reason: "posture_report_unavailable"}
	} else if r.session.ResourcesResult == nil {
		r.readiness["posture.controlFailed"] = ProviderReadiness{Provider: "posture.controlFailed", Status: ProviderUnavailable, Reason: "posture_results_unavailable"}
	}
	r.readiness["exposure.service"] = r.require("exposure.service", serviceRequirement, ingressRequirement, namespaceRequirement)
	if r.inputs.ExposureIndex == nil {
		r.readiness["exposure.service"] = ProviderReadiness{Provider: "exposure.service", Status: ProviderUnavailable, Reason: "exposure_analysis_unavailable"}
	}
	r.readiness["exposure.serviceWithBackend"] = ProviderReadiness{
		Provider: "exposure.serviceWithBackend", Status: r.readiness["exposure.service"].Status, Reason: r.readiness["exposure.service"].Reason,
	}
	for _, provider := range []string{
		"admission.mutationConfigured", "workload.templateCapability", "apiregistration.serviceBackend",
		"reference.crossNamespaceWithoutGrant", "controller.generatedIdentity", "controller.localResourceReference",
	} {
		r.readiness[provider] = ProviderReadiness{Provider: provider, Status: ProviderReady}
	}
	r.readiness["network.reaches"] = r.require("network.reaches", podRequirement, namespaceRequirement, networkPolicyRequirement)
	if r.readiness["network.reaches"].Status == ProviderReady && !r.podInventoryComplete {
		// A successful LIST does not prove that AllResources retained every Pod:
		// the legacy collector can drop controller-owned Pods before this adapter
		// sees them. Never infer completeness from a non-empty retained subset.
		r.readiness["network.reaches"] = ProviderReadiness{
			Provider: "network.reaches", Status: ProviderUnavailable, Reason: "pod_inventory_completeness_unverified",
		}
	}
	if r.inputs.NetworkPolicyUnavailable || r.network == nil || len(r.networkErrs) > 0 {
		r.readiness["network.reaches"] = ProviderReadiness{Provider: "network.reaches", Status: ProviderUnavailable, Reason: "network_analysis_unavailable"}
	}
	if r.vulnerabilities == nil {
		r.readiness["vulnerability.workload"] = ProviderReadiness{Provider: "vulnerability.workload", Status: ProviderUnavailable, Reason: "vulnerability_results_unavailable"}
	} else {
		r.readiness["vulnerability.workload"] = ProviderReadiness{Provider: "vulnerability.workload", Status: ProviderReady}
	}
	thresholdReadiness := r.readiness["vulnerability.workload"]
	thresholdReadiness.Provider = "vulnerability.workloadAtOrAbove"
	r.readiness["vulnerability.workloadAtOrAbove"] = thresholdReadiness
}

func (r *KubescapeRuntime) require(provider string, requirements ...gvrRequirement) ProviderReadiness {
	status := ProviderReadiness{Provider: provider, Status: ProviderReady}
	if r.session == nil {
		status.Status, status.Reason = ProviderUnavailable, "scan_session_unavailable"
		return status
	}
	for _, requirement := range requirements {
		if ok, reason := r.collectionComplete(requirement); !ok {
			status.Status, status.Reason = ProviderUnavailable, reason
			return status
		}
	}
	return status
}

// Readiness returns one deterministic row per #49 fact provider.
func (r *KubescapeRuntime) Readiness() []ProviderReadiness {
	rows := make([]ProviderReadiness, 0, len(r.readiness))
	for _, row := range r.readiness {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Provider < rows[j].Provider })
	return rows
}

func (r *KubescapeRuntime) collectionComplete(requirement gvrRequirement) (bool, string) {
	if ok, reason := r.scopeComplete(); !ok {
		return false, reason
	}
	if r.session == nil || len(r.session.ListedGVRs) == 0 {
		return false, "collection_status_unavailable:" + requirement.resource
	}
	if r.session.AllResources == nil {
		return false, "resource_inventory_unavailable"
	}
	for gvr, status := range r.session.InfoMap {
		if status.InnerStatus == apis.StatusSkipped && isGVRKey(gvr) && matchesGVR(gvr, requirement) {
			return false, "collection_failed:" + requirement.resource
		}
	}
	for _, failed := range r.session.ScanCoverage.FailedGVRPulls {
		if matchesGVR(failed.GVR, requirement) {
			return false, "collection_failed:" + requirement.resource
		}
	}
	for _, partial := range r.session.ScanCoverage.PartialGVRPulls {
		if matchesGVR(partial.GVR, requirement) {
			return false, "collection_partial:" + requirement.resource
		}
	}
	for _, partial := range r.session.PartialGVRFailures {
		if matchesGVR(partial.GVR, requirement) {
			return false, "collection_partial:" + requirement.resource
		}
	}
	for gvr, listed := range r.session.ListedGVRs {
		if listed && matchesGVR(gvr, requirement) {
			return true, ""
		}
	}
	return false, "collection_not_listed:" + requirement.resource
}

func (r *KubescapeRuntime) scopeComplete() (bool, string) {
	if r.scanInfo == nil {
		return false, "collection_scope_unavailable"
	}
	if r.session == nil {
		return false, "scan_session_unavailable"
	}
	if r.scanInfo.NoClusterAccess {
		return false, "collection_scope_no_cluster_access"
	}
	if r.scanInfo.GetScanningContext() != cautils.ContextCluster {
		return false, "collection_scope_not_cluster"
	}
	switch {
	case hasEffectiveNamespaceFilter(r.scanInfo.IncludeNamespaces) || hasEffectiveNamespaceFilter(r.scanInfo.ExcludedNamespaces):
		return false, "collection_scope_namespaces_filtered"
	case r.scanInfo.LabelSelector != "":
		return false, "collection_scope_label_filtered"
	case r.scanInfo.ScanObject != nil || r.session.SingleResourceScan != nil:
		return false, "collection_scope_single_resource"
	case r.scanInfo.IncludeKinds != "" || r.scanInfo.ExcludeKinds != "":
		return false, "collection_scope_kinds_filtered"
	}
	return true, ""
}

func hasEffectiveNamespaceFilter(value string) bool {
	for part := range strings.SplitSeq(value, ",") {
		if strings.TrimSpace(part) != "" {
			return true
		}
	}
	return false
}

func matchesGVR(gvr string, requirement gvrRequirement) bool {
	gvr = strings.ToLower(strings.TrimSpace(gvr))
	if !strings.HasSuffix(gvr, "/"+requirement.resource) {
		return false
	}
	if requirement.group == "" {
		return strings.HasPrefix(gvr, "/")
	}
	return strings.HasPrefix(gvr, requirement.group+"/")
}

func isGVRKey(value string) bool {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") {
		parts := strings.Split(strings.TrimPrefix(value, "/"), "/")
		return len(parts) == 2 && parts[0] != "" && parts[1] != ""
	}
	parts := strings.Split(value, "/")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
}

// Domain implements Binder using only the scan session's collected objects.
func (r *KubescapeRuntime) Domain(source string, limit int) Domain {
	if r.inventoryUnavailableReason != "" {
		return Domain{Complete: false, Truncated: true, Reason: r.inventoryUnavailableReason}
	}
	switch source {
	case "rbac.subjectIdentities":
		if r.rbacSubjectReferenceCount() > maxAttackScenarioRBACDomainSubjects {
			return Domain{Complete: false, Truncated: true, Reason: "rbac_subject_domain_budget_reached"}
		}
		if !r.providerReady("rbac.directlyAllows") {
			return r.incomplete("rbac.directlyAllows")
		}
		return r.rbacSubjectIdentityDomain(limit)
	case "rbac.subjects":
		if r.rbacSubjectReferenceCount() > maxAttackScenarioRBACDomainSubjects {
			return Domain{Complete: false, Truncated: true, Reason: "rbac_subject_domain_budget_reached"}
		}
		if !r.providerReady("rbac.directlyAllows") {
			return r.incomplete("rbac.directlyAllows")
		}
		return completeDomain(r.rbacSubjects(), limit)
	case "rbac.serviceAccounts":
		if state := r.require("rbac.serviceAccounts", serviceAccountRequirement); state.Status != ProviderReady {
			return Domain{Complete: false, Reason: state.Reason}
		}
		return r.serviceAccountIdentityDomain(limit)
	case "rbac.namespaces":
		if state := r.require("rbac.namespaces", namespaceRequirement); state.Status != ProviderReady {
			return Domain{Complete: false, Reason: state.Reason}
		}
		values := newDomainAccumulator(limit, "domain_inventory_too_wide")
		for _, resource := range r.resources {
			if resource == nil || resource.GetName() == "" || !isAPIGroup(resource, "") {
				continue
			}
			if resource.GetKind() == "Namespace" && !values.add(map[string]any{"namespace": resource.GetName()}) {
				break
			}
		}
		return values.domain()
	case "crd.namespacedKinds":
		if !r.providerReady("crd.schemaField") {
			return r.incomplete("crd.schemaField")
		}
		return r.namespacedCRDDomain(limit)
	case "workloads.controllers":
		return r.controllerWorkloadDomain(limit)
	case "network.podPairs":
		if !r.providerReady("network.reaches") {
			return r.incomplete("network.reaches")
		}
		pods := r.corePods()
		total := len(pods) * max(0, len(pods)-1)
		if total > maxAttackScenarioDomainEntries && limit <= 0 {
			return Domain{
				Complete: false, Truncated: true, Reason: "domain_inventory_too_wide",
				Total: total, SelectionStrategy: "stable-round-robin",
			}
		}
		capacity := total
		if limit > 0 && capacity > limit {
			capacity = limit
		}
		values := make([]any, 0, capacity)
		truncated := false
		for offset := 1; offset < len(pods); offset++ {
			for sourceIndex, sourcePod := range pods {
				if limit > 0 && len(values) >= limit {
					truncated = true
					break
				}
				targetPod := pods[(sourceIndex+offset)%len(pods)]
				values = append(values, map[string]any{"source": resourceValue(sourcePod), "target": resourceValue(targetPod)})
			}
			if truncated {
				break
			}
		}
		domain := completeDomain(values, 0)
		domain.Truncated = truncated
		domain.Total = total
		domain.SelectionStrategy = "stable-round-robin"
		return domain
	case "network.podDeclaredPortFlows":
		if !r.providerReady("network.reaches") {
			return r.incomplete("network.reaches")
		}
		return r.podDeclaredPortFlows(limit)
	case "posture.serviceControls":
		if !r.providerReady("posture.controlFailed") {
			return r.incomplete("posture.controlFailed")
		}
		domain := r.failedServiceControlDomain(limit)
		if !domain.Complete {
			return domain
		}
		if reason := r.postureIncompleteReason(); reason != "" {
			domain.Complete = false
			domain.Reason = reason
		}
		return domain
	default:
		return Domain{Complete: false, Reason: "binding_source_unsupported:" + source}
	}
}

func (r *KubescapeRuntime) podDeclaredPortFlows(limit int) Domain {
	pods := r.corePods()
	if !podDeclaredPortInventoryWithinBudget(pods, maxAttackScenarioDomainEntries) {
		return Domain{Complete: false, Truncated: true, Reason: "pod_declared_port_inventory_too_wide"}
	}
	type targetPort struct {
		target   workloadinterface.IMetadata
		port     int64
		protocol string
	}
	var targets []targetPort
	for _, target := range pods {
		for _, port := range podDeclaredPorts(target) {
			targets = append(targets, targetPort{target: target, port: port.port, protocol: port.protocol})
		}
	}
	total := 0
	for _, item := range targets {
		total += len(pods)
		if item.target != nil {
			total--
		}
	}
	capacity := total
	if limit > 0 && capacity > limit {
		capacity = limit
	}
	values := make([]any, 0, capacity)
	for sourceOffset := 0; sourceOffset < len(pods); sourceOffset++ {
		for targetIndex, item := range targets {
			source := pods[(targetIndex+sourceOffset)%len(pods)]
			if source.GetID() == item.target.GetID() {
				continue
			}
			if limit > 0 && len(values) >= limit {
				domain := completeDomain(values, 0)
				domain.Truncated, domain.Total, domain.SelectionStrategy = true, total, "stable-round-robin"
				return domain
			}
			values = append(values, map[string]any{
				"source": resourceValue(source), "target": resourceValue(item.target),
				"port": item.port, "protocol": item.protocol,
			})
		}
	}
	domain := completeDomain(values, 0)
	domain.Total, domain.SelectionStrategy = total, "all"
	return domain
}

type declaredPort struct {
	port     int64
	protocol string
}

func podDeclaredPorts(resource workloadinterface.IMetadata) []declaredPort {
	if !isCorePod(resource) {
		return nil
	}
	seen := map[string]declaredPort{}
	for _, field := range []string{"containers", "initContainers"} {
		rawContainers, found, _ := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec", field)
		containers, ok := rawContainers.([]any)
		if !found || !ok {
			continue
		}
		for _, rawContainer := range containers {
			container, ok := rawContainer.(map[string]any)
			if !ok {
				continue
			}
			ports, _ := container["ports"].([]any)
			for _, rawPort := range ports {
				row, ok := rawPort.(map[string]any)
				if !ok {
					continue
				}
				port, ok := intArg(row["containerPort"])
				if !ok || port < 1 || port > 65535 {
					continue
				}
				protocol, _ := row["protocol"].(string)
				if protocol == "" {
					protocol = string(corev1.ProtocolTCP)
				}
				protocol = strings.ToUpper(protocol)
				seen[strconv.FormatInt(port, 10)+"/"+protocol] = declaredPort{port: port, protocol: protocol}
			}
		}
	}
	keys := sortedKeys(seen)
	out := make([]declaredPort, 0, len(keys))
	for _, key := range keys {
		out = append(out, seen[key])
	}
	return out
}

// podDeclaredPortInventoryWithinBudget counts nested container and port
// entries before podDeclaredPorts allocates its deduplication map or sorts any
// keys. The slices themselves are owned by the immutable scan snapshot.
func podDeclaredPortInventoryWithinBudget(pods []workloadinterface.IMetadata, budget int) bool {
	remaining := budget
	for _, resource := range pods {
		if !isCorePod(resource) {
			continue
		}
		for _, field := range []string{"containers", "initContainers"} {
			rawContainers, found, _ := unstructured.NestedFieldNoCopy(resource.GetObject(), "spec", field)
			containers, ok := rawContainers.([]any)
			if !found || !ok {
				continue
			}
			if len(containers) > remaining {
				return false
			}
			remaining -= len(containers)
			for _, rawContainer := range containers {
				container, ok := rawContainer.(map[string]any)
				if !ok {
					continue
				}
				ports, _ := container["ports"].([]any)
				if len(ports) > remaining {
					return false
				}
				remaining -= len(ports)
			}
		}
	}
	return true
}

func (r *KubescapeRuntime) providerReady(name string) bool {
	return r.readiness[name].Status == ProviderReady
}

func (r *KubescapeRuntime) incomplete(name string) Domain {
	return Domain{Complete: false, Reason: r.readiness[name].Reason}
}

func completeDomain(values []any, limit int) Domain {
	bounded := newDomainAccumulator(limit, "domain_inventory_too_wide")
	for _, value := range values {
		if !bounded.add(value) {
			break
		}
	}
	return bounded.domain()
}

type domainAccumulator struct {
	limit    int
	reason   string
	values   map[string]any
	overflow bool
}

func newDomainAccumulator(limit int, reason string) *domainAccumulator {
	capacity := limit
	if capacity < 0 {
		capacity = 0
	} else if capacity > maxAttackScenarioDomainEntries {
		capacity = maxAttackScenarioDomainEntries
	}
	return &domainAccumulator{
		limit: limit, reason: reason, values: make(map[string]any, capacity),
	}
}

func (a *domainAccumulator) add(value any) bool {
	key := digest(value)
	if _, found := a.values[key]; found {
		return true
	}
	if len(a.values) >= maxAttackScenarioDomainEntries {
		a.overflow = true
		return false
	}
	a.values[key] = value
	return true
}

func (a *domainAccumulator) domain() Domain {
	if a.overflow {
		return Domain{Complete: false, Truncated: true, Reason: a.reason, Total: len(a.values) + 1}
	}
	keys := make([]string, 0, len(a.values))
	for key := range a.values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	total := len(keys)
	if a.limit > 0 && len(keys) > a.limit {
		keys = keys[:a.limit]
	}
	values := make([]any, 0, len(keys))
	for _, key := range keys {
		values = append(values, a.values[key])
	}
	return Domain{
		Values: values, Complete: true,
		Truncated: a.limit > 0 && total > a.limit,
		Total:     total, SelectionStrategy: "all",
	}
}

func (r *KubescapeRuntime) rbacSubjects() []any {
	var values []any
	for _, binding := range r.inputs.RoleBindings {
		for _, subject := range binding.Subjects {
			namespace := subject.Namespace
			if subject.Kind == "ServiceAccount" && namespace == "" {
				namespace = binding.Namespace
			}
			values = append(values, map[string]any{
				"subject":   subjectValue(subject.Kind, namespace, subject.Name),
				"namespace": binding.Namespace,
			})
		}
	}
	for _, binding := range r.inputs.ClusterRoleBindings {
		for _, subject := range binding.Subjects {
			values = append(values, map[string]any{
				"subject":   subjectValue(subject.Kind, subject.Namespace, subject.Name),
				"namespace": "",
			})
		}
	}
	return values
}

func (r *KubescapeRuntime) rbacSubjectReferenceCount() int {
	total := 0
	for _, binding := range r.inputs.RoleBindings {
		if len(binding.Subjects) > maxAttackScenarioRBACDomainSubjects-total {
			return maxAttackScenarioRBACDomainSubjects + 1
		}
		total += len(binding.Subjects)
	}
	for _, binding := range r.inputs.ClusterRoleBindings {
		if len(binding.Subjects) > maxAttackScenarioRBACDomainSubjects-total {
			return maxAttackScenarioRBACDomainSubjects + 1
		}
		total += len(binding.Subjects)
	}
	return total
}

func (r *KubescapeRuntime) rbacSubjectIdentityDomain(limit int) Domain {
	identities := map[rbacgraph.Subject]struct{}{}
	add := func(subject rbacgraph.Subject) {
		if subject.Name == "" {
			return
		}
		switch subject.Kind {
		case rbacgraph.KindServiceAccount:
			if subject.Namespace == "" {
				return
			}
		case rbacgraph.KindUser, rbacgraph.KindGroup:
			subject.Namespace = ""
		default:
			return
		}
		identities[subject] = struct{}{}
	}
	for _, binding := range r.inputs.RoleBindings {
		for _, subject := range binding.Subjects {
			namespace := subject.Namespace
			if subject.Kind == "ServiceAccount" && namespace == "" {
				namespace = binding.Namespace
			}
			add(rbacgraph.Subject{Kind: rbacgraph.SubjectKind(subject.Kind), Namespace: namespace, Name: subject.Name})
		}
	}
	for _, binding := range r.inputs.ClusterRoleBindings {
		for _, subject := range binding.Subjects {
			add(rbacgraph.Subject{Kind: rbacgraph.SubjectKind(subject.Kind), Namespace: subject.Namespace, Name: subject.Name})
		}
	}
	ordered := make([]rbacgraph.Subject, 0, len(identities))
	for subject := range identities {
		ordered = append(ordered, subject)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Kind != ordered[j].Kind {
			return ordered[i].Kind < ordered[j].Kind
		}
		if ordered[i].Namespace != ordered[j].Namespace {
			return ordered[i].Namespace < ordered[j].Namespace
		}
		return ordered[i].Name < ordered[j].Name
	})
	total := len(ordered)
	if limit > 0 && len(ordered) > limit {
		ordered = ordered[:limit]
	}
	values := make([]any, 0, len(ordered))
	for _, subject := range ordered {
		values = append(values, map[string]any{"subject": subjectValue(string(subject.Kind), subject.Namespace, subject.Name)})
	}
	return Domain{Values: values, Complete: true, Truncated: len(values) < total, Total: total, SelectionStrategy: "all"}
}

func (r *KubescapeRuntime) hasCollectedNamespace(name string) bool {
	if name == "" {
		return false
	}
	for _, resource := range r.resources {
		if resource != nil && resource.GetKind() == "Namespace" && resource.GetName() == name && isAPIGroup(resource, "") {
			return true
		}
	}
	return false
}

func (r *KubescapeRuntime) hasRBACNamespace(name string) bool {
	if name == "" {
		return false
	}
	for _, role := range r.inputs.Roles {
		if role.Namespace == name {
			return true
		}
	}
	for _, binding := range r.inputs.RoleBindings {
		if binding.Namespace == name {
			return true
		}
	}
	for _, serviceAccount := range r.inputs.ServiceAccounts {
		if serviceAccount.Namespace == name {
			return true
		}
	}
	return false
}

func subjectValue(kind, namespace, name string) map[string]any {
	return map[string]any{"kind": kind, "namespace": namespace, "name": name}
}

func (r *KubescapeRuntime) namespacedCRDDomain(limit int) Domain {
	values := newDomainAccumulator(limit, "domain_inventory_too_wide")
	for _, resource := range r.resources {
		if resource == nil || resource.GetKind() != "CustomResourceDefinition" {
			continue
		}
		if !isAPIGroup(resource, "apiextensions.k8s.io") {
			continue
		}
		if scope, _, _ := unstructured.NestedString(resource.GetObject(), "spec", "scope"); scope != "Namespaced" {
			continue
		}
		group, _, _ := unstructured.NestedString(resource.GetObject(), "spec", "group")
		plural, _, _ := unstructured.NestedString(resource.GetObject(), "spec", "names", "plural")
		kind, _, _ := unstructured.NestedString(resource.GetObject(), "spec", "names", "kind")
		value := resourceValue(resource)
		value["group"], value["resource"], value["crd_kind"] = group, plural, kind
		if !values.add(value) {
			break
		}
	}
	return values.domain()
}

func (r *KubescapeRuntime) failedServiceControlDomain(limit int) Domain {
	if r.session == nil || r.session.Report == nil {
		return Domain{Complete: false, Reason: "posture_report_unavailable"}
	}
	if len(r.session.ResourcesResult) > maxAttackScenarioDomainEntries {
		return Domain{Complete: false, Truncated: true, Reason: "posture_control_domain_budget_reached"}
	}
	remaining := maxAttackScenarioDomainEntries
	for id, result := range r.session.ResourcesResult {
		if !isCoreService(r.resources[id]) {
			continue
		}
		if len(result.AssociatedControls) > remaining {
			return Domain{Complete: false, Truncated: true, Reason: "posture_control_domain_budget_reached"}
		}
		remaining -= len(result.AssociatedControls)
	}
	values := newDomainAccumulator(limit, "posture_control_domain_budget_reached")
	for id, result := range r.session.ResourcesResult {
		resource := r.resources[id]
		if !isCoreService(resource) {
			continue
		}
		for i := range result.AssociatedControls {
			control := &result.AssociatedControls[i]
			if !cautils.ControlStatus(&r.session.Report.SummaryDetails, control).IsFailed() {
				continue
			}
			if !values.add(map[string]any{
				"service": resourceValue(resource), "control_id": control.GetID(), "resource_id": id,
			}) {
				return values.domain()
			}
		}
	}
	return values.domain()
}

func (r *KubescapeRuntime) postureIncompleteReason() string {
	if r.session == nil || r.session.Report == nil {
		return "posture_report_unavailable"
	}
	if r.session.ResourcesResult == nil {
		return "posture_results_unavailable"
	}
	if r.policyInputDegraded() {
		return "posture_policy_input_degraded"
	}
	for _, control := range r.session.ScanCoverage.NotEvaluatedControls {
		applies, known := notEvaluatedControlServiceApplicability(r.session, control)
		if applies || !known {
			return "posture_service_control_not_evaluated"
		}
	}
	for id, result := range r.session.ResourcesResult {
		resource := r.resources[id]
		if !isCoreService(resource) {
			continue
		}
		for i := range result.AssociatedControls {
			status := cautils.ControlStatus(&r.session.Report.SummaryDetails, &result.AssociatedControls[i])
			switch status.GetSubStatus() {
			case apis.SubStatusNotEvaluated, apis.SubStatusIncompleteCoverage:
				return "posture_control_status_incomplete"
			}
			if status.Status() == apis.StatusUnknown || status.Status() == apis.StatusSkipped {
				return "posture_control_status_incomplete"
			}
		}
	}
	return ""
}

// notEvaluatedControlServiceApplicability returns whether the control is known
// to apply to Services and whether its applicability can be determined at all.
// A matcher-less whole-cluster control has no ResourceToControlsMap edge; that
// absence is uncertainty, not proof that the control is unrelated to Services.
func notEvaluatedControlServiceApplicability(session *cautils.OPASessionObj, control cautils.NotEvaluatedControl) (applies, known bool) {
	if session == nil {
		return false, false
	}
	for _, gvr := range control.MissingGVRs {
		known = true
		if matchesGVR(gvr, serviceRequirement) {
			return true, true
		}
	}
	for _, failed := range session.ScanCoverage.FailedGVRPulls {
		for _, controlID := range failed.Controls {
			if controlID != control.ControlID {
				continue
			}
			known = true
			if matchesGVR(failed.GVR, serviceRequirement) {
				return true, true
			}
		}
	}
	for gvr, controls := range session.ResourceToControlsMap {
		if !containsLiteral(controls, control.ControlID) {
			continue
		}
		known = true
		if matchesGVR(gvr, serviceRequirement) {
			return true, true
		}
	}
	return false, known
}

func isAPIGroup(resource workloadinterface.IMetadata, want string) bool {
	if resource == nil {
		return false
	}
	apiVersion, ok := resource.GetObject()["apiVersion"].(string)
	if !ok {
		return false
	}
	groupVersion, err := schema.ParseGroupVersion(apiVersion)
	return err == nil && groupVersion.Version != "" && groupVersion.Group == want
}

func isCoreService(resource workloadinterface.IMetadata) bool {
	return resource != nil && resource.GetKind() == "Service" && isAPIGroup(resource, "")
}

func isCorePod(resource workloadinterface.IMetadata) bool {
	if resource == nil || resource.GetKind() != "Pod" {
		return false
	}
	apiVersion, _ := resource.GetObject()["apiVersion"].(string)
	return apiVersion == "v1"
}

func isCoreServiceAccount(resource workloadinterface.IMetadata) bool {
	return resource != nil && resource.GetKind() == "ServiceAccount" && isAPIGroup(resource, "")
}

func (r *KubescapeRuntime) serviceAccountIdentityDomain(limit int) Domain {
	values := newDomainAccumulator(limit, "domain_inventory_too_wide")
	for _, resource := range r.resources {
		if !isCoreServiceAccount(resource) {
			continue
		}
		if resource.GetNamespace() == "" || resource.GetName() == "" {
			return Domain{Complete: false, Reason: "service_account_identity_invalid"}
		}
		if !values.add(subjectValue("ServiceAccount", resource.GetNamespace(), resource.GetName())) {
			break
		}
	}
	return values.domain()
}

func (r *KubescapeRuntime) corePods() []workloadinterface.IMetadata {
	var pods []workloadinterface.IMetadata
	for _, resource := range r.resourcesByKind("Pod") {
		if isCorePod(resource) {
			pods = append(pods, resource)
		}
	}
	return pods
}

func (r *KubescapeRuntime) resourcesByKind(kind string) []workloadinterface.IMetadata {
	var resources []workloadinterface.IMetadata
	for _, resource := range r.resources {
		if resource != nil && resource.GetKind() == kind {
			resources = append(resources, resource)
		}
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].GetID() < resources[j].GetID() })
	return resources
}

func resourceValue(resource workloadinterface.IMetadata) map[string]any {
	if resource == nil {
		return map[string]any{}
	}
	apiVersion, _ := resource.GetObject()["apiVersion"].(string)
	return map[string]any{
		"resource_ref": map[string]any{
			"apiVersion": apiVersion, "kind": resource.GetKind(), "namespace": resource.GetNamespace(),
			"name": resource.GetName(), "id": resource.GetID(),
		},
		"kind": resource.GetKind(), "namespace": resource.GetNamespace(), "name": resource.GetName(),
	}
}

// Evaluate implements Provider using Kubescape's existing static analyzers.
func (r *KubescapeRuntime) Evaluate(name string, args map[string]any) FactResult {
	if !r.providerReady(name) {
		state, ok := r.readiness[name]
		if !ok {
			return unknownFact("fact_unsupported", map[string]any{"fact": name})
		}
		return unknownFact(state.Reason, map[string]any{"fact": name})
	}
	switch name {
	case "rbac.directlyAllows":
		return r.evaluateRBAC(args)
	case "rbac.directEscalationAllows":
		return r.evaluateDirectEscalation(args)
	case "workload.templateServiceAccountAllows":
		return r.evaluateWorkloadTemplateServiceAccount(args)
	case "rbac.anySubjectAllows":
		return r.evaluateAnySubjectAllows(args)
	case "crd.schemaField":
		return r.evaluateCRDSchema(args)
	case "exposure.service":
		return r.evaluateExposure(args)
	case "exposure.serviceWithBackend":
		return r.evaluateExposedServiceWithBackend(args)
	case "network.reaches":
		return r.evaluateNetwork(args)
	case "identity.token":
		return r.evaluateToken(args)
	case "posture.controlFailed":
		return r.evaluatePosture(args)
	case "vulnerability.workload", "vulnerability.workloadAtOrAbove":
		workload := r.findResource(args["workload"])
		minimum, ok := stringArg(args, "min_severity")
		if !isSupportedVulnerabilityWorkload(workload) || !ok {
			return invalidFact("invalid_vulnerability_query")
		}
		return EvaluateWorkloadVulnerability(r.vulnerabilities, workload.GetKind(), workload.GetNamespace(), workload.GetName(), minimum)
	case "admission.mutationConfigured":
		return r.evaluateAdmissionMutationConfigured(args)
	case "workload.templateCapability":
		return r.evaluateWorkloadTemplateCapability(args)
	case "apiregistration.serviceBackend":
		return r.evaluateAPIServiceBackend(args)
	case "reference.crossNamespaceWithoutGrant":
		return r.evaluateCrossNamespaceReference(args)
	case "controller.generatedIdentity":
		return r.evaluateGeneratedIdentity(args)
	case "controller.localResourceReference":
		return r.evaluateLocalResourceReference(args)
	default:
		return unknownFact("fact_unsupported", map[string]any{"fact": name})
	}
}

type rbacPermissionQuery struct {
	verb         string
	group        string
	resource     string
	namespace    string
	scope        string
	resourceName string
}

type targetRuleNameConstraint struct {
	resourceNames          []any
	resourceNamesTruncated bool
}

type targetRuleQueryResult struct {
	allows          bool
	nameConstraints []targetRuleNameConstraint
}

func cachedTargetRuleQueryResult(cache map[rbacgraph.Subject]targetRuleQueryResult, subject rbacgraph.Subject, rules []rbacgraph.ScopedRule, query rbacPermissionQuery) targetRuleQueryResult {
	if result, ok := cache[subject]; ok {
		return result
	}
	result := targetRuleQueryResult{}
	for _, rule := range rules {
		allowed, nameRequired := scopedRuleAllowsQuery(rule, query)
		if allowed {
			result.allows = true
			result.nameConstraints = nil
			break
		}
		if nameRequired {
			names, namesTruncated := jsonStringValuesLimited(objectResourceNames(rule.Rule.ResourceNames), maxRBACResourceNamesPerEvidenceItem)
			result.nameConstraints = append(result.nameConstraints, targetRuleNameConstraint{
				resourceNames:          names,
				resourceNamesTruncated: namesTruncated,
			})
		}
	}
	cache[subject] = result
	return result
}

func parseRBACPermissionQuery(args map[string]any) (rbacPermissionQuery, bool) {
	verb, ok := stringArg(args, "verb")
	if !ok {
		return rbacPermissionQuery{}, false
	}
	group, resource, ok := resourceTarget(args["resource"])
	if !ok {
		return rbacPermissionQuery{}, false
	}
	namespace, namespaceOK := optionalStringArg(args, "namespace")
	scope, scopeOK := optionalStringArg(args, "scope")
	resourceName, resourceNameOK := optionalStringArg(args, "resource_name")
	if !namespaceOK || !scopeOK || !resourceNameOK || (scope != "" && scope != "cluster") || (scope == "cluster" && namespace != "") {
		return rbacPermissionQuery{}, false
	}
	return rbacPermissionQuery{
		verb: verb, group: group, resource: resource, namespace: namespace,
		scope: scope, resourceName: resourceName,
	}, true
}

func scopedRuleAllowsQuery(scoped rbacgraph.ScopedRule, query rbacPermissionQuery) (allowed, resourceNameRequired bool) {
	if query.scope == "cluster" && scoped.Namespace != "" {
		return false, false
	}
	if query.namespace != "" && scoped.Namespace != "" && scoped.Namespace != query.namespace {
		return false, false
	}
	baseMatch, nameMatch := policyRuleAllows(
		scoped.Rule.Verbs, scoped.Rule.APIGroups, scoped.Rule.Resources, scoped.Rule.ResourceNames,
		query.verb, query.group, query.resource, query.resourceName,
	)
	if baseMatch && nameMatch {
		return true, false
	}
	return false, ruleNameLimited(baseMatch, scoped.Rule.ResourceNames, query.resourceName)
}

func escalationScopeCovers(edge rbacgraph.EscalationEdge, query rbacPermissionQuery) bool {
	if query.scope == "cluster" {
		return edge.Scope == ""
	}
	if query.namespace != "" {
		return edge.Scope == "" || edge.Scope == query.namespace
	}
	return true
}

// evaluateDirectEscalation reports whether one already-indexed RBAC escalation
// primitive can grant the requested permission. It reuses rbacgraph's
// Kubernetes-aware one-hop analysis and performs no API request or mutation.
// Unresolved targets stay UNKNOWN rather than being promoted to a grant.
func (r *KubescapeRuntime) evaluateDirectEscalation(args map[string]any) FactResult {
	subject, ok := parseSubject(args["subject"])
	if !ok {
		return invalidFact("invalid_subject")
	}
	primitiveValue, ok := stringArg(args, "primitive")
	if !ok {
		return invalidFact("invalid_escalation_primitive")
	}
	primitive := rbacgraph.EscalationPrimitive(primitiveValue)
	switch primitive {
	case rbacgraph.PrimitiveImpersonate, rbacgraph.PrimitiveEscalateVerb, rbacgraph.PrimitiveBindVerb,
		rbacgraph.PrimitiveAssignServiceAccount, rbacgraph.PrimitiveMintServiceAccountToken:
	default:
		return invalidFact("invalid_escalation_primitive")
	}
	if primitive == rbacgraph.PrimitiveImpersonate || primitive == rbacgraph.PrimitiveAssignServiceAccount || primitive == rbacgraph.PrimitiveMintServiceAccountToken {
		if readiness := r.require("rbac.directEscalationAllows", serviceAccountRequirement); readiness.Status != ProviderReady {
			return unknownFact(readiness.Reason, map[string]any{"fact": "rbac.directEscalationAllows"})
		}
	}
	query, ok := parseRBACPermissionQuery(args)
	if !ok {
		return invalidFact("invalid_escalation_permission_query")
	}
	var uncertain []any
	uncertainEvidenceTruncated := false
	resourceNameRequired := false
	var directRules []rbacgraph.ScopedRule
	var truncated bool
	if primitive == rbacgraph.PrimitiveBindVerb || primitive == rbacgraph.PrimitiveEscalateVerb {
		directRules, truncated = r.rbac.DirectRulesForScopeBounded(subject, query.namespace, query.scope == "cluster", maxAttackScenarioRBACEscalationNodes)
	} else {
		// Identity primitives can acquire a target whose relevant permission is
		// granted in a namespace unrelated to the actor's primitive grant.
		directRules, truncated = r.rbac.DirectRulesBounded(subject, maxAttackScenarioRBACEscalationNodes)
	}
	if truncated {
		return unknownFact("rbac_direct_rule_budget_reached", map[string]any{"fact": "rbac.directEscalationAllows"})
	}
	if !scopedRulesWithinBudget(directRules, maxAttackScenarioRBACEscalationNodes) {
		return unknownFact("rbac_direct_rule_budget_reached", map[string]any{"fact": "rbac.directEscalationAllows"})
	}
	directRules = uniqueScopedRules(directRules)
	var additionalNamespaces []string
	namespaceCollectionReason := ""
	if query.namespace != "" {
		if r.hasCollectedNamespace(query.namespace) {
			additionalNamespaces = []string{query.namespace}
		} else if !r.hasRBACNamespace(query.namespace) {
			if complete, reason := r.collectionComplete(namespaceRequirement); !complete {
				namespaceCollectionReason = reason
			}
		}
	}
	edges, truncated := r.rbac.DirectEscalationEdgesForPrimitiveInScopeBounded(
		subject, directRules, primitive, additionalNamespaces, query.namespace, query.scope == "cluster", maxAttackScenarioRBACEscalationNodes,
	)
	if truncated {
		return unknownFact("rbac_escalation_edge_budget_reached", map[string]any{"fact": "rbac.directEscalationAllows"})
	}
	targetSubjectSet := make(map[rbacgraph.Subject]struct{})
	for _, edge := range edges {
		if edge.ToSubject != nil && !edge.ScopeUnknown && !edge.PermissionsUnconfirmed &&
			escalationScopeCovers(edge, query) && !rbacgraph.IsSuperuserSubject(*edge.ToSubject) {
			targetSubjectSet[*edge.ToSubject] = struct{}{}
		}
	}
	targetSubjects := make([]rbacgraph.Subject, 0, len(targetSubjectSet))
	for target := range targetSubjectSet {
		targetSubjects = append(targetSubjects, target)
	}
	targetRuleBatch := r.rbac.DirectRulesBatchForScopeBounded(targetSubjects, query.namespace, query.scope == "cluster", maxAttackScenarioRBACEscalationNodes)
	targetRuleBudgetReached := false
	targetRuleQueryCache := make(map[rbacgraph.Subject]targetRuleQueryResult)
	targetRuleEvidenceRecorded := make(map[rbacgraph.Subject]bool)
	for _, edge := range edges {
		evidence := map[string]any{
			"subject": subject.String(), "primitive": string(edge.Primitive), "detail": edge.Detail,
		}
		if edge.Scope != "" {
			evidence["scope"] = edge.Scope
		}
		// A known scope that cannot cover the requested permission is not an
		// uncertainty about this query. Skip it before recording incomplete
		// target evidence so an unrelated namespace cannot turn FALSE into
		// UNKNOWN.
		if !edge.ScopeUnknown && !escalationScopeCovers(edge, query) {
			continue
		}
		if edge.ScopeUnknown || edge.PermissionsUnconfirmed {
			if len(uncertain) < 16 {
				uncertain = append(uncertain, evidence)
			} else {
				uncertainEvidenceTruncated = true
			}
			continue
		}
		if edge.ToSubject != nil {
			evidence["targetSubject"] = edge.ToSubject.String()
			if rbacgraph.IsSuperuserSubject(*edge.ToSubject) {
				return trueFact("rbac_direct_escalation_reaches_superuser", []any{evidence})
			}
			targetObservation := targetRuleBatch[*edge.ToSubject]
			targetRules := targetObservation.Rules
			targetResult := cachedTargetRuleQueryResult(targetRuleQueryCache, *edge.ToSubject, targetRules, query)
			if targetResult.allows {
				return trueFact("rbac_direct_escalation_grants_permission", []any{evidence})
			}
			if targetObservation.Truncated {
				targetRuleBudgetReached = true
				continue
			}
			if len(targetResult.nameConstraints) > 0 {
				resourceNameRequired = true
			}
			if !targetRuleEvidenceRecorded[*edge.ToSubject] {
				for _, constraint := range targetResult.nameConstraints {
					if len(uncertain) >= 16 {
						uncertainEvidenceTruncated = true
						break
					}
					item := map[string]any{
						"subject": subject.String(), "primitive": string(edge.Primitive),
						"targetSubject": edge.ToSubject.String(), "resourceNames": constraint.resourceNames,
					}
					if constraint.resourceNamesTruncated {
						item["resourceNamesTruncated"] = true
					}
					uncertain = append(uncertain, item)
				}
				targetRuleEvidenceRecorded[*edge.ToSubject] = true
			}
		}
		for _, rule := range edge.GrantedRules {
			allowed, nameRequired := scopedRuleAllowsQuery(rule, query)
			if allowed {
				return trueFact("rbac_direct_escalation_grants_permission", []any{evidence})
			}
			if nameRequired {
				resourceNameRequired = true
				if len(uncertain) < 16 {
					names, namesTruncated := jsonStringValuesLimited(objectResourceNames(rule.Rule.ResourceNames), maxRBACResourceNamesPerEvidenceItem)
					item := map[string]any{
						"subject": subject.String(), "primitive": string(edge.Primitive),
						"resourceNames": names,
					}
					if namesTruncated {
						item["resourceNamesTruncated"] = true
					}
					uncertain = append(uncertain, item)
				} else {
					uncertainEvidenceTruncated = true
				}
			}
		}
		if edge.Unbounded {
			// An unbounded identity set does not prove that any uncollected
			// identity has the requested permission. Unbounded permission grants
			// do prove the permission within their known scope.
			if edge.Primitive == rbacgraph.PrimitiveImpersonate && edge.ImpersonatedKind == rbacgraph.KindGroup {
				evidence["targetSubject"] = (rbacgraph.Subject{Kind: rbacgraph.KindGroup, Name: "system:masters"}).String()
				return trueFact("rbac_direct_escalation_reaches_superuser", []any{evidence})
			}
			if edge.Primitive == rbacgraph.PrimitiveImpersonate && edge.ImpersonatedKind != "" {
				if len(uncertain) < 16 {
					uncertain = append(uncertain, evidence)
				} else {
					uncertainEvidenceTruncated = true
				}
				continue
			}
			return trueFact("rbac_direct_escalation_grants_unbounded_permission", []any{evidence})
		}
	}
	if len(uncertain) > 0 {
		details := map[string]any{"providerEvidenceTruncated": uncertainEvidenceTruncated}
		if resourceNameRequired {
			return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "rbac_resource_name_required", Evidence: uncertain, Details: details}
		}
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "rbac_escalation_target_incomplete", Evidence: uncertain, Details: details}
	}
	if targetRuleBudgetReached {
		return unknownFact("rbac_escalation_target_rule_budget_reached", map[string]any{"fact": "rbac.directEscalationAllows"})
	}
	if namespaceCollectionReason != "" && primitiveUsesAdditionalNamespaces(primitive) {
		return unknownFact(namespaceCollectionReason, map[string]any{"fact": "rbac.directEscalationAllows", "namespace": query.namespace})
	}
	return falseFact("rbac_direct_escalation_not_found")
}

func uniqueScopedRules(rules []rbacgraph.ScopedRule) []rbacgraph.ScopedRule {
	seen := make(map[string]struct{}, len(rules))
	unique := make([]rbacgraph.ScopedRule, 0, len(rules))
	for _, rule := range rules {
		key := digest(rule)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, rule)
	}
	return unique
}

func scopedRulesWithinBudget(rules []rbacgraph.ScopedRule, budget int) bool {
	if budget < 0 {
		return false
	}
	for _, rule := range rules {
		cost := 1 + len(rule.Rule.Verbs) + len(rule.Rule.APIGroups) + len(rule.Rule.Resources) + len(rule.Rule.ResourceNames)
		if cost > budget {
			return false
		}
		budget -= cost
	}
	return true
}

func primitiveUsesAdditionalNamespaces(primitive rbacgraph.EscalationPrimitive) bool {
	return primitive == rbacgraph.PrimitiveBindVerb || primitive == rbacgraph.PrimitiveEscalateVerb
}

func (r *KubescapeRuntime) evaluateRBAC(args map[string]any) FactResult {
	subject, ok := parseSubject(args["subject"])
	if !ok {
		return invalidFact("invalid_subject")
	}
	verb, ok := stringArg(args, "verb")
	if !ok {
		return invalidFact("invalid_verb")
	}
	group, resource, ok := resourceTarget(args["resource"])
	if !ok {
		return invalidFact("invalid_resource")
	}
	namespace, namespaceOK := optionalStringArg(args, "namespace")
	scope, scopeOK := optionalStringArg(args, "scope")
	resourceName, resourceNameOK := optionalStringArg(args, "resource_name")
	if !namespaceOK || !scopeOK || !resourceNameOK || (scope != "" && scope != "cluster") || (scope == "cluster" && namespace != "") {
		return invalidFact("invalid_rbac_query")
	}
	if rbacgraph.IsSuperuserSubject(subject) {
		return trueFact("rbac_superuser_allows", []any{map[string]any{
			"subject": subject.String(), "verb": verb, "apiGroup": group, "resource": resource, "namespace": namespace,
		}})
	}
	directRules, truncated := r.rbac.DirectRulesForScopeBounded(subject, namespace, scope == "cluster", maxAttackScenarioRBACEscalationNodes)
	if truncated {
		return unknownFact("rbac_direct_rule_budget_reached", map[string]any{"fact": "rbac.directlyAllows"})
	}
	if !scopedRulesWithinBudget(directRules, maxAttackScenarioRBACEscalationNodes) {
		return unknownFact("rbac_direct_rule_budget_reached", map[string]any{"fact": "rbac.directlyAllows"})
	}
	var nameLimitedEvidence []any
	nameLimitedTruncated := false
	for _, scoped := range directRules {
		if scope == "cluster" && scoped.Namespace != "" {
			continue
		}
		if namespace != "" && scoped.Namespace != "" && scoped.Namespace != namespace {
			continue
		}
		baseMatch, nameMatch := policyRuleAllows(scoped.Rule.Verbs, scoped.Rule.APIGroups, scoped.Rule.Resources, scoped.Rule.ResourceNames, verb, group, resource, resourceName)
		if baseMatch && nameMatch {
			return trueFact("rbac_rule_allows", []any{map[string]any{
				"subject": subject.String(), "verb": verb, "apiGroup": group, "resource": resource, "namespace": scoped.Namespace,
			}})
		}
		if ruleNameLimited(baseMatch, scoped.Rule.ResourceNames, resourceName) {
			if len(nameLimitedEvidence) >= maxRBACNameLimitedEvidence {
				nameLimitedTruncated = true
				continue
			}
			names, namesTruncated := jsonStringValuesLimited(objectResourceNames(scoped.Rule.ResourceNames), maxRBACResourceNamesPerEvidenceItem)
			nameLimitedTruncated = nameLimitedTruncated || namesTruncated
			nameLimitedEvidence = append(nameLimitedEvidence, map[string]any{
				"namespace": scoped.Namespace, "resourceNames": names,
			})
		}
	}
	if len(nameLimitedEvidence) > 0 {
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "rbac_resource_name_required", Evidence: nameLimitedEvidence, Details: map[string]any{"nameLimitedEvidenceTruncated": nameLimitedTruncated}}
	}
	return falseFact("rbac_rule_not_found")
}

func parseSubject(value any) (rbacgraph.Subject, bool) {
	row, ok := value.(map[string]any)
	if !ok {
		return rbacgraph.Subject{}, false
	}
	if rawRef, present := row["resource_ref"]; present {
		ref, ok := rawRef.(map[string]any)
		if !ok {
			return rbacgraph.Subject{}, false
		}
		row = ref
	}
	kind, kindOK := optionalStringValue(row, "kind")
	name, nameOK := optionalStringValue(row, "name")
	namespace, namespaceOK := optionalStringValue(row, "namespace")
	if !kindOK || !nameOK || !namespaceOK {
		return rbacgraph.Subject{}, false
	}
	if name == "" {
		return rbacgraph.Subject{}, false
	}
	var subjectKind rbacgraph.SubjectKind
	switch kind {
	case "ServiceAccount":
		subjectKind = rbacgraph.KindServiceAccount
	case "User":
		subjectKind = rbacgraph.KindUser
	case "Group":
		subjectKind = rbacgraph.KindGroup
	default:
		return rbacgraph.Subject{}, false
	}
	return rbacgraph.Subject{Kind: subjectKind, Namespace: namespace, Name: name}, true
}

func resourceTarget(value any) (group, resource string, ok bool) {
	switch value := value.(type) {
	case string:
		if value == "" {
			return "", "", false
		}
		return "", value, true
	case map[string]any:
		group, groupOK := optionalStringValue(value, "group")
		resource, resourceOK := optionalStringValue(value, "resource")
		return group, resource, groupOK && resourceOK && resource != ""
	default:
		return "", "", false
	}
}

// policyRuleAllows reports whether a rule grants verb on group/resource
// (base) and whether its resourceNames admit the request (name), following
// the RBAC authorizer: resourceNames is compared literally with the name in
// the request's authorization attributes, and an empty list admits every
// name.
//
// Some requests carry no name. A top-level create names no object because it
// does not exist yet, and a deletecollection names none either; the authorizer
// compares their empty name with resourceNames whatever name the caller
// supplies, so only a rule listing "" grants them, and a rule restricted to
// real names grants nothing. An unfiltered list or watch (resourceName "")
// also carries the empty name, so a rule listing "" grants it, while a rule
// restricted to real names still needs a name. Every other verb, and a
// subresource create, acts on a named object: no object is named "", so a
// listed "" admits nothing there and an unspecified resourceName matches no
// restricted rule.
func policyRuleAllows(verbs, groups, resources, resourceNames []string, verb, group, resource, resourceName string) (bool, bool) {
	base := contains(verbs, verb) && contains(groups, group) && resourcePatternContains(resources, resource)
	if !base {
		return false, false
	}
	if len(resourceNames) == 0 {
		return true, true
	}
	if (verb == "create" || verb == "deletecollection") && !strings.Contains(resource, "/") {
		if containsLiteral(resourceNames, "") {
			return true, true
		}
		return false, false
	}
	if resourceName == "" {
		return true, (verb == "list" || verb == "watch") && containsLiteral(resourceNames, "")
	}
	return true, containsLiteral(resourceNames, resourceName)
}

// objectResourceNames returns the entries of a rule's resourceNames that can
// name an existing object. Kubernetes objects always have a name, so "" never
// identifies one: a rule whose only entry is "" restricts a named request to
// no object at all, not to an object the caller has yet to choose.
func objectResourceNames(resourceNames []string) []string {
	if !slices.Contains(resourceNames, "") {
		return resourceNames
	}
	names := make([]string, 0, len(resourceNames)-1)
	for _, name := range resourceNames {
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// ruleNameLimited reports whether a rule that matched the verb and resource
// but not the request still grants the request for some object it names, so
// the answer depends on a resource name the query left out.
func ruleNameLimited(baseMatch bool, resourceNames []string, resourceName string) bool {
	return baseMatch && resourceName == "" && len(objectResourceNames(resourceNames)) > 0
}

func resourcePatternContains(patterns []string, resource string) bool {
	for _, pattern := range patterns {
		if pattern == "*" || pattern == resource {
			return true
		}
		if subresource, ok := strings.CutPrefix(pattern, "*/"); ok {
			_, requestedSubresource, found := strings.Cut(resource, "/")
			if found && requestedSubresource != "" && requestedSubresource == subresource {
				return true
			}
		}
	}
	return false
}

func containsLiteral(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == "*" || candidate == value {
			return true
		}
	}
	return false
}

func (r *KubescapeRuntime) evaluateCRDSchema(args map[string]any) FactResult {
	resource := r.findResource(args["kind"])
	matches, paths, ok := schemaMatchesArg(args)
	if resource == nil || resource.GetKind() != "CustomResourceDefinition" || !isAPIGroup(resource, "apiextensions.k8s.io") || !ok {
		return invalidFact("invalid_crd_query")
	}
	present, open, version := schemaFieldsState(resource.GetObject(), paths)
	var jsonMatches []any
	if len(matches) > 1 {
		jsonMatches = jsonStringValues(matches)
	}
	if present {
		evidence := map[string]any{"crd": resource.GetName(), "servedVersion": version}
		if len(matches) == 1 {
			evidence["field"] = matches[0]
			return trueFact("crd_schema_field_present", []any{evidence})
		} else {
			evidence["fields"] = jsonMatches
		}
		return trueFact("crd_schema_fields_present_in_served_version", []any{evidence})
	}
	if open {
		details := map[string]any{"crd": resource.GetName()}
		if len(matches) == 1 {
			details["field"] = matches[0]
		} else {
			details["fields"] = jsonMatches
		}
		return unknownFact("crd_schema_permits_unknown_fields", details)
	}
	if len(matches) == 1 {
		return falseFact("crd_schema_field_absent")
	}
	return falseFact("crd_schema_fields_absent_from_same_served_version")
}

func schemaFieldState(object map[string]any, parts []string) (bool, bool) {
	present, open, _ := schemaFieldsState(object, [][]string{parts})
	return present, open
}

type crdSchemaVersion struct {
	name   string
	schema map[string]any
}

func schemaFieldsState(object map[string]any, paths [][]string) (bool, bool, string) {
	var schemas []crdSchemaVersion
	// A CRD that preserves unknown fields stores fields its schemas don't
	// list, so a field missing from every schema may still be accepted.
	incomplete := preservesUnknownFields(object)
	if versions, found, _ := unstructured.NestedSlice(object, "spec", "versions"); found {
		for _, version := range versions {
			if row, ok := version.(map[string]any); ok {
				served, servedKnown, _ := unstructured.NestedBool(row, "served")
				if !servedKnown {
					incomplete = true
					continue
				}
				if !served {
					continue
				}
				name, nameKnown, _ := unstructured.NestedString(row, "name")
				if !nameKnown || name == "" {
					incomplete = true
					continue
				}
				if schema, found, _ := unstructured.NestedMap(row, "schema", "openAPIV3Schema"); found {
					schemas = append(schemas, crdSchemaVersion{name: name, schema: schema})
				} else {
					incomplete = true
				}
			} else {
				incomplete = true
			}
		}
	} else {
		if schema, found, _ := unstructured.NestedMap(object, "spec", "validation", "openAPIV3Schema"); found {
			name, _, _ := unstructured.NestedString(object, "spec", "version")
			if name == "" {
				name = "legacy"
			}
			schemas = append(schemas, crdSchemaVersion{name: name, schema: schema})
		} else {
			incomplete = true
		}
	}
	if len(schemas) == 0 {
		return false, true, ""
	}
	open := incomplete
	for _, version := range schemas {
		allPresent := true
		for _, parts := range paths {
			if !schemaSearch(version.schema, parts) {
				allPresent = false
				break
			}
		}
		if allPresent {
			return true, open, version.name
		}
		open = open || schemaHasOpenFields(version.schema)
	}
	return false, open, ""
}

// preservesUnknownFields reports whether a CRD keeps the fields its schemas
// don't list: spec.preserveUnknownFields is true, or unset on a v1beta1 CRD,
// where it defaults to true. apiextensions v1 still serves true for a CRD that
// was created through v1beta1 and never changed it.
func preservesUnknownFields(object map[string]any) bool {
	if preserve, set, err := unstructured.NestedBool(object, "spec", "preserveUnknownFields"); set && err == nil {
		return preserve
	}
	if apiVersion, _, _ := unstructured.NestedString(object, "apiVersion"); apiVersion == "apiextensions.k8s.io/v1beta1" {
		return true
	}
	// spec.validation is the v1beta1-only shape of a CRD schema.
	_, legacy, _ := unstructured.NestedMap(object, "spec", "validation", "openAPIV3Schema")
	return legacy
}

func schemaHasOpenFields(value any) bool {
	row, ok := value.(map[string]any)
	if !ok {
		return false
	}
	if preserve, _ := row["x-kubernetes-preserve-unknown-fields"].(bool); preserve {
		return true
	}
	if additional, exists := row["additionalProperties"]; exists && additional != false {
		return true
	}
	if properties, ok := row["properties"].(map[string]any); ok {
		for _, child := range properties {
			if schemaHasOpenFields(child) {
				return true
			}
		}
	}
	if schemaHasOpenFields(row["items"]) {
		return true
	}
	return false
}

func schemaSearch(value any, parts []string) bool {
	row, ok := value.(map[string]any)
	if !ok {
		return false
	}
	if properties, ok := row["properties"].(map[string]any); ok {
		if schemaPath(properties, parts) {
			return true
		}
		for _, child := range properties {
			if schemaSearch(child, parts) {
				return true
			}
		}
	}
	if items, ok := row["items"]; ok && schemaSearch(items, parts) {
		return true
	}
	return false
}

func schemaPath(properties map[string]any, parts []string) bool {
	if len(parts) == 0 {
		return true
	}
	next, ok := properties[parts[0]].(map[string]any)
	if !ok {
		return false
	}
	if len(parts) == 1 {
		return true
	}
	return schemaNodePath(next, parts[1:])
}

func schemaNodePath(node map[string]any, parts []string) bool {
	if len(parts) == 0 {
		return true
	}
	if properties, ok := node["properties"].(map[string]any); ok && schemaPath(properties, parts) {
		return true
	}
	if items, ok := node["items"].(map[string]any); ok {
		return schemaNodePath(items, parts)
	}
	return false
}

func (r *KubescapeRuntime) evaluateExposure(args map[string]any) FactResult {
	resource := r.findResource(args["service"])
	if !isCoreService(resource) {
		return invalidFact("invalid_service")
	}
	paths, unclear := r.inputs.ExposureIndex.ServiceExposure(exposure.ServiceRef{Namespace: resource.GetNamespace(), Name: resource.GetName()})
	confirmed := make([]exposure.ExposurePath, 0, len(paths))
	for _, path := range paths {
		if !path.Possible {
			confirmed = append(confirmed, path)
		}
	}
	if len(confirmed) > 0 {
		evidence := make([]any, 0, len(confirmed))
		for _, path := range confirmed {
			evidence = append(evidence, map[string]any{"kind": int(path.Kind), "source": path.Source, "host": path.Host})
		}
		result := trueFact("service_exposed", evidence)
		// A confirmed path proves exposure even when other paths remain uncertain.
		if unclear {
			result.Details["exposurePathsIncomplete"] = true
		}
		return result
	}
	if len(paths) > 0 {
		return unknownFact("service_exposure_unverified_gateway", map[string]any{"service": resource.GetID(), "possible_paths": len(paths)})
	}
	if unclear {
		return unknownFact("service_exposure_uncertain", map[string]any{"service": resource.GetID()})
	}
	if complete, reason := r.gatewayRouteCoverageComplete(); !complete {
		return unknownFact(reason, map[string]any{"service": resource.GetID()})
	}
	return falseFact("service_not_exposed")
}

func (r *KubescapeRuntime) gatewayRouteCoverageComplete() (bool, string) {
	for _, requirement := range []gvrRequirement{httpRouteRequirement, grpcRouteRequirement} {
		if complete, _ := r.collectionComplete(requirement); complete {
			continue
		}
		// CRD absence is not route-API absence: an aggregated APIService may
		// serve this group. Only a successful LIST proves the negative.
		return false, "gateway_route_collection_not_verified:" + requirement.resource
	}
	return true, ""
}

func (r *KubescapeRuntime) evaluateNetwork(args map[string]any) FactResult {
	source := r.findResource(args["source"])
	target := r.findResource(args["target"])
	port, portOK := intArg(args["port"])
	protocol, protocolOK := stringArg(args, "protocol")
	protocol = strings.ToUpper(protocol)
	if !isCorePod(source) || !isCorePod(target) || !portOK || port < 1 || port > 65535 || !protocolOK ||
		(protocol != "TCP" && protocol != "UDP" && protocol != "SCTP") {
		return invalidFact("invalid_network_query")
	}
	spec := &networkpolicy.PortSpec{Port: int32(port), Protocol: corev1.Protocol(protocol)}
	verdict, egress, ingress := r.network.Reaches(endpoint(source), endpoint(target), spec)
	evidence := []any{map[string]any{"egress": egress.Reason, "ingress": ingress.Reason}}
	switch verdict {
	case networkpolicy.Allowed:
		return trueFact("network_reachable", evidence)
	case networkpolicy.Denied:
		return falseFactWithEvidence("network_denied", evidence)
	default:
		return FactResult{Value: Unknown, Status: StatusInputMissing, Reason: "network_reachability_uncertain", Evidence: evidence, Details: map[string]any{}}
	}
}

func endpoint(resource workloadinterface.IMetadata) networkpolicy.Endpoint {
	result := networkpolicy.EndpointFromResource(resource)
	result.IP, _, _ = unstructured.NestedString(resource.GetObject(), "status", "podIP")
	if podIPs, found, _ := unstructured.NestedSlice(resource.GetObject(), "status", "podIPs"); found {
		for _, raw := range podIPs {
			if row, ok := raw.(map[string]any); ok {
				if ip, _ := row["ip"].(string); ip != "" {
					result.IPs = append(result.IPs, ip)
				}
			}
		}
	}
	return result
}

func (r *KubescapeRuntime) evaluateToken(args map[string]any) FactResult {
	resource := r.findResource(args["workload"])
	if !isSupportedIdentityWorkload(resource) {
		return invalidFact("invalid_workload")
	}
	// Static Pods cannot reference ServiceAccounts. The API server only creates
	// a mirror Pod for visibility, so a skipped identity resolution for that
	// mirror is a conclusive negative for the ServiceAccount-token fact rather
	// than missing input. Keep this structural: SkipReason is diagnostic text,
	// not part of attackpath's API contract.
	if isStaticMirrorPod(resource) {
		return falseFactWithEvidence("static_pod_has_no_service_account", []any{map[string]any{
			"workload": resource.GetID(),
		}})
	}
	binding, ok := r.tokenBindings[workloadKey(resource.GetKind(), resource.GetNamespace(), resource.GetName())]
	if !ok || binding.Skipped {
		reason := "workload_identity_unresolved"
		if ok && binding.SkipReason != "" {
			reason = binding.SkipReason
		}
		return unknownFact(reason, map[string]any{"workload": resource.GetID()})
	}
	if binding.TokenMounted {
		return trueFact("service_account_token_mounted", []any{map[string]any{"serviceAccount": binding.Namespace + "/" + binding.ServiceAccountName}})
	}
	if binding.TokenUnknown {
		return unknownFact("service_account_token_mount_uncertain", map[string]any{"workload": resource.GetID()})
	}
	return falseFact("service_account_token_not_mounted")
}

func isSupportedIdentityWorkload(resource workloadinterface.IMetadata) bool {
	if resource == nil {
		return false
	}
	requirement, ok := attackpath.WorkloadKindGVRs[resource.GetKind()]
	return ok && isAPIGroup(resource, requirement.Group)
}

func isStaticMirrorPod(resource workloadinterface.IMetadata) bool {
	if !isCorePod(resource) {
		return false
	}
	_, present, err := unstructured.NestedString(resource.GetObject(), "metadata", "annotations", corev1.MirrorPodAnnotationKey)
	return err == nil && present
}

func (r *KubescapeRuntime) evaluatePosture(args map[string]any) FactResult {
	controlID, controlOK := stringArg(args, "control_id")
	resourceID, resourceOK := stringArg(args, "resource_id")
	if !controlOK || !resourceOK {
		return invalidFact("invalid_posture_query")
	}
	result, ok := r.session.ResourcesResult[resourceID]
	if !ok {
		return invalidFact("posture_resource_not_found")
	}
	for i := range result.AssociatedControls {
		control := &result.AssociatedControls[i]
		if control.GetID() != controlID {
			continue
		}
		status := cautils.ControlStatus(&r.session.Report.SummaryDetails, control)
		if status.IsFailed() {
			return trueFact("posture_control_failed", []any{map[string]any{"controlID": controlID, "resourceID": resourceID}})
		}
		switch status.GetSubStatus() {
		case apis.SubStatusNotEvaluated, apis.SubStatusIncompleteCoverage:
			return unknownFact("posture_control_status_incomplete", map[string]any{"controlID": controlID, "resourceID": resourceID})
		}
		if status.Status() == apis.StatusPassed {
			if r.policyInputDegraded() {
				return unknownFact("posture_policy_input_degraded", map[string]any{"controlID": controlID, "resourceID": resourceID})
			}
			return falseFact("posture_control_passed")
		}
		return unknownFact("posture_control_status_unknown", map[string]any{"controlID": controlID, "resourceID": resourceID})
	}
	return unknownFact("posture_control_not_associated", map[string]any{"controlID": controlID, "resourceID": resourceID})
}

func (r *KubescapeRuntime) policyInputDegraded() bool {
	return r != nil && r.session != nil &&
		(len(r.session.ScanCoverage.PolicyDegradations) > 0 || len(r.session.PolicyDegradations) > 0)
}

func (r *KubescapeRuntime) findResource(value any) workloadinterface.IMetadata {
	row, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	if rawRef, present := row["resource_ref"]; present {
		ref, ok := rawRef.(map[string]any)
		if !ok {
			return nil
		}
		row = ref
	}
	if rawID, present := row["id"]; present {
		id, ok := rawID.(string)
		if !ok || id == "" {
			return nil
		}
		if resource := r.resources[id]; resource != nil {
			if resourceMatchesReference(resource, row) {
				return resource
			}
		}
		// An explicit ID is authoritative. Falling back to kind/name after a
		// missing or contradictory ID could silently select a different object.
		return nil
	}
	kind, kindOK := optionalStringValue(row, "kind")
	namespace, namespaceOK := optionalStringValue(row, "namespace")
	name, nameOK := optionalStringValue(row, "name")
	apiVersion, apiVersionOK := optionalStringValue(row, "apiVersion")
	if !kindOK || !namespaceOK || !nameOK || !apiVersionOK || kind == "" || name == "" {
		return nil
	}
	var match workloadinterface.IMetadata
	for _, resource := range r.resources {
		if resource == nil || resource.GetKind() != kind || resource.GetNamespace() != namespace || resource.GetName() != name {
			continue
		}
		if apiVersion != "" {
			candidateVersion, _ := resource.GetObject()["apiVersion"].(string)
			if candidateVersion != apiVersion {
				continue
			}
		}
		if match != nil {
			return nil
		}
		match = resource
	}
	return match
}

func resourceMatchesReference(resource workloadinterface.IMetadata, row map[string]any) bool {
	if resource == nil {
		return false
	}
	checks := []struct {
		key  string
		want string
	}{
		{"kind", resource.GetKind()},
		{"namespace", resource.GetNamespace()},
		{"name", resource.GetName()},
	}
	for _, check := range checks {
		value, ok := optionalStringValue(row, check.key)
		if !ok || (value != "" && value != check.want) {
			return false
		}
	}
	apiVersion, ok := optionalStringValue(row, "apiVersion")
	if !ok {
		return false
	}
	if apiVersion != "" {
		candidateVersion, _ := resource.GetObject()["apiVersion"].(string)
		if candidateVersion != apiVersion {
			return false
		}
	}
	return true
}

func isSupportedVulnerabilityWorkload(resource workloadinterface.IMetadata) bool {
	if resource == nil {
		return false
	}
	apiVersion, _ := resource.GetObject()["apiVersion"].(string)
	groupVersion, err := schema.ParseGroupVersion(apiVersion)
	if err != nil || groupVersion.Version == "" {
		return false
	}
	switch resource.GetKind() {
	case "Pod", "ReplicationController":
		return groupVersion.Group == ""
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		return groupVersion.Group == "apps"
	case "Job", "CronJob":
		return groupVersion.Group == "batch"
	default:
		return false
	}
}

func workloadKey(kind, namespace, name string) string { return kind + "/" + namespace + "/" + name }

func stringArg(args map[string]any, key string) (string, bool) {
	value, ok := args[key].(string)
	return value, ok && value != ""
}

func jsonStringValues(values []string) []any {
	result := make([]any, len(values))
	for i, value := range values {
		result[i] = value
	}
	return result
}

func jsonStringValuesLimited(values []string, limit int) ([]any, bool) {
	if limit < 0 || len(values) <= limit {
		return jsonStringValues(values), false
	}
	return jsonStringValues(values[:limit]), true
}

func schemaMatchesArg(args map[string]any) ([]string, [][]string, bool) {
	match, hasMatch := args["match"]
	rawMatches, hasMatches := args["matches"]
	if hasMatch == hasMatches {
		return nil, nil, false
	}
	var values []string
	if hasMatch {
		value, ok := match.(string)
		if !ok {
			return nil, nil, false
		}
		values = []string{value}
	} else {
		switch typed := rawMatches.(type) {
		case []any:
			values = make([]string, 0, len(typed))
			for _, raw := range typed {
				value, ok := raw.(string)
				if !ok {
					return nil, nil, false
				}
				values = append(values, value)
			}
		case []string:
			values = append([]string(nil), typed...)
		default:
			return nil, nil, false
		}
	}
	if len(values) == 0 || len(values) > 16 {
		return nil, nil, false
	}
	paths := make([][]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" || len(value) > 512 {
			return nil, nil, false
		}
		parts := strings.Split(value, ".")
		if len(parts) > 32 {
			return nil, nil, false
		}
		for _, part := range parts {
			if part == "" {
				return nil, nil, false
			}
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, nil, false
		}
		seen[value] = struct{}{}
		paths = append(paths, parts)
	}
	return values, paths, true
}

func intArg(value any) (int64, bool) {
	switch value := value.(type) {
	case int:
		return int64(value), true
	case int8:
		return int64(value), true
	case int16:
		return int64(value), true
	case int32:
		return int64(value), true
	case int64:
		return value, true
	case uint:
		if uint64(value) > uint64(^uint64(0)>>1) {
			return 0, false
		}
		return int64(value), true
	case uint8:
		return int64(value), true
	case uint16:
		return int64(value), true
	case uint32:
		return int64(value), true
	case uint64:
		if value > uint64(^uint64(0)>>1) {
			return 0, false
		}
		return int64(value), true
	case float32:
		return integralFloat64(float64(value))
	case float64:
		return integralFloat64(value)
	case json.Number:
		return jsonNumberInt64(value)
	case string:
		parsed, err := strconv.ParseInt(value, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

const (
	maxJSONIntegerLiteralBytes = 128
	maxJSONIntegerExponent     = 128
)

// jsonNumberInt64 converts a syntactically valid JSON number to int64 without
// floating-point rounding or arbitrary-precision allocation. The fixed input
// and exponent limits are deliberately wider than any ordinary int64 spelling,
// while keeping programmatic binder input bounded.
func jsonNumberInt64(value json.Number) (int64, bool) {
	raw := string(value)
	if len(raw) == 0 || len(raw) > maxJSONIntegerLiteralBytes {
		return 0, false
	}
	if _, err := json.Marshal(value); err != nil {
		return 0, false
	}

	mantissa := raw
	exponent := int64(0)
	if exponentAt := strings.IndexAny(raw, "eE"); exponentAt >= 0 {
		mantissa = raw[:exponentAt]
		parsed, err := strconv.ParseInt(raw[exponentAt+1:], 10, 64)
		if err != nil || parsed < -maxJSONIntegerExponent || parsed > maxJSONIntegerExponent {
			return 0, false
		}
		exponent = parsed
	}

	negative := strings.HasPrefix(mantissa, "-")
	if negative {
		mantissa = mantissa[1:]
	}
	fractionDigits := int64(0)
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		fractionDigits = int64(len(mantissa) - dot - 1)
		mantissa = mantissa[:dot] + mantissa[dot+1:]
	}
	digits := strings.TrimLeft(mantissa, "0")
	if digits == "" {
		return 0, true
	}

	scale := exponent - fractionDigits
	switch {
	case scale < 0:
		trim := -scale
		if trim > int64(len(digits)) {
			return 0, false
		}
		cut := len(digits) - int(trim)
		for _, digit := range digits[cut:] {
			if digit != '0' {
				return 0, false
			}
		}
		digits = digits[:cut]
	case scale > 0:
		if scale > 19 || int64(len(digits))+scale > 19 {
			return 0, false
		}
		digits += strings.Repeat("0", int(scale))
	}

	if negative {
		digits = "-" + digits
	}
	parsed, err := strconv.ParseInt(digits, 10, 64)
	return parsed, err == nil
}

func integralFloat64(value float64) (int64, bool) {
	const int64Limit = float64(1 << 63)
	if math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value || value < -int64Limit || value >= int64Limit {
		return 0, false
	}
	return int64(value), true
}

func optionalStringArg(args map[string]any, key string) (string, bool) {
	return optionalStringValue(args, key)
}

func optionalStringValue(values map[string]any, key string) (string, bool) {
	value, present := values[key]
	if !present {
		return "", true
	}
	text, ok := value.(string)
	return text, ok
}

var (
	_ Provider = (*KubescapeRuntime)(nil)
	_ Binder   = (*KubescapeRuntime)(nil)
)
