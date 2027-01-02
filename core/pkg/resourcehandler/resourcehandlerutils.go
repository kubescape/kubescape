package resourcehandler

import (
	"slices"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// templateOwners lists, for each kind that is left to its owner, the
// controllers that stamp that kind out of a template the scan evaluates in
// their place.
var templateOwners = map[string][]schema.GroupKind{
	"Pod": {
		{Group: "apps", Kind: "ReplicaSet"},
		{Group: "apps", Kind: "StatefulSet"},
		{Group: "apps", Kind: "DaemonSet"},
		{Group: "batch", Kind: "Job"},
	},
	"ReplicaSet": {{Group: "apps", Kind: "Deployment"}},
	"Job":        {{Group: "batch", Kind: "CronJob"}},
}

// workloadHasParent reports whether a workload is left to its owner rather
// than scanned on its own: only when its controller reference names a
// controller that creates it from a template, since that template is what the
// scan evaluates instead.
//
// Anything weaker would let the object go unscanned while nothing checks its
// spec. A pod-template-hash label is not ownership: it survives
// `kubectl delete rs --cascade=orphan` and anyone can set it (and
// workloadinterface.GetOwnerReferences invents a ReplicaSet owner from it).
// Neither is any apps/v1 or batch/v1 ownerReference: one without
// controller: true, or one naming a Deployment, ControllerRevision or other
// object that never creates the child, is metadata the object's creator wrote,
// and the garbage collector keeps the object for as long as that owner exists.
func workloadHasParent(obj map[string]any) bool {
	kind, _, _ := unstructured.NestedString(obj, "kind")
	owners, ok := templateOwners[kind]
	if !ok {
		return false
	}
	refs, _, _ := unstructured.NestedSlice(obj, "metadata", "ownerReferences")
	for _, ref := range refs {
		owner, ok := ref.(map[string]any)
		if !ok {
			continue
		}
		if controller, _ := owner["controller"].(bool); !controller {
			continue
		}
		// Kubernetes allows at most one controller reference.
		apiVersion, _ := owner["apiVersion"].(string)
		ownerKind, _ := owner["kind"].(string)
		gv, err := schema.ParseGroupVersion(apiVersion)
		if err != nil {
			return false
		}
		return slices.Contains(owners, schema.GroupKind{Group: gv.Group, Kind: ownerKind})
	}
	return false
}

// utils which are common to all resource handlers
func addSingleResourceToResourceMaps(k8sResources cautils.K8SResources, allResources map[string]workloadinterface.IMetadata, wl workloadinterface.IMetadata, resolver resourceResolver) {
	if wl == nil {
		return
	}
	// if k8sinterface.WorkloadHasParent(wl) {
	// 	return
	// }

	group, version := k8sinterface.SplitApiVersion(wl.GetApiVersion())
	resolved := resolver(group, version, wl.GetKind())
	if len(resolved) != 1 {
		logger.L().Warning("unable to resolve object resource", helpers.String("kind", wl.GetKind()), helpers.String("id", wl.GetID()))
		return
	}

	resourceGroups := append([]string{resolved[0].groupVersionResourceTriplet}, resolved[0].comparisonTriplets...)
	seen := make(map[string]struct{}, len(resourceGroups))
	for _, resourceGroup := range resourceGroups {
		if _, exists := seen[resourceGroup]; exists {
			continue
		}
		seen[resourceGroup] = struct{}{}
		if !slices.Contains(k8sResources[resourceGroup], wl.GetID()) {
			k8sResources[resourceGroup] = append(k8sResources[resourceGroup], wl.GetID())
		}
	}
	allResources[wl.GetID()] = wl
}

func getQueryableResourceMapFromPolicies(frameworks []reporthandling.Framework, resource workloadinterface.IWorkload, scanningScope reporthandling.ScanningScopeType, resolver resourceResolver) (QueryableResources, map[string]bool) {
	return getQueryableResourceMapFromPoliciesWithWarned(frameworks, resource, scanningScope, resolver, make(map[string]struct{}))
}

func getQueryableResourceMapFromPoliciesWithWarned(frameworks []reporthandling.Framework, resource workloadinterface.IWorkload, scanningScope reporthandling.ScanningScopeType, resolver resourceResolver, warned map[string]struct{}) (QueryableResources, map[string]bool) {
	queryableResources := make(QueryableResources)
	excludedRulesMap := make(map[string]bool)
	namespace := getScannedResourceNamespace(resource, resolver)

	var ruleOccurrence int
	for _, framework := range frameworks {
		for _, control := range framework.Controls {
			for _, rule := range control.Rules {
				// Names can repeat across controls and frameworks.
				ruleOccurrence++
				// check if the rule should be skipped according to the scanning scope and the rule attributes
				if cautils.ShouldSkipRuleWithWarned(control, rule, scanningScope, warned) {
					continue
				}

				var resourcesFilterMap map[string]bool = nil
				// for single resource scan, we need to filter the rules and which resources to query according to the given resource
				if resource != nil {
					if resourcesFilterMap = filterRuleMatchesForResource(kindForRule(resource, &rule, scanningScope), rule.Match); resourcesFilterMap == nil {
						// rule does not apply to this resource
						excludedRulesMap[rule.Name] = false
						continue
					}
				}
				// Retain which rules requested each GVR. Collection alone does
				// not mean a controller can stand in for its child for every rule.
				ruleQueries := make(QueryableResources)
				for i := range rule.Match {
					updateQueryableResourcesMapFromRuleMatchObject(&rule.Match[i], resourcesFilterMap, ruleQueries, namespace, resolver)
				}
				for _, qr := range ruleQueries {
					qr.rules = []int{ruleOccurrence}
					queryableResources.Add(qr)
				}
				addCELNamespaceQuery(rule, resource, namespace, queryableResources, resolver)
			}
		}
	}

	return queryableResources, excludedRulesMap
}

func addCELNamespaceQuery(rule reporthandling.PolicyRule, resource workloadinterface.IWorkload, namespace string, queryableResources QueryableResources, resolver resourceResolver) {
	if rule.RuleLanguage != reporthandling.CELLanguage {
		return
	}
	if resource != nil && namespace == "" {
		return
	}

	namespaceMatch := reporthandling.RuleMatchObjects{
		APIGroups:   []string{""},
		APIVersions: []string{"v1"},
		Resources:   []string{"Namespace"},
	}
	updateQueryableResourcesMapFromRuleMatchObject(&namespaceMatch, nil, queryableResources, namespace, resolver)
}

// getScannedResourceNamespace returns the namespace of the scanned resource.
// If input is nil (e.g. cluster scan), returns an empty string
// If the resource is a namespaced or the Namespace itself, returns the namespace name
// In all other cases, returns an empty string
func getScannedResourceNamespace(workload workloadinterface.IWorkload, resolver resourceResolver) string {
	if workload == nil {
		return ""
	}
	if workload.GetKind() == "Namespace" {
		return workload.GetName()
	}

	resolved := resolver(workload.GetGroup(), workload.GetVersion(), workload.GetKind())
	if len(resolved) == 1 && resolved[0].namespaced != nil {
		if *resolved[0].namespaced {
			return workload.GetNamespace()
		}
		return ""
	}

	if k8sinterface.IsResourceInNamespaceScope(workload.GetKind()) {
		return workload.GetNamespace()
	}

	return ""
}

// filterRuleMatchesForResource returns a map, of which resources should be queried for a given resource
// The map is of the form: map[<resource>]bool (The bool value indicates whether the resource should be queried or not)
// The function will return a nil map if the rule does not apply to the given workload
func filterRuleMatchesForResource(resourceKind string, matchObjects []reporthandling.RuleMatchObjects) map[string]bool {
	resourceMap := make(map[string]bool)
	for _, match := range matchObjects {
		for _, resource := range match.Resources {
			resourceMap[resource] = false
		}
	}

	resourceAliases := make(map[string]struct{})
	for _, alias := range offlineManifestResourceAliases(resourceKind) {
		resourceAliases[alias] = struct{}{}
	}
	matchesInputResource := func(resource string) bool {
		_, exists := resourceAliases[strings.ToLower(resource)]
		return exists
	}

	ruleApplies := false
	for resource := range resourceMap {
		// A wildcard resource matches any scanned resource kind.
		if resource == "*" {
			ruleApplies = true
			break
		}
		if matchesInputResource(resource) {
			ruleApplies = true
			break
		}
	}
	if !ruleApplies {
		return nil
	}

	workloadKinds := map[string]bool{
		"Pod":         false,
		"DaemonSet":   false,
		"Deployment":  false,
		"ReplicaSet":  false,
		"StatefulSet": false,
		"CronJob":     false,
		"Job":         false,
	}

	isWorkloadResource := func(resource string) bool {
		resource = strings.ToLower(resource)
		for kind := range workloadKinds {
			if slices.Contains(offlineManifestResourceAliases(kind), resource) {
				return true
			}
		}
		return false
	}

	isInputResourceWorkload := isWorkloadResource(resourceKind)

	for r := range resourceMap {
		// we don't need to query the same resource
		if matchesInputResource(r) {
			continue
		}

		isCurrentResourceWorkload := isWorkloadResource(r)
		resourceMap[r] = !isCurrentResourceWorkload || !isInputResourceWorkload
	}

	return resourceMap
}

// updateQueryableResourcesMapFromRuleMatchObject updates the queryableResources map with the relevant resources from the match object.
// if namespace is not empty, the namespace filter is added to the queryable resources (which are namespaced)
// if resourcesFilterMap is not nil, only the resources with value 'true' will be added to the queryable resources
func updateQueryableResourcesMapFromRuleMatchObject(match *reporthandling.RuleMatchObjects, resourcesFilterMap map[string]bool, queryableResources QueryableResources, namespace string, resolver resourceResolver) {
	for _, apiGroup := range match.APIGroups {
		for _, apiVersions := range match.APIVersions {
			var handledResources []string
			for _, resource := range match.Resources {
				if resourcesFilterMap != nil {
					if relevant := resourcesFilterMap[resource]; !relevant {
						continue
					}
				}
				if sharesOfflineResourceAlias(resource, handledResources) {
					continue
				}
				handledResources = append(handledResources, resource)

				for _, resolved := range resolver(apiGroup, apiVersions, resource) {
					resolvedGroup, resolvedVersion, resourceName := k8sinterface.StringToResourceGroup(resolved.groupVersionResourceTriplet)
					gvr := &schema.GroupVersionResource{Group: resolvedGroup, Version: resolvedVersion, Resource: resourceName}
					globalFieldSelector := getNamespacesSelector(resource, namespace, "=")
					if resolved.namespaced != nil {
						globalFieldSelector = getNamespacesSelectorForScope(gvr, namespace, "=", *resolved.namespaced)
					}
					queryableResource := QueryableResource{
						GroupVersionResourceTriplet: resolved.groupVersionResourceTriplet,
						Namespaced:                  resolved.namespaced,
						Kind:                        resolved.kind,
					}
					queryableResource.AddFieldSelector(globalFieldSelector)

					if len(match.FieldSelector) == 0 {
						queryableResources.Add(queryableResource)
						continue
					}

					for _, fieldSelector := range match.FieldSelector {
						qrCopy := queryableResource.Copy()
						qrCopy.AddFieldSelector(fieldSelector)
						qrCopy.RuleFiltered = true
						queryableResources.Add(qrCopy)
					}

				}
			}
		}
	}
}

func sharesOfflineResourceAlias(resource string, handledResources []string) bool {
	resource = strings.ToLower(resource)
	for _, handled := range handledResources {
		handled = strings.ToLower(handled)
		if resource == handled || slices.Contains(offlineManifestResourceAliases(resource), handled) ||
			slices.Contains(offlineManifestResourceAliases(handled), resource) {
			return true
		}
	}
	return false
}
