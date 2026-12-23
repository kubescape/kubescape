package cel

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/namespaceselector"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
)

// BindingScope is a ValidatingAdmissionPolicyBinding's spec.matchResources:
// which of the objects its policy matches the binding actually binds. At
// admission a binding only supplies its paramRef (and its validationActions)
// to the requests it covers, so the scan must apply the binding's params to
// exactly those objects.
//
// A nil *BindingScope is a binding without matchResources, which covers every
// object the policy matches.
type BindingScope struct {
	matchResources    admissionregistrationv1.MatchResources
	namespaceSelector labels.Selector
	// owner is whose rules these are, "binding" or "policy", for messages.
	owner string
	// knownNames makes a match on a guessed resource name unknown rather than
	// a match. See RequireKnownResourceNames.
	knownNames bool
}

// RequireKnownResourceNames makes Covers treat resource names strictly, for
// callers that report enforcement. A built-in Kubernetes kind has a known name,
// which is compared exactly. Any other kind has only a guessed plural, or one
// its own annotation declares, and a CRD may register any name, so whether a
// rule naming a resource reaches it cannot be established.
func (s *BindingScope) RequireKnownResourceNames() {
	if s != nil {
		s.knownNames = true
	}
}

// ParseBindingScope reads spec.matchResources from a binding. It returns nil
// when the binding has none.
//
// The apiserver defaults a binding's matchResources on create (matchPolicy
// Equivalent, empty namespaceSelector and objectSelector), so a live binding
// written with `matchResources: {}` - as `kubescape vap create-policy-binding`
// writes it - comes back carrying those defaults even though it narrows
// nothing. Nil selectors are read the same way, so an offline binding that was
// never defaulted behaves like the live one.
//
// A selector that will not parse is an error rather than a widening: the
// apiserver rejects such a binding on create, so one reaching the scan is not
// something admission ever enforced, and guessing its scope would put the
// binding's params on objects it may never bind.
func ParseBindingScope(binding map[string]any) (*BindingScope, error) {
	return parseMatchScope(binding, "matchResources", "binding")
}

// ParsePolicyScope reads a policy's spec.matchConstraints with the same strict
// matching as a binding's matchResources; the two fields share one API type.
// It is for callers that must prove admission hands an object to the policy.
// VAP.AppliesTo answers a different question, whether the scan should evaluate
// the object, and widens the match when it is unsure.
func ParsePolicyScope(policy map[string]any) (*BindingScope, error) {
	return parseMatchScope(policy, "matchConstraints", "policy")
}

func parseMatchScope(obj map[string]any, field, owner string) (*BindingScope, error) {
	raw, found, err := unstructured.NestedMap(obj, "spec", field)
	if err != nil {
		return nil, fmt.Errorf("read spec.%s: %w", field, err)
	}
	if !found {
		return nil, nil
	}
	scope := &BindingScope{owner: owner}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &scope.matchResources); err != nil {
		return nil, fmt.Errorf("decode spec.%s: %w", field, err)
	}
	scope.namespaceSelector, err = parseSelector(scope.matchResources.NamespaceSelector)
	if err != nil {
		return nil, fmt.Errorf("spec.%s.namespaceSelector: %w", field, err)
	}
	if _, err := parseSelector(scope.matchResources.ObjectSelector); err != nil {
		return nil, fmt.Errorf("spec.%s.objectSelector: %w", field, err)
	}
	return scope, nil
}

// parseSelector converts a binding selector, reading nil as the empty selector
// the apiserver defaults it to (which matches everything), not as the "match
// nothing" metav1.LabelSelectorAsSelector gives nil.
func parseSelector(selector *metav1.LabelSelector) (labels.Selector, error) {
	if selector == nil {
		return labels.Everything(), nil
	}
	return metav1.LabelSelectorAsSelector(selector)
}

// Covers reports whether the binding binds obj, following the apiserver's
// policy matcher (admission/plugin/policy/matching Matcher.Matches): the
// namespaceSelector, then the objectSelector, then excludeResourceRules, then
// resourceRules, where an empty list covers everything the policy matches.
// The caller has already checked the policy's own matchConstraints.
//
// The answer picks the params obj is evaluated with, so it has to be proven:
// when it depends on something the scan cannot establish, Covers returns an
// error instead of a guess. That happens when
//   - a non-empty namespaceSelector needs a namespace the scan does not know:
//     the object has no metadata.namespace and its kind is not known to be
//     cluster-scoped, or its Namespace was not collected;
//   - a rule's scope needs a scope the scan does not know;
//   - under the Equivalent matchPolicy, a rule matches the object's resource
//     except for its group or version. Only the cluster knows which group
//     versions are equivalent.
//
// An object the binding provably does not bind is answered without the
// missing input.
//
// namespaceObject is the scanned Namespace of a namespaced obj, or nil when the
// scan did not collect it.
func (s *BindingScope) Covers(obj, namespaceObject map[string]any) (bool, error) {
	if s == nil {
		return true, nil
	}
	if !objectSelectorMatches(s.matchResources.ObjectSelector, obj) {
		return false, nil
	}
	target, ok := newScopedObject(obj)
	if !ok {
		return false, fmt.Errorf("the resource's apiVersion and kind are unreadable, so the %s's resource rules cannot be matched", s.owner)
	}
	var names resourceNaming
	scopeTarget := target
	if s.knownNames {
		names = namingOf(obj, target)
		scopeTarget.resources = names.verified()
	}
	scope := resolveObjectScope(obj, scopeTarget)

	namespaceMatches, namespaceErr := s.namespaceSelectorMatches(obj, scope, namespaceObject)
	if namespaceErr == nil && !namespaceMatches {
		return false, nil
	}

	matchPolicy := effectiveMatchPolicy(&s.matchResources)
	var unknown error
	for i := range s.matchResources.ExcludeResourceRules {
		switch s.ruleMatches(&s.matchResources.ExcludeResourceRules[i], target, scope, matchPolicy, names, true) {
		case ruleMatch:
			return false, nil
		case ruleUnknown:
			unknown = s.errRuleUnknown("excludeResourceRules")
		}
	}
	if len(s.matchResources.ResourceRules) > 0 {
		included := ruleNoMatch
		for i := range s.matchResources.ResourceRules {
			if m := s.ruleMatches(&s.matchResources.ResourceRules[i], target, scope, matchPolicy, names, false); m > included {
				included = m
			}
		}
		switch included {
		case ruleNoMatch:
			return false, nil
		case ruleUnknown:
			if unknown == nil {
				unknown = s.errRuleUnknown("resourceRules")
			}
		}
	}
	if namespaceErr != nil {
		return false, namespaceErr
	}
	if unknown != nil {
		return false, unknown
	}
	return true, nil
}

func (s *BindingScope) errRuleUnknown(field string) error {
	return fmt.Errorf("whether the %s's %s match the resource depends on its scope, on which API versions the cluster treats as equivalent, or on the resource name the cluster registers for its kind, which the scan cannot establish", s.owner, field)
}

// objectScope is what the scan can establish about where an object lives.
type objectScope int

const (
	scopeUnknown objectScope = iota
	scopeNamespaced
	scopeCluster
)

// resolveObjectScope establishes obj's scope from what the scan has: a
// Namespace is cluster-scoped, as the apiserver's matchers treat it; a known
// kind takes its scope from the cluster's discovery (or k8s-interface's
// built-in resource list offline); and an object of any other kind is
// namespaced when it carries metadata.namespace. The kind is consulted before
// the field because the apiserver clears metadata.namespace on a cluster-scoped
// object, so a ClusterRole manifest that sets one is still cluster-scoped. An
// offline manifest commonly omits metadata.namespace, so a missing namespace
// alone proves nothing.
func resolveObjectScope(obj map[string]any, target scopedObject) objectScope {
	if isNamespaceObject(obj) {
		return scopeCluster
	}
	groupVersion := servedGroupVersion(target)
	for _, resource := range target.resources {
		served, ok := k8sinterface.GetResourceFromGroupMapping(resource)
		if !ok || !slices.Contains(served, groupVersion) {
			continue
		}
		gvr := target.gvr.GroupVersion().WithResource(resource)
		if k8sinterface.IsNamespaceScope(&gvr) {
			return scopeNamespaced
		}
		return scopeCluster
	}
	if isNamespaced(obj) {
		return scopeNamespaced
	}
	return scopeUnknown
}

// namespaceSelectorMatches mirrors the apiserver's namespace matcher
// (webhook/predicates/namespace Matcher.MatchNamespaceSelector): an empty
// selector matches, a Namespace is matched on its own labels, and a
// cluster-scoped object is never exempted. A namespaced object is matched on
// its Namespace's labels, which needs both its namespace and the collected
// Namespace object.
func (s *BindingScope) namespaceSelectorMatches(obj map[string]any, scope objectScope, namespaceObject map[string]any) (bool, error) {
	if s.namespaceSelector.Empty() {
		return true, nil
	}
	if isNamespaceObject(obj) {
		name, _, _ := unstructured.NestedString(obj, "metadata", "name")
		matched, _ := namespaceselector.Matches(s.namespaceSelector, name, objectLabels(obj), true)
		return matched, nil
	}
	switch scope {
	case scopeCluster:
		return true, nil
	case scopeUnknown:
		return false, fmt.Errorf("the resource has no metadata.namespace and its kind is not known to be cluster-scoped, so the %s's namespaceSelector cannot be evaluated", s.owner)
	}
	namespace, _, _ := unstructured.NestedString(obj, "metadata", "namespace")
	if namespace == "" {
		return false, fmt.Errorf("the resource is namespaced but has no metadata.namespace, so the %s's namespaceSelector cannot be evaluated", s.owner)
	}
	collected := namespaceObject != nil
	var nsLabels map[string]string
	if collected {
		nsLabels = objectLabels(namespaceObject)
	}
	matched, determinable := namespaceselector.Matches(s.namespaceSelector, namespace, nsLabels, collected)
	if !determinable {
		return false, fmt.Errorf("namespace %q was not collected, so the %s's namespaceSelector cannot be evaluated", namespace, s.owner)
	}
	return matched, nil
}

// ruleResult is a three-way rule match, ordered so the strongest result wins.
type ruleResult int

const (
	ruleNoMatch ruleResult = iota
	ruleUnknown
	ruleMatch
)

// resourceNaming is what is known about an object's resource name: exact holds
// it for a built-in kind, and is empty when only a guess or an annotation is
// available.
type resourceNaming struct{ exact string }

// verified lists the names safe to look the object's resource up by.
func (n resourceNaming) verified() []string {
	if n.exact == "" {
		return nil
	}
	return []string{n.exact}
}

// extensionKinds are the built-in kinds client-go's scheme does not carry.
var extensionKinds = map[schema.GroupKind]bool{
	{Group: "apiextensions.k8s.io", Kind: "CustomResourceDefinition"}: true,
	{Group: "apiregistration.k8s.io", Kind: "APIService"}:             true,
}

// namingOf establishes the object's resource name from its kind. The known
// resource list says which names a group and version serve, but not for which
// kind, so finding a guessed or annotated plural there does not prove it is
// this kind's: another kind may be registered under it. Only the built-in kinds
// are certain, because their names are fixed and follow the plural rules.
func namingOf(obj map[string]any, target scopedObject) resourceNaming {
	kind, _ := obj["kind"].(string)
	gvk := target.gvr.GroupVersion().WithKind(kind)
	if !scheme.Scheme.Recognizes(gvk) && !extensionKinds[gvk.GroupKind()] {
		return resourceNaming{}
	}
	groupVersion := servedGroupVersion(target)
	for _, resource := range guessedResourceNames(gvk.GroupVersion(), kind) {
		if served, ok := k8sinterface.GetResourceFromGroupMapping(resource); ok && slices.Contains(served, groupVersion) {
			return resourceNaming{exact: resource}
		}
	}
	return resourceNaming{}
}

// servedGroupVersion spells target's group and version as k8sinterface does.
func servedGroupVersion(target scopedObject) string {
	if target.gvr.Group == "" {
		return "/" + target.gvr.Version
	}
	return target.gvr.GroupVersion().String()
}

// resourceMatch decides the resources half of a rule. exclude is set for an
// excludeResourceRules entry.
func (s *BindingScope) resourceMatch(rule *admissionregistrationv1.NamedRuleWithOperations, target scopedObject, names resourceNaming, exclude bool) ruleResult {
	switch {
	case !s.knownNames:
		if matchesResource(rule.Resources, target.resources) {
			return ruleMatch
		}
	case names.exact != "":
		if namesResource(rule.Resources, names.exact) {
			return ruleMatch
		}
	case matchesResource(rule.Resources, nil): // only "*" matches no candidate
		return ruleMatch
	case matchesResource(rule.Resources, target.resources):
		return ruleUnknown
	// An exclusion naming another resource of the object's own group may still
	// be naming this kind under the plural it really registers.
	case exclude && matchesValue(rule.APIGroups, target.gvr.Group) &&
		slices.ContainsFunc(rule.Resources, func(r string) bool { return !strings.Contains(r, "/") || strings.HasSuffix(r, "/*") }):
		return ruleUnknown
	}
	return ruleNoMatch
}

// namesResource is matchesResource for a single name that is known for certain.
func namesResource(allowed []string, name string) bool {
	return slices.ContainsFunc(allowed, func(a string) bool {
		resource, subresource, _ := strings.Cut(a, "/")
		return (subresource == "" || subresource == "*") && (resource == "*" || resource == name)
	})
}

// ruleMatches matches one of the binding's resource rules without the
// widening AppliesTo allows a policy's own rules. A policy that evaluates an
// object it would not match at admission only reports an extra result; a
// binding that covers an object it does not bind hands it params that can
// suppress a finding. So the scope must be known whenever the rule restricts
// it, and under the Equivalent matchPolicy a rule naming another group or
// version of the object's resource is unknown rather than a match.
func (s *BindingScope) ruleMatches(rule *admissionregistrationv1.NamedRuleWithOperations, target scopedObject, scope objectScope, matchPolicy admissionregistrationv1.MatchPolicyType, names resourceNaming, exclude bool) ruleResult {
	result := s.resourceMatch(rule, target, names, exclude)
	if result == ruleNoMatch ||
		!matchesOperation(rule.Operations) ||
		!matchesName(rule.ResourceNames, target.name) {
		return ruleNoMatch
	}
	if rule.Scope != nil && *rule.Scope != admissionregistrationv1.AllScopes {
		switch {
		case scope == scopeUnknown:
			result = ruleUnknown
		case (*rule.Scope == admissionregistrationv1.ClusterScope) != (scope == scopeCluster):
			return ruleNoMatch
		}
	}
	if !matchesValue(rule.APIGroups, target.gvr.Group) || !matchesValue(rule.APIVersions, target.gvr.Version) {
		if matchPolicy != admissionregistrationv1.Equivalent {
			return ruleNoMatch
		}
		result = ruleUnknown
	}
	return result
}

// isNamespaceObject reports whether obj is a core/v1 Namespace.
func isNamespaceObject(obj map[string]any) bool {
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	return apiVersion == "v1" && kind == "Namespace"
}

func objectLabels(obj map[string]any) map[string]string {
	objLabels, _, _ := unstructured.NestedStringMap(obj, "metadata", "labels")
	return objLabels
}
