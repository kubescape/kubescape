package cel

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func rule(groups, versions, resources []string) admissionregistrationv1.NamedRuleWithOperations {
	return admissionregistrationv1.NamedRuleWithOperations{
		RuleWithOperations: admissionregistrationv1.RuleWithOperations{
			Rule: admissionregistrationv1.Rule{
				APIGroups:   groups,
				APIVersions: versions,
				Resources:   resources,
			},
		},
	}
}

func vapWithConstraints(rules ...admissionregistrationv1.NamedRuleWithOperations) *VAP {
	return &VAP{matchConstraints: &admissionregistrationv1.MatchResources{ResourceRules: rules}}
}

func obj(apiVersion, kind string) map[string]any {
	return map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": "x"}}
}

func TestVAPAppliesTo(t *testing.T) {
	// A C-0017-shaped constraint: core pods + apps workloads + batch jobs.
	pods := rule([]string{""}, []string{"v1"}, []string{"pods"})
	workloads := rule([]string{"apps"}, []string{"v1"}, []string{"deployments", "replicasets", "daemonsets", "statefulsets"})
	jobs := rule([]string{"batch"}, []string{"v1"}, []string{"jobs", "cronjobs"})
	v := vapWithConstraints(pods, workloads, jobs)

	cases := []struct {
		name       string
		apiVersion string
		kind       string
		want       bool
	}{
		{"pod matches core/pods", "v1", "Pod", true},
		{"deployment matches apps/deployments", "apps/v1", "Deployment", true},
		{"cronjob matches batch/cronjobs", "batch/v1", "CronJob", true},
		{"configmap is out of scope", "v1", "ConfigMap", false},
		{"deployment in wrong group is out of scope", "v1", "Deployment", false},
		{"pod at another version of its group is in scope", "v2", "Pod", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, v.AppliesTo(obj(tc.apiVersion, tc.kind)))
		})
	}
}

// annotated returns obj carrying the resource-plural hint.
func annotated(o map[string]any, plural string) map[string]any {
	o["metadata"].(map[string]any)["annotations"] = map[string]any{resourcePluralAnnotation: plural}
	return o
}

// TestVAPAppliesToCRDPlural covers the plurals the kind->resource guess does not
// produce. A CRD registers spec.names.plural itself, so a policy constraining
// "worker-pools" would be silently dropped by an exact compare against the
// guessed "workerpools": the control evaluates against nothing and reads clean.
func TestVAPAppliesToCRDPlural(t *testing.T) {
	const apiVersion = "agentsubstrate.google.com/v1"
	workerPool := func() map[string]any { return obj(apiVersion, "WorkerPool") }

	cases := []struct {
		name      string
		resources []string
		obj       map[string]any
		want      bool
	}{
		{"hyphenated plural matches the guess", []string{"worker-pools"}, workerPool(), true},
		{"underscored plural matches the guess", []string{"worker_pools"}, workerPool(), true},
		{"guessed plural still matches exactly", []string{"workerpools"}, workerPool(), true},
		{"annotation resolves a plural the guess cannot reach", []string{"wpools"}, annotated(workerPool(), "wpools"), true},
		{"annotated plural matches a separated rule", []string{"worker-pools"}, annotated(workerPool(), "workerpools"), true},
		{"unreachable plural without the annotation is out of scope", []string{"wpools"}, workerPool(), false},
		{"blank annotation falls back to the guess", []string{"workerpools"}, annotated(workerPool(), "  "), true},
		{"an unrelated resource is still out of scope", []string{"actortemplates"}, workerPool(), false},
		{"a subresource rule never matches the bare resource", []string{"worker-pools/status"}, workerPool(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := vapWithConstraints(rule([]string{"agentsubstrate.google.com"}, []string{"v1"}, tc.resources))
			assert.Equal(t, tc.want, v.AppliesTo(tc.obj))
		})
	}

	t.Run("exclusion honors the same plural resolution", func(t *testing.T) {
		v := &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
			ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{rule([]string{"*"}, []string{"*"}, []string{"*"})},
			ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{rule([]string{"agentsubstrate.google.com"}, []string{"v1"}, []string{"worker-pools"})},
		}}
		assert.False(t, v.AppliesTo(workerPool()))
		assert.True(t, v.AppliesTo(obj(apiVersion, "ActorTemplate")))
	})

	t.Run("annotations that are not a string map fall back to the guess", func(t *testing.T) {
		o := workerPool()
		o["metadata"].(map[string]any)["annotations"] = map[string]any{resourcePluralAnnotation: 42}
		v := vapWithConstraints(rule([]string{"agentsubstrate.google.com"}, []string{"v1"}, []string{"workerpools"}))
		assert.True(t, v.AppliesTo(o))
	})
}

func TestVAPAppliesToWildcards(t *testing.T) {
	any := vapWithConstraints(rule([]string{"*"}, []string{"*"}, []string{"*"}))
	assert.True(t, any.AppliesTo(obj("v1", "Pod")))
	assert.True(t, any.AppliesTo(obj("apps/v1", "Deployment")))
	assert.True(t, any.AppliesTo(obj("networking.k8s.io/v1", "NetworkPolicy")))
}

func TestVAPAppliesToNoConstraintsEvaluates(t *testing.T) {
	// Missing matchConstraints is a malformed-policy edge; fall back to
	// evaluating rather than silently skipping everything.
	v := &VAP{}
	assert.True(t, v.AppliesTo(obj("v1", "Pod")))
}

// canonicalKinds maps a matchConstraints resource to the Kind the scanner feeds
// for it. The one silent-failure mode of appliesTo is UnsafeGuessKindToResource
// mis-guessing a plural (irregular kind or a CRD), which would quietly drop a
// resource the control should evaluate. This table is the ground truth the guess
// is checked against.
var canonicalKinds = map[string]string{
	"clusterrolebindings":      "ClusterRoleBinding",
	"clusterroles":             "ClusterRole",
	"configmaps":               "ConfigMap",
	"cronjobs":                 "CronJob",
	"csistoragecapacities":     "CSIStorageCapacity",
	"daemonsets":               "DaemonSet",
	"deployments":              "Deployment",
	"endpoints":                "Endpoints",
	"endpointslices":           "EndpointSlice",
	"horizontalpodautoscalers": "HorizontalPodAutoscaler",
	"ingresses":                "Ingress",
	"jobs":                     "Job",
	"leases":                   "Lease",
	"persistentvolumeclaims":   "PersistentVolumeClaim",
	"poddisruptionbudgets":     "PodDisruptionBudget",
	"pods":                     "Pod",
	"podtemplates":             "PodTemplate",
	"replicasets":              "ReplicaSet",
	"replicationcontrollers":   "ReplicationController",
	"rolebindings":             "RoleBinding",
	"roles":                    "Role",
	"sandboxes":                "Sandbox",
	"sandboxtemplates":         "SandboxTemplate",
	"secrets":                  "Secret",
	"serviceaccounts":          "ServiceAccount",
	"services":                 "Service",
	"statefulsets":             "StatefulSet",
	"workerpools":              "WorkerPool",
}

// TestVAPAppliesToCoversEveryBundleKind walks every policy in the embedded bundle
// and asserts appliesTo accepts an object of the Kind each constrained resource
// stands for. It is driven by the bundle, so a `make sync-vap` that introduces a
// policy for a new kind fails here (unknown resource -> add it to canonicalKinds)
// rather than silently dropping that kind at scan time once the guess is wrong.
func TestVAPAppliesToCoversEveryBundleKind(t *testing.T) {
	catalog, err := getVAPCatalog()
	require.NoError(t, err)
	require.NotEmpty(t, catalog.byName, "bundle parsed to no policies")

	for name, vap := range catalog.byName {
		if vap.matchConstraints == nil {
			continue
		}
		for _, rr := range vap.matchConstraints.ResourceRules {
			// A resource rule is a cross-product: every apiGroup x apiVersion x
			// resource it lists is in scope. Check all of them, so a rule that
			// ever lists more than one group or version is fully covered rather
			// than asserted on one arbitrary combination.
			for _, group := range defaultIfEmpty(rr.APIGroups, "") {
				if group == "*" {
					group = ""
				}
				for _, version := range defaultIfEmpty(rr.APIVersions, "v1") {
					if version == "*" {
						version = "v1"
					}
					apiVersion := version
					if group != "" {
						apiVersion = group + "/" + version
					}
					for _, res := range rr.Resources {
						if res == "*" || strings.Contains(res, "/") {
							continue // wildcard or subresource: not a scanned top-level kind
						}
						kind, ok := canonicalKinds[res]
						require.Truef(t, ok, "policy %q constrains resource %q with no canonical Kind in the test; add it to canonicalKinds and confirm UnsafeGuessKindToResource maps that Kind back to %q", name, res, res)
						assert.Truef(t, vap.AppliesTo(obj(apiVersion, kind)),
							"policy %q constrains %q but appliesTo rejects a %s %s; annotate scanned %s objects with %s=%q if the guess cannot reach that plural", name, res, apiVersion, kind, kind, resourcePluralAnnotation, res)
					}
				}
			}
		}
	}
}

// defaultIfEmpty keeps the loop above total: a rule that omits apiGroups or
// apiVersions still yields one combination to assert on.
func defaultIfEmpty(xs []string, fallback string) []string {
	if len(xs) > 0 {
		return xs
	}
	return []string{fallback}
}

func TestVAPAppliesToExcludeRules(t *testing.T) {
	v := &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
		ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{rule([]string{""}, []string{"v1"}, []string{"pods", "configmaps"})},
		ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{rule([]string{""}, []string{"v1"}, []string{"configmaps"})},
	}}
	assert.True(t, v.AppliesTo(obj("v1", "Pod")))
	assert.False(t, v.AppliesTo(obj("v1", "ConfigMap")), "excluded resource must not apply")
}

// withOps returns a copy of the rule constrained to the given operations.
func withOps(r admissionregistrationv1.NamedRuleWithOperations, ops ...admissionregistrationv1.OperationType) admissionregistrationv1.NamedRuleWithOperations {
	r.Operations = ops
	return r
}

// TestVAPAppliesToOperations pins the operation side of rule matching: the scan
// models every resource as a CREATE, so a rule that fires only on other
// operations must not match — at admission that policy would never be handed
// the object we are scanning.
func TestVAPAppliesToOperations(t *testing.T) {
	pods := rule([]string{""}, []string{"v1"}, []string{"pods"})

	cases := []struct {
		name string
		ops  []admissionregistrationv1.OperationType
		want bool
	}{
		{"CREATE matches", []admissionregistrationv1.OperationType{admissionregistrationv1.Create}, true},
		{"CREATE and UPDATE matches (the bundle's shape)", []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update}, true},
		{"wildcard matches", []admissionregistrationv1.OperationType{admissionregistrationv1.OperationAll}, true},
		{"UPDATE-only does not match a modeled CREATE", []admissionregistrationv1.OperationType{admissionregistrationv1.Update}, false},
		{"DELETE-only does not match a modeled CREATE", []admissionregistrationv1.OperationType{admissionregistrationv1.Delete}, false},
		{"no operations (malformed) falls back to matching", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := vapWithConstraints(withOps(pods, tc.ops...))
			assert.Equal(t, tc.want, v.AppliesTo(obj("v1", "Pod")))
		})
	}

	t.Run("an exclusion scoped to UPDATE does not exempt the modeled CREATE", func(t *testing.T) {
		v := &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
			ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{withOps(pods, admissionregistrationv1.Create)},
			ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{withOps(pods, admissionregistrationv1.Update)},
		}}
		assert.True(t, v.AppliesTo(obj("v1", "Pod")), "the exclusion only covers UPDATE, so the CREATE we model is still matched")
	})
}

// withScope returns a copy of the rule constrained to the given scope.
func withScope(r admissionregistrationv1.NamedRuleWithOperations, scope admissionregistrationv1.ScopeType) admissionregistrationv1.NamedRuleWithOperations {
	r.Scope = &scope
	return r
}

// inNamespace returns a copy of the object placed in a namespace, which is what
// proves it namespaced offline.
func inNamespace(o map[string]any, namespace string) map[string]any {
	meta, _ := o["metadata"].(map[string]any)
	placed := make(map[string]any, len(meta))
	for k, v := range meta {
		placed[k] = v
	}
	placed["namespace"] = namespace

	out := make(map[string]any, len(o))
	for k, v := range o {
		out[k] = v
	}
	out["metadata"] = placed
	return out
}

// TestVAPAppliesToScope pins the scope side of rule matching. A Cluster rule is
// the only one that narrows offline: an object carrying a namespace is proven
// namespaced, so admission would never hand it to that rule. An absent
// namespace proves nothing (the apiserver defaults it before admission), so
// every other combination stays matched.
func TestVAPAppliesToScope(t *testing.T) {
	pods := rule([]string{""}, []string{"v1"}, []string{"pods"})

	cases := []struct {
		name      string
		scope     *admissionregistrationv1.ScopeType
		namespace string
		want      bool
	}{
		{"unset scope matches a namespaced object", nil, "prod", true},
		{"unset scope matches an object with no namespace", nil, "", true},
		{"wildcard scope matches a namespaced object", scopePtr(admissionregistrationv1.AllScopes), "prod", true},
		{"Namespaced scope matches a namespaced object", scopePtr(admissionregistrationv1.NamespacedScope), "prod", true},
		{"Namespaced scope still matches when the namespace is absent", scopePtr(admissionregistrationv1.NamespacedScope), "", true},
		{"Cluster scope does not match a namespaced object", scopePtr(admissionregistrationv1.ClusterScope), "prod", false},
		{"Cluster scope matches when the namespace is absent", scopePtr(admissionregistrationv1.ClusterScope), "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := pods
			r.Scope = tc.scope
			o := obj("v1", "Pod")
			if tc.namespace != "" {
				o = inNamespace(o, tc.namespace)
			}
			assert.Equal(t, tc.want, vapWithConstraints(r).AppliesTo(o))
		})
	}

	t.Run("a Cluster-scoped exclusion does not exempt a namespaced object", func(t *testing.T) {
		v := &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
			ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{pods},
			ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{withScope(pods, admissionregistrationv1.ClusterScope)},
		}}
		assert.True(t, v.AppliesTo(inNamespace(obj("v1", "Pod"), "prod")),
			"the exclusion only covers cluster-scoped objects, so a namespaced one is still matched")
	})
}

func scopePtr(s admissionregistrationv1.ScopeType) *admissionregistrationv1.ScopeType { return &s }

// TestVAPAppliesToScopedExclusionNeedsProvenScope pins that a scoped
// excludeResourceRules entry exempts an object only when the object's scope is
// proven. An exclusion that matched on an unknown scope would drop the object
// from the policy, and the scan would report a pass the cluster never makes: a
// Deployment manifest with no metadata.namespace is namespaced once admitted,
// and a ClusterRole is never namespaced.
func TestVAPAppliesToScopedExclusionNeedsProvenScope(t *testing.T) {
	everything := rule([]string{"*"}, []string{"*"}, []string{"*"})
	excluding := func(scope admissionregistrationv1.ScopeType) *VAP {
		return &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
			ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{everything},
			ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{withScope(everything, scope)},
		}}
	}
	deployment := obj("apps/v1", "Deployment")
	clusterRole := obj("rbac.authorization.k8s.io/v1", "ClusterRole")
	namespace := obj("v1", "Namespace")
	unknownKind := obj("example.com/v1", "Widget")

	cases := []struct {
		name  string
		scope admissionregistrationv1.ScopeType
		obj   map[string]any
		want  bool
	}{
		{"Cluster exclusion keeps a Deployment that omits its namespace", admissionregistrationv1.ClusterScope, deployment, true},
		{"Cluster exclusion keeps a namespaced Deployment", admissionregistrationv1.ClusterScope, inNamespace(deployment, "prod"), true},
		{"Cluster exclusion exempts a ClusterRole", admissionregistrationv1.ClusterScope, clusterRole, false},
		{"Cluster exclusion exempts a Namespace", admissionregistrationv1.ClusterScope, namespace, false},
		{"Cluster exclusion keeps an object of unknown scope", admissionregistrationv1.ClusterScope, unknownKind, true},
		{"Namespaced exclusion keeps a ClusterRole", admissionregistrationv1.NamespacedScope, clusterRole, true},
		{"Namespaced exclusion keeps a Namespace", admissionregistrationv1.NamespacedScope, namespace, true},
		{"Namespaced exclusion keeps a ClusterRole that sets metadata.namespace", admissionregistrationv1.NamespacedScope, inNamespace(clusterRole, "prod"), true},
		{"Cluster exclusion exempts a ClusterRole that sets metadata.namespace", admissionregistrationv1.ClusterScope, inNamespace(clusterRole, "prod"), false},
		{"Namespaced exclusion exempts a Deployment that omits its namespace", admissionregistrationv1.NamespacedScope, deployment, false},
		{"Namespaced exclusion exempts a namespaced Deployment", admissionregistrationv1.NamespacedScope, inNamespace(deployment, "prod"), false},
		{"Namespaced exclusion keeps an object of unknown scope", admissionregistrationv1.NamespacedScope, unknownKind, true},
		{"Namespaced exclusion exempts an object of unknown kind with a namespace", admissionregistrationv1.NamespacedScope, inNamespace(unknownKind, "prod"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, excluding(tc.scope).AppliesTo(tc.obj))
		})
	}
}

// TestBundleControlRulesAllMatchModeledCreate is the safety case for honoring
// operations, and it is the assertion the kind sweep cannot make: that sweep
// skips subresources, which is exactly where the bundle's non-CREATE rules
// live. Every controlId-bearing policy must have rules the modeled CREATE
// matches, otherwise that control silently loses those resources at scan time
// (an exclusion is only Debug-logged, so there is no signal in the output). A
// `make sync-vap` introducing an UPDATE-only control fails here instead.
func TestBundleControlRulesAllMatchModeledCreate(t *testing.T) {
	catalog, err := getVAPCatalog()
	require.NoError(t, err)
	require.NotEmpty(t, catalog.byControl)

	for id, vap := range catalog.byControl {
		if vap.matchConstraints == nil {
			continue
		}
		for _, rr := range vap.matchConstraints.ResourceRules {
			assert.Truef(t, matchesOperation(rr.Operations),
				"control %q has a rule scoped to %v, which the modeled CREATE will not match; that control silently loses those resources", id, rr.Operations)
		}
	}
}

// TestBundleUsesNoUnevaluatedScoping records the other half of the safety case:
// the scoping knobs this package evaluates or refuses are all unused by the
// vendored bundle today, so none of it changes a shipped control's behaviour.
// When a sync does introduce one, this test is the notice that the handling
// stopped being theoretical and wants checking against a real policy.
func TestBundleUsesNoUnevaluatedScoping(t *testing.T) {
	catalog, err := getVAPCatalog()
	require.NoError(t, err)

	for name, vap := range catalog.byName {
		if vap.matchConstraints == nil {
			continue
		}
		assert.Falsef(t, selectorNarrows(vap.matchConstraints.NamespaceSelector),
			"policy %q now uses a namespaceSelector: loadVAP refuses it, so confirm a control-wide skip is the outcome you want", name)
		assert.Falsef(t, selectorNarrows(vap.matchConstraints.ObjectSelector),
			"policy %q now uses an objectSelector: appliesTo evaluates it against the object's labels, so confirm that matches the policy's intent", name)

		rules := append(append([]admissionregistrationv1.NamedRuleWithOperations{}, vap.matchConstraints.ResourceRules...), vap.matchConstraints.ExcludeResourceRules...)
		for _, rr := range rules {
			assert.Emptyf(t, rr.ResourceNames,
				"policy %q now uses resourceNames: appliesTo matches it against metadata.name, so confirm the scanned manifests carry the names it expects", name)
			assert.Truef(t, rr.Scope == nil || *rr.Scope == admissionregistrationv1.AllScopes,
				"policy %q now scopes a rule to %v: appliesTo narrows a Cluster rule by the object's namespace, so confirm that matches the policy's intent", name, rr.Scope)
		}
	}
}

func TestVAPAppliesToObjectSelector(t *testing.T) {
	pods := rule([]string{""}, []string{"v1"}, []string{"pods"})
	labelled := func(labels map[string]any) map[string]any {
		o := obj("v1", "Pod")
		o["metadata"].(map[string]any)["labels"] = labels
		return o
	}

	t.Run("matchLabels narrows to the labelled object", func(t *testing.T) {
		v := vapWithConstraints(pods)
		v.matchConstraints.ObjectSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}

		assert.True(t, v.AppliesTo(labelled(map[string]any{"app": "web"})))
		assert.False(t, v.AppliesTo(labelled(map[string]any{"app": "db"})), "a non-matching label must put the object out of scope")
		assert.False(t, v.AppliesTo(obj("v1", "Pod")), "an unlabelled object cannot satisfy matchLabels")
	})

	t.Run("matchExpressions are honored", func(t *testing.T) {
		v := vapWithConstraints(pods)
		v.matchConstraints.ObjectSelector = &metav1.LabelSelector{
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "skip", Operator: metav1.LabelSelectorOpDoesNotExist}},
		}

		assert.True(t, v.AppliesTo(obj("v1", "Pod")))
		assert.False(t, v.AppliesTo(labelled(map[string]any{"skip": "true"})), "an object carrying the exempting label must be out of scope")
	})

	t.Run("nil and empty selectors match everything", func(t *testing.T) {
		// The nil case is the one that bites: LabelSelectorAsSelector maps nil to
		// "match nothing", the opposite of what an omitted selector means.
		v := vapWithConstraints(pods)
		assert.True(t, v.AppliesTo(obj("v1", "Pod")), "an omitted objectSelector must not narrow anything")

		v.matchConstraints.ObjectSelector = &metav1.LabelSelector{}
		assert.True(t, v.AppliesTo(obj("v1", "Pod")))
		assert.True(t, v.AppliesTo(labelled(map[string]any{"app": "web"})))
	})
}

// TestVAPAppliesToResourceNames covers the third narrowing knob on a resource
// rule. Ignoring it would evaluate every object of the kind against a policy
// admission only ever hands one named object, which is a false violation on
// objects admission exempts.
func TestVAPAppliesToResourceNames(t *testing.T) {
	named := func(resourceNames ...string) admissionregistrationv1.NamedRuleWithOperations {
		r := rule([]string{""}, []string{"v1"}, []string{"pods"})
		r.ResourceNames = resourceNames
		return r
	}
	podNamed := func(name string) map[string]any {
		o := obj("v1", "Pod")
		o["metadata"].(map[string]any)["name"] = name
		return o
	}

	t.Run("only the named resource is in scope", func(t *testing.T) {
		v := vapWithConstraints(named("coredns"))
		assert.True(t, v.AppliesTo(podNamed("coredns")))
		assert.False(t, v.AppliesTo(podNamed("nginx")), "a rule naming one pod must not pull in every pod")
	})

	t.Run("an empty resourceNames list matches every name", func(t *testing.T) {
		v := vapWithConstraints(named())
		assert.True(t, v.AppliesTo(podNamed("anything")))
	})

	t.Run("a named exclusion exempts only that resource", func(t *testing.T) {
		v := &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
			ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{named()},
			ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{named("kube-proxy")},
		}}
		assert.False(t, v.AppliesTo(podNamed("kube-proxy")))
		assert.True(t, v.AppliesTo(podNamed("nginx")))
	})

	t.Run("a generateName-only manifest does not match a named rule", func(t *testing.T) {
		// Admission sees no name either at that point, so it would not match.
		o := obj("v1", "Pod")
		delete(o["metadata"].(map[string]any), "name")
		assert.False(t, vapWithConstraints(named("coredns")).AppliesTo(o))
	})
}

// TestVAPAppliesToKindPluralCandidates covers the kinds whose registered plural
// the apimachinery guess gets wrong: a sibilant ending takes "es" and a
// vowel+"y" ending takes "s", so an exact compare against the single guess drops
// the object and the control reads clean.
func TestVAPAppliesToKindPluralCandidates(t *testing.T) {
	cases := []struct {
		name     string
		kind     string
		resource string
		want     bool
	}{
		{"x ending pluralizes with es", "Sandbox", "sandboxes", true},
		{"sh ending pluralizes with es", "Mesh", "meshes", true},
		{"ch ending pluralizes with es", "Batch", "batches", true},
		{"vowel y ending pluralizes with s", "Gateway", "gateways", true},
		{"consonant y ending still pluralizes with ies", "NetworkPolicy", "networkpolicies", true},
		{"the apimachinery guess stays accepted", "Sandbox", "sandboxs", true},
		{"an unrelated plural is out of scope", "Sandbox", "sandboxtemplates", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := vapWithConstraints(rule([]string{"agents.x-k8s.io"}, []string{"v1alpha1"}, []string{tc.resource}))
			assert.Equal(t, tc.want, v.AppliesTo(obj("agents.x-k8s.io/v1alpha1", tc.kind)))
		})
	}
}

// withMatchPolicy returns constraints carrying an explicit matchPolicy, for the
// cases that must not read the API default.
func withMatchPolicy(policy admissionregistrationv1.MatchPolicyType, rules ...admissionregistrationv1.NamedRuleWithOperations) *VAP {
	return &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
		MatchPolicy:   &policy,
		ResourceRules: rules,
	}}
}

// TestVAPAppliesToEquivalentMatchPolicy pins the version half of rule matching.
// A group serving a resource at several versions returns the same objects at
// each of them, and the collector keeps whichever one the API server ranks
// highest (see resourcehandler.preferServedVersion), so requiring the rule to
// name that exact version dropped the object from a policy admission does apply
// under the default Equivalent matchPolicy.
func TestVAPAppliesToEquivalentMatchPolicy(t *testing.T) {
	sandboxes := rule([]string{"agents.x-k8s.io"}, []string{"v1alpha1"}, []string{"sandboxes"})

	cases := []struct {
		name       string
		apiVersion string
		kind       string
		want       bool
	}{
		{"the version the rule names", "agents.x-k8s.io/v1alpha1", "Sandbox", true},
		{"a newer version of the same resource", "agents.x-k8s.io/v1beta1", "Sandbox", true},
		{"another group is still out of scope", "other.io/v1alpha1", "Sandbox", false},
		{"another resource is still out of scope", "agents.x-k8s.io/v1beta1", "SandboxTemplate", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, vapWithConstraints(sandboxes).AppliesTo(obj(tc.apiVersion, tc.kind)))
			assert.Equal(t, tc.want, withMatchPolicy(admissionregistrationv1.Equivalent, sandboxes).AppliesTo(obj(tc.apiVersion, tc.kind)),
				"an explicit Equivalent must read the same as the default")
		})
	}

	t.Run("Exact matchPolicy still requires the rule to name the version", func(t *testing.T) {
		v := withMatchPolicy(admissionregistrationv1.Exact, sandboxes)
		assert.True(t, v.AppliesTo(obj("agents.x-k8s.io/v1alpha1", "Sandbox")))
		assert.False(t, v.AppliesTo(obj("agents.x-k8s.io/v1beta1", "Sandbox")))
	})

	// Exclusions go through the same matcher at admission, so an exclusion
	// naming one version exempts the resource at every other one too.
	t.Run("an exclusion naming another version still exempts the object", func(t *testing.T) {
		v := &VAP{matchConstraints: &admissionregistrationv1.MatchResources{
			ResourceRules:        []admissionregistrationv1.NamedRuleWithOperations{rule([]string{"*"}, []string{"*"}, []string{"*"})},
			ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{sandboxes},
		}}
		assert.False(t, v.AppliesTo(obj("agents.x-k8s.io/v1beta1", "Sandbox")))
		assert.True(t, v.AppliesTo(obj("agents.x-k8s.io/v1beta1", "SandboxTemplate")))
	})
}

// siblingVersion is a version no bundle rule names, standing in for the older
// or newer version of a group a real manifest may still be written at.
const siblingVersion = "v1beta1"

// TestVAPAppliesToCoversEveryBundleKindAtAnotherVersion is
// TestVAPAppliesToCoversEveryBundleKind asked at a version the rule does not
// name. Every bundle policy leaves matchPolicy at its Equivalent default, so
// admission converts such a request and applies the policy; a `make sync-vap`
// that lands a policy pinning Exact would fail here rather than at scan time.
func TestVAPAppliesToCoversEveryBundleKindAtAnotherVersion(t *testing.T) {
	catalog, err := getVAPCatalog()
	require.NoError(t, err)

	for name, vap := range catalog.byName {
		if vap.matchConstraints == nil {
			continue
		}
		for _, rr := range vap.matchConstraints.ResourceRules {
			if slices.Contains(rr.APIVersions, siblingVersion) || slices.Contains(rr.APIVersions, "*") {
				continue // the rule names it outright, so it proves nothing here
			}
			for _, group := range defaultIfEmpty(rr.APIGroups, "") {
				if group == "*" {
					group = ""
				}
				apiVersion := siblingVersion
				if group != "" {
					apiVersion = group + "/" + siblingVersion
				}
				for _, res := range rr.Resources {
					if res == "*" || strings.Contains(res, "/") {
						continue
					}
					kind, ok := canonicalKinds[res]
					require.Truef(t, ok, "policy %q constrains resource %q with no canonical Kind in the test", name, res)
					assert.Truef(t, vap.AppliesTo(obj(apiVersion, kind)),
						"policy %q constrains %q but appliesTo rejects a %s %s; matchPolicy is Equivalent, so admission would convert and apply it", name, res, apiVersion, kind)
				}
			}
		}
	}
}
