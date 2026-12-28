package vapreconcile

import (
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/discovery"
)

// clusterResources is a discovery client serving a fixed resource list.
type clusterResources struct {
	discovery.DiscoveryInterface
	lists []*metav1.APIResourceList
}

func (c clusterResources) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return c.lists, nil
}

// serveWorkerPools makes the known resource list that of a cluster registering
// WorkerPool as wpools, and an unrelated cluster-scoped kind under the plural
// WorkerPool would be guessed to have.
func serveWorkerPools(t *testing.T) {
	t.Helper()
	lists, err := k8sinterface.GetResourceListMock()
	require.NoError(t, err)
	verbs := metav1.Verbs{"create", "get", "list"}
	lists = append(lists, &metav1.APIResourceList{GroupVersion: "example.com/v1", APIResources: []metav1.APIResource{
		{Name: "wpools", Kind: "WorkerPool", Namespaced: true, Verbs: verbs},
		{Name: "workerpools", Kind: "Queue", Verbs: verbs},
	}})
	k8sinterface.InitializeMapResources(clusterResources{lists: lists})
	t.Cleanup(k8sinterface.InitializeMapResourcesMock)
}

// A CRD picks its own plural, so a custom kind has only a guessed name, and the
// annotation that declares one is the object's own claim. The cluster serving
// that name does not settle it, as another kind may own it. A rule naming a
// resource proves nothing about such a kind, for an inclusion or an exclusion,
// whatever API group the rule lists. A built-in name is compared exactly, and an
// annotation does not override it.
func TestCoverageTreatsUnverifiedResourceNamesAsUncertain(t *testing.T) {
	object := func(apiVersion, kind, plural string) ResourceInfo {
		metadata := map[string]any{"name": "a", "namespace": "default"}
		if plural != "" {
			metadata["annotations"] = map[string]any{"kubescape.io/resource-plural": plural}
		}
		return ResourceInfo{ResourceID: kind, APIVersion: apiVersion, Kind: kind, Name: "a", Namespace: "default",
			Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": metadata}}
	}
	pool := func(plural string) ResourceInfo { return object("example.com/v1", "WorkerPool", plural) }
	pod := func(plural string) ResourceInfo { return object("v1", "Pod", plural) }
	named := func(group, resource string) any { return resourceRule(group, "v1", resource, nil) }
	everything := resourceRule("*", "*", "*", nil)
	include := func(rules ...any) map[string]any { return map[string]any{"resourceRules": rules} }
	exclude := func(rule any) map[string]any {
		return map[string]any{"resourceRules": []any{everything}, "excludeResourceRules": []any{rule}}
	}

	for _, tc := range []struct {
		name        string
		constraints map[string]any
		resource    ResourceInfo
		served      bool // the cluster serves example.com/v1, see serveWorkerPools
		covered     bool
		reason      string // contained in the reason of an uncovered resource
	}{
		{name: "included by a guessed plural", constraints: include(named("example.com", "workerpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "included by a guess that differs in separators", constraints: include(named("example.com", "worker-pools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "included by another name in the same group", constraints: include(named("example.com", "wpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "included by another name in every group", constraints: include(named("*", "wpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "an inclusion in another group is irrelevant", constraints: include(named("other.com", "wpools")), resource: pool(""), reason: policyRulesMiss},
		{name: "excluded by a guessed plural", constraints: exclude(named("example.com", "workerpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "excluded by another name in the same group", constraints: exclude(named("example.com", "wpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "excluded by another name in every group", constraints: exclude(named("*", "wpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "an exclusion in another group is irrelevant", constraints: exclude(named("", "pods")), resource: pool(""), covered: true},
		{name: "a wildcard needs no name", constraints: include(everything), resource: pool(""), covered: true},
		{name: "a declared plural is only the object's claim", constraints: include(named("example.com", "wpools")), resource: pool("wpools"), reason: policyRulesUncertain},
		{name: "a declared plural does not settle an exclusion", constraints: exclude(named("example.com", "wpools")), resource: pool("wpools"), reason: policyRulesUncertain},
		{name: "included by a guess another kind is served under", served: true, constraints: include(named("example.com", "workerpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "excluded by a guess another kind is served under", served: true, constraints: exclude(named("example.com", "workerpools")), resource: pool(""), reason: policyRulesUncertain},
		{name: "included by a declared plural another kind is served under", served: true, constraints: include(named("example.com", "workerpools")), resource: pool("workerpools"), reason: policyRulesUncertain},
		{name: "excluded by the served name declared in another case", served: true, constraints: exclude(named("example.com", "wpools")), resource: pool("WPOOLS"), reason: policyRulesUncertain},
		{name: "scope is not taken from the kind served under the guess", served: true, constraints: include(resourceRule("*", "*", "*", map[string]any{"scope": "Namespaced"})), resource: pool(""), covered: true},
		{name: "scope is not taken from a declared plural", constraints: include(resourceRule("*", "*", "*", map[string]any{"scope": "Namespaced"})), resource: pod("nodes"), covered: true},
		{name: "a custom resource definition has a known name", constraints: include(named("apiextensions.k8s.io", "customresourcedefinitions")), resource: object("apiextensions.k8s.io/v1", "CustomResourceDefinition", ""), covered: true},
		{name: "a known name is exact", constraints: include(named("apps", "deployments")), resource: rulesDeployment, covered: true},
		{name: "a known name is excluded exactly", constraints: exclude(named("", "pods")), resource: pod(""), reason: policyRulesMiss},
		{name: "an annotation does not rename a known kind in an exclusion", constraints: exclude(named("", "pods")), resource: pod("pod-s"), reason: policyRulesMiss},
		{name: "an annotation does not rename a known kind in an inclusion", constraints: include(named("", "pod-s")), resource: pod("pod-s"), reason: policyRulesMiss},
		{name: "an annotation does not stop a known name matching", constraints: include(named("", "pods")), resource: pod("pod-s"), covered: true},
	} {
		check := func(t *testing.T, got ResourceCoverage, reason string) {
			t.Helper()
			assert.Equal(t, tc.covered, got.Covered, got.Reason)
			if !tc.covered {
				assert.Contains(t, got.Reason, reason)
			}
		}
		t.Run("policy/"+tc.name, func(t *testing.T) {
			if tc.served {
				serveWorkerPools(t)
			}
			got := policyRulesCoverage(t, policyWithConstraints(tc.constraints), makeVAPB("b", "p", []string{"Deny"}), tc.resource)
			check(t, got.Resources[0], tc.reason)
		})
		// A binding's matchResources are matched the same way.
		t.Run("binding/"+tc.name, func(t *testing.T) {
			if tc.served {
				serveWorkerPools(t)
			}
			binding := bindingWithMatchResources("b", tc.constraints)
			reason := tc.reason
			switch reason {
			case policyRulesUncertain:
				reason = "binding resource rules could not be evaluated: "
			case policyRulesMiss:
				reason = "binding resourceRules/excludeResourceRules do not match the resource"
			}
			check(t, rulesCoverage(t, []unstructured.Unstructured{binding}, tc.resource, nil), reason)
		})
	}
}
