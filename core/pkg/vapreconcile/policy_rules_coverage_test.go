package vapreconcile

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

const (
	policyRulesMiss      = "policy resourceRules/excludeResourceRules do not match the resource"
	policyRulesUncertain = "policy resource rules could not be evaluated: "
)

// policyWithConstraints is the policy "p" for rulesControl carrying the given
// spec.matchConstraints (omitted when nil).
func policyWithConstraints(constraints map[string]any) unstructured.Unstructured {
	policy := makeVAP("p", rulesControl)
	if constraints != nil {
		policy.Object["spec"] = map[string]any{"matchConstraints": constraints}
	}
	return policy
}

func policyRulesCoverage(t *testing.T, policy, binding unstructured.Unstructured, resources ...ResourceInfo) *ControlCoverage {
	t.Helper()
	coverage := BuildCoverage(
		[]unstructured.Unstructured{policy},
		[]unstructured.Unstructured{binding},
		map[string][]ResourceInfo{rulesControl: resources},
		map[string]map[string]string{"default": {"env": "dev"}},
	)
	require.Contains(t, coverage, rulesControl)
	require.True(t, coverage[rulesControl].Bound, "a binding exists, whatever the policy matches")
	require.Len(t, coverage[rulesControl].Resources, len(resources))
	return coverage[rulesControl]
}

// The apiserver checks a policy's matchConstraints before any binding, so an
// unrestricted binding cannot cover a resource the policy never sees.
func TestCoverageHonorsPolicyResourceRules(t *testing.T) {
	pods := resourceRule("", "v1", "pods", nil)
	deployments := resourceRule("apps", "v1", "deployments", nil)
	everything := resourceRule("*", "*", "*", nil)
	otherVersion := resourceRule("apps", "v1beta1", "deployments", nil)
	widget := ResourceInfo{ResourceID: "widget", APIVersion: "example.com/v1", Kind: "Widget", Name: "w"}

	for _, tc := range []struct {
		name        string
		constraints map[string]any
		resource    ResourceInfo
		covered     bool
		reason      string
	}{
		{name: "pod-only policy covers a pod", resource: rulesPod, covered: true,
			constraints: map[string]any{"resourceRules": []any{pods}}},
		{name: "pod-only policy does not cover a deployment", resource: rulesDeployment, reason: policyRulesMiss,
			constraints: map[string]any{"resourceRules": []any{pods}}},
		{name: "any one of several rules is enough", resource: rulesDeployment, covered: true,
			constraints: map[string]any{"resourceRules": []any{pods, deployments}}},
		{name: "a wildcard rule covers a cluster role", resource: rulesClusterRol, covered: true,
			constraints: map[string]any{"resourceRules": []any{everything}}},
		{name: "excludeResourceRules takes a pod out of a wildcard", resource: rulesPod, reason: policyRulesMiss,
			constraints: map[string]any{"resourceRules": []any{everything}, "excludeResourceRules": []any{pods}}},
		{name: "excludeResourceRules leaves other kinds in", resource: rulesDeployment, covered: true,
			constraints: map[string]any{"resourceRules": []any{everything}, "excludeResourceRules": []any{pods}}},
		{name: "a subresource rule does not cover the resource itself", resource: rulesPod, reason: policyRulesMiss,
			constraints: map[string]any{"resourceRules": []any{resourceRule("", "v1", "pods/exec", nil)}}},
		{name: "resourceNames leaves another name out", resource: rulesPod, reason: policyRulesMiss,
			constraints: map[string]any{"resourceRules": []any{resourceRule("", "v1", "pods", map[string]any{"resourceNames": []any{"api"}})}}},
		{name: "an UPDATE-only rule does not cover the create the scan models", resource: rulesPod, reason: policyRulesMiss,
			constraints: map[string]any{"resourceRules": []any{resourceRule("", "v1", "pods", map[string]any{"operations": []any{"UPDATE"}})}}},
		{name: "cluster scope leaves a pod out", resource: rulesPod, reason: policyRulesMiss,
			constraints: map[string]any{"resourceRules": []any{resourceRule("*", "*", "*", map[string]any{"scope": "Cluster"})}}},
		{name: "a scoped rule is uncertain for a kind of unknown scope", resource: widget, reason: policyRulesUncertain,
			constraints: map[string]any{"resourceRules": []any{resourceRule("example.com", "v1", "widgets", map[string]any{"scope": "Namespaced"})}}},
		{name: "another version is uncertain under the default matchPolicy", resource: rulesDeployment, reason: policyRulesUncertain,
			constraints: map[string]any{"resourceRules": []any{otherVersion}}},
		{name: "another version does not match under Exact", resource: rulesDeployment, reason: policyRulesMiss,
			constraints: map[string]any{"matchPolicy": "Exact", "resourceRules": []any{otherVersion}}},
		{name: "a matching rule does not override the policy's selector", resource: rulesPod,
			reason: "policy namespaceSelector does not match the resource's namespace",
			constraints: map[string]any{
				"namespaceSelector": matchLabels("env", "prod"), "resourceRules": []any{pods},
			}},
		{name: "a policy without rules is not narrowed", resource: rulesPod, covered: true},
		{name: "empty rule lists do not narrow", resource: rulesPod, covered: true,
			constraints: map[string]any{"resourceRules": []any{}, "excludeResourceRules": []any{}}},
		{name: "undecodable rules never grant coverage", resource: rulesPod,
			reason:      "policy matchConstraints could not be evaluated",
			constraints: map[string]any{"resourceRules": "pods"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := policyRulesCoverage(t, policyWithConstraints(tc.constraints), makeVAPB("b", "p", []string{"Deny"}), tc.resource).Resources[0]
			assert.Equal(t, tc.covered, got.Covered)
			if tc.covered {
				assert.Empty(t, got.Reason)
				return
			}
			assert.Contains(t, got.Reason, tc.reason)
			assert.NotContains(t, got.Reason, "binding", "the policy is what leaves the resource out")
		})
	}
}

// A control that fails on kinds its policy does not match is only partially
// enforced. This is the count the scan report is built from.
func TestCoverageIsPartialWhenPolicyMatchesSomeKinds(t *testing.T) {
	policy := policyWithConstraints(map[string]any{"resourceRules": []any{resourceRule("", "v1", "pods", nil)}})
	result := policyRulesCoverage(t, policy, makeVAPB("b", "p", []string{"Deny"}), rulesPod, rulesDeployment, rulesClusterRol)
	assert.False(t, result.FullyCovered())
	assert.True(t, result.PartiallyCovered())
	assert.Equal(t, 1, result.CoveredCount())
}

// A binding narrows its policy and never widens it.
func TestCoverageBindingRulesCannotWidenPolicy(t *testing.T) {
	podsPolicy := policyWithConstraints(map[string]any{"resourceRules": []any{resourceRule("", "v1", "pods", nil)}})
	deploymentsBinding := bindingWithMatchResources("b", map[string]any{
		"resourceRules": []any{resourceRule("apps", "v1", "deployments", nil)},
	})
	result := policyRulesCoverage(t, podsPolicy, deploymentsBinding, rulesPod, rulesDeployment)
	assert.Zero(t, result.CoveredCount())
	assert.Equal(t, "binding resourceRules/excludeResourceRules do not match the resource", result.Resources[0].Reason)
	assert.Equal(t, policyRulesMiss, result.Resources[1].Reason)
}

// Two policies may share a control and split its kinds between them. Each
// resource needs one policy that matches it and has a binding of its own.
func TestCoveragePolicyRulesAcrossPolicies(t *testing.T) {
	policyFor := func(name string, rule any) unstructured.Unstructured {
		policy := policyWithConstraints(map[string]any{"resourceRules": []any{rule}})
		policy.SetName(name)
		return policy
	}
	policies := []unstructured.Unstructured{
		policyFor("pods", resourceRule("", "v1", "pods", nil)),
		policyFor("deployments", resourceRule("apps", "v1", "deployments", nil)),
	}
	failing := map[string][]ResourceInfo{rulesControl: {rulesPod, rulesDeployment}}

	podsBound := []unstructured.Unstructured{makeVAPB("pods-binding", "pods", []string{"Deny"})}
	result := BuildCoverage(policies, podsBound, failing, nil)[rulesControl]
	assert.True(t, result.Resources[0].Covered)
	assert.False(t, result.Resources[1].Covered, "the policy that matches deployments has no binding")

	bothBound := append(podsBound, makeVAPB("deployments-binding", "deployments", []string{"Deny"}))
	assert.True(t, BuildCoverage(policies, bothBound, failing, nil)[rulesControl].FullyCovered())
}

// Every policy Kubescape ships must be credited only for kinds the CEL engine
// itself would hand to it.
func TestCoverageAgreesWithShippedPolicies(t *testing.T) {
	shipped, err := cel.ListPolicies()
	require.NoError(t, err)
	resources := []ResourceInfo{rulesPod, rulesDeployment, rulesNamespace, rulesClusterRol}

	covered, leftOut := 0, 0
	for _, info := range shipped {
		if info.ControlID == "" {
			continue // a helper policy: coverage is reported per control
		}
		manifest, controlID, _, err := cel.PolicyManifestForPolicy(info.PolicyName)
		require.NoError(t, err, info.PolicyName)
		vap, err := cel.ParseVAP([]byte(manifest))
		require.NoError(t, err, info.PolicyName)
		var policy unstructured.Unstructured
		require.NoError(t, yaml.Unmarshal([]byte(manifest), &policy.Object), info.PolicyName)

		coverage := BuildCoverage([]unstructured.Unstructured{policy},
			[]unstructured.Unstructured{makeVAPB("b", info.PolicyName, []string{"Deny"})},
			map[string][]ResourceInfo{controlID: resources}, nil)[controlID]
		require.NotNil(t, coverage, info.PolicyName)
		for i, res := range resources {
			got := coverage.Resources[i]
			assert.Equal(t, vap.AppliesTo(res.ruleObject()), got.Covered, "%s on %s: %s", info.PolicyName, res.Kind, got.Reason)
			if got.Covered {
				covered++
			} else {
				leftOut++
			}
		}
	}
	require.NotZero(t, covered)
	require.NotZero(t, leftOut, "the shipped policies must include kinds they do not match")
}
