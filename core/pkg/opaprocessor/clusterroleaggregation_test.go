package opaprocessor

import (
	"context"
	"fmt"
	"testing"

	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// clusterRole returns a ClusterRole with one rule per resource. An empty
// aggregation leaves out the aggregationRule.
func clusterRole(t testing.TB, name, labels, aggregation string, resources ...string) map[string]any {
	t.Helper()
	manifest := "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\n"
	manifest += fmt.Sprintf("metadata: {name: %s, labels: {%s}}\n", name, labels)
	if aggregation != "" {
		manifest += fmt.Sprintf("aggregationRule: %s\n", aggregation)
	}
	var object map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(manifest), &object))
	rules := []any{}
	for _, resource := range resources {
		rules = append(rules, map[string]any{"apiGroups": []any{""}, "resources": []any{resource}, "verbs": []any{"get"}})
	}
	object["rules"] = rules
	return object
}

func selectLabel(label string) string {
	return fmt.Sprintf("{clusterRoleSelectors: [{matchLabels: {%s}}]}", label)
}

func anyBinding() map[string]any {
	return map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding"}
}

// ruleResources lists the resource of every rule of a role from clusterRole.
func ruleResources(object map[string]any) []string {
	resources := []string{}
	for _, rule := range object["rules"].([]any) {
		resources = append(resources, rule.(map[string]any)["resources"].([]any)[0].(string))
	}
	return resources
}

func TestAggregatedClusterRoles(t *testing.T) {
	tests := []struct {
		name  string
		roles []map[string]any
		want  map[int][]string // resolved rules by role; roles left out are unchanged
	}{
		{
			name: "rules follow the order of the selectors, then of the names",
			roles: []map[string]any{
				clusterRole(t, "ops", "", `{clusterRoleSelectors: [{matchLabels: {b: "1"}}, {matchLabels: {a: "1"}}]}`),
				clusterRole(t, "z", `a: "1"`, "", "pods"),
				clusterRole(t, "y", `a: "1"`, "", "nodes"),
				clusterRole(t, "x", `b: "1"`, "", "secrets"),
			},
			want: map[int][]string{0: {"secrets", "nodes", "pods"}},
		},
		{
			name: "match expressions",
			roles: []map[string]any{
				clusterRole(t, "ops", "", `{clusterRoleSelectors: [{matchExpressions: [{key: tier, operator: In, values: [a, b]}]}]}`),
				clusterRole(t, "in", "tier: a", "", "pods"),
				clusterRole(t, "out", "tier: c", "", "secrets"),
			},
			want: map[int][]string{0: {"pods"}},
		},
		{
			name: "an empty selector matches every other role",
			roles: []map[string]any{
				clusterRole(t, "ops", "", `{clusterRoleSelectors: [{}]}`),
				clusterRole(t, "a", "", "", "pods"),
			},
			want: map[int][]string{0: {"pods"}},
		},
		{
			name: "no selector matches nothing",
			roles: []map[string]any{
				clusterRole(t, "ops", "", `{clusterRoleSelectors: []}`),
				clusterRole(t, "a", "", "", "pods"),
			},
		},
		{
			name: "a selected role that is aggregated itself",
			roles: []map[string]any{
				clusterRole(t, "admin", "", selectLabel(`to-admin: "1"`)),
				clusterRole(t, "edit", `to-admin: "1"`, selectLabel(`to-edit: "1"`), "pods"),
				clusterRole(t, "extra", `to-edit: "1"`, "", "secrets"),
			},
			want: map[int][]string{0: {"pods", "secrets"}, 1: {"pods", "secrets"}},
		},
		{
			name: "roles that select each other",
			roles: []map[string]any{
				clusterRole(t, "a", `x: "1"`, selectLabel(`x: "1"`), "pods"),
				clusterRole(t, "b", `x: "1"`, selectLabel(`x: "1"`), "secrets"),
			},
			want: map[int][]string{0: {"pods", "secrets"}, 1: {"secrets", "pods"}},
		},
		{
			name: "a rule that is already there is not repeated",
			roles: []map[string]any{
				clusterRole(t, "ops", "", selectLabel(`x: "1"`), "pods"),
				clusterRole(t, "a", `x: "1"`, "", "pods", "nodes"),
				clusterRole(t, "b", `x: "1"`, "", "nodes"),
			},
			want: map[int][]string{0: {"pods", "nodes"}},
		},
		{
			name: "a role exported from a cluster has every rule",
			roles: []map[string]any{
				clusterRole(t, "ops", "", selectLabel(`x: "1"`), "pods", "nodes"),
				clusterRole(t, "a", `x: "1"`, "", "pods"),
				clusterRole(t, "b", `x: "1"`, "", "nodes"),
			},
		},
		{
			name: "rules written in the manifest stay first",
			roles: []map[string]any{
				clusterRole(t, "ops", "", selectLabel(`x: "1"`), "services"),
				clusterRole(t, "a", `x: "1"`, "", "pods"),
			},
			want: map[int][]string{0: {"services", "pods"}},
		},
		{
			name: "a role does not select another copy of itself",
			roles: []map[string]any{
				clusterRole(t, "ops", `x: "1"`, selectLabel(`x: "1"`), "services"),
				clusterRole(t, "ops", `x: "1"`, "", "pods"),
			},
		},
		{
			name: "another copy of a role is not reached through a third one",
			roles: []map[string]any{
				clusterRole(t, "ops", "", selectLabel(`x: "1"`), "services"),
				clusterRole(t, "a", `x: "1"`, selectLabel(`y: "1"`), "pods"),
				clusterRole(t, "ops", `y: "1"`, "", "secrets"),
			},
			want: map[int][]string{0: {"services", "pods"}, 1: {"pods", "secrets"}},
		},
		{
			name: "every copy of a selected role counts",
			roles: []map[string]any{
				clusterRole(t, "ops", "", selectLabel(`x: "1"`)),
				clusterRole(t, "a", `x: "1"`, "", "pods"),
				clusterRole(t, "a", `x: "1"`, "", "secrets"),
			},
			want: map[int][]string{0: {"pods", "secrets"}},
		},
		{
			name: "an invalid selector leaves the role as it is",
			roles: []map[string]any{
				clusterRole(t, "ops", "", `{clusterRoleSelectors: [{matchLabels: {x: "1"}}, {matchExpressions: [{key: x, operator: Near}]}]}`),
				clusterRole(t, "a", `x: "1"`, "", "pods"),
			},
		},
		{
			name: "an aggregationRule of the wrong type",
			roles: []map[string]any{
				clusterRole(t, "ops", "", `{clusterRoleSelectors: {x: "1"}}`),
				clusterRole(t, "ops2", "", `"x"`),
				clusterRole(t, "a", `x: "1"`, "", "pods"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := map[int][]string{}
			for i, object := range resolveRoles(t, append(tt.roles, anyBinding())) {
				got[i] = ruleResources(object)
				assert.Equal(t, tt.roles[i]["metadata"], object["metadata"])
			}
			if tt.want == nil {
				tt.want = map[int][]string{}
			}
			assert.Equal(t, tt.want, got)
			assert.Empty(t, resolveRoles(t, tt.roles), "without a binding nothing is resolved")
		})
	}
}

func TestAggregatedClusterRoles_OnlyClusterRolesOfTheRBACGroup(t *testing.T) {
	aggregated := clusterRole(t, "ops", "", selectLabel(`x: "1"`))
	custom := clusterRole(t, "a", `x: "1"`, "", "pods")
	custom["apiVersion"] = "example.com/v1"
	role := clusterRole(t, "b", `x: "1"`, "", "nodes")
	role["kind"] = "Role"
	assert.Empty(t, resolveRoles(t, []map[string]any{aggregated, custom, role, nil, {"kind": 1}, anyBinding()}))
}

func TestAggregatedClusterRoles_DoNotShareRules(t *testing.T) {
	roles := []map[string]any{
		clusterRole(t, "ops", "", selectLabel(`x: "1"`), "services"),
		clusterRole(t, "a", `x: "1"`, "", "pods"),
		anyBinding(),
	}
	resolved := resolveRoles(t, roles)
	require.Contains(t, resolved, 0)
	assert.Equal(t, []string{"services"}, ruleResources(roles[0]))
	assert.Equal(t, []string{"pods"}, ruleResources(roles[1]))
	resolved[0]["extra"] = true
	assert.NotContains(t, roles[0], "extra")
	for _, rule := range resolved[0]["rules"].([]any) {
		rule.(map[string]any)["resources"].([]any)[0] = "changed"
	}
	assert.Equal(t, []string{"services"}, ruleResources(roles[0]))
	assert.Equal(t, []string{"pods"}, ruleResources(roles[1]))
}

func resolveRoles(t testing.TB, objects []map[string]any) map[int]map[string]any {
	t.Helper()
	resolved, err := aggregatedClusterRoles(context.Background(), objects)
	require.NoError(t, err)
	return resolved
}

// A control that has timed out must not evaluate a role with part of its rules.
func TestAggregatedClusterRoles_StopWhenTheControlTimesOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	roles := []map[string]any{
		clusterRole(t, "ops", "", selectLabel(`x: "1"`)),
		clusterRole(t, "a", `x: "1"`, "", "pods"),
		anyBinding(),
	}
	resolved, err := aggregatedClusterRoles(ctx, roles)
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, resolved)

	_, _, err = evaluationInput(ctx, &reporthandling.PolicyRule{RuleLanguage: reporthandling.RegoLanguage}, roles, true)
	require.ErrorIs(t, err, context.Canceled)
	subjects := &reporthandling.PolicyRule{RuleLanguage: reporthandling.RegoLanguage}
	subjects.Attributes = map[string]any{"resourcesAggregator": subjectAggregator}
	_, err = aggregateRuleInput(ctx, subjects, objectsenvelopes.ListMapToMeta(roles), true)
	require.ErrorIs(t, err, context.Canceled)
}

type cancelAfterChecksContext struct {
	context.Context
	checks      int
	cancelAfter int
}

func (c *cancelAfterChecksContext) Err() error {
	c.checks++
	if c.checks > c.cancelAfter {
		return context.Canceled
	}
	return nil
}

func TestClusterRoleAggregation_StopsDuringConstructionAndExpansion(t *testing.T) {
	roles := []map[string]any{
		clusterRole(t, "ops", "", selectLabel(`x: "1"`)),
		clusterRole(t, "a", `x: "1"`, "", "pods"),
		anyBinding(),
	}

	t.Run("graph construction", func(t *testing.T) {
		ctx := &cancelAfterChecksContext{Context: context.Background(), cancelAfter: 2}
		graph, err := newClusterRoleGraph(ctx, roles)
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, graph)
	})

	t.Run("selector traversal", func(t *testing.T) {
		graph, err := newClusterRoleGraph(context.Background(), roles)
		require.NoError(t, err)
		ctx := &cancelAfterChecksContext{Context: context.Background(), cancelAfter: 2}
		rules, err := graph.effectiveRules(ctx, 0)
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, rules, "cancellation must not return partial rules")
	})
}

// The API server evaluates an admission policy on the object it is given, and
// never on the rules the controller adds later.
func TestEvaluationInput_CELRuleGetsTheManifest(t *testing.T) {
	objects := []map[string]any{
		clusterRole(t, "ops", "", selectLabel(`x: "1"`)),
		clusterRole(t, "a", `x: "1"`, "", "pods"),
		anyBinding(),
	}
	cel, originals, err := evaluationInput(context.Background(), &reporthandling.PolicyRule{RuleLanguage: reporthandling.CELLanguage}, objects, true)
	require.NoError(t, err)
	assert.Empty(t, cel[0]["rules"])
	assert.Empty(t, originals)
	rego, originals, err := evaluationInput(context.Background(), &reporthandling.PolicyRule{RuleLanguage: reporthandling.RegoLanguage}, objects, true)
	require.NoError(t, err)
	assert.Equal(t, []string{"pods"}, ruleResources(rego[0]))
	assert.Equal(t, objects[:1], originals)
	assert.Empty(t, objects[0]["rules"])
}

// This runs for every rule that gets roles and bindings, so it must stay small
// next to the evaluation.
func BenchmarkAggregatedClusterRoles(b *testing.B) {
	objects := []map[string]any{anyBinding()}
	var all []string
	for i := range 1000 {
		resource := fmt.Sprintf("resource%d", i)
		label := ""
		if i%10 == 0 {
			label = `x: "1"`
			all = append(all, resource)
		}
		objects = append(objects, clusterRole(b, fmt.Sprintf("role%04d", i), label, "", resource))
	}
	for _, name := range []string{"admin", "edit", "view"} {
		objects = append(objects, clusterRole(b, name, "", selectLabel(`x: "1"`), all...))
	}
	for b.Loop() {
		if len(resolveRoles(b, objects)) != 0 {
			b.Fatal("every rule is already there")
		}
	}
}
