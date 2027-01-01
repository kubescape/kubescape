package opaprocessor

import (
	"context"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func aggregatorRule(kinds ...string) *reporthandling.PolicyRule {
	rule := &reporthandling.PolicyRule{
		Match: []reporthandling.RuleMatchObjects{{APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: kinds}},
	}
	rule.Attributes = map[string]any{"resourcesAggregator": "subject-role-rolebinding"}
	return rule
}

func TestAggregationCache(t *testing.T) {
	calls := 0
	aggregate := func() ([]workloadinterface.IMetadata, error) {
		calls++
		return []workloadinterface.IMetadata{nil}, nil
	}

	t.Run("does not share between different matches", func(t *testing.T) {
		calls = 0
		cache := &aggregationCache{}
		for _, rule := range []*reporthandling.PolicyRule{aggregatorRule("Role"), aggregatorRule("ClusterRole"), aggregatorRule("Role")} {
			_, err := cache.get(rule, aggregate)
			require.NoError(t, err)
		}
		assert.Equal(t, 2, calls)
	})

	t.Run("does not keep rules without an aggregator", func(t *testing.T) {
		calls = 0
		cache := &aggregationCache{}
		rule := aggregatorRule("Role")
		rule.Attributes = nil
		for range 2 {
			_, err := cache.get(rule, aggregate)
			require.NoError(t, err)
		}
		assert.Equal(t, 2, calls)
		assert.Empty(t, cache.entries)
	})

	t.Run("does not keep an error", func(t *testing.T) {
		calls = 0
		cache := &aggregationCache{}
		_, err := cache.get(aggregatorRule("Role"), func() ([]workloadinterface.IMetadata, error) { return nil, context.DeadlineExceeded })
		require.ErrorIs(t, err, context.DeadlineExceeded)
		resources, err := cache.get(aggregatorRule("Role"), aggregate)
		require.NoError(t, err)
		assert.Len(t, resources, 1)
		assert.Equal(t, 1, calls)
	})
}
