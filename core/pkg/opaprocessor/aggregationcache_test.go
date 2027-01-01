package opaprocessor

import (
	"context"
	"testing"
	"time"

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
			_, err := cache.get(context.Background(), rule, aggregate)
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
			_, err := cache.get(context.Background(), rule, aggregate)
			require.NoError(t, err)
		}
		assert.Equal(t, 2, calls)
		assert.Empty(t, cache.entries)
	})

	t.Run("does not keep an error", func(t *testing.T) {
		calls = 0
		cache := &aggregationCache{}
		_, err := cache.get(context.Background(), aggregatorRule("Role"), func() ([]workloadinterface.IMetadata, error) { return nil, context.DeadlineExceeded })
		require.ErrorIs(t, err, context.DeadlineExceeded)
		resources, err := cache.get(context.Background(), aggregatorRule("Role"), aggregate)
		require.NoError(t, err)
		assert.Len(t, resources, 1)
		assert.Equal(t, 1, calls)
	})
}

// startBlockedAggregation lets one control aggregate until release is closed,
// and returns once it holds the entry. result receives its error.
func startBlockedAggregation(cache *aggregationCache, release <-chan struct{}, aggregateErr error) (result <-chan error) {
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := cache.get(context.Background(), aggregatorRule("Role"), func() ([]workloadinterface.IMetadata, error) {
			close(started)
			<-release
			return []workloadinterface.IMetadata{nil}, aggregateErr
		})
		done <- err
	}()
	<-started
	return done
}

func TestAggregationCache_WaiterStopsWhenItsControlTimesOut(t *testing.T) {
	cache := &aggregationCache{}
	release := make(chan struct{})
	producer := startBlockedAggregation(cache, release, nil)

	ctx, cancel := context.WithCancel(context.Background())
	waiter := make(chan error, 1)
	go func() {
		_, err := cache.get(ctx, aggregatorRule("Role"), func() ([]workloadinterface.IMetadata, error) {
			t.Error("the waiter aggregated while another control did")
			return nil, nil
		})
		waiter <- err
	}()
	cancel()

	select {
	case err := <-waiter:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Error("the waiter did not return while the other control was aggregating")
	}

	// The control that aggregates is not affected, and its result is shared.
	close(release)
	require.NoError(t, <-producer)
	resources, err := cache.get(context.Background(), aggregatorRule("Role"), func() ([]workloadinterface.IMetadata, error) {
		t.Error("the result was not shared")
		return nil, nil
	})
	require.NoError(t, err)
	assert.Len(t, resources, 1)
}

func TestAggregationCache_TimedOutControlDoesNotAggregateAfterAnError(t *testing.T) {
	cache := &aggregationCache{}
	release := make(chan struct{})
	close(release)
	require.ErrorIs(t, <-startBlockedAggregation(cache, release, context.DeadlineExceeded), context.DeadlineExceeded)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// The entry is free, so select can pick either case: repeat it.
	for range 100 {
		_, err := cache.get(ctx, aggregatorRule("Role"), func() ([]workloadinterface.IMetadata, error) {
			t.Error("aggregated for a control that timed out")
			return nil, nil
		})
		require.ErrorIs(t, err, context.Canceled)
	}
}
