package opaprocessor

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/reporthandling"
)

// aggregationCache shares the output of a resource aggregator between the rules
// of one evaluation scope. Rules with the same aggregator and the same match
// select the same objects, so the join between them is the same too.
//
// It must not outlive the scope: the objects are cleaned once it is evaluated.
type aggregationCache struct {
	mu      sync.Mutex
	entries map[string]*aggregationEntry
}

type aggregationEntry struct {
	// turn holds one token while a rule aggregates or reads the entry. Unlike a
	// mutex, waiting for it can stop when the control of the waiter times out.
	turn      chan struct{}
	done      bool
	resources []workloadinterface.IMetadata
}

// get returns the aggregated input of rule, calling aggregate unless a rule with
// the same selection already did. An error is returned but not kept, because it
// can be the timeout of a single control. A control stops waiting for another
// one when its own ctx ends. Callers must not modify the result.
func (c *aggregationCache) get(ctx context.Context, rule *reporthandling.PolicyRule, aggregate func() ([]workloadinterface.IMetadata, error)) ([]workloadinterface.IMetadata, error) {
	if c == nil || rule.Attributes["resourcesAggregator"] == nil {
		return aggregate()
	}
	key, err := json.Marshal([]any{rule.Attributes["resourcesAggregator"], rule.RuleLanguage, rule.Match, rule.DynamicMatch})
	if err != nil {
		return aggregate()
	}

	c.mu.Lock()
	entry, ok := c.entries[string(key)]
	if !ok {
		entry = &aggregationEntry{turn: make(chan struct{}, 1)}
		if c.entries == nil {
			c.entries = make(map[string]*aggregationEntry)
		}
		c.entries[string(key)] = entry
	}
	c.mu.Unlock()

	select {
	case entry.turn <- struct{}{}:
		defer func() { <-entry.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Both cases can be ready at once, and select then picks either.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if entry.done {
		return entry.resources, nil
	}
	resources, err := aggregate()
	if err != nil {
		return resources, err
	}
	entry.resources, entry.done = resources, true
	return resources, nil
}
