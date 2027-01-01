package opaprocessor

import (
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
	mu        sync.Mutex
	done      bool
	resources []workloadinterface.IMetadata
}

// get returns the aggregated input of rule, calling aggregate unless a rule with
// the same selection already did. An error is returned but not kept, because it
// can be the timeout of a single control. Callers must not modify the result.
func (c *aggregationCache) get(rule *reporthandling.PolicyRule, aggregate func() ([]workloadinterface.IMetadata, error)) ([]workloadinterface.IMetadata, error) {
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
		entry = &aggregationEntry{}
		if c.entries == nil {
			c.entries = make(map[string]*aggregationEntry)
		}
		c.entries[string(key)] = entry
	}
	c.mu.Unlock()

	entry.mu.Lock()
	defer entry.mu.Unlock()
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
