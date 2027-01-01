package opaprocessor

import (
	"regexp"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
)

// exceptionIndex finds the exceptions that can match a resource without
// comparing the ones pinned to another resource's ID. Every resource with a
// kubescape.io/skip-controls annotation has such an exception, so comparing them
// all with every resource takes time quadratic in the annotated resources.
type exceptionIndex struct {
	policies []armotypes.PostureExceptionPolicy
	// unpinned holds the policies that any resource may match.
	unpinned []armotypes.PostureExceptionPolicy
	// unpinnedPositions and pinnedPositions hold positions in policies, in order.
	unpinnedPositions []int
	pinnedPositions   map[string][]int // by resource ID
}

func newExceptionIndex(policies []armotypes.PostureExceptionPolicy) *exceptionIndex {
	index := &exceptionIndex{policies: policies, pinnedPositions: map[string][]int{}}
	for i := range policies {
		ids, pinned := pinnedResourceIDs(policies[i])
		if !pinned {
			index.unpinned = append(index.unpinned, policies[i])
			index.unpinnedPositions = append(index.unpinnedPositions, i)
			continue
		}
		for _, id := range ids {
			index.pinnedPositions[id] = append(index.pinnedPositions[id], i)
		}
	}
	return index
}

// candidates returns the policies that can match resource, in their original
// order. If there are none but the index holds policies, it returns one that
// can't match: SetExceptions also refreshes the control statuses, but does
// nothing for an empty list.
func (index *exceptionIndex) candidates(resource workloadinterface.IMetadata) []armotypes.PostureExceptionPolicy {
	var pinned []int
	if len(index.pinnedPositions) > 0 {
		pinned = append(pinned, index.pinnedPositions[resource.GetID()]...)
		// An RBAC subject also matches through the objects it is related to.
		if object := resource.GetObject(); objectsenvelopes.GetObjectType(object) == objectsenvelopes.TypeRegoResponseVectorObject {
			for _, related := range objectsenvelopes.NewRegoResponseVectorObject(object).GetRelatedObjects() {
				pinned = append(pinned, index.pinnedPositions[related.GetID()]...)
			}
		}
	}
	if len(pinned) == 0 {
		if len(index.unpinned) == 0 && len(index.policies) > 0 {
			return index.policies[:1]
		}
		return index.unpinned
	}

	positions := append(pinned, index.unpinnedPositions...)
	slices.Sort(positions)
	positions = slices.Compact(positions)
	policies := make([]armotypes.PostureExceptionPolicy, 0, len(positions))
	for _, i := range positions {
		policies = append(policies, index.policies[i])
	}
	return policies
}

// pinnedResourceIDs returns the IDs of the only resources that policy can match,
// or false if it isn't limited to known IDs.
func pinnedResourceIDs(policy armotypes.PostureExceptionPolicy) ([]string, bool) {
	var ids []string
	for i := range policy.Resources {
		designator := &policy.Resources[i]
		if designator.DesignatorType != identifiers.DesignatorAttributes && designator.DesignatorType != identifiers.DesignatorAttribute {
			return nil, false
		}
		id, ok := unquoteMeta(designator.Attributes[identifiers.AttributeResourceID])
		if !ok {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, len(ids) > 0
}

// unquoteMeta returns the text that regexp.QuoteMeta turns into pattern, which
// is the only text that pattern matches, or false if there is none.
func unquoteMeta(pattern string) (string, bool) {
	var text strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
		}
		text.WriteByte(pattern[i])
	}
	return text.String(), pattern != "" && regexp.QuoteMeta(text.String()) == pattern
}
