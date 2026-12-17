package cautils

import (
	"cmp"
	"slices"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/vapreconcile"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
)

// RetainDeduplicatedVAPResource preserves a represented child's own coverage
// inputs before removing it from the compliance catalog.
func (s *OPASessionObj) RetainDeduplicatedVAPResource(id string) {
	if len(s.VAPPolicies) == 0 {
		return
	}
	resource, ok := s.GetResource(id)
	result, evaluated := s.ResourcesResult[id]
	if !ok || resource == nil || !evaluated {
		return
	}
	if s.vapDeduplicatedResources == nil {
		s.vapDeduplicatedResources = make(map[string]workloadinterface.IMetadata)
		s.vapDeduplicatedResults = make(map[string]resourcesresults.Result)
	}
	s.vapDeduplicatedResources[id] = resource
	s.vapDeduplicatedResults[id] = result
}

// CollectFailingVAPResources keeps admission selection independent of compliance
// aggregation. Both sets use the same framework and exception-aware statuses.
func (s *OPASessionObj) CollectFailingVAPResources(summary *reportsummary.SummaryDetails) map[string][]vapreconcile.ResourceInfo {
	failing := vapreconcile.CollectFailingResourcesByControlFromCatalog(summary, s.ResourcesResult, s.GetCatalog())
	if len(s.vapDeduplicatedResults) == 0 {
		return failing
	}
	represented := vapreconcile.CollectFailingResourcesByControl(summary, s.vapDeduplicatedResults, s.vapDeduplicatedResources)
	for id, resources := range represented {
		failing[id] = append(failing[id], resources...)
		slices.SortFunc(failing[id], func(a, b vapreconcile.ResourceInfo) int {
			return cmp.Compare(a.ResourceID, b.ResourceID)
		})
	}
	return failing
}

// ClearDeduplicatedVAPResources discards raw inputs that must not survive a
// successful anonymization transaction. Coverage is built before anonymizing.
func (s *OPASessionObj) ClearDeduplicatedVAPResources() {
	s.vapDeduplicatedResources = nil
	s.vapDeduplicatedResults = nil
}
