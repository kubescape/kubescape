package opaprocessor

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/exceptions"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An exception file is often shared between scans of different frameworks, so
// an exception can name a control that this scan did not select. When it still
// matched a finding, the audit must report it as matched, and keep listing the
// control it could not find.
func TestBuildExceptionAuditMatchedOutranksControlsOutsideTheScan(t *testing.T) {
	sharedException := auditException("shared-exception", "C-0016", nil)
	sharedException.PosturePolicies = append(sharedException.PosturePolicies, armotypes.PosturePolicy{ControlID: "C-0018"})
	unmatchedException := auditException("unmatched-exception", "C-0018", nil)

	resource := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "nginx", "namespace": "default"},
	})
	loaded := []armotypes.PostureExceptionPolicy{sharedException, unmatchedException}

	audit := buildExceptionAudit(
		loaded,
		loaded,
		map[string]resourcesresults.Result{
			resource.GetID(): {
				ResourceID: resource.GetID(),
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: "C-0016",
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
						Name:      "rule-a",
						Exception: []armotypes.PostureExceptionPolicy{sharedException},
					}},
				}},
			},
		},
		cautils.NewMapResourceCatalog(map[string]workloadinterface.IMetadata{resource.GetID(): resource}),
		// The scan selected only C-0016.
		&cautils.Policies{Controls: map[string]reporthandling.Control{"C-0016": {ControlID: "C-0016"}}},
		exceptions.NewProcessor(),
		nil,
		nil,
	)

	require.NotNil(t, audit)
	items := map[string]cautils.ExceptionAuditItem{}
	for _, item := range audit.Items {
		items[item.Name] = item
		t.Logf("%s: status=%q matchCount=%d invalidControls=%v", item.Name, item.Status, item.MatchCount, item.InvalidControls)
	}
	t.Logf("summary: %+v", audit.Summary)

	shared := items["shared-exception"]
	assert.Equal(t, exceptionAuditStatusMatched, shared.Status)
	assert.Equal(t, 1, shared.MatchCount)
	assert.Equal(t, []string{"C-0018"}, shared.InvalidControls, "the control the scan could not find is still listed")

	assert.Equal(t, exceptionAuditStatusInvalidControl, items["unmatched-exception"].Status, "without a match the invalid control is still reported")

	assert.Equal(t, 1, audit.Summary.Matched)
	assert.Equal(t, 1, audit.Summary.InvalidControl)
	assert.Equal(t, 0, audit.Summary.Unused)
}
