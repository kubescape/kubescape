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
	t.Run("built-in", func(t *testing.T) {
		assertSharedExceptionAuditControlScope(t, "C-0016", "C-0018")
	})
	t.Run("custom-without-full-catalog", func(t *testing.T) {
		assertSharedExceptionAuditControlScope(t, "CUSTOM-0001", "CUSTOM-0002")
	})
}

func assertSharedExceptionAuditControlScope(t *testing.T, selectedControl, otherControl string) {
	t.Helper()
	sharedException := auditException("shared-exception", selectedControl, nil)
	sharedException.PosturePolicies = append(sharedException.PosturePolicies, armotypes.PosturePolicy{ControlID: otherControl})
	unmatchedException := auditException("unmatched-exception", otherControl, nil)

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
					ControlID: selectedControl,
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
						Name:      "rule-a",
						Exception: []armotypes.PostureExceptionPolicy{sharedException},
					}},
				}},
			},
		},
		cautils.NewMapResourceCatalog(map[string]workloadinterface.IMetadata{resource.GetID(): resource}),
		// Only selectedControl is in this scan; no full catalog is available.
		&cautils.Policies{Controls: map[string]reporthandling.Control{selectedControl: {ControlID: selectedControl}}},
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
	assert.Equal(t, []string{otherControl}, shared.InvalidControls, "the control the scan could not find is still listed")

	unmatched := items["unmatched-exception"]
	assert.Equal(t, exceptionAuditStatusInvalidControl, unmatched.Status, "the status is relative to the scan's selected controls")
	assert.Equal(t, 0, unmatched.MatchCount)
	assert.Equal(t, []string{otherControl}, unmatched.InvalidControls)

	assert.Equal(t, 1, audit.Summary.Matched)
	assert.Equal(t, 1, audit.Summary.InvalidControl)
	assert.Equal(t, 0, audit.Summary.Unused)
}
