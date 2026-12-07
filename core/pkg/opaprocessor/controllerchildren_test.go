package opaprocessor

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
)

func TestControllerChildFindingEvidence(t *testing.T) {
	parent := mustWorkload(t, `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"rs"},"spec":{"template":{"spec":{"hostPID":true,"hostIPC":true}}}}`)
	child := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod"},"spec":{"hostPID":true,"hostIPC":true,"nodeName":"worker"}}`)
	result := func(id, path string) resourcesresults.Result {
		return resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
			ControlID: "C-TEST", ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name: "shared-rule", Status: apis.StatusFailed, Paths: []armotypes.PosturePaths{{ResourceID: id, ReviewPath: path}},
			}},
		}}}
	}
	for _, tc := range []struct {
		name, childPath, parentPath string
		referenced, collapse        bool
	}{
		{"same failing template field", "spec.hostPID", "spec.template.spec.hostPID", false, true},
		{"different failing fields", "spec.hostIPC", "spec.template.spec.hostPID", false, false},
		{"field absent from the parent template", "spec.nodeName", "spec.template.spec.nodeName", false, false},
		{"object-specific evidence", "metadata.name", "metadata.name", false, false},
		{"referenced by another finding", "spec.hostPID", "spec.template.spec.hostPID", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := &cautils.OPASessionObj{
				ControllerCandidates: map[string]string{child.GetID(): parent.GetID()},
				ResourcesResult: map[string]resourcesresults.Result{
					child.GetID(): result(child.GetID(), tc.childPath), parent.GetID(): result(parent.GetID(), tc.parentPath),
				},
			}
			session.SetResource(parent)
			session.SetResource(child)
			if tc.referenced {
				other := result("other", "metadata.name")
				other.AssociatedControls[0].ResourceAssociatedRules[0].RelatedResourcesIDs = []string{child.GetID()}
				session.ResourcesResult["other"] = other
			}
			processor := &OPAProcessor{OPASessionObj: session}
			_, dropped := processor.representedControllerChildren()[child.GetID()]
			assert.Equal(t, tc.collapse, dropped)
			assert.Equal(t, result(child.GetID(), tc.childPath), session.ResourcesResult[child.GetID()])
			assert.Equal(t, result(parent.GetID(), tc.parentPath), session.ResourcesResult[parent.GetID()])
		})
	}
}
