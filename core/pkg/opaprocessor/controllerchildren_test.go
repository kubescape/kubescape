package opaprocessor

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/k8s-interface/workloadinterface"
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

func TestControllerChildTypedAndMissingEvidence(t *testing.T) {
	const childPrefix = "spec."
	const parentPrefix = "spec.template.spec."
	const imageField = "containers[0].imagePullPolicy"
	const memoryField = "containers[0].resources.requests.memory"
	for _, tc := range []struct {
		name, field, parentValue, fix, parentFix string
		childResources, parentResources          string
		collapse                                 bool
	}{
		{name: "typed container same value", field: imageField, parentValue: "IfNotPresent", collapse: true},
		{name: "typed container different value", field: imageField, parentValue: "Always"},
		{name: "absent fix target same state", field: memoryField, fix: "128Mi", parentFix: "128Mi", collapse: true},
		{name: "absent fix target different fix", field: memoryField, fix: "128Mi", parentFix: "256Mi"},
		{name: "absent fix target different depth", field: memoryField, fix: "128Mi", parentFix: "128Mi", parentResources: `,"resources":{"requests":{"cpu":"100m"}}`},
		{name: "absent fix target versus present", field: memoryField, fix: "128Mi", parentFix: "128Mi", parentResources: `,"resources":{"requests":{"memory":"64Mi"}}`},
		{name: "absent review target", field: memoryField},
		{name: "absent delete target", field: memoryField},
		{name: "invalid container index", field: "containers[1].resources.requests.memory", fix: "128Mi", parentFix: "128Mi"},
		{name: "scrubbed env target", field: "containers[0].env[0].value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := tc.parentValue
			if policy == "" {
				policy = "IfNotPresent"
			}
			makeSpec := func(pullPolicy, resources string) string {
				return `{"containers":[{"name":"demo","image":"example.invalid/demo:v1","imagePullPolicy":"` + pullPolicy + `","env":[{"name":"DUMMY","value":"placeholder"}]` + resources + `}]}`
			}
			child := mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod"},"spec":`+makeSpec("IfNotPresent", tc.childResources)+`}`)
			parent := mustWorkload(t, `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"rs"},"spec":{"template":{"spec":`+makeSpec(policy, tc.parentResources)+`}}}`)
			removePodData(child.(workloadinterface.IWorkload))
			removePodData(parent.(workloadinterface.IWorkload))

			path := func(id, prefix, fix string) armotypes.PosturePaths {
				p := armotypes.PosturePaths{ResourceID: id}
				switch {
				case fix != "":
					p.FixPath = armotypes.FixPath{Path: prefix + tc.field, Value: fix}
				case tc.name == "absent delete target":
					p.DeletePath = prefix + tc.field
				default:
					p.ReviewPath = prefix + tc.field
				}
				return p
			}
			result := func(id, prefix, fix string) resourcesresults.Result {
				return resourcesresults.Result{ResourceID: id, AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: "C-TEST", ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
						Name: "shared-rule", Status: apis.StatusFailed, Paths: []armotypes.PosturePaths{path(id, prefix, fix)},
					}},
				}}}
			}
			session := &cautils.OPASessionObj{
				ControllerCandidates: map[string]string{child.GetID(): parent.GetID()},
				ResourcesResult: map[string]resourcesresults.Result{
					child.GetID():  result(child.GetID(), childPrefix, tc.fix),
					parent.GetID(): result(parent.GetID(), parentPrefix, tc.parentFix),
				},
			}
			session.SetResource(parent)
			session.SetResource(child)
			processor := &OPAProcessor{OPASessionObj: session}
			_, dropped := processor.representedControllerChildren()[child.GetID()]
			t.Logf("equivalent finding collapsed: %t", dropped)
			assert.Equal(t, tc.collapse, dropped)
			assert.Equal(t, result(child.GetID(), childPrefix, tc.fix), session.ResourcesResult[child.GetID()])
			assert.Equal(t, result(parent.GetID(), parentPrefix, tc.parentFix), session.ResourcesResult[parent.GetID()])
		})
	}
}
