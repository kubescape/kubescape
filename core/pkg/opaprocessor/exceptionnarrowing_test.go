package opaprocessor

import (
	"context"
	"fmt"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/kubescape/opa-utils/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namespaceReads counts how often exception matching reads its namespace.
type namespaceReads struct {
	workloadinterface.IMetadata
	count int
}

func (r *namespaceReads) GetNamespace() string {
	r.count++
	return r.IMetadata.GetNamespace()
}

func narrowingException(name string, designators ...map[string]string) armotypes.PostureExceptionPolicy {
	exception := armotypes.PostureExceptionPolicy{
		PortalBase:      armotypes.PortalBase{Name: name},
		PolicyType:      "postureExceptionPolicy",
		Actions:         []armotypes.PostureExceptionPolicyActions{armotypes.AlertOnly},
		PosturePolicies: []armotypes.PosturePolicy{{ControlID: "C-.*"}},
	}
	for _, attributes := range designators {
		exception.Resources = append(exception.Resources, identifiers.PortalDesignator{
			DesignatorType: identifiers.DesignatorAttributes,
			Attributes:     attributes,
		})
	}
	return exception
}

// narrowingProcessor returns a processor holding one resource that failed the
// given number of controls on its first container.
func narrowingProcessor(resource workloadinterface.IMetadata, failedControls int, exceptions []armotypes.PostureExceptionPolicy) *OPAProcessor {
	session := cautils.NewOPASessionObjMock()
	session.Exceptions = exceptions
	opap := NewOPAProcessor(session, resources.NewRegoDependenciesDataMock(), "test", "", "", false, nil)
	opap.AllPolicies = &cautils.Policies{Controls: map[string]reporthandling.Control{}}
	opap.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{}
	opap.SetResource(resource)

	result := resourcesresults.Result{ResourceID: resource.GetID()}
	for i := range failedControls {
		id := fmt.Sprintf("C-%04d", i)
		opap.AllPolicies.Controls[id] = reporthandling.Control{ControlID: id}
		opap.Report.SummaryDetails.Controls[id] = reportsummary.ControlSummary{ControlID: id}
		control := resourcesresults.ResourceAssociatedControl{
			ControlID: id,
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
				Name:   "rule",
				Status: apis.StatusFailed,
				Paths:  []armotypes.PosturePaths{{FailedPath: "spec.containers[0].image"}},
			}},
		}
		control.SetStatus(opap.AllPolicies.Controls[id])
		result.AssociatedControls = append(result.AssociatedControls, control)
	}
	opap.ResourcesResult[resource.GetID()] = result
	return opap
}

// TestUpdateResults_MatchesExceptionResourcesOncePerResource checks that a
// list of exceptions for other resources is compared with a resource once, not
// once for every control the resource failed.
func TestUpdateResults_MatchesExceptionResourcesOncePerResource(t *testing.T) {
	var exceptions []armotypes.PostureExceptionPolicy
	for i := range 10 {
		exceptions = append(exceptions, narrowingException(fmt.Sprintf("other-%d", i),
			map[string]string{"namespace": "kube-system", "name": fmt.Sprintf("addon-%d", i)}))
	}

	reads := func(failedControls int) int {
		pod := &namespaceReads{IMetadata: mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"default"},"spec":{"containers":[{"name":"app","image":"app"}]}}`)}
		opap := narrowingProcessor(pod, failedControls, exceptions)
		pod.count = 0
		opap.updateResults(context.Background())
		return pod.count
	}

	// Exactly one policy is still compared for each control: none would mean that
	// SetExceptions got an empty list and did not refresh the control statuses.
	assert.Equal(t, 19, reads(20)-reads(1), "19 more failed controls must compare one exception each, not all 10")
}

// TestUpdateResults_SkipsExceptionsForPassedResources checks that exceptions are
// not compared with a resource that passed all its controls.
func TestUpdateResults_SkipsExceptionsForPassedResources(t *testing.T) {
	reads := func(exceptions []armotypes.PostureExceptionPolicy) int {
		pod := &namespaceReads{IMetadata: mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"default"},"spec":{"containers":[{"name":"app","image":"app"}]}}`)}
		opap := narrowingProcessor(pod, 2, exceptions)
		controls := opap.ResourcesResult[pod.GetID()].AssociatedControls
		for i := range controls {
			controls[i].ResourceAssociatedRules[0].Status = apis.StatusPassed
			controls[i].SetStatus(opap.AllPolicies.Controls[controls[i].ControlID])
		}
		pod.count = 0
		opap.updateResults(context.Background())
		return pod.count
	}

	exceptions := []armotypes.PostureExceptionPolicy{
		narrowingException("other", map[string]string{"namespace": "kube-system"}),
		narrowingException("matching", map[string]string{"namespace": "default"}),
	}
	assert.Equal(t, reads(nil), reads(exceptions), "a passed resource must not be compared with any exception")
}

// TestUpdateResults_KeepsEveryMatchingException checks which exceptions reach a
// finding, in order, including the cases that depend on the finding's paths.
func TestUpdateResults_KeepsEveryMatchingException(t *testing.T) {
	pod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"default","labels":{"tier":"web"}},"spec":{"containers":[{"name":"app","image":"app"},{"name":"sidecar","image":"sidecar"}]}}`
	subject := map[string]any{
		"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "admins",
		"relatedObjects": []map[string]any{
			mustWorkload(t, pod).GetObject(),
			{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "robot", "namespace": "default"}},
		},
	}

	exceptions := []armotypes.PostureExceptionPolicy{
		narrowingException("other-name", map[string]string{"name": "other"}),
		narrowingException("by-label", map[string]string{"tier": "web"}),
		narrowingException("failing-container", map[string]string{"kind": "Pod", "containerName": "app"}),
		narrowingException("healthy-container", map[string]string{"kind": "Pod", "containerName": "sidecar"}),
		narrowingException("any-resource"),
		narrowingException("two-designators", map[string]string{"kind": "Pod"}, map[string]string{"namespace": "default"}),
		// The path resolves to the Pod's container, but the designator names the
		// ServiceAccount next to it.
		narrowingException("related-object", map[string]string{"kind": "ServiceAccount", "containerName": "app"}),
	}

	tests := []struct {
		name     string
		resource workloadinterface.IMetadata
		want     []string
	}{
		{
			name:     "workload",
			resource: mustWorkload(t, pod),
			want:     []string{"by-label", "failing-container", "any-resource", "two-designators", "two-designators"},
		},
		{
			name:     "RBAC subject",
			resource: objectsenvelopes.NewRegoResponseVectorObject(subject),
			want:     []string{"by-label", "failing-container", "any-resource", "two-designators", "two-designators", "related-object"},
		},
		{
			// The image has the wrong type, so the containers decode with an error,
			// but the finding's path still resolves to the container's name.
			name:     "undecodable container",
			resource: mustWorkload(t, `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"default","labels":{"tier":"web"}},"spec":{"containers":[{"name":"app","image":123}]}}`),
			want:     []string{"by-label", "failing-container", "any-resource", "two-designators", "two-designators"},
		},
		{
			name:     "no match",
			resource: mustWorkload(t, `{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc","namespace":"prod"}}`),
			want:     []string{"any-resource"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opap := narrowingProcessor(tt.resource, 2, exceptions)
			opap.updateResults(context.Background())

			controls := opap.ResourcesResult[tt.resource.GetID()].AssociatedControls
			require.Len(t, controls, 2)
			for _, control := range controls {
				var got []string
				for _, exception := range control.ResourceAssociatedRules[0].Exception {
					got = append(got, exception.Name)
				}
				assert.Equal(t, tt.want, got, control.ControlID)
				assert.Equal(t, apis.SubStatusException, control.GetSubStatus(), control.ControlID)
			}
		})
	}
}
