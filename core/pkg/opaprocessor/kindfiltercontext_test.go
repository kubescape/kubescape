package opaprocessor

import (
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
)

func makeContextTestResource(kind, name string) workloadinterface.IMetadata {
	return workloadinterface.NewWorkloadObj(map[string]interface{}{
		"apiVersion": "v1",
		"kind":       kind,
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": "prod",
		},
	})
}

// dropKindFilterContext must remove the objects the kind filter kept only for
// evaluation (the RBAC join behind C-0272) from the results, the catalog and
// the GVR index, without touching the resources that were actually requested.
func TestDropKindFilterContext(t *testing.T) {
	session := cautils.NewOPASessionObjMock()

	deploy := makeContextTestResource("Deployment", "web")
	sa := makeContextTestResource("ServiceAccount", "web")
	session.SetResource(deploy)
	session.SetResource(sa)
	session.K8SResources = cautils.K8SResources{
		"apps/v1/deployments": {deploy.GetID()},
		"v1/serviceaccounts":  {sa.GetID()},
	}
	session.ResourcesResult[deploy.GetID()] = resourcesresults.Result{ResourceID: deploy.GetID()}
	session.ResourcesResult[sa.GetID()] = resourcesresults.Result{ResourceID: sa.GetID()}
	session.KindFilterContext = map[string]struct{}{sa.GetID(): {}}

	opap := &OPAProcessor{OPASessionObj: session}
	opap.dropKindFilterContext()

	assert.NotContains(t, session.AllResources, sa.GetID())
	_, inCatalog := session.GetCatalog().Get(sa.GetID())
	assert.False(t, inCatalog)
	assert.NotContains(t, session.ResourcesResult, sa.GetID())
	assert.NotContains(t, session.K8SResources, "v1/serviceaccounts")

	assert.Contains(t, session.AllResources, deploy.GetID())
	assert.Contains(t, session.ResourcesResult, deploy.GetID())
	assert.Contains(t, session.K8SResources, "apps/v1/deployments")
}

func TestDropKindFilterContextNoOpWithoutContext(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	deploy := makeContextTestResource("Deployment", "web")
	session.SetResource(deploy)
	session.ResourcesResult[deploy.GetID()] = resourcesresults.Result{ResourceID: deploy.GetID()}

	opap := &OPAProcessor{OPASessionObj: session}
	opap.dropKindFilterContext()

	assert.Contains(t, session.AllResources, deploy.GetID())
	assert.Contains(t, session.ResourcesResult, deploy.GetID())
}
