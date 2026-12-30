package resourcehandler

import (
	"context"
	"maps"
	"sort"
	"sync"
	"testing"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/rbac-utils/rbacscanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	fakeclientset "k8s.io/client-go/kubernetes/fake"
)

// The RBAC objects are added after the kind filter ran. They stay available to
// the controls, but a kind the filter rejects is neither counted nor reported.
func TestKindFilterAppliesToInjectedRBACObjects(t *testing.T) {
	k8sinterface.InitializeMapResourcesMock()

	type collected struct {
		resources map[string]workloadinterface.IMetadata
		context   map[string]struct{}
	}
	paths := map[string]func(*testing.T, *K8sResourceHandler, *cautils.OPASessionObj, *cautils.ScanInfo) collected{
		"eager": func(t *testing.T, handler *K8sResourceHandler, session *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) collected {
			session.Policies = []reporthandling.Framework{celNamespaceTestFramework()}
			_, allResources, _, _, err := handler.GetResources(context.Background(), session, scanInfo)
			require.NoError(t, err)
			return collected{resources: allResources, context: session.KindFilterContext}
		},
		"streaming": func(t *testing.T, handler *K8sResourceHandler, session *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) collected {
			namespaced := true
			const deploymentsGVR = "apps/v1/deployments"
			queryable := QueryableResources{
				deploymentsGVR: {GroupVersionResourceTriplet: deploymentsGVR, Namespaced: &namespaced},
			}
			batches := make(chan *cautils.ResourceBatch, 3)
			require.NoError(t, handler.collectAndStreamBatches(context.Background(), queryable, &EmptySelector{}, session, scanInfo,
				cautils.ExternalResources{}, batches, nil))
			close(batches)

			got := collected{resources: map[string]workloadinterface.IMetadata{}, context: map[string]struct{}{}}
			for batch := range batches {
				maps.Copy(got.resources, batch.AllResources)
				maps.Copy(got.context, batch.KindFilterContext)
			}
			return got
		},
	}

	for _, tt := range []struct {
		name         string
		includeKinds string
		excludeKinds string
		wantReported []string
		wantCount    int
	}{
		{name: "no filter", wantReported: []string{"Deployment", "Role", "RoleBinding", "SAID2WLIDmap"}, wantCount: 3},
		{name: "include without RBAC kinds", includeKinds: "Deployment", wantReported: []string{"Deployment"}, wantCount: 1},
		{name: "include one RBAC kind", includeKinds: "Deployment,Role", wantReported: []string{"Deployment", "Role"}, wantCount: 2},
		{name: "exclude RBAC kinds", excludeKinds: "Role,RoleBinding", wantReported: []string{"Deployment", "SAID2WLIDmap"}, wantCount: 1},
	} {
		for path, collect := range paths {
			t.Run(tt.name+" "+path, func(t *testing.T) {
				var mu sync.Mutex
				var namespaceLabels []string
				handler := newHandlerWithReactor(t, namespaceContextReactor(t, &namespaceLabels, &mu))
				handler.k8s.KubernetesClient = fakeclientset.NewClientset(
					&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "reader", Namespace: "team-a"}},
					&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "reader", Namespace: "team-a"}},
				)
				handler.rbacObjectsAPI = cautils.NewRBACObjects(rbacscanner.NewRbacScannerFromK8sAPI(handler.k8s, "", "test-cluster"))

				scanInfo := &cautils.ScanInfo{
					InputPatterns: []string{"/not-a-cluster-scan"},
					IncludeKinds:  tt.includeKinds,
					ExcludeKinds:  tt.excludeKinds,
				}
				session := cautils.NewOPASessionObj(context.Background(), nil, nil, scanInfo, nil)
				got := collect(t, handler, session, scanInfo)

				var reported, all []string
				for id, resource := range got.resources {
					if resource.GetKind() == "Namespace" {
						continue // only the eager path's policy queries them
					}
					all = append(all, resource.GetKind())
					if _, contextOnly := got.context[id]; !contextOnly {
						reported = append(reported, resource.GetKind())
					}
				}
				sort.Strings(reported)
				assert.Equal(t, tt.wantReported, reported)
				assert.Subset(t, all, []string{"Role", "RoleBinding"}, "the controls still need the RBAC objects")
				assert.Equal(t, map[string]int{"team-a": tt.wantCount},
					session.Metadata.ContextMetadata.ClusterContextMetadata.MapNamespaceToNumberOfResources)
			})
		}
	}
}
