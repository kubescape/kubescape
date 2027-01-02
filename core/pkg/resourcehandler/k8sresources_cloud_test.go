package resourcehandler

import (
	"errors"
	"fmt"
	"testing"

	"github.com/kubescape/k8s-interface/cloudsupport"
	cloudv1 "github.com/kubescape/k8s-interface/cloudsupport/v1"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectCloudResourcesSkipAttribution(t *testing.T) {
	const (
		eks               = "eks.amazonaws.com/v1"
		gke               = "container.googleapis.com/v1"
		podGVR            = "/v1/pods"
		genericReason     = "failed to get EKS descriptive information. Read more: https://kubescape.io/docs/integrations/kubescape-integration-with-cloud-providers/"
		unavailableReason = "cloud-describe-unavailable"
	)

	clusterGVR := eks + "/" + ClusterDescribe
	repositoriesGVR := eks + "/" + DescribeRepositories
	gkeRepositoriesGVR := gke + "/" + DescribeRepositories

	denied := errors.New("access denied")
	unavailable := fmt.Errorf("describe cluster: %w", cloudsupport.ErrCloudDescribeUnavailable)
	tests := []struct {
		name                        string
		clusterErr, repositoriesErr error
		wantReasons                 map[string]string
	}{
		{
			name:            "generic failure with a successful collector",
			repositoriesErr: denied,
			wantReasons: map[string]string{
				repositoriesGVR:    genericReason,
				gkeRepositoriesGVR: genericReason,
			},
		},
		{
			name:        "unavailable failure with a successful collector",
			clusterErr:  unavailable,
			wantReasons: map[string]string{clusterGVR: unavailableReason},
		},
		{
			name:            "independent failures",
			clusterErr:      unavailable,
			repositoriesErr: denied,
			wantReasons: map[string]string{
				clusterGVR:         unavailableReason,
				repositoriesGVR:    genericReason,
				gkeRepositoriesGVR: genericReason,
			},
		},
		{name: "all collectors succeed"},
		{
			name:            "unsupported provider response is silent",
			repositoriesErr: errors.New(cloudv1.NotSupportedMsg),
		},
	}

	originalGetters := cloudResourceGetterMapping
	t.Cleanup(func() { cloudResourceGetterMapping = originalGetters })

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": eks, "kind": ClusterDescribe, "metadata": map[string]any{"name": "test-cluster"},
			})
			repositories := workloadinterface.NewWorkloadObj(map[string]any{
				"apiVersion": eks, "kind": DescribeRepositories, "metadata": map[string]any{"name": "test-repositories"},
			})
			cloudResourceGetterMapping = map[string]cloudResourceGetter{
				ClusterDescribe: func(_, _ string) (workloadinterface.IMetadata, error) {
					return cluster, tt.clusterErr
				},
				DescribeRepositories: func(_, _ string) (workloadinterface.IMetadata, error) {
					return repositories, tt.repositoriesErr
				},
			}

			existing := apis.StatusInfo{InnerStatus: apis.StatusSkipped, InnerInfo: "pod list denied"}
			session := &cautils.OPASessionObj{InfoMap: map[string]apis.StatusInfo{podGVR: existing}}
			resources := make(map[string]workloadinterface.IMetadata)
			cloudGVRs := []string{clusterGVR, repositoriesGVR, gkeRepositoriesGVR}
			external := cautils.ExternalResources{
				clusterGVR: nil, repositoriesGVR: nil, gkeRepositoriesGVR: nil,
			}

			handler := &K8sResourceHandler{clusterName: "test-cluster", cloudProvider: "eks"}
			require.NoError(t, handler.collectCloudResources(t.Context(), session, resources, external, cloudGVRs))

			wantResources := make(map[string]workloadinterface.IMetadata)
			wantExternal := cautils.ExternalResources{
				clusterGVR: nil, repositoriesGVR: nil, gkeRepositoriesGVR: nil,
			}
			if tt.clusterErr == nil {
				wantResources[cluster.GetID()] = cluster
				wantExternal[clusterGVR] = []string{cluster.GetID()}
			}
			if tt.repositoriesErr == nil {
				wantResources[repositories.GetID()] = repositories
				wantExternal[repositoriesGVR] = []string{repositories.GetID()}
			}
			assert.Equal(t, wantResources, resources)
			assert.Equal(t, wantExternal, external)
			t.Logf("collected resources: %d", len(resources))

			assert.Equal(t, existing, session.InfoMap[podGVR])
			for _, gvr := range cloudGVRs {
				got, skipped := session.InfoMap[gvr]
				wantReason, wantSkipped := tt.wantReasons[gvr]
				if skipped != wantSkipped || (wantSkipped && (got.InnerStatus != apis.StatusSkipped || got.InnerInfo != wantReason)) {
					t.Errorf("%s: diagnostic = (%t, %v, %q), want skipped=%t with reason %q",
						gvr, skipped, got.InnerStatus, got.InnerInfo, wantSkipped, wantReason)
				}
			}
		})
	}
}
