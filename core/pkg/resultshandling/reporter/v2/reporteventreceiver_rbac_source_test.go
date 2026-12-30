package reporter

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	v1 "github.com/kubescape/backend/pkg/client/v1"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubmitResolvesRBACSubjectSourceFromBinding(t *testing.T) {
	var (
		mu      sync.Mutex
		reports []reporthandlingv2.PostureReport
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var captured reporthandlingv2.PostureReport
		if err := json.Unmarshal(body, &captured); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		reports = append(reports, captured)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	server := &testServer{Server: httptest.NewUnstartedServer(handler)}
	server.StartTLS()
	t.Cleanup(server.Close)

	const (
		accountID = "00000000-0000-0000-0000-000000000001"
		accessKey = "00000000-0000-0000-0000-000000000002"
	)
	cloudAPI, err := v1.NewKSCloudAPI(
		server.Root(),
		server.Root(),
		accountID,
		accessKey,
		v1.WithHTTPClient(hijackedClient(t, server)),
	)
	require.NoError(t, err)

	roleBinding := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata": map[string]any{
			"name":      "elasticsearch",
			"namespace": "default",
		},
	})
	subject := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiVersion":     "v1",
		"kind":           "ServiceAccount",
		"name":           "elasticsearch",
		"namespace":      "default",
		"relatedObjects": []any{roleBinding.GetObject()},
	})

	const wantPath = "_archived/elasticsearch/rbac.yaml"
	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{
			roleBinding.GetID(): roleBinding,
			subject.GetID():     subject,
		},
		ResourcesResult: map[string]resourcesresults.Result{
			subject.GetID(): {ResourceID: subject.GetID()},
		},
		ResourceSource: map[string]reporthandling.Source{
			roleBinding.GetID(): {
				RelativePath: wantPath,
				FileType:     reporthandling.SourceTypeYaml,
			},
		},
		Report: &reporthandlingv2.PostureReport{},
		Metadata: &reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.GitLocal},
		},
	}

	r := NewReportEventReceiver(
		&TenantConfigMock{accountID: accountID, accessKey: accessKey},
		"cbabd56f-bac6-416a-836b-b815ef347647",
		SubmitContextRepository,
		cloudAPI,
	)
	require.NoError(t, r.Submit(t.Context(), session))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, reports)

	var foundResource, foundResult bool
	for _, rep := range reports {
		for _, res := range rep.Resources {
			if res.ResourceID == subject.GetID() {
				foundResource = true
				require.NotNil(t, res.GetSource(), "RBAC subject in Resources must carry its binding's Source")
				assert.Equal(t, wantPath, res.GetSource().RelativePath)
			}
		}
		for _, result := range rep.Results {
			if result.ResourceID == subject.GetID() {
				foundResult = true
				require.NotNil(t, result.RawResource.GetSource(), "RBAC subject in Results[].RawResource must carry its binding's Source")
				assert.Equal(t, wantPath, result.RawResource.GetSource().RelativePath)
			}
		}
	}
	assert.True(t, foundResource, "expected RBAC subject in submitted Resources")
	assert.True(t, foundResult, "expected RBAC subject in submitted Results")
}
