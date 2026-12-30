package reporter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	v1 "github.com/kubescape/backend/pkg/client/v1"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/require"
)

func TestSubmitSplitsBeforeFirstResultExceedsReportLimit(t *testing.T) {
	testSubmitReportChunkSizes(t, 850*1024, "", []int{2, 0})
}

func TestSubmitCountsCompleteReportBody(t *testing.T) {
	testSubmitReportChunkSizes(t, 1023*1024, strings.Repeat("x", 8*1024), []int{1, 1, 0})
}

func testSubmitReportChunkSizes(t *testing.T, payloadSize int, controlsInputs string, resourcesPerChunk []int) {
	t.Helper()
	var (
		mu        sync.Mutex
		bodySizes []int
		reports   []reporthandlingv2.PostureReport
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var capturedReport reporthandlingv2.PostureReport
		if err := json.Unmarshal(body, &capturedReport); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		mu.Lock()
		bodySizes = append(bodySizes, len(body))
		reports = append(reports, capturedReport)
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

	resources := make(map[string]workloadinterface.IMetadata, 2)
	for _, name := range []string{"first", "second"} {
		resource := workloadinterface.NewWorkloadObj(map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      name,
				"namespace": "default",
			},
			// Each individual ConfigMap stays below Kubernetes' 1 MiB limit.
			"data": map[string]any{"payload": strings.Repeat("x", payloadSize)},
		})
		resources[resource.GetID()] = resource
	}

	resultResourceID := "v1/default/ConfigMap/first"
	for id, resource := range resources {
		if resource.GetName() == "first" {
			resultResourceID = id
		}
	}
	session := &cautils.OPASessionObj{
		AllResources: resources,
		ResourcesResult: map[string]resourcesresults.Result{
			resultResourceID: {ResourceID: resultResourceID},
		},
		ResourceSource: map[string]reporthandling.Source{},
		Report:         &reporthandlingv2.PostureReport{},
		Metadata: &reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.File, ControlsInputs: controlsInputs},
		},
	}

	reporter := NewReportEventReceiver(
		&TenantConfigMock{accountID: accountID, accessKey: accessKey},
		"cbabd56f-bac6-416a-836b-b815ef347647",
		SubmitContextScan,
		cloudAPI,
	)
	require.NoError(t, reporter.Submit(context.Background(), session))

	mu.Lock()
	defer mu.Unlock()
	t.Logf("HTTP body sizes: %v", bodySizes)
	for _, size := range bodySizes {
		require.Less(t, size, MAX_REPORT_SIZE, "submitted request exceeded the report-size limit")
	}

	require.Len(t, reports, len(resourcesPerChunk))
	var resourceIDs, resultIDs []string
	for i, chunk := range reports {
		require.Len(t, chunk.Resources, resourcesPerChunk[i])
		require.Equal(t, i, chunk.PaginationInfo.ReportNumber)
		require.Equal(t, i == len(reports)-1, chunk.PaginationInfo.IsLastReport)
		require.Equal(t, controlsInputs, chunk.Metadata.ScanMetadata.ControlsInputs)
		for _, resource := range chunk.Resources {
			resourceIDs = append(resourceIDs, resource.GetID())
		}
		for _, result := range chunk.Results {
			resultIDs = append(resultIDs, result.GetResourceID())
		}
	}
	var wantResourceIDs []string
	for id := range resources {
		wantResourceIDs = append(wantResourceIDs, id)
	}
	sort.Strings(wantResourceIDs)
	require.Equal(t, wantResourceIDs, resourceIDs)
	require.Equal(t, []string{resultResourceID}, resultIDs)
}
