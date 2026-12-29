package reportcrypto_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An encrypted report hides metadata.generateName, and decrypting it gives the
// original back. A resource without one is not given one.
func TestEncryptedReportRoundTripRestoresGenerateName(t *testing.T) {
	jobs := []map[string]any{
		{"generateName": "confidential-project-", "namespace": "dev"},
		{"name": "confidential-run-x7k2p", "generateName": "confidential-run-", "namespace": "dev"},
		{"name": "plain", "namespace": "dev"},
	}
	catalog := make(map[string]workloadinterface.IMetadata)
	results := make(map[string]resourcesresults.Result)
	for i, metadata := range jobs {
		workload := localworkload.NewLocalWorkload(map[string]any{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"sourcePath": fmt.Sprintf("/repo/jobs.yaml:%d", i),
			"metadata":   metadata,
		})
		id := workload.GetID()
		catalog[id] = workload
		results[id] = resourcesresults.Result{
			ResourceID: id,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0057",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			}},
		}
	}
	session := &cautils.OPASessionObj{
		ResourcesResult: results,
		Metadata:        &reporthandlingv2.Metadata{},
		Report:          &reporthandlingv2.PostureReport{},
	}
	session.SetCatalog(cautils.NewMapResourceCatalog(catalog))
	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)
	assert.NotContains(t, string(encryptedJSON), "confidential-")

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(exceptionTestMasterKey))
	require.NoError(t, err)

	var report struct {
		Resources []struct {
			Object struct {
				Metadata map[string]any `json:"metadata"`
			} `json:"object"`
		} `json:"resources"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))
	var restored []map[string]any
	for _, resource := range report.Resources {
		restored = append(restored, resource.Object.Metadata)
	}
	assert.ElementsMatch(t, jobs, restored)
}

// A resource with only metadata.generateName gets its resource ID back: the
// decrypted report gives it the same ID the plain report gives it, built from
// the restored sourcePath with the empty name segment.
func TestEncryptedReportRoundTripRestoresGenerateNameOnlyResourceID(t *testing.T) {
	job := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"sourcePath": "/repo/manifests.yaml:0",
		"metadata":   map[string]any{"generateName": "confidential-migrate-", "namespace": "dev"},
	})
	wantID := job.GetID()
	require.True(t, strings.HasPrefix(wantID, "path="), wantID)
	require.True(t, strings.HasSuffix(wantID, "/"), "a generateName-only ID ends with the empty name segment: %s", wantID)

	encrypted := encryptedReport(t, job)
	assert.NotContains(t, string(encrypted), "confidential-")

	decrypted, err := reportcrypto.DecryptReport(encrypted, []byte(exceptionTestMasterKey))
	require.NoError(t, err)
	var report reporthandlingv2.PostureReport
	require.NoError(t, json.Unmarshal(decrypted, &report))
	require.Len(t, report.Results, 1)
	assert.Equal(t, wantID, report.Results[0].ResourceID)
	require.Len(t, report.Resources, 1)
	assert.Equal(t, wantID, report.Resources[0].ResourceID)
}
