package reportcrypto_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const roundTripMasterKey = "01234567890123456789012345678901"

// A cluster scan records how many resources each namespace has, keyed by the
// namespace, so --encrypt encrypts the keys. decrypt must replace those keys,
// not add the plaintext ones next to them, or kubescape diff rejects the
// decrypted report as still encrypted.
func TestDecryptRestoresNamespaceCountKeys(t *testing.T) {
	workload, err := workloadinterface.NewWorkload([]byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"checkout","namespace":"production"}}`))
	require.NoError(t, err)
	counts := func() map[string]int { return map[string]int{"production": 3, "kube-system": 5} }
	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{workload.GetID(): workload},
		Metadata: &reporthandlingv2.Metadata{
			ClusterMetadata: reporthandlingv2.ClusterMetadata{ContextName: "prod-cluster", MapNamespaceToNumberOfResources: counts()},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				ClusterContextMetadata: &reporthandlingv2.ClusterMetadata{ContextName: "prod-cluster", MapNamespaceToNumberOfResources: counts()},
			},
		},
		Report: &reporthandlingv2.PostureReport{SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{"C-0001": {ControlID: "C-0001", Name: "control"}},
		}},
	}
	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(roundTripMasterKey)))
	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)
	require.NotContains(t, string(encryptedJSON), `"production"`)

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(roundTripMasterKey))
	require.NoError(t, err)
	assert.NotContains(t, string(decryptedJSON), "ENC[AES256_GCM,", "ciphertext remains in the decrypted report")

	var report struct {
		Metadata struct {
			ClusterMetadata struct {
				Counts map[string]int `json:"namespaceToNumberOfResources"`
			} `json:"clusterMetadata"`
			TargetMetadata struct {
				Cluster struct {
					Counts map[string]int `json:"namespaceToNumberOfResources"`
				} `json:"clusterContextMetadata"`
			} `json:"targetMetadata"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))
	t.Logf("targetMetadata.clusterContextMetadata.namespaceToNumberOfResources: %v", report.Metadata.TargetMetadata.Cluster.Counts)
	assert.Equal(t, counts(), report.Metadata.TargetMetadata.Cluster.Counts)
	if report.Metadata.ClusterMetadata.Counts != nil {
		assert.Equal(t, counts(), report.Metadata.ClusterMetadata.Counts)
	}

	_, err = diff.ComputeFromJSON(decryptedJSON, decryptedJSON, diff.Options{})
	assert.NoError(t, err, "kubescape diff of the decrypted report")
}

// kubescape scan --scan-images --encrypt --format json lists the encrypted
// image names in summaryDetails.vulnerabilities.images; decrypt must restore
// them instead of rejecting the report.
func TestDecryptRestoresScanImagesSummary(t *testing.T) {
	const image = "registry.example.com/checkout:v2"
	workload, err := workloadinterface.NewWorkload([]byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"checkout","namespace":"production"},"spec":{"template":{"spec":{"containers":[{"name":"api","image":"` + image + `"}]}}}}`))
	require.NoError(t, err)
	session := &cautils.OPASessionObj{
		AllResources: map[string]workloadinterface.IMetadata{workload.GetID(): workload},
		Metadata:     &reporthandlingv2.Metadata{},
		Report:       &reporthandlingv2.PostureReport{},
	}
	handler := &resultshandling.ResultsHandler{
		ScanData:      session,
		ImageScanData: []cautils.ImageScanData{{Image: image}},
	}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(roundTripMasterKey)))

	// The printer keeps its file open, which Windows cannot remove under
	// t.TempDir, so the directory is cleaned up best effort.
	dir, err := os.MkdirTemp("", "decrypt-scan-images-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	out := filepath.Join(dir, "report.json")
	printer := printerv2.NewJsonPrinter()
	require.NoError(t, printer.SetWriter(context.Background(), out))
	require.NoError(t, printer.ActionPrint(context.Background(), session, handler.ImageScanData))
	encryptedJSON, err := os.ReadFile(out)
	require.NoError(t, err)
	require.False(t, strings.Contains(string(encryptedJSON), image), "the image name is encrypted")

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(roundTripMasterKey))
	require.NoError(t, err, "kubescape decrypt of a scan --scan-images --encrypt report")

	var report struct {
		SummaryDetails struct {
			Vulnerabilities struct {
				Images []string `json:"images"`
			} `json:"vulnerabilities"`
		} `json:"summaryDetails"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))
	t.Logf("summaryDetails.vulnerabilities.images: %v", report.SummaryDetails.Vulnerabilities.Images)
	assert.Equal(t, []string{image}, report.SummaryDetails.Vulnerabilities.Images)
}
