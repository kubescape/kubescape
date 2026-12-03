package reportcrypto_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func skippedManifestsForRoundTrip() []cautils.SkippedManifest {
	locked := "/home/alice/acme-payroll-repo/locked.yaml"
	huge := `C:\Users\alice\acme-payroll-repo\huge.yaml`
	return []cautils.SkippedManifest{
		{Path: "/home/alice/acme-payroll-repo/broken.yaml", Reason: "parse error: document 1: yaml: line 2: did not find expected ',' or ']'"},
		{Path: locked, Reason: "read error: open " + locked + ": permission denied"},
		{Path: huge, Reason: "file too large: " + strconv.Quote(huge) + " size 99 exceeds limit 10 bytes"},
	}
}

func encryptedReportWithSkippedManifests(t *testing.T) []byte {
	t.Helper()
	session := &cautils.OPASessionObj{
		ResourcesResult:  map[string]resourcesresults.Result{},
		ResourceSource:   map[string]reporthandling.Source{},
		Metadata:         &reporthandlingv2.Metadata{},
		Report:           &reporthandlingv2.PostureReport{},
		SkippedManifests: skippedManifestsForRoundTrip(),
		ScanCoverage:     cautils.ScanCoverage{SkippedManifests: skippedManifestsForRoundTrip(), Degraded: true},
	}
	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
	encrypted, err := handler.ToJson()
	require.NoError(t, err)
	return encrypted
}

func TestEncryptedReportRoundTripRestoresSkippedManifests(t *testing.T) {
	encryptedJSON := encryptedReportWithSkippedManifests(t)
	for _, secret := range []string{"alice", "acme-payroll-repo", "broken.yaml", "locked.yaml", "huge.yaml"} {
		assert.NotContains(t, string(encryptedJSON), secret)
	}

	// Fields from a newer version must survive decryption.
	var encrypted map[string]any
	require.NoError(t, json.Unmarshal(encryptedJSON, &encrypted))
	coverage := encrypted["scanCoverage"].(map[string]any)
	coverage["futureCoverageField"] = "kept-coverage"
	coverage["skippedManifests"].([]any)[0].(map[string]any)["futureSkipField"] = "kept-skip"
	encryptedJSON, err := json.Marshal(encrypted)
	require.NoError(t, err)

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(exceptionTestMasterKey))
	require.NoError(t, err)

	var decrypted struct {
		ScanCoverage cautils.ScanCoverage `json:"scanCoverage"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &decrypted))
	want := skippedManifestsForRoundTrip()
	require.Len(t, decrypted.ScanCoverage.SkippedManifests, len(want))
	for i := range want {
		assert.Equal(t, want[i].Path, decrypted.ScanCoverage.SkippedManifests[i].Path)
	}
	assert.Equal(t, want[0].Reason, decrypted.ScanCoverage.SkippedManifests[0].Reason)
	assert.Equal(t, want[1].Reason, decrypted.ScanCoverage.SkippedManifests[1].Reason)
	// The quoted path comes back as the path between quotes: exact for any
	// path %q leaves unescaped, but a Windows path's escaped backslashes are
	// not reproduced.
	assert.Equal(t, `file too large: "`+want[2].Path+`" size 99 exceeds limit 10 bytes`, decrypted.ScanCoverage.SkippedManifests[2].Reason)
	assert.True(t, decrypted.ScanCoverage.Degraded)

	var raw map[string]any
	require.NoError(t, json.Unmarshal(decryptedJSON, &raw))
	rawCoverage := raw["scanCoverage"].(map[string]any)
	assert.Equal(t, "kept-coverage", rawCoverage["futureCoverageField"])
	assert.Equal(t, "kept-skip", rawCoverage["skippedManifests"].([]any)[0].(map[string]any)["futureSkipField"])
}

func TestDecryptReportRejectsMalformedSkippedManifestCiphertext(t *testing.T) {
	encryptedJSON := encryptedReportWithSkippedManifests(t)
	for field, corrupt := range map[string]func(t *testing.T, skip map[string]any){
		"path": func(t *testing.T, skip map[string]any) {
			path := skip["path"].(string)
			require.True(t, strings.HasPrefix(path, "ENC["), "path must be encrypted: %q", path)
			skip["path"] = strings.TrimSuffix(path, "]")
		},
		"reason": func(t *testing.T, skip map[string]any) {
			reason := skip["reason"].(string)
			require.Contains(t, reason, "ENC[", "reason must embed the encrypted path")
			end := strings.Index(reason, "]")
			skip["reason"] = reason[:end-6] + "AAAA" + reason[end:]
		},
	} {
		t.Run(field, func(t *testing.T) {
			var report map[string]any
			require.NoError(t, json.Unmarshal(encryptedJSON, &report))
			corrupt(t, report["scanCoverage"].(map[string]any)["skippedManifests"].([]any)[1].(map[string]any))
			tampered, err := json.Marshal(report)
			require.NoError(t, err)

			out, err := reportcrypto.DecryptReport(tampered, []byte(exceptionTestMasterKey))
			assert.Error(t, err)
			assert.Nil(t, out)
		})
	}
}

// A report without skipped manifests decrypts as before.
func TestEncryptedReportRoundTripWithoutSkippedManifests(t *testing.T) {
	session := &cautils.OPASessionObj{
		ResourcesResult: map[string]resourcesresults.Result{},
		ResourceSource:  map[string]reporthandling.Source{},
		Metadata:        &reporthandlingv2.Metadata{},
		Report:          &reporthandlingv2.PostureReport{},
	}
	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
	encrypted, err := handler.ToJson()
	require.NoError(t, err)
	_, err = reportcrypto.DecryptReport(encrypted, []byte(exceptionTestMasterKey))
	require.NoError(t, err)
}

// TestEncryptedReportRoundTripRestoresScanCoverageIdentities protects the
// encryption/decryption contract for resource identities embedded in coverage
// selectors and diagnostic strings.
func TestEncryptedReportRoundTripRestoresScanCoverageIdentities(t *testing.T) {
	const masterKey = "01234567890123456789012345678901"

	const (
		resourceName = "my-secret-pod"
		namespace    = "my-secret-ns"
	)

	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      resourceName,
			"namespace": namespace,
		},
	})

	oldID := pod.GetID()

	wantFailed := cautils.FailedGVRPull{
		GVR:      "v1/pods",
		Error:    "failed to collect my-secret-pod from namespace my-secret-ns",
		Controls: []string{"C-0001"},
	}

	wantPartial := cautils.PartialGVRPull{
		GVR:      "v1/pods",
		Selector: "metadata.name=my-secret-pod,metadata.namespace=my-secret-ns",
		Error:    "failed to list my-secret-pod in namespace my-secret-ns",
	}

	wantPolicy := cautils.PolicyDegradation{
		Component: "controlInputs",
		Reason:    "unable to load policy for my-secret-pod in namespace my-secret-ns",
	}

	wantNotEvaluated := cautils.NotEvaluatedControl{
		ControlID: "C-0001",
		Reason:    "evaluation skipped for my-secret-pod in namespace my-secret-ns",
	}

	session := cautils.NewOPASessionObjMock()
	session.AllResources[oldID] = pod
	session.ResourceSource = make(map[string]reporthandling.Source)
	session.ScanCoverage = cautils.ScanCoverage{
		FailedGVRPulls:       []cautils.FailedGVRPull{wantFailed},
		PartialGVRPulls:      []cautils.PartialGVRPull{wantPartial},
		PolicyDegradations:   []cautils.PolicyDegradation{wantPolicy},
		NotEvaluatedControls: []cautils.NotEvaluatedControl{wantNotEvaluated},
		Degraded:             true,
	}

	handler := &resultshandling.ResultsHandler{ScanData: session}

	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	require.NoError(t, anonymizer.ApplyEncrypted(
		handler,
		dek,
		[]byte(masterKey),
	))

	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)

	// Neither original identity may remain anywhere in the encrypted report.
	assert.NotContains(t, string(encryptedJSON), resourceName)
	assert.NotContains(t, string(encryptedJSON), namespace)

	var encrypted map[string]any
	require.NoError(t, json.Unmarshal(encryptedJSON, &encrypted))

	coverage, ok := encrypted["scanCoverage"].(map[string]any)
	require.True(t, ok, "scanCoverage must be present")

	failed := coverage["failedGVRPulls"].([]any)[0].(map[string]any)
	assert.Contains(t, failed["error"].(string), "ENC[AES256_GCM,")

	partial := coverage["partialGVRPulls"].([]any)[0].(map[string]any)
	assert.Contains(t, partial["selector"].(string), "ENC[AES256_GCM,")
	assert.Contains(t, partial["error"].(string), "ENC[AES256_GCM,")

	policy := coverage["policyDegradations"].([]any)[0].(map[string]any)
	assert.Contains(t, policy["reason"].(string), "ENC[AES256_GCM,")

	notEvaluated := coverage["notEvaluatedControls"].([]any)[0].(map[string]any)
	assert.Contains(t, notEvaluated["reason"].(string), "ENC[AES256_GCM,")

	// Unknown fields must survive the decryption process.
	coverage["futureCoverageField"] = "kept-coverage"
	partial["futurePartialField"] = "kept-partial"

	encryptedJSON, err = json.Marshal(encrypted)
	require.NoError(t, err)

	decryptedJSON, err := reportcrypto.DecryptReport(
		encryptedJSON,
		[]byte(masterKey),
	)
	require.NoError(t, err)

	// No encrypted envelopes should remain after decryption.
	assert.NotContains(t, string(decryptedJSON), "ENC[AES256_GCM,")

	var decrypted struct {
		ScanCoverage cautils.ScanCoverage `json:"scanCoverage"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &decrypted))

	require.Len(t, decrypted.ScanCoverage.FailedGVRPulls, 1)
	require.Len(t, decrypted.ScanCoverage.PartialGVRPulls, 1)
	require.Len(t, decrypted.ScanCoverage.PolicyDegradations, 1)
	require.Len(t, decrypted.ScanCoverage.NotEvaluatedControls, 1)

	assert.Equal(t, wantFailed, decrypted.ScanCoverage.FailedGVRPulls[0])
	assert.Equal(t, wantPartial, decrypted.ScanCoverage.PartialGVRPulls[0])
	assert.Equal(t, wantPolicy, decrypted.ScanCoverage.PolicyDegradations[0])
	assert.Equal(t, wantNotEvaluated, decrypted.ScanCoverage.NotEvaluatedControls[0])
	assert.True(t, decrypted.ScanCoverage.Degraded)

	var raw map[string]any
	require.NoError(t, json.Unmarshal(decryptedJSON, &raw))

	rawCoverage := raw["scanCoverage"].(map[string]any)
	assert.Equal(t, "kept-coverage", rawCoverage["futureCoverageField"])

	rawPartial := rawCoverage["partialGVRPulls"].([]any)[0].(map[string]any)
	assert.Equal(t, "kept-partial", rawPartial["futurePartialField"])
}
