package reportcrypto_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const skippedResourcesTestMasterKey = "01234567890123456789012345678901"

func encryptedReportWithSkippedResources(t *testing.T) []byte {
	t.Helper()

	workload, err := workloadinterface.NewWorkload([]byte(`{
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"metadata": {"name": "tf-runner", "namespace": "infra-prod"},
		"spec": {"template": {"spec": {"containers": [{"name": "runner", "image": "runner:v1"}]}}}
	}`))
	require.NoError(t, err)
	id := workload.GetID()

	result := resourcesresults.Result{
		ResourceID:          id,
		PrioritizedResource: &prioritization.PrioritizedResource{ResourceID: id},
	}
	skipped := []cautils.SkippedManifest{
		{
			Path:      "/repo/infra/prod/network.tf",
			Reason:    `unsupported block inside /repo/infra/prod/network.tf`,
			Resources: []string{"module.vpc.aws_security_group.internal_ingress", "aws_s3_bucket.payroll_archive"},
		},
		{
			Path:   "/repo/infra/prod/broken.yaml",
			Reason: "unexpected EOF",
		},
	}

	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{id: workload},
		ResourcesResult:      map[string]resourcesresults.Result{id: result},
		ResourcesPrioritized: map[string]prioritization.PrioritizedResource{id: *result.PrioritizedResource},
		ResourceSource:       map[string]reporthandling.Source{},
		Metadata:             &reporthandlingv2.Metadata{},
		Report:               &reporthandlingv2.PostureReport{},
		SkippedManifests:     append([]cautils.SkippedManifest(nil), skipped...),
		ScanCoverage: cautils.ScanCoverage{
			Degraded:         true,
			SkippedManifests: skipped,
		},
	}

	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(skippedResourcesTestMasterKey)))
	encrypted, err := handler.ToJson()
	require.NoError(t, err)
	return encrypted
}

func TestEncryptedReportRoundTrip_SkippedManifestResources(t *testing.T) {
	encrypted := encryptedReportWithSkippedResources(t)
	encryptedText := string(encrypted)
	assert.NotContains(t, encryptedText, "module.vpc.aws_security_group.internal_ingress")
	assert.NotContains(t, encryptedText, "aws_s3_bucket.payroll_archive")

	decrypted, err := reportcrypto.DecryptReport(encrypted, []byte(skippedResourcesTestMasterKey))
	require.NoError(t, err)

	var report map[string]any
	require.NoError(t, json.Unmarshal(decrypted, &report))
	coverage, ok := report["scanCoverage"].(map[string]any)
	require.True(t, ok, "scanCoverage must be present in decrypted report")

	skippedRaw, ok := coverage["skippedManifests"].([]any)
	require.True(t, ok, "skippedManifests must be present in scanCoverage")
	require.Len(t, skippedRaw, 2)

	first := skippedRaw[0].(map[string]any)
	assert.Equal(t, "/repo/infra/prod/network.tf", first["path"])
	assert.Equal(t, []any{
		"module.vpc.aws_security_group.internal_ingress",
		"aws_s3_bucket.payroll_archive",
	}, first["resources"])

	second := skippedRaw[1].(map[string]any)
	assert.Equal(t, "/repo/infra/prod/broken.yaml", second["path"])
	_, hasResources := second["resources"]
	assert.False(t, hasResources)

	t.Run("tampered ciphertext in resources fails with element context", func(t *testing.T) {
		var envelope map[string]any
		require.NoError(t, json.Unmarshal(encrypted, &envelope))
		cov := envelope["scanCoverage"].(map[string]any)
		entries := cov["skippedManifests"].([]any)
		entry := entries[0].(map[string]any)
		res := entry["resources"].([]any)
		ct := res[0].(string)
		// Flip the last character of the ciphertext envelope while keeping its prefix intact.
		if strings.HasSuffix(ct, "A") {
			res[0] = ct[:len(ct)-1] + "B"
		} else {
			res[0] = ct[:len(ct)-1] + "A"
		}
		tampered, err := json.Marshal(envelope)
		require.NoError(t, err)

		_, err = reportcrypto.DecryptReport(tampered, []byte(skippedResourcesTestMasterKey))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "scanCoverage.skippedManifests[0].resources[0]")
	})
}
