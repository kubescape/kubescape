package reportcrypto_test

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// localLabelsSession is a scan of one Deployment loaded from a file, which
// holds the resource as a LocalWorkload, with the given --labels-to-copy.
func localLabelsSession(t *testing.T, labelsToCopy ...string) (*resultshandling.ResultsHandler, string) {
	t.Helper()
	local := localworkload.NewLocalWorkload(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"sourcePath": "/workspace/manifests/shop.yaml",
		"metadata": map[string]any{
			"name":      "shop",
			"namespace": "default",
			"labels":    map[string]any{"team": "payments", "tier": "web"},
		},
		"spec": map[string]any{
			"selector": map[string]any{
				"matchLabels": map[string]any{"team": "payments"},
				"matchExpressions": []any{
					map[string]any{"key": "team", "operator": "In", "values": []any{"payments"}},
					map[string]any{"key": "team", "operator": "NotIn", "values": []any{"payments-legacy"}},
				},
			},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"team": "payments"}},
			},
		},
	})
	require.NotNil(t, local)
	id := local.GetID()
	result := resourcesresults.Result{
		ResourceID:          id,
		PrioritizedResource: &prioritization.PrioritizedResource{ResourceID: id},
	}
	session := &cautils.OPASessionObj{
		AllResources:         map[string]workloadinterface.IMetadata{id: local},
		ResourcesResult:      map[string]resourcesresults.Result{id: result},
		ResourcesPrioritized: map[string]prioritization.PrioritizedResource{id: *result.PrioritizedResource},
		ResourceSource:       map[string]reporthandling.Source{id: {Path: "/workspace/manifests/shop.yaml", RelativePath: "manifests/shop.yaml"}},
		Metadata:             &reporthandlingv2.Metadata{},
		Report:               &reporthandlingv2.PostureReport{},
		LabelsToCopy:         labelsToCopy,
	}
	return &resultshandling.ResultsHandler{ScanData: session}, id
}

func copiedLabels(t *testing.T, reportJSON []byte) map[string]any {
	t.Helper()
	var report map[string]any
	require.NoError(t, json.Unmarshal(reportJSON, &report))
	labelsByResource, ok := report["resourceLabels"].(map[string]any)
	require.True(t, ok, "the report has resourceLabels")
	return labelsByResource
}

// --hide must not leave a copied label value of a resource scanned from a file
// in plain text, neither in resourceLabels nor in the resource object, its
// selector and its pod template.
func TestHiddenReportProtectsCopiedLabelsOfLocalWorkloads(t *testing.T) {
	handler, _ := localLabelsSession(t, "team")
	require.NoError(t, anonymizer.Apply(handler))

	hiddenJSON, err := handler.ToJson()
	require.NoError(t, err)
	assert.NotContains(t, string(hiddenJSON), "payments")

	labelsByResource := copiedLabels(t, hiddenJSON)
	require.Len(t, labelsByResource, 1)
	for id, labels := range labelsByResource {
		team := labels.(map[string]any)["team"].(string)
		t.Logf("hidden resourceLabels[%s] = %v", id, labels)
		assert.Contains(t, team, "lbl-")
	}
}

// --encrypt must encrypt a copied label value of a resource scanned from a
// file, and decryption must restore it under the original resource ID.
func TestEncryptedReportRoundTripsCopiedLabelsOfLocalWorkloads(t *testing.T) {
	for name, labelsToCopy := range map[string][]string{"once": {"team"}, "given twice": {"team", "team"}} {
		t.Run(name, func(t *testing.T) { testEncryptedReportRoundTrip(t, labelsToCopy) })
	}
}

func testEncryptedReportRoundTrip(t *testing.T, labelsToCopy []string) {
	const masterKey = "01234567890123456789012345678901"
	handler, originalID := localLabelsSession(t, labelsToCopy...)
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(masterKey)))

	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)
	assert.NotContains(t, string(encryptedJSON), "payments")
	for id, labels := range copiedLabels(t, encryptedJSON) {
		t.Logf("encrypted resourceLabels[%s] team = %.40s...", id, labels.(map[string]any)["team"])
		assert.Contains(t, labels.(map[string]any)["team"], "ENC[AES256_GCM,")
	}

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(masterKey))
	require.NoError(t, err)
	labelsByResource := copiedLabels(t, decryptedJSON)
	require.Contains(t, labelsByResource, originalID)
	t.Logf("decrypted resourceLabels[%s] = %v", originalID, labelsByResource[originalID])
	assert.Equal(t, map[string]any{"team": "payments"}, labelsByResource[originalID])

	var report map[string]any
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))
	object := report["resources"].([]any)[0].(map[string]any)["object"].(map[string]any)
	assert.Equal(t, "payments", object["metadata"].(map[string]any)["labels"].(map[string]any)["team"], "decryption restores the label in the resource object")
	templateLabels := object["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)
	assert.Equal(t, "payments", templateLabels["team"], "decryption restores the label in the pod template")
	selector := object["spec"].(map[string]any)["selector"].(map[string]any)
	assert.Equal(t, "payments", selector["matchLabels"].(map[string]any)["team"], "decryption restores the label in matchLabels")
	expressions := selector["matchExpressions"].([]any)
	assert.Equal(t, []any{"payments"}, expressions[0].(map[string]any)["values"], "decryption restores the In values")
	assert.Equal(t, []any{"payments-legacy"}, expressions[1].(map[string]any)["values"], "decryption restores the NotIn values")
}
