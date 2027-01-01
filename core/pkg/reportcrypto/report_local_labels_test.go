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
	return localSession(t, map[string]any{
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
	}, labelsToCopy...)
}

// localSession is a scan of one resource loaded from a file, with the given
// --labels-to-copy.
func localSession(t *testing.T, object map[string]any, labelsToCopy ...string) (*resultshandling.ResultsHandler, string) {
	t.Helper()
	local := localworkload.NewLocalWorkload(object)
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

// The selector of a ReplicationController is a plain label map. --hide and
// --encrypt must protect the copied label there too, and decryption must
// restore it.
func TestReportsProtectCopiedLabelsOfReplicationControllerSelectors(t *testing.T) {
	const masterKey = "01234567890123456789012345678901"
	replicationController := func() map[string]any {
		return map[string]any{
			"apiVersion": "v1",
			"kind":       "ReplicationController",
			"sourcePath": "/workspace/manifests/shop.yaml",
			"metadata":   map[string]any{"name": "shop", "namespace": "default", "labels": map[string]any{"team": "payments"}},
			"spec": map[string]any{
				"selector": map[string]any{"team": "payments"},
				"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"team": "payments"}},
				},
			},
		}
	}
	specOf := func(t *testing.T, reportJSON []byte) map[string]any {
		t.Helper()
		var report map[string]any
		require.NoError(t, json.Unmarshal(reportJSON, &report))
		object := report["resources"].([]any)[0].(map[string]any)["object"].(map[string]any)
		return object["spec"].(map[string]any)
	}

	t.Run("hide", func(t *testing.T) {
		handler, _ := localSession(t, replicationController(), "team")
		require.NoError(t, anonymizer.Apply(handler))
		hiddenJSON, err := handler.ToJson()
		require.NoError(t, err)
		assert.NotContains(t, string(hiddenJSON), "payments")
		spec := specOf(t, hiddenJSON)
		selectorTeam := spec["selector"].(map[string]any)["team"]
		templateTeam := spec["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)["team"]
		t.Logf("hidden selector team=%v, template team=%v", selectorTeam, templateTeam)
		assert.Equal(t, templateTeam, selectorTeam, "the hidden selector still matches the hidden template")
	})

	t.Run("encrypt", func(t *testing.T) {
		handler, _ := localSession(t, replicationController(), "team")
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(masterKey)))
		encryptedJSON, err := handler.ToJson()
		require.NoError(t, err)
		assert.NotContains(t, string(encryptedJSON), "payments")

		decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(masterKey))
		require.NoError(t, err)
		spec := specOf(t, decryptedJSON)
		assert.Equal(t, "payments", spec["selector"].(map[string]any)["team"], "decryption restores the selector")
		assert.Equal(t, "payments", spec["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)["team"])
	})
}

// labelledObjects are resources held as a scan of files holds them, whose
// copied team label is repeated in pod templates, label selectors, node
// selectors and the allowed topologies of a StorageClass, next to the tier
// label, which is not copied.
func labelledObjects() map[string]map[string]any {
	selector := func() map[string]any {
		return map[string]any{
			"matchLabels":      map[string]any{"team": "payments", "tier": "web"},
			"matchExpressions": []any{map[string]any{"key": "team", "operator": "In", "values": []any{"payments"}}},
		}
	}
	labels := func() map[string]any { return map[string]any{"team": "payments", "tier": "web"} }
	metadata := func() map[string]any {
		return map[string]any{"name": "shop", "namespace": "default", "labels": labels()}
	}
	podSpec := func() map[string]any {
		return map[string]any{
			"containers":   []any{map[string]any{"name": "app", "image": "nginx:1.27"}},
			"nodeSelector": labels(),
			"affinity": map[string]any{"podAntiAffinity": map[string]any{
				"requiredDuringSchedulingIgnoredDuringExecution": []any{
					map[string]any{"labelSelector": selector(), "topologyKey": "kubernetes.io/hostname"},
				},
				"preferredDuringSchedulingIgnoredDuringExecution": []any{
					map[string]any{"weight": 100, "podAffinityTerm": map[string]any{
						"labelSelector": selector(), "topologyKey": "topology.kubernetes.io/zone",
					}},
				},
			}},
			"topologySpreadConstraints": []any{
				map[string]any{"maxSkew": 1, "topologyKey": "topology.kubernetes.io/zone", "whenUnsatisfiable": "DoNotSchedule", "labelSelector": selector()},
			},
		}
	}
	template := func() map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": labels()}, "spec": podSpec()}
	}
	const sourcePath = "/workspace/manifests/shop.yaml"
	return map[string]map[string]any{
		"Deployment": {
			"apiVersion": "apps/v1", "kind": "Deployment", "sourcePath": sourcePath, "metadata": metadata(),
			"spec": map[string]any{"selector": selector(), "template": template()},
		},
		"CronJob": {
			"apiVersion": "batch/v1", "kind": "CronJob", "sourcePath": sourcePath, "metadata": metadata(),
			"spec": map[string]any{"schedule": "0 * * * *", "jobTemplate": map[string]any{
				"metadata": map[string]any{"labels": labels()},
				"spec":     map[string]any{"selector": selector(), "template": template()},
			}},
		},
		"PodTemplate": {
			"apiVersion": "v1", "kind": "PodTemplate", "sourcePath": sourcePath, "metadata": metadata(),
			"template": template(),
		},
		"ReplicationController": {
			"apiVersion": "v1", "kind": "ReplicationController", "sourcePath": sourcePath, "metadata": metadata(),
			"spec": map[string]any{"selector": labels(), "template": template()},
		},
		"Service": {
			"apiVersion": "v1", "kind": "Service", "sourcePath": sourcePath, "metadata": metadata(),
			"spec": map[string]any{"selector": labels(), "ports": []any{map[string]any{"port": 80}}},
		},
		"NetworkPolicy": {
			"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "sourcePath": sourcePath, "metadata": metadata(),
			"spec": map[string]any{
				"podSelector": selector(),
				"ingress":     []any{map[string]any{"from": []any{map[string]any{"podSelector": selector()}}}},
			},
		},
		"StorageClass": {
			"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "sourcePath": sourcePath,
			"metadata":    map[string]any{"name": "disk", "labels": labels()},
			"provisioner": "example.com/disk",
			"allowedTopologies": []any{map[string]any{"matchLabelExpressions": []any{
				map[string]any{"key": "team", "values": []any{"payments"}},
				map[string]any{"key": "tier", "values": []any{"web"}},
			}}},
		},
	}
}

// --hide and --encrypt must leave no copied label value in plain text anywhere
// in the resource object, and decryption must restore the object exactly.
func TestReportsProtectCopiedLabelsInPodTemplatesAndSelectors(t *testing.T) {
	const masterKey = "01234567890123456789012345678901"
	for kind := range labelledObjects() {
		t.Run(kind+" hide", func(t *testing.T) {
			handler, _ := localSession(t, labelledObjects()[kind], "team")
			require.NoError(t, anonymizer.Apply(handler))
			hiddenJSON, err := handler.ToJson()
			require.NoError(t, err)
			assert.NotContains(t, string(hiddenJSON), "payments")
			assert.Contains(t, string(hiddenJSON), `"tier":"web"`, "labels that are not copied are left alone")
		})

		t.Run(kind+" encrypt", func(t *testing.T) {
			handler, originalID := localSession(t, labelledObjects()[kind], "team", "team")
			dek, err := reportcrypto.GenerateDEK()
			require.NoError(t, err)
			require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(masterKey)))
			encryptedJSON, err := handler.ToJson()
			require.NoError(t, err)
			assert.NotContains(t, string(encryptedJSON), "payments")

			decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(masterKey))
			require.NoError(t, err)
			var report map[string]any
			require.NoError(t, json.Unmarshal(decryptedJSON, &report))
			resource := report["resources"].([]any)[0].(map[string]any)
			assert.Equal(t, originalID, resource["resourceID"])
			want, err := json.Marshal(labelledObjects()[kind])
			require.NoError(t, err)
			got, err := json.Marshal(resource["object"])
			require.NoError(t, err)
			assert.JSONEq(t, string(want), string(got), "decryption restores the resource object")
		})
	}
}
