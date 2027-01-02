package reportcrypto_test

import (
	"encoding/json"
	"fmt"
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

// templateWorkloads returns one object of every built-in kind with a template,
// and a custom resource. Every name that must be protected starts with
// "confidential".
func templateWorkloads() []map[string]any {
	template := func() map[string]any {
		return map[string]any{
			"metadata": map[string]any{
				"name":         "confidential-pod",
				"generateName": "confidential-pod-",
				"namespace":    "confidential-ns",
				"labels":       map[string]any{"app": "web"},
			},
			"spec": map[string]any{"containers": []any{map[string]any{
				"name":         "web",
				"volumeMounts": []any{map[string]any{"name": "data", "mountPath": "/data"}},
			}}},
		}
	}
	object := func(apiVersion, kind string) map[string]any {
		return map[string]any{
			"apiVersion": apiVersion,
			"kind":       kind,
			"metadata":   map[string]any{"name": "confidential-pod", "namespace": "confidential-ns"},
		}
	}
	var objects []map[string]any
	for _, kind := range [][2]string{
		{"apps/v1", "Deployment"}, {"apps/v1", "StatefulSet"}, {"apps/v1", "DaemonSet"}, {"apps/v1", "ReplicaSet"},
		{"v1", "ReplicationController"}, {"batch/v1", "Job"}, {"argoproj.io/v1alpha1", "Rollout"},
	} {
		workload := object(kind[0], kind[1])
		spec := map[string]any{"template": template()}
		if kind[1] == "StatefulSet" {
			spec["volumeClaimTemplates"] = []any{map[string]any{"metadata": map[string]any{"name": "data"}}}
		}
		if kind[1] == "Rollout" {
			spec["volumeClaimTemplate"] = map[string]any{"metadata": map[string]any{"name": "data"}}
		}
		workload["spec"] = spec
		objects = append(objects, workload)
	}

	cronJob := object("batch/v1", "CronJob")
	cronJob["spec"] = map[string]any{"jobTemplate": map[string]any{
		"metadata": map[string]any{"name": "confidential-job", "generateName": "confidential-job-"},
		"spec":     map[string]any{"template": template()},
	}}
	podTemplate := object("v1", "PodTemplate")
	podTemplate["template"] = template()
	plain := object("apps/v1", "Deployment")
	plain["metadata"] = map[string]any{"name": "confidential-plain", "namespace": "confidential-ns"}
	plain["spec"] = map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}}}
	return append(objects, cronJob, podTemplate, plain)
}

// templateSession returns a session with the workloads, each failing a control,
// and the workloads by kind and position.
func templateSession(objects []map[string]any) *resultshandling.ResultsHandler {
	catalog := make(map[string]workloadinterface.IMetadata)
	results := make(map[string]resourcesresults.Result)
	for i, object := range objects {
		object["sourcePath"] = fmt.Sprintf("/repo/workloads.yaml:%d", i)
		workload := localworkload.NewLocalWorkload(object)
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
	return &resultshandling.ResultsHandler{ScanData: session}
}

func reportObjects(t *testing.T, report []byte) []map[string]any {
	t.Helper()
	var parsed struct {
		Resources []struct {
			Object map[string]any `json:"object"`
		} `json:"resources"`
	}
	require.NoError(t, json.Unmarshal(report, &parsed))
	objects := make([]map[string]any, 0, len(parsed.Resources))
	for _, resource := range parsed.Resources {
		objects = append(objects, resource.Object)
	}
	return objects
}

// Under --hide a template name is replaced by the pseudonym the same name has in
// the metadata of the resource. Volume names stay.
func TestHiddenReportHasNoTemplateNames(t *testing.T) {
	handler := templateSession(templateWorkloads())
	err := anonymizer.Apply(handler)
	require.NoError(t, err)
	report, err := handler.ToJson()
	require.NoError(t, err)
	assert.NotContains(t, string(report), "confidential-")

	kinds := map[string]bool{}
	for _, object := range reportObjects(t, report) {
		kind, _ := object["kind"].(string)
		kinds[kind] = true
		spec, _ := object["spec"].(map[string]any)
		if kind == "StatefulSet" {
			claims, _ := json.Marshal(spec["volumeClaimTemplates"])
			assert.JSONEq(t, `[{"metadata":{"name":"data"}}]`, string(claims))
		}
		if kind == "Rollout" {
			claim, _ := json.Marshal(spec["volumeClaimTemplate"])
			assert.JSONEq(t, `{"metadata":{"name":"data"}}`, string(claim))
		}
		parent := spec
		switch kind {
		case "CronJob":
			parent = spec["jobTemplate"].(map[string]any)["spec"].(map[string]any)
		case "PodTemplate":
			parent = object
		}
		metadata := parent["template"].(map[string]any)["metadata"].(map[string]any)
		assert.Equal(t, map[string]any{"app": "web"}, metadata["labels"], kind)
		if _, named := metadata["name"]; !named {
			assert.Len(t, metadata, 1, "no name must be added to a template without one")
			continue
		}
		own := object["metadata"].(map[string]any)
		assert.Equal(t, own["name"], metadata["name"], kind)
		assert.Equal(t, own["namespace"], metadata["namespace"], kind)
		assert.NotEmpty(t, metadata["generateName"], kind)
	}
	assert.Len(t, kinds, 9, "every kind must be in the report")
}

// An encrypted report hides the template names, and decrypting it restores every
// object exactly.
func TestEncryptedReportRoundTripRestoresTemplateNames(t *testing.T) {
	handler := templateSession(templateWorkloads())
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
	encrypted, err := handler.ToJson()
	require.NoError(t, err)
	assert.NotContains(t, string(encrypted), "confidential-")

	decrypted, err := reportcrypto.DecryptReport(encrypted, []byte(exceptionTestMasterKey))
	require.NoError(t, err)
	want := templateWorkloads()
	for i := range want {
		want[i]["sourcePath"] = fmt.Sprintf("/repo/workloads.yaml:%d", i)
	}
	assert.ElementsMatch(t, want, reportObjects(t, decrypted))
}

// Reports encrypted before template names were covered have them in plaintext,
// next to an encrypted name of the resource. They still decrypt.
func TestDecryptReportWithPlaintextTemplateNames(t *testing.T) {
	handler := templateSession(templateWorkloads())
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
	encrypted, err := handler.ToJson()
	require.NoError(t, err)

	// Put the plaintext back, as an older version left it.
	var report map[string]any
	require.NoError(t, json.Unmarshal(encrypted, &report))
	older := 0
	for _, raw := range report["resources"].([]any) {
		object := raw.(map[string]any)["object"].(map[string]any)
		spec, _ := object["spec"].(map[string]any)
		template, _ := spec["template"].(map[string]any)
		metadata, _ := template["metadata"].(map[string]any)
		if _, named := metadata["name"]; named {
			metadata["name"], metadata["generateName"], metadata["namespace"] = "confidential-pod", "confidential-pod-", "confidential-ns"
			older++
		}
	}
	require.Equal(t, 7, older)
	encrypted, err = json.Marshal(report)
	require.NoError(t, err)

	decrypted, err := reportcrypto.DecryptReport(encrypted, []byte(exceptionTestMasterKey))
	require.NoError(t, err)
	want := templateWorkloads()
	for i := range want {
		want[i]["sourcePath"] = fmt.Sprintf("/repo/workloads.yaml:%d", i)
	}
	assert.ElementsMatch(t, want, reportObjects(t, decrypted))
}

// Data in a custom resource can have the fields of a template without being one.
// Its values are the user's own, so they stay as they are in every report, also
// when one looks like the start of an encrypted value.
func TestTemplateDataOfCustomResourceIsNotEncrypted(t *testing.T) {
	const value = "ENC[customer-value"
	widget := func() map[string]any {
		return map[string]any{
			"apiVersion": "example.com/v1",
			"kind":       "Widget",
			"metadata":   map[string]any{"name": "confidential-widget", "namespace": "confidential-ns"},
			"spec": map[string]any{
				"template": map[string]any{"metadata": map[string]any{"name": value}},
				"config": map[string]any{
					"template": map[string]any{"metadata": map[string]any{"name": value, "generateName": value, "namespace": value}},
				},
			},
		}
	}
	want := widget()
	want["sourcePath"] = "/repo/workloads.yaml:0"

	t.Run("hide", func(t *testing.T) {
		handler := templateSession([]map[string]any{widget()})
		require.NoError(t, anonymizer.Apply(handler))
		report, err := handler.ToJson()
		require.NoError(t, err)
		objects := reportObjects(t, report)
		require.Len(t, objects, 1)
		assert.Equal(t, want["spec"], objects[0]["spec"])
	})

	t.Run("encrypt", func(t *testing.T) {
		handler := templateSession([]map[string]any{widget()})
		dek, err := reportcrypto.GenerateDEK()
		require.NoError(t, err)
		require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
		encrypted, err := handler.ToJson()
		require.NoError(t, err)
		objects := reportObjects(t, encrypted)
		require.Len(t, objects, 1)
		assert.Equal(t, want["spec"], objects[0]["spec"])

		// A report of an older version has the values like this too.
		var report map[string]any
		require.NoError(t, json.Unmarshal(encrypted, &report))
		report["resources"].([]any)[0].(map[string]any)["object"].(map[string]any)["spec"] = widget()["spec"]
		older, err := json.Marshal(report)
		require.NoError(t, err)
		decrypted, err := reportcrypto.DecryptReport(older, []byte(exceptionTestMasterKey))
		require.NoError(t, err)
		assert.Equal(t, []map[string]any{want}, reportObjects(t, decrypted))
	})
}

// A damaged name in a real template is reported, not kept as if it was plaintext.
func TestDecryptReportWithDamagedTemplateName(t *testing.T) {
	for _, workload := range templateWorkloads() {
		metadata := workload["metadata"].(map[string]any)
		if metadata["name"] == "confidential-plain" || workload["kind"] != "Deployment" && workload["kind"] != "Rollout" {
			continue
		}
		t.Run(workload["kind"].(string), func(t *testing.T) {
			handler := templateSession([]map[string]any{workload})
			dek, err := reportcrypto.GenerateDEK()
			require.NoError(t, err)
			require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(exceptionTestMasterKey)))
			encrypted, err := handler.ToJson()
			require.NoError(t, err)
			var report map[string]any
			require.NoError(t, json.Unmarshal(encrypted, &report))
			spec := report["resources"].([]any)[0].(map[string]any)["object"].(map[string]any)["spec"].(map[string]any)
			metadata := spec["template"].(map[string]any)["metadata"].(map[string]any)
			metadata["name"] = "ENC[AES256_GCM,damaged]"
			damaged, err := json.Marshal(report)
			require.NoError(t, err)
			_, err = reportcrypto.DecryptReport(damaged, []byte(exceptionTestMasterKey))
			assert.ErrorContains(t, err, "failed to decrypt template metadata")
		})
	}
}
