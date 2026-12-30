package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	storagefake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// deploymentScanSummary is the summary the operator stores for a Deployment
// in its namespace, with one control in the given status.
func deploymentScanSummary(ns, name, controlID, status string) *storagev1beta1.WorkloadConfigurationScanSummary {
	return &storagev1beta1.WorkloadConfigurationScanSummary{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      "deployment-" + name,
			Labels: map[string]string{
				helpersv1.RelatedKindMetadataKey:      "Deployment",
				helpersv1.RelatedNameMetadataKey:      name,
				helpersv1.RelatedNamespaceMetadataKey: ns,
			},
			Annotations: map[string]string{helpersv1.WlidMetadataKey: "wlid://cluster-c/namespace-" + ns + "/deployment-" + name},
		},
		Spec: storagev1beta1.WorkloadConfigurationScanSummarySpec{Controls: map[string]storagev1beta1.ScannedControlSummary{
			controlID: {
				ControlID: controlID,
				Severity:  storagev1beta1.ControlSeverity{Severity: "Medium"},
				Status:    storagev1beta1.ScannedControlStatus{Status: status},
			},
		}},
	}
}

type failingResourcesAnswer struct {
	Namespace string `json:"namespace"`
	Counts    struct {
		Scanned  int            `json:"scanned"`
		ByStatus map[string]int `json:"by_status"`
	} `json:"counts"`
	Total     int `json:"total"`
	Resources []struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"resources"`
	Note string `json:"note"`
}

// The CLI serves storage's failing_resources_by_control. Without a
// namespace it reads every namespace, as the CLI's other list tools do, and
// its description says so and points at list_controls.
func TestFailingResourcesByControlReadsEveryNamespaceByDefault(t *testing.T) {
	ks := &KubescapeMcpserver{ksClient: storagefake.NewClientset(
		deploymentScanSummary("shop", "web", "C-0016", "failed"),
		deploymentScanSummary("team", "api", "C-0016", "failed"),
		deploymentScanSummary("team", "worker", "C-0016", "passed"),
	).SpdxV1beta1()}
	call := func(args map[string]any) failingResourcesAnswer {
		t.Helper()
		result, err := ks.CallTool(context.Background(), "failing_resources_by_control", args)
		require.NoError(t, err)
		require.False(t, result.IsError, toolResultText(t, result))
		var out failingResourcesAnswer
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &out))
		return out
	}

	out := call(map[string]any{"control_id": "c-0016"})
	assert.Equal(t, 3, out.Counts.Scanned)
	assert.Equal(t, map[string]int{"failed": 2, "passed": 1}, out.Counts.ByStatus)
	require.Equal(t, 2, out.Total)
	assert.Equal(t, "shop", out.Resources[0].Namespace)
	assert.Equal(t, "team", out.Resources[1].Namespace)

	out = call(map[string]any{"control_id": "C-0016", "namespace": "team"})
	assert.Equal(t, 2, out.Counts.Scanned)
	require.Equal(t, 1, out.Total)
	assert.Equal(t, "api", out.Resources[0].Name)

	out = call(map[string]any{"control_id": "C-9999"})
	assert.Zero(t, out.Total)
	assert.Contains(t, out.Note, "in any namespace")

	tool := findTool(t, newRegisteredStorageToolTestServer().storageTools(), "failing_resources_by_control")
	description := tool.Tool.InputSchema.Properties["namespace"].(map[string]any)["description"].(string)
	assert.True(t, strings.HasPrefix(description, "Namespace to read (optional, default all namespaces)"), description)
	assert.True(t, strings.HasSuffix(tool.Tool.Description, listControlsHint), tool.Tool.Description)
}
