package printer

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureMetadataUsesResultResourceID(t *testing.T) {
	session := configurationOutputFixture(t, 1)
	result := session.ResourcesResult["resource-000000"]
	delete(session.ResourcesResult, "resource-000000")
	session.ResourcesResult["different-map-key"] = result
	session.OmitRawResources = true
	session.AzureManifestIDs = map[string]string{result.ResourceID: "stable"}
	session.AzureRefManifestIDs = map[string]string{result.ResourceID: "ref"}
	session.LegacyAzureResourceIDs = map[string]string{result.ResourceID: "legacy"}
	var output bytes.Buffer
	require.NoError(t, writeConfigurationJSON(&output, session, nil))
	var body struct {
		Results []struct {
			ResourceID string `json:"resourceID"`
		} `json:"results"`
		Azure  map[string]string `json:"azureManifestIDs"`
		Ref    map[string]string `json:"azureRefManifestIDs"`
		Legacy map[string]string `json:"legacyAzureResourceIDs"`
	}
	require.NoError(t, json.Unmarshal(output.Bytes(), &body))
	require.Len(t, body.Results, 1)
	require.Equal(t, result.ResourceID, body.Results[0].ResourceID)
	require.Equal(t, map[string]string{result.ResourceID: "stable"}, body.Azure)
	require.Equal(t, map[string]string{result.ResourceID: "ref"}, body.Ref)
	require.Equal(t, map[string]string{result.ResourceID: "legacy"}, body.Legacy)
}
