package reportcrypto_test

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --encrypt hides the scan contract's file paths and CLI-override namespaces,
// and decrypt restores them.
func TestEncryptedScanContractPathsAndOverridesRoundTrip(t *testing.T) {
	const (
		masterKey     = "01234567890123456789012345678901"
		namespace     = "payments-prod"
		contractPath  = "ci/scan-contract.yaml"
		controlsInput = "config/payments-prod/controls-inputs.json"
	)

	include := []string{namespace}
	session := cautils.NewOPASessionObjMock()
	session.Metadata.ScanMetadata = reporthandlingv2.ScanMetadata{
		ControlsInputs:    controlsInput,
		IncludeNamespaces: []string{namespace},
		ScanContract: &reporthandlingv2.ScanContractMetadata{
			Name:   "repo-scan",
			Source: contractPath,
			RunnerInputs: []reporthandlingv2.ScanContractRunnerInput{
				{Role: "controlsConfig", Source: controlsInput, Digest: "sha256:aa"},
				{Role: "exceptions", Source: "external", Digest: "sha256:bb"},
			},
			OrdinaryCLIOverrides: &reporthandlingv2.ScanContractCLIOverrides{
				Scope: &reporthandlingv2.ScanContractScopeOverrides{IncludeNamespaces: &include},
			},
		},
	}
	session.Report.Metadata = *session.Metadata

	handler := &resultshandling.ResultsHandler{ScanData: session}
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, []byte(masterKey)))

	encryptedJSON, err := handler.ToJson()
	require.NoError(t, err)
	for _, secret := range []string{namespace, contractPath, controlsInput} {
		assert.NotContains(t, string(encryptedJSON), secret)
	}

	decryptedJSON, err := reportcrypto.DecryptReport(encryptedJSON, []byte(masterKey))
	require.NoError(t, err)

	var report struct {
		Metadata struct {
			ScanMetadata reporthandlingv2.ScanMetadata `json:"scanMetadata"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(decryptedJSON, &report))
	contract := report.Metadata.ScanMetadata.ScanContract
	require.NotNil(t, contract)
	assert.Equal(t, contractPath, contract.Source)
	assert.Equal(t, controlsInput, contract.RunnerInputs[0].Source)
	assert.Equal(t, "external", contract.RunnerInputs[1].Source)
	require.NotNil(t, contract.OrdinaryCLIOverrides)
	require.NotNil(t, contract.OrdinaryCLIOverrides.Scope.IncludeNamespaces)
	assert.Equal(t, []string{namespace}, *contract.OrdinaryCLIOverrides.Scope.IncludeNamespaces)
}
