package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/require"
)

// kubescape scan . --scan-contract <contract with a scope> --include-namespaces payments-prod --hide
// records the CLI namespace as an ordinary CLI override; the hidden report
// must not name it.
func TestHideScanContractOverrideNamespace(t *testing.T) {
	scanInfo, policies, err := executeCapturedScan(t, `
      policy:
        frameworks: [nsa]
      scope:
        includeNamespaces: [contract-ns]`,
		".",
		"--include-namespaces", "payments-prod",
		"--hide")
	require.ErrorIs(t, err, errContractScanReached)
	require.NotNil(t, scanInfo)
	require.True(t, scanInfo.Hide)

	session := cautils.NewOPASessionObj(context.Background(), nil, nil, scanInfo, policies)
	session.Report = &reporthandlingv2.PostureReport{Metadata: *session.Metadata}
	handler := &resultshandling.ResultsHandler{ScanData: session}
	require.NoError(t, anonymizer.Apply(handler))

	raw, err := json.Marshal(session.Report.Metadata.ScanMetadata)
	require.NoError(t, err)
	t.Logf("hidden scanMetadata: %s", raw)
	require.False(t, strings.Contains(string(raw), "payments-prod"), "--hide report metadata still names namespace %q", "payments-prod")
}
