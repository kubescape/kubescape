package printer_test

import (
	"os"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const confidentialJob = `apiVersion: batch/v1
kind: Job
metadata:
  generateName: confidential-project-
  namespace: dev
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: c
          image: busybox
          securityContext:
            privileged: true
`

// A file-scanned Job with only generateName fails a High control. With --hide
// or --encrypt, no part of the GitHub Actions output may carry the prefix.
func TestGitHubActionsPrinter_ProtectedScanHidesGenerateName(t *testing.T) {
	tests := []struct {
		name    string
		protect func(t *testing.T, handler *resultshandling.ResultsHandler)
	}{
		{
			name: "--hide",
			protect: func(t *testing.T, handler *resultshandling.ResultsHandler) {
				require.NoError(t, anonymizer.Apply(handler))
			},
		},
		{
			name: "--encrypt",
			protect: func(t *testing.T, handler *resultshandling.ResultsHandler) {
				dek, err := reportcrypto.GenerateDEK()
				require.NoError(t, err)
				masterKey, err := reportcrypto.GenerateDEK()
				require.NoError(t, err)
				require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, masterKey))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origWD, err := os.Getwd()
			require.NoError(t, err)
			defer func() { _ = os.Chdir(origWD) }()
			require.NoError(t, os.Chdir(t.TempDir()))

			session := printerv2.LoadedFileScanSessionForTest(t, map[string]string{"job.yaml": confidentialJob})
			handler := &resultshandling.ResultsHandler{ScanData: session}
			tt.protect(t, handler)

			output := printerv2.GitHubActionsOutputForTest(t, handler.ScanData)
			require.Contains(t, output, "::error ", "the Job must still be annotated")
			assert.NotContains(t, output, "confidential-project")
		})
	}
}

// Without --hide or --encrypt the annotation still gives the generateName.
func TestGitHubActionsPrinter_UnprotectedScanShowsGenerateName(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := printerv2.LoadedFileScanSessionForTest(t, map[string]string{"job.yaml": confidentialJob})
	output := printerv2.GitHubActionsOutputForTest(t, session)
	assert.Contains(t, output, "batch/v1/Job/dev (generateName confidential-project-)")
}
