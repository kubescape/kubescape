package predict

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const prodCompliantPod = `apiVersion: v1
kind: Pod
metadata:
  name: prod-pod
  namespace: prod
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: c1
    image: nginx
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
`

const prodConfigMapOnly = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: prod
data:
  key: value
`

func writeManifest(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	return path
}

func TestRunPSSLocalNamespaceFilter(t *testing.T) {
	ctx := context.Background()

	t.Run("namespace matching no workloads returns an error", func(t *testing.T) {
		manifest := writeManifest(t, prodCompliantPod)
		output := filepath.Join(t.TempDir(), "report.json")
		err := runPSS(ctx, &pssFlags{
			namespace: "prdo",
			level:     "Restricted",
			format:    "json",
			output:    output,
		}, []string{manifest})
		require.EqualError(t, err, `no workloads found in namespace "prdo" in the provided manifests`)
		require.NoFileExists(t, output, "no report should be written for a namespace typo")
	})

	t.Run("matching namespace runs PSS validation", func(t *testing.T) {
		manifest := writeManifest(t, prodCompliantPod)
		output := filepath.Join(t.TempDir(), "report.json")
		err := runPSS(ctx, &pssFlags{
			namespace: "prod",
			level:     "Restricted",
			format:    "json",
			output:    output,
		}, []string{manifest})
		require.NoError(t, err)

		report := readJSONReport(t, output)
		require.Equal(t, 1, report.Summary.TotalWorkloads)
		require.Equal(t, 1, report.Summary.Passing)
	})

	t.Run("manifest without workloads keeps existing behavior", func(t *testing.T) {
		manifest := writeManifest(t, prodConfigMapOnly)
		output := filepath.Join(t.TempDir(), "report.json")
		err := runPSS(ctx, &pssFlags{
			namespace: "prod",
			level:     "Restricted",
			format:    "json",
			output:    output,
		}, []string{manifest})
		require.NoError(t, err)

		report := readJSONReport(t, output)
		require.Equal(t, 0, report.Summary.TotalWorkloads)
	})
}
