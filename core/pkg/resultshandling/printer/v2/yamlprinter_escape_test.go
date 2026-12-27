package printer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestEscapeForYAML(t *testing.T) {
	in := map[string]string{"note": "a\x7fb\u0085c\u0092d\ufffee\uffff \u00e9 \U0001f600 \\ \""}
	data, err := json.Marshal(in)
	require.NoError(t, err)

	out, err := yaml.JSONToYAML(escapeForYAML(data))
	require.NoError(t, err)

	var back map[string]string
	require.NoError(t, yaml.Unmarshal(out, &back))
	assert.Equal(t, in, back)
}

func TestYamlActionPrintReplacesAnEarlierReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.yaml")
	require.NoError(t, os.WriteFile(path, []byte("previous report\n"), 0o600))
	session := cautils.NewOPASessionObjMock()
	session.Report.ClusterName = "it\u0092s"

	yp := NewYamlPrinter()
	require.NoError(t, yp.SetWriter(context.Background(), path))
	require.NoError(t, yp.ActionPrint(context.Background(), session, nil))
	require.NoError(t, yp.CloseWriter())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, yaml.Unmarshal(data, &report))
	assert.Equal(t, "it\u0092s", report["clusterName"])
}

func TestYamlFailedConversionKeepsAnEarlierReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.yaml")
	require.NoError(t, os.WriteFile(path, []byte("previous report\n"), 0o600))

	yp := NewYamlPrinter()
	require.NoError(t, yp.SetWriter(context.Background(), path))
	require.Error(t, yp.writeJSONAsYAML([]byte("{")))
	require.NoError(t, yp.CloseWriter())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "previous report\n", string(data))
}
