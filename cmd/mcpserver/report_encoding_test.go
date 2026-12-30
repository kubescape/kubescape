package mcpserver

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encodeReportUTF16(data []byte, order binary.AppendByteOrder, bom []byte) []byte {
	out := append([]byte{}, bom...)
	for _, unit := range utf16.Encode([]rune(string(data))) {
		out = order.AppendUint16(out, unit)
	}
	return out
}

// reportEncodings mirror what Windows PowerShell 5.1 writes: ">" and Out-File
// produce UTF-16LE with a byte order mark, Out-File -Encoding utf8 produces
// UTF-8 with one.
var reportEncodings = []struct {
	name   string
	encode func([]byte) []byte
}{
	{"plain UTF-8", func(data []byte) []byte { return data }},
	{"UTF-8 BOM", func(data []byte) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, data...) }},
	{"UTF-16LE BOM", func(data []byte) []byte { return encodeReportUTF16(data, binary.LittleEndian, []byte{0xFF, 0xFE}) }},
	{"UTF-16BE BOM", func(data []byte) []byte { return encodeReportUTF16(data, binary.BigEndian, []byte{0xFE, 0xFF}) }},
}

// writeEncodedReport rewrites the report at path with the given encoding.
func writeEncodedReport(t *testing.T, path string, encode func([]byte) []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, encode(raw), 0o600))
}

func TestReadRemediationReportDecodesByteOrderMarks(t *testing.T) {
	const report = `{"metadata":{"targetMetadata":{"clusterContextMetadata":{"contextName":"dév"}}},"results":[]}`
	for _, enc := range reportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "report.json")
			require.NoError(t, os.WriteFile(path, enc.encode([]byte(report)), 0o600))

			data, err := readRemediationReport(path)
			require.NoError(t, err)
			assert.Equal(t, report, string(data))

			root, err := os.OpenRoot(dir)
			require.NoError(t, err)
			defer root.Close()
			data, err = readRemediationReportWithRoot(path, root)
			require.NoError(t, err)
			assert.Equal(t, report, string(data))
		})
	}
}

func TestApplyRemediation_ReportWithByteOrderMark(t *testing.T) {
	forbidScan(t)
	for _, enc := range reportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			res := remediationClusterResource("Deployment", "nginx", "default")
			report := remediationClusterReport([]resourcesresults.Result{
				remediationClusterResult(res,
					remediationFailedControl("C-0057", "Privileged container", remediationFailedRuleWithFix(privilegedFixPath, "false")),
				),
			}, res)
			path := writeRemediationReport(t, t.TempDir(), report, nil)
			writeEncodedReport(t, path, enc.encode)

			resp := callReport(t, map[string]any{"report_path": path, "control_ids": "C-0057"})

			require.Len(t, resp.RenderedManifests, 1)
			assert.Contains(t, resp.RenderedManifests[0].Manifest, "privileged: false")
			assert.Equal(t, 1, resp.FixedControlInstances)
		})
	}
}

func TestExplainControl_ReportWithByteOrderMark(t *testing.T) {
	ks := newExplainTestServer(t)
	for _, enc := range reportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			res := remediationClusterResource("Deployment", "nginx", "default")
			report := remediationClusterReport([]resourcesresults.Result{
				remediationClusterResult(res,
					remediationFailedControl("C-0041", "HostNetwork access", remediationFailedRuleNoFix()),
				),
			}, res)
			path := writeRemediationReport(t, t.TempDir(), report, nil)
			writeEncodedReport(t, path, enc.encode)

			callRes, err := ks.CallTool(context.Background(), "explain_control", map[string]any{
				"control_id":  "C-0041",
				"report_path": path,
			})
			require.NoError(t, err)
			require.False(t, callRes.IsError, toolResultText(t, callRes))

			var resp explainControlResponse
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, callRes)), &resp))
			require.NotNil(t, resp.FailingResources)
			require.Len(t, *resp.FailingResources, 1)
			assert.Equal(t, "nginx", (*resp.FailingResources)[0].Name)
		})
	}
}
