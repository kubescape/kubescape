package fixhandler

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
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

// fixReportEncodings mirror what Windows PowerShell 5.1 writes: ">" and
// Out-File produce UTF-16LE with a byte order mark, Out-File -Encoding utf8
// produces UTF-8 with one.
var fixReportEncodings = []struct {
	name   string
	encode func([]byte) []byte
}{
	{"plain UTF-8", func(data []byte) []byte { return data }},
	{"UTF-8 BOM", func(data []byte) []byte { return append([]byte{0xEF, 0xBB, 0xBF}, data...) }},
	{"UTF-16LE BOM", func(data []byte) []byte { return encodeReportUTF16(data, binary.LittleEndian, []byte{0xFF, 0xFE}) }},
	{"UTF-16BE BOM", func(data []byte) []byte { return encodeReportUTF16(data, binary.BigEndian, []byte{0xFE, 0xFF}) }},
}

// encodingFixReport is a cluster scan report: it loads without any manifests
// on disk, so the test exercises only the report reader and parser.
const encodingFixReport = `{"metadata":{"scanMetadata":{"scanningTarget":0},"targetMetadata":{"clusterContextMetadata":{"contextName":"dév"}}},"generationTime":"2024-01-01T00:00:00Z","results":[]}`

func writeFixReport(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func TestNewFixHandlerReadsReportsWithByteOrderMarks(t *testing.T) {
	for _, enc := range fixReportEncodings {
		t.Run(enc.name, func(t *testing.T) {
			path := writeFixReport(t, enc.encode([]byte(encodingFixReport)))

			data, err := readReportFile(path)
			require.NoError(t, err)
			assert.Equal(t, encodingFixReport, string(data))

			handler, err := NewFixHandler(&metav1.FixInfo{ReportFile: path})
			require.NoError(t, err)
			assert.True(t, handler.isClusterReport())
			assert.Equal(t, "dév", handler.reportObj.Metadata.ContextMetadata.ClusterContextMetadata.ContextName)
		})
	}
}

func TestNewFixHandlerRejectsBrokenReportsInEveryEncoding(t *testing.T) {
	for _, broken := range []struct {
		name string
		data string
		want string
	}{
		{"malformed", `{"metadata": {]}`, "failed to parse"},
		{"truncated", encodingFixReport[:len(encodingFixReport)/2], "failed to parse"},
		{"YAML", "metadata:\n  scanMetadata: {}\n", "does not look like a kubescape JSON scan report"},
	} {
		for _, enc := range fixReportEncodings {
			t.Run(broken.name+"/"+enc.name, func(t *testing.T) {
				path := writeFixReport(t, enc.encode([]byte(broken.data)))
				_, err := NewFixHandler(&metav1.FixInfo{ReportFile: path})
				require.Error(t, err)
				assert.Contains(t, err.Error(), broken.want)
			})
		}
	}
}

func TestNewFixHandlerRejectsInvalidUTF16Report(t *testing.T) {
	data := encodeReportUTF16([]byte(encodingFixReport), binary.LittleEndian, []byte{0xFF, 0xFE})
	path := writeFixReport(t, data[:len(data)-1])
	_, err := NewFixHandler(&metav1.FixInfo{ReportFile: path})
	require.ErrorIs(t, err, textencoding.ErrInvalidUTF16)
}

const encodingContainerProfile = `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"ContainerProfile","metadata":{"name":"déploiement-app","namespace":"default","labels":{"kubescape.io/workload-kind":"Deployment","kubescape.io/workload-name":"déploiement"}}}`

func writeContainerProfileBytes(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func TestNewFixHandlerLoadsContainerProfileEncodingCases(t *testing.T) {
	reportPath := writeFixReport(t, []byte(encodingFixReport))

	tests := []struct {
		name        string
		data        []byte
		wantErr     string
		wantErrIs   error
		wantProfile string
	}{
		{
			name:        "without BOM (plain UTF-8)",
			data:        []byte(encodingContainerProfile),
			wantProfile: "déploiement-app",
		},
		{
			name:        "with UTF-8 BOM",
			data:        append([]byte{0xEF, 0xBB, 0xBF}, encodingContainerProfile...),
			wantProfile: "déploiement-app",
		},
		{
			name:        "with UTF-16LE BOM",
			data:        encodeReportUTF16([]byte(encodingContainerProfile), binary.LittleEndian, []byte{0xFF, 0xFE}),
			wantProfile: "déploiement-app",
		},
		{
			name:        "with UTF-16BE BOM",
			data:        encodeReportUTF16([]byte(encodingContainerProfile), binary.BigEndian, []byte{0xFE, 0xFF}),
			wantProfile: "déploiement-app",
		},
		{
			name:    "empty file",
			data:    []byte{},
			wantErr: "failed to parse --container-profile",
		},
		{
			name:    "empty file with UTF-8 BOM",
			data:    []byte{0xEF, 0xBB, 0xBF},
			wantErr: "failed to parse --container-profile",
		},
		{
			name:    "invalid JSON without BOM",
			data:    []byte(`{"metadata": {]}`),
			wantErr: "failed to parse --container-profile",
		},
		{
			name:    "invalid JSON with UTF-8 BOM",
			data:    append([]byte{0xEF, 0xBB, 0xBF}, `{"metadata": {]}`...),
			wantErr: "failed to parse --container-profile",
		},
		{
			name:      "invalid truncated UTF-16 with BOM",
			data:      []byte{0xFF, 0xFE, '{', 0, '}'},
			wantErr:   "failed to read --container-profile",
			wantErrIs: textencoding.ErrInvalidUTF16,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profilePath := writeContainerProfileBytes(t, tt.data)
			handler, err := NewFixHandler(&metav1.FixInfo{
				ReportFile:           reportPath,
				ContainerProfilePath: profilePath,
			})
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				if tt.wantErrIs != nil {
					assert.ErrorIs(t, err, tt.wantErrIs)
				}
				return
			}
			require.NoError(t, err)
			require.NotNil(t, handler.containerProfile)
			assert.Equal(t, tt.wantProfile, handler.containerProfile.Name)
			assert.Equal(t, "déploiement", handler.containerProfile.Labels["kubescape.io/workload-name"])
		})
	}
}
