package resultshandling

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/sbom"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every printer that can write to a file must keep the old content while the
// scan runs, and replace it completely once the printer is asked to print. A
// printer that forgets printer.PrepareOutput would leave trailing bytes of the
// old report, so this runs over all of them.
func TestPrinters_KeepOldFileUntilActionPrintThenReplaceIt(t *testing.T) {
	formats := printer.AllFormats
	const old = "OLD-REPORT-CONTENT-OLD-REPORT-CONTENT-OLD-REPORT-CONTENT"

	for _, format := range formats {
		for _, version := range []string{"", "v1"} {
			if version == "v1" && format != printer.JsonFormat {
				continue
			}
			t.Run(format+version, func(t *testing.T) {
				ctx := context.Background()
				path := filepath.Join(t.TempDir(), "out"+printer.FormatOutputExt[format])
				require.NoError(t, os.WriteFile(path, []byte(old), 0o600))

				p := NewPrinter(ctx, format, &cautils.ScanInfo{FormatVersion: version}, "cluster")
				require.NoError(t, p.SetWriter(ctx, path))

				got, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, old, string(got), "SetWriter must not touch the old report")

				// A scan that fails before printing closes the printers as is.
				failed := NewPrinter(ctx, format, &cautils.ScanInfo{FormatVersion: version}, "cluster")
				require.NoError(t, failed.SetWriter(ctx, path))
				require.NoError(t, ClosePrinter(failed))
				got, err = os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, old, string(got), "closing an unused printer must keep the old report")

				// ActionPrint with no data fails in most printers, but only after
				// it has cleared the old report, so no old bytes can survive a
				// shorter new one. Printers that validate before PrepareOutput
				// preserve the existing file when no data is provided.
				_ = p.ActionPrint(ctx, nil, nil)
				got, err = os.ReadFile(path)
				require.NoError(t, err)
				switch format {
				case printer.YamlFormat, printer.GitHubActionsFormat, printer.GitLabContainerScanningFormat, printer.PolicyReportFormat, printer.GitLabSASTFormat, printer.GitLabCodeQualityFormat, printer.CycloneDXFormat, printer.SPDXFormat, printer.PrometheusFormat, printer.CsvFormat, printer.MarkdownFormat, printer.ExceptionsFormat:
					assert.Equal(t, old, string(got), "no-data ActionPrint must keep the old report")
				default:
					assert.NotContains(t, string(got), old, "ActionPrint must replace the old report")
				}
				_ = ClosePrinter(p)
			})
		}
	}
}

func TestYamlPrinter_NoDataPreservesExistingReport(t *testing.T) {
	for name, session := range map[string]*cautils.OPASessionObj{
		"nil session": nil,
		"nil report":  {},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "report.yaml")
			const previous = "clusterName: previous\n"
			require.NoError(t, os.WriteFile(path, []byte(previous), 0o600))

			p := NewPrinter(ctx, printer.YamlFormat, &cautils.ScanInfo{}, "cluster")
			require.NoError(t, p.SetWriter(ctx, path))
			err := p.ActionPrint(ctx, session, nil)
			require.NoError(t, ClosePrinter(p))
			require.ErrorContains(t, err, "no data provided")

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, previous, string(got))
		})
	}
}

func TestMarkdownPrinter_HandleResultsNoDataPreservesExistingReportAndReturnsError(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "report.md")
	const previous = "# Previous Security Report\n"
	require.NoError(t, os.WriteFile(path, []byte(previous), 0o600))

	p := NewPrinter(ctx, printer.MarkdownFormat, &cautils.ScanInfo{}, "cluster")
	require.NoError(t, p.SetWriter(ctx, path))

	rh := NewResultsHandler(nil, []printer.IPrinter{p}, printerv2.NewSilentPrinter())
	err := rh.HandleResults(ctx, &cautils.ScanInfo{Format: printer.MarkdownFormat, Output: path})
	_ = ClosePrinter(p)
	require.ErrorContains(t, err, "no data provided")

	got, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	assert.Equal(t, previous, string(got))
}

// Every printer without a writer must return an error from ActionPrint and must not panic.
func TestPrinters_NilWriterDoesNotPanic(t *testing.T) {
	formats := printer.AllFormats
	for _, format := range formats {
		for _, version := range []string{"", "v1"} {
			if version == "v1" && format != printer.JsonFormat {
				continue
			}
			t.Run(format+version, func(t *testing.T) {
				ctx := context.Background()
				p := NewPrinter(ctx, format, &cautils.ScanInfo{FormatVersion: version}, "cluster")
				require.NotPanics(t, func() {
					err := p.ActionPrint(ctx, nil, nil)
					assert.Error(t, err, "ActionPrint without writer must return an error")
					p.Score(100)
				})
			})
		}
	}
}

// TestPrinters_SBOMFormatsReplaceLongerExistingFile verifies that a successful
// CycloneDX or SPDX ActionPrint through SetWriter still truncates and cleanly
// replaces a pre-existing longer report instead of leaving trailing bytes.
func TestPrinters_SBOMFormatsReplaceLongerExistingFile(t *testing.T) {
	old := strings.Repeat("OLD-SBOM-REPORT-CONTENT-", 1000)
	imageScanData := []cautils.ImageScanData{{
		Image: "test-image:latest",
		SBOM:  &sbom.SBOM{},
	}}

	for _, tc := range []struct {
		format    string
		checkJSON func(t *testing.T, doc map[string]interface{})
	}{
		{
			format: printer.CycloneDXFormat,
			checkJSON: func(t *testing.T, doc map[string]interface{}) {
				t.Helper()
				assert.Equal(t, "CycloneDX", doc["bomFormat"])
			},
		},
		{
			format: printer.SPDXFormat,
			checkJSON: func(t *testing.T, doc map[string]interface{}) {
				t.Helper()
				version, ok := doc["spdxVersion"].(string)
				require.True(t, ok, "expected spdxVersion field")
				assert.True(t, strings.HasPrefix(version, "SPDX-"))
			},
		},
	} {
		t.Run(tc.format, func(t *testing.T) {
			ctx := context.Background()
			outPath := filepath.Join(t.TempDir(), "sbom"+printer.FormatOutputExt[tc.format])
			require.NoError(t, os.WriteFile(outPath, []byte(old), 0o600))

			p := NewPrinter(ctx, tc.format, &cautils.ScanInfo{}, "cluster")
			require.NoError(t, p.SetWriter(ctx, outPath))

			beforePrint, err := os.ReadFile(outPath)
			require.NoError(t, err)
			require.Equal(t, old, string(beforePrint), "SetWriter must preserve existing report until ActionPrint")

			require.NoError(t, p.ActionPrint(ctx, nil, imageScanData))
			require.NoError(t, ClosePrinter(p))

			got, err := os.ReadFile(outPath)
			require.NoError(t, err)
			require.NotEmpty(t, got)
			require.Less(t, len(got), len(old), "existing fixture must be strictly longer than printed SBOM output")
			assert.NotContains(t, string(got), "OLD-SBOM-REPORT-CONTENT-", "PrepareOutput must truncate pre-existing longer report")

			var doc map[string]interface{}
			require.NoError(t, json.Unmarshal(got, &doc), "replaced file must contain only complete valid SBOM JSON")
			tc.checkJSON(t, doc)
		})
	}
}
