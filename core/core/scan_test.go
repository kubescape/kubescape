package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"k8s.io/apimachinery/pkg/version"
)

func TestAttackScenarioEvaluationContextError(t *testing.T) {
	assert.NoError(t, attackScenarioEvaluationContextError(context.Background()))

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	err := attackScenarioEvaluationContextError(cancelled)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Contains(t, err.Error(), "attack-scenario evaluation")

	deadline, deadlineCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer deadlineCancel()
	err = attackScenarioEvaluationContextError(deadline)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

// buildBrokenRuleScanInfo writes a local, offline-loadable scan target (one
// manifest, one framework with a deliberately invalid rego rule, and empty
// controls-inputs/exceptions/attack-tracks so nothing needs a network call)
// into its own temp dir, so callers get fully independent *cautils.ScanInfo
// values suitable for running concurrently against a shared *Kubescape.
func buildBrokenRuleScanInfo(t *testing.T) (*cautils.ScanInfo, []cautils.PolicyIdentifier, reporthandling.Control) {
	t.Helper()
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(`apiVersion: v1
kind: Pod
metadata:
  name: partial-result-probe
  namespace: default
`), 0o600))

	rule := reporthandling.PolicyRule{
		Rule:         "package armo_builtins\nthis is not valid rego at all {{{",
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups:   []string{""},
			APIVersions: []string{"v1"},
			Resources:   []string{"Pod"},
		}},
	}
	rule.Name = "broken-rule"
	control := reporthandling.Control{ControlID: "C-BROKEN", BaseScore: 5, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "broken-control"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "broken-framework"
	frameworkBytes, err := json.Marshal(framework)
	require.NoError(t, err)
	frameworkPath := filepath.Join(dir, "framework.json")
	require.NoError(t, os.WriteFile(frameworkPath, frameworkBytes, 0o600))
	controlsInputsPath := filepath.Join(dir, "controls-inputs.json")
	require.NoError(t, os.WriteFile(controlsInputsPath, []byte(`{"probe":["value"]}`), 0o600))
	exceptionsPath := filepath.Join(dir, "exceptions.json")
	require.NoError(t, os.WriteFile(exceptionsPath, []byte(`[]`), 0o600))
	attackTracksPath := filepath.Join(dir, "attack-tracks.json")
	require.NoError(t, os.WriteFile(attackTracksPath, []byte(`[]`), 0o600))

	scanInfo := &cautils.ScanInfo{
		UseFrom:          []string{frameworkPath},
		ControlsInputs:   controlsInputsPath,
		UseExceptions:    exceptionsPath,
		AttackTracks:     attackTracksPath,
		InputPatterns:    []string{manifestPath},
		Local:            true,
		FrameworkScan:    true,
		ScanType:         cautils.ScanTypeFramework,
		OmitRawResources: true,
	}
	scanInfo.Submit.SetBool(false)

	policyIdentifiers := []cautils.PolicyIdentifier{{
		Identifier: framework.Name,
		Kind:       apisv1.KindFramework,
	}}
	return scanInfo, policyIdentifiers, control
}

// requireBrokenControlNotEvaluated checks that a control whose rule could not
// be evaluated is reported as not evaluated, with the rule's error as the
// reason, instead of failing the scan.
func requireBrokenControlNotEvaluated(t *testing.T, results *resultshandling.ResultsHandler, control reporthandling.Control) {
	t.Helper()
	require.NotNil(t, results)
	require.NotNil(t, results.GetData())
	controlSummary := results.GetData().Report.SummaryDetails.Controls[control.ControlID]
	assert.Equal(t, apis.StatusSkipped, controlSummary.GetStatus().Status())
	assert.Equal(t, apis.SubStatusNotEvaluated, controlSummary.GetStatus().GetSubStatus())
	assert.Contains(t, controlSummary.GetStatus().Info(), "broken-rule")
	coverage := results.GetData().ScanCoverage
	require.Len(t, coverage.NotEvaluatedControls, 1)
	assert.Equal(t, control.ControlID, coverage.NotEvaluatedControls[0].ControlID)
}

// A rule that cannot be evaluated costs only its own control: the scan
// still succeeds and returns its report.
func TestScan_BrokenRuleSkipsControlAndReturnsReport(t *testing.T) {
	scanInfo, policyIdentifiers, control := buildBrokenRuleScanInfo(t)

	results, err := NewKubescape(context.Background()).Scan(scanInfo, policyIdentifiers)

	require.NoError(t, err)
	requireBrokenControlNotEvaluated(t, results, control)
}

// TestScanContext_BrokenRuleSkipsControlAndReturnsReport exercises the
// explicit-context entry point directly (#3237), mirroring
// TestScan_BrokenRuleSkipsControlAndReturnsReport to confirm ScanContext
// behaves identically to Scan when called with ks.Context().
func TestScanContext_BrokenRuleSkipsControlAndReturnsReport(t *testing.T) {
	scanInfo, policyIdentifiers, control := buildBrokenRuleScanInfo(t)
	ks := NewKubescape(context.Background())

	results, err := ks.ScanContext(ks.Context(), scanInfo, policyIdentifiers)

	require.NoError(t, err)
	requireBrokenControlNotEvaluated(t, results, control)
}

// TestScanContext_DoesNotMutateSharedKubescapeContext is a regression test
// for #3237: ScanContext must operate purely on the ctx argument it's given
// and never read or write ks's own Ctx field, so two operations sharing one
// *Kubescape can't observe or clobber each other's context the way the old
// Scan()+SetContext(timeout)+restore pattern could.
//
// This intentionally does not run two ScanContext calls concurrently under
// -race: doing so trips an unrelated, pre-existing data race in
// k8sinterface.IsConnectedToCluster/SetConnectedToCluster (a package-level
// cache in github.com/kubescape/k8s-interface, exercised via getInterfaces
// regardless of scan type). That's a real bug, but it's in a shared
// dependency's global state, not in *Kubescape's context ownership, and
// fixing it is out of scope here: #3237 explicitly does not claim the whole
// scanner is safe for unrestricted parallel execution, only that Scan's own
// context handling is.
func TestScanContext_DoesNotMutateSharedKubescapeContext(t *testing.T) {
	scanInfo, policyIdentifiers, control := buildBrokenRuleScanInfo(t)
	ks := NewKubescape(context.Background())

	type ctxKey struct{}
	operationCtx := context.WithValue(context.Background(), ctxKey{}, "operation-owned")

	results, err := ks.ScanContext(operationCtx, scanInfo, policyIdentifiers)

	require.NoError(t, err)
	requireBrokenControlNotEvaluated(t, results, control)

	assert.Equal(t, context.Background(), ks.Context(), "ScanContext must not call SetContext or otherwise mutate ks's own context")
}

type recordingImageScanService struct {
	image              string
	credentials        imagescan.RegistryCredentials
	registryMappingErr error
}

func (s *recordingImageScanService) Scan(_ context.Context, image string, credentials imagescan.RegistryCredentials, _, _ []string) (*cautils.ImageScanData, error) {
	s.image = image
	s.credentials = credentials
	if s.registryMappingErr != nil {
		return nil, s.registryMappingErr
	}
	return &cautils.ImageScanData{Image: image}, nil
}

// estimateClusterSizeMock implements resourcehandler.IResourceHandler with a
// controllable EstimateClusterSize return value. All other methods are stubs.
type estimateClusterSizeMock struct {
	size int
	err  error
}

func (m estimateClusterSizeMock) GetResources(context.Context, *cautils.OPASessionObj, *cautils.ScanInfo) (cautils.K8SResources, map[string]workloadinterface.IMetadata, cautils.ExternalResources, map[string]bool, error) {
	return nil, nil, nil, nil, nil
}

func (m estimateClusterSizeMock) StreamResourcesBatches(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (<-chan *cautils.ResourceBatch, <-chan error, int, error) {
	return nil, nil, 0, nil
}

func (m estimateClusterSizeMock) EstimateClusterSize(ctx context.Context, scanInfo *cautils.ScanInfo) (int, error) {
	return m.size, m.err
}

func (m estimateClusterSizeMock) GetClusterAPIServerInfo(ctx context.Context) *version.Info {
	return nil
}

func (m estimateClusterSizeMock) GetCloudProvider() string {
	return ""
}

func (m estimateClusterSizeMock) Preflight(context.Context, *cautils.OPASessionObj, *cautils.ScanInfo) (*resourcehandler.PreflightResult, error) {
	return nil, nil
}

func TestEstimateClusterSize(t *testing.T) {
	// A ScanInfo with no input patterns is treated as a cluster scan.
	clusterScanInfo := &cautils.ScanInfo{}

	// A ScanInfo with an explicit file input is treated as a file scan.
	fileScanInfo := &cautils.ScanInfo{
		InputPatterns: []string{"deployment.yaml"},
	}

	tests := []struct {
		name     string
		handler  resourcehandler.IResourceHandler
		scanInfo *cautils.ScanInfo
		want     int
	}{
		{
			name:     "non-cluster context returns 0",
			handler:  estimateClusterSizeMock{size: 5000},
			scanInfo: fileScanInfo,
			want:     0,
		},
		{
			name:     "handler error falls back to 0",
			handler:  estimateClusterSizeMock{err: errors.New("API unavailable")},
			scanInfo: clusterScanInfo,
			want:     0,
		},
		{
			name:     "small cluster estimate",
			handler:  estimateClusterSizeMock{size: 500},
			scanInfo: clusterScanInfo,
			want:     500,
		},
		{
			name:     "large cluster estimate",
			handler:  estimateClusterSizeMock{size: 10000},
			scanInfo: clusterScanInfo,
			want:     10000,
		},
		{
			name:     "zero estimate (empty cluster)",
			handler:  estimateClusterSizeMock{size: 0},
			scanInfo: clusterScanInfo,
			want:     0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := estimateClusterSize(tt.handler, context.Background(), tt.scanInfo)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGetOutputPrinters(t *testing.T) {
	ctx := context.Background()
	scanInfo := &cautils.ScanInfo{
		ScanType: "control",
		Format:   "json,junit,html",
	}

	outputPrinters, err := GetOutputPrinters(scanInfo, ctx, "test-cluster")

	assert.NoError(t, err)
	assert.NotNil(t, outputPrinters)
	assert.Equal(t, 3, len(outputPrinters))
}

func TestGetOutputPrinters_SBOMFormats(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name       string
		scanType   cautils.ScanTypes
		format     string
		scanImages bool
		wantErr    bool
		errSubstr  string
	}{
		{
			name:       "cyclonedx-json posture scan without image scanning returns error",
			scanType:   cautils.ScanTypeCluster,
			format:     printer.CycloneDXFormat,
			scanImages: false,
			wantErr:    true,
			errSubstr:  "format \"cyclonedx-json\" is only supported for image scanning",
		},
		{
			name:       "spdx-json posture scan without image scanning returns error",
			scanType:   cautils.ScanTypeCluster,
			format:     printer.SPDXFormat,
			scanImages: false,
			wantErr:    true,
			errSubstr:  "format \"spdx-json\" is only supported for image scanning",
		},
		{
			name:       "cyclonedx-json posture scan with image scanning succeeds",
			scanType:   cautils.ScanTypeCluster,
			format:     printer.CycloneDXFormat,
			scanImages: true,
			wantErr:    false,
		},
		{
			name:       "spdx-json posture scan with image scanning succeeds",
			scanType:   cautils.ScanTypeCluster,
			format:     printer.SPDXFormat,
			scanImages: true,
			wantErr:    false,
		},
		{
			name:       "cyclonedx-json image scan succeeds",
			scanType:   cautils.ScanTypeImage,
			format:     printer.CycloneDXFormat,
			scanImages: false,
			wantErr:    false,
		},
		{
			name:       "spdx-json image scan succeeds",
			scanType:   cautils.ScanTypeImage,
			format:     printer.SPDXFormat,
			scanImages: false,
			wantErr:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				ScanType:   tt.scanType,
				Format:     tt.format,
				ScanImages: tt.scanImages,
			}

			outputPrinters, err := GetOutputPrinters(scanInfo, ctx, "test-cluster")
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errSubstr)
			} else {
				require.NoError(t, err)
				assert.NotEmpty(t, outputPrinters)
			}
		})
	}
}

func TestScanClosesOutputPrinterWhenPolicyLoadingFails(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("requires /proc/self/fd")
	}

	for _, formatVersion := range []string{"v1", "v2"} {
		t.Run(formatVersion, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "report.json")
			missingPolicy := "missing-" + filepath.Base(t.TempDir())
			scanInfo := &cautils.ScanInfo{
				InputPatterns: []string{"../cautils/testdata/mixed_extensions/pod.yaml"},
				UseFrom:       []string{filepath.Join(t.TempDir(), missingPolicy+".json")},
				Format:        printer.JsonFormat,
				FormatVersion: formatVersion,
				Output:        output,
				Local:         true,
				FrameworkScan: true,
				ScanType:      cautils.ScanTypeFramework,
			}

			results, err := NewKubescape(context.Background()).Scan(scanInfo, cautils.BuildPolicyIdentifiers([]string{missingPolicy}, apisv1.KindFramework))
			require.Error(t, err)
			require.ErrorContains(t, err, missingPolicy)
			require.NotNil(t, results, "policy loading must fail after the configured printer is attached to a result handler")
			assertNoOpenFileDescriptor(t, output)
			// Keep the returned handler (and its printer) reachable while inspecting
			// /proc so an os.File finalizer cannot hide the leak under test.
			runtime.KeepAlive(results)
		})
	}
}

func assertNoOpenFileDescriptor(t *testing.T, path string) {
	t.Helper()
	absPath, err := filepath.Abs(path)
	require.NoError(t, err)
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil {
			assert.NotEqual(t, absPath, strings.TrimSuffix(target, " (deleted)"), "leaked output file descriptor %s", entry.Name())
		}
	}
}

func TestGetOutputPrintersReturnsExplicitSetupErrorsForEveryFormat(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("block"), 0o600))
	requestedOutput := filepath.Join(blocker, "report")

	for _, format := range printer.AllFormats {
		t.Run(format, func(t *testing.T) {
			scanType := cautils.ScanTypeControl
			if format == printer.CycloneDXFormat || format == printer.SPDXFormat || format == printer.GitLabContainerScanningFormat {
				scanType = cautils.ScanTypeImage
			}
			scanInfo := &cautils.ScanInfo{
				ScanType:      scanType,
				Format:        format,
				Output:        requestedOutput,
				InputPatterns: []string{dir},
			}

			outputPrinters, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")

			require.Error(t, err)
			assert.Nil(t, outputPrinters)
			assert.Contains(t, err.Error(), "configure \""+format+"\" output")
			assert.True(t, strings.Contains(err.Error(), "create output directory") || strings.Contains(err.Error(), "open output file"))
			assert.NoFileExists(t, resolvedOutputPath(format, requestedOutput))
		})
	}
}

func TestGetOutputPrintersCollisionReturnsError(t *testing.T) {
	scanInfo := &cautils.ScanInfo{
		ScanType: cautils.ScanTypeControl,
		Format:   "prometheus,pretty-printer",
		Output:   "report",
	}

	_, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "output path collision")
}

func TestValidateAndResolvePrinters_CsvImageCompanionMustNotOverwriteInputs(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "results.csv")
	baseline := filepath.Join(dir, "results-vulnerabilities.csv")
	require.NoError(t, os.WriteFile(baseline, []byte("{}"), 0o600))

	scanInfo := &cautils.ScanInfo{
		ScanType:   cautils.ScanTypeFramework,
		Format:     printer.CsvFormat,
		Output:     output,
		Baseline:   baseline,
		ScanImages: true,
	}
	_, err := validateAndResolvePrinters(scanInfo, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "would overwrite baseline report")

	scanInfo.ScanImages = false
	_, err = validateAndResolvePrinters(scanInfo, false)
	assert.NoError(t, err)
}

// A collision must be rejected before any writer is opened: opening an output
// file truncates it, so detecting the collision afterwards would empty a report
// left by a previous run.
func TestGetOutputPrintersCollisionDoesNotTouchOutputFiles(t *testing.T) {
	collidingScanInfo := func(output string) *cautils.ScanInfo {
		return &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat + "," + printer.GitLabSASTFormat,
			Output:        output,
			InputPatterns: []string{"manifest.yaml"},
		}
	}

	t.Run("existing report is preserved", func(t *testing.T) {
		dir := t.TempDir()
		report := filepath.Join(dir, "report.json")
		previous := []byte(`{"previous":"results"}`)
		require.NoError(t, os.WriteFile(report, previous, 0o644)) //nolint:gosec // G306: a mode other than 0600 lets the test detect the chmod applied when the file is opened
		before, err := os.Stat(report)
		require.NoError(t, err)

		outputPrinters, err := GetOutputPrinters(collidingScanInfo(dir+string(filepath.Separator)), context.Background(), "test-cluster")

		require.ErrorContains(t, err, "output path collision")
		assert.Nil(t, outputPrinters)
		got, err := os.ReadFile(report)
		require.NoError(t, err)
		assert.Equal(t, previous, got)
		after, err := os.Stat(report)
		require.NoError(t, err)
		assert.Equal(t, before.Mode(), after.Mode())
	})

	t.Run("no output is created", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "out")

		_, err := GetOutputPrinters(collidingScanInfo(dir+string(filepath.Separator)), context.Background(), "test-cluster")

		require.ErrorContains(t, err, "output path collision")
		assert.NoDirExists(t, dir)
	})
}

func TestGetOutputPrintersRejectsWhitespaceAndDirectoryCollisions(t *testing.T) {
	tests := []struct {
		name    string
		formats string
		output  string
		want    string
	}{
		{
			name:    "json and gitlab-sast collide on whitespace output",
			formats: "json,gitlab-sast",
			output:  "   ",
			want:    "report.json",
		},
		{
			name:    "pretty-printer and prometheus collide on whitespace output",
			formats: "pretty-printer,prometheus",
			output:  "   ",
			want:    "report.txt",
		},
		{
			name:    "yaml and policyreport collide on whitespace output",
			formats: "yaml,policyreport",
			output:  "   ",
			want:    "report.yaml",
		},
		{
			name:    "json and gitlab-sast collide inside directory",
			formats: "json,gitlab-sast",
			output:  filepath.Join(t.TempDir(), "reports") + string(filepath.Separator),
			want:    "report.json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				ScanType:      cautils.ScanTypeControl,
				Format:        tt.formats,
				Output:        tt.output,
				InputPatterns: []string{"manifest.yaml"},
			}

			_, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "output path collision")
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestGetOutputPrintersClosesV1JSONWriterAfterLaterSetupFailure(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("requires /proc/self/fd")
	}

	output := filepath.Join(t.TempDir(), "report")
	scanInfo := &cautils.ScanInfo{
		ScanType:      cautils.ScanTypeControl,
		Format:        printer.JsonFormat + "," + printer.GitLabSASTFormat,
		FormatVersion: "v1",
		Output:        output,
		InputPatterns: []string{"manifest.yaml"},
	}

	outputPrinters, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")

	require.ErrorContains(t, err, "output path collision")
	assert.Nil(t, outputPrinters)
	assertNoOpenFileDescriptor(t, output+printer.JsonOutputExt)
}

func TestResolvedOutputPath(t *testing.T) {
	tests := []struct {
		name, format, outputFile, want string
	}{
		{"append JSON", printer.JsonFormat, "report", "report.json"},
		{"preserve JSON", printer.JsonFormat, "report.json", "report.json"},
		{"preserve YAML alias", printer.YamlFormat, "report.yml", "report.yml"},
		{"preserve CycloneDX", printer.CycloneDXFormat, "report.cdx.json", "report.cdx.json"},
		{"append CycloneDX", printer.CycloneDXFormat, "report.json", "report.json.cdx.json"},
		{"preserve SPDX", printer.SPDXFormat, "report.spdx.json", "report.spdx.json"},
		{"append SPDX", printer.SPDXFormat, "report.json", "report.json.spdx.json"},
		{"append markdown", printer.MarkdownFormat, "report", "report.md"},
		{"preserve markdown", printer.MarkdownFormat, "report.md", "report.md"},
		{"stdout sink skips collision tracking", printer.JsonFormat, os.Stdout.Name(), ""},
		{"devnull sink skips collision tracking", printer.JsonFormat, os.DevNull, ""},
		{"empty output skips collision tracking", printer.JsonFormat, "", ""},
		{"whitespace explicit output resolves to default base for JSON", printer.JsonFormat, "   ", "report.json"},
		{"whitespace explicit output resolves to default base for CycloneDX", printer.CycloneDXFormat, "   ", "sbom.cdx.json"},
		{"directory path with trailing separator for JSON", printer.JsonFormat, "reports/", "reports/report.json"},
		{"directory path with trailing separator for CycloneDX", printer.CycloneDXFormat, "reports/", "reports/sbom.cdx.json"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, resolvedOutputPath(test.format, test.outputFile))
		})
	}
}

func TestResolvedScanOutputPathUsesAttackScenarioPrinterDestination(t *testing.T) {
	outputDir := "reports" + string(filepath.Separator)
	scanInfo := &cautils.ScanInfo{
		View:   string(cautils.AttackScenarioViewType),
		Format: printer.JsonFormat,
		Output: outputDir,
	}

	want, explicit := printer.ResolveAttackScenarioOutputFile(printer.JsonFormat, outputDir)
	require.True(t, explicit)
	assert.Equal(t, filepath.Join("reports", printer.AttackScenarioOutputBaseName+printer.JsonOutputExt), want)
	assert.Equal(t, want, resolvedScanOutputPath(printer.JsonFormat, scanInfo))
}

// markdown writes report.md and pretty-printer writes report.txt, so sharing
// an --output must not be rejected as a collision.
func TestGetOutputPrintersAllowsMarkdownAlongsideTextFormats(t *testing.T) {
	for _, format := range []string{printer.PrettyFormat, printer.PrometheusFormat} {
		t.Run(format, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				ScanType: cautils.ScanTypeControl,
				Format:   printer.MarkdownFormat + "," + format,
				Output:   filepath.Join(t.TempDir(), "report"),
			}

			outputPrinters, err := GetOutputPrinters(scanInfo, context.Background(), "")
			require.NoError(t, err)
			assert.Len(t, outputPrinters, 2)
			_ = closePrinters(outputPrinters...)
		})
	}
}

func TestResolvedOutputPathExposesSBOMCollisions(t *testing.T) {
	tests := []struct {
		sbomFormat, outputFile string
	}{
		{printer.CycloneDXFormat, "report.cdx.json"},
		{printer.SPDXFormat, "report.spdx.json"},
	}

	for _, test := range tests {
		t.Run(test.sbomFormat, func(t *testing.T) {
			jsonPath := resolvedOutputPath(printer.JsonFormat, test.outputFile)
			sbomPath := resolvedOutputPath(test.sbomFormat, test.outputFile)
			assert.Equal(t, jsonPath, sbomPath)
		})
	}
}

func TestGetOutputPrintersRejectsSBOMMultipartExtensionCollisions(t *testing.T) {
	tests := []struct {
		format, outputFile string
	}{
		{"json,cyclonedx-json", "report.cdx.json"},
		{"json,spdx-json", "report.spdx.json"},
	}

	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				ScanType: cautils.ScanTypeImage,
				Format:   test.format,
				Output:   filepath.Join(t.TempDir(), test.outputFile),
			}

			_, err := GetOutputPrinters(scanInfo, context.Background(), "")
			require.ErrorContains(t, err, "output path collision")
		})
	}
}

func TestGetOutputPrinters_OutputSafetyRejectsInputManifestOverwrite(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	t.Run("direct file path", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{manifest},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got, "input manifest content must be preserved intact")
	})

	t.Run("relative path", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		t.Chdir(dir)
		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        "./pod.yaml",
			InputPatterns: []string{"pod.yaml"},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile("pod.yaml")
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)
	})

	t.Run("symbolic link", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("skipping symlink test on windows")
		}
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		symlink := filepath.Join(dir, "symlink-pod.yaml")
		require.NoError(t, os.Symlink(manifest, symlink))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        symlink,
			InputPatterns: []string{manifest},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)
	})

	t.Run("hard link", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		hardlink := filepath.Join(dir, "hardlink-pod.yaml")
		require.NoError(t, os.Link(manifest, hardlink))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        hardlink,
			InputPatterns: []string{manifest},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)
	})

	t.Run("manifest within scanned directory", func(t *testing.T) {
		dir := t.TempDir()
		subDir := filepath.Join(dir, "manifests")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		manifest := filepath.Join(subDir, "deploy.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{dir},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)
	})

	t.Run("json manifest with json format", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.json")
		require.NoError(t, os.WriteFile(manifest, []byte(`{"apiVersion":"v1","kind":"Pod"}`), 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        manifest,
			InputPatterns: []string{manifest},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("via FilePath flag", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType: cautils.ScanTypeWorkload,
			Format:   printer.YamlFormat,
			Output:   manifest,
			FilePath: manifest,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)
	})
}

func TestGetOutputPrinters_OutputSafetyRejectsBaselineOverwrite(t *testing.T) {
	baselineContent := []byte(`{"baseline":"report"}`)

	t.Run("exact baseline path", func(t *testing.T) {
		dir := t.TempDir()
		baseline := filepath.Join(dir, "base.json")
		require.NoError(t, os.WriteFile(baseline, baselineContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType: cautils.ScanTypeFramework,
			Format:   printer.JsonFormat,
			Output:   baseline,
			Baseline: baseline,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite baseline report")
		assert.Nil(t, printers)

		got, err := os.ReadFile(baseline)
		require.NoError(t, err)
		assert.Equal(t, baselineContent, got, "baseline report must remain untouched")
	})

	t.Run("relative baseline path", func(t *testing.T) {
		dir := t.TempDir()
		baseline := filepath.Join(dir, "base.json")
		require.NoError(t, os.WriteFile(baseline, baselineContent, 0o600))

		relPath := filepath.Join(dir, ".", "base.json")
		scanInfo := &cautils.ScanInfo{
			ScanType: cautils.ScanTypeFramework,
			Format:   printer.JsonFormat,
			Output:   relPath,
			Baseline: baseline,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite baseline report")
		assert.Nil(t, printers)

		got, err := os.ReadFile(baseline)
		require.NoError(t, err)
		assert.Equal(t, baselineContent, got)
	})
}

func TestGetOutputPrinters_OutputSafetyRejectsExceptionsAndConfigOverwrite(t *testing.T) {
	content := []byte(`{"config":"data"}`)

	t.Run("exceptions file", func(t *testing.T) {
		dir := t.TempDir()
		exc := filepath.Join(dir, "exceptions.json")
		require.NoError(t, os.WriteFile(exc, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeCluster,
			Format:        printer.JsonFormat,
			Output:        exc,
			UseExceptions: exc,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite exceptions file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(exc)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("controls configuration", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "inputs.json")
		require.NoError(t, os.WriteFile(cfg, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:       cautils.ScanTypeCluster,
			Format:         printer.JsonFormat,
			Output:         cfg,
			ControlsInputs: cfg,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite controls configuration")
		assert.Nil(t, printers)

		got, err := os.ReadFile(cfg)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("Helm values file", func(t *testing.T) {
		dir := t.TempDir()
		valFile := filepath.Join(dir, "values.yaml")
		require.NoError(t, os.WriteFile(valFile, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:       cautils.ScanTypeRepo,
			Format:         printer.YamlFormat,
			Output:         valFile,
			HelmValueFiles: []string{valFile},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite Helm values file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(valFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("framework file in UseFrom", func(t *testing.T) {
		dir := t.TempDir()
		fwFile := filepath.Join(dir, "framework.json")
		require.NoError(t, os.WriteFile(fwFile, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType: cautils.ScanTypeFramework,
			Format:   printer.JsonFormat,
			Output:   fwFile,
			UseFrom:  []string{fwFile},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite framework file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(fwFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("attack tracks file", func(t *testing.T) {
		dir := t.TempDir()
		atFile := filepath.Join(dir, "attack-tracks.json")
		require.NoError(t, os.WriteFile(atFile, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:     cautils.ScanTypeRepo,
			Format:       printer.JsonFormat,
			Output:       atFile,
			AttackTracks: atFile,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite attack-tracks file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(atFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("Helm set-file", func(t *testing.T) {
		dir := t.TempDir()
		setFile := filepath.Join(dir, "secret.txt")
		require.NoError(t, os.WriteFile(setFile, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeRepo,
			Format:            printer.PrettyFormat,
			Output:            setFile,
			HelmSetFileValues: []string{"valKey=" + setFile},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite Helm set-file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(setFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("Helm set-file comma-separated", func(t *testing.T) {
		dir := t.TempDir()
		file1 := filepath.Join(dir, "file1.txt")
		file2 := filepath.Join(dir, "file2.txt")
		require.NoError(t, os.WriteFile(file1, content, 0o600))
		require.NoError(t, os.WriteFile(file2, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeRepo,
			Format:            printer.PrettyFormat,
			Output:            file2,
			HelmSetFileValues: []string{"k1=" + file1 + ",k2=" + file2},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite Helm set-file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(file2)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("Helm set-file escaped comma", func(t *testing.T) {
		dir := t.TempDir()
		fileWithComma := filepath.Join(dir, "a,b.txt")
		require.NoError(t, os.WriteFile(fileWithComma, content, 0o600))

		setFileVal := "custom=" + strings.ReplaceAll(fileWithComma, ",", "\\,")
		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeRepo,
			Format:            printer.PrettyFormat,
			Output:            fileWithComma,
			HelmSetFileValues: []string{setFileVal},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite Helm set-file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(fileWithComma)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("Helm set-file whitespace preservation", func(t *testing.T) {
		dir := t.TempDir()
		fileWithSpace := filepath.Join(dir, "val.txt ")
		require.NoError(t, os.WriteFile(fileWithSpace, content, 0o600))
		reportFile := filepath.Join(dir, "report.txt")
		if err := os.Link(fileWithSpace, reportFile); err != nil {
			t.Skipf("skipping hardlink test: %v", err)
		}

		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeRepo,
			Format:            printer.PrettyFormat,
			Output:            reportFile,
			HelmSetFileValues: []string{"custom=" + fileWithSpace},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite Helm set-file")
		assert.Nil(t, printers)

		got, err := os.ReadFile(fileWithSpace)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("Helm set-file parse error is rejected before writer setup", func(t *testing.T) {
		dir := t.TempDir()
		safeFile := filepath.Join(dir, "safe.txt")
		reportFile := filepath.Join(dir, "report.txt")
		require.NoError(t, os.WriteFile(safeFile, content, 0o600))
		require.NoError(t, os.WriteFile(reportFile, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeRepo,
			Format:            printer.PrettyFormat,
			Output:            reportFile,
			HelmSetFileValues: []string{"a.=" + safeFile + ",b=" + reportFile},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "failed parsing --set-file data")
		assert.Nil(t, printers)

		got, err := os.ReadFile(reportFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("image archive input collision", func(t *testing.T) {
		dir := t.TempDir()
		imgTar := filepath.Join(dir, "image.tar.json")
		require.NoError(t, os.WriteFile(imgTar, content, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeImage,
			Format:        printer.JsonFormat,
			Output:        imgTar,
			InputPatterns: []string{"docker-archive:" + imgTar},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input image")
		assert.Nil(t, printers)

		got, err := os.ReadFile(imgTar)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("redirected stdin input collision", func(t *testing.T) {
		dir := t.TempDir()
		stdinFile := filepath.Join(dir, "manifest.yaml")
		require.NoError(t, os.WriteFile(stdinFile, content, 0o600))
		info, err := os.Stat(stdinFile)
		require.NoError(t, err)

		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeControl,
			Format:            printer.YamlFormat,
			Output:            stdinFile,
			InputPatterns:     []string{"/tmp/prepared-stdin-tmp.yaml"},
			OriginalStdinInfo: info,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite stdin input")
		assert.Nil(t, printers)

		got, err := os.ReadFile(stdinFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})

	t.Run("redirected stdin hardlink collision", func(t *testing.T) {
		dir := t.TempDir()
		stdinFile := filepath.Join(dir, "manifest.yaml")
		require.NoError(t, os.WriteFile(stdinFile, content, 0o600))
		info, err := os.Stat(stdinFile)
		require.NoError(t, err)

		hardlinkOut := filepath.Join(dir, "output-link.yaml")
		require.NoError(t, os.Link(stdinFile, hardlinkOut))

		scanInfo := &cautils.ScanInfo{
			ScanType:          cautils.ScanTypeControl,
			Format:            printer.YamlFormat,
			Output:            hardlinkOut,
			InputPatterns:     []string{"-"},
			OriginalStdinInfo: info,
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite stdin input")
		assert.Nil(t, printers)

		got, err := os.ReadFile(stdinFile)
		require.NoError(t, err)
		assert.Equal(t, content, got)
	})
}

func TestGetOutputPrinters_OutputSafetyAllowsNonCollidingOutputs(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	t.Run("new non-existent destination", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		newOut := filepath.Join(dir, "fresh-report.json")
		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        newOut,
			InputPatterns: []string{manifest},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		assert.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("distinct existing file from past run", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		oldReport := filepath.Join(dir, "old-report.json")
		require.NoError(t, os.WriteFile(oldReport, []byte(`{"old":"data"}`), 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        oldReport,
			InputPatterns: []string{manifest},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		assert.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("first and repeated scans with output inside scanned directory", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))
		resultsFile := filepath.Join(dir, "results.json")

		// First execution: results.json does not exist yet
		scanInfo1 := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        resultsFile,
			InputPatterns: []string{dir},
		}

		printers1, err := GetOutputPrinters(scanInfo1, context.Background(), "test-cluster")
		require.NoError(t, err, "first scan with output in scanned directory must succeed")
		assert.NotEmpty(t, printers1)
		_ = closePrinters(printers1...)

		// Simulate scan output report written on first run
		reportContent := []byte(`{"type":"postureReport","generationTime":"2026-11-06T00:00:00Z","clusterAPIServerInfo":{}}`)
		require.NoError(t, os.WriteFile(resultsFile, reportContent, 0o600))

		// Second execution: results.json exists with scan report data
		scanInfo2 := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        resultsFile,
			InputPatterns: []string{dir},
		}

		printers2, err := GetOutputPrinters(scanInfo2, context.Background(), "test-cluster")
		require.NoError(t, err, "repeated scan with existing results.json in directory must succeed")
		assert.NotEmpty(t, printers2)
		_ = closePrinters(printers2...)
	})

	t.Run("non-manifest files inside scanned directory are not treated as manifest collisions", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		for _, tc := range []struct {
			filename string
			content  string
			format   string
		}{
			{"results.yaml", "type: postureReport\ngenerationTime: 2026-11-06\n", printer.YamlFormat},
			{"package.json", `{"name":"my-app","version":"1.0.0"}`, printer.JsonFormat},
			{"tsconfig.json", `{"compilerOptions":{"target":"es6"}}`, printer.JsonFormat},
			{"empty.json", "", printer.JsonFormat},
			{"empty.yaml", "", printer.YamlFormat},
		} {
			filePath := filepath.Join(dir, tc.filename)
			require.NoError(t, os.WriteFile(filePath, []byte(tc.content), 0o600))

			scanInfo := &cautils.ScanInfo{
				ScanType:      cautils.ScanTypeControl,
				Format:        tc.format,
				Output:        filePath,
				InputPatterns: []string{dir},
			}

			printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
			require.NoError(t, err, "output targeting %s must not fail as a manifest collision", tc.filename)
			assert.NotEmpty(t, printers)
			_ = closePrinters(printers...)
		}
	})
}

func TestGetOutputPrinters_OutputInsideRecursiveScannedDirectory(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	t.Run("nested non-manifest report is allowed", func(t *testing.T) {
		dir := t.TempDir()
		nestedDir := filepath.Join(dir, "reports", "sub")
		require.NoError(t, os.MkdirAll(nestedDir, 0o700))
		reportFile := filepath.Join(nestedDir, "results.json")
		require.NoError(t, os.WriteFile(reportFile, []byte(`{"type":"postureReport"}`), 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        reportFile,
			InputPatterns: []string{dir},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		assert.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("nested genuine manifest is rejected", func(t *testing.T) {
		dir := t.TempDir()
		nestedDir := filepath.Join(dir, "k8s", "workloads")
		require.NoError(t, os.MkdirAll(nestedDir, 0o700))
		manifest := filepath.Join(nestedDir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{dir},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)

		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got, "nested manifest must not be truncated")
	})
}

func TestGetOutputPrinters_SymlinkAndHiddenDirectoryDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping symlink tests on windows")
	}

	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	t.Run("symlinked directory input protects manifests inside", func(t *testing.T) {
		baseDir := t.TempDir()
		realDir := filepath.Join(baseDir, "real-manifests")
		require.NoError(t, os.MkdirAll(realDir, 0o700))
		manifest := filepath.Join(realDir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		symlinkDir := filepath.Join(baseDir, "symlink-manifests")
		require.NoError(t, os.Symlink(realDir, symlinkDir))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{symlinkDir},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("symlinked manifest inside scanned directory is protected", func(t *testing.T) {
		baseDir := t.TempDir()
		realManifest := filepath.Join(baseDir, "real-pod.yaml")
		require.NoError(t, os.WriteFile(realManifest, manifestContent, 0o600))

		scanDir := filepath.Join(baseDir, "scan-target")
		require.NoError(t, os.MkdirAll(scanDir, 0o700))
		symlinkManifest := filepath.Join(scanDir, "linked-pod.yaml")
		require.NoError(t, os.Symlink(realManifest, symlinkManifest))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        realManifest,
			InputPatterns: []string{scanDir},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("explicit hidden directory root is checked", func(t *testing.T) {
		baseDir := t.TempDir()
		hiddenDir := filepath.Join(baseDir, ".manifests")
		require.NoError(t, os.MkdirAll(hiddenDir, 0o700))
		manifest := filepath.Join(hiddenDir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{hiddenDir},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("excluded directory path does not block output write", func(t *testing.T) {
		baseDir := t.TempDir()
		ignoredDir := filepath.Join(baseDir, "ignored")
		require.NoError(t, os.MkdirAll(ignoredDir, 0o700))
		outputTarget := filepath.Join(ignoredDir, "report.json")
		require.NoError(t, os.WriteFile(outputTarget, []byte(`{"old":"report"}`), 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        outputTarget,
			InputPatterns: []string{baseDir},
			ExcludePaths:  []string{"ignored"},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		assert.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})
}

func TestGetOutputPrinters_GlobDiscoveryCollision(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	t.Run("glob matching nested manifest rejects output collision", func(t *testing.T) {
		baseDir := t.TempDir()
		manifestsDir := filepath.Join(baseDir, "manifests")
		subDir := filepath.Join(manifestsDir, "sub")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		manifest := filepath.Join(subDir, "deploy.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(manifestsDir, "*.yaml")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("globstar and a literal opening brace reject a deeply nested collision", func(t *testing.T) {
		baseDir := t.TempDir()
		subDir := filepath.Join(baseDir, "group", "app")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		manifest := filepath.Join(subDir, "{draft.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(baseDir, "**", "{draft.yaml")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)
	})

	t.Run("Terraform globs reject hard-linked outputs", func(t *testing.T) {
		cases := []struct {
			name    string
			root    string
			subdir  string
			pattern string
			symlink bool
		}{
			{name: "single directory level", root: "modules", subdir: "app", pattern: "*"},
			{name: "recursive under a literal root", root: "modules[old]", subdir: filepath.Join("group", "app"), pattern: "**"},
			{name: "through a symlinked directory", root: "modules", subdir: "app", pattern: "*", symlink: true},
			{name: "through a symlinked directory with globstar", root: "modules", subdir: "app", pattern: "**", symlink: true},
			{name: "through a symlinked directory and matched child", root: "modules", subdir: filepath.Join("app", "group"), pattern: filepath.Join("*", "group*"), symlink: true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				baseDir := t.TempDir()
				modulesDir := filepath.Join(baseDir, tc.root)
				moduleDir := filepath.Join(modulesDir, tc.subdir)
				if tc.symlink {
					if runtime.GOOS == "windows" {
						t.Skip("skipping symlink tests on windows")
					}
					require.NoError(t, os.MkdirAll(modulesDir, 0o700))
					link, remaining, _ := strings.Cut(tc.subdir, string(filepath.Separator))
					target := filepath.Join(baseDir, "linked-module")
					require.NoError(t, os.MkdirAll(filepath.Join(target, remaining), 0o700))
					require.NoError(t, os.Symlink(target, filepath.Join(modulesDir, link)))
				} else {
					require.NoError(t, os.MkdirAll(moduleDir, 0o700))
				}
				manifest := filepath.Join(moduleDir, "main.tf")
				terraformContent := []byte("locals { example = true }\n")
				require.NoError(t, os.WriteFile(manifest, terraformContent, 0o600))

				output := filepath.Join(baseDir, "report.yaml")
				require.NoError(t, os.Link(manifest, output))
				scanInfo := &cautils.ScanInfo{
					ScanType:      cautils.ScanTypeControl,
					Format:        printer.YamlFormat,
					Output:        output,
					InputPatterns: []string{filepath.Join(modulesDir, tc.pattern, "main.tf")},
				}

				printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
				t.Cleanup(func() { _ = closePrinters(printers...) })
				assert.ErrorContains(t, err, fmt.Sprintf("would overwrite input manifest %q", manifest))
				assert.Nil(t, printers)
				got, err := os.ReadFile(manifest)
				require.NoError(t, err)
				assert.Equal(t, terraformContent, got)

				scanInfo.ExcludePaths = []string{filepath.ToSlash(tc.subdir) + "/"}
				assert.NoError(t, ValidateOutputPrinters(scanInfo))

				if tc.symlink {
					link, _, _ := strings.Cut(filepath.ToSlash(tc.subdir), "/")
					scanInfo.ExcludePaths = []string{link, "!" + link + "/"}
					assert.ErrorContains(t, ValidateOutputPrinters(scanInfo), "would overwrite input manifest")
				}
			})
		}
	})

	t.Run("nested glob honors exclusions for an output manifest", func(t *testing.T) {
		baseDir := t.TempDir()
		subDir := filepath.Join(baseDir, "skip")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		manifest := filepath.Join(subDir, "deploy.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(baseDir, "*", "deploy.yaml")},
			ExcludePaths:  []string{"skip/deploy.yaml"},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		require.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("nested glob with literal unclosed brace allows unrelated existing report destination", func(t *testing.T) {
		baseDir := t.TempDir()
		manifestsDir := filepath.Join(baseDir, "manifests")
		subDir := filepath.Join(manifestsDir, "sub")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(subDir, "{draft.tf"), []byte("locals { example = true }\n"), 0o600))
		out := filepath.Join(baseDir, "out.json")
		require.NoError(t, os.WriteFile(out, []byte("{}"), 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        out,
			InputPatterns: []string{filepath.Join(manifestsDir, "*", "{draft.tf")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		require.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("globstar allows an output under an ordinary matched directory", func(t *testing.T) {
		baseDir := t.TempDir()
		subDir := filepath.Join(baseDir, "group", "app")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		manifest := filepath.Join(subDir, "deploy.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(baseDir, "**", "app")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		require.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("globstar fails closed when discovery cannot read a directory", func(t *testing.T) {
		baseDir := t.TempDir()
		unreadable := filepath.Join(baseDir, "a")
		require.NoError(t, os.Mkdir(unreadable, 0o700))
		require.NoError(t, os.Chmod(unreadable, 0))
		t.Cleanup(func() { require.NoError(t, os.Chmod(unreadable, 0o700)) })
		if _, err := os.ReadDir(unreadable); !os.IsPermission(err) {
			t.Skip("cannot make the directory unreadable")
		}
		manifest := filepath.Join(baseDir, "z", "deploy.yaml")
		require.NoError(t, os.Mkdir(filepath.Dir(manifest), 0o700))
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(baseDir, "**", "*.yaml")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "failed checking output collision")
		assert.Nil(t, printers)
		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)

		scanInfo.ExcludePaths = []string{"a/"}
		printers, err = GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("globstar rejects collision inside a deeply nested chart", func(t *testing.T) {
		baseDir := t.TempDir()
		chartDir := filepath.Join(baseDir, "group", "app", "chart")
		templateDir := filepath.Join(chartDir, "templates")
		require.NoError(t, os.MkdirAll(templateDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), []byte("apiVersion: v2\nname: test-chart\nversion: 0.1.0\n"), 0o600))
		manifest := filepath.Join(templateDir, "deploy.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(baseDir, "**", "chart")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite renderer input")
		assert.Nil(t, printers)
		got, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, got)

		scanInfo.ExcludePaths = []string{"group/app/chart/templates/deploy.yaml"}
		printers, err = GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite renderer input")
		assert.Nil(t, printers)
	})

	t.Run("glob matching directory rejects manifest collision inside matched directory", func(t *testing.T) {
		baseDir := t.TempDir()
		teamDir := filepath.Join(baseDir, "team-alpha")
		require.NoError(t, os.MkdirAll(teamDir, 0o700))
		manifest := filepath.Join(teamDir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{filepath.Join(baseDir, "team-*")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})

	t.Run("glob does not reject non-manifest output file", func(t *testing.T) {
		baseDir := t.TempDir()
		manifestsDir := filepath.Join(baseDir, "manifests")
		require.NoError(t, os.MkdirAll(manifestsDir, 0o700))
		podManifest := filepath.Join(manifestsDir, "pod.yaml")
		require.NoError(t, os.WriteFile(podManifest, manifestContent, 0o600))

		reportFile := filepath.Join(manifestsDir, "results.json")
		require.NoError(t, os.WriteFile(reportFile, []byte(`{"type":"postureReport"}`), 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        reportFile,
			InputPatterns: []string{filepath.Join(baseDir, "manifests", "*")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.NoError(t, err)
		assert.NotEmpty(t, printers)
		_ = closePrinters(printers...)
	})

	t.Run("bare relative glob pattern *.yaml detects nested collision", func(t *testing.T) {
		baseDir := t.TempDir()
		t.Chdir(baseDir)

		subDir := filepath.Join(baseDir, "nested")
		require.NoError(t, os.MkdirAll(subDir, 0o700))
		manifest := filepath.Join(subDir, "deploy.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{"*.yaml"},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite input manifest")
		assert.Nil(t, printers)
	})
}

func TestGetOutputPrinters_ImplicitDefaultOutputSafety(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	for _, tc := range []struct {
		format      string
		defaultFile string
	}{
		{printer.HtmlFormat, "report.html"},
		{printer.PdfFormat, "report.pdf"},
		{printer.MarkdownFormat, "report.md"},
	} {
		t.Run("implicit "+tc.format+" collision with manifest input", func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)

			manifest := tc.defaultFile
			require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

			scanInfo := &cautils.ScanInfo{
				ScanType:      cautils.ScanTypeControl,
				Format:        tc.format,
				Output:        "", // implicit default output destination
				InputPatterns: []string{manifest},
			}

			printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
			require.ErrorContains(t, err, "would overwrite input manifest")
			assert.Nil(t, printers)

			got, err := os.ReadFile(manifest)
			require.NoError(t, err)
			assert.Equal(t, manifestContent, got, "input manifest must be preserved intact")
		})

		t.Run("implicit "+tc.format+" collision with baseline input", func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)

			baselineData := []byte(`{"baseline":"data"}`)
			require.NoError(t, os.WriteFile(tc.defaultFile, baselineData, 0o600))

			scanInfo := &cautils.ScanInfo{
				ScanType: cautils.ScanTypeControl,
				Format:   tc.format,
				Output:   "", // implicit default output destination
				Baseline: tc.defaultFile,
			}

			printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
			require.ErrorContains(t, err, "would overwrite baseline report")
			assert.Nil(t, printers)

			got, err := os.ReadFile(tc.defaultFile)
			require.NoError(t, err)
			assert.Equal(t, baselineData, got, "baseline report must be preserved intact")
		})
	}
}

func TestGetOutputPrinters_MultiFormatSafetyPreservesEarlierWriters(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	dir := t.TempDir()
	existingReport := filepath.Join(dir, "pod.json")
	reportData := []byte(`{"type":"postureReport","priorScan":true}`)
	require.NoError(t, os.WriteFile(existingReport, reportData, 0o600))

	collidingManifest := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(collidingManifest, manifestContent, 0o600))

	// Two formats requested: json and yaml.
	// Output prefix "pod" resolves to "pod.json" and "pod.yaml".
	// "pod.yaml" collides with an input manifest.
	// Both must be validated before ANY writer is opened, ensuring pod.json is not truncated.
	scanInfo := &cautils.ScanInfo{
		ScanType:      cautils.ScanTypeControl,
		Format:        "json,yaml",
		Output:        filepath.Join(dir, "pod"),
		InputPatterns: []string{collidingManifest},
	}

	printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
	require.ErrorContains(t, err, "would overwrite input manifest")
	assert.Nil(t, printers)

	// Existing report must remain intact
	got, readErr := os.ReadFile(existingReport)
	require.NoError(t, readErr)
	assert.Equal(t, reportData, got, "pre-existing report must not be truncated when a sibling format collides")
}

func TestGetOutputPrinters_OutputSafetyFilesystemErrorHandling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping permission error test on windows")
	}

	dir := t.TempDir()
	unreadableDir := filepath.Join(dir, "no-access")
	require.NoError(t, os.Mkdir(unreadableDir, 0o700))
	target := filepath.Join(unreadableDir, "report.json")
	require.NoError(t, os.WriteFile(target, []byte(`{"test":true}`), 0o600))

	// Remove execute/search permissions on parent directory so Stat fails with permission denied
	require.NoError(t, os.Chmod(unreadableDir, 0o000))
	t.Cleanup(func() {
		_ = os.Chmod(unreadableDir, 0o700)
	})

	scanInfo := &cautils.ScanInfo{
		ScanType: cautils.ScanTypeControl,
		Format:   printer.JsonFormat,
		Output:   target,
	}

	printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to verify safety of output path")
	assert.Nil(t, printers)
}

func TestHasKubernetesManifestSignatures_MultiDocumentAndIndentation(t *testing.T) {
	tests := []struct {
		name     string
		data     string
		isJson   bool
		expected bool
	}{
		{
			name:     "single yaml manifest at column 0",
			data:     "apiVersion: v1\nkind: Pod\n",
			expected: true,
		},
		{
			name:     "indented apiVersion in yaml report rawResources must not match",
			data:     "type: postureReport\nrawResources:\n  - object:\n      apiVersion: apps/v1\n      kind: Deployment\n",
			expected: false,
		},
		{
			name:     "multi-document yaml: doc 1 non-manifest, doc 2 valid manifest",
			data:     "# comment\nname: test\n---\napiVersion: v1\nkind: Service\n",
			expected: true,
		},
		{
			name:     "multi-document yaml: doc 1 valid manifest, doc 2 non-manifest",
			data:     "apiVersion: v1\nkind: Service\n---\nname: not-a-manifest\n",
			expected: true,
		},
		{
			name:     "multi-document yaml: split keys across documents must not match",
			data:     "apiVersion: v1\n---\nkind: Pod\n",
			expected: false,
		},
		{
			name:     "json manifest with items list",
			data:     `{"apiVersion":"v1","items":[{"kind":"Pod"}]}`,
			isJson:   true,
			expected: true,
		},
		{
			name:     "json manifest array of objects",
			data:     `[{"apiVersion":"v1","kind":"Pod"}]`,
			isJson:   true,
			expected: true,
		},
		{
			name:     "json scan report without document-level manifest keys",
			data:     `{"type":"postureReport","summaryDetails":{"resources":1}}`,
			isJson:   true,
			expected: false,
		},
		{
			name:     "yaml manifest with line exceeding 64KB bufio.Scanner limit before kind",
			data:     "apiVersion: v1\n# " + strings.Repeat("a", 70*1024) + "\nkind: ConfigMap\n",
			expected: true,
		},
		{
			name:     "yaml manifest with CRLF, >64KB line, and no trailing newline",
			data:     "apiVersion: v1\r\n# " + strings.Repeat("a", 70*1024) + "\r\nkind: ConfigMap",
			expected: true,
		},
		{
			name:     "non-manifest yaml with >64KB line and only indented keys must not match",
			data:     "type: postureReport\nblob: " + strings.Repeat("a", 70*1024) + "\n  apiVersion: v1\n  kind: Pod\n",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, hasKubernetesManifestSignatures([]byte(tt.data), tt.isJson))
		})
	}
}

func TestIsGenuineManifest_Classification(t *testing.T) {
	dir := t.TempDir()

	tfFile := filepath.Join(dir, "main.tf")
	require.NoError(t, os.WriteFile(tfFile, []byte(`resource "kubernetes_pod" "test" {}`), 0o600))
	isManifest, err := isGenuineManifest(tfFile)
	require.NoError(t, err)
	assert.True(t, isManifest, "terraform file should be recognized as a genuine manifest input")

	emptyFile := filepath.Join(dir, "empty.yaml")
	require.NoError(t, os.WriteFile(emptyFile, []byte(""), 0o600))
	isManifest, err = isGenuineManifest(emptyFile)
	require.NoError(t, err)
	assert.False(t, isManifest, "empty file should not be treated as a genuine manifest")

	reportYaml := filepath.Join(dir, "results.yaml")
	require.NoError(t, os.WriteFile(reportYaml, []byte("type: postureReport\nrawResources:\n  - apiVersion: v1\n"), 0o600))
	isManifest, err = isGenuineManifest(reportYaml)
	require.NoError(t, err)
	assert.False(t, isManifest, "yaml posture report should not be treated as a genuine manifest")
}

func TestIsGenuineManifest_RejectsNonRegularAndOversized(t *testing.T) {
	dir := t.TempDir()

	isManifest, err := isGenuineManifest(dir)
	require.NoError(t, err)
	assert.False(t, isManifest, "directory should not be treated as a genuine manifest")

	if runtime.GOOS != "windows" {
		isManifest, err = isGenuineManifest("/dev/null")
		require.NoError(t, err)
		assert.False(t, isManifest, "character device should not be treated as a genuine manifest")
	}

	oversizedYaml := filepath.Join(dir, "large.yaml")
	f, err := os.Create(oversizedYaml)
	require.NoError(t, err)
	_, err = f.WriteAt([]byte("apiVersion: v1\nkind: Pod\n"), cautils.DefaultMaxFileSize+10)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	isManifest, err = isGenuineManifest(oversizedYaml)
	assert.False(t, isManifest)
	assert.ErrorIs(t, err, ErrManifestTooLargeToClassify)
}

func TestValidateScanOutputSafety_RejectsOversizedInputManifestCollision(t *testing.T) {
	dir := t.TempDir()
	oversizedManifest := filepath.Join(dir, "large_manifest.yaml")
	f, err := os.Create(oversizedManifest)
	require.NoError(t, err)
	_, err = f.Write([]byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: large-pod\n"))
	require.NoError(t, err)
	require.NoError(t, f.Truncate(cautils.DefaultMaxFileSize+1024))
	require.NoError(t, f.Close())

	scanInfo := &cautils.ScanInfo{
		FilePath: dir,
	}

	err = validateScanOutputSafety(oversizedManifest, scanInfo, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "would overwrite input manifest")
}

func TestIsPrioritizationScanType(t *testing.T) {
	tests := []struct {
		name cautils.ScanTypes
		want bool
	}{
		{
			name: cautils.ScanTypeCluster,
			want: true,
		},
		{
			name: cautils.ScanTypeRepo,
			want: true,
		},
		{
			name: cautils.ScanTypeImage,
			want: false,
		},
		{
			name: cautils.ScanTypeWorkload,
			want: false,
		},
		{
			name: cautils.ScanTypeFramework,
			want: false,
		},
		{
			name: cautils.ScanTypeControl,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.name), func(t *testing.T) {
			assert.Equal(t, tt.want, isPrioritizationScanType(tt.name))
		})
	}
}

func TestScanContextWorkloadImageCredentialsRequireAuthority(t *testing.T) {
	for _, tc := range []struct {
		name string
		info cautils.ScanInfo
	}{
		{"token without authority", cautils.ScanInfo{ScanImages: true, RegistryToken: "token"}},
		{"username and password with blank authority", cautils.ScanInfo{ScanImages: true, RegistryUsername: "user", RegistryPassword: "pass", RegistryAuthority: " \t "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := (&Kubescape{}).ScanContext(context.Background(), &tc.info, nil)
			require.ErrorIs(t, err, imagescan.ErrRegistryAuthorityMissing)
			assert.Nil(t, result)
		})
	}
}

func TestRegistryCredentialsFromScanInfo(t *testing.T) {
	scanInfo := &cautils.ScanInfo{
		RegistryAuthority: "registry.example.com",
		RegistryUsername:  "user",
		RegistryPassword:  "pass",
		RegistryToken:     "token",
	}

	creds := registryCredentialsFromScanInfo(scanInfo)

	assert.Equal(t, imagescan.RegistryCredentials{
		Authority: "registry.example.com",
		Username:  "user",
		Password:  "pass",
		Token:     "token",
	}, creds)
	assert.Equal(t, imagescan.RegistryCredentials{}, registryCredentialsFromScanInfo(nil))
}

func TestScanSingleImageForwardsRegistryCredentials(t *testing.T) {
	svc := &recordingImageScanService{}
	results := &resultshandling.ResultsHandler{}
	creds := imagescan.RegistryCredentials{
		Authority: "registry.example.com",
		Username:  "user",
		Password:  "pass",
	}

	err := scanSingleImage(context.Background(), "registry.example.com/app:tag", svc, results, nil, creds)

	assert.NoError(t, err)
	assert.Equal(t, "registry.example.com/app:tag", svc.image)
	assert.Equal(t, creds, svc.credentials)
	assert.Len(t, results.ImageScanData, 1)
	assert.Equal(t, "registry.example.com/app:tag", results.ImageScanData[0].Image)
}

func TestScanSingleImageReturnsScannerError(t *testing.T) {
	expectedErr := errors.New("scan failed")
	svc := &recordingImageScanService{registryMappingErr: expectedErr}
	results := &resultshandling.ResultsHandler{}

	err := scanSingleImage(context.Background(), "registry.example.com/app:tag", svc, results, nil, imagescan.RegistryCredentials{})

	assert.ErrorIs(t, err, expectedErr)
	assert.Empty(t, results.ImageScanData)
}

func TestIsAirGappedMode(t *testing.T) {
	tests := []struct {
		name     string
		scanInfo *cautils.ScanInfo
		want     bool
	}{
		{
			name: "not air-gapped with Local flag",
			scanInfo: &cautils.ScanInfo{
				Local: true,
			},
			want: false,
		},
		{
			name: "air-gapped with UseFrom",
			scanInfo: &cautils.ScanInfo{
				UseFrom: []string{"/path/to/policy"},
			},
			want: true,
		},
		{
			name: "not air-gapped with ControlsInputs",
			scanInfo: &cautils.ScanInfo{
				ControlsInputs: "/path/to/controls",
			},
			want: false,
		},
		{
			name: "not air-gapped with UseExceptions",
			scanInfo: &cautils.ScanInfo{
				UseExceptions: "/path/to/exceptions",
			},
			want: false,
		},
		{
			name: "not air-gapped with AttackTracks",
			scanInfo: &cautils.ScanInfo{
				AttackTracks: "/path/to/attack-tracks",
			},
			want: false,
		},
		{
			name:     "not air-gapped - all empty",
			scanInfo: &cautils.ScanInfo{},
			want:     false,
		},
		{
			name: "air-gapped with multiple flags",
			scanInfo: &cautils.ScanInfo{
				Local:   true,
				UseFrom: []string{"/path/to/policy"},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAirGappedMode(tt.scanInfo))
		})
	}
}

func TestGetOutputPrintersDeduplicatesPrettyPrinterFallback(t *testing.T) {
	tests := []struct {
		name        string
		scanType    cautils.ScanTypes
		format      string
		expectedLen int
	}{
		{
			name:        "cluster scan: pretty-printer and invalid format should create single pretty-printer",
			scanType:    cautils.ScanTypeCluster,
			format:      "pretty-printer,abc",
			expectedLen: 1,
		},
		{
			name:        "cluster scan: multiple invalid formats should create single pretty-printer",
			scanType:    cautils.ScanTypeCluster,
			format:      "abc,def,ghi",
			expectedLen: 1,
		},

		{
			name:        "repo scan: pretty-printer and invalid format should create single pretty-printer",
			scanType:    cautils.ScanTypeRepo,
			format:      "pretty-printer,abc",
			expectedLen: 1,
		},
		{
			name:        "repo scan: multiple invalid formats should create single pretty-printer",
			scanType:    cautils.ScanTypeRepo,
			format:      "abc,def,ghi",
			expectedLen: 1,
		},

		{
			name:        "framework scan: pretty-printer and invalid format should create single pretty-printer",
			scanType:    cautils.ScanTypeFramework,
			format:      "pretty-printer,abc",
			expectedLen: 1,
		},
		{
			name:        "framework scan: multiple invalid formats should create single pretty-printer",
			scanType:    cautils.ScanTypeFramework,
			format:      "abc,def,ghi",
			expectedLen: 1,
		},

		{
			name:        "control scan: pretty-printer and invalid format should create single pretty-printer",
			scanType:    cautils.ScanTypeControl,
			format:      "pretty-printer,abc",
			expectedLen: 1,
		},
		{
			name:        "control scan: multiple invalid formats should create single pretty-printer",
			scanType:    cautils.ScanTypeControl,
			format:      "abc,def,ghi",
			expectedLen: 1,
		},

		{
			name:        "workload scan: pretty-printer and invalid format should create single pretty-printer",
			scanType:    cautils.ScanTypeWorkload,
			format:      "pretty-printer,abc",
			expectedLen: 1,
		},
		{
			name:        "workload scan: multiple invalid formats should create single pretty-printer",
			scanType:    cautils.ScanTypeWorkload,
			format:      "abc,def,ghi",
			expectedLen: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &cautils.ScanInfo{
				Format:   tt.format,
				ScanType: tt.scanType,
			}

			got, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")

			assert.NoError(t, err)
			assert.Len(t, got, tt.expectedLen)
		})
	}
}

func TestKubescape_SetContext(t *testing.T) {
	type ctxKey struct{}
	ks := NewKubescape(context.Background())

	newCtx := context.WithValue(context.Background(), ctxKey{}, "sentinel")
	ks.SetContext(newCtx)

	assert.Equal(t, newCtx, ks.Context())
	assert.Equal(t, "sentinel", ks.Context().Value(ctxKey{}))
}

func TestKubescape_SetContextRestoresOriginal(t *testing.T) {
	originalCtx := context.Background()
	ks := NewKubescape(originalCtx)

	timeoutCtx, cancel := context.WithTimeout(originalCtx, time.Minute)
	ks.SetContext(timeoutCtx)
	_, hasDeadline := ks.Context().Deadline()
	assert.True(t, hasDeadline)

	cancel()
	ks.SetContext(originalCtx)
	_, hasDeadline = ks.Context().Deadline()
	assert.False(t, hasDeadline)
}

type streamingCancelMock struct {
	estimateClusterSizeMock
	passedCtx                     context.Context
	apiServerInfo                 *version.Info
	cloudProvider                 string
	providerAtStreamingSetup      string
	apiServerInfoAtStreamingSetup *version.Info
	scanningScopeAtStreamingSetup reporthandling.ScanningScopeType
}

func (m *streamingCancelMock) StreamResourcesBatches(ctx context.Context, sessionObj *cautils.OPASessionObj, scanInfo *cautils.ScanInfo) (<-chan *cautils.ResourceBatch, <-chan error, int, error) {
	m.passedCtx = ctx
	m.providerAtStreamingSetup = sessionObj.Report.ClusterCloudProvider
	m.apiServerInfoAtStreamingSetup = sessionObj.Report.ClusterAPIServerInfo
	m.scanningScopeAtStreamingSetup = cautils.GetScanningScope(sessionObj.Metadata.ContextMetadata)
	batchChan := make(chan *cautils.ResourceBatch, 1)
	errChan := make(chan error, 1)
	batchChan <- cautils.NewResourceBatch(cautils.ClusterScope)
	close(batchChan)
	close(errChan)
	return batchChan, errChan, 0, nil
}

func (m *streamingCancelMock) GetClusterAPIServerInfo(context.Context) *version.Info {
	return m.apiServerInfo
}

func (m *streamingCancelMock) GetCloudProvider() string {
	return m.cloudProvider
}

func (m *streamingCancelMock) Preflight(context.Context, *cautils.OPASessionObj, *cautils.ScanInfo) (*resourcehandler.PreflightResult, error) {
	return nil, nil
}

func TestCollectAndProcessResourcesWithStreaming_InitializesProviderScope(t *testing.T) {
	apiServerInfo := &version.Info{GitVersion: "v1.31.0-eks"}
	mockHandler := &streamingCancelMock{
		apiServerInfo: apiServerInfo,
		cloudProvider: "eks",
	}
	sessionObj := cautils.NewOPASessionObjMock()
	sessionObj.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{
		ContextName: "arn:aws:eks:us-east-1:123456789012:cluster/production",
	}

	err := collectAndProcessResourcesWithStreaming(context.Background(), mockHandler, sessionObj, &cautils.ScanInfo{}, "cluster", "", "", false, time.Second, 3000)

	require.NoError(t, err)
	assert.Same(t, apiServerInfo, sessionObj.Report.ClusterAPIServerInfo)
	assert.Equal(t, "EKS", sessionObj.Report.ClusterCloudProvider)
	require.NotNil(t, sessionObj.Metadata.ContextMetadata.ClusterContextMetadata.CloudMetadata)
	assert.Equal(t, "EKS", mockHandler.providerAtStreamingSetup,
		"cloud provider must be available before streaming starts")
	assert.Same(t, apiServerInfo, mockHandler.apiServerInfoAtStreamingSetup,
		"API server info must be available before streaming starts")
	assert.Equal(t, reporthandling.ScopeCloudEKS, mockHandler.scanningScopeAtStreamingSetup,
		"provider-scoped frameworks must not be filtered from streaming scans")
}

func TestCollectAndProcessResourcesWithStreaming_RequestedControlsScope(t *testing.T) {
	eksControl := reporthandling.Control{ControlID: "C-0225", ScanningScope: &reporthandling.ScanningScope{Matches: []reporthandling.ScanningScopeType{reporthandling.ScopeCloudEKS}}}
	run := func(controls ...reporthandling.Control) (*streamingCancelMock, error) {
		mockHandler := &streamingCancelMock{}
		sessionObj := cautils.NewOPASessionObjMock()
		sessionObj.Metadata.ContextMetadata.ClusterContextMetadata = &reporthandlingv2.ClusterMetadata{}
		sessionObj.Policies = []reporthandling.Framework{{Controls: controls}}
		return mockHandler, collectAndProcessResourcesWithStreaming(context.Background(), mockHandler, sessionObj, &cautils.ScanInfo{}, "cluster", "", "", false, time.Second, 10)
	}

	mockHandler, err := run(eksControl)
	require.ErrorContains(t, err, "none of the requested controls apply")
	require.ErrorContains(t, err, "C-0225 (EKS)")
	assert.Nil(t, mockHandler.passedCtx, "streaming must not start when no requested control applies")

	mockHandler, err = run(eksControl, reporthandling.Control{ControlID: "C-0016"})
	require.NoError(t, err)
	assert.NotNil(t, mockHandler.passedCtx, "streaming must start when one requested control applies")

	manualControl := eksControl
	manualControl.Attributes = map[string]any{reporthandling.ActionRequiredAttribute: string(apis.SubStatusManualReview)}
	mockHandler, err = run(manualControl)
	require.NoError(t, err)
	assert.NotNil(t, mockHandler.passedCtx, "streaming must start for a manual review control, which is reported in every scope")
}

func TestCollectAndProcessResourcesWithStreaming_CancelsProducerContext(t *testing.T) {
	mockHandler := &streamingCancelMock{}
	sessionObj := cautils.NewOPASessionObjMock()
	scanInfo := &cautils.ScanInfo{}

	parentCtx := context.Background()

	_ = collectAndProcessResourcesWithStreaming(parentCtx, mockHandler, sessionObj, scanInfo, "cluster", "", "", false, time.Second, 10)

	require.NotNil(t, mockHandler.passedCtx)
	assert.NoError(t, parentCtx.Err(), "parent context must remain uncanceled")
	assert.Equal(t, context.Canceled, mockHandler.passedCtx.Err(), "derived producer context must be canceled when function returns")
}

func TestGetAllWorkloadImages(t *testing.T) {
	podData := map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]interface{}{
			"name": "test-pod",
		},
		"spec": map[string]interface{}{
			"containers": []interface{}{
				map[string]interface{}{
					"name":  "main-app",
					"image": "app:v1",
				},
			},
			"initContainers": []interface{}{
				map[string]interface{}{
					"name":  "init-setup",
					"image": "init:v1",
				},
			},
			"ephemeralContainers": []interface{}{
				map[string]interface{}{
					"name":  "debug-tool",
					"image": "debug:v1",
				},
			},
		},
	}

	wl := workloadinterface.NewWorkloadObj(podData)
	images, containerErrors := getAllWorkloadImages(wl)

	require.Empty(t, containerErrors)
	assert.Contains(t, images, "app:v1")
	assert.Contains(t, images, "init:v1")
	assert.Contains(t, images, "debug:v1")
	assert.Len(t, images, 3)
}

func TestGetAllWorkloadImagesReturnsGetterErrorsAndPreservesOtherClasses(t *testing.T) {
	tests := []struct {
		name           string
		malformedField string
		containerClass string
		wantImages     []string
	}{
		{
			name:           "regular containers",
			malformedField: "containers",
			containerClass: "containers",
			wantImages:     []string{"init:v1", "debug:v1"},
		},
		{
			name:           "init containers",
			malformedField: "initContainers",
			containerClass: "init containers",
			wantImages:     []string{"app:v1", "debug:v1"},
		},
		{
			name:           "ephemeral containers",
			malformedField: "ephemeralContainers",
			containerClass: "ephemeral containers",
			wantImages:     []string{"app:v1", "init:v1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := map[string]interface{}{
				"containers": []interface{}{
					map[string]interface{}{"name": "main-app", "image": "app:v1"},
				},
				"initContainers": []interface{}{
					map[string]interface{}{"name": "init-setup", "image": "init:v1"},
				},
				"ephemeralContainers": []interface{}{
					map[string]interface{}{"name": "debug-tool", "image": "debug:v1"},
				},
			}
			spec[tt.malformedField] = "not-a-container-list"
			wl := workloadinterface.NewWorkloadObj(map[string]interface{}{
				"apiVersion": "v1",
				"kind":       "Pod",
				"metadata": map[string]interface{}{
					"name":      "malformed",
					"namespace": "image-scan-test",
				},
				"spec": spec,
			})

			images, containerErrors := getAllWorkloadImages(wl)

			assert.ElementsMatch(t, tt.wantImages, images)
			require.Len(t, containerErrors, 1)
			assert.Contains(t, containerErrors[0].Error(), "failed to get "+tt.containerClass)
			assert.Contains(t, containerErrors[0].Error(), "kind: Pod")
			assert.Contains(t, containerErrors[0].Error(), "name: malformed")
			assert.Contains(t, containerErrors[0].Error(), "namespace: image-scan-test")
		})
	}
}

func setupSpanRecorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
	})
	return sr
}

func assertSpansEnded(t *testing.T, sr *tracetest.SpanRecorder, expectedPhases ...string) {
	t.Helper()
	started := sr.Started()
	ended := sr.Ended()

	startedCounts := make(map[string]int)
	for _, s := range started {
		startedCounts[s.Name()]++
	}

	endedCounts := make(map[string]int)
	for _, s := range ended {
		endedCounts[s.Name()]++
		assert.False(t, s.EndTime().IsZero(), "span %q was not ended", s.Name())
	}

	// Every started span (including child spans) must be ended (no leaks)
	assert.Equal(t, startedCounts, endedCounts, "all started spans must be ended (no leaks, no duplicates)")

	// Every expected ScanContext phase must be started and ended exactly once
	for _, phase := range expectedPhases {
		assert.Equalf(t, 1, startedCounts[phase], "phase %q should be started exactly once", phase)
		assert.Equalf(t, 1, endedCounts[phase], "phase %q should be ended exactly once", phase)
	}
}

func findEndedSpan(sr *tracetest.SpanRecorder, name string) sdktrace.ReadOnlySpan {
	for _, s := range sr.Ended() {
		if s.Name() == name {
			return s
		}
	}
	return nil
}

func TestScanContext_SpanLifecycle_OPAError(t *testing.T) {
	sr := setupSpanRecorder(t)
	scanInfo, policyIdentifiers, _ := buildBrokenRuleScanInfo(t)
	// A broken rule no longer fails the scan, so fail it at the OPA stage
	// with a control filter that leaves nothing to scan.
	scanInfo.IncludeControls = "C-DOES-NOT-EXIST"
	ks := NewKubescape(context.Background())

	results, err := ks.ScanContext(context.Background(), scanInfo, policyIdentifiers)
	require.Error(t, err)
	require.NotNil(t, results)

	assertSpansEnded(t, sr, "initialization", "policies", "resources", "opa testing")

	initSpan := findEndedSpan(sr, "initialization")
	policiesSpan := findEndedSpan(sr, "policies")
	require.NotNil(t, initSpan)
	require.NotNil(t, policiesSpan)
	assert.False(t, initSpan.EndTime().After(policiesSpan.StartTime()),
		"initialization must finish before policies start")
}

// TestScanContext_SpanLifecycle_StreamingError is the direct regression test
// for M-05: "scan.go leaks the spanInit when streaming errors". It forces the
// streaming branch (EnableStreaming=true) and causes
// collectAndProcessResourcesWithStreaming to return an error via a control
// filter that leaves nothing to scan (a broken rule no longer fails the
// scan). Before the fix, both spanInit and spanResources were leaked on this
// path.
func TestScanContext_SpanLifecycle_StreamingError(t *testing.T) {
	sr := setupSpanRecorder(t)
	scanInfo, policyIdentifiers, _ := buildBrokenRuleScanInfo(t)
	scanInfo.EnableStreaming = true
	scanInfo.IncludeControls = "C-DOES-NOT-EXIST"
	ks := NewKubescape(context.Background())

	results, err := ks.ScanContext(context.Background(), scanInfo, policyIdentifiers)
	require.Error(t, err, "streaming with a scan-level OPA error must return an error")
	require.NotNil(t, results)

	assertSpansEnded(t, sr, "initialization", "policies", "resources")
}

func TestScanContext_SpanLifecycle_PolicyError(t *testing.T) {
	sr := setupSpanRecorder(t)
	missingPolicy := "missing-" + filepath.Base(t.TempDir())
	scanInfo := &cautils.ScanInfo{
		InputPatterns: []string{"../cautils/testdata/mixed_extensions/pod.yaml"},
		UseFrom:       []string{filepath.Join(t.TempDir(), missingPolicy+".json")},
		Local:         true,
		FrameworkScan: true,
		ScanType:      cautils.ScanTypeFramework,
	}
	scanInfo.Submit.SetBool(false)

	_, err := NewKubescape(context.Background()).ScanContext(context.Background(), scanInfo, cautils.BuildPolicyIdentifiers([]string{missingPolicy}, apisv1.KindFramework))
	require.Error(t, err)

	assertSpansEnded(t, sr, "initialization", "policies")
}

func buildValidRuleScanInfo(t *testing.T) (*cautils.ScanInfo, []cautils.PolicyIdentifier) {
	t.Helper()
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(`apiVersion: v1
kind: Pod
metadata:
  name: valid-pod
  namespace: default
`), 0o600))

	rule := reporthandling.PolicyRule{
		Rule: `package armo_builtins

deny[msga] {
	false
	msga := {}
}
`,
		RuleLanguage: reporthandling.RegoLanguage,
		Match: []reporthandling.RuleMatchObjects{{
			APIGroups:   []string{""},
			APIVersions: []string{"v1"},
			Resources:   []string{"Pod"},
		}},
	}
	rule.Name = "valid-rule"
	control := reporthandling.Control{ControlID: "C-VALID", BaseScore: 5, Rules: []reporthandling.PolicyRule{rule}}
	control.Name = "valid-control"
	framework := reporthandling.Framework{Controls: []reporthandling.Control{control}}
	framework.Name = "valid-framework"
	frameworkBytes, err := json.Marshal(framework)
	require.NoError(t, err)
	frameworkPath := filepath.Join(dir, "framework.json")
	require.NoError(t, os.WriteFile(frameworkPath, frameworkBytes, 0o600))
	controlsInputsPath := filepath.Join(dir, "controls-inputs.json")
	require.NoError(t, os.WriteFile(controlsInputsPath, []byte(`{"probe":["value"]}`), 0o600))
	exceptionsPath := filepath.Join(dir, "exceptions.json")
	require.NoError(t, os.WriteFile(exceptionsPath, []byte(`[]`), 0o600))
	attackTracksPath := filepath.Join(dir, "attack-tracks.json")
	require.NoError(t, os.WriteFile(attackTracksPath, []byte(`[]`), 0o600))

	scanInfo := &cautils.ScanInfo{
		UseFrom:          []string{frameworkPath},
		ControlsInputs:   controlsInputsPath,
		UseExceptions:    exceptionsPath,
		AttackTracks:     attackTracksPath,
		InputPatterns:    []string{manifestPath},
		Local:            true,
		FrameworkScan:    true,
		ScanType:         cautils.ScanTypeFramework,
		OmitRawResources: true,
	}
	scanInfo.Submit.SetBool(false)

	policyIdentifiers := []cautils.PolicyIdentifier{{
		Identifier: framework.Name,
		Kind:       apisv1.KindFramework,
	}}
	return scanInfo, policyIdentifiers
}

func TestScanContext_SpanLifecycle_Success(t *testing.T) {
	sr := setupSpanRecorder(t)
	scanInfo, policyIdentifiers := buildValidRuleScanInfo(t)
	ks := NewKubescape(context.Background())

	results, err := ks.ScanContext(context.Background(), scanInfo, policyIdentifiers)
	require.NoError(t, err)
	require.NotNil(t, results)

	assertSpansEnded(t, sr, "initialization", "policies", "resources", "opa testing")

	initSpan := findEndedSpan(sr, "initialization")
	resourcesSpan := findEndedSpan(sr, "resources")
	require.NotNil(t, initSpan)
	require.NotNil(t, resourcesSpan)
	assert.True(t, !initSpan.EndTime().After(resourcesSpan.StartTime()), "initialization must finish before resource collection starts")
	assert.Nil(t, findEndedSpan(sr, "prioritization"), "prioritization span should not run when disabled")
}

func TestScanContext_SpanLifecycle_SuccessWithPrioritization(t *testing.T) {
	sr := setupSpanRecorder(t)
	scanInfo, policyIdentifiers := buildValidRuleScanInfo(t)
	scanInfo.PrintAttackTree = true // exercises the prioritization span branch
	ks := NewKubescape(context.Background())

	results, err := ks.ScanContext(context.Background(), scanInfo, policyIdentifiers)
	require.NoError(t, err)
	require.NotNil(t, results)

	assertSpansEnded(t, sr, "initialization", "policies", "resources", "opa testing", "prioritization")

	initSpan := findEndedSpan(sr, "initialization")
	resourcesSpan := findEndedSpan(sr, "resources")
	prioSpan := findEndedSpan(sr, "prioritization")
	require.NotNil(t, initSpan)
	require.NotNil(t, resourcesSpan)
	require.NotNil(t, prioSpan)
	assert.True(t, !initSpan.EndTime().After(resourcesSpan.StartTime()), "initialization must finish before resource collection starts")
	assert.True(t, !resourcesSpan.EndTime().After(prioSpan.StartTime()), "resources must finish before prioritization starts")
}

func TestValidateOutputPrinters_OutputSafetyCollision(t *testing.T) {
	manifestContent := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: nginx\n")

	t.Run("validates collision without creating or opening output files", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{manifest},
		}

		err := ValidateOutputPrinters(scanInfo)
		require.ErrorContains(t, err, "would overwrite input manifest")

		content, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, content, "input manifest must be preserved byte-for-byte")
	})

	t.Run("succeeds for safe non-colliding output without creating file", func(t *testing.T) {
		dir := t.TempDir()
		manifest := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))
		safeOutput := filepath.Join(dir, "results.yaml")

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        safeOutput,
			InputPatterns: []string{manifest},
		}

		err := ValidateOutputPrinters(scanInfo)
		require.NoError(t, err)

		// ValidateOutputPrinters must not create the output file
		assert.NoFileExists(t, safeOutput, "ValidateOutputPrinters must not open or create output files")
	})

	t.Run("literal manifest named with scheme prefix like file:pod.yaml detects collision", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("literal colon filenames are not supported on Windows")
		}
		dir := t.TempDir()
		t.Chdir(dir)
		manifest := "file:pod.yaml"
		require.NoError(t, os.WriteFile(manifest, manifestContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.YamlFormat,
			Output:        manifest,
			InputPatterns: []string{manifest},
		}

		err := ValidateOutputPrinters(scanInfo)
		require.ErrorContains(t, err, "would overwrite input manifest")

		content, err := os.ReadFile(manifest)
		require.NoError(t, err)
		assert.Equal(t, manifestContent, content, "input manifest must be preserved byte-for-byte")
	})

	t.Run("both literal prefixed file and underlying archive exist detects collision", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("literal colon filenames are not supported on Windows")
		}
		dir := t.TempDir()
		t.Chdir(dir)
		literalPrefixed := "docker-archive:image.tar.json"
		underlyingArchive := "image.tar.json"
		archiveContent := []byte("tar-content")
		require.NoError(t, os.WriteFile(literalPrefixed, []byte("dummy-prefixed-file"), 0o600))
		require.NoError(t, os.WriteFile(underlyingArchive, archiveContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeImage,
			Format:        printer.JsonFormat,
			Output:        underlyingArchive,
			InputPatterns: []string{literalPrefixed},
		}

		err := ValidateOutputPrinters(scanInfo)
		require.ErrorContains(t, err, "would overwrite input image")

		content, err := os.ReadFile(underlyingArchive)
		require.NoError(t, err)
		assert.Equal(t, archiveContent, content, "underlying archive must be preserved byte-for-byte")
	})
}

func TestScanImageContext_EarlyValidationRejectsCollisionBeforeScan(t *testing.T) {
	var scanServiceInitCalled, scanWorkCalled bool
	origOnInit := onBeforeImageScanServiceInit
	origOnJobs := onBeforeImageScanJobs
	onBeforeImageScanServiceInit = func() {
		scanServiceInitCalled = true
	}
	onBeforeImageScanJobs = func() {
		scanWorkCalled = true
	}
	t.Cleanup(func() {
		onBeforeImageScanServiceInit = origOnInit
		onBeforeImageScanJobs = origOnJobs
	})

	t.Run("docker-archive collision aborts before scanner initialization or scan work", func(t *testing.T) {
		scanServiceInitCalled = false
		scanWorkCalled = false

		tmpDir := t.TempDir()
		archiveFile := filepath.Join(tmpDir, "image.tar.json")
		archiveContent := []byte("dummy-tar-archive-content")
		require.NoError(t, os.WriteFile(archiveFile, archiveContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			Format: printer.JsonFormat,
			Output: archiveFile,
		}
		imgScanInfo := &ksmetav1.ImageScanInfo{
			Images: []string{"docker-archive:" + archiveFile},
		}

		ks := NewKubescape(context.Background())
		exceeds, err := ks.ScanImageContext(context.Background(), imgScanInfo, scanInfo)
		assert.False(t, exceeds)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "would overwrite input image")

		// Assert that collision validation precedes scanner initialization and scan work
		assert.False(t, scanServiceInitCalled, "image scanner initialization must not be invoked for colliding output")
		assert.False(t, scanWorkCalled, "image scan work must not be invoked for colliding output")

		// Ensure the archive was preserved and not truncated
		content, readErr := os.ReadFile(archiveFile)
		require.NoError(t, readErr)
		assert.Equal(t, archiveContent, content, "colliding archive file must not be modified or truncated")
	})

	t.Run("singularity selector resolves to underlying file and aborts before scan", func(t *testing.T) {
		scanServiceInitCalled = false
		scanWorkCalled = false

		tmpDir := t.TempDir()
		sifFile := filepath.Join(tmpDir, "image.sif.json")
		sifContent := []byte("dummy-sif-content")
		require.NoError(t, os.WriteFile(sifFile, sifContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			Format: printer.JsonFormat,
			Output: sifFile,
		}
		imgScanInfo := &ksmetav1.ImageScanInfo{
			Images: []string{"singularity:" + sifFile},
		}

		ks := NewKubescape(context.Background())
		exceeds, err := ks.ScanImageContext(context.Background(), imgScanInfo, scanInfo)
		assert.False(t, exceeds)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "would overwrite input image")

		assert.False(t, scanServiceInitCalled, "image scanner initialization must not be invoked for colliding output")
		assert.False(t, scanWorkCalled, "image scan work must not be invoked for colliding output")

		content, readErr := os.ReadFile(sifFile)
		require.NoError(t, readErr)
		assert.Equal(t, sifContent, content, "colliding singularity sif file must not be modified or truncated")
	})

	t.Run("preserves existing non-empty InputPatterns while adding image targets", func(t *testing.T) {
		scanServiceInitCalled = false
		scanWorkCalled = false

		tmpDir := t.TempDir()
		archiveFile := filepath.Join(tmpDir, "image.tar.json")
		archiveContent := []byte("dummy-tar-archive-content")
		require.NoError(t, os.WriteFile(archiveFile, archiveContent, 0o600))

		scanInfo := &cautils.ScanInfo{
			Format:        printer.JsonFormat,
			Output:        archiveFile,
			InputPatterns: []string{"existing-manifest.yaml"},
		}
		imgScanInfo := &ksmetav1.ImageScanInfo{
			Images: []string{"docker-archive:" + archiveFile},
		}

		ks := NewKubescape(context.Background())
		exceeds, err := ks.ScanImageContext(context.Background(), imgScanInfo, scanInfo)
		assert.False(t, exceeds)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "would overwrite input image")

		assert.False(t, scanServiceInitCalled)
		assert.False(t, scanWorkCalled)

		// Assert existing patterns were retained
		assert.Contains(t, scanInfo.InputPatterns, "existing-manifest.yaml", "pre-existing input patterns must be preserved")
	})
}

func TestScan_NilScanInfoReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	res, err := ks.Scan(nil, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized scan parameters")
	assert.Nil(t, res)
}

func TestScanContext_NilScanInfoReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	res, err := ks.ScanContext(context.Background(), nil, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized scan parameters")
	assert.Nil(t, res)

	var nilKS *Kubescape
	res, err = nilKS.ScanContext(context.Background(), nil, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized scan parameters")
	assert.Nil(t, res)
}

func TestCheckDirectoryCollision_SymlinkedRootRespectsExclusions(t *testing.T) {
	baseDir := t.TempDir()
	targetDir := filepath.Join(baseDir, "real-manifests")
	excludedDir := filepath.Join(targetDir, "excluded")
	require.NoError(t, os.MkdirAll(excludedDir, 0o700))

	manifest := filepath.Join(excludedDir, "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\n"), 0o600))

	linkDir := filepath.Join(baseDir, "link-manifests")
	if err := os.Symlink(targetDir, linkDir); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}

	destInfo, err := os.Stat(manifest)
	require.NoError(t, err)

	t.Run("exclude-path excludes files under symlinked scan root", func(t *testing.T) {
		scanInfo := &cautils.ScanInfo{
			ExcludePaths: []string{"excluded/"},
			NoIgnoreFile: true,
		}
		err := checkDirectoryCollision(linkDir, scanInfo, destInfo, manifest, nil, false)
		assert.NoError(t, err)
	})

	t.Run(".kubescapeignore excludes files under symlinked scan root", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(targetDir, cautils.IgnoreFileName), []byte("excluded/\n"), 0o600))
		scanInfo := &cautils.ScanInfo{}
		err := checkDirectoryCollision(linkDir, scanInfo, destInfo, manifest, nil, false)
		assert.NoError(t, err)
	})
}
func TestIsGenuineManifest_Helmignore(t *testing.T) {
	dir := t.TempDir()
	helmignore := filepath.Join(dir, ".helmignore")
	require.NoError(t, os.WriteFile(helmignore, []byte("charts/\n"), 0o600))

	isManifest, err := isGenuineManifest(helmignore)
	require.NoError(t, err)
	assert.True(t, isManifest)
}
func TestGetOutputPrinters_OutputSafetyRejectsHelmignoreOverwrite(t *testing.T) {
	helmignoreContent := []byte("charts/\n*.tmp\n")
	manifestContent := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\ndata:\n  key: value\n")

	t.Run("hardlink alias in scanned directory", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src")
		require.NoError(t, os.MkdirAll(src, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(src, ".helmignore"), helmignoreContent, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(src, "cm.yaml"), manifestContent, 0o600))

		output := filepath.Join(dir, "out.json")
		require.NoError(t, os.Link(filepath.Join(src, ".helmignore"), output))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        output,
			InputPatterns: []string{src},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite")
		assert.Nil(t, printers)

		got, err := os.ReadFile(filepath.Join(src, ".helmignore"))
		require.NoError(t, err)
		assert.Equal(t, helmignoreContent, got)
	})

	t.Run("nested globstar with symlinked output", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink test skipped on Windows")
		}
		dir := t.TempDir()
		chartDir := filepath.Join(dir, "group", "app", "chart")
		require.NoError(t, os.MkdirAll(chartDir, 0o755))
		helmignorePath := filepath.Join(chartDir, ".helmignore")
		require.NoError(t, os.WriteFile(helmignorePath, helmignoreContent, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(chartDir, "cm.yaml"), manifestContent, 0o600))

		output := filepath.Join(dir, "out.json")
		require.NoError(t, os.Symlink(helmignorePath, output))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        output,
			InputPatterns: []string{filepath.Join(dir, "**", ".helmignore")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite")
		assert.Nil(t, printers)

		got, err := os.ReadFile(helmignorePath)
		require.NoError(t, err)
		assert.Equal(t, helmignoreContent, got)
	})

	t.Run("fixed-depth nested glob through symlinked directory with hardlink output", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink directory test skipped on Windows")
		}
		dir := t.TempDir()
		realDir := filepath.Join(dir, "real")
		appsDir := filepath.Join(dir, "apps")
		require.NoError(t, os.MkdirAll(realDir, 0o755))
		require.NoError(t, os.MkdirAll(appsDir, 0o755))
		helmignorePath := filepath.Join(realDir, ".helmignore")
		require.NoError(t, os.WriteFile(helmignorePath, helmignoreContent, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(realDir, "cm.yaml"), manifestContent, 0o600))
		require.NoError(t, os.Symlink(realDir, filepath.Join(appsDir, "chart-link")))

		output := filepath.Join(dir, "out.json")
		require.NoError(t, os.Link(helmignorePath, output))

		scanInfo := &cautils.ScanInfo{
			ScanType:      cautils.ScanTypeControl,
			Format:        printer.JsonFormat,
			Output:        output,
			InputPatterns: []string{filepath.Join(appsDir, "*", ".helmignore")},
		}

		printers, err := GetOutputPrinters(scanInfo, context.Background(), "test-cluster")
		require.ErrorContains(t, err, "would overwrite")
		assert.Nil(t, printers)

		got, err := os.ReadFile(helmignorePath)
		require.NoError(t, err)
		assert.Equal(t, helmignoreContent, got)
	})
}

func TestPreflightError(t *testing.T) {
	allowed := resourcehandler.GVRCheck{GVR: "/v1/pods", Allowed: true}
	denied := resourcehandler.GVRCheck{GVR: "/v1/nodes"}
	errored := resourcehandler.GVRCheck{GVR: "/v1/namespaces", Errored: true, Reason: "connection refused"}
	tests := []struct {
		name    string
		checks  []resourcehandler.GVRCheck
		wantErr string
	}{
		{name: "everything can be listed", checks: []resourcehandler.GVRCheck{allowed, allowed}},
		{name: "no checks", checks: nil},
		{name: "a denial fails", checks: []resourcehandler.GVRCheck{allowed, denied}, wantErr: "dry-run: 1 required resource type(s) cannot be listed with the current credentials"},
		{name: "a denial is reported before unchecked types", checks: []resourcehandler.GVRCheck{denied, errored}, wantErr: "dry-run: 1 required resource type(s) cannot be listed with the current credentials"},
		{name: "some unchecked types still pass", checks: []resourcehandler.GVRCheck{allowed, errored}},
		{name: "nothing checked fails", checks: []resourcehandler.GVRCheck{errored, errored}, wantErr: "dry-run: none of the 2 required resource type(s) could be checked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := preflightError(&resourcehandler.PreflightResult{Checks: tt.checks})
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.wantErr)
		})
	}
}
