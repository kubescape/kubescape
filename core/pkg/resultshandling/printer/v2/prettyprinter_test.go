package printer

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsPrintSeparatorType(t *testing.T) {
	tests := []struct {
		name     string
		expected bool
		scanType cautils.ScanTypes
	}{
		{
			name:     "cluster scan",
			scanType: cautils.ScanTypeCluster,
			expected: false,
		},
		{
			name:     "repo scan",
			scanType: cautils.ScanTypeRepo,
			expected: false,
		},
		{
			name:     "workload scan",
			scanType: cautils.ScanTypeWorkload,
			expected: false,
		},
		{
			name:     "control scan",
			scanType: cautils.ScanTypeControl,
			expected: true,
		},
		{
			name:     "framework scan",
			scanType: cautils.ScanTypeFramework,
			expected: true,
		},
		{
			name:     "image scan",
			scanType: cautils.ScanTypeImage,
			expected: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := isPrintSeparatorType(test.scanType)
			if got != test.expected {
				t.Errorf("%s failed - expected %t, got %t", test.name, test.expected, got)
			}
		})
	}
}

// newTestPrettyPrinterFile creates a PrettyPrinter backed by a temp file and
// returns the printer and a teardown function that reads and removes the file.
func newTestPrettyPrinterFile(t *testing.T) (*PrettyPrinter, func() string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "pp-test-*.txt")
	require.NoError(t, err)
	// Some tests never call the reader. Close before TempDir cleanup on Windows.
	t.Cleanup(func() { _ = f.Close() })
	pp := &PrettyPrinter{writer: f}
	return pp, func() string {
		data, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		return string(data)
	}
}

// TestPrintScanCoverage_PartialOnlyRendered verifies that a ScanCoverage with
// only PartialGVRPulls (no whole-GVR failures) is still rendered. Prior to the
// fix, the early-return guard checked only FailedGVRPulls and
// NotEvaluatedControls, so a partial-only scan produced no CLI output at all.
func TestPrintScanCoverage_PartialOnlyRendered(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)

	coverage := cautils.ScanCoverage{
		PartialGVRPulls: []cautils.PartialGVRPull{
			{GVR: "/v1/pods", Selector: "metadata.namespace=prod", Error: "forbidden for prod"},
		},
	}
	pp.printScanCoverage(coverage)

	out := read()
	assert.Contains(t, out, "Scan Coverage Warning", "header must appear for partial-only coverage")
	assert.Contains(t, out, "/v1/pods", "GVR must appear in output")
	assert.Contains(t, out, "metadata.namespace=prod", "selector must appear in output")
	assert.Contains(t, out, "incomplete data", "incomplete-data notice must appear")
}

// TestPrintScanCoverage_CleanScanNoOutput verifies no output is produced when
// the coverage struct is completely empty.
func TestPrintScanCoverage_CleanScanNoOutput(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)
	pp.printScanCoverage(cautils.ScanCoverage{})
	assert.Empty(t, read())
}

// TestPrintScanCoverage_AllSectionsRendered verifies that when all three
// coverage fields are populated, all three sections appear in the output.
func TestPrintScanCoverage_AllSectionsRendered(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)

	coverage := cautils.ScanCoverage{
		FailedGVRPulls: []cautils.FailedGVRPull{
			{GVR: "rbac.authorization.k8s.io/v1/clusterroles", Error: "forbidden"},
		},
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{ControlID: "C-0001", MissingGVRs: []string{"rbac.authorization.k8s.io/v1/clusterroles"}},
		},
		PartialGVRPulls: []cautils.PartialGVRPull{
			{GVR: "/v1/pods", Selector: "metadata.namespace=prod", Error: "forbidden for prod"},
		},
	}
	pp.printScanCoverage(coverage)

	out := read()
	assert.True(t, strings.Count(out, "Scan Coverage Warning") == 1, "exactly one header")
	assert.Contains(t, out, "clusterroles")
	assert.Contains(t, out, "C-0001")
	assert.Contains(t, out, "/v1/pods")
}

// TestPrintScanCoverage_VacuousFrameworksOnlyRendered verifies that a
// ScanCoverage with only VacuousFrameworks (no GVR or policy failures) is
// still rendered, and the framework name appears in the warning.
func TestPrintScanCoverage_VacuousFrameworksOnlyRendered(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)

	coverage := cautils.ScanCoverage{
		VacuousFrameworks: []string{"istio-security"},
	}
	pp.printScanCoverage(coverage)

	out := read()
	assert.Contains(t, out, "Scan Coverage Warning", "header must appear for vacuous-framework-only coverage")
	assert.Contains(t, out, "istio-security", "framework name must appear in output")
}

func TestSetWriter_Pretty(t *testing.T) {
	sourceTreeArtifact := "customFilename.txt"
	require.NoFileExists(t, sourceTreeArtifact, "test setup requires no leftover output file in the package directory")

	tests := []struct {
		name       string
		outputFile string
		expected   string
	}{
		{
			name:       "Output file name doesn't contain any extension",
			outputFile: "customFilename",
			expected:   "customFilename.txt",
		},
		{
			name:       "Output file name contains .txt",
			outputFile: "customFilename.txt",
			expected:   "customFilename.txt",
		},
		{
			name:       "Output file name is empty",
			outputFile: "",
			expected:   "/dev/stdout",
		},
		{
			name:       "Output file is os.DevNull",
			outputFile: os.DevNull,
			expected:   os.DevNull,
		},
	}

	ctx := context.Background()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.outputFile != "" && tt.outputFile != os.DevNull {
				tmpDir := t.TempDir()
				tt.outputFile = filepath.Join(tmpDir, tt.outputFile)
				tt.expected = filepath.Join(tmpDir, tt.expected)
			}
			pp := NewPrettyPrinter(false, "v2", false, cautils.ViewTypes("control"), cautils.ScanTypes("cluster"), []string{}, "", false, false)

			pp.SetWriter(ctx, tt.outputFile)
			if tt.outputFile != "" && tt.outputFile != os.DevNull {
				t.Cleanup(func() { _ = pp.writer.Close() })
			}
			assert.Equal(t, tt.expected, pp.writer.Name())
		})
	}

	assert.NoFileExists(t, sourceTreeArtifact)
}

// TestPrintGroupedResource_ResourceNameWithPercentVerbs guards against a
// regression where a resource-derived line was passed as the format argument
// to cautils.SimpleDisplay instead of as a %s value: a workload name
// containing %-verbs (reachable from an untrusted scanned manifest) was
// silently corrupted by fmt's format-string interpretation instead of being
// printed literally.
func TestPrintGroupedResource_ResourceNameWithPercentVerbs(t *testing.T) {
	f, err := os.CreateTemp("", "print-grouped-resource")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	name := "my-deployment-%s-%d-leaked"
	resource := workloadinterface.NewBaseObject(map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name": name,
		},
	})

	pp := &PrettyPrinter{writer: f}
	pp.printGroupedResource("", "", []WorkloadSummary{{resource: resource}})

	f.Seek(0, 0)
	got, err := io.ReadAll(f)
	if err != nil {
		panic(err)
	}

	assert.Contains(t, string(got), name, "resource name must be printed literally, not interpreted as a format string")
}

const controlViewEnvVarPath = "spec.template.spec.containers[0].env[1].name"

func controlViewAssistedRemediationSession() *cautils.OPASessionObj {
	resource := workloadinterface.NewBaseObject(map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      "checkout-api",
			"namespace": "prod",
		},
		"spec": map[string]interface{}{
			"template": map[string]interface{}{
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name": "api",
							"env": []interface{}{
								map[string]interface{}{"name": "LOG_LEVEL", "value": "debug"},
								map[string]interface{}{"name": "DB_PASSWORD", "value": "s3cret"},
							},
						},
					},
				},
			},
		},
	})
	resourceID := resource.GetID()

	ctrl := &reportsummary.ControlSummary{
		ControlID:   "C-0012",
		Name:        "Applications credentials in configuration files",
		Description: "Secrets should not be in env vars",
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, resourceID)

	session := cautils.NewOPASessionObjMock()
	session.AllResources[resourceID] = resource
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID: resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-0012",
				Name:      "Applications credentials in configuration files",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
					{Paths: []armotypes.PosturePaths{{ReviewPath: controlViewEnvVarPath}}},
				},
			},
		},
	}
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				"C-0012": *ctrl,
			},
		},
	}
	return session
}

func newControlViewPrettyPrinter(t *testing.T, verbose bool) (*PrettyPrinter, func() string) {
	t.Helper()
	pp, read := newTestPrettyPrinterFile(t)
	pp.viewType = cautils.ControlViewType
	pp.verboseMode = verbose
	pp.mainPrinter = &recordingMainPrinter{}
	return pp, read
}

const (
	controlViewEnvValuePath = "spec.template.spec.containers[0].env[1].value"
	controlViewEnvSecret    = "s3cret"
)

func controlViewEnvValueSession() *cautils.OPASessionObj {
	session := controlViewAssistedRemediationSession()
	var resourceID string
	for id := range session.AllResources {
		resourceID = id
	}
	result := session.ResourcesResult[resourceID]
	result.AssociatedControls[0].ResourceAssociatedRules[0].Paths = []armotypes.PosturePaths{
		{ReviewPath: controlViewEnvVarPath},
		{ReviewPath: controlViewEnvValuePath},
	}
	session.ResourcesResult[resourceID] = result
	return session
}

func controlViewWorkload(name string) (workloadinterface.IMetadata, string) {
	resource := workloadinterface.NewBaseObject(map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": "prod",
		},
		"spec": map[string]interface{}{
			"hostPID":     true,
			"hostNetwork": true,
			"template": map[string]interface{}{
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{
							"name": "api",
							"env": []interface{}{
								map[string]interface{}{"name": "LOG_LEVEL", "value": "debug"},
								map[string]interface{}{"name": "DB_PASSWORD", "value": controlViewEnvSecret},
							},
						},
					},
				},
			},
		},
	})
	return resource, resource.GetID()
}

func controlViewMixedStatusSession() *cautils.OPASessionObj {
	failedRes, failedID := controlViewWorkload("failed-deploy")
	passedRes, passedID := controlViewWorkload("passed-deploy")
	skippedRes, skippedID := controlViewWorkload("skipped-deploy")

	ctrl := &reportsummary.ControlSummary{
		ControlID:  "C-0012",
		Name:       "Applications credentials in configuration files",
		StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, failedID)
	ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusPassed}, passedID)
	ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusSkipped}, skippedID)

	assoc := func(status apis.ScanningStatus, path string) resourcesresults.ResourceAssociatedControl {
		return resourcesresults.ResourceAssociatedControl{
			ControlID: "C-0012",
			Name:      "Applications credentials in configuration files",
			Status:    apis.StatusInfo{InnerStatus: status},
			ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
				{Paths: []armotypes.PosturePaths{{ReviewPath: path}}},
			},
		}
	}

	session := cautils.NewOPASessionObjMock()
	session.AllResources[failedID] = failedRes
	session.AllResources[passedID] = passedRes
	session.AllResources[skippedID] = skippedRes
	session.ResourcesResult[failedID] = resourcesresults.Result{
		ResourceID:         failedID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{assoc(apis.StatusFailed, controlViewEnvVarPath)},
	}
	session.ResourcesResult[passedID] = resourcesresults.Result{
		ResourceID:         passedID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{assoc(apis.StatusPassed, "spec.hostPID")},
	}
	session.ResourcesResult[skippedID] = resourcesresults.Result{
		ResourceID:         skippedID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{assoc(apis.StatusSkipped, "spec.hostNetwork")},
	}
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{"C-0012": *ctrl},
		},
	}
	return session
}

// TestActionPrint_ControlViewVerboseIncludesAssistedRemediationPaths is the
// #1737 control-view gap: --view=control -v listed Kind/Name only, so an
// auditor could not tell which env var C-0012 matched.
func TestActionPrint_ControlViewVerboseIncludesAssistedRemediationPaths(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, true)
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewAssistedRemediationSession(), nil))

	out := read()
	assert.Contains(t, out, "checkout-api")
	assert.Contains(t, out, controlViewEnvVarPath+" (current: DB_PASSWORD)")
}

// TestActionPrint_ControlViewNonVerboseOmitsAssistedRemediationPaths keeps
// default control-view output as Kind/Name only. Paths are -v, not a new -E.
func TestActionPrint_ControlViewNonVerboseOmitsAssistedRemediationPaths(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewAssistedRemediationSession(), nil))

	out := read()
	assert.Contains(t, out, "checkout-api")
	assert.NotContains(t, out, controlViewEnvVarPath)
}

// TestActionPrint_ControlViewVerboseDoesNotLeakEnvValue is the showSecrets
// blocker: C-0012's env .value path must not print the plaintext credential
// on --view=control -v unless --show-secrets is set.
func TestActionPrint_ControlViewVerboseDoesNotLeakEnvValue(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, true)
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewEnvValueSession(), nil))

	out := read()
	assert.Contains(t, out, controlViewEnvVarPath+" (current: DB_PASSWORD)")
	assert.NotContains(t, out, controlViewEnvSecret)
	assert.Contains(t, out, controlViewEnvValuePath+" (current: "+redactedValue+")")
}

func TestActionPrint_ControlViewShowSecretsPrintsEnvValue(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, true)
	pp.showSecrets = true
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewEnvValueSession(), nil))

	out := read()
	assert.Contains(t, out, controlViewEnvValuePath+" (current: "+controlViewEnvSecret+")")
}

func TestActionPrint_ControlViewVerboseOmitsRemediationOnPassedAndSkipped(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, true)
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewMixedStatusSession(), nil))

	out := read()
	assert.Contains(t, out, "failed-deploy")
	assert.Contains(t, out, controlViewEnvVarPath)
	assert.Contains(t, out, "passed-deploy")
	assert.Contains(t, out, "skipped-deploy")
	assert.NotContains(t, out, "spec.hostPID")
	assert.NotContains(t, out, "spec.hostNetwork")
}

// --show-evidence was threaded to the printer by #3220 and then never read on
// the control view: printResources gated the evidence on verboseMode alone, so
// `kubescape scan -E --view control` produced byte-identical output to a bare
// scan. The tests below pin the flag's own behaviour, independent of -v.

// TestActionPrint_ControlViewShowEvidenceIncludesPathsWithoutVerbose is the
// RED->GREEN case: it fails on the old verboseMode-only condition.
func TestActionPrint_ControlViewShowEvidenceIncludesPathsWithoutVerbose(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	pp.showEvidence = true
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewAssistedRemediationSession(), nil))

	out := read()
	assert.Contains(t, out, "checkout-api")
	assert.Contains(t, out, controlViewEnvVarPath+" (current: DB_PASSWORD)")
}

// TestActionPrint_ControlViewShowEvidenceKeepsPassedResourcesHidden separates
// the two flags. --verbose widens *which* resources are listed; --show-evidence
// deepens what is shown about a failed one. -E must not start listing passing
// resources, which would change the output of every control that has any.
func TestActionPrint_ControlViewShowEvidenceKeepsPassedResourcesHidden(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	pp.showEvidence = true
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewMixedStatusSession(), nil))

	out := read()
	assert.Contains(t, out, "failed-deploy")
	assert.Contains(t, out, controlViewEnvVarPath)
	assert.NotContains(t, out, "passed-deploy")
}

func TestPrettyPrinter_ActionPrint_NilReport(t *testing.T) {
	pp, _ := newControlViewPrettyPrinter(t, false)
	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := pp.ActionPrint(context.Background(), session, nil)
		assert.NoError(t, err)
	})
}

// TestActionPrint_ControlViewShowEvidenceDoesNotLeakEnvValue guards the new
// route into evidence output. -E reaches attachAssistedRemediation without -v
// now, so the C-0012 plaintext credential must still be redacted on that route.
func TestActionPrint_ControlViewShowEvidenceDoesNotLeakEnvValue(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	pp.showEvidence = true
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewEnvValueSession(), nil))

	out := read()
	assert.NotContains(t, out, controlViewEnvSecret)
	assert.Contains(t, out, controlViewEnvValuePath+" (current: "+redactedValue+")")
}

// TestActionPrint_ControlViewShowSecretsWithoutVerbose confirms --show-secrets
// still opts back in on the -E route, matching its behaviour under -v.
func TestActionPrint_ControlViewShowSecretsWithoutVerbose(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	pp.showEvidence = true
	pp.showSecrets = true
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewEnvValueSession(), nil))

	out := read()
	assert.Contains(t, out, controlViewEnvValuePath+" (current: "+controlViewEnvSecret+")")
}

// TestActionPrint_ResourceViewShowEvidenceRendersTableWithoutVerbose covers the
// second unread site. resourceTable is the one place that already consulted
// showEvidence, but it sat behind --verbose, so the evidence column it builds
// was unreachable unless -v was passed too.
func TestActionPrint_ResourceViewShowEvidenceRendersTableWithoutVerbose(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	pp.viewType = cautils.ResourceViewType
	pp.showEvidence = true
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewAssistedRemediationSession(), nil))

	out := read()
	assert.Contains(t, out, "checkout-api")
	assert.Contains(t, out, controlViewEnvVarPath)
}

// TestActionPrint_ResourceViewDefaultStillPrintsNoTable keeps the default
// unchanged: neither -v nor -E means no resource table, exactly as before.
func TestActionPrint_ResourceViewDefaultStillPrintsNoTable(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, false)
	pp.viewType = cautils.ResourceViewType
	require.NoError(t, pp.ActionPrint(context.Background(), controlViewAssistedRemediationSession(), nil))

	assert.NotContains(t, read(), "checkout-api")
}

func TestPrintGroupedResources_DeterministicNamespaceOrder(t *testing.T) {
	workloads := map[string][]WorkloadSummary{
		"Namespace zebra": {},
		"Namespace alpha": {},
		"Namespace beta":  {},
		"Namespace gamma": {},
	}

	for i := 0; i < 20; i++ {
		pp, read := newTestPrettyPrinterFile(t)
		pp.printGroupedResources(workloads)
		out := read()

		idxAlpha := strings.Index(out, "Namespace alpha")
		idxBeta := strings.Index(out, "Namespace beta")
		idxGamma := strings.Index(out, "Namespace gamma")
		idxZebra := strings.Index(out, "Namespace zebra")

		require.True(t, idxAlpha >= 0 && idxBeta >= 0 && idxGamma >= 0 && idxZebra >= 0)
		assert.True(t, idxAlpha < idxBeta, "alpha must appear before beta")
		assert.True(t, idxBeta < idxGamma, "beta must appear before gamma")
		assert.True(t, idxGamma < idxZebra, "gamma must appear before zebra")
	}
}

func TestActionPrint_WorkloadScanNilSingleResourceScanDoesNotPanic(t *testing.T) {
	pp, read := newControlViewPrettyPrinter(t, true)
	pp.scanType = cautils.ScanTypeWorkload
	pp.SetMainPrinter()

	session := controlViewAssistedRemediationSession()
	session.SingleResourceScan = nil

	require.NoError(t, pp.ActionPrint(context.Background(), session, nil))
	out := read()
	assert.Contains(t, out, "Workload security posture overview")
	assert.Contains(t, out, "In this overview, Kubescape shows you a summary")
}

// captureLog redirects the shared logger to a temp file for the duration of
// fn and returns everything written to it, so tests can assert on log
// content instead of just "it didn't panic".
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	buf, err := os.CreateTemp(t.TempDir(), "log-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = buf.Close() })
	prev := logger.L().GetWriter()
	logger.L().SetWriter(buf)
	t.Cleanup(func() { logger.L().SetWriter(prev) })

	fn()

	require.NoError(t, buf.Sync())
	b, err := os.ReadFile(buf.Name())
	require.NoError(t, err)
	return string(b)
}

func TestActionPrint_PrettyPrinter_LogsOutputFileForImageScan(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)
	pp.scanType = cautils.ScanTypeImage
	pp.SetMainPrinter()

	imageScanData := []cautils.ImageScanData{{Image: "nginx:latest"}}
	log := captureLog(t, func() {
		err := pp.ActionPrint(context.Background(), nil, imageScanData)
		require.NoError(t, err)
	})

	assert.Contains(t, log, "Scan results saved")
	assert.Contains(t, log, pp.writer.Name())
	assert.NotEmpty(t, read())
}

func TestActionPrint_PrettyPrinter_LogsOutputFileAfterCombinedScan(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)
	pp.scanType = cautils.ScanTypeCluster
	pp.SetMainPrinter()

	session := controlViewAssistedRemediationSession()
	imageScanData := []cautils.ImageScanData{{Image: "nginx:latest"}}

	log := captureLog(t, func() {
		err := pp.ActionPrint(context.Background(), session, imageScanData)
		require.NoError(t, err)
	})

	assert.Equal(t, 1, strings.Count(log, "Scan results saved"))
	assert.Contains(t, log, pp.writer.Name())
	assert.NotEmpty(t, read())
}

func TestActionPrint_PrettyPrinter_StdoutDoesNotLogOutputFile(t *testing.T) {
	pp := NewPrettyPrinter(false, "v2", false, cautils.ControlViewType, cautils.ScanTypeImage, nil, "", false, false)
	require.NoError(t, pp.SetWriter(context.Background(), os.Stdout.Name()))

	imageScanData := []cautils.ImageScanData{{Image: "nginx:latest"}}
	log := captureLog(t, func() {
		err := pp.ActionPrint(context.Background(), nil, imageScanData)
		require.NoError(t, err)
	})

	assert.NotContains(t, log, "Scan results saved")
}

func TestActionPrint_PrettyPrinter_NoDataDoesNotLogOutputFile(t *testing.T) {
	pp, _ := newTestPrettyPrinterFile(t)
	pp.scanType = cautils.ScanTypeCluster
	pp.SetMainPrinter()

	log := captureLog(t, func() {
		err := pp.ActionPrint(context.Background(), nil, nil)
		require.NoError(t, err)
	})

	assert.NotContains(t, log, "Scan results saved")
}

func TestPrettyPrinter_printResults_NilSafety(t *testing.T) {
	pp, _ := newTestPrettyPrinterFile(t)

	t.Run("nil summary does not panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			pp.printResults(nil, nil, nil, [][]string{{"C-0001"}})
		})
	})

	t.Run("missing control in summary does not panic", func(t *testing.T) {
		summary := &reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{},
		}
		assert.NotPanics(t, func() {
			pp.printResults(summary, nil, nil, [][]string{{"C-9999"}})
		})
	})
}

func TestPrettyPrinter_printSummary_NilSafety(t *testing.T) {
	pp, _ := newTestPrettyPrinterFile(t)

	t.Run("nil controlSummary does not panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			pp.printSummary(nil)
		})
	})

	t.Run("controlSummary with nil NumberOfResources does not panic", func(t *testing.T) {
		mock := &mockNilResourcesControlSummary{
			ControlSummary: reportsummary.ControlSummary{
				ControlID: "C-0001",
				Name:      "test-control",
			},
		}
		assert.NotPanics(t, func() {
			pp.printSummary(mock)
		})
	})
}

func TestPrettyPrinter_printTitle_NilSafety(t *testing.T) {
	pp, _ := newTestPrettyPrinterFile(t)

	t.Run("nil controlSummary does not panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			pp.printTitle(nil)
		})
	})

	t.Run("controlSummary with nil Status does not panic", func(t *testing.T) {
		ctrl := &reportsummary.ControlSummary{
			ControlID: "C-0001",
			Name:      "test-control",
		}
		assert.NotPanics(t, func() {
			pp.printTitle(ctrl)
		})
	})
}

func TestPrettyPrinter_NilReceiverSafety(t *testing.T) {
	var pp *PrettyPrinter

	assert.NotPanics(t, func() {
		pp.PrintNextSteps()
	})

	assert.NotPanics(t, func() {
		err := pp.PrintImageScan(nil)
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		err := pp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		err := pp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := pp.SetWriter(context.Background(), "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "printer is nil")
	})

	assert.NotPanics(t, func() {
		pp.SetKubeconfig("test-config")
		pp.SetAnonymized(true)
		pp.SetMainPrinter()
		pp.Score(100)
	})
}

func TestPrettyPrinter_UninitializedMainPrinter_PrintNextSteps(t *testing.T) {
	pp := NewPrettyPrinter(false, "v2", false, cautils.ControlViewType, cautils.ScanTypeCluster, nil, "", false, false)
	pp.mainPrinter = nil

	assert.NotPanics(t, func() {
		pp.PrintNextSteps()
	})

	assert.NotPanics(t, func() {
		err := pp.PrintImageScan(nil)
		assert.NoError(t, err)
	})
}

func TestPrettyPrinter_NewPrettyPrinter_InitializesMainPrinter(t *testing.T) {
	pp := NewPrettyPrinter(false, "v2", false, cautils.ControlViewType, cautils.ScanTypeCluster, nil, "", false, false)
	assert.NotNil(t, pp.mainPrinter)
	assert.NotPanics(t, func() {
		pp.PrintNextSteps()
	})
}

func TestPrettyPrinter_PrintNextSteps_NilWriter(t *testing.T) {
	pp := NewPrettyPrinter(false, "v2", false, cautils.ControlViewType, cautils.ScanTypeCluster, nil, "", false, false)
	pp.writer = nil
	assert.NotPanics(t, func() {
		pp.PrintNextSteps()
	})
}

func TestPrettyPrinter_ImageScan_CaseInsensitiveFixedState(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "pp-image-fixedstate-*.txt")
	require.NoError(t, err)

	pp := NewPrettyPrinter(true, "v2", false, cautils.ControlViewType, cautils.ScanTypeImage, nil, "", false, false)
	pp.writer = f
	pp.SetMainPrinter()

	imageScanData := []cautils.ImageScanData{
		{
			Image: "nginx:1.25",
			Matches: match.NewMatches(
				mdImageMatch("CVE-2026-0001", "High", "openssl", "3.0.0", vulnerability.FixState(" Fixed "), "3.0.1", "3.0.2"),
				mdImageMatch("CVE-2026-0002", "Low", "zlib", "1.2.11", vulnerability.FixState(" Wont-Fix ")),
			),
		},
	}

	require.NoError(t, pp.ActionPrint(context.Background(), nil, imageScanData))
	require.NoError(t, f.Close())
	data, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	out := string(data)
	t.Logf("generated pretty image scan output:\n%s", out)

	assert.Contains(t, out, "3.0.1,3.0.2")
	assert.Contains(t, out, "Wont-Fix")
}

// TestPrintScanCoverage_DegradationStatesTheActualFallback pins that a failed
// exception load does not claim bundled defaults were served: the scan applies
// no exceptions in that path, and an operator must not think a replacement set
// was used.
func TestPrintScanCoverage_DegradationStatesTheActualFallback(t *testing.T) {
	t.Run("exceptions are dropped", func(t *testing.T) {
		pp, read := newTestPrettyPrinterFile(t)
		pp.printScanCoverage(cautils.ScanCoverage{
			PolicyDegradations: []cautils.PolicyDegradation{
				{Component: "exceptions", Reason: `invalid exception: unknown field "resource"`},
			},
		})

		out := read()
		assert.Contains(t, out, "could not be loaded")
		assert.Contains(t, out, `unknown field "resource"`, "the parse error must stay visible")
		assert.Contains(t, out, "no exceptions were applied")
		assert.NotContains(t, out, "bundled defaults")
	})

	t.Run("control inputs fall back to bundled defaults", func(t *testing.T) {
		pp, read := newTestPrettyPrinterFile(t)
		pp.printScanCoverage(cautils.ScanCoverage{
			PolicyDegradations: []cautils.PolicyDegradation{
				{Component: "controlInputs", Reason: "forbidden"},
			},
		})

		out := read()
		assert.Contains(t, out, "bundled default configuration")
		assert.Contains(t, out, "forbidden")
	})
}

// TestPrintScanCoverage_DegradationUsesTheRecordedFallback pins that the
// warning reports the fallback the source recorded. An exceptions degradation
// can mean cached exceptions stayed active, so it must not always claim that
// none were applied.
func TestPrintScanCoverage_DegradationUsesTheRecordedFallback(t *testing.T) {
	pp, read := newTestPrettyPrinterFile(t)
	pp.printScanCoverage(cautils.ScanCoverage{
		PolicyDegradations: []cautils.PolicyDegradation{
			{
				Component: "exceptions",
				Reason:    "failed to fetch from GitHub, loaded from local cache",
				Fallback:  "loaded from local cache",
			},
		},
	})

	out := read()
	assert.Contains(t, out, "exceptions: failed to fetch from GitHub, loaded from local cache (loaded from local cache)")
	assert.NotContains(t, out, "no exceptions were applied")
	assert.NotContains(t, out, "bundled defaults")
}
