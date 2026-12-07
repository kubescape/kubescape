package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/fixhandler"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- fixture helpers ------------------------------------------------------
//
// Ported from core/pkg/fixhandler/unfixed_test.go, whose equivalents are
// unexported and therefore cannot be imported.

func remediationFailedRuleWithFix(path, value string) resourcesresults.ResourceAssociatedRule {
	return resourcesresults.ResourceAssociatedRule{
		Name:   "rule-" + path,
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{FixPath: armotypes.FixPath{Path: path, Value: value}},
		},
	}
}

// remediationFailedRuleNoFix is a failed rule carrying a FailedPath but no
// FixPath — the shape that has no deterministic fix and must surface in
// unfixed_controls rather than being silently dropped.
func remediationFailedRuleNoFix() resourcesresults.ResourceAssociatedRule {
	return resourcesresults.ResourceAssociatedRule{
		Name:   "rule-no-fix",
		Status: apis.StatusFailed,
		Paths: []armotypes.PosturePaths{
			{FailedPath: "spec.hostNetwork"},
		},
	}
}

func remediationFailedControl(id, name string, rules ...resourcesresults.ResourceAssociatedRule) resourcesresults.ResourceAssociatedControl {
	return resourcesresults.ResourceAssociatedControl{
		ControlID:               id,
		Name:                    name,
		Status:                  apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: rules,
	}
}

// remediationResource builds a reporthandling.Resource backed by the local YAML
// file <baseDir>/<filename>. documentIndex is encoded into sourcePath because
// that is how the fixhandler locates the document to patch.
func remediationResource(baseDir, filename, kind, name string, documentIndex int) *reporthandling.Resource {
	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
		"spec": map[string]any{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath(filename + ":" + strconv.Itoa(documentIndex))

	return &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeYaml, Path: baseDir},
	}
}

// remediationReport wraps resources and controls into the Directory-target
// PostureReport shape NewFixHandler accepts.
func remediationReport(baseDir string, res *reporthandling.Resource, controls ...resourcesresults.ResourceAssociatedControl) *reporthandlingv2.PostureReport {
	return &reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{
				ScanningTarget: reporthandlingv2.Directory,
			},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
					BasePath: baseDir,
				},
			},
		},
		Results: []resourcesresults.Result{
			{
				ResourceID:         res.GetID(),
				RawResource:        res,
				AssociatedControls: controls,
			},
		},
		Resources: []reporthandling.Resource{*res},
	}
}

// stubScanOutcome replaces the scan seam with a canned outcome so the test runs
// fully offline, and restores it afterwards.
func stubScanOutcome(t *testing.T, outcome *iacScanOutcome) {
	t.Helper()
	orig := iacScanReportFn
	t.Cleanup(func() { iacScanReportFn = orig })
	iacScanReportFn = func(s *KubescapeMcpserver, ctx context.Context, path string, ids []string) (*iacScanOutcome, error) {
		return outcome, nil
	}
}

// stubScanReport is the common case: a healthy, non-degraded scan.
func stubScanReport(t *testing.T, report *reporthandlingv2.PostureReport) {
	t.Helper()
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	stubScanOutcome(t, &iacScanOutcome{ReportJSON: raw})
}

// countTempReports counts the staged report files the remediation flow creates,
// so a test can prove none were left behind.
func countTempReports(t *testing.T) int {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(os.TempDir(), "kubescape-mcp-remediation-*.json"))
	require.NoError(t, err)
	return len(matches)
}

func callApplyRemediation(t *testing.T, ksServer *KubescapeMcpserver, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := ksServer.CallTool(context.Background(), "apply_remediation", args)
	require.NoError(t, err)
	require.NotNil(t, res)
	return res
}

const deploymentNoSecurityContext = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx
`

// --- 1. happy path --------------------------------------------------------

func TestApplyRemediation_SingleFilePatchesWithoutTouchingDisk(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployment.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(deploymentNoSecurityContext), 0o600))

	res := remediationResource(dir, "deployment.yaml", "Deployment", "demo", 0)
	stubScanReport(t, remediationReport(dir, res,
		remediationFailedControl("C-0013", "Non-root containers",
			remediationFailedRuleWithFix("spec.template.spec.securityContext.runAsNonRoot", "true"),
		),
	))

	before := countTempReports(t)
	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "C-0013",
	})
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))

	require.Len(t, resp.Files, 1)
	assert.Equal(t, fixture, resp.Files[0].FilePath)
	assert.Contains(t, resp.Files[0].PatchedYAML, "runAsNonRoot: true")
	assert.NotEmpty(t, resp.Files[0].AppliedExpressions)
	assert.Equal(t, 1, resp.FixedControlInstances)

	// The dry-run guarantee: the file on disk is byte-identical to before.
	after, err := os.ReadFile(fixture)
	require.NoError(t, err)
	assert.Equal(t, deploymentNoSecurityContext, string(after),
		"apply_remediation must never modify the file on disk")

	assert.Equal(t, before, countTempReports(t), "staged report file was leaked")
}

// --- 2. argument validation ----------------------------------------------

func TestApplyRemediation_ArgumentValidation(t *testing.T) {
	ksServer := &KubescapeMcpserver{}

	t.Run("missing path", func(t *testing.T) {
		result := callApplyRemediation(t, ksServer, map[string]any{"control_ids": "C-0013"})
		assert.True(t, result.IsError)
		assert.Contains(t, toolResultText(t, result), "path argument is required")
	})

	t.Run("blank path", func(t *testing.T) {
		result := callApplyRemediation(t, ksServer, map[string]any{"path": "   ", "control_ids": "C-0013"})
		assert.True(t, result.IsError)
		assert.Contains(t, toolResultText(t, result), "path argument is required")
	})

	t.Run("missing control_ids", func(t *testing.T) {
		result := callApplyRemediation(t, ksServer, map[string]any{"path": "/some/path"})
		assert.True(t, result.IsError)
		assert.Contains(t, toolResultText(t, result), "control_ids")
	})
}

// --- 3. scan failure propagates ------------------------------------------

func TestApplyRemediation_ScanFailurePropagates(t *testing.T) {
	orig := iacScanReportFn
	t.Cleanup(func() { iacScanReportFn = orig })
	iacScanReportFn = func(s *KubescapeMcpserver, ctx context.Context, path string, ids []string) (*iacScanOutcome, error) {
		return nil, fmt.Errorf("policy download exploded")
	}

	before := countTempReports(t)
	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        "/some/path",
		"control_ids": "C-0013",
	})

	assert.True(t, result.IsError)
	assert.Contains(t, toolResultText(t, result), "policy download exploded")
	assert.Equal(t, before, countTempReports(t), "staged report file was leaked on the error path")
}

// --- 4. nothing fixable ---------------------------------------------------

func TestApplyRemediation_NoFixableControlsReportsUnfixed(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployment.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(deploymentNoSecurityContext), 0o600))

	res := remediationResource(dir, "deployment.yaml", "Deployment", "demo", 0)
	stubScanReport(t, remediationReport(dir, res,
		remediationFailedControl("C-0041", "HostNetwork access", remediationFailedRuleNoFix()),
	))

	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "C-0041",
	})
	require.False(t, result.IsError, "a control with no auto-fix must not be an error: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))

	assert.Empty(t, resp.Files, "nothing was fixable, so no patched files")
	assert.Equal(t, 0, resp.FixedControlInstances)
	require.NotEmpty(t, resp.UnfixedControls, "the agent must be told which controls it may not guess at")
	assert.Equal(t, "C-0041", resp.UnfixedControls[0].ControlID)
	assert.NotEmpty(t, resp.UnfixedControls[0].Reason)
}

// --- 4b. degraded scan must not silently drop a requested control ---------

// TestApplyRemediation_DegradedScanSurfacesSkippedControl covers the review
// finding: when rule processing partially fails, a requested control can be
// dropped before it is ever evaluated. It then appears in neither files nor the
// fixhandler's unfixed list, leaving the caller unable to distinguish "passed"
// from "silently skipped".
func TestApplyRemediation_DegradedScanSurfacesSkippedControl(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployment.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(deploymentNoSecurityContext), 0o600))

	// The report only accounts for C-0013. C-0041 was requested but never
	// evaluated, so it appears nowhere in the report.
	res := remediationResource(dir, "deployment.yaml", "Deployment", "demo", 0)
	report := remediationReport(dir, res,
		remediationFailedControl("C-0013", "Non-root containers",
			remediationFailedRuleWithFix("spec.template.spec.securityContext.runAsNonRoot", "true"),
		),
	)
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	stubScanOutcome(t, &iacScanOutcome{
		ReportJSON: raw,
		Degraded:   true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{ControlID: "C-0041", Reason: "control evaluation timed out"},
		},
	})

	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "C-0013,C-0041",
	})
	require.False(t, result.IsError, "a degraded scan is still a usable result: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))

	assert.True(t, resp.Degraded, "a degraded scan must be visible to the caller")

	// C-0013 was evaluated and fixed.
	require.Len(t, resp.Files, 1)
	assert.Contains(t, resp.Files[0].PatchedYAML, "runAsNonRoot: true")

	// C-0041 must not vanish.
	var found *fixhandler.UnfixedControl
	for i := range resp.UnfixedControls {
		if resp.UnfixedControls[i].ControlID == "C-0041" {
			found = &resp.UnfixedControls[i]
		}
	}
	require.NotNil(t, found, "an unevaluated control must surface in unfixed_controls, not vanish")
	assert.Contains(t, found.Reason, "timed out", "the caller should be told why it was skipped")

	// A control the scan did evaluate must not be reported as skipped.
	for _, uc := range resp.UnfixedControls {
		assert.NotEqual(t, "C-0013", uc.ControlID, "an evaluated control must not be flagged unaddressed")
	}
}

// TestApplyRemediation_EvaluatedPassingControlIsNotFlagged guards the opposite
// error: a control present in the report that simply produced no fix genuinely
// passed, and must not be reported as skipped.
func TestApplyRemediation_EvaluatedPassingControlIsNotFlagged(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployment.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(deploymentNoSecurityContext), 0o600))

	res := remediationResource(dir, "deployment.yaml", "Deployment", "demo", 0)
	report := remediationReport(dir, res,
		remediationFailedControl("C-0013", "Non-root containers",
			remediationFailedRuleWithFix("spec.template.spec.securityContext.runAsNonRoot", "true"),
		),
	)
	// C-0999 was requested and evaluated; it passed, so it has no result entry
	// but does appear in the summary.
	report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0999": reportsummary.ControlSummary{ControlID: "C-0999"},
	}
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	stubScanOutcome(t, &iacScanOutcome{ReportJSON: raw})

	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "C-0013,C-0999",
	})
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))

	assert.False(t, resp.Degraded)
	for _, uc := range resp.UnfixedControls {
		assert.NotEqual(t, "C-0999", uc.ControlID,
			"a control the scan evaluated and passed must not be reported as skipped")
	}
}

// TestApplyRemediation_NotEvaluatedWinsOverSeededSummary covers the overlap
// case: ConvertFrameworksToSummaryDetails seeds SummaryDetails.Controls with
// every in-scope control before evaluation, so a control can be present in the
// report (here with a skipped status) *and* be listed in ScanCoverage as never
// evaluated. ScanCoverage must win, and its specific reason must survive —
// otherwise the control silently disappears from the response.
func TestApplyRemediation_NotEvaluatedWinsOverSeededSummary(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployment.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(deploymentNoSecurityContext), 0o600))

	res := remediationResource(dir, "deployment.yaml", "Deployment", "demo", 0)
	report := remediationReport(dir, res,
		remediationFailedControl("C-0013", "Non-root containers",
			remediationFailedRuleWithFix("spec.template.spec.securityContext.runAsNonRoot", "true"),
		),
	)
	// C-0041 is seeded into the summary with a skipped status, exactly as a real
	// scan would, while ScanCoverage reports it was never evaluated.
	report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		"C-0041": reportsummary.ControlSummary{
			ControlID:  "C-0041",
			StatusInfo: apis.StatusInfo{InnerStatus: apis.StatusSkipped},
		},
	}
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	stubScanOutcome(t, &iacScanOutcome{
		ReportJSON: raw,
		Degraded:   true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{ControlID: "C-0041", Reason: "control evaluation timed out", MissingGVRs: []string{"apps/v1/deployments"}},
		},
	})

	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "C-0013,C-0041",
	})
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))

	var found *fixhandler.UnfixedControl
	for i := range resp.UnfixedControls {
		if resp.UnfixedControls[i].ControlID == "C-0041" {
			found = &resp.UnfixedControls[i]
		}
	}
	require.NotNil(t, found,
		"a control present in the seeded summary but listed as not-evaluated must still surface")
	assert.Contains(t, found.Reason, "timed out",
		"the control-specific coverage reason must be preserved, not replaced by the generic one")
	assert.Contains(t, found.Reason, "apps/v1/deployments",
		"missing resource types should be carried through to the caller")
}

// TestApplyRemediation_ControlIDMatchingIsCaseInsensitive guards the diff
// against a false "skipped" verdict when the caller lowercases the ID, since
// parseControlIDs only trims.
func TestApplyRemediation_ControlIDMatchingIsCaseInsensitive(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployment.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(deploymentNoSecurityContext), 0o600))

	res := remediationResource(dir, "deployment.yaml", "Deployment", "demo", 0)
	stubScanReport(t, remediationReport(dir, res,
		remediationFailedControl("C-0013", "Non-root containers",
			remediationFailedRuleWithFix("spec.template.spec.securityContext.runAsNonRoot", "true"),
		),
	))

	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "c-0013",
	})
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))
	assert.Empty(t, resp.UnfixedControls, "lowercase c-0013 must match the report's C-0013")
}

// --- 5. multi-document file ----------------------------------------------

const twoDocumentDeployments = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: first
  namespace: default
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: second
  namespace: default
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx
`

func TestApplyRemediation_MultiDocumentPatchesOnlyTargetDocument(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join(dir, "deployments.yaml")
	require.NoError(t, os.WriteFile(fixture, []byte(twoDocumentDeployments), 0o600))

	// documentIndex 1 -> the fix expression is scoped with select(di==1).
	res := remediationResource(dir, "deployments.yaml", "Deployment", "second", 1)
	stubScanReport(t, remediationReport(dir, res,
		remediationFailedControl("C-0013", "Non-root containers",
			remediationFailedRuleWithFix("spec.template.spec.securityContext.runAsNonRoot", "true"),
		),
	))

	ksServer := &KubescapeMcpserver{}
	result := callApplyRemediation(t, ksServer, map[string]any{
		"path":        fixture,
		"control_ids": "C-0013",
	})
	require.False(t, result.IsError, "unexpected tool error: %s", toolResultText(t, result))

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))
	require.Len(t, resp.Files, 1)

	patched := resp.Files[0].PatchedYAML
	assert.Equal(t, 1, strings.Count(patched, "runAsNonRoot: true"),
		"exactly one document may be patched")

	docs := strings.Split(patched, "\n---")
	require.Len(t, docs, 2, "both documents must survive the patch")
	assert.NotContains(t, docs[0], "runAsNonRoot", "document 0 must be untouched")
	assert.Contains(t, docs[1], "runAsNonRoot: true", "document 1 is the target")
}

// --- 6. tool registration -------------------------------------------------

func TestCreateRemediationTools_RegistersApplyRemediation(t *testing.T) {
	ksServer := &KubescapeMcpserver{s: server.NewMCPServer("kubescape-test", "test")}
	require.NotPanics(t, func() { createRemediationTools(ksServer) })

	message, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	require.NoError(t, err)
	raw, err := json.Marshal(ksServer.s.HandleMessage(context.Background(), message))
	require.NoError(t, err)

	var listed struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Properties map[string]any `json:"properties"`
					Required   []string       `json:"required"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &listed))

	var found bool
	for _, tool := range listed.Result.Tools {
		if tool.Name != "apply_remediation" {
			continue
		}
		found = true
		assert.Contains(t, tool.InputSchema.Properties, "path")
		assert.Contains(t, tool.InputSchema.Properties, "report_path")
		assert.Contains(t, tool.InputSchema.Properties, "base_path")
		assert.Contains(t, tool.InputSchema.Properties, "control_ids")
		assert.Contains(t, tool.InputSchema.Properties, "skip_control_ids")
		// path and report_path are alternatives, so neither can be required by
		// the schema; the handler enforces that exactly one is given.
		assert.NotContains(t, tool.InputSchema.Required, "path")
		assert.NotContains(t, tool.InputSchema.Required, "report_path")
		assert.Contains(t, tool.InputSchema.Required, "control_ids")
		assert.NotContains(t, tool.InputSchema.Required, "skip_control_ids")
	}
	assert.True(t, found, "apply_remediation was not registered")
}

func TestApplyRemediation_SkipControlIDsPrecedence(t *testing.T) {
	tmpDir := t.TempDir()
	manifestName := "deployment.yaml"
	manifestPath := filepath.Join(tmpDir, manifestName)
	originalYAML := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx
  namespace: default
spec:
  template:
    spec:
      containers:
      - name: nginx
        image: nginx:1.14.2
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(originalYAML), 0600))

	resObj := remediationResource(tmpDir, manifestName, "Deployment", "nginx", 0)
	ruleSkip := remediationFailedRuleWithFix("spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", "true")
	ctrlSkip := remediationFailedControl("C-0013", "readOnlyRootFilesystem", ruleSkip)
	ruleKeep := remediationFailedRuleWithFix("spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation", "false")
	ctrlKeep := remediationFailedControl("C-0017", "allowPrivilegeEscalation", ruleKeep)
	report := remediationReport(tmpDir, resObj, ctrlSkip, ctrlKeep)

	reportBytes, err := json.Marshal(report)
	require.NoError(t, err)
	reportPath := filepath.Join(tmpDir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, reportBytes, 0600))

	ksServer := &KubescapeMcpserver{s: server.NewMCPServer("kubescape-test", "test"), workspaceDir: tmpDir}
	registerTools(ksServer)

	// skip_control_ids wins over control_ids (including shortened IDs like "c-13")
	// and must not report skipped controls as unaddressed.
	res := callApplyRemediation(t, ksServer, map[string]any{
		"report_path":      "report.json",
		"base_path":        tmpDir,
		"control_ids":      []any{"C-0013", "C-0017"},
		"skip_control_ids": []any{"c-13"},
	})
	require.False(t, res.IsError)

	var resp remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &resp))
	require.Len(t, resp.Files, 1)
	assert.Contains(t, resp.Files[0].PatchedYAML, "allowPrivilegeEscalation: false")
	assert.NotContains(t, resp.Files[0].PatchedYAML, "readOnlyRootFilesystem")
	assert.Empty(t, resp.UnfixedControls)

	// A requested, skipped control absent from the report must not surface in
	// UnfixedControls or Items.
	reportOnlyKeep := remediationReport(tmpDir, resObj, ctrlKeep)
	onlyKeepBytes, err := json.Marshal(reportOnlyKeep)
	require.NoError(t, err)
	onlyKeepPath := filepath.Join(tmpDir, "report-only-keep.json")
	require.NoError(t, os.WriteFile(onlyKeepPath, onlyKeepBytes, 0600))

	resAbsent := callApplyRemediation(t, ksServer, map[string]any{
		"report_path":      "report-only-keep.json",
		"base_path":        tmpDir,
		"control_ids":      []any{"C-0013", "C-0017"},
		"skip_control_ids": []any{"c-13"},
	})
	require.False(t, resAbsent.IsError)

	var respAbsent remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, resAbsent)), &respAbsent))
	assert.Empty(t, respAbsent.UnfixedControls)
	for _, item := range respAbsent.Items {
		assert.NotEqual(t, "C-0013", normalizeControlID(item.Control.ID))
	}

	// Comma-containing array elements in skip_control_ids must behave
	// consistently with separate elements.
	resComma := callApplyRemediation(t, ksServer, map[string]any{
		"report_path":      "report.json",
		"base_path":        tmpDir,
		"control_ids":      []any{"C-0013", "C-0017"},
		"skip_control_ids": []any{"c-13, c-17"},
	})
	require.False(t, resComma.IsError)
	var respComma remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, resComma)), &respComma))
	assert.Empty(t, respComma.Files)
	assert.Empty(t, respComma.UnfixedControls)

	// Literal short ID in the report ("C-13") must also be skipped when
	// both control_ids and skip_control_ids specify "C-13".
	shortReport := remediationReport(tmpDir, resObj, remediationFailedControl("C-13", "readOnlyRootFilesystem", ruleSkip), ctrlKeep)
	shortBytes, err := json.Marshal(shortReport)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "short-report.json"), shortBytes, 0600))
	resShort := callApplyRemediation(t, ksServer, map[string]any{
		"report_path":      "short-report.json",
		"base_path":        tmpDir,
		"control_ids":      []any{"C-13", "C-0017"},
		"skip_control_ids": []any{"C-13"},
	})
	require.False(t, resShort.IsError)
	var respShort remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, resShort)), &respShort))
	require.Len(t, respShort.Files, 1)
	assert.Contains(t, respShort.Files[0].PatchedYAML, "allowPrivilegeEscalation: false")
	assert.NotContains(t, respShort.Files[0].PatchedYAML, "readOnlyRootFilesystem")
	assert.Empty(t, respShort.UnfixedControls)

	// Mixed zero-padding across report ("C-013"), control_ids ("C-013"), and
	// skip_control_ids ("c-13") must match consistently in both fix selection
	// and MCP accounting.
	mixedReport := remediationReport(tmpDir, resObj, remediationFailedControl("C-013", "readOnlyRootFilesystem", ruleSkip), ctrlKeep)
	mixedBytes, err := json.Marshal(mixedReport)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "mixed-padding-report.json"), mixedBytes, 0600))

	resMixedSkip := callApplyRemediation(t, ksServer, map[string]any{
		"report_path":      "mixed-padding-report.json",
		"base_path":        tmpDir,
		"control_ids":      []any{"C-013", "C-0017"},
		"skip_control_ids": []any{"c-13"},
	})
	require.False(t, resMixedSkip.IsError)
	var respMixedSkip remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, resMixedSkip)), &respMixedSkip))
	require.Len(t, respMixedSkip.Files, 1)
	assert.Contains(t, respMixedSkip.Files[0].PatchedYAML, "allowPrivilegeEscalation: false")
	assert.NotContains(t, respMixedSkip.Files[0].PatchedYAML, "readOnlyRootFilesystem")
	assert.Equal(t, 1, respMixedSkip.FixedControlInstances)
	assert.Empty(t, respMixedSkip.UnfixedControls)
	for _, item := range respMixedSkip.Items {
		assert.NotEqual(t, "C-0013", normalizeControlID(item.Control.ID))
	}

	// Mixed zero-padding between control_ids ("C-0013") and report ("C-013")
	// without skipping must select and patch the control.
	resMixedInclude := callApplyRemediation(t, ksServer, map[string]any{
		"report_path": "mixed-padding-report.json",
		"base_path":   tmpDir,
		"control_ids": []any{"C-0013"},
	})
	require.False(t, resMixedInclude.IsError)
	var respMixedInclude remediationResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, resMixedInclude)), &respMixedInclude))
	require.Len(t, respMixedInclude.Files, 1)
	assert.Contains(t, respMixedInclude.Files[0].PatchedYAML, "readOnlyRootFilesystem: true")
	assert.NotContains(t, respMixedInclude.Files[0].PatchedYAML, "allowPrivilegeEscalation")
	assert.Equal(t, 1, respMixedInclude.FixedControlInstances)
	assert.Empty(t, respMixedInclude.UnfixedControls)
}

type remediationPathPolicyGetter struct {
	*getter.LoadPolicy
}

func (remediationPathPolicyGetter) GetExceptions(context.Context, string) ([]armotypes.PostureExceptionPolicy, error) {
	return nil, nil
}

func (remediationPathPolicyGetter) GetControlsInputs(context.Context, string) (map[string][]string, error) {
	return map[string][]string{"fixture": {"unused"}}, nil
}

func TestRemediationTools_PathControlIDLookup(t *testing.T) {
	// Use the real local getter and scanner with one fixable synthetic control.
	const rule = `package armo_builtins
deny contains alert if {
	pod := input[_]
	pod.spec.containers[0].securityContext.privileged == true
	field := "spec.containers[0].securityContext.privileged"
	alert := {
		"alertMessage": "Privileged fixture container",
		"failedPaths": [field],
		"fixPaths": [{"path": field, "value": "false"}],
		"alertObject": {"k8sApiObjects": [pod]},
	}
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "pod.yaml")
	policyPath := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(path, []byte(privilegedPodManifest), 0o600))
	require.NoError(t, getter.SaveInFile(reporthandling.Framework{
		PortalBase: armotypes.PortalBase{Name: "allcontrols"},
		Controls: []reporthandling.Control{{
			PortalBase: armotypes.PortalBase{Name: "fixture-control"},
			ControlID:  "C-0013",
			BaseScore:  1,
			Rules: []reporthandling.PolicyRule{{
				PortalBase:   armotypes.PortalBase{Name: "fixture-privileged-pod"},
				RuleLanguage: reporthandling.RegoLanguage,
				Rule:         rule,
				Match:        []reporthandling.RuleMatchObjects{{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"Pod"}}},
			}},
		}},
	}, policyPath))
	ks := &KubescapeMcpserver{
		policyGetter: remediationPathPolicyGetter{getter.NewLoadPolicy([]string{policyPath})},
		workspaceDir: dir,
	}

	cases := []struct {
		name         string
		include      any
		skip         any
		unresolvedID string
		skipped      bool
	}{
		{name: "canonical", include: []any{"C-0013"}},
		{name: "case_and_whitespace", include: " c-0013 "},
		{name: "under_padded", include: []any{"C-013"}, unresolvedID: "C-013"},
		{name: "over_padded", include: "c-00013", unresolvedID: "c-00013"},
		{name: "mixed_padding_skip", include: []any{"C-0013"}, skip: []any{"c-13"}, skipped: true},
		{name: "skipped_include_still_needs_lookup", include: []any{"C-013"}, skip: []any{"C-013"}, unresolvedID: "C-013"},
		{name: "omitted_include"},
	}
	for _, tool := range []string{"apply_remediation", "suggest_fix"} {
		for _, tc := range cases {
			if tc.include == nil && tool == "apply_remediation" {
				continue
			}
			t.Run(tool+"/"+tc.name, func(t *testing.T) {
				args := map[string]any{"path": path}
				if tc.include != nil {
					args["control_ids"] = tc.include
				}
				if tc.skip != nil {
					args["skip_control_ids"] = tc.skip
				}
				res, err := ks.CallTool(context.Background(), tool, args)
				require.NoError(t, err)
				if tc.unresolvedID != "" {
					toolErr := toolErrorOf(t, res)
					assert.Equal(t, ErrCodeInvalidArgument, toolErr.Code)
					assert.Contains(t, toolErr.Message, "failed to collect")
					assert.Contains(t, toolErr.Message, "policies")
					assert.Contains(t, toolErr.Message, tc.unresolvedID)
					return
				}

				text := toolResultText(t, res)
				require.False(t, res.IsError, text)
				manifest, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, privilegedPodManifest, string(manifest))

				var got struct {
					remediationResponse
					Diff string `json:"diff"`
				}
				require.NoError(t, json.Unmarshal([]byte(text), &got))
				assert.Empty(t, got.UnfixedControls)
				if tc.skipped {
					assert.Empty(t, got.Files)
					assert.Empty(t, got.Items)
					assert.Empty(t, got.Diff)
					assert.Zero(t, got.FixedControlInstances)
					return
				}
				require.Len(t, got.Items, 1)
				assert.Equal(t, "C-0013", got.Items[0].Control.ID)
				assert.Equal(t, classPatchAvailable, got.Items[0].Classification)
				assert.Equal(t, 1, got.FixedControlInstances)
				require.Len(t, got.Files, 1)
				patch := got.Files[0].PatchedYAML
				if tool == "suggest_fix" {
					patch = got.Diff
				}
				assert.Contains(t, patch, "privileged: false")
			})
		}
	}
}

func TestRemediationTools_ControlIDDescriptions(t *testing.T) {
	ks := &KubescapeMcpserver{s: server.NewMCPServer("kubescape-test", "test")}
	createRemediationTools(ks)
	createSuggestFixTools(ks)

	for _, name := range []string{"apply_remediation", "suggest_fix"} {
		t.Run(name, func(t *testing.T) {
			tool := ks.s.GetTool(name)
			require.NotNil(t, tool)
			schema := tool.Tool.InputSchema
			assert.Equal(t, name == "apply_remediation", slices.Contains(schema.Required, "control_ids"))
			assert.NotContains(t, schema.Required, "skip_control_ids")

			descriptionFor := func(name string) string {
				t.Helper()
				raw := schema.Properties[name]
				property, ok := raw.(map[string]any)
				require.True(t, ok, "%s schema should be an object, got %T", name, raw)
				description, ok := property["description"].(string)
				require.True(t, ok, "%s description should be a string, got %T", name, property["description"])
				return description
			}

			include := descriptionFor("control_ids")
			path, report, ok := strings.Cut(include, "With report_path,")
			require.True(t, ok, "control_ids should describe report matching")
			assert.Contains(t, path, "With path,")
			assert.Contains(t, path, "must resolve in the policy catalog")
			assert.Contains(t, path, "Preserve the catalog's zero-padding")
			assert.Contains(t, report, "ignoring case and surrounding whitespace")
			assert.Contains(t, report, "regardless of zero-padding")

			skip := descriptionFor("skip_control_ids")
			assert.Contains(t, skip, "Takes precedence over control_ids when selecting fixes")
			assert.Contains(t, skip, "numeric C-<digits> IDs match regardless of zero-padding")
			assert.Contains(t, skip, "With path, included IDs must still resolve")
		})
	}
}
