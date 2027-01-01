package printer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ghSessionFixture builds a session with one failed control on a real
// manifest, so the location resolver has a file to read. It mirrors the
// gitlab-sast fixture.
func ghSessionFixture(t testing.TB, controlID string, scoreFactor float32) *cautils.OPASessionObj {
	t.Helper()
	t.Setenv("GITHUB_STEP_SUMMARY", "")

	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "deploy.yaml")
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata: {name: demo, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: demo}}
  template:
    metadata: {labels: {app: demo}}
    spec:
      containers:
      - name: app
        image: nginx:1.23
        securityContext: {privileged: true}
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0600))

	resourceID := "apps/v1/Deployment/default/demo"
	obj := map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      "demo",
			"namespace": "default",
		},
		"spec": map[string]interface{}{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath("deploy.yaml:0")

	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "privileged-container",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{
						FixPath: armotypes.FixPath{
							Path:  "spec.template.spec.containers[0].securityContext.privileged",
							Value: "false",
						},
					},
				},
			},
		},
	}

	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{
			ScanningTarget: reporthandlingv2.File,
		},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			FileContextMetadata: &reporthandlingv2.FileContextMetadata{
				FilePath: manifestPath,
			},
		},
	}
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID:         resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{ac},
	}
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {
			Path:         manifestDir,
			RelativePath: "deploy.yaml",
			FileType:     reporthandling.SourceTypeYaml,
		},
	}
	session.AllResources[resourceID] = lw
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{
					ControlID:   controlID,
					Name:        "Privileged container",
					Description: "Do not run privileged containers",
					Remediation: "Set privileged to false",
					ScoreFactor: scoreFactor,
				},
			},
		},
	}
	return session
}

// ghOutputFor runs the printer against a session and returns the raw output.
func ghOutputFor(t *testing.T, session *cautils.OPASessionObj) string {
	t.Helper()

	tmp, err := os.CreateTemp("", "github-actions-*.txt")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})

	gp := NewGitHubActionsPrinter()
	gp.writer = tmp
	require.NoError(t, gp.ActionPrint(context.Background(), session, nil))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)
	return string(raw)
}

// TestGitHubActionsPrinter_GoldenAnnotation verifies the exact workflow-command
// shape and the resolved line number for a known failing control.
func TestGitHubActionsPrinter_GoldenAnnotation(t *testing.T) {
	const privilegedLine = 13

	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	output := ghOutputFor(t, ghSessionFixture(t, "C-0057", 8.0))

	lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
	require.NotEmpty(t, lines)
	wantMsg := fmt.Sprintf("High severity finding on apps/v1/Deployment/default/demo. Remediation: https://kubescape.io/docs/controls/c-0057/%%0AFailed paths:%%0Aspec.template.spec.containers[0].securityContext.privileged=false")
	assert.Equal(t,
		fmt.Sprintf("::error file=deploy.yaml,line=%d,title=C-0057 Privileged container::%s",
			privilegedLine, wantMsg),
		lines[0], "the first line must be the exact workflow command with evidence paths")
	assert.Contains(t, output, "1 of 1 High/Critical finding(s) annotated")
}

// TestGitHubActionsPrinter_EscapesPropertyValues pins the workflow-command
// escaping: control names containing ',' and ':' would otherwise corrupt the
// annotation's property list.
func TestGitHubActionsPrinter_EscapesPropertyValues(t *testing.T) {
	session := ghSessionFixture(t, "C-0001", 9.0)
	session.Report.SummaryDetails.Controls["C-0001"] = reportsummary.ControlSummary{
		ControlID:   "C-0001",
		Name:        "Privileged, with colon: and %percent",
		ScoreFactor: 9,
	}

	output := ghOutputFor(t, session)

	assert.Contains(t, output, "title=C-0001 Privileged%2C with colon%3A and %25percent",
		"property values must escape ',', ':' and '%'")
	assert.NotContains(t, output, "title=C-0001 Privileged, with colon:")
}

// TestGitHubActionsPrinter_FiltersBelowHighSeverity verifies only High and
// Critical findings become annotations; lower severities are counted in the
// summary instead.
func TestGitHubActionsPrinter_FiltersBelowHighSeverity(t *testing.T) {
	session := ghSessionFixture(t, "C-0001", 9.0)

	resourceID := "apps/v1/Deployment/default/demo"
	result := session.ResourcesResult[resourceID]
	for _, extra := range []struct {
		id          string
		scoreFactor float32
	}{
		{id: "C-0002", scoreFactor: 5},
		{id: "C-0003", scoreFactor: 2},
	} {
		result.AssociatedControls = append(result.AssociatedControls, resourcesresults.ResourceAssociatedControl{
			ControlID: extra.id,
			Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		})
		session.Report.SummaryDetails.Controls[extra.id] = reportsummary.ControlSummary{
			ControlID:   extra.id,
			Name:        "Lower severity control",
			ScoreFactor: extra.scoreFactor,
		}
	}
	session.ResourcesResult[resourceID] = result

	output := ghOutputFor(t, session)

	assert.Equal(t, 1, strings.Count(output, "::error "), "only the High/Critical finding may be annotated")
	assert.Contains(t, output, "2 finding(s) below the High severity threshold")
}

// TestGitHubActionsPrinter_CapsAtTenAnnotations mirrors GitHub's per-step cap:
// with twelve eligible findings, exactly the ten most severe (Critical before
// High, then ControlID order) are emitted and the remainder are summarized.
func TestGitHubActionsPrinter_CapsAtTenAnnotations(t *testing.T) {
	session := ghSessionFixture(t, "C-0001", 9.0)

	resourceID := "apps/v1/Deployment/default/demo"
	result := session.ResourcesResult[resourceID]
	for _, controlID := range []string{"C-0012", "C-0003", "C-0007", "C-0002", "C-0009", "C-0004", "C-0011", "C-0005", "C-0010", "C-0006", "C-0008", "C-0013"} {
		result.AssociatedControls = append(result.AssociatedControls, resourcesresults.ResourceAssociatedControl{
			ControlID: controlID,
			Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		})
		session.Report.SummaryDetails.Controls[controlID] = reportsummary.ControlSummary{
			ControlID:   controlID,
			Name:        "Control " + controlID,
			ScoreFactor: 9,
		}
	}
	session.ResourcesResult[resourceID] = result

	output := ghOutputFor(t, session)

	assert.Equal(t, 10, strings.Count(output, "::error "), "GitHub renders at most 10 error annotations per step")
	for _, controlID := range []string{"C-0001", "C-0002", "C-0003", "C-0004", "C-0005", "C-0006", "C-0007", "C-0008", "C-0009", "C-0010"} {
		assert.Contains(t, output, "title="+controlID+" ", "the lowest ControlIDs must be prioritized under the cap")
	}
	assert.NotContains(t, output, "title=C-0011 ")
	assert.NotContains(t, output, "title=C-0012 ")
	assert.NotContains(t, output, "title=C-0013 ")
	assert.Contains(t, output, "3 suppressed by GitHub's 10-annotation step limit")
}

// TestGitHubActionsPrinter_SkipsResourcesWithoutFilePath mirrors the GitLab
// SAST exclusion rules: findings with no repository-relative manifest path
// cannot be anchored to a PR line.
func TestGitHubActionsPrinter_SkipsResourcesWithoutFilePath(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 9.0)

	resourceID := "apps/v1/Deployment/default/demo"
	session.ResourceSource[resourceID] = reporthandling.Source{RelativePath: ""}

	output := ghOutputFor(t, session)

	assert.NotContains(t, output, "::error")
	assert.Contains(t, output, "0 of 0 High/Critical finding(s) annotated")
}

func TestGitHubActionsPrinter_ReportsPrivateCheckoutFindingsWithoutFile(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 9.0)
	resourceID := "apps/v1/Deployment/default/demo"
	source := session.ResourceSource[resourceID]
	session.CloneRoots = map[string]string{resourceID: source.Path}
	source.Path = ""
	session.ResourceSource[resourceID] = source
	session.Metadata.ScanMetadata.ScanningTarget = reporthandlingv2.Repo
	session.Metadata.ContextMetadata = reporthandlingv2.ContextMetadata{RepoContextMetadata: &reporthandlingv2.RepoContextMetadata{}}

	output := ghOutputFor(t, session)

	assert.NotContains(t, output, "::error file=")
	assert.Contains(t, output, "::error title=C-0057")
	assert.Contains(t, output, "1 of 1 High/Critical finding(s) annotated")
}

func TestGitHubActionsPrinter_RejectsCombinedScan(t *testing.T) {
	tmpFile, err := os.CreateTemp(t.TempDir(), "gha-*.txt")
	require.NoError(t, err)
	defer tmpFile.Close()

	gp := NewGitHubActionsPrinter()
	gp.writer = tmpFile
	images := []cautils.ImageScanData{{Image: "nginx:1.23"}}

	err = gp.ActionPrint(context.Background(), nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")

	err = gp.ActionPrint(context.Background(), &cautils.OPASessionObj{}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")

	session := ghSessionFixture(t, "C-0057", 9.0)
	tmp, err := os.CreateTemp("", "github-actions-combined-*.txt")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})
	gp.writer = tmp

	err = gp.ActionPrint(context.Background(), session, images)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "github-actions requires separate posture and image scans; use json or sarif for a combined scan with --scan-images")

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)
	assert.Empty(t, raw, "a partial report must not appear when combined scan is rejected")
}

// TestGitHubActionsPrinter_EmitsOnlyHighAndCritical pins the severity filter
// boundary: score factor 7 (High) is annotated, 6 (Medium) is not.
func TestGitHubActionsPrinter_EmitsOnlyHighAndCritical(t *testing.T) {
	tests := []struct {
		name          string
		scoreFactor   float32
		wantAnnotated bool
	}{
		{name: "critical is annotated", scoreFactor: 9, wantAnnotated: true},
		{name: "high is annotated", scoreFactor: 7, wantAnnotated: true},
		{name: "medium is not annotated", scoreFactor: 6, wantAnnotated: false},
		{name: "low is not annotated", scoreFactor: 2, wantAnnotated: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := ghOutputFor(t, ghSessionFixture(t, "C-0057", tt.scoreFactor))
			if tt.wantAnnotated {
				assert.Contains(t, output, "::error file=deploy.yaml,")
			} else {
				assert.NotContains(t, output, "::error")
			}
		})
	}
}

// TestEscapeAnnotationData verifies the message-part escaping GitHub's
// workflow-command syntax requires.
func TestEscapeAnnotationData(t *testing.T) {
	assert.Equal(t, "100%25 done", escapeAnnotationData("100% done"))
	assert.Equal(t, "line1%0Aline2", escapeAnnotationData("line1\nline2"))
	assert.Equal(t, "cr%0Dend", escapeAnnotationData("cr\rend"))
	assert.Equal(t, "comma,colon:no", escapeAnnotationData("comma,colon:no"),
		"the data portion tolerates ',' and ':' — only the property list escapes them")
}

// TestEscapeAnnotationProperty verifies the property-part escaping, which must
// additionally mask the ',' and ':' delimiters.
func TestEscapeAnnotationProperty(t *testing.T) {
	assert.Equal(t, "100%25 done", escapeAnnotationProperty("100% done"))
	assert.Equal(t, "a%2Cb%3Ac", escapeAnnotationProperty("a,b:c"))
	assert.Equal(t, "nl%0Aend", escapeAnnotationProperty("nl\nend"))
}

// TestGitHubActionsPrinter_EvidencePathsInMessage verifies that when a
// resource has assisted-remediation paths, they are appended to the annotation
// message so developers see the failing field directly in the PR annotation.
func TestGitHubActionsPrinter_EvidencePathsInMessage(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	output := ghOutputFor(t, session)

	// The fix path from the fixture is spec.template.spec.containers[0].securityContext.privileged=false.
	// After workflow-command escaping, newlines become %0A.
	assert.Contains(t, output, "Failed paths:%0Aspec.template.spec.containers[0].securityContext.privileged=false",
		"annotation message must include assisted-remediation paths so the failing field is visible in the PR")
}

// TestGitHubActionsPrinter_NoEvidencePathsWhenNone verifies that when a
// control has no fix/delete/review paths, the annotation message does not
// contain a stray "Failed paths:" header.
func TestGitHubActionsPrinter_NoEvidencePathsWhenNone(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	// Remove all paths from the control so AssistedRemediationPathsWithCurrentValues returns empty.
	resourceID := "apps/v1/Deployment/default/demo"
	result := session.ResourcesResult[resourceID]
	for i := range result.AssociatedControls {
		for j := range result.AssociatedControls[i].ResourceAssociatedRules {
			result.AssociatedControls[i].ResourceAssociatedRules[j].Paths = nil
		}
	}
	session.ResourcesResult[resourceID] = result

	output := ghOutputFor(t, session)
	assert.NotContains(t, output, "Failed paths:",
		"annotation message must not contain a paths header when there are no evidence paths")
}

func TestGitHubActionsPrinter_DegradedCoverageWarning(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.0,
		EvaluatedControls: 17,
		TotalControls:     20,
		Degraded:          true,
	}

	output := ghOutputFor(t, session)

	assert.Contains(t, output, "::warning title=Degraded Scan Coverage::Scan coverage is degraded (85.00%): 17 of 20 controls evaluated")
}

func TestGitHubActionsPrinter_SkippedControlWarnings(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     90.0,
		EvaluatedControls: 9,
		TotalControls:     10,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "C-0099",
				Reason:    "missing: apps/v1/deployments",
			},
		},
	}
	ctrl98 := reportsummary.ControlSummary{
		ControlID: "C-0098",
		Name:      "Configuration control",
	}
	ctrl98.SetStatus(&apis.StatusInfo{
		InnerStatus: apis.StatusSkipped,
		SubStatus:   apis.SubStatusConfiguration,
		InnerInfo:   "disabled in config",
	})
	session.Report.SummaryDetails.Controls["C-0098"] = ctrl98

	output := ghOutputFor(t, session)

	assert.Contains(t, output, "::warning title=Control C-0098 Skipped::Control C-0098 was not evaluated: configuration: disabled in config")
	assert.Contains(t, output, "::warning title=Control C-0099 Skipped::Control C-0099 was not evaluated: missing: apps/v1/deployments")
}

func TestGitHubActionsPrinter_StepSummary(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)

	summaryFile := filepath.Join(t.TempDir(), "step_summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     85.5,
		EvaluatedControls: 17,
		TotalControls:     20,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "C-0099",
				Reason:    "missing: apps/v1/deployments",
			},
		},
		FailedGVRPulls: []cautils.FailedGVRPull{
			{
				GVR:   "apps/v1/deployments",
				Error: "failed to read https://example.com/pod_test.yaml and https://example.com<b title=x>warning",
			},
		},
	}

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)

	summaryBytes, err := os.ReadFile(summaryFile)
	require.NoError(t, err, "step summary file must exist when GITHUB_STEP_SUMMARY is set")
	summary := string(summaryBytes)

	assert.Contains(t, summary, "### Kubescape Scan Coverage Summary")
	assert.Contains(t, summary, "| Coverage Score | 85.50% |")
	assert.Contains(t, summary, "| Status | Degraded |")
	assert.Contains(t, summary, "| Evaluated Controls | 17 / 20 |")
	assert.Contains(t, summary, "#### Skipped Controls")
	assert.Contains(t, summary, "| C-0099 |")
	assert.Contains(t, summary, "missing: apps/v1/deployments")
	assert.Contains(t, summary, "#### Failed Resource Queries")
	assert.Contains(t, summary, "| apps/v1/deployments | failed to read https&#58;//example.com/pod\\_test.yaml and https&#58;//example.com&lt;b title=x&gt;warning |")
}

func TestGitHubActionsPrinter_StepSummaryUnset(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     100.0,
		EvaluatedControls: 20,
		TotalControls:     20,
		Degraded:          false,
	}
	ctrl98 := reportsummary.ControlSummary{
		ControlID: "C-0098",
		Name:      "Configuration control",
	}
	ctrl98.SetStatus(&apis.StatusInfo{
		InnerStatus: apis.StatusSkipped,
		SubStatus:   apis.SubStatusConfiguration,
		InnerInfo:   "disabled in config",
	})
	session.Report.SummaryDetails.Controls["C-0098"] = ctrl98

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)
	assert.NotContains(t, output, "::warning", "full coverage scans must emit zero warnings even when controls are skipped")
}

func TestGitHubActionsPrinter_StepSummaryWriteFailureNonFatal(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)

	// Point GITHUB_STEP_SUMMARY to an invalid directory path
	t.Setenv("GITHUB_STEP_SUMMARY", "/nonexistent/dir/step_summary.md")
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     100.0,
		EvaluatedControls: 20,
		TotalControls:     20,
		Degraded:          false,
	}

	tmp, err := os.CreateTemp("", "github-actions-*.txt")
	require.NoError(t, err)
	defer os.Remove(tmp.Name())

	gp := NewGitHubActionsPrinter()
	gp.writer = tmp
	// ActionPrint should succeed despite step summary write failure
	err = gp.ActionPrint(context.Background(), session, nil)
	require.NoError(t, err, "step summary write failure must not fail ActionPrint")
}

func TestGitHubActionsPrinter_ZeroComplianceScore(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)

	summaryFile := filepath.Join(t.TempDir(), "step_summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)
	session.Report.SummaryDetails.ComplianceScore = 0.0
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 5,
		TotalControls:     10,
		Degraded:          true,
	}

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)

	summaryBytes, err := os.ReadFile(summaryFile)
	require.NoError(t, err)
	summary := string(summaryBytes)
	assert.Contains(t, summary, "| Compliance Score | 0.00% |", "genuine 0% compliance score must be displayed")
}

func TestGitHubActionsPrinter_CapsAtNineSkippedControlWarnings(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	notEval := make([]cautils.NotEvaluatedControl, 0, 12)
	for i := 1; i <= 12; i++ {
		id := fmt.Sprintf("C-%04d", i)
		notEval = append(notEval, cautils.NotEvaluatedControl{
			ControlID: id,
			Reason:    fmt.Sprintf("reason for %s", id),
		})
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:        50.0,
		EvaluatedControls:    12,
		TotalControls:        24,
		Degraded:             true,
		NotEvaluatedControls: notEval,
	}

	output := ghOutputFor(t, session)

	// Exactly 10 warnings: 1 scan-level warning + 9 skipped-control warnings.
	assert.Equal(t, 10, strings.Count(output, "::warning "), "GitHub renders at most 10 warning annotations per step")
	assert.Contains(t, output, "::warning title=Degraded Scan Coverage::Scan coverage is degraded (50.00%): 12 of 24 controls evaluated")

	// First 9 skipped controls must be annotated.
	for i := 1; i <= 9; i++ {
		id := fmt.Sprintf("C-%04d", i)
		assert.Contains(t, output, fmt.Sprintf("title=Control %s Skipped::", id))
	}

	// 10th through 12th must not be annotated as warnings.
	for i := 10; i <= 12; i++ {
		id := fmt.Sprintf("C-%04d", i)
		assert.NotContains(t, output, fmt.Sprintf("title=Control %s Skipped::", id))
	}

	// Log must report the 3 omitted warnings.
	assert.Contains(t, output, "Kubescape: 9 of 12 skipped control(s) annotated as warnings; 3 omitted due to GitHub's 10-warning step limit. See step summary for full list.")
}

func TestGitHubActionsPrinter_StepSummaryPrePopulatedExhausted(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 5,
		TotalControls:     10,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{ControlID: "C-0001", Reason: "missing"},
		},
	}

	summaryFile := filepath.Join(t.TempDir(), "step_summary.md")
	// Pre-populate with exactly 1 MiB of dummy data
	prePopulated := make([]byte, githubActionsMaxStepSummaryBytes)
	for i := range prePopulated {
		prePopulated[i] = 'x'
	}
	require.NoError(t, os.WriteFile(summaryFile, prePopulated, 0600))
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)

	info, err := os.Stat(summaryFile)
	require.NoError(t, err)
	assert.Equal(t, int64(githubActionsMaxStepSummaryBytes), info.Size(),
		"must not append anything to step summary when existing content has already exhausted the 1 MiB limit")
}

func TestGitHubActionsPrinter_StepSummaryPrePopulatedNearLimit(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	notEval := make([]cautils.NotEvaluatedControl, 0, 20)
	for i := 1; i <= 20; i++ {
		id := fmt.Sprintf("C-%04d", i)
		notEval = append(notEval, cautils.NotEvaluatedControl{
			ControlID: id,
			Reason:    "some very long explanation for why this control was skipped during evaluation",
		})
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:        50.0,
		EvaluatedControls:    20,
		TotalControls:        40,
		Degraded:             true,
		NotEvaluatedControls: notEval,
	}

	summaryFile := filepath.Join(t.TempDir(), "step_summary.md")
	// Pre-populate with 1 MiB minus safety margin minus 600 bytes
	remainingAllowance := 600
	prePopulatedSize := githubActionsMaxStepSummaryBytes - githubActionsStepSummarySafetyMargin - remainingAllowance
	prePopulated := make([]byte, prePopulatedSize)
	for i := range prePopulated {
		prePopulated[i] = 'a'
	}
	require.NoError(t, os.WriteFile(summaryFile, prePopulated, 0600))
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)

	info, err := os.Stat(summaryFile)
	require.NoError(t, err)
	assert.LessOrEqual(t, info.Size(), int64(githubActionsMaxStepSummaryBytes-githubActionsStepSummarySafetyMargin),
		"accumulated step summary file must never exceed safe margin below 1 MiB")
	assert.Greater(t, info.Size(), int64(prePopulatedSize),
		"must append within the remaining byte capacity")

	contentBytes, err := os.ReadFile(summaryFile)
	require.NoError(t, err)
	appended := string(contentBytes[prePopulatedSize:])
	assert.Contains(t, appended, "Summary truncated to stay within GitHub's 1 MiB limit")
	assert.Contains(t, appended, "entries omitted")
}

func TestGitHubActionsPrinter_StepSummaryPrePopulatedWithinSafetyMargin(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 5,
		TotalControls:     10,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{ControlID: "C-0001", Reason: "missing"},
		},
	}

	summaryFile := filepath.Join(t.TempDir(), "step_summary.md")
	// Pre-populate so remaining space is within safety margin (e.g. 600 bytes below 1 MiB)
	prePopulatedSize := githubActionsMaxStepSummaryBytes - 600
	prePopulated := make([]byte, prePopulatedSize)
	for i := range prePopulated {
		prePopulated[i] = 's'
	}
	require.NoError(t, os.WriteFile(summaryFile, prePopulated, 0600))
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)

	info, err := os.Stat(summaryFile)
	require.NoError(t, err)
	assert.Equal(t, int64(prePopulatedSize), info.Size(),
		"must not append anything when remaining capacity is within the safety margin")
}

func TestGitHubActionsActionPrintNilReport(t *testing.T) {
	tmpFile, err := os.CreateTemp(t.TempDir(), "gha-*.txt")
	require.NoError(t, err)
	defer tmpFile.Close()

	gp := NewGitHubActionsPrinter()
	gp.writer = tmpFile
	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := gp.ActionPrint(context.Background(), session, nil)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "requires configuration or image scan results")
	})
}

func TestGitHubActionsPrinter_StepSummaryOversized(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	// Create 15,000 skipped controls (~1.5 MB uncompressed markdown)
	const count = 15000
	notEval := make([]cautils.NotEvaluatedControl, 0, count)
	for i := 1; i <= count; i++ {
		id := fmt.Sprintf("C-%05d", i)
		notEval = append(notEval, cautils.NotEvaluatedControl{
			ControlID: id,
			Reason:    "missing resource definition in target cluster or manifest",
		})
	}
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:        10.0,
		EvaluatedControls:    100,
		TotalControls:        count + 100,
		Degraded:             true,
		NotEvaluatedControls: notEval,
	}

	summaryFile := filepath.Join(t.TempDir(), "step_summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)

	output := ghOutputFor(t, session)
	require.NotEmpty(t, output)

	info, err := os.Stat(summaryFile)
	require.NoError(t, err)
	assert.LessOrEqual(t, info.Size(), int64(githubActionsMaxStepSummaryBytes),
		"oversized step summary must be truncated to stay strictly within 1 MiB")

	contentBytes, err := os.ReadFile(summaryFile)
	require.NoError(t, err)
	content := string(contentBytes)
	assert.Contains(t, content, "### Kubescape Scan Coverage Summary")
	assert.Contains(t, content, "#### Skipped Controls")
	assert.Contains(t, content, "Summary truncated to stay within GitHub's 1 MiB limit")
	assert.Contains(t, content, "entries omitted")
}

func TestGenerateStepSummaryWithBudget_Boundaries(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 8.0)
	longReason := strings.Repeat("detailed diagnostic reason explaining why control evaluation was skipped; ", 3)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 5,
		TotalControls:     10,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{ControlID: "C-0001", Reason: "first: " + longReason},
			{ControlID: "C-0002", Reason: "second: " + longReason},
		},
	}

	// 1. Zero or negative budget returns empty string.
	assert.Empty(t, generateStepSummaryWithBudget(session, 0))
	assert.Empty(t, generateStepSummaryWithBudget(session, -10))

	// 2. Full budget returns full summary without truncation notice.
	full := generateStepSummaryWithBudget(session, 1024*1024)
	assert.Contains(t, full, "C-0001")
	assert.Contains(t, full, "C-0002")
	assert.NotContains(t, full, "truncated")

	// 3. Budget that can fit first row + notice but not second row must truncate and show "1 entry omitted".
	// Since each row is ~250 bytes and the notice is ~87 bytes, len(full) - 50 accommodates row 1 + notice.
	budget := len(full) - 50
	truncated := generateStepSummaryWithBudget(session, budget)
	assert.LessOrEqual(t, len(truncated), budget)
	assert.Contains(t, truncated, "C-0001")
	assert.Contains(t, truncated, "Summary truncated to stay within GitHub's 1 MiB limit (1 entry omitted).")
	assert.NotContains(t, truncated, "C-0002")
}

func TestGenerateStepSummary_SanitizesControlID(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 1,
		TotalControls:     2,
		Degraded:          true,
		NotEvaluatedControls: []cautils.NotEvaluatedControl{
			{
				ControlID: "CUSTOM|ID\r\n| rogue | row |",
				Reason:    "skipped for testing",
			},
		},
	}

	summary := generateStepSummaryWithBudget(session, 1024*1024)
	assert.Contains(t, summary, "CUSTOM\\|ID \\| rogue \\| row \\|")
	assert.NotContains(t, summary, "CUSTOM|ID")
	assert.NotContains(t, summary, "\r\n")

	// Ensure each line in the table section has the expected table column structure (4 pipes per row: | col1 | col2 | col3 |)
	lines := strings.Split(summary, "\n")
	inSkippedSection := false
	for _, line := range lines {
		if strings.Contains(line, "#### Skipped Controls") {
			inSkippedSection = true
			continue
		}
		if inSkippedSection && strings.HasPrefix(line, "|") {
			// Header and row lines must have exactly 4 unescaped pipes delimiting 3 columns: | c1 | c2 | c3 |
			unescapedPipes := strings.Count(strings.ReplaceAll(line, `\|`, ``), "|")
			assert.Equal(t, 4, unescapedPipes, "table row should have exactly 3 columns: %q", line)
		}
	}
}

func TestSanitizeMarkdownTableCell_StripsControlsAndBackticks(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "clean string",
			input:    "regular text",
			expected: "regular text",
		},
		{
			name:     "replaces backticks with single quotes",
			input:    "syntax error near `unexpected token` in `manifest.yaml`",
			expected: "syntax error near 'unexpected token' in 'manifest.yaml'",
		},
		{
			name:     "escapes pipes and replaces newlines",
			input:    "col1 | col2\r\nrow2\nrow3\rrow4",
			expected: "col1 \\| col2 row2 row3 row4",
		},
		{
			name:     "strips non-printable ascii controls and del",
			input:    "bad\x00control\x01bytes\x08and\x1b[31mescapes\x7f",
			expected: "badcontrolbytesand\\[31mescapes",
		},
		{
			name:     "escapes markdown formatting characters (*, _, <, >, [, ], ~)",
			input:    "error in *.yaml* and _value_ and <nil> and [selector] and ~~strikethrough~~ and path\\to\\file",
			expected: "error in \\*.yaml\\* and \\_value\\_ and &lt;nil&gt; and \\[selector\\] and \\~\\~strikethrough\\~\\~ and path\\\\to\\\\file",
		},
		{
			name:     "escapes standalone asterisk and underscore",
			input:    "* and _",
			expected: "\\* and \\_",
		},
		{
			name:     "escapes angle-bracket tags to prevent html swallowing",
			input:    "resource <default/pod> failed <nil>",
			expected: "resource &lt;default/pod&gt; failed &lt;nil&gt;",
		},
		{
			name:     "prevents URL autolinking without changing displayed text",
			input:    "https://example.com/pod_test.yaml?ref=a&name=b",
			expected: "https&#58;//example.com/pod\\_test.yaml?ref=a&amp;name=b",
		},
		{
			name:     "escapes angle brackets adjacent to a URL",
			input:    "https://example.com<b title=x>warning",
			expected: "https&#58;//example.com&lt;b title=x&gt;warning",
		},
		{
			name:     "prevents autolinks formed by stripping controls",
			input:    "https:\x00//example.com and ww\x1bw.example.com/pod_test.yaml",
			expected: "https&#58;//example.com and www&#46;example.com/pod\\_test.yaml",
		},
		{
			name:     "preserves literal character references",
			input:    "received &lt; and &#95;",
			expected: "received &amp;lt; and &amp;#95;",
		},
		{
			name:     "preserves tab and unicode",
			input:    "tab\tseparated 🚀 unicode",
			expected: "tab\tseparated 🚀 unicode",
		},
		{
			name:     "preserves edge tabs while trimming ordinary edge spaces",
			input:    "  \tentry with tabs at both edges\t  ",
			expected: "\tentry with tabs at both edges\t",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, sanitizeMarkdownTableCell(tc.input))
		})
	}
}

func TestEscapeAnnotation_StripsControls(t *testing.T) {
	data := "msg\x00with\x1bcontrols\x08and\x7f\r\nnewlines and % signs"
	escapedData := escapeAnnotationData(data)
	assert.Equal(t, "msgwithcontrolsand%0D%0Anewlines and %25 signs", escapedData)
	assert.NotContains(t, escapedData, "\x00")
	assert.NotContains(t, escapedData, "\x1b")
	assert.NotContains(t, escapedData, "\x08")
	assert.NotContains(t, escapedData, "\x7f")

	prop := "prop:name,with\x00controls\x1band:delimiters"
	escapedProp := escapeAnnotationProperty(prop)
	assert.Equal(t, "prop%3Aname%2Cwithcontrolsand%3Adelimiters", escapedProp)
	assert.NotContains(t, escapedProp, "\x00")
	assert.NotContains(t, escapedProp, "\x1b")
}

func TestGenerateStepSummary_SanitizesBackticksAndControlsInTables(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 1,
		TotalControls:     2,
		Degraded:          true,
		FailedGVRPulls: []cautils.FailedGVRPull{
			{
				GVR:   "apps/v1/deployments",
				Error: "failed with `syntax error`\x00and\x1b[31mcolor\x1b[0m",
			},
		},
		SkippedManifests: []cautils.SkippedManifest{
			{
				Path:   "manifests/`app`.yaml",
				Reason: "unsupported `kind`\x08with\x7fcontrol",
			},
		},
	}

	summary := generateStepSummaryWithBudget(session, 1024*1024)
	assert.Contains(t, summary, "failed with 'syntax error'and\\[31mcolor\\[0m")
	assert.Contains(t, summary, "manifests/'app'.yaml")
	assert.Contains(t, summary, "unsupported 'kind'withcontrol")
	assert.NotContains(t, summary, "`")
	assert.NotContains(t, summary, "\x00")
	assert.NotContains(t, summary, "\x1b")
	assert.NotContains(t, summary, "\x08")
	assert.NotContains(t, summary, "\x7f")
}

func TestGenerateStepSummary_EscapesMarkdownCharactersInTables(t *testing.T) {
	session := ghSessionFixture(t, "C-0057", 8.0)
	session.ScanCoverage = cautils.ScanCoverage{
		CoverageScore:     50.0,
		EvaluatedControls: 1,
		TotalControls:     2,
		Degraded:          true,
		FailedGVRPulls: []cautils.FailedGVRPull{
			{
				GVR:   "apps/v1/deployments",
				Error: "failed with *.yaml* and <nil> and [selector]",
			},
		},
		SkippedManifests: []cautils.SkippedManifest{
			{
				Path:   "manifests/pod_test.yaml",
				Reason: "skipped because of ~~deprecated~~ and <custom-tag>",
			},
		},
	}

	summary := generateStepSummaryWithBudget(session, 1024*1024)
	assert.Contains(t, summary, "failed with \\*.yaml\\* and &lt;nil&gt; and \\[selector\\]")
	assert.Contains(t, summary, "manifests/pod\\_test.yaml")
	assert.Contains(t, summary, "skipped because of \\~\\~deprecated\\~\\~ and &lt;custom-tag&gt;")
}

func TestGitHubActionsPrinter_FilePathWithControls_EmitsWithoutLocation(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := ghSessionFixture(t, "C-0057", 8.0)
	// Mutate the resource's source path to contain a control character
	for id, src := range session.ResourceSource {
		src.RelativePath = "deploy\x01evil.yaml"
		session.ResourceSource[id] = src
	}

	output := ghOutputFor(t, session)
	// Annotation must be emitted without file or line metadata to prevent attaching to mutated path
	assert.Contains(t, output, "::error title=C-0057 Privileged container::")
	assert.NotContains(t, output, "file=deployevil.yaml")
	assert.NotContains(t, output, "file=deploy\x01evil.yaml")
}

func TestGitHubActionsActionPrint_NilWriterReturnsError(t *testing.T) {
	ctx := context.Background()
	gp := NewGitHubActionsPrinter()
	require.Nil(t, gp.writer)

	// Posture scan data with nil writer returns descriptive error and does not panic
	session := ghSessionFixture(t, "C-0057", 8.0)
	err := gp.ActionPrint(ctx, session, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output writer is nil")
}

func TestGitHubActionsActionPrint_MissingReportValidationPrecedence(t *testing.T) {
	ctx := context.Background()
	gp := NewGitHubActionsPrinter()
	require.Nil(t, gp.writer)

	// Nil session returns input-validation error; verifies input error takes precedence over writer error
	err := gp.ActionPrint(ctx, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")
	assert.NotContains(t, err.Error(), "output writer is nil")

	// Nil report in session returns input-validation error; verifies input error takes precedence over writer error
	sessionWithNilReport := &cautils.OPASessionObj{Report: nil}
	err = gp.ActionPrint(ctx, sessionWithNilReport, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")
	assert.NotContains(t, err.Error(), "output writer is nil")

	// Empty image data when no valid report is provided returns input-validation error
	err = gp.ActionPrint(ctx, nil, []cautils.ImageScanData{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")

	err = gp.ActionPrint(ctx, sessionWithNilReport, []cautils.ImageScanData{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")
}

func TestGitHubActionsActionPrint_PreservesOutputFileOnInvalidInput(t *testing.T) {
	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "existing_output.txt")
	const originalContent = "KNOWN_EXISTING_CONTENT_MUST_NOT_BE_TRUNCATED"
	require.NoError(t, os.WriteFile(filePath, []byte(originalContent), 0o600))

	gp := NewGitHubActionsPrinter()
	require.NoError(t, gp.SetWriter(context.Background(), filePath))
	t.Cleanup(func() { _ = gp.CloseWriter() })

	// ActionPrint with nil report must return input-validation error
	sessionWithNilReport := &cautils.OPASessionObj{Report: nil}
	err := gp.ActionPrint(context.Background(), sessionWithNilReport, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")

	// File content must remain completely unchanged
	contents, err := os.ReadFile(filePath)
	require.NoError(t, err)
	assert.Equal(t, originalContent, string(contents), "output file must not be truncated when input validation fails")

	// Also verify with nil session
	err = gp.ActionPrint(context.Background(), nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires configuration or image scan results")

	contents, err = os.ReadFile(filePath)
	require.NoError(t, err)
	assert.Equal(t, originalContent, string(contents), "output file must not be truncated when session is nil")
}

func TestGitHubActions_NilReceiverSafety(t *testing.T) {
	var gp *GitHubActionsPrinter

	assert.NotPanics(t, func() {
		err := gp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		err := gp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := gp.SetWriter(context.Background(), "")
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		gp.Score(100)
		gp.PrintNextSteps()
	})
}

func TestGitHubActionsPrinter_BoundedSelectionKeepsEqualKeyOrder(t *testing.T) {
	for _, n := range []int{0, 9, 10, 11} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			session := ghSessionFixture(t, "C-0001", 9)
			const id = "apps/v1/Deployment/default/demo"
			result := session.ResourcesResult[id]
			control := result.AssociatedControls[0]
			result.AssociatedControls = nil
			for i := range n {
				a := control
				a.ResourceAssociatedRules = []resourcesresults.ResourceAssociatedRule{{
					Name: "rule", Status: apis.StatusFailed,
					Paths: []armotypes.PosturePaths{{FixPath: armotypes.FixPath{
						Path: fmt.Sprintf("spec.field%02d", i), Value: "false",
					}}},
				}}
				result.AssociatedControls = append(result.AssociatedControls, a)
			}
			session.ResourcesResult[id] = result
			output := ghOutputFor(t, session)
			emitted := min(n, 10)
			assert.Equal(t, emitted, strings.Count(output, "::error "))
			assert.Contains(t, output, fmt.Sprintf("%d of %d High/Critical", emitted, n))
			assert.Contains(t, output, fmt.Sprintf("%d suppressed", n-emitted))
			last := -1
			for i := range emitted {
				pos := strings.Index(output, fmt.Sprintf("spec.field%02d", i))
				require.Greater(t, pos, last, "equal ranking keys must retain traversal order")
				last = pos
			}
			assert.NotContains(t, output, "spec.field10")
		})
	}
}
