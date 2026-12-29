package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/meta"
	"github.com/kubescape/kubescape/v4/core/mocks"
	"github.com/kubescape/kubescape/v4/core/pkg/fleet"
	"github.com/kubescape/kubescape/v4/core/pkg/resourcehandler"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestWriteFleetReport_ReplacesExistingReportAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet.json")
	require.NoError(t, os.WriteFile(path, []byte("{\"generation\":\"old\"}"), 0o600))

	report := &fleet.FleetReport{
		Metadata: fleet.FleetMetadata{
			GeneratedAt: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			Contexts:    []string{"prod"},
		},
		Clusters: []fleet.ClusterResult{{ClusterID: "prod", Context: "prod", Status: fleet.ClusterScanned}},
	}
	require.NoError(t, writeFleetReport(path, report))

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.True(t, json.Valid(raw))
	assert.True(t, bytes.HasSuffix(raw, []byte("\n")))
	got := fleetReportFromFile(t, path)
	assert.Equal(t, []string{"prod"}, got.Metadata.Contexts)
	require.Len(t, got.Clusters, 1)
	assert.Equal(t, "prod", got.Clusters[0].ClusterID)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "replacing a report must preserve its existing mode")
	}
}

func TestWriteFleetReport_DoesNotFollowExistingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not generally available to unprivileged Windows tests")
	}

	dir := t.TempDir()
	victim := filepath.Join(dir, "per-context.json")
	path := filepath.Join(dir, "fleet.json")
	require.NoError(t, os.WriteFile(victim, []byte("per-context result"), 0o600))
	require.NoError(t, os.Symlink(victim, path))

	report := &fleet.FleetReport{Metadata: fleet.FleetMetadata{Contexts: []string{"prod"}}}
	require.NoError(t, writeFleetReport(path, report))

	victimData, err := os.ReadFile(victim)
	require.NoError(t, err)
	assert.Equal(t, "per-context result", string(victimData))
	reportData, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.True(t, json.Valid(reportData))
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Zero(t, info.Mode()&os.ModeSymlink)
}

func TestWriteFleetReport_PreservesExistingDestinationWhenCommitFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory replacement errors differ on Windows")
	}

	path := filepath.Join(t.TempDir(), "fleet.json")
	require.NoError(t, os.Mkdir(path, 0o750))
	marker := filepath.Join(path, "previous-report")
	require.NoError(t, os.WriteFile(marker, []byte("keep"), 0o600))

	err := writeFleetReport(path, &fleet.FleetReport{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "write fleet report")
	got, readErr := os.ReadFile(marker)
	require.NoError(t, readErr)
	assert.Equal(t, "keep", string(got))
}

func TestWriteFleetReport_CreatesNestedDestinationPrivately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports", "fleet", "result.json")
	report := &fleet.FleetReport{Metadata: fleet.FleetMetadata{Contexts: []string{"prod", "dr"}}}

	require.NoError(t, writeFleetReport(path, report))

	got := fleetReportFromFile(t, path)
	assert.Equal(t, []string{"prod", "dr"}, got.Metadata.Contexts)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	}
}

func TestPerContextOutputPath(t *testing.T) {
	tests := []struct {
		name        string
		output      string
		kubeContext string
		want        string
		wantErr     bool
	}{
		{name: "simple", output: "report.json", kubeContext: "ctx-a", want: "report.ctx-a.json"},
		{name: "no extension", output: "report", kubeContext: "ctx-a", want: "report.ctx-a"},
		{name: "with directory", output: filepath.Join("out", "report.yaml"), kubeContext: "ctx-a", want: filepath.Join("out", "report.ctx-a.yaml")},
		{name: "context contains path separators", output: "report.json", kubeContext: "prod/us-east-1", want: "report.prod_us-east-1.json"},
		{name: "empty context rejected", output: "report.json", kubeContext: "", wantErr: true},
		{name: "whitespace-only context rejected", output: "report.json", kubeContext: "   ", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := perContextOutputPath(tt.output, tt.kubeContext)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// An --output that names a directory gets the report name a scan of one context
// writes there, with the context inserted, not a hidden file per context.
func TestPerContextOutputPaths_DirectoryOutputNamesReportsInsideIt(t *testing.T) {
	sep := string(filepath.Separator)
	for _, tt := range []struct {
		output string
		dir    string
	}{
		{output: ".", dir: "."},
		{output: "..", dir: ".."},
		{output: "reports" + sep, dir: "reports"},
		{output: filepath.Join("reports", "nested") + sep, dir: filepath.Join("reports", "nested")},
		{output: "reports" + sep + ".", dir: "reports"},
	} {
		t.Run(tt.output, func(t *testing.T) {
			paths, err := perContextOutputPaths(tt.output, []string{"prod", "dev"}, []string{"json"}, false)
			require.NoError(t, err)
			for _, kubeContext := range []string{"prod", "dev"} {
				dest, explicit := printer.ResolveOutputFile("json", paths[kubeContext], printer.DefaultBaseNameForFormat("json"))
				require.True(t, explicit)
				assert.Equal(t, filepath.Join(tt.dir, "report."+kubeContext+".json"), filepath.Clean(dest), "--output %q", tt.output)
			}
		})
	}
}

// A file --output keeps its name, and the format's default name is used for a
// directory: an SBOM format writes sbom.<context>.
func TestPerContextOutputPaths_DirectoryOutputUsesTheFormatsDefaultName(t *testing.T) {
	paths, err := perContextOutputPaths("."+string(filepath.Separator), []string{"prod"}, []string{printer.CycloneDXFormat}, false)
	require.NoError(t, err)
	assert.Equal(t, "sbom.prod", filepath.Base(paths["prod"]))

	paths, err = perContextOutputPaths("report.json", []string{"prod"}, []string{"json"}, false)
	require.NoError(t, err)
	assert.Equal(t, "report.prod.json", paths["prod"])
}

// scanContextOnlyRunner is a minimal fleetRunner used by tests that exercise
// fleetScan's own loop/validation behavior in isolation, without pulling in
// runSecurityScan/runFrameworkScan/runControlScan/runWorkloadScan's
// threshold-enforcement logic (covered separately by each command's own
// tests).
func scanContextOnlyRunner(ctx context.Context, scanInfo *cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	return ks.ScanContext(ctx, scanInfo, policyIdentifiers)
}

// TestPerContextOutputPaths_RejectsCollidingContexts is a regression test
// for a realDir review finding on #3438: perContextOutputPath's sanitization
// isn't injective, so two distinct context names - e.g. "prod/us-east-1"
// and "prod_us-east-1" - can derive the same output path and silently
// overwrite each other's report, with fleetScan never noticing since both
// individual scans "succeed." perContextOutputPaths must catch this before
// any scanning starts, not after.
func TestPerContextOutputPaths_RejectsCollidingContexts(t *testing.T) {
	_, err := perContextOutputPaths("report.json", []string{"prod/us-east-1", "prod_us-east-1", "ctx-c"}, nil, false)

	require.Error(t, err)
	assert.ErrorContains(t, err, "prod/us-east-1")
	assert.ErrorContains(t, err, "prod_us-east-1")
	assert.ErrorContains(t, err, "report.prod_us-east-1.json")
}

// Kube context names are case-sensitive, so "Prod" and "prod" are two valid,
// distinct contexts. Their derived report files (report.Prod.json and
// report.prod.json) differ as strings but resolve to the same file on
// case-insensitive filesystems (macOS APFS default, Windows NTFS).
// perContextOutputPaths must reject this up front regardless of the host OS,
// because report correctness should not depend on the filesystem the user
// happens to be on.
//
// Policy note: this is a conservative choice. On a case-sensitive filesystem
// (most Linux setups) the two paths would not actually collide. Rejecting
// case-only differences everywhere was chosen over runtime filesystem probing
// because it is simpler, deterministic, and avoids producing reports that
// work on the build machine but silently break on a colleague's Mac or
// Windows laptop.
func TestPerContextOutputPaths_RejectsCaseFoldedCollision(t *testing.T) {
	_, err := perContextOutputPaths("report.json", []string{"Prod", "prod"}, []string{"json"}, false)

	require.Error(t, err, "paths differing only by case should collide")
	assert.ErrorContains(t, err, "Prod")
	assert.ErrorContains(t, err, "prod")
	assert.ErrorContains(t, err, "report.Prod.json")
}

// Verify that contexts whose names differ by more than just case still pass.
func TestPerContextOutputPaths_CaseDifferentContextsPass(t *testing.T) {
	paths, err := perContextOutputPaths("report.json", []string{"production", "staging"}, []string{"json"}, false)

	require.NoError(t, err)
	assert.Equal(t, "report.production.json", paths["production"])
	assert.Equal(t, "report.staging.json", paths["staging"])
}

func TestPerContextOutputPaths_NoCollisions(t *testing.T) {
	paths, err := perContextOutputPaths("report.json", []string{"ctx-a", "ctx-b", "ctx-c"}, nil, false)

	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"ctx-a": "report.ctx-a.json",
		"ctx-b": "report.ctx-b.json",
		"ctx-c": "report.ctx-c.json",
	}, paths)
}

func TestFleetScan_RejectsCollidingContextsBeforeScanningAny(t *testing.T) {
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod/us-east-1", "prod_us-east-1"},
		Output:       "report.json",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.Error(t, err)
	assert.ErrorContains(t, err, "colliding")
	assert.Empty(t, ks.callsOutputs, "no context should be scanned once a collision is detected up front")
}

func TestFleetScan_RejectsCSVImageCompanionCollisionsBeforeScanning(t *testing.T) {
	for _, tt := range []struct {
		name      string
		contexts  []string
		fleetFile string
		wantErr   string
	}{
		{
			name:     "another context's posture report",
			contexts: []string{"prod", "prod-vulnerabilities"},
			wantErr:  "colliding --output path",
		},
		{
			name:     "canonically equivalent Unicode filenames",
			contexts: []string{"pr\u00f3d", "pro\u0301d-vulnerabilities"},
			wantErr:  "colliding --output path",
		},
		{
			name:     "canonically equivalent dotted I",
			contexts: []string{"\u0130", "I\u0307-vulnerabilities"},
			wantErr:  "colliding --output path",
		},
		{
			name:     "Unicode case and composition",
			contexts: []string{"J\u030c", "\u01f0-vulnerabilities"},
			wantErr:  "colliding --output path",
		},
		{
			name:     "Greek sigma case folding",
			contexts: []string{"\u03c2", "\u03c3-vulnerabilities"},
			wantErr:  "colliding --output path",
		},
		{
			name:     "Unicode case folding with expansion",
			contexts: []string{"Stra\u00dfe", "STRASSE-vulnerabilities"},
			wantErr:  "colliding --output path",
		},
		{
			name:      "combined fleet report",
			contexts:  []string{"prod"},
			fleetFile: "report.prod-vulnerabilities.csv",
			wantErr:   `per-context report for "prod"; the fleet report would overwrite it`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			info := cautils.ScanInfo{
				KubeContexts: tt.contexts,
				Output:       filepath.Join(dir, "report"),
				Format:       "json,csv",
				ScanImages:   true,
				ScanType:     cautils.ScanTypeCluster,
			}
			if tt.fleetFile != "" {
				info.FleetReport = filepath.Join(dir, tt.fleetFile)
			}
			ks := &fleetTrackingKubescape{}

			err := fleetScan(info, ks, nil, scanContextOnlyRunner)
			require.ErrorContains(t, err, tt.wantErr)
			assert.Empty(t, ks.callsOutputs)

			info.ScanImages = false
			require.NoError(t, fleetScan(info, ks, nil, scanContextOnlyRunner))
			assert.Len(t, ks.callsOutputs, len(tt.contexts))
		})
	}
}

// TestValidateKubeContextsSupported_FrameworkControlWorkloadAllowed guards
// against a realDir regression this PR's own dispatch tests can't catch: they
// all call cmd.RunE directly, bypassing scanCmd's PersistentPreRunE, which
// is where validateKubeContextsSupported actually runs against a realDir CLI
// invocation. Before framework/control/workload were added to its switch,
// validateKubeContextsSupported's default case rejected --kube-contexts for
// exactly the three subcommands this PR exists to support, breaking the
// feature end to end despite every dispatch test passing.
func TestValidateKubeContextsSupported_FrameworkControlWorkloadAllowed(t *testing.T) {
	for _, name := range []string{"framework", "control", "workload"} {
		cmd := &cobra.Command{Use: name}
		scanInfo := &cautils.ScanInfo{KubeContexts: []string{"ctx-a"}}
		if err := validateKubeContextsSupported(cmd, scanInfo); err != nil {
			t.Errorf("cmd.Name()=%q: validateKubeContextsSupported returned error, want nil: %v", name, err)
		}
	}
}

func TestFleetScan_RequiresClusterScanningContext(t *testing.T) {
	scanInfo := cautils.ScanInfo{
		KubeContexts:  []string{"ctx-a"},
		Output:        "report.json",
		InputPatterns: []string{"."}, // makes GetScanningContext() resolve to a non-cluster context
	}

	err := fleetScan(scanInfo, &mocks.MockIKubescape{}, nil, scanContextOnlyRunner)
	require.ErrorContains(t, err, "live-cluster scan")
}

func TestFleetScan_RequiresOutput(t *testing.T) {
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a"},
	}

	err := fleetScan(scanInfo, &mocks.MockIKubescape{}, nil, scanContextOnlyRunner)
	require.ErrorContains(t, err, "--output")
}

func TestFleetScan_RejectsDryRunBeforeScanningAny(t *testing.T) {
	scanInfo := cautils.ScanInfo{
		DryRun:       true,
		KubeContexts: []string{"ctx-a"},
		Output:       "report.json",
	}

	err := fleetScan(scanInfo, &mocks.MockIKubescape{}, nil, scanContextOnlyRunner)
	require.Error(t, err)
	assert.ErrorContains(t, err, "--dry-run cannot be combined with fleet scanning")
}

// fleetTrackingKubescape is a test-local IKubescape recording, per
// ScanContext call, the output path it was given (which encodes the
// context, via perContextOutputPath) - and optionally failing for
// caller-chosen output paths, so tests can assert fleetScan continues past
// a failing context instead of aborting the loop.
type fleetTrackingKubescape struct {
	mocks.MockIKubescape
	callsOutputs []string
	failOutputs  map[string]error
}

func (m *fleetTrackingKubescape) Context() context.Context { return context.Background() }

func (m *fleetTrackingKubescape) ScanContext(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	m.callsOutputs = append(m.callsOutputs, scanInfo.Output)
	if err, ok := m.failOutputs[scanInfo.Output]; ok {
		return nil, err
	}
	results := resultshandling.NewResultsHandler(nil, nil, &fakePrinter{})
	results.SetData(cautils.NewOPASessionObjMock())
	return results, nil
}

func TestFleetScan_ScansEveryContextAndDerivesDistinctOutputPaths(t *testing.T) {
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b", "ctx-c"},
		Output:       "report.json",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.NoError(t, err)
	assert.Equal(t, []string{"report.ctx-a.json", "report.ctx-b.json", "report.ctx-c.json"}, ks.callsOutputs)
}

func TestFleetScan_ContinuesPastFailingContextAndReportsIt(t *testing.T) {
	ks := &fleetTrackingKubescape{
		failOutputs: map[string]error{
			"report.ctx-b.json": errors.New("cluster unreachable"),
		},
	}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b", "ctx-c"},
		Output:       "report.json",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.Error(t, err)
	assert.ErrorContains(t, err, "1 of 3 context(s) failed")
	assert.ErrorContains(t, err, "ctx-b")
	assert.ErrorContains(t, err, "cluster unreachable")
	// ctx-a and ctx-c must still have been attempted despite ctx-b failing.
	assert.Equal(t, []string{"report.ctx-a.json", "report.ctx-b.json", "report.ctx-c.json"}, ks.callsOutputs)
}

func TestFleetScan_EachContextGetsAFreshScanID(t *testing.T) {
	var scanIDs []string
	ks := &fleetIDTrackingKubescape{onScan: func(si *cautils.ScanInfo) {
		scanIDs = append(scanIDs, si.ScanID)
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       "report.json",
		ScanType:     cautils.ScanTypeCluster,
	}
	scanInfo.ScanID = "should-not-be-reused"

	require.NoError(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner))

	require.Len(t, scanIDs, 2)
	assert.NotEqual(t, "should-not-be-reused", scanIDs[0])
	assert.NotEqual(t, "should-not-be-reused", scanIDs[1])
	assert.NotEqual(t, scanIDs[0], scanIDs[1], "each context must get its own ScanID, not share one across the fleet")
}

type fleetIDTrackingKubescape struct {
	mocks.MockIKubescape
	onScan func(*cautils.ScanInfo)
}

func (m *fleetIDTrackingKubescape) Context() context.Context { return context.Background() }

func (m *fleetIDTrackingKubescape) ScanContext(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	// Mirrors what the realDir Scan/ScanContext does via scanInfo.Init: assign a
	// ScanID if one isn't already set. CloneForContext is what's under test
	// here - it must have cleared ScanID before this call ever sees it.
	if scanInfo.ScanID == "" {
		scanInfo.ScanID = "generated-" + scanInfo.Output
	}
	m.onScan(scanInfo)
	results := resultshandling.NewResultsHandler(nil, nil, &fakePrinter{})
	results.SetData(cautils.NewOPASessionObjMock())
	return results, nil
}

// TestGetFrameworkCmd_KubeContextsDispatchesToFleetScan, TestGetControlCmd_*,
// and TestGetWorkloadCmd_* below exercise each command's realDir RunE end to
// end with --kube-contexts set, proving the dispatch added alongside
// runFrameworkScan/runControlScan/runWorkloadScan actually reaches
// fleetScan and scans every requested context - not just that fleetScan
// itself works in isolation (covered above) or that the single-context path
// still works (covered by each command's own pre-existing tests).

func TestGetFrameworkCmd_KubeContextsDispatchesToFleetScan(t *testing.T) {
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       "report.json",
	}

	cmd := getFrameworkCmd(ks, &scanInfo)
	err := cmd.RunE(&cobra.Command{}, []string{"nsa"})

	require.NoError(t, err)
	assert.Equal(t, []string{"report.ctx-a.json", "report.ctx-b.json"}, ks.callsOutputs)
}

func TestGetControlCmd_KubeContextsDispatchesToFleetScan(t *testing.T) {
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       "report.json",
	}

	cmd := getControlCmd(ks, &scanInfo)
	err := cmd.RunE(&cobra.Command{}, []string{"C-0058"})

	require.NoError(t, err)
	assert.Equal(t, []string{"report.ctx-a.json", "report.ctx-b.json"}, ks.callsOutputs)
}

func TestGetWorkloadCmd_KubeContextsDispatchesToFleetScan(t *testing.T) {
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       "report.json",
	}

	cmd := getWorkloadCmd(ks, &scanInfo)
	err := cmd.RunE(&cobra.Command{}, []string{"Deployment/nginx"})

	require.NoError(t, err)
	assert.Equal(t, []string{"report.ctx-a.json", "report.ctx-b.json"}, ks.callsOutputs)
}

// fleetReportFromFile decodes the fleet report fleetScan wrote to path.
func fleetReportFromFile(t *testing.T, path string) fleet.FleetReport {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err, "fleet report was not written")
	var report fleet.FleetReport
	require.NoError(t, json.Unmarshal(raw, &report), "fleet report is not valid JSON")
	return report
}

// resultsWithControl builds a ResultsHandler whose session carries C-0016
// with the given status, so a test can see the cell it produces in the matrix.
// The session also carries a raw resource, so a test can check it is not
// copied into the fleet report.
func resultsWithControl(status apis.ScanningStatus, complianceScore float32) *resultshandling.ResultsHandler {
	const controlID = "C-0016"
	session := cautils.NewOPASessionObjMock()
	session.Report.SummaryDetails.ComplianceScore = complianceScore
	session.Report.SummaryDetails.Controls = reportsummary.ControlSummaries{
		controlID: {
			ControlID:  controlID,
			Name:       "Allow privilege escalation",
			StatusInfo: apis.StatusInfo{InnerStatus: status},
			Status:     status,
		},
	}
	session.ScanCoverage = cautils.ScanCoverage{CoverageScore: 100, EvaluatedControls: 1, TotalControls: 1}
	session.AllResources["apps/v1/default/Deployment/web"] = nil

	results := resultshandling.NewResultsHandler(nil, nil, &fakePrinter{})
	results.SetData(session)
	return results
}

// fleetOutcomeKubescape lets a test choose, per context, what ScanContext
// returns: results, an error, or both.
type fleetOutcomeKubescape struct {
	mocks.MockIKubescape
	outcomes map[string]func() (*resultshandling.ResultsHandler, error)
}

func (m *fleetOutcomeKubescape) Context() context.Context { return context.Background() }

func (m *fleetOutcomeKubescape) ScanContext(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	if outcome, ok := m.outcomes[scanInfo.GetClusterContextName()]; ok {
		return outcome()
	}
	return resultsWithControl(apis.StatusPassed, 100), nil
}

// collectionFailure stands in for the error resourcehandler returns when every
// resource query failed: it carries each query's error and matches
// ErrNoResourcesCollected.
type collectionFailure []error

func (f collectionFailure) Error() string {
	messages := make([]string, 0, len(f))
	for _, err := range f {
		messages = append(messages, err.Error())
	}
	return resourcehandler.ErrNoResourcesCollected.Error() + ": " + strings.Join(messages, "; ")
}

func (f collectionFailure) Unwrap() []error { return f }

func (f collectionFailure) Is(target error) bool {
	return target == resourcehandler.ErrNoResourcesCollected
}

// answeredCollection is a collectionFailure in which some other query got a
// response from the API server, the way resourcehandler reports it.
type answeredCollection struct {
	collectionFailure
}

func (answeredCollection) APIServerAnswered() bool { return true }

// connectionRefused is what one resource query returns when nothing answers at
// the cluster's API server address.
func connectionRefused(name string) error {
	return &url.Error{
		Op:  "Get",
		URL: "https://" + name + ":6443/api/v1/pods",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")},
	}
}

// refusedConnection is what a context's scan returns when nothing answers at
// its API server address.
func refusedConnection(name string) error {
	return collectionFailure{connectionRefused(name), connectionRefused(name)}
}

// dialTimeout returns the error a dial produces when the API server never
// answers the connection attempt. It matches context.DeadlineExceeded, which is
// exactly why interruption cannot be read from the error.
func dialTimeout(t *testing.T) error {
	t.Helper()
	expired, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	_, err := (&net.Dialer{}).DialContext(expired, "tcp", "127.0.0.1:1")
	var opErr *net.OpError
	require.ErrorAs(t, err, &opErr)
	require.Equal(t, "dial", opErr.Op)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	return err
}

func TestClusterUnreachable(t *testing.T) {
	refused := connectionRefused("prod")
	timedOut := dialTimeout(t)
	var dialErr *net.OpError
	require.ErrorAs(t, timedOut, &dialErr)
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("rbac"))
	noSuchHost := &url.Error{Op: "Get", URL: "https://prod:6443/api", Err: &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "prod", IsNotFound: true}}}
	proxyDown := &url.Error{Op: "Get", URL: "https://prod:6443/api", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}}}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "connection refused", err: collectionFailure{refused}, want: true},
		{name: "name did not resolve", err: collectionFailure{noSuchHost}, want: true},
		{name: "proxy could not be reached", err: collectionFailure{proxyDown}, want: true},
		{name: "connection timed out", err: collectionFailure{timedOut}, want: true},
		{name: "no response in time", err: collectionFailure{&url.Error{Op: "Get", URL: "https://prod:6443/api", Err: dialErr.Err}}, want: true},
		{name: "every query failed to connect", err: fmt.Errorf("scan: %w", collectionFailure{refused, noSuchHost}), want: true},
		{name: "one query was answered with a refusal", err: collectionFailure{refused, forbidden}, want: false},
		{name: "server answered and refused", err: collectionFailure{forbidden}, want: false},
		{name: "certificate rejected", err: collectionFailure{&url.Error{Op: "Get", URL: "https://prod:6443/api", Err: errors.New("x509: certificate signed by unknown authority")}}, want: false},
		{name: "connection reset after it was opened", err: collectionFailure{&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}}, want: false},
		{name: "response body timed out", err: collectionFailure{fmt.Errorf("unexpected error when reading response body: %w", dialErr.Err)}, want: false},
		{name: "another query was answered", err: answeredCollection{collectionFailure{refused}}, want: false},
		{name: "network failure outside resource collection", err: fmt.Errorf("failed to download policies: %w", refused), want: false},
		{name: "kubeconfig could not be loaded", err: core.ErrClusterConnection, want: false},
		{name: "no queries", err: collectionFailure{}, want: false},
		{name: "no error", err: nil, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clusterUnreachable(tt.err))
		})
	}
}

// TestClusterUnreachable_RealRefusedConnection checks the classifier against
// the error the network stack actually produces, not only hand-built ones.
func TestClusterUnreachable_RealRefusedConnection(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	_, err = (&net.Dialer{Timeout: time.Second}).Dial("tcp", address)
	require.Error(t, err)

	assert.True(t, clusterUnreachable(collectionFailure{err}))
}

// TestClusterUnreachable_RealResponseTimeouts checks both kinds of timeout the
// Kubernetes client actually produces: one before any response arrives, and one
// reading the body after the server has already answered.
func TestClusterUnreachable_RealResponseTimeouts(t *testing.T) {
	release := make(chan struct{})
	stall := func(r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { stall(r) }))
	answered := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		stall(r)
	}))
	t.Cleanup(func() {
		silent.Close()
		answered.Close()
	})
	t.Cleanup(func() { close(release) })

	list := func(host string) error {
		client, err := dynamic.NewForConfig(&rest.Config{Host: host, Timeout: 200 * time.Millisecond})
		require.NoError(t, err)
		_, err = client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).List(context.Background(), metav1.ListOptions{})
		require.Error(t, err)
		return err
	}

	assert.True(t, clusterUnreachable(collectionFailure{list(silent.URL)}),
		"no response arrived before the timeout")
	assert.False(t, clusterUnreachable(collectionFailure{list(answered.URL)}),
		"the server sent a response before the body read timed out")
}

func TestNewClusterResult_ClassifiesByResultsFirstThenError(t *testing.T) {
	tests := []struct {
		name       string
		results    *resultshandling.ResultsHandler
		err        error
		wantStatus fleet.ClusterScanStatus
		wantReport bool
	}{
		{
			name:       "scan completed cleanly",
			results:    resultsWithControl(apis.StatusPassed, 100),
			wantStatus: fleet.ClusterScanned,
			wantReport: true,
		},
		{
			// The case the classification exists for. Every runner returns its
			// results together with an error on a threshold breach, and that
			// cluster was measured. Treating the error as a failed scan would
			// drop the one cluster an operator most needs to see.
			name:       "scan completed but breached its compliance threshold",
			results:    resultsWithControl(apis.StatusFailed, 40),
			err:        errors.New("scan compliance-score is below permitted threshold: 40.00 (compliance-threshold: 80.00)"),
			wantStatus: fleet.ClusterScanned,
			wantReport: true,
		},
		{
			name:       "api server never reached",
			err:        refusedConnection("prod"),
			wantStatus: fleet.ClusterUnreachable,
		},
		{
			// A dial timeout matches context.DeadlineExceeded, but the run's
			// own context was still live, so the cluster did not answer.
			name:       "api server never answered while the run was live",
			err:        collectionFailure{dialTimeout(t)},
			wantStatus: fleet.ClusterUnreachable,
		},
		{
			name:       "api server answered and refused",
			err:        apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("rbac")),
			wantStatus: fleet.ClusterError,
		},
		{
			name:       "kubeconfig could not be loaded",
			err:        fmt.Errorf("%w: %w", core.ErrClusterConnection, errors.New(`cluster "no-such-cluster" not found`)),
			wantStatus: fleet.ClusterError,
		},
		{
			name:       "run interrupted",
			err:        interruptedError{err: context.Canceled},
			wantStatus: fleet.ClusterCancelled,
		},
		{
			name:       "per-cluster scan timeout expired",
			err:        interruptedError{err: fmt.Errorf("scan aborted: %w", context.DeadlineExceeded)},
			wantStatus: fleet.ClusterCancelled,
		},
		{
			name:       "scan started and failed inside",
			err:        errors.New("policy download failed"),
			wantStatus: fleet.ClusterError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := newClusterResult("prod", tt.results, tt.err, 90*time.Second)

			assert.Equal(t, "prod", got.ClusterID)
			assert.Equal(t, "prod", got.Context)
			assert.Equal(t, "1m30s", got.Duration)
			assert.Equal(t, tt.wantStatus, got.Status)
			assert.Equal(t, tt.wantReport, got.Scanned(), "Scanned() must agree with the status")

			if tt.wantReport {
				require.NotNil(t, got.ComplianceScore)
				require.NotNil(t, got.Coverage)
				assert.Empty(t, got.Error, "a scanned cluster's gate failure belongs to the exit code, not to the cluster row")
				return
			}
			assert.Nil(t, got.Report)
			assert.Nil(t, got.ComplianceScore, "an unscanned cluster must not carry a score")
			assert.Nil(t, got.Coverage, "an unscanned cluster must not carry coverage")
			assert.Equal(t, tt.err.Error(), got.Error, "the error is kept verbatim so the reader can tell an expired credential from an unroutable API server")
		})
	}
}

func TestNewClusterResult_DropsRawResourcesButKeepsResults(t *testing.T) {
	results := resultsWithControl(apis.StatusFailed, 0)
	require.NotEmpty(t, results.GetData().AllResources, "fixture must start with a raw resource for this test to mean anything")
	require.False(t, results.GetData().OmitRawResources, "the drop must not depend on --omit-raw-resources")

	got := newClusterResult("prod", results, nil, time.Second)

	require.NotNil(t, got.Report)
	assert.Nil(t, got.Report.Resources, "raw manifests already live in the per-context file; holding them for every cluster until the run ends is the cost the fleet report must not pay")
	assert.NotNil(t, got.Report.Results, "per-resource results are what later aggregation reads and must be kept")
	assert.Contains(t, got.Report.SummaryDetails.Controls, "C-0016")
}

func TestFleetScan_WritesFleetReportAcrossEveryOutcome(t *testing.T) {
	dir := t.TempDir()
	fleetReport := filepath.Join(dir, "fleet.json")
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusFailed, 40), errors.New("scan compliance-score is below permitted threshold")
		},
		"staging": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusPassed, 100), nil
		},
		"dr": func() (*resultshandling.ResultsHandler, error) {
			return nil, refusedConnection("dr")
		},
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging", "dr"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  fleetReport,
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	// prod breached its gate and dr was unreachable, so the exit code still
	// reports two failures. Writing the fleet report changes nothing there.
	require.ErrorContains(t, err, "2 of 3 context(s) failed")

	report := fleetReportFromFile(t, fleetReport)
	assert.Equal(t, []string{"prod", "staging", "dr"}, report.Metadata.Contexts)
	assert.False(t, report.Metadata.GeneratedAt.IsZero())

	require.Len(t, report.Clusters, 3, "every requested context gets a row, scanned or not")
	byID := map[string]fleet.ClusterResult{}
	for _, cluster := range report.Clusters {
		byID[cluster.ClusterID] = cluster
	}
	assert.Equal(t, fleet.ClusterScanned, byID["prod"].Status, "a threshold breach is still a scanned cluster")
	prod := byID["prod"]
	assert.True(t, prod.Scanned())
	assert.Equal(t, fleet.ClusterScanned, byID["staging"].Status)
	assert.Equal(t, fleet.ClusterUnreachable, byID["dr"].Status)
	assert.Contains(t, byID["dr"].Error, "connection refused")
	assert.Nil(t, byID["dr"].ComplianceScore)

	require.Len(t, report.ControlMatrix.Controls, 1)
	row := report.ControlMatrix.Controls[0]
	assert.Equal(t, "C-0016", row.ControlID)
	assert.Equal(t, fleet.CellFailed, row.ByCluster["prod"].Status)
	assert.Equal(t, fleet.CellPassed, row.ByCluster["staging"].Status)
	assert.NotContains(t, row.ByCluster, "dr", "an unreachable cluster has no opinion about any control")
}

// resultsWithCoverage is resultsWithControl with a chosen coverage score, so a
// test can drive the rollup's coverage floor.
func resultsWithCoverage(status apis.ScanningStatus, complianceScore, coverageScore float32) *resultshandling.ResultsHandler {
	results := resultsWithControl(status, complianceScore)
	results.GetData().ScanCoverage.CoverageScore = coverageScore
	results.GetData().ScanCoverage.Degraded = coverageScore < 100
	return results
}

func TestFleetScan_FleetReportCarriesTheComplianceRollup(t *testing.T) {
	dir := t.TempDir()
	fleetReport := filepath.Join(dir, "fleet.json")
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) { return resultsWithControl(apis.StatusFailed, 60), nil },
		"staging": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusPassed, 100), nil
		},
		"dr": func() (*resultshandling.ResultsHandler, error) {
			return nil, refusedConnection("dr")
		},
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging", "dr"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  fleetReport,
		ScanType:     cautils.ScanTypeCluster,
	}

	require.Error(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner), "dr was unreachable")

	report := fleetReportFromFile(t, fleetReport)
	require.NotNil(t, report.Compliance.ComplianceScore)
	assert.InDelta(t, 80, *report.Compliance.ComplianceScore, 0.001, "the mean of prod's 60 and staging's 100")
	assert.Equal(t, 2, report.Compliance.ClustersScored)
	assert.Equal(t, 3, report.Compliance.ClustersTotal)

	require.Len(t, report.Compliance.Excluded, 1)
	assert.Equal(t, "dr", report.Compliance.Excluded[0].ClusterID)
	assert.Equal(t, fleet.ExcludedNotScanned, report.Compliance.Excluded[0].Reason,
		"a cluster nobody could reach has no opinion about compliance")
}

func TestFleetScan_RollupFloorComesFromFailCoverageBelow(t *testing.T) {
	newScanInfo := func(dir string, threshold float32) cautils.ScanInfo {
		return cautils.ScanInfo{
			KubeContexts:          []string{"prod", "dr"},
			Output:                filepath.Join(dir, "report.json"),
			FleetReport:           filepath.Join(dir, "fleet.json"),
			ScanType:              cautils.ScanTypeCluster,
			FailCoverageThreshold: threshold,
		}
	}
	// dr scanned almost nothing and passed what little it ran. Whether its 100
	// counts is exactly what --fail-coverage-below decides.
	outcomes := func() map[string]func() (*resultshandling.ResultsHandler, error) {
		return map[string]func() (*resultshandling.ResultsHandler, error){
			"prod": func() (*resultshandling.ResultsHandler, error) {
				return resultsWithCoverage(apis.StatusFailed, 50, 100), nil
			},
			"dr": func() (*resultshandling.ResultsHandler, error) {
				return resultsWithCoverage(apis.StatusPassed, 100, 5), nil
			},
		}
	}

	t.Run("no threshold means no floor", func(t *testing.T) {
		dir := t.TempDir()
		scanInfo := newScanInfo(dir, 0)
		require.NoError(t, fleetScan(scanInfo, &fleetOutcomeKubescape{outcomes: outcomes()}, nil, scanContextOnlyRunner))

		report := fleetReportFromFile(t, scanInfo.FleetReport)
		require.NotNil(t, report.Compliance.ComplianceScore)
		assert.InDelta(t, 75, *report.Compliance.ComplianceScore, 0.001,
			"an operator who set no threshold asked for nothing to be dropped")
		assert.Empty(t, report.Compliance.Excluded)
		assert.InDelta(t, 0, report.Compliance.MinCoverage, 0)
	})

	t.Run("a threshold holds the barely scanned cluster back", func(t *testing.T) {
		dir := t.TempDir()
		scanInfo := newScanInfo(dir, 50)
		// prod fails its own coverage gate in a real run, but this runner does
		// not enforce gates, so the scan itself succeeds.
		require.NoError(t, fleetScan(scanInfo, &fleetOutcomeKubescape{outcomes: outcomes()}, nil, scanContextOnlyRunner))

		report := fleetReportFromFile(t, scanInfo.FleetReport)
		require.NotNil(t, report.Compliance.ComplianceScore)
		assert.InDelta(t, 50, *report.Compliance.ComplianceScore, 0.001,
			"dr's 100 came from a scan that barely ran and must not lift the fleet")
		assert.InDelta(t, 50, report.Compliance.MinCoverage, 0)
		require.Len(t, report.Compliance.Excluded, 1)
		assert.Equal(t, "dr", report.Compliance.Excluded[0].ClusterID)
		assert.Equal(t, fleet.ExcludedLowCoverage, report.Compliance.Excluded[0].Reason)
		require.NotNil(t, report.Compliance.Excluded[0].ComplianceScore)
		assert.InDelta(t, 100, *report.Compliance.Excluded[0].ComplianceScore, 0.001,
			"the uncounted score stays visible so the exclusion can be checked")
	})
}

func TestFleetScan_WithoutFleetReportWritesNothingExtra(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       filepath.Join(dir, "report.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	require.NoError(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the fake printer writes nothing, so anything here would be the fleet report appearing unasked")
}

// resultsNeverReadKubescape returns a ResultsHandler with no scan data behind
// it. Reading it (GetResults, GetComplianceScore) would panic, so a run that
// passes without a fleet report proves fleetScan never touched the results.
type resultsNeverReadKubescape struct {
	mocks.MockIKubescape
}

func (m *resultsNeverReadKubescape) Context() context.Context { return context.Background() }

func (m *resultsNeverReadKubescape) ScanContext(_ context.Context, _ *cautils.ScanInfo, _ []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	return resultshandling.NewResultsHandler(nil, nil, &fakePrinter{}), nil
}

func TestFleetScan_WithoutFleetReportDoesNotRetainOrReadResults(t *testing.T) {
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       filepath.Join(t.TempDir(), "report.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	// A plain --kube-contexts run must not pay for aggregation it did not ask
	// for. If fleetScan read the results here it would panic on the nil data.
	require.NoError(t, fleetScan(scanInfo, &resultsNeverReadKubescape{}, nil, scanContextOnlyRunner))
}

func TestFleetScan_UnwritableFleetReportIsAFailure(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  filepath.Join(dir, "report.json", "fleet.json"), // parent is a file path, so it cannot be a directory
		ScanType:     cautils.ScanTypeCluster,
	}

	// Make the parent exist as a file so MkdirAll fails on it.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte("{}"), 0o600))

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "fleet report was not written", "the run scanned every context but could not save what it was asked for")
	assert.NotContains(t, err.Error(), "context(s) failed", "the only context succeeded, so it must not be counted as a failure")
	assert.Equal(t, []string{filepath.Join(dir, "report.ctx-a.json")}, ks.callsOutputs, "the context was still scanned")
}

func TestFleetScan_ReportsContextFailuresAndFleetReportFailureSeparately(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"dr": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "dr"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  filepath.Join(dir, "report.json", "fleet.json"),
		ScanType:     cautils.ScanTypeCluster,
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte("{}"), 0o600))

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "1 of 2 context(s) failed", "only dr failed; the fleet report is not a context")
	require.ErrorContains(t, err, "dr: no route to host")
	require.ErrorContains(t, err, "fleet report:")
}

func TestValidateFleetReportPath_RejectsCollisionWithPerContextReport(t *testing.T) {
	paths, err := perContextOutputPaths("out/report.json", []string{"prod", "staging"}, nil, false)
	require.NoError(t, err)

	err = validateFleetReportPath("out/report.prod.json", paths, nil, false)
	require.ErrorContains(t, err, "prod")
	require.ErrorContains(t, err, "overwrite")

	assert.NoError(t, validateFleetReportPath("out/fleet.json", paths, nil, false))
	assert.NoError(t, validateFleetReportPath("", paths, nil, false), "no fleet report requested, nothing to collide with")

	// The same file spelled two ways is still the same file.
	abs, err := filepath.Abs("out/report.staging.json")
	require.NoError(t, err)
	err = validateFleetReportPath(abs, paths, nil, false)
	require.ErrorContains(t, err, "staging", "an absolute --fleet-report must be caught against a relative --output")
}

func TestFleetScan_RejectsFleetReportCollidingWithPerContextReportBeforeScanning(t *testing.T) {
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       "report.json",
		FleetReport:  "report.prod.json",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "overwrite")
	assert.Empty(t, ks.callsOutputs, "a collision is a configuration error and must be reported before any cluster is touched")
}

// TestValidateFleetReportPath_RejectsCollisionDifferingOnlyInCase covers the
// spellings the per-context collision check already folds: on Windows and
// macOS they name the per-context report itself.
func TestValidateFleetReportPath_RejectsCollisionDifferingOnlyInCase(t *testing.T) {
	paths, err := perContextOutputPaths("out/caf\u00e9.json", []string{"prod", "staging"}, nil, false)
	require.NoError(t, err)

	for _, fleetReport := range []string{
		"out/CAF\u00c9.prod.json",
		"out/caf\u00e9.PROD.json",
		"out/caf\u00e9.prod.JSON",
		"out/cafe\u0301.prod.json", // decomposed é
	} {
		t.Run(fleetReport, func(t *testing.T) {
			err := validateFleetReportPath(fleetReport, paths, nil, false)
			require.ErrorContains(t, err, `per-context report for "prod"`)
		})
	}
	assert.NoError(t, validateFleetReportPath("out/CAF\u00c9.fleet.json", paths, nil, false))
}

// TestFleetScan_RejectsFleetReportDifferingInCaseBeforeScanning is the case
// spelling of TestFleetScan_RejectsFleetReportCollidingWithPerContextReportBeforeScanning:
// the collision must be reported before any cluster is scanned, not found by
// file identity once every context has been scanned.
func TestFleetScan_RejectsFleetReportDifferingInCaseBeforeScanning(t *testing.T) {
	t.Chdir(t.TempDir())
	ks := &fleetFileWritingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "dev"},
		Output:       "report.json",
		FleetReport:  "REPORT.prod.json",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "resolves to the per-context report")
	assert.Empty(t, ks.callsOutputs, "a collision is a configuration error and must be reported before any cluster is touched")
}

// TestFleetScan_FleetReportDifferingInCaseWithFailedContextWritesNothing is the
// case spelling of TestFleetScan_DanglingSymlinkWithFailedContextWritesNothingAtPerContextPath:
// prod writes no report, so on Windows and macOS the fleet JSON would be left at
// prod's report path, looking like prod's report.
func TestFleetScan_FleetReportDifferingInCaseWithFailedContextWritesNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       "report.json",
		FleetReport:  "REPORT.prod.json",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "resolves to the per-context report")
	assert.NoFileExists(t, "REPORT.prod.json", "fleet JSON must not be written at the per-context path")
}

// fleetFileWritingKubescape writes a per-context report file the way a realDir
// printer would, so tests can check what happens once those files exist.
type fleetFileWritingKubescape struct {
	mocks.MockIKubescape
	callsOutputs []string
}

func (m *fleetFileWritingKubescape) Context() context.Context { return context.Background() }

func (m *fleetFileWritingKubescape) ScanContext(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
	m.callsOutputs = append(m.callsOutputs, scanInfo.Output)
	if err := os.WriteFile(scanInfo.Output, []byte(`{"clusterName":"`+scanInfo.GetClusterContextName()+`"}`), 0o600); err != nil {
		return nil, err
	}
	return resultsWithControl(apis.StatusPassed, 100), nil
}

func TestFleetScan_ReplacesFleetReportSymlinkWithoutOverwritingPerContextReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	perContext := filepath.Join(dir, "report.prod.json")
	require.NoError(t, os.WriteFile(perContext, []byte(`{"from":"previous run"}`), 0o600))
	link := filepath.Join(dir, "fleet.json")
	require.NoError(t, os.Symlink(perContext, link))

	ks := &fleetFileWritingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  link,
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.NoError(t, err)
	assert.Equal(t, []string{perContext}, ks.callsOutputs, "the replaceable final symlink must not block scanning")
	got, readErr := os.ReadFile(filepath.Clean(perContext))
	require.NoError(t, readErr)
	assert.JSONEq(t, `{"clusterName":"prod"}`, string(got), "the per-context report must be untouched")
	info, lstatErr := os.Lstat(link)
	require.NoError(t, lstatErr)
	assert.Zero(t, info.Mode()&os.ModeSymlink, "the fleet report replaces the symlink entry")
	report := fleetReportFromFile(t, link)
	assert.Equal(t, []string{"prod"}, report.Metadata.Contexts)
}

func TestFleetScan_ReplacesDanglingFleetReportSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	perContext := filepath.Join(dir, "report.prod.json")
	link := filepath.Join(dir, "fleet.json")
	require.NoError(t, os.Symlink(perContext, link))

	ks := &fleetFileWritingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  link,
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.NoError(t, err)
	assert.Equal(t, []string{perContext}, ks.callsOutputs)
	got, readErr := os.ReadFile(perContext)
	require.NoError(t, readErr)
	assert.JSONEq(t, `{"clusterName":"prod"}`, string(got))
	info, lstatErr := os.Lstat(link)
	require.NoError(t, lstatErr)
	assert.Zero(t, info.Mode()&os.ModeSymlink, "the fleet report replaces the dangling symlink entry")
	report := fleetReportFromFile(t, link)
	assert.Equal(t, []string{"prod"}, report.Metadata.Contexts)
}

func TestFleetScan_DanglingFleetReportSymlinkWithFailedContextDoesNotCreatePerContextPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	perContext := filepath.Join(dir, "report.prod.json")
	link := filepath.Join(dir, "fleet.json")
	require.NoError(t, os.Symlink(perContext, link))

	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  link,
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "1 of 1 context(s) failed")
	assert.NotContains(t, err.Error(), "resolves to the per-context report")
	assert.NoFileExists(t, perContext, "fleet JSON must not be written through the link to the per-context path")
	info, lstatErr := os.Lstat(link)
	require.NoError(t, lstatErr)
	assert.Zero(t, info.Mode()&os.ModeSymlink, "the fleet report replaces the dangling symlink entry")
	report := fleetReportFromFile(t, link)
	assert.Equal(t, []string{"prod"}, report.Metadata.Contexts)
}

func TestValidateFleetReportPath_MatchesAtomicReplacementOfFinalEntry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	for _, tc := range []struct {
		name      string
		linkEntry func(t *testing.T, perContext, fleetPath string)
	}{
		{
			name: "final symlink",
			linkEntry: func(t *testing.T, perContext, fleetPath string) {
				require.NoError(t, os.Symlink(perContext, fleetPath))
			},
		},
		{
			name: "final hard link",
			linkEntry: func(t *testing.T, perContext, fleetPath string) {
				require.NoError(t, os.Link(perContext, fleetPath))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			perContext := filepath.Join(dir, "report.prod.json")
			fleetPath := filepath.Join(dir, "fleet.json")
			require.NoError(t, os.WriteFile(perContext, []byte(`{"from":"per-context"}`), 0o600))
			tc.linkEntry(t, perContext, fleetPath)

			outputPaths, err := perContextOutputPaths(filepath.Join(dir, "report.json"), []string{"prod"}, []string{"json"}, false)
			require.NoError(t, err)
			require.NoError(t, validateFleetReportPath(fleetPath, outputPaths, []string{"json"}, false))

			require.NoError(t, writeFleetReport(fleetPath, &fleet.FleetReport{
				Metadata: fleet.FleetMetadata{Contexts: []string{"prod"}},
			}))

			got, err := os.ReadFile(perContext)
			require.NoError(t, err)
			assert.JSONEq(t, `{"from":"per-context"}`, string(got), "the per-context report must remain intact")
			info, err := os.Lstat(fleetPath)
			require.NoError(t, err)
			assert.Zero(t, info.Mode()&os.ModeSymlink)
			assert.Equal(t, []string{"prod"}, fleetReportFromFile(t, fleetPath).Metadata.Contexts)
		})
	}
}

func TestValidateFleetReportPath_RejectsPerContextDestinationSymlinkOntoFleetEntry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	for _, tc := range []struct {
		name       string
		fleetPath  func(dir string) string
		linkTarget func(dir string) string
	}{
		{
			name:       "destination symlink writes through to fleet entry",
			fleetPath:  func(dir string) string { return filepath.Join(dir, "fleet.json") },
			linkTarget: func(dir string) string { return filepath.Join(dir, "fleet.json") },
		},
		{
			name:       "fleet report names the per-context destination entry itself",
			fleetPath:  func(dir string) string { return filepath.Join(dir, "report.prod.json") },
			linkTarget: func(dir string) string { return filepath.Join(dir, "victim.json") },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fleetPath := tc.fleetPath(dir)
			perContext := filepath.Join(dir, "report.prod.json")
			target := tc.linkTarget(dir)
			require.NoError(t, os.WriteFile(target, []byte(`{"from":"previous run"}`), 0o600))
			require.NoError(t, os.Symlink(target, perContext))

			outputPaths, err := perContextOutputPaths(filepath.Join(dir, "report.json"), []string{"prod"}, []string{"json"}, false)
			require.NoError(t, err)
			err = validateFleetReportPath(fleetPath, outputPaths, []string{"json"}, false)

			require.ErrorContains(t, err, `per-context report for "prod"`)
		})
	}
}

func TestValidateFleetReportPath_RejectsPerContextSymlinkChainThroughFleetEntry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	fleetPath := filepath.Join(dir, "fleet.json")
	perContext := filepath.Join(dir, "report.prod.json")
	stored := filepath.Join(dir, "stored.json")
	require.NoError(t, os.WriteFile(stored, []byte(`{"from":"previous run"}`), 0o600))
	require.NoError(t, os.Symlink(fleetPath, perContext))
	require.NoError(t, os.Symlink(stored, fleetPath))

	outputPaths, err := perContextOutputPaths(filepath.Join(dir, "report.json"), []string{"prod"}, []string{"json"}, false)
	require.NoError(t, err)
	err = validateFleetReportPath(fleetPath, outputPaths, []string{"json"}, false)

	require.ErrorContains(t, err, `per-context report for "prod"`)
}

func TestFleetScan_RejectsSymlinkedParentDirectoryWithFailedContext(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realDir")
	require.NoError(t, os.Mkdir(realDir, 0o750))
	alias := filepath.Join(dir, "alias")
	require.NoError(t, os.Symlink(realDir, alias))

	// prod fails, so realDir/report.prod.json is never written. The fleet report
	// path names the same file through the aliased directory; nothing on the
	// final component is a link, so only a parent-aware comparison sees it.
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(realDir, "report.json"),
		FleetReport:  filepath.Join(alias, "report.prod.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "resolves to the per-context report")
	assert.NoFileExists(t, filepath.Join(realDir, "report.prod.json"), "fleet JSON must not land at the per-context path through the aliased directory")
}

func TestFleetScan_RechecksCSVImageCompanionAliasAfterScanning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	outputDir := t.TempDir()
	fleetDir := filepath.Join(t.TempDir(), "fleet")
	companion := filepath.Join(outputDir, "report.prod-vulnerabilities.csv")
	const imageCSV = "Image,Platform\n"

	ks := &fleetOutcomeKubescape{
		outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
			"prod": func() (*resultshandling.ResultsHandler, error) {
				require.NoError(t, os.WriteFile(companion, []byte(imageCSV), 0o600))
				require.NoError(t, os.Symlink(outputDir, fleetDir))
				return resultsWithControl(apis.StatusPassed, 100), nil
			},
		},
	}
	info := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(outputDir, "report.csv"),
		FleetReport:  filepath.Join(fleetDir, filepath.Base(companion)),
		Format:       printer.CsvFormat,
		ScanImages:   true,
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(info, ks, nil, scanContextOnlyRunner)

	assert.ErrorContains(t, err, "fleet report was not written")
	assert.ErrorContains(t, err, "fleet report would overwrite it")
	got, readErr := os.ReadFile(companion)
	require.NoError(t, readErr)
	assert.Equal(t, imageCSV, string(got))
}

func TestFleetScan_RejectsSymlinkedOutputDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	realDir := filepath.Join(dir, "realDir")
	require.NoError(t, os.Mkdir(realDir, 0o750))
	alias := filepath.Join(dir, "alias")
	require.NoError(t, os.Symlink(realDir, alias))

	// The link is on the --output side this time and the fleet report path is
	// plain. The comparison has to be symmetric.
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(alias, "report.json"),
		FleetReport:  filepath.Join(realDir, "report.prod.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "resolves to the per-context report")
	assert.Empty(t, ks.callsOutputs, "caught before scanning")
}

func TestPrinterDestinations_ResolvesTheExtensionEachFormatAppends(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		formats []string
		want    []string
	}{
		{
			// The case the collision check was blind to: --output report
			// derives report.prod, but the JSON printer writes report.prod.json.
			name:    "extensionless output gains the format extension",
			path:    "report.prod",
			formats: []string{"json"},
			want:    []string{"report.prod.json"},
		},
		{
			name:    "an extension already present is left alone",
			path:    "report.prod.json",
			formats: []string{"json"},
			want:    []string{"report.prod.json"},
		},
		{
			name:    "each format contributes its own destination",
			path:    "report.prod",
			formats: []string{"json", "pdf", "sarif"},
			want:    []string{"report.prod.json", "report.prod.pdf", "report.prod.sarif"},
		},
		{
			name:    "formats sharing an extension collapse to one destination",
			path:    "report.prod",
			formats: []string{"json", "gitlab-sast"},
			want:    []string{"report.prod.json"},
		},
		{
			name:    "no format requested leaves the path as given",
			path:    "report.prod",
			formats: nil,
			want:    []string{"report.prod"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.want, printerDestinations(tt.path, tt.formats, false))
		})
	}
}

func TestPerContextOutputPaths_RejectsCollisionOnlyVisibleAfterFormatResolution(t *testing.T) {
	// Neither derived path collides on its own, "report.prod" and
	// "report.prod.json", but under --format json the first gains the
	// extension the second already has and both printers write one file.
	_, err := perContextOutputPaths("report", []string{"prod", "prod.json"}, []string{"json"}, false)

	require.ErrorContains(t, err, "colliding")
	require.ErrorContains(t, err, "report.prod.json")
}

func TestValidateFleetReportPath_ComparesResolvedDestinations(t *testing.T) {
	paths, err := perContextOutputPaths("report", []string{"prod", "staging"}, []string{"json"}, false)
	require.NoError(t, err)

	// The raw per-context path is "report.prod"; what actually gets written is
	// "report.prod.json", and that is what the fleet report must not name.
	require.ErrorContains(t, validateFleetReportPath("report.prod.json", paths, []string{"json"}, false), "prod")

	assert.NoError(t, validateFleetReportPath("fleet.json", paths, []string{"json"}, false))
}

func TestFleetScan_RejectsFleetReportCollidingAfterFormatResolution(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(dir, "report"),
		Format:       "json",
		FleetReport:  filepath.Join(dir, "report.prod.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "overwrite")
	assert.Empty(t, ks.callsOutputs, "the JSON printer would write report.prod.json, so this must be caught before scanning")
}

func TestFleetScan_RejectsFleetReportCollidingWithOneOfSeveralFormats(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(dir, "report"),
		Format:       "json,pdf,sarif",
		// Collides with the sarif destination only.
		FleetReport: filepath.Join(dir, "report.prod.sarif"),
		ScanType:    cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "overwrite")
	assert.Empty(t, ks.callsOutputs, "every requested format's destination has to be checked, not just the first")
}

func TestValidateKubeContextsSupported_FleetReportRejectsPrivacyModes(t *testing.T) {
	cmd := &cobra.Command{Use: "scan"}

	// The fleet envelope takes ClusterID, Context, Metadata.Contexts and every
	// matrix key from the raw kube context name, which neither mode touches,
	// and each context transforms with its own mapping or key so nothing could
	// be joined across clusters anyway.
	err := validateKubeContextsSupported(cmd, &cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging"},
		FleetReport:  "fleet.json",
		Hide:         true,
	})
	require.ErrorContains(t, err, "--hide")

	err = validateKubeContextsSupported(cmd, &cautils.ScanInfo{
		KubeContexts:      []string{"prod", "staging"},
		FleetReport:       "fleet.json",
		EncryptionEnabled: true,
	})
	require.ErrorContains(t, err, "--encrypt")

	// Neither mode set is the ordinary fleet scan.
	securityView := string(cautils.SecurityViewType)
	assert.NoError(t, validateKubeContextsSupported(cmd, &cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging"},
		FleetReport:  "fleet.json",
		View:         securityView,
	}))

	// Without --fleet-report the modes are untouched, since each context's own
	// report is transformed exactly as a single-cluster scan would be.
	assert.NoError(t, validateKubeContextsSupported(cmd, &cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging"},
		Hide:         true,
		View:         securityView,
	}))
	assert.NoError(t, validateKubeContextsSupported(cmd, &cautils.ScanInfo{
		KubeContexts:      []string{"prod", "staging"},
		EncryptionEnabled: true,
		View:              securityView,
	}))
}

func TestValidateKubeContextsSupported_ViewNormalization(t *testing.T) {
	cmd := &cobra.Command{Use: "scan"}

	for _, view := range []string{"security", "Security", " security "} {
		assert.NoError(t, validateKubeContextsSupported(cmd, &cautils.ScanInfo{
			KubeContexts: []string{"prod", "staging"},
			View:         view,
		}), "view=%q should be accepted", view)
	}

	for _, view := range []string{"control", "Control", ""} {
		require.ErrorContains(t, validateKubeContextsSupported(cmd, &cautils.ScanInfo{
			KubeContexts: []string{"prod", "staging"},
			View:         view,
		}), "--kube-contexts is not yet supported", "view=%q should be rejected", view)
	}
}

func TestFleetReportRequested_AgreesWithValidation(t *testing.T) {
	// The predicate validation and execution share. A whitespace-only value is
	// "requested", which is why validateFleetReportValue rejects it rather
	// than letting either side quietly treat it as absent.
	assert.False(t, fleetReportRequested(""))
	assert.True(t, fleetReportRequested(" "))
	assert.True(t, fleetReportRequested("fleet.json"))

	require.NoError(t, validateFleetReportValue(""))
	require.NoError(t, validateFleetReportValue("fleet.json"))
	require.ErrorContains(t, validateFleetReportValue(" "), "blank")
	require.ErrorContains(t, validateFleetReportValue("\t\n"), "blank")
}

func TestValidateKubeContextsSupported_RejectsBlankFleetReport(t *testing.T) {
	cmd := &cobra.Command{Use: "scan"}

	// --fleet-report " " used to read as absent here and as present in
	// fleetScan, so it slipped past the privacy check and then wrote a file
	// named " " full of the identifiers --hide had just removed.
	for _, scanInfo := range []*cautils.ScanInfo{
		{KubeContexts: []string{"prod"}, FleetReport: " ", Hide: true},
		{KubeContexts: []string{"prod"}, FleetReport: " ", EncryptionEnabled: true},
		{KubeContexts: []string{"prod"}, FleetReport: " "},
		{FleetReport: " "},
	} {
		require.ErrorContains(t, validateKubeContextsSupported(cmd, scanInfo), "blank")
	}
}

func TestFleetScan_BlankFleetReportScansNothingAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetFileWritingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  " ",
		ScanType:     cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "blank")
	assert.Empty(t, ks.callsOutputs, "no context may be scanned")
	entries, readErr := os.ReadDir(dir)
	require.NoError(t, readErr)
	assert.Empty(t, entries, "nothing may be written, least of all a file named \" \"")
}

func TestFleetScan_PrivacyModesRejectedBeforeAnyScanOrWrite(t *testing.T) {
	tests := []struct {
		name        string
		fleetReport string
		mutate      func(*cautils.ScanInfo)
		wantErr     string
	}{
		{
			name:        "hide",
			fleetReport: "fleet.json",
			mutate:      func(s *cautils.ScanInfo) { s.Hide = true },
			wantErr:     "--hide",
		},
		{
			name:        "encrypt",
			fleetReport: "fleet.json",
			mutate:      func(s *cautils.ScanInfo) { s.EncryptionEnabled = true },
			wantErr:     "--encrypt",
		},
		{
			// The bypass: blank reads as absent to a trimming check, so the
			// privacy guard never ran and the report was written anyway.
			name:        "hide with a blank fleet report path",
			fleetReport: " ",
			mutate:      func(s *cautils.ScanInfo) { s.Hide = true },
			wantErr:     "blank",
		},
		{
			name:        "encrypt with a blank fleet report path",
			fleetReport: " ",
			mutate:      func(s *cautils.ScanInfo) { s.EncryptionEnabled = true },
			wantErr:     "blank",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			ks := &fleetFileWritingKubescape{}
			scanInfo := cautils.ScanInfo{
				KubeContexts: []string{"prod", "staging"},
				Output:       filepath.Join(dir, "report.json"),
				ScanType:     cautils.ScanTypeCluster,
			}
			if tt.fleetReport == " " {
				scanInfo.FleetReport = " "
			} else {
				scanInfo.FleetReport = filepath.Join(dir, tt.fleetReport)
			}
			tt.mutate(&scanInfo)

			err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

			require.ErrorContains(t, err, tt.wantErr)
			assert.Empty(t, ks.callsOutputs, "a privacy mode must stop the run before any cluster is scanned")
			entries, readErr := os.ReadDir(dir)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "no report of any kind may reach disk")
		})
	}
}

func TestResolvePath_AppliesDotDotAfterFollowingTheLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "target", "sub"), 0o750))
	require.NoError(t, os.Symlink(filepath.Join(dir, "target", "sub"), filepath.Join(dir, "link")))

	// Built by concatenation, not filepath.Join, which would clean away the
	// "link/.." this test exists for.
	viaLink := dir + "/link/../report.prod.json"

	got, err := resolvePath(viaLink)
	require.NoError(t, err)

	// The kernel follows link to target/sub and only then applies "..", so the
	// path names target/report.prod.json. Cleaning first would say the temp
	// directory instead, which is a different file.
	want, err := resolvePath(filepath.Join(dir, "target", "report.prod.json"))
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.NotEqual(t, filepath.Join(dir, "report.prod.json"), got,
		"lexical cleaning would land here, which is the bug")
}

func TestResolvePath_Forms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir, err := resolvePath(t.TempDir()) // the temp root may itself sit under a link
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "real", "sub"), 0o750))
	require.NoError(t, os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "absLink")))
	require.NoError(t, os.Symlink("real/sub", filepath.Join(dir, "relLink")))
	require.NoError(t, os.Symlink(filepath.Join(dir, "real", "missing"), filepath.Join(dir, "dangling")))

	tests := []struct {
		name string
		path string
		want string
	}{
		{"plain path that does not exist", dir + "/real/fleet.json", filepath.Join(dir, "real", "fleet.json")},
		{"symlinked parent", dir + "/absLink/fleet.json", filepath.Join(dir, "real", "fleet.json")},
		{"relative link target", dir + "/relLink/fleet.json", filepath.Join(dir, "real", "sub", "fleet.json")},
		{"dot dot after a relative link", dir + "/relLink/../fleet.json", filepath.Join(dir, "real", "fleet.json")},
		{"dot dot after an absolute link", dir + "/absLink/../fleet.json", filepath.Join(dir, "fleet.json")},
		{"dangling link is its target", dir + "/dangling", filepath.Join(dir, "real", "missing")},
		{"single dot segments", dir + "/./real/./fleet.json", filepath.Join(dir, "real", "fleet.json")},
		{"repeated separators", dir + "//real///fleet.json", filepath.Join(dir, "real", "fleet.json")},
		{"missing directory that will be created", dir + "/new/deeper/fleet.json", filepath.Join(dir, "new", "deeper", "fleet.json")},
		{"dot dot beneath a missing directory", dir + "/new/../fleet.json", filepath.Join(dir, "fleet.json")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolvePath(tt.path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolvePath_RejectsCycles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	require.NoError(t, os.Symlink(b, a))
	require.NoError(t, os.Symlink(a, b))

	_, err := resolvePath(a)
	require.ErrorContains(t, err, "symbolic links")
}

func TestResolvePath_PropagatesLookupErrors(t *testing.T) {
	orig := lstatPath
	t.Cleanup(func() { lstatPath = orig })
	dir, err := resolvePath(t.TempDir())
	require.NoError(t, err)
	blocked := filepath.Join(dir, "blocked")
	lstatPath = func(path string) (os.FileInfo, error) {
		if path == blocked {
			return nil, os.ErrPermission
		}
		return orig(path)
	}

	_, err = resolvePath(filepath.Join(blocked, "fleet.json"))
	require.ErrorIs(t, err, os.ErrPermission)

	for _, tc := range []struct {
		name        string
		fleetReport string
		output      string
	}{
		{
			name:        "fleet report path",
			fleetReport: filepath.Join(blocked, "fleet.json"),
			output:      filepath.Join(dir, "report.prod.json"),
		},
		{
			name:        "per-context output path",
			fleetReport: filepath.Join(dir, "fleet.json"),
			output:      filepath.Join(blocked, "report.prod.json"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFleetReportPath(tc.fleetReport, map[string]string{"prod": tc.output}, []string{"json"}, false)
			require.ErrorIs(t, err, os.ErrPermission)
		})
	}
}

func TestResolvePath_RelativePathResolvesAgainstTheWorkingDirectory(t *testing.T) {
	abs, err := resolvePath("fleet.json")
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(abs))

	cwd, err := os.Getwd()
	require.NoError(t, err)
	viaAbs, err := resolvePath(filepath.Join(cwd, "fleet.json"))
	require.NoError(t, err)
	assert.Equal(t, viaAbs, abs, "the same file named two ways must resolve equal")
}

func TestFleetScan_RejectsDotDotThroughSymlinkWhenTheContextFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated rights on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	require.NoError(t, os.MkdirAll(filepath.Join(target, "sub"), 0o750))
	require.NoError(t, os.Symlink(filepath.Join(target, "sub"), filepath.Join(dir, "link")))

	// prod fails, so target/report.prod.json is never written and neither
	// os.SameFile side has a file to compare. Only resolving the components in
	// the order the kernel does catches that link/.. reaches the reserved path.
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) { return nil, errors.New("no route to host") },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod"},
		Output:       filepath.Join(target, "report.json"),
		// Raw string on purpose: filepath.Join would clean away the trigger.
		FleetReport: dir + "/link/../report.prod.json",
		ScanType:    cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "resolves to the per-context report")
	assert.NoFileExists(t, filepath.Join(target, "report.prod.json"),
		"fleet JSON must not be created at the path reserved for prod's own report")
}

func TestValidateKubeContextsSupported_FleetReportRequiresKubeContexts(t *testing.T) {
	cmd := &cobra.Command{Use: "scan"}

	err := validateKubeContextsSupported(cmd, &cautils.ScanInfo{FleetReport: "fleet.json"})
	require.ErrorContains(t, err, "--fleet-report requires --kube-contexts")

	assert.NoError(t, validateKubeContextsSupported(cmd, &cautils.ScanInfo{}), "neither flag set is the ordinary single-cluster scan")
}

// TestPerContextOutputPath_DevNullStaysDevNull pins the discard sink through
// the per-context derivation. printer.ResolveOutputFile treats os.DevNull as a
// well-known sink and hands it back untouched, so a single-context scan with
// --output /dev/null throws its report away. Deriving "/dev/null.<context>"
// from it turns that same request into a real path in /dev: a write that fails
// with "permission denied" for an ordinary user, and that litters /dev with
// report files for the root user a scanner container usually runs as.
func TestPerContextOutputPath_DevNullStaysDevNull(t *testing.T) {
	got, err := perContextOutputPath(os.DevNull, "prod")

	require.NoError(t, err)
	assert.Equal(t, os.DevNull, got)
}

// TestPerContextOutputPaths_DevNullIsNotACollision covers the batch path: every
// context legitimately discards to the same sink, so sharing it is not the
// silent overwrite the collision check exists to catch.
func TestPerContextOutputPaths_DevNullIsNotACollision(t *testing.T) {
	paths, err := perContextOutputPaths(os.DevNull, []string{"prod", "staging"}, []string{"json"}, false)

	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"prod":    os.DevNull,
		"staging": os.DevNull,
	}, paths)
}

func TestFleetScan_FleetReportCarriesTheDivergence(t *testing.T) {
	dir := t.TempDir()
	fleetReport := filepath.Join(dir, "fleet.json")
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusPassed, 100), nil
		},
		"staging": func() (*resultshandling.ResultsHandler, error) { return resultsWithControl(apis.StatusFailed, 40), nil },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  fleetReport,
		ScanType:     cautils.ScanTypeCluster,
	}

	require.NoError(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner))

	report := fleetReportFromFile(t, fleetReport)
	require.Len(t, report.Divergence.Controls, 1)
	control := report.Divergence.Controls[0]
	assert.Equal(t, "C-0016", control.ControlID)
	assert.True(t, control.PostureDiverges)
	assert.Equal(t, []string{"prod"}, control.Passed)
	assert.Equal(t, []string{"staging"}, control.Failed)
	assert.Empty(t, report.Divergence.ReferenceCluster, "none was asked for")
}

func TestFleetScan_DivergenceUsesTheReferenceCluster(t *testing.T) {
	dir := t.TempDir()
	fleetReport := filepath.Join(dir, "fleet.json")
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusPassed, 100), nil
		},
		"staging": func() (*resultshandling.ResultsHandler, error) { return resultsWithControl(apis.StatusFailed, 40), nil },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts:     []string{"prod", "staging"},
		Output:           filepath.Join(dir, "report.json"),
		FleetReport:      fleetReport,
		ReferenceCluster: "prod",
		ScanType:         cautils.ScanTypeCluster,
	}

	require.NoError(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner))

	report := fleetReportFromFile(t, fleetReport)
	assert.Equal(t, "prod", report.Divergence.ReferenceCluster)
	assert.False(t, report.Divergence.ReferenceUnavailable)
	require.Len(t, report.Divergence.Controls, 1)
	assert.Equal(t, fleet.CellPassed, report.Divergence.Controls[0].ReferenceStatus,
		"the reference's own verdict is what the others are read against")
}

func TestFleetScan_ReferenceClusterThatCouldNotBeScanned(t *testing.T) {
	dir := t.TempDir()
	fleetReport := filepath.Join(dir, "fleet.json")
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"golden": func() (*resultshandling.ResultsHandler, error) {
			return nil, refusedConnection("golden")
		},
		"prod": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusPassed, 100), nil
		},
		"staging": func() (*resultshandling.ResultsHandler, error) { return resultsWithControl(apis.StatusFailed, 40), nil },
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts:     []string{"golden", "prod", "staging"},
		Output:           filepath.Join(dir, "report.json"),
		FleetReport:      fleetReport,
		ReferenceCluster: "golden",
		ScanType:         cautils.ScanTypeCluster,
	}

	require.Error(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner), "golden was unreachable")

	report := fleetReportFromFile(t, fleetReport)
	assert.True(t, report.Divergence.ReferenceUnavailable,
		"a reference nobody could reach has to be called out, not quietly ignored")
	require.Len(t, report.Divergence.Controls, 1, "the other clusters still disagree")
	assert.Empty(t, report.Divergence.Controls[0].ReferenceStatus)
}

func TestValidateReferenceCluster(t *testing.T) {
	tests := []struct {
		name     string
		scanInfo cautils.ScanInfo
		wantErr  string
	}{
		{
			name:     "not asked for",
			scanInfo: cautils.ScanInfo{KubeContexts: []string{"prod"}, FleetReport: "fleet.json"},
		},
		{
			name:     "names a scanned context",
			scanInfo: cautils.ScanInfo{KubeContexts: []string{"prod", "staging"}, FleetReport: "fleet.json", ReferenceCluster: "prod"},
		},
		{
			name:     "without a fleet report it would change nothing",
			scanInfo: cautils.ScanInfo{KubeContexts: []string{"prod"}, ReferenceCluster: "prod"},
			wantErr:  "requires --fleet-report",
		},
		{
			name:     "a context the run is not scanning is almost always a typo",
			scanInfo: cautils.ScanInfo{KubeContexts: []string{"prod", "staging"}, FleetReport: "fleet.json", ReferenceCluster: "prodd"},
			wantErr:  "is not one of --kube-contexts",
		},
		{
			name:     "blank",
			scanInfo: cautils.ScanInfo{KubeContexts: []string{"prod"}, FleetReport: "fleet.json", ReferenceCluster: "  "},
			wantErr:  "is blank",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateReferenceCluster(&tt.scanInfo)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestFleetScan_RejectsBadReferenceClusterBeforeScanning(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts:     []string{"prod", "staging"},
		Output:           filepath.Join(dir, "report.json"),
		FleetReport:      filepath.Join(dir, "fleet.json"),
		ReferenceCluster: "prodd",
		ScanType:         cautils.ScanTypeCluster,
	}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)

	require.ErrorContains(t, err, "is not one of --kube-contexts")
	assert.Empty(t, ks.callsOutputs, "a typo is a configuration error and must be caught before any cluster is touched")
}

// captureStdout runs fn with os.Stdout redirected and returns what it wrote,
// with the escape sequences stripped so assertions read as words.
func captureStdout(t testing.TB, fn func()) string {
	t.Helper()

	read, write, err := os.Pipe()
	require.NoError(t, err)
	original := os.Stdout
	os.Stdout = write
	defer func() { os.Stdout = original }()

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, read)
		done <- buf.String()
	}()

	fn()
	require.NoError(t, write.Close())
	out := <-done
	require.NoError(t, read.Close())

	return regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(out, "")
}

// TestFleetScan_AlwaysPrintsTheSummary covers the case the summary exists for:
// a run where part of the fleet could not be reached. The scan returns an
// error, and the operator still gets what was found on the clusters that did
// answer, including the fact that one of them did not.
func TestFleetScan_AlwaysPrintsTheSummary(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetOutcomeKubescape{outcomes: map[string]func() (*resultshandling.ResultsHandler, error){
		"prod": func() (*resultshandling.ResultsHandler, error) {
			return resultsWithControl(apis.StatusPassed, 100), nil
		},
		"staging": func() (*resultshandling.ResultsHandler, error) { return resultsWithControl(apis.StatusFailed, 40), nil },
		"dr": func() (*resultshandling.ResultsHandler, error) {
			return nil, refusedConnection("dr")
		},
	}}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging", "dr"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  filepath.Join(dir, "fleet.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	out := captureStdout(t, func() {
		require.Error(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner), "dr was unreachable")
	})

	assert.Contains(t, out, "Fleet summary")
	assert.Contains(t, out, "prod")
	assert.Contains(t, out, "staging")
	assert.Contains(t, out, "dr", "a cluster nobody could reach still belongs in the summary")
	assert.Contains(t, out, "unreachable")
	assert.Contains(t, out, "Fleet compliance")
	assert.Contains(t, out, "C-0016", "the clusters disagree on it, so it is worth showing")
}

// TestFleetScan_PrintsTheSummaryEvenWhenTheFileCannotBeWritten pins that a run
// which scanned every cluster still tells the operator what it found. The
// summary is the only place they would otherwise see it.
func TestFleetScan_PrintsTheSummaryEvenWhenTheFileCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte("{}"), 0o600))
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a"},
		Output:       filepath.Join(dir, "report.json"),
		FleetReport:  filepath.Join(dir, "report.json", "fleet.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	out := captureStdout(t, func() {
		require.ErrorContains(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner), "fleet report")
	})

	assert.Contains(t, out, "Fleet summary")
	assert.Contains(t, out, "ctx-a")
}

// TestFleetScan_NoSummaryWithoutAFleetReport pins that a plain --kube-contexts
// run prints nothing extra. Without --fleet-report no aggregate is built at
// all, which is what keeps that run's memory flat, so there is nothing to show.
func TestFleetScan_NoSummaryWithoutAFleetReport(t *testing.T) {
	dir := t.TempDir()
	ks := &fleetTrackingKubescape{}
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a", "ctx-b"},
		Output:       filepath.Join(dir, "report.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	out := captureStdout(t, func() {
		require.NoError(t, fleetScan(scanInfo, ks, nil, scanContextOnlyRunner))
	})

	assert.NotContains(t, out, "Fleet summary")
}

// contextWindow is when one context was being scanned, and which kube context
// was actually active while it was.
type contextWindow struct {
	kubeContext string
	activeAs    string
	start, end  time.Time
}

// windowRecorder collects one contextWindow per scanned context.
//
// The mutex is not decoration. The point of the assertions below is to fail if
// contexts are ever scanned concurrently, so the recorder has to stay correct
// under exactly the change it is meant to catch. Without it a concurrent
// implementation would trip the race detector inside this helper instead of
// reporting the invariant that actually broke.
type windowRecorder struct {
	mu      sync.Mutex
	windows []contextWindow
}

// runner returns a fleetRunner that records the window each scan ran in and the
// kube context that was active inside it.
func (r *windowRecorder) runner() fleetRunner {
	return func(ctx context.Context, scanInfo *cautils.ScanInfo, ks meta.IKubescape, policyIdentifiers []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
		window := contextWindow{
			kubeContext: scanInfo.GetClusterContextName(),
			activeAs:    k8sinterface.GetContextName(),
			start:       time.Now(),
		}
		results, err := ks.ScanContext(ctx, scanInfo, policyIdentifiers)

		// A real scan takes time; this fake one returns instantly. Without a
		// dwell the windows are so narrow that concurrent scans would still not
		// overlap in wall-clock time, and the overlap assertion below could
		// never fail however the loop was rewritten.
		time.Sleep(2 * time.Millisecond)
		window.end = time.Now()

		r.mu.Lock()
		defer r.mu.Unlock()
		r.windows = append(r.windows, window)
		return results, err
	}
}

// byStart returns the recorded windows ordered by the time each scan began,
// which is the order the scans actually happened in rather than the order they
// finished reporting themselves.
func (r *windowRecorder) byStart() []contextWindow {
	r.mu.Lock()
	defer r.mu.Unlock()

	ordered := append([]contextWindow(nil), r.windows...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].start.Before(ordered[j].start) })
	return ordered
}

// TestFleetScan_ContextWindowsDoNotOverlap pins that one context is scanned at
// a time and that the process is pointed at that context while it is.
//
// Both properties are structural today, since the loop is sequential and
// EnterClusterContext brackets each iteration. The assertions exist so they
// cannot stop being true quietly. The active context lives in k8sinterface as
// process-global state with no locking around it, so two contexts being live at
// once means a scan can read the wrong cluster. A change that scans contexts
// concurrently has to face that here, and delete this test deliberately, rather
// than discover it later in a report that describes a cluster it never read.
func TestFleetScan_ContextWindowsDoNotOverlap(t *testing.T) {
	// The kube context name is process-global, so this test must not run in
	// parallel with anything else that touches it.
	previousContext := k8sinterface.GetContextName()
	t.Cleanup(func() { k8sinterface.SetClusterContextName(previousContext) })

	var recorder windowRecorder
	dir := t.TempDir()
	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"prod", "staging", "dr"},
		Output:       filepath.Join(dir, "report.json"),
		ScanType:     cautils.ScanTypeCluster,
	}

	require.NoError(t, fleetScan(scanInfo, &fleetTrackingKubescape{}, nil, recorder.runner()))

	windows := recorder.byStart()
	require.Len(t, windows, len(scanInfo.KubeContexts), "every context has to be scanned exactly once")

	// Sorted by start time, any two windows overlap if and only if one begins
	// before the one before it ended, so neighbours are the only pairs worth
	// comparing.
	for i, window := range windows {
		if i == 0 {
			continue
		}

		previous := windows[i-1]
		assert.Falsef(t, window.start.Before(previous.end),
			"context %q began at %s, before %q ended at %s, so two contexts were live at once",
			window.kubeContext, window.start, previous.kubeContext, previous.end)
	}

	for i, window := range windows {
		assert.Equalf(t, scanInfo.KubeContexts[i], window.kubeContext,
			"contexts must be scanned in the order they were given")
		assert.Equalf(t, window.kubeContext, window.activeAs,
			"the process must be pointed at %q while %q is being scanned, or the scan reads another cluster",
			window.kubeContext, window.kubeContext)
	}

	assert.Equal(t, previousContext, k8sinterface.GetContextName(),
		"the run must leave the process on the context it found it on")
}

func TestFleetScan_DevNullForContextAndFleetReports(t *testing.T) {
	for _, tc := range []struct {
		name    string
		formats []string
	}{
		{name: "no format"},
		{name: "json", formats: []string{"json"}},
		{name: "multiple formats", formats: []string{"json", "sarif"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Empty(t, printerDestinations(os.DevNull, tc.formats, false), "discarded reports cannot collide")
			paths, err := perContextOutputPaths(os.DevNull, []string{"prod", "staging"}, tc.formats, false)
			require.NoError(t, err)
			require.NoError(t, validateFleetReportPath(os.DevNull, paths, tc.formats, false))

			ks := &fleetTrackingKubescape{}
			info := cautils.ScanInfo{
				KubeContexts: []string{"prod", "staging"},
				Output:       os.DevNull,
				FleetReport:  os.DevNull,
				Format:       strings.Join(tc.formats, ","),
				ScanType:     cautils.ScanTypeCluster,
			}
			require.NoError(t, fleetScan(info, ks, nil, scanContextOnlyRunner))
			assert.Equal(t, []string{os.DevNull, os.DevNull}, ks.callsOutputs)
		})
	}
}

func TestFleetScan_HonorsFleetReportWriter(t *testing.T) {
	var buf bytes.Buffer
	SetFleetReportWriter(&buf)
	defer SetFleetReportWriter(nil)

	scanInfo := cautils.ScanInfo{
		KubeContexts: []string{"ctx-a"},
		Output:       os.DevNull,
		Format:       "json",
		FleetReport:  filepath.Join(t.TempDir(), "fleet.json"),
	}
	ks := &mocks.MockIKubescape{}

	err := fleetScan(scanInfo, ks, nil, scanContextOnlyRunner)
	require.NoError(t, err)
	assert.NotEmpty(t, buf.String(), "fleet report summary must be written to fleetReportWriter")
}
