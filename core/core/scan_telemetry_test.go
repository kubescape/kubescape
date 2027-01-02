package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry/telemetrytest"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startScanTelemetryCollector(t *testing.T) (*telemetrytest.Collector, telemetry.ShutdownFunc, context.Context) {
	t.Helper()

	collector, err := telemetrytest.Start()
	require.NoError(t, err)
	t.Cleanup(collector.Close)

	cfg := telemetry.Config{
		Endpoint:    collector.Endpoint(),
		Protocol:    telemetry.ProtocolGRPC,
		ServiceName: telemetry.DefaultServiceName,
		Version:     "v3.1.0",
		Insecure:    true,
	}
	shutdown, err := telemetry.Setup(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	return collector, shutdown, telemetry.WithScanCompleteness(context.Background())
}

func telemetryImageFindings() []cautils.ImageScanData {
	matches := match.NewMatches()
	matches.Add(match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-1", Namespace: "test"},
			Fix:       vulnerability.Fix{State: vulnerability.FixStateFixed},
			Metadata:  &vulnerability.Metadata{ID: "CVE-1", Severity: "Critical"},
		},
	})
	return []cautils.ImageScanData{{
		Image:   "nginx:1.25",
		Matches: matches,
	}}
}

func TestScanImageTelemetryEmptyImageListUsesImageTarget(t *testing.T) {
	tests := []struct {
		name     string
		scanInfo *cautils.ScanInfo
	}{
		{name: "zero-value scan info", scanInfo: &cautils.ScanInfo{}},
		{name: "reused scan info", scanInfo: &cautils.ScanInfo{ScanType: cautils.ScanTypeCluster}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collector, shutdown, ctx := startScanTelemetryCollector(t)

			_, err := NewKubescape(context.Background()).ScanImageContext(ctx, &ksmetav1.ImageScanInfo{}, tt.scanInfo)
			require.ErrorContains(t, err, "no image provided to scan")
			assert.Equal(t, cautils.ScanTypeImage, tt.scanInfo.ScanType)
			assert.True(t, telemetry.ScanIncomplete(ctx))

			require.NoError(t, shutdown(context.Background()))
			assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
				"kubescape.scan.target": "image",
			}))
			assert.Zero(t, collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
				"kubescape.scan.target": "unknown",
			}))
		})
	}
}

func TestPublishImageScanTelemetryOnPrinterConstructionFailure(t *testing.T) {
	t.Run("complete image jobs", func(t *testing.T) {
		collector, shutdown, ctx := startScanTelemetryCollector(t)

		rh := resultshandling.NewResultsHandler(nil, nil, nil)
		rh.ImageScanData = telemetryImageFindings()
		published, err := publishImageScanResultsWithError(ctx, rh, &cautils.ScanInfo{
			ScanType: cautils.ScanTypeImage,
			Format:   "invalid-format",
			Output:   filepath.Join(t.TempDir(), "out.txt"),
		}, nil, nil)
		require.Error(t, err)
		assert.False(t, published)
		assert.False(t, telemetry.ScanIncomplete(ctx))

		require.NoError(t, shutdown(context.Background()))
		assert.False(t, collector.HasMetric("kubescape_scan_incomplete_total"))
		assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_image_vulnerabilities_total", map[string]string{
			"kubescape.image":           "nginx:1.25",
			"kubescape.severity":        "critical",
			"kubescape.scan.incomplete": "false",
		}))
	})

	t.Run("partial image jobs", func(t *testing.T) {
		collector, shutdown, ctx := startScanTelemetryCollector(t)

		rh := resultshandling.NewResultsHandler(nil, nil, nil)
		rh.ImageScanData = telemetryImageFindings()
		published, err := publishImageScanResultsWithError(ctx, rh, &cautils.ScanInfo{
			ScanType: cautils.ScanTypeImage,
			Format:   "invalid-format",
			Output:   filepath.Join(t.TempDir(), "out.txt"),
		}, errors.New("sibling failed"), nil)
		require.Error(t, err)
		assert.False(t, published)
		assert.True(t, telemetry.ScanIncomplete(ctx))

		// The command wrapper records duration with the tracker's final
		// completeness state; that must not count the scan incomplete twice.
		telemetry.RecordScan(ctx, telemetry.ScanOutcome{
			Target:     string(cautils.ScanTypeImage),
			Incomplete: telemetry.ScanIncomplete(ctx),
		})

		require.NoError(t, shutdown(context.Background()))
		assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
			"kubescape.scan.target": "image",
		}))
		assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_image_vulnerabilities_total", map[string]string{
			"kubescape.image":           "nginx:1.25",
			"kubescape.severity":        "critical",
			"kubescape.scan.incomplete": "true",
		}))
	})
}

func TestClusterScanFailureBeforeResultsRecordsIncompleteCoverage(t *testing.T) {
	collector, shutdown, ctx := startScanTelemetryCollector(t)

	clientset := fakeCluster(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cancelOn(clientset, "list", "nodes", cancel)
	scanInfo, policyIdentifiers := localPolicyClusterScan(t)
	scanInfo.ScanType = cautils.ScanTypeCluster

	_, err := NewKubescape(context.Background()).ScanContext(ctx, scanInfo, policyIdentifiers)
	require.ErrorIs(t, err, context.Canceled)
	assert.ErrorContains(t, err, "scan stopped before collecting resources")
	assert.True(t, telemetry.ScanIncomplete(ctx))

	// The command wrapper records duration on exit using the same tracker; it
	// must not export a second incomplete count for the same attempted scan.
	telemetry.RecordScan(ctx, telemetry.ScanOutcome{
		Target:     string(cautils.ScanTypeCluster),
		Incomplete: telemetry.ScanIncomplete(ctx),
	})

	require.NoError(t, shutdown(context.Background()))
	assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
		"kubescape.scan.target": "cluster",
	}))
}

func TestScanContextWorkloadAuthorityFailureRecordsIncompleteCoverage(t *testing.T) {
	collector, shutdown, ctx := startScanTelemetryCollector(t)

	_, err := NewKubescape(context.Background()).ScanContext(ctx, &cautils.ScanInfo{
		ScanType:      cautils.ScanTypeCluster,
		ScanImages:    true,
		RegistryToken: "token",
	}, nil)
	require.ErrorIs(t, err, imagescan.ErrRegistryAuthorityMissing)
	assert.True(t, telemetry.ScanIncomplete(ctx))

	require.NoError(t, shutdown(context.Background()))
	assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
		"kubescape.scan.target": "cluster",
	}))
}

func TestCompletedScanProtectionFailureIsNotIncomplete(t *testing.T) {
	collector, shutdown, ctx := startScanTelemetryCollector(t)
	t.Setenv("KUBESCAPE_MASTER_KEY", "")
	t.Setenv("KUBESCAPE_MASTER_KEY_HEX", "")

	scanInfo, policyIdentifiers, _ := buildBrokenRuleScanInfo(t)
	scanInfo.EncryptionEnabled = true
	_, err := NewKubescape(context.Background()).ScanContext(ctx, scanInfo, policyIdentifiers)
	require.Error(t, err)
	assert.ErrorContains(t, err, "KUBESCAPE_MASTER_KEY")
	assert.False(t, telemetry.ScanIncomplete(ctx))

	require.NoError(t, shutdown(context.Background()))
	assert.False(t, collector.HasMetric("kubescape_scan_incomplete_total"))
}

func TestImageScanFailureBeforeProtectionFailureRecordsIncompleteCoverage(t *testing.T) {
	collector, shutdown, ctx := startScanTelemetryCollector(t)
	t.Setenv("KUBESCAPE_MASTER_KEY", "")
	t.Setenv("KUBESCAPE_MASTER_KEY_HEX", "")

	scanInfo, policyIdentifiers, _ := buildBrokenRuleScanInfo(t)
	require.NoError(t, os.WriteFile(scanInfo.InputPatterns[0], []byte(`apiVersion: v1
kind: Pod
metadata:
  name: partial-result-probe
  namespace: default
spec:
  containers:
    - name: app
      image: example/app:latest
`), 0o600))
	scanInfo.ScanImages = true
	scanInfo.ImagePlatform = "linux/amd64/variant/extra"
	scanInfo.EncryptionEnabled = true

	_, err := NewKubescape(context.Background()).ScanContext(ctx, scanInfo, policyIdentifiers)
	require.Error(t, err)
	assert.ErrorContains(t, err, "invalid image platform override")
	assert.ErrorContains(t, err, "KUBESCAPE_MASTER_KEY")
	assert.True(t, telemetry.ScanIncomplete(ctx))

	require.NoError(t, shutdown(context.Background()))
	assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
		"kubescape.scan.target": string(cautils.ScanTypeFramework),
	}))
}

func TestRecordIncompleteScanDoesNotDuplicateHandledMetrics(t *testing.T) {
	for _, withTracker := range []bool{true, false} {
		name := "without tracker"
		if withTracker {
			name = "with tracker"
		}
		t.Run(name, func(t *testing.T) {
			collector, shutdown, trackedCtx := startScanTelemetryCollector(t)
			ctx := trackedCtx
			if !withTracker {
				ctx = context.Background()
			}

			scanInfo := &cautils.ScanInfo{ScanType: cautils.ScanTypeImage}
			handler := resultshandling.NewResultsHandler(nil, nil, nil)
			session := cautils.NewOPASessionObjMock()
			failed := reportsummary.ControlSummary{ControlID: "C-0001", ScoreFactor: 7}
			failed.StatusInfo = apis.StatusInfo{InnerStatus: apis.StatusFailed}
			session.Report.SummaryDetails.Controls = map[string]reportsummary.ControlSummary{"C-0001": failed}
			handler.SetData(session)
			handler.ImageScanData = telemetryImageFindings()
			handler.MarkPartial(errors.New("partial scan"))
			resultshandling.RecordIncompleteScan(ctx, scanInfo, handler)
			require.Error(t, handler.HandleResults(ctx, scanInfo))

			require.NoError(t, shutdown(context.Background()))
			assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_incomplete_total", map[string]string{
				"kubescape.scan.target": "image",
			}))
			assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_image_vulnerabilities_total", map[string]string{
				"kubescape.image":           "nginx:1.25",
				"kubescape.severity":        "critical",
				"kubescape.scan.incomplete": "true",
			}))
			assert.Equal(t, int64(1), collector.SumPoints("kubescape_scan_controls_total", map[string]string{
				"kubescape.control.status":  string(apis.StatusFailed),
				"kubescape.severity":        "high",
				"kubescape.scan.incomplete": "true",
			}))
		})
	}
}
