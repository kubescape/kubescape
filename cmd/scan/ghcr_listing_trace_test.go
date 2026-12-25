package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry/telemetrytest"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tracedKubescape is riskGateKubescape with the context the telemetry needs.
type tracedKubescape struct {
	riskGateKubescape
	ctx    context.Context
	report bool // hand the listing error to a results handler, as a real scan does
}

func (k *tracedKubescape) ScanImageContext(ctx context.Context, imgScanInfo *metav1.ImageScanInfo, scanInfo *cautils.ScanInfo) (bool, error) {
	if !k.report {
		return k.riskGateKubescape.ScanImageContext(ctx, imgScanInfo, scanInfo)
	}
	handler := resultshandling.NewResultsHandler(nil, nil, silentPrinter{})
	handler.SetScanError(imgScanInfo.IncompleteListing)
	return false, handler.HandleResults(ctx, scanInfo)
}

type silentPrinter struct{}

func (silentPrinter) PrintNextSteps() {}
func (silentPrinter) ActionPrint(context.Context, *cautils.OPASessionObj, []cautils.ImageScanData) error {
	return nil
}
func (silentPrinter) SetWriter(context.Context, string) error { return nil }
func (silentPrinter) Score(float32)                           {}

func (k *tracedKubescape) Context() context.Context       { return k.ctx }
func (k *tracedKubescape) SetContext(ctx context.Context) { k.ctx = ctx }

// tracedImageScan runs `scan image` with a trace collector and returns the
// error text the collector received and the error of the command.
func tracedImageScan(t *testing.T, ks *tracedKubescape, args ...string) (string, error) {
	t.Helper()
	clearTelemetryEnvironment(t)
	collector, err := telemetrytest.Start()
	require.NoError(t, err)
	t.Cleanup(collector.Close)

	ks.ctx = context.Background()
	scanInfo := &cautils.ScanInfo{OtelEndpoint: collector.Endpoint()}
	cmd := getImageCmd(ks, scanInfo)
	installTelemetry(cmd, ks, scanInfo)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	runErr := cmd.Execute()

	traced := strings.Join(collector.SpanErrors(), "\n")
	require.NotEmpty(t, traced, "the failure must reach the collector")
	t.Logf("the collector received:\n%s", traced)
	return traced, runErr
}

// The owner and the package of the fixtures are "acme" and "payroll".
func assertNoPackageNames(t *testing.T, traced string) {
	t.Helper()
	assert.NotContains(t, traced, "acme")
	assert.NotContains(t, traced, "payroll")
}

// The packages of an incomplete listing are named on the command line only.
func TestScanImageTrace_IncompleteListingHasNoPackageNames(t *testing.T) {
	const listing = "registry image listing incomplete for 1 package(s): GHCR pagination exceeded 10000 pages"
	registry := []string{"--registry", "ghcr", "--org", "acme"}

	t.Run("list only", func(t *testing.T) {
		cappedGHCRPackage(t)
		traced, err := tracedImageScan(t, &tracedKubescape{}, append(registry, "--list-only")...)
		assert.ErrorContains(t, err, "acme/payroll")
		assert.Contains(t, traced, listing)
		assertNoPackageNames(t, traced)
	})

	t.Run("no image to scan", func(t *testing.T) {
		cappedGHCRPackage(t)
		traced, err := tracedImageScan(t, &tracedKubescape{}, append(registry, "--tag-filter", "v*")...)
		assert.ErrorContains(t, err, "acme/payroll")
		assert.Contains(t, traced, listing)
		assertNoPackageNames(t, traced)
	})

	// The reporting span records the error of the scan as well.
	t.Run("with scanned images", func(t *testing.T) {
		cappedGHCRPackage(t)
		traced, err := tracedImageScan(t, &tracedKubescape{report: true}, registry...)
		assert.ErrorContains(t, err, "acme/payroll")
		assert.Equal(t, 3, strings.Count(traced, listing), "the event and status of the root span, and the event of the reporting span")
		assertNoPackageNames(t, traced)
	})

	// The other errors of the run stay in the trace as they are.
	t.Run("with a scan error", func(t *testing.T) {
		cappedGHCRPackage(t)
		ks := &tracedKubescape{riskGateKubescape: riskGateKubescape{err: errors.New("vulnerability database is stale")}}
		traced, err := tracedImageScan(t, ks, registry...)
		assert.ErrorContains(t, err, "acme/payroll")
		assert.ErrorIs(t, err, ks.err)
		assert.Contains(t, traced, listing)
		assert.Contains(t, traced, "vulnerability database is stale")
		assertNoPackageNames(t, traced)
	})
}

// A listing that fails names the package in the request URL.
func TestScanImageTrace_FailedListingHasNoPackageNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orgs/acme/packages" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"name":"payroll"}]`)
			return
		}
		http.Error(w, "acme/payroll is unavailable", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	originalFactory := ghcrAdaptorFactory
	ghcrAdaptorFactory = func(opts ...imagescan.GHCRAdaptorOption) *imagescan.GHCRAdaptor {
		return originalFactory(append([]imagescan.GHCRAdaptorOption{
			imagescan.WithGHCRAPIBaseURL(srv.URL),
			imagescan.WithGHCRMaxRetries(0),
		}, opts...)...)
	}
	t.Cleanup(func() { ghcrAdaptorFactory = originalFactory })

	traced, err := tracedImageScan(t, &tracedKubescape{}, "--registry", "ghcr", "--org", "acme")
	assert.ErrorContains(t, err, "acme")
	assert.Contains(t, traced, "registry image listing failed")
	assertNoPackageNames(t, traced)
}
