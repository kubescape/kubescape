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
// error of the command and the error text the collector received.
func tracedImageScan(t *testing.T, ks *tracedKubescape, args ...string) (error, string) {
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
	return runErr, traced
}

// The packages of an incomplete listing are named on the command line only.
func TestScanImageTrace_IncompleteListingHasNoPackageNames(t *testing.T) {
	const listing = "registry image listing incomplete for 1 package(s): GHCR pagination exceeded 10000 pages"
	registry := []string{"--registry", "ghcr", "--org", "acme"}

	t.Run("list only", func(t *testing.T) {
		cappedGHCRPackage(t)
		err, traced := tracedImageScan(t, &tracedKubescape{}, append(registry, "--list-only")...)
		assert.ErrorContains(t, err, "acme/app")
		assert.Contains(t, traced, listing)
		assert.NotContains(t, traced, "acme")
	})

	t.Run("no image to scan", func(t *testing.T) {
		cappedGHCRPackage(t)
		err, traced := tracedImageScan(t, &tracedKubescape{}, append(registry, "--tag-filter", "v*")...)
		assert.ErrorContains(t, err, "acme/app")
		assert.Contains(t, traced, listing)
		assert.NotContains(t, traced, "acme")
	})

	// The reporting span records the error of the scan as well.
	t.Run("with scanned images", func(t *testing.T) {
		cappedGHCRPackage(t)
		err, traced := tracedImageScan(t, &tracedKubescape{report: true}, registry...)
		assert.ErrorContains(t, err, "acme/app")
		assert.Equal(t, 3, strings.Count(traced, listing), "the event and status of the root span, and the event of the reporting span")
		assert.NotContains(t, traced, "acme")
	})

	// The other errors of the run stay in the trace as they are.
	t.Run("with a scan error", func(t *testing.T) {
		cappedGHCRPackage(t)
		ks := &tracedKubescape{riskGateKubescape: riskGateKubescape{err: errors.New("vulnerability database is stale")}}
		err, traced := tracedImageScan(t, ks, registry...)
		assert.ErrorContains(t, err, "acme/app")
		assert.ErrorIs(t, err, ks.err)
		assert.Contains(t, traced, listing)
		assert.Contains(t, traced, "vulnerability database is stale")
		assert.NotContains(t, traced, "acme")
	})
}

// A listing that fails names the package in the request URL.
func TestScanImageTrace_FailedListingHasNoPackageNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orgs/acme/packages" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"name":"app"}]`)
			return
		}
		http.Error(w, "acme/app is unavailable", http.StatusBadRequest)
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

	err, traced := tracedImageScan(t, &tracedKubescape{}, "--registry", "ghcr", "--org", "acme")
	assert.ErrorContains(t, err, "acme")
	assert.Contains(t, traced, "registry image listing failed")
	assert.NotContains(t, traced, "acme")
}
