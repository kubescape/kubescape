package v1

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/core"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetPrometheusDefaultScanCommand(t *testing.T) {
	tests := []struct {
		name             string
		frameworksParam  string
		wantScanAll      bool
		wantFrameworkIDs []string
	}{
		{
			name:        "default behavior - scan all frameworks",
			wantScanAll: true,
		},
		{
			name:             "specific frameworks via query parameter",
			frameworksParam:  "nsa,mitre,cis-v1.10.0",
			wantFrameworkIDs: []string{"nsa", "mitre", "cis-v1.10.0"},
		},
		{
			name:            "empty framework entries fall back to scanning all",
			frameworksParam: " , , ",
			wantScanAll:     true,
		},
		{
			name:             "specific frameworks ignore empty entries",
			frameworksParam:  "nsa, , mitre",
			wantFrameworkIDs: []string{"nsa", "mitre"},
		},
		{
			name:            "all keyword scans all frameworks",
			frameworksParam: "all",
			wantScanAll:     true,
		},
		{
			name:             "all keyword in any case next to other frameworks scans all frameworks and the others",
			frameworksParam:  "nsa, ALL ",
			wantScanAll:      true,
			wantFrameworkIDs: []string{"nsa"},
		},
		{
			name:             "allcontrols is a framework name, not the all keyword",
			frameworksParam:  "allcontrols",
			wantFrameworkIDs: []string{"allcontrols"},
		},
	}

	// KS_FORMAT is the REST API's default output format; the metrics scan
	// must keep producing Prometheus output regardless.
	t.Setenv("KS_FORMAT", "json")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanID := "1234"
			outputFile := filepath.Join(OutputDir, scanID)
			scanInfo, policyIdentifiers := getPrometheusDefaultScanCommand(scanID, outputFile, tt.frameworksParam)

			assert.Equal(t, scanID, scanInfo.ScanID)
			assert.Equal(t, outputFile, scanInfo.Output)
			assert.Equal(t, printer.PrometheusFormat, scanInfo.Format)
			assert.False(t, scanInfo.Submit.GetBool())
			assert.True(t, scanInfo.Local)
			assert.True(t, scanInfo.FrameworkScan)
			assert.Equal(t, tt.wantScanAll, scanInfo.ScanAll)
			assert.False(t, scanInfo.HostSensorEnabled.GetBool())
			assert.Equal(t, getter.DefaultLocalStore, scanInfo.UseArtifactsFrom)
			assert.True(t, scanInfo.ArtifactsFromCache)
			assert.Len(t, policyIdentifiers, len(tt.wantFrameworkIDs))

			for i, wantFrameworkID := range tt.wantFrameworkIDs {
				assert.Equal(t, wantFrameworkID, policyIdentifiers[i].Identifier)
			}
		})
	}
}

// TestMetrics_AllFrameworksKeyword checks that a scrape with frameworks=all
// scans all frameworks instead of looking up a framework named "all".
func TestMetrics_AllFrameworksKeyword(t *testing.T) {
	withTempOutputDirs(t)

	defer func(o scanner) { scanImpl = o }(scanImpl)
	type scanTargets struct {
		scanAll bool
		ids     []cautils.PolicyIdentifier
	}
	got := make(chan scanTargets, 1)
	scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, ids []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		got <- scanTargets{scanAll: scanInfo.ScanAll, ids: ids}
		resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
		require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
		return nil, nil
	}

	h := NewHTTPHandler(false)
	w := httptest.NewRecorder()
	h.Metrics(w, httptest.NewRequest(http.MethodGet, "/v1/metrics?frameworks=all", nil))

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	select {
	case targets := <-got:
		assert.True(t, targets.scanAll, "frameworks=all must scan all frameworks")
		assert.Empty(t, targets.ids, "frameworks=all must not look up a framework named all")
	case <-time.After(5 * time.Second):
		t.Fatal("scan was not invoked")
	}
}

// TestMetrics_ClientDisconnectCancelsScan ensures the metrics scan is aborted
// when the scrape request context is cancelled (e.g. a Prometheus scrape timeout)
// so abandoned scrapes do not continue consuming scan worker resources.
func TestMetrics_ClientDisconnectCancelsScan(t *testing.T) {
	withTempOutputDirs(t)
	synctest.Test(t, func(t *testing.T) {
		defer func(o scanner) { scanImpl = o }(scanImpl)
		scanCtxErr := make(chan error, 1)

		reqCtx, cancel := context.WithCancel(context.Background())
		scanImpl = func(ctx context.Context, _ *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			cancel() // simulate the scrape connection going away mid-scan
			<-ctx.Done()
			scanCtxErr <- ctx.Err()
			return nil, ctx.Err()
		}

		h := NewHTTPHandler(false)
		rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil).WithContext(reqCtx)
		w := httptest.NewRecorder()

		handlerDone := make(chan struct{})
		go func() {
			h.Metrics(w, rq)
			close(handlerDone)
		}()

		select {
		case err := <-scanCtxErr:
			assert.ErrorIs(t, err, context.Canceled, "scan context must be cancelled when the request context is")
		case <-time.After(5 * time.Second):
			t.Fatal("scan was not invoked")
		}

		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Fatal("handler did not complete")
		}
		assert.NoError(t, h.Shutdown(context.Background(), time.Second))
		// Join response cleanup before the next test changes the output directories.
		synctest.Wait()
		assert.Zero(t, len(h.metricsScanSlot), "an abandoned scrape must release the metrics slot once its scan ends")
	})
}

// TestMetrics_ClientDisconnectSkipsQueuedScan ensures that a queued metrics scan
// is skipped if the client disconnects before the worker picks it up.
func TestMetrics_ClientDisconnectSkipsQueuedScan(t *testing.T) {
	withTempOutputDirs(t)
	synctest.Test(t, func(t *testing.T) {
		defer func(o scanner) { scanImpl = o }(scanImpl)

		var once sync.Once
		firstScanStarted := make(chan struct{})
		firstScanRelease := make(chan struct{})
		var secondScanInvoked atomic.Bool

		scanImpl = func(ctx context.Context, _ *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			var wasFirst bool
			once.Do(func() {
				wasFirst = true
				close(firstScanStarted)
			})
			if wasFirst {
				<-firstScanRelease
				return nil, nil
			}
			secondScanInvoked.Store(true)
			return nil, nil
		}

		h := NewHTTPHandler(false)

		// Start first scan to keep worker busy
		go func() {
			w := httptest.NewRecorder()
			rq := httptest.NewRequest(http.MethodPost, "/v1/scan?wait=true", strings.NewReader(`{}`))
			h.Scan(w, rq)
		}()

		<-firstScanStarted

		// Second request arrives for /v1/metrics and gets queued
		reqCtx, cancel := context.WithCancel(context.Background())
		metricsDone := make(chan struct{})
		go func() {
			w := httptest.NewRecorder()
			rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil).WithContext(reqCtx)
			h.Metrics(w, rq)
			close(metricsDone)
		}()

		// Client disconnects while queued
		cancel()

		select {
		case <-metricsDone:
		case <-time.After(5 * time.Second):
			t.Fatal("metrics handler did not unblock on cancellation")
		}

		// Release first scan so worker can dequeue second scan
		close(firstScanRelease)

		assert.NoError(t, h.Shutdown(context.Background(), time.Second))
		synctest.Wait()

		assert.False(t, secondScanInvoked.Load(), "queued metrics scan must be skipped when client disconnected")
		assert.Zero(t, len(h.metricsScanSlot), "a skipped metrics scan must release the metrics slot")
	})
}

func TestMetrics_ScrapeIsNeverPersisted(t *testing.T) {
	for _, target := range []string{
		"/v1/metrics",
		"/v1/metrics?skipPersistence=false",
		"/v1/metrics?skipPersistence=true",
		"/v1/metrics?frameworks=nsa&skipPersistence=false",
	} {
		t.Run(target, func(t *testing.T) {
			withTempOutputDirs(t)

			defer func(o scanner) { scanImpl = o }(scanImpl)
			gotSkipPersistence := make(chan bool, 1)
			scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, skipPersistence bool) (*reporthandlingv2.PostureReport, error) {
				gotSkipPersistence <- skipPersistence
				resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
				require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
				return nil, nil
			}

			h := NewHTTPHandler(false)
			rq := httptest.NewRequest(http.MethodGet, target, nil)
			w := httptest.NewRecorder()

			h.Metrics(w, rq)

			require.Equal(t, http.StatusOK, w.Result().StatusCode)
			select {
			case got := <-gotSkipPersistence:
				assert.True(t, got, "a metrics scrape must never persist results")
			case <-time.After(5 * time.Second):
				t.Fatal("scan was not invoked")
			}
		})
	}
}

func TestMetrics_FrameworkFilteredScrapeIsNotPersisted(t *testing.T) {
	for _, target := range []string{
		"/v1/metrics?frameworks=nsa",
		"/v1/metrics?frameworks=nsa,mitre&skipPersistence=false",
	} {
		t.Run(target, func(t *testing.T) {
			withTempOutputDirs(t)

			defer func(o scanner) { scanImpl = o }(scanImpl)
			gotSkipPersistence := make(chan bool, 1)
			scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, skipPersistence bool) (*reporthandlingv2.PostureReport, error) {
				gotSkipPersistence <- skipPersistence
				resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
				require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
				return nil, nil
			}

			h := NewHTTPHandler(false)
			rq := httptest.NewRequest(http.MethodGet, target, nil)
			w := httptest.NewRecorder()

			h.Metrics(w, rq)

			require.Equal(t, http.StatusOK, w.Result().StatusCode)
			select {
			case got := <-gotSkipPersistence:
				assert.True(t, got, "a scrape limited to a framework subset must not persist results")
			case <-time.After(5 * time.Second):
				t.Fatal("scan was not invoked")
			}
		})
	}
}

func TestMetrics_ReadsResultsFileWithPrometheusExtension(t *testing.T) {
	withTempOutputDirs(t)

	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		// resolve the path the prometheus printer writes to, then write there
		resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
		require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
		return nil, nil
	}

	h := NewHTTPHandler(false)
	rq := httptest.NewRequest(http.MethodGet, "/v1/metrics?skipPersistence=true", nil)
	w := httptest.NewRecorder()

	h.Metrics(w, rq)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	assert.Equal(t, "# metrics\n", w.Body.String())
}

func TestMetrics_CleansUpResultsFile(t *testing.T) {
	withTempOutputDirs(t)

	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
		require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
		return nil, nil
	}

	h := NewHTTPHandler(false)
	rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
	w := httptest.NewRecorder()

	h.Metrics(w, rq)

	require.Equal(t, http.StatusOK, w.Result().StatusCode)
	entries, err := os.ReadDir(OutputDir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestMetrics_IgnoresConfiguredFormatAndCleansUp(t *testing.T) {
	withTempOutputDirs(t)
	t.Setenv("KS_FORMAT", "json")

	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		// write wherever the configured format's printer would write
		resolved, _ := printer.ResolveOutputFile(scanInfo.Format, scanInfo.Output, "")
		require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
		return nil, nil
	}

	h := NewHTTPHandler(false)
	rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
	w := httptest.NewRecorder()

	h.Metrics(w, rq)

	require.Equal(t, http.StatusOK, w.Result().StatusCode, "body=%s", w.Body.String())
	assert.Equal(t, "# metrics\n", w.Body.String())
	entries, err := os.ReadDir(OutputDir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestMetrics_AlwaysServesPrometheusOutput runs the real output printers
// (only the cluster scan is stubbed) and checks that KS_FORMAT, the REST API's
// default output format, never changes what /v1/metrics writes or serves.
func TestMetrics_AlwaysServesPrometheusOutput(t *testing.T) {
	tests := []struct {
		name     string
		unset    bool
		ksFormat string
	}{
		{name: "unset", unset: true},
		{name: "prometheus", ksFormat: "prometheus"},
		{name: "json", ksFormat: "json"},
		{name: "junit", ksFormat: "junit"},
		{name: "yaml", ksFormat: "yaml"},
		{name: "pretty-printer", ksFormat: "pretty-printer"},
		{name: "json,prometheus", ksFormat: "json,prometheus"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withTempOutputDirs(t)
			t.Setenv("KS_FORMAT", tt.ksFormat) // restores the original value on cleanup
			if tt.unset {
				require.NoError(t, os.Unsetenv("KS_FORMAT"))
			}

			originalScanImpl, originalRunKubescapeScan := scanImpl, runKubescapeScan
			t.Cleanup(func() { scanImpl, runKubescapeScan = originalScanImpl, originalRunKubescapeScan })

			runKubescapeScan = func(ctx context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier) (*resultshandling.ResultsHandler, error) {
				printers, err := core.GetOutputPrinters(scanInfo, ctx, "")
				if err != nil {
					return nil, err
				}
				results := resultshandling.NewResultsHandler(nil, printers, &noOpPrinter{})
				results.SetData(cautils.NewOPASessionObjMock())
				return results, nil
			}

			var written []string
			var wantFile string
			scanImpl = func(ctx context.Context, scanInfo *cautils.ScanInfo, policyIdentifiers []cautils.PolicyIdentifier, scanID string, skipPersistence bool) (*reporthandlingv2.PostureReport, error) {
				report, err := scan(ctx, scanInfo, policyIdentifiers, scanID, skipPersistence)
				resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
				wantFile = filepath.Base(resolved)
				entries, _ := os.ReadDir(OutputDir)
				for _, e := range entries {
					written = append(written, e.Name())
				}
				return report, err
			}

			h := NewHTTPHandler(false)
			w := httptest.NewRecorder()
			h.Metrics(w, httptest.NewRequest(http.MethodGet, "/v1/metrics?skipPersistence=true", nil))

			require.Equal(t, http.StatusOK, w.Result().StatusCode, "body=%s", w.Body.String())
			assert.Contains(t, w.Body.String(), "# HELP kubescape_")
			assert.Equal(t, []string{wantFile}, written, "metrics scan must write only the Prometheus results file")
		})
	}
}

func TestMetrics_CleansUpResultsFileOnDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		withTempOutputDirs(t)

		defer func(o scanner) { scanImpl = o }(scanImpl)
		scanCtxErr := make(chan error, 1)

		reqCtx, cancel := context.WithCancel(context.Background())
		handlerDone := make(chan struct{})
		scanImpl = func(ctx context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			cancel()      // simulate the scrape connection going away mid-scan
			<-handlerDone // wait for the handler to return on the disconnect path before writing
			scanCtxErr <- ctx.Err()
			resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
			require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
			return nil, nil
		}

		h := NewHTTPHandler(false)
		rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil).WithContext(reqCtx)
		w := httptest.NewRecorder()

		go func() {
			h.Metrics(w, rq)
			close(handlerDone)
		}()

		select {
		case err := <-scanCtxErr:
			assert.ErrorIs(t, err, context.Canceled, "scan context must be cancelled when the request context is")
		case <-time.After(5 * time.Second):
			t.Fatal("scan was not invoked")
		}

		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Fatal("handler did not complete")
		}

		assert.NoError(t, h.Shutdown(context.Background(), time.Second))
		synctest.Wait() // join the disconnect cleanup goroutine before asserting

		entries, err := os.ReadDir(OutputDir)
		require.NoError(t, err)
		assert.Empty(t, entries)
	})
}

func TestMetrics_InvalidSkipPersistenceQueryParam(t *testing.T) {
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanCalled := make(chan struct{}, 1)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		scanCalled <- struct{}{}
		return nil, nil
	}

	h := NewHTTPHandler(false)
	rq := httptest.NewRequest(http.MethodGet, "/v1/metrics?skipPersistence=definitely", nil)
	w := httptest.NewRecorder()

	h.Metrics(w, rq)

	require.Equal(t, http.StatusBadRequest, w.Result().StatusCode)
	select {
	case <-scanCalled:
		t.Fatal("scan should not be invoked when query parsing fails")
	default:
	}
}

func TestMetrics_NonGetMethodReturns405WithoutScanning(t *testing.T) {
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanCalled := make(chan struct{}, 1)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		scanCalled <- struct{}{}
		return nil, nil
	}

	h := NewHTTPHandler(false)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			rq := httptest.NewRequest(method, "/v1/metrics", nil)
			w := httptest.NewRecorder()

			h.Metrics(w, rq)

			require.Equal(t, http.StatusMethodNotAllowed, w.Result().StatusCode)
			assert.Equal(t, http.MethodGet, w.Result().Header.Get("Allow"), "405 response must advertise the allowed method")
			select {
			case <-scanCalled:
				t.Fatal("scan should not be invoked for non-GET metrics requests")
			default:
			}
		})
	}
}

// blockFirstScan makes the first scan block until release is called; every
// scan writes a Prometheus results file so metrics requests can complete.
func blockFirstScan(t *testing.T) (started <-chan struct{}, release func()) {
	t.Helper()
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var startOnce, releaseOnce sync.Once
	original := scanImpl
	scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		first := false
		startOnce.Do(func() { first = true; close(startedCh) })
		if first {
			<-releaseCh
		}
		if scanInfo.Output != "" {
			resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
			_ = os.WriteFile(resolved, []byte("# metrics\n"), 0o600)
		}
		return nil, nil
	}
	t.Cleanup(func() { scanImpl = original })
	return startedCh, func() { releaseOnce.Do(func() { close(releaseCh) }) }
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal(what)
	}
}

func performMetricsRequest(handler *HTTPHandler) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	handler.Metrics(recorder, httptest.NewRequest(http.MethodGet, "/v1/metrics", nil))
	return recorder
}

// TestMetricsScansAreSingleFlight checks that unauthenticated scrapes hold at
// most one scan admission at a time, so they cannot crowd out POST /v1/scan.
func TestMetricsScansAreSingleFlight(t *testing.T) {
	withTempOutputDirs(t)
	started, release := blockFirstScan(t)
	handler := newHTTPHandler(false, 2, defaultMaxScanRequestBodyBytes)
	t.Cleanup(func() {
		release()
		require.Eventually(t, func() bool { return handlerStateIsDrained(handler) }, time.Second, 10*time.Millisecond)
	})

	firstDone := make(chan struct{})
	var first *httptest.ResponseRecorder
	go func() {
		first = performMetricsRequest(handler)
		close(firstDone)
	}()
	waitClosed(t, started, "first metrics scan did not start")

	// Without the guard this scrape would queue and block on the first one.
	secondDone := make(chan struct{})
	var second *httptest.ResponseRecorder
	go func() {
		second = performMetricsRequest(handler)
		close(secondDone)
	}()
	waitClosed(t, secondDone, "a concurrent scrape must be rejected, not queued")
	assert.Equal(t, http.StatusTooManyRequests, second.Code)
	assert.Equal(t, "1", second.Header().Get("Retry-After"))
	response := decodeScanResponse(t, second)
	assert.Equal(t, utilsapisv1.ErrorScanResponseType, response.Type)
	assert.Contains(t, fmt.Sprint(response.Response), "a metrics scan is already running")
	assert.Zero(t, len(handler.scanRequestChan), "a rejected scrape must not take a queue slot")
	assert.Equal(t, 1, handler.state.len(), "a rejected scrape must not be registered")

	// An authenticated scan is still admitted while the metrics scan runs.
	userScan := performAsyncScanRequest(t, handler, `{"account":"test"}`)
	assert.Equal(t, http.StatusOK, userScan.Code)
	assert.Equal(t, 1, len(handler.scanRequestChan), "the user scan should wait in the user queue")

	release()
	waitClosed(t, firstDone, "first metrics request did not complete")
	assert.Equal(t, http.StatusOK, first.Code)

	third := performMetricsRequest(handler)
	assert.Equal(t, http.StatusOK, third.Code, "a scrape after the in-flight one finished must be admitted")
	assert.Equal(t, "# metrics\n", third.Body.String())
}

// TestMetricsQueueFullReleasesSlot checks that a scrape rejected by a full
// metrics lane gets the queue-full error and does not keep the metrics slot.
func TestMetricsQueueFullReleasesSlot(t *testing.T) {
	withTempOutputDirs(t)
	// No worker: the pre-filled metrics lane stays full.
	handler := &HTTPHandler{
		state:              newServerState(),
		scanRequestChan:    make(chan *scanRequestParams, 1),
		metricsRequestChan: make(chan *scanRequestParams, 1),
		metricsScanSlot:    make(chan struct{}, 1),
	}
	handler.metricsRequestChan <- &scanRequestParams{}

	rejected := performMetricsRequest(handler)
	assert.Equal(t, http.StatusTooManyRequests, rejected.Code)
	assert.Equal(t, "1", rejected.Header().Get("Retry-After"))
	assert.Contains(t, fmt.Sprint(decodeScanResponse(t, rejected).Response), "scan queue is full")
	assert.Zero(t, len(handler.metricsScanSlot), "a scrape rejected by the queue must release the metrics slot")
	assert.Zero(t, len(handler.scanRequestChan), "a scrape must never enter the user queue")
	assert.Zero(t, handler.state.len())
}

// With KS_SCAN_QUEUE_CAPACITY=1 and a user scan running, a pending scrape
// must not take the only user queue slot.
func TestPendingMetricsScanDoesNotBlockUserScan(t *testing.T) {
	withTempOutputDirs(t)
	started, release := blockFirstScan(t)
	handler := newHTTPHandler(false, 1, defaultMaxScanRequestBodyBytes)
	t.Cleanup(func() {
		release()
		require.Eventually(t, func() bool { return handlerStateIsDrained(handler) }, time.Second, 10*time.Millisecond)
	})

	body := `{"account":"test"}`
	require.Equal(t, http.StatusOK, performAsyncScanRequest(t, handler, body).Code)
	waitClosed(t, started, "first scan did not start")

	metricsDone := make(chan struct{})
	var metrics *httptest.ResponseRecorder
	go func() {
		metrics = performMetricsRequest(handler)
		close(metricsDone)
	}()
	require.Eventually(t, func() bool { return len(handler.metricsRequestChan) == 1 }, 2*time.Second, 5*time.Millisecond,
		"the scrape should be pending in the metrics lane")

	userScan := performAsyncScanRequest(t, handler, body)
	assert.Equal(t, http.StatusOK, userScan.Code, "a pending scrape must not fill the user queue")
	assert.Equal(t, 1, len(handler.scanRequestChan))

	release()
	waitClosed(t, metricsDone, "metrics request did not complete")
	assert.Equal(t, http.StatusOK, metrics.Code)
}

// With KS_SCAN_QUEUE_CAPACITY=1, a running and a pending user scan must not
// keep a scrape from being admitted.
func TestPendingUserScanDoesNotBlockMetricsScan(t *testing.T) {
	withTempOutputDirs(t)
	started, release := blockFirstScan(t)
	handler := newHTTPHandler(false, 1, defaultMaxScanRequestBodyBytes)
	t.Cleanup(func() {
		release()
		require.Eventually(t, func() bool { return handlerStateIsDrained(handler) }, time.Second, 10*time.Millisecond)
	})

	body := `{"account":"test"}`
	require.Equal(t, http.StatusOK, performAsyncScanRequest(t, handler, body).Code)
	waitClosed(t, started, "first scan did not start")
	require.Equal(t, http.StatusOK, performAsyncScanRequest(t, handler, body).Code)
	require.Equal(t, 1, len(handler.scanRequestChan))

	metricsDone := make(chan struct{})
	var metrics *httptest.ResponseRecorder
	go func() {
		metrics = performMetricsRequest(handler)
		close(metricsDone)
	}()
	require.Eventually(t, func() bool { return len(handler.metricsRequestChan) == 1 }, 2*time.Second, 5*time.Millisecond,
		"the scrape should be admitted while the user queue is full")

	release()
	waitClosed(t, metricsDone, "metrics request did not complete")
	assert.Equal(t, http.StatusOK, metrics.Code)
}

func TestSplitAndTrim(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		sep      string
		expected []string
	}{
		{
			name:     "comma-separated with spaces",
			input:    "nsa, mitre, cis-v1.10.0",
			sep:      ",",
			expected: []string{"nsa", "mitre", "cis-v1.10.0"},
		},
		{
			name:     "no spaces",
			input:    "nsa,mitre,cis-v1.10.0",
			sep:      ",",
			expected: []string{"nsa", "mitre", "cis-v1.10.0"},
		},
		{
			name:     "single item",
			input:    "nsa",
			sep:      ",",
			expected: []string{"nsa"},
		},
		{
			name:     "empty string",
			input:    "",
			sep:      ",",
			expected: []string{},
		},
		{
			name:     "whitespace only",
			input:    "  ,  ,  ",
			sep:      ",",
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := splitAndTrim(tt.input, tt.sep)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestMetrics_ContentTypeAndErrorResponses(t *testing.T) {
	t.Run("200 OK sets Prometheus text Content-Type", func(t *testing.T) {
		withTempOutputDirs(t)

		defer func(o scanner) { scanImpl = o }(scanImpl)
		scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
			if err := os.WriteFile(resolved, []byte("# HELP kubescape_score score\nkubescape_score 100\n"), 0o600); err != nil {
				return nil, err
			}
			return nil, nil
		}

		h := NewHTTPHandler(false)
		t.Cleanup(func() {
			require.NoError(t, h.Shutdown(context.Background(), time.Second))
		})

		rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		w := httptest.NewRecorder()
		h.Metrics(w, rq)

		resp := w.Result()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "text/plain; version=0.0.4; charset=utf-8", resp.Header.Get("Content-Type"))
		assert.Contains(t, w.Body.String(), "kubescape_score 100")
	})

	t.Run("500 scan error sets JSON Content-Type", func(t *testing.T) {
		withTempOutputDirs(t)

		defer func(o scanner) { scanImpl = o }(scanImpl)
		scanImpl = func(_ context.Context, _ *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			return nil, fmt.Errorf("scan boom")
		}

		h := NewHTTPHandler(false)
		t.Cleanup(func() {
			require.NoError(t, h.Shutdown(context.Background(), time.Second))
		})

		rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		w := httptest.NewRecorder()
		h.Metrics(w, rq)

		resp := w.Result()
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	})

	t.Run("500 missing metrics file sets JSON Content-Type", func(t *testing.T) {
		withTempOutputDirs(t)

		defer func(o scanner) { scanImpl = o }(scanImpl)
		scanImpl = func(_ context.Context, _ *cautils.ScanInfo, _ []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			return &reporthandlingv2.PostureReport{}, nil
		}

		h := NewHTTPHandler(false)
		t.Cleanup(func() {
			require.NoError(t, h.Shutdown(context.Background(), time.Second))
		})

		rq := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		w := httptest.NewRecorder()
		h.Metrics(w, rq)

		resp := w.Result()
		require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	})
}

// TestMetrics_RejectedRequestsReturnJSON checks the errors written before a
// metrics scan is admitted, which do not go through writeMetricsJSONError.
func TestMetrics_RejectedRequestsReturnJSON(t *testing.T) {
	tests := []struct {
		name           string
		target         string
		prepare        func(h *HTTPHandler)
		wantStatus     int
		wantRetryAfter string
		wantMessage    string
	}{
		{
			name:        "malformed query",
			target:      "/v1/metrics?unknown=1",
			prepare:     func(*HTTPHandler) {},
			wantStatus:  http.StatusBadRequest,
			wantMessage: "failed to parse query params",
		},
		{
			name:           "metrics scan in flight",
			target:         "/v1/metrics",
			prepare:        func(h *HTTPHandler) { h.metricsScanSlot <- struct{}{} },
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: "1",
			wantMessage:    errMetricsScanInFlight.Error(),
		},
		{
			name:           "shutting down",
			target:         "/v1/metrics",
			prepare:        func(h *HTTPHandler) { h.BeginShutdown() },
			wantStatus:     http.StatusServiceUnavailable,
			wantRetryAfter: "1",
			wantMessage:    errShuttingDown.Error(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHTTPHandler(false)
			t.Cleanup(func() { assert.NoError(t, h.Shutdown(context.Background(), time.Second)) })
			tt.prepare(h)
			w := httptest.NewRecorder()

			h.Metrics(w, httptest.NewRequest(http.MethodGet, tt.target, nil))

			// Result holds the headers as sent, without any set after WriteHeader.
			resp := w.Result()
			assert.Equal(t, tt.wantStatus, resp.StatusCode)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Equal(t, tt.wantRetryAfter, resp.Header.Get("Retry-After"))
			response := decodeScanResponse(t, w)
			assert.Equal(t, utilsapisv1.ErrorScanResponseType, response.Type)
			assert.Contains(t, fmt.Sprint(response.Response), tt.wantMessage)
		})
	}
}

// Metrics does not set a JSON Content-Type up front like the other handlers,
// so its panic response relies on recover to set it.
func TestMetrics_PanicReturnsJSON(t *testing.T) {
	h := &HTTPHandler{
		// A nil state entry map makes admission panic.
		state:              &serverState{},
		metricsRequestChan: make(chan *scanRequestParams, 1),
		metricsScanSlot:    make(chan struct{}, 1),
	}
	w := httptest.NewRecorder()

	h.Metrics(w, httptest.NewRequest(http.MethodGet, "/v1/metrics", nil))

	resp := w.Result()
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, utilsapisv1.ErrorScanResponseType, decodeScanResponse(t, w).Type)
}

// TestMetrics_AllKeywordReservedWithCachedAllFramework pins the chosen
// compatibility contract for #7481: "all" (any case) is reserved as the
// scan-all keyword even when a cached all.json exists in DefaultLocalStore,
// an explicit frameworks=all scrape logs a migration warning pointing at that
// cached file, an omitted frameworks parameter stays quiet, and renaming the
// custom framework restores literal-only selection and cache initialization.
func TestMetrics_AllKeywordReservedWithCachedAllFramework(t *testing.T) {
	captureLogs := func(t *testing.T, fn func()) string {
		t.Helper()
		rPipe, wPipe, err := os.Pipe()
		require.NoError(t, err)
		oldWriter := logger.L().GetWriter()
		logger.L().SetWriter(wPipe)
		defer func() {
			logger.L().SetWriter(oldWriter)
		}()

		fn()

		require.NoError(t, wPipe.Close())
		out, err := io.ReadAll(rPipe)
		require.NoError(t, err)
		require.NoError(t, rPipe.Close())
		return string(out)
	}

	writeCachedFramework := func(t *testing.T, dir, filename, name string) string {
		t.Helper()
		p := filepath.Join(dir, filename)
		body := fmt.Sprintf(`{"name":%q,"controls":[{"controlID":"C-0001","name":"demo"}]}`, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}

	runMetricsScrape := func(t *testing.T, target string) (*cautils.ScanInfo, []cautils.PolicyIdentifier, string) {
		t.Helper()
		withTempOutputDirs(t)

		defer func(o scanner) { scanImpl = o }(scanImpl)
		type captured struct {
			scanInfo *cautils.ScanInfo
			ids      []cautils.PolicyIdentifier
		}
		gotCh := make(chan captured, 1)
		scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, ids []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
			gotCh <- captured{scanInfo: scanInfo, ids: ids}
			resolved, _ := printer.ResolveOutputFile(printer.PrometheusFormat, scanInfo.Output, "")
			require.NoError(t, os.WriteFile(resolved, []byte("# metrics\n"), 0o600))
			return nil, nil
		}

		h := NewHTTPHandler(false)

		var w *httptest.ResponseRecorder
		logs := captureLogs(t, func() {
			w = httptest.NewRecorder()
			h.Metrics(w, httptest.NewRequest(http.MethodGet, target, nil))
			require.NoError(t, h.Shutdown(context.Background(), time.Second))
		})
		require.Equal(t, http.StatusOK, w.Result().StatusCode)

		select {
		case got := <-gotCh:
			return got.scanInfo, got.ids, logs
		case <-time.After(5 * time.Second):
			t.Fatal("scan was not invoked")
			return nil, nil, ""
		}
	}

	t.Run("explicit frameworks=all with cached all.json keeps ScanAll and emits migration warning", func(t *testing.T) {
		cacheDir := t.TempDir()
		oldStore := getter.DefaultLocalStore
		getter.DefaultLocalStore = cacheDir
		t.Cleanup(func() { getter.DefaultLocalStore = oldStore })

		allPath := writeCachedFramework(t, cacheDir, "all.json", "all")
		nsaPath := writeCachedFramework(t, cacheDir, "nsa.json", "NSA")

		scanInfo, ids, logs := runMetricsScrape(t, "/v1/metrics?frameworks=all")
		assert.True(t, scanInfo.ScanAll, "all remains reserved as the scan-all keyword")
		assert.Empty(t, ids, "all must not be forwarded as a literal framework identifier")
		assert.Contains(t, logs, `frameworks="all" is reserved as the scan-all keyword`)
		assert.Contains(t, logs, allPath)

		// Cache initialization loads all cached frameworks from DefaultLocalStore.
		require.NoError(t, scanInfo.Init(context.Background(), ids))
		assert.ElementsMatch(t, []string{allPath, nsaPath}, scanInfo.UseFrom)
	})

	t.Run("explicit frameworks=ALL with cached all.json emits migration warning", func(t *testing.T) {
		cacheDir := t.TempDir()
		oldStore := getter.DefaultLocalStore
		getter.DefaultLocalStore = cacheDir
		t.Cleanup(func() { getter.DefaultLocalStore = oldStore })

		allPath := writeCachedFramework(t, cacheDir, "all.json", "all")

		scanInfo, ids, logs := runMetricsScrape(t, "/v1/metrics?frameworks=ALL")
		assert.True(t, scanInfo.ScanAll)
		assert.Empty(t, ids)
		assert.Contains(t, logs, `frameworks="all" is reserved`)
		assert.Contains(t, logs, allPath)
	})

	t.Run("explicit frameworks=ALL without cached all.json stays quiet", func(t *testing.T) {
		cacheDir := t.TempDir()
		oldStore := getter.DefaultLocalStore
		getter.DefaultLocalStore = cacheDir
		t.Cleanup(func() { getter.DefaultLocalStore = oldStore })

		writeCachedFramework(t, cacheDir, "nsa.json", "NSA")

		scanInfo, ids, logs := runMetricsScrape(t, "/v1/metrics?frameworks=ALL")
		assert.True(t, scanInfo.ScanAll)
		assert.Empty(t, ids)
		assert.NotContains(t, logs, `frameworks="all" is reserved`)
	})

	t.Run("omitted frameworks parameter does not warn even when cached all.json exists", func(t *testing.T) {
		cacheDir := t.TempDir()
		oldStore := getter.DefaultLocalStore
		getter.DefaultLocalStore = cacheDir
		t.Cleanup(func() { getter.DefaultLocalStore = oldStore })

		writeCachedFramework(t, cacheDir, "all.json", "all")

		scanInfo, ids, logs := runMetricsScrape(t, "/v1/metrics")
		assert.True(t, scanInfo.ScanAll)
		assert.Empty(t, ids)
		assert.NotContains(t, logs, `frameworks="all" is reserved`)
	})

	t.Run("renamed custom framework selects only that framework from cache", func(t *testing.T) {
		cacheDir := t.TempDir()
		oldStore := getter.DefaultLocalStore
		getter.DefaultLocalStore = cacheDir
		t.Cleanup(func() { getter.DefaultLocalStore = oldStore })

		customPath := writeCachedFramework(t, cacheDir, "custom-all.json", "custom-all")
		nsaPath := writeCachedFramework(t, cacheDir, "nsa.json", "NSA")

		scanInfo, ids, logs := runMetricsScrape(t, "/v1/metrics?frameworks=custom-all")
		assert.False(t, scanInfo.ScanAll, "a non-reserved custom framework must select only itself")
		require.Len(t, ids, 1)
		assert.Equal(t, "custom-all", ids[0].Identifier)
		assert.NotContains(t, logs, `frameworks="all" is reserved`)

		require.NoError(t, scanInfo.Init(context.Background(), ids))
		assert.ElementsMatch(t, []string{customPath, nsaPath}, scanInfo.UseFrom)
		fw, err := getter.NewLoadPolicy(scanInfo.UseFrom).GetFramework("custom-all")
		require.NoError(t, err)
		require.NotNil(t, fw)
		assert.Equal(t, "custom-all", fw.Name)
	})
}
