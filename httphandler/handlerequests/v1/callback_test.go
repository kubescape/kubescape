package v1

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	utilsapisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubResolver struct {
	ips []net.IPAddr
	err error
}

func (s stubResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return s.ips, s.err
}

// countingCallbackReceiver starts a server that records every delivered
// payload (unbounded), so a duplicate delivery can never be silently dropped
// the way a one-slot channel could. No t.Parallel alongside scanImpl stubs.
func countingCallbackReceiver(t *testing.T) (string, <-chan scanCallbackPayload, *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	received := make(chan scanCallbackPayload, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p scanCallbackPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		count.Add(1)
		select {
		case received <- p:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, received, &count
}
func callbackReceiver(t *testing.T) (string, <-chan scanCallbackPayload) {
	t.Helper()
	received := make(chan scanCallbackPayload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p scanCallbackPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		select {
		case received <- p:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, received
}

func TestExecuteScan_CallbackOnSuccess(t *testing.T) {
	// httptest listens on loopback, so the allowlist must explicitly permit it.
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		return nil, nil
	}

	url, received := callbackReceiver(t)
	h := NewHTTPHandler(false)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{},
		scanID:          "scan-success",
		ctx:             context.Background(),
		callbackURL:     url,
	})

	select {
	case p := <-received:
		assert.Equal(t, "scan-success", p.ID)
		assert.Equal(t, callbackStatusCompleted, p.Status)
		assert.Empty(t, p.Error)
	case <-time.After(5 * time.Second):
		t.Fatal("callback was not delivered within 5s")
	}
}

func TestExecuteScan_CallbackOnFailure(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		return nil, fmt.Errorf("collection boom")
	}

	url, received := callbackReceiver(t)
	h := NewHTTPHandler(false)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{},
		scanID:          "scan-failed",
		ctx:             context.Background(),
		callbackURL:     url,
	})

	select {
	case p := <-received:
		assert.Equal(t, "scan-failed", p.ID)
		assert.Equal(t, callbackStatusFailed, p.Status)
		assert.Equal(t, "scan failed", p.Error)
		assert.NotContains(t, p.Error, "collection boom")
	case <-time.After(5 * time.Second):
		t.Fatal("callback was not delivered within 5s")
	}
}

func TestValidateCallbackURL_DisabledByDefault(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "")
	t.Setenv(callbackEnabledEnv, "")
	_, err := validateCallbackURL("http://example.com/hook")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disabled")
}

func TestCallbackAllowlist_EmptyAndCommaOnlyFailClosed(t *testing.T) {
	t.Run("whitespace-only allowlist keeps callbacks disabled when callbacks are off", func(t *testing.T) {
		t.Setenv(callbackAllowlistEnv, "   ")
		t.Setenv(callbackEnabledEnv, "")
		_, err := validateCallbackURL("http://example.com/hook")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "disabled")
	})

	t.Run("whitespace-only allowlist fails closed when callbacks are enabled", func(t *testing.T) {
		t.Setenv(callbackAllowlistEnv, "   ")
		t.Setenv(callbackEnabledEnv, "true")
		defer func(o ipResolver) { callbackResolver = o }(callbackResolver)
		callbackResolver = stubResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}}

		_, err := validateCallbackURL("http://public.example.com/hook")
		require.Error(t, err)
		assert.Contains(t, err.Error(), callbackAllowlistEnv)
		_, err = screenCallbackHost(context.Background(), "public.example.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), callbackAllowlistEnv)
	})

	t.Run("comma-only allowlist fails closed instead of allowing public hosts", func(t *testing.T) {
		t.Setenv(callbackAllowlistEnv, " , , ")
		t.Setenv(callbackEnabledEnv, "")
		defer func(o ipResolver) { callbackResolver = o }(callbackResolver)
		callbackResolver = stubResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}}

		_, err := validateCallbackURL("http://public.example.com/hook")
		require.Error(t, err)
		assert.Contains(t, err.Error(), callbackAllowlistEnv)
		_, err = screenCallbackHost(context.Background(), "public.example.com")
		require.Error(t, err)
		assert.Contains(t, err.Error(), callbackAllowlistEnv)
	})
}

func TestScan_MalformedCallbackAllowlistEntryIsNotReturned(t *testing.T) {
	const entry = "billing.internal.example"
	t.Setenv(callbackAllowlistEnv, "203.0.113.0/24,"+entry)
	req := httptest.NewRequest(http.MethodPost, "/v1/scan?callback=http://203.0.113.7/hook", strings.NewReader("{}"))
	rec := httptest.NewRecorder()

	(&HTTPHandler{maxRequestBodyBytes: 1024}).Scan(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), callbackAllowlistEnv)
	assert.NotContains(t, rec.Body.String(), entry)
	assert.NotContains(t, rec.Body.String(), "entry 2")
}

func TestCallbackAllowlist_DiagnosticIdentifiesPositionWithoutValue(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, entry string
		position            int
	}{
		{"invalid IP", "203.0.113.0/24,", "billing.internal.example", 2},
		{"invalid prefix length", "203.0.113.7, ,", "192.0.2.5/99", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(callbackAllowlistEnv, tc.prefix+tc.entry)
			_, err := callbackAllowlist()
			require.Error(t, err)
			assert.Contains(t, err.Error(), fmt.Sprintf("%s entry %d", callbackAllowlistEnv, tc.position))
			assert.NotContains(t, err.Error(), tc.entry)
		})
	}
}

func TestValidateCallbackURL_Rejections(t *testing.T) {
	t.Setenv(callbackEnabledEnv, "true")
	for _, tc := range []struct {
		name, url, contains string
	}{
		{"userinfo", "http://user:pass@example.com/hook", "userinfo"},
		{"scheme", "ftp://example.com/hook", "scheme"},
		{"no host", "http:///hook", "host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateCallbackURL(tc.url)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.contains)
		})
	}
}

func TestPostScanCallback_SSRFBlockedByDefault(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "")
	t.Setenv(callbackEnabledEnv, "true")
	for _, tc := range []struct {
		name, url string
	}{
		{"loopback", "http://127.0.0.1:1/hook"},
		{"link-local-metadata", "http://169.254.169.254/latest/meta-data"},
		{"rfc1918-10", "http://10.0.0.5/hook"},
		{"rfc1918-192", "http://192.168.1.10/hook"},
		{"cgnat", "http://100.64.0.1/hook"},
		{"this-host", "http://0.1.2.3/hook"},
		{"broadcast", "http://255.255.255.255/hook"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := postScanCallback(context.Background(), tc.url, scanCallbackPayload{ID: "x"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "disallowed")
		})
	}
}

func TestScreenCallbackHost_BlocksSpecialUseAndZoneScopedIPs(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "")
	t.Setenv(callbackEnabledEnv, "true")
	defer func(o ipResolver) { callbackResolver = o }(callbackResolver)
	callbackResolver = stubResolver{err: fmt.Errorf("unexpected DNS lookup")}

	for _, tc := range []struct {
		name, host string
	}{
		{"nat64-metadata", "64:ff9b::169.254.169.254"},
		{"nat64-local-metadata", "64:ff9b:1::169.254.169.254"},
		{"ipv4-compatible-ipv6-metadata", "::169.254.169.254"},
		{"6to4-loopback", "2002:7f00:0001::1"},
		{"teredo", "2001:0:4136:e378:8000:63bf:3fff:fdd2"},
		{"ipv6-site-local", "fec0::1"},
		{"ipv6-zone-scoped-link-local", "fe80::1%eth0"},
		{"ipv6-zone-scoped-global", "2001:db8::1%eth0"},
		{"ipv4-ietf-protocol", "192.0.0.1"},
		{"ipv4-benchmarking", "198.18.0.1"},
		{"ipv4-reserved", "240.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, err := screenCallbackHost(context.Background(), tc.host)
			require.Error(t, err, "host %q should be blocked, got ip=%v", tc.host, ip)
			assert.Contains(t, err.Error(), "disallowed")
		})
	}
}

func TestPostScanCallback_NoRetryOn4xx(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	err := postScanCallback(context.Background(), srv.URL, scanCallbackPayload{ID: "x"})
	require.Error(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "4xx must not be retried")
}

func TestPostScanCallback_DNSRebindToInternalIsRejected(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "")
	t.Setenv(callbackEnabledEnv, "true")
	defer func(o ipResolver) { callbackResolver = o }(callbackResolver)
	// A benign-looking host that resolves to the cloud metadata address: because
	// screening runs on the resolved IP (and the dial is pinned to it), the
	// rebind cannot smuggle an internal target past the literal-IP checks.
	callbackResolver = stubResolver{ips: []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}}

	err := postScanCallback(context.Background(), "http://benign.example.com/hook", scanCallbackPayload{ID: "x"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disallowed")
}

func TestScreenCallbackHost_PinsResolvedIP(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "")
	defer func(o ipResolver) { callbackResolver = o }(callbackResolver)
	callbackResolver = stubResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}}

	ip, err := screenCallbackHost(context.Background(), "public.example.com")
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.7", ip.String())
}

// TestPostScanCallback_ClosesConnection verifies that callback HTTP requests disable
// keep-alives and close the underlying connection, preventing socket/goroutine leaks.
func TestPostScanCallback_ClosesConnection(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")

	var (
		reqClose atomic.Bool
		closed   = make(chan struct{}, 1)
		idle     atomic.Bool
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqClose.Store(r.Close)
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateIdle:
			idle.Store(true)
		case http.StateClosed:
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	srv.Start()
	defer srv.Close()

	err := postScanCallback(context.Background(), srv.URL, scanCallbackPayload{ID: "test-scan"})
	require.NoError(t, err)

	assert.True(t, reqClose.Load(), "request must have Close set (Connection: close) to disable keep-alives")

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("connection was not closed after callback delivery")
	}

	assert.False(t, idle.Load(), "connection must not transition to idle state (keep-alives must be disabled)")
}

// TestExecuteScan_CallbackOnPanic pins the #3825 contract: a panicking scan
// with a callbackURL still delivers exactly one generic failed signal, and
// waiters still get their error response. No t.Parallel: global scanImpl stub.
func TestExecuteScan_CallbackOnPanic(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		panic("boom")
	}

	url, received, deliveries := countingCallbackReceiver(t)
	h := NewHTTPHandler(false)
	resp := make(chan *utilsmetav1.Response, 1)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{ReturnResults: true},
		scanID:          "scan-panicked",
		ctx:             context.Background(),
		resp:            resp,
		callbackURL:     url,
	})

	select {
	case r := <-resp:
		assert.Equal(t, "scan-panicked", r.ID)
		assert.Equal(t, utilsapisv1.ErrorScanResponseType, r.Type)
	case <-time.After(5 * time.Second):
		t.Fatal("panic response was not fed within 5s")
	}

	select {
	case p := <-received:
		assert.Equal(t, "scan-panicked", p.ID)
		assert.Equal(t, callbackStatusFailed, p.Status)
		assert.Equal(t, callbackErrPanicked, p.Error)
		assert.NotContains(t, p.Error, "boom")
	case <-time.After(5 * time.Second):
		t.Fatal("panic callback was not delivered within 5s")
	}

	select {
	case p := <-received:
		t.Fatalf("duplicate panic callback delivered: %+v", p)
	case <-time.After(500 * time.Millisecond):
	}
	assert.Equal(t, int32(1), deliveries.Load(), "panic path must deliver exactly one callback")
}

// TestExecuteScan_PanicWithoutCallbackURL ensures a panicking scan without a
// webhook still releases cleanly and feeds waiters.
func TestExecuteScan_PanicWithoutCallbackURL(t *testing.T) {
	withTempOutputDirs(t)
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		panic("boom")
	}

	h := NewHTTPHandler(false)
	resp := make(chan *utilsmetav1.Response, 1)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{ReturnResults: true},
		scanID:          "scan-panicked-nocb",
		ctx:             context.Background(),
		resp:            resp,
	})

	select {
	case r := <-resp:
		assert.Equal(t, "scan-panicked-nocb", r.ID)
		assert.Equal(t, utilsapisv1.ErrorScanResponseType, r.Type)
	case <-time.After(5 * time.Second):
		t.Fatal("panic response was not fed within 5s")
	}
	assert.False(t, h.state.isBusy("scan-panicked-nocb"))
}

// TestExecuteScan_PanicNilParams guards the recover block itself: nil
// scanQueryParams/ctx must not cause a secondary panic that kills the worker.
func TestExecuteScan_PanicNilParams(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	withTempOutputDirs(t)
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		panic("boom")
	}

	url, received := callbackReceiver(t)
	h := NewHTTPHandler(false)
	h.executeScan(&scanRequestParams{
		scanID:      "scan-panicked-nil",
		callbackURL: url,
	})

	select {
	case p := <-received:
		assert.Equal(t, "scan-panicked-nil", p.ID)
		assert.Equal(t, callbackStatusFailed, p.Status)
	case <-time.After(5 * time.Second):
		t.Fatal("panic callback was not delivered within 5s")
	}
}

// TestExecuteScan_PanicCleansPartialResults mirrors the cancel invariant: a
// panicking scan must not leave a truncated OutputDir artifact servable as
// valid, while the error signal lands in FailedOutputDir.
func TestExecuteScan_PanicCleansPartialResults(t *testing.T) {
	withTempOutputDirs(t)
	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		panic("boom")
	}

	scanID := "123e4567-e89b-12d3-a456-426614174000"
	require.NoError(t, os.WriteFile(filepath.Join(OutputDir, scanID), []byte("partial"), 0o600))

	h := NewHTTPHandler(false)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{},
		scanID:          scanID,
		ctx:             context.Background(),
	})

	_, err := os.Stat(filepath.Join(OutputDir, scanID))
	assert.True(t, os.IsNotExist(err), "partial results artifact must be removed on panic")
	_, err = os.Stat(filepath.Join(FailedOutputDir, scanID))
	assert.NoError(t, err, "panic error signal must be persisted")
}

// captureLogger records Error messages for failure-path assertions without
// touching the process-global logger (race-safe: no t.Parallel concerns
// beyond the existing scanImpl-stub rule).
type captureLogger struct {
	helpers.ILogger
	msgs []string
}

func (c *captureLogger) Error(msg string, _ ...helpers.IDetails) {
	c.msgs = append(c.msgs, msg)
}

func TestPanicLog_NilSafe(t *testing.T) {
	assert.NotNil(t, panicLog(nil))
	assert.NotNil(t, panicLog(&scanRequestParams{}))
	assert.NotNil(t, panicLog(&scanRequestParams{ctx: context.Background()}))
}

func TestRunGuarded_RecordsRecovery(t *testing.T) {
	cap := &captureLogger{}
	runGuarded(cap, "persisting panic error", "scan-1", func() {
		panic("disk gone")
	})
	require.Len(t, cap.msgs, 1)
	assert.Contains(t, cap.msgs[0], "persisting panic error")
}

func TestRunGuarded_Passthrough(t *testing.T) {
	cap := &captureLogger{}
	ran := false
	runGuarded(cap, "removing partial results", "scan-1", func() {
		ran = true
	})
	assert.True(t, ran)
	assert.Empty(t, cap.msgs)
}

// TestExecuteScan_PanicNilCtxPersistFailure is the exact evidence-loss
// scenario from review: ctx == nil is supported, and when the failure
// artifact cannot be persisted the waiter must still learn about it via the
// persist error (previously the only log was suppressed and the waiter got
// the same message with no diagnostic anywhere).
func TestExecuteScan_PanicNilCtxPersistFailure(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	out := withTempOutputDirs(t)
	// A regular file where the failed-output dir should be: MkdirAll fails
	// deterministically, even as root (no chmod tricks).
	blocker := filepath.Join(out, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	oldFailed := FailedOutputDir
	FailedOutputDir = blocker
	t.Cleanup(func() { FailedOutputDir = oldFailed })

	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		panic("boom")
	}

	url, received := callbackReceiver(t)
	h := NewHTTPHandler(false)
	resp := make(chan *utilsmetav1.Response, 1)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{ReturnResults: true},
		scanID:          "scan-persist-failed",
		ctx:             nil,
		resp:            resp,
		callbackURL:     url,
	})

	select {
	case r := <-resp:
		assert.Equal(t, utilsapisv1.ErrorScanResponseType, r.Type)
		assert.Contains(t, fmt.Sprintf("%v", r.Response), "failed to save error in file")
	case <-time.After(5 * time.Second):
		t.Fatal("panic response was not fed within 5s")
	}

	select {
	case p := <-received:
		assert.Equal(t, "scan-persist-failed", p.ID)
		assert.Equal(t, callbackStatusFailed, p.Status)
		assert.Equal(t, callbackErrPanicked, p.Error)
	case <-time.After(5 * time.Second):
		t.Fatal("panic callback was not delivered within 5s")
	}
	assert.False(t, h.state.isBusy("scan-persist-failed"))
}

// TestExecuteScan_PanicPersistFailureWithCtx covers the context-bound log
// branch of the same failure: identical observable contract, ctx-scoped log.
func TestExecuteScan_PanicPersistFailureWithCtx(t *testing.T) {
	t.Setenv(callbackAllowlistEnv, "127.0.0.1/32")
	out := withTempOutputDirs(t)
	blocker := filepath.Join(out, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	oldFailed := FailedOutputDir
	FailedOutputDir = blocker
	t.Cleanup(func() { FailedOutputDir = oldFailed })

	defer func(o scanner) { scanImpl = o }(scanImpl)
	scanImpl = func(context.Context, *cautils.ScanInfo, []cautils.PolicyIdentifier, string, bool) (*reporthandlingv2.PostureReport, error) {
		panic("boom")
	}

	h := NewHTTPHandler(false)
	resp := make(chan *utilsmetav1.Response, 1)
	h.executeScan(&scanRequestParams{
		scanInfo:        &cautils.ScanInfo{},
		scanQueryParams: &ScanQueryParams{ReturnResults: true},
		scanID:          "scan-persist-failed-ctx",
		ctx:             context.Background(),
		resp:            resp,
	})

	select {
	case r := <-resp:
		assert.Equal(t, utilsapisv1.ErrorScanResponseType, r.Type)
		assert.Contains(t, fmt.Sprintf("%v", r.Response), "failed to save error in file")
	case <-time.After(5 * time.Second):
		t.Fatal("panic response was not fed within 5s")
	}
	assert.False(t, h.state.isBusy("scan-persist-failed-ctx"))
}

func TestCallbackAllowlist_IPv4MappedIPv6(t *testing.T) {
	defer func(o ipResolver) { callbackResolver = o }(callbackResolver)
	callbackResolver = stubResolver{err: fmt.Errorf("unexpected DNS lookup")}

	t.Run("bare IPv4-mapped IPv6 entry matches only that IPv4 host and never ::/32", func(t *testing.T) {
		for _, allowlist := range []string{"::ffff:203.0.113.7", "::ffff:cb00:7107"} {
			t.Run(allowlist, func(t *testing.T) {
				t.Setenv(callbackAllowlistEnv, allowlist)
				t.Setenv(callbackEnabledEnv, "")

				for _, allowed := range []string{"203.0.113.7", "::ffff:203.0.113.7"} {
					ip, err := screenCallbackHost(context.Background(), allowed)
					require.NoError(t, err, "allowlist %q should permit %q", allowlist, allowed)
					assert.Equal(t, "203.0.113.7", ip.String())
				}

				for _, denied := range []string{"::1", "::", "::169.254.169.254", "203.0.113.8", "127.0.0.1"} {
					ip, err := screenCallbackHost(context.Background(), denied)
					require.Error(t, err, "allowlist %q must reject %q, got ip=%v", allowlist, denied, ip)
					assert.Contains(t, err.Error(), "allowlist")
				}
			})
		}
	})

	t.Run("explicit IPv4-mapped IPv6 CIDRs with prefix >= 96 match IPv4 and mapped IPv6", func(t *testing.T) {
		for _, tc := range []struct {
			allowlist string
			allowed   []string
			denied    []string
		}{
			{
				allowlist: "::ffff:203.0.113.0/120",
				allowed:   []string{"203.0.113.7", "::ffff:203.0.113.7", "203.0.113.200"},
				denied:    []string{"::1", "::169.254.169.254", "203.0.114.7"},
			},
			{
				// The lowest accepted prefix is 0.0.0.0/0: every IPv4 address, but no IPv6 one.
				// 203.0.113.7 and 8.8.8.8 differ in the first bit, so no narrower prefix has both.
				allowlist: "::ffff:203.0.113.0/96",
				allowed:   []string{"203.0.113.7", "::ffff:203.0.113.7", "8.8.8.8", "::ffff:8.8.8.8"},
				denied:    []string{"::1", "::169.254.169.254", "2001:db8::1"},
			},
			{
				allowlist: "::ffff:203.0.113.7/128",
				allowed:   []string{"203.0.113.7", "::ffff:203.0.113.7"},
				denied:    []string{"::1", "203.0.113.8"},
			},
			{
				allowlist: "203.0.113.0/24",
				allowed:   []string{"203.0.113.7", "::ffff:203.0.113.7"},
				denied:    []string{"::1", "203.0.114.7"},
			},
			{
				allowlist: "203.0.113.0/024",
				allowed:   []string{"203.0.113.7", "::ffff:203.0.113.7"},
				denied:    []string{"::1", "203.0.114.7"},
			},
		} {
			t.Run(tc.allowlist, func(t *testing.T) {
				t.Setenv(callbackAllowlistEnv, tc.allowlist)
				for _, host := range tc.allowed {
					_, err := screenCallbackHost(context.Background(), host)
					require.NoError(t, err, "allowlist %q should permit %q", tc.allowlist, host)
				}
				for _, host := range tc.denied {
					ip, err := screenCallbackHost(context.Background(), host)
					require.Error(t, err, "allowlist %q must reject %q, got ip=%v", tc.allowlist, host, ip)
					assert.Contains(t, err.Error(), "allowlist")
				}
			})
		}
	})

	t.Run("IPv4-mapped IPv6 CIDR with prefix < 96 fails closed instead of widening to ::/prefix", func(t *testing.T) {
		for _, bad := range []string{"::ffff:203.0.113.7/32", "::ffff:203.0.113.0/24", "::ffff:203.0.113.0/95"} {
			t.Run(bad, func(t *testing.T) {
				t.Setenv(callbackAllowlistEnv, bad)
				_, err := callbackAllowlist()
				require.Error(t, err)
				assert.Contains(t, err.Error(), callbackAllowlistEnv)

				_, err = screenCallbackHost(context.Background(), "::1")
				require.Error(t, err)
				assert.Contains(t, err.Error(), callbackAllowlistEnv)
			})
		}
	})

	t.Run("bare IPv4, bare IPv6, and zone-scoped entries behave cleanly", func(t *testing.T) {
		t.Setenv(callbackAllowlistEnv, "203.0.113.7, 2001:db8::1")
		_, err := screenCallbackHost(context.Background(), "203.0.113.7")
		require.NoError(t, err)
		_, err = screenCallbackHost(context.Background(), "2001:db8::1")
		require.NoError(t, err)
		_, err = screenCallbackHost(context.Background(), "::1")
		require.Error(t, err)
		_, err = screenCallbackHost(context.Background(), "2001:db8::2")
		require.Error(t, err)

		t.Setenv(callbackAllowlistEnv, "fe80::1%eth0")
		_, err = callbackAllowlist()
		require.Error(t, err)
		assert.Contains(t, err.Error(), callbackAllowlistEnv)
	})
}

func TestPostScanCallback_IPv4MappedAllowlistBlocksLoopback(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	t.Setenv(callbackAllowlistEnv, "::ffff:203.0.113.7")
	t.Setenv(callbackEnabledEnv, "")

	err = postScanCallback(context.Background(), srv.URL+"/hook", scanCallbackPayload{ID: "ssrf-check"})
	require.Error(t, err, "bare IPv4-mapped IPv6 allowlist must never allow dialing IPv6 loopback")
	assert.Contains(t, err.Error(), "allowlist")
	assert.Zero(t, hits.Load(), "IPv6 loopback listener must receive zero callback requests")
}
