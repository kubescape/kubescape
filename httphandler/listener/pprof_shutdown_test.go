package listener

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	v1 "github.com/kubescape/kubescape/v4/httphandler/handlerequests/v1"
	"github.com/stretchr/testify/require"
)

func TestPprofListenerClosesOnShutdown(t *testing.T) {
	// Isolate the server so that even a failed assertion on an older binary
	// releases the profiling listener when the subprocess exits.
	const childEnv = "KUBESCAPE_TEST_PPROF_SHUTDOWN"
	if os.Getenv(childEnv) != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		//nolint:gosec // G204: re-executes the current test binary with a fixed test selector.
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPprofListenerClosesOnShutdown$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}

	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := reservation.Addr().String()
	require.NoError(t, reservation.Close())

	t.Setenv("KS_PORT", "0")
	t.Setenv("KS_CERT_FILE", "")
	t.Setenv("KS_KEY_FILE", "")
	t.Setenv("KS_PPROF_ENABLED", "true")
	t.Setenv("KS_PPROF_ADDR", addr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- SetupHTTPListener(ctx, nil) }()

	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: time.Second}
	require.Eventually(t, func() bool {
		resp, err := client.Get("http://" + addr + "/debug/pprof/")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 10*time.Millisecond, "profiling endpoint did not start")

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("listener shutdown did not return")
	}
	rebound, err := net.Listen("tcp", addr)
	require.NoError(t, err, "profiling listener remained bound after shutdown")
	require.NoError(t, rebound.Close())
}

func startTestPprofServer(t *testing.T, wrap func(next http.Handler) http.Handler) (net.Listener, *http.Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	srv := newPprofServer(ln.Addr().String())
	if wrap != nil {
		srv.Handler = wrap(srv.Handler)
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Logf("pprof Serve error: %v", err)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return ln, srv
}

func waitForPprofRequestStart(t *testing.T, started <-chan struct{}, reqDone <-chan error, timeout time.Duration) {
	t.Helper()
	select {
	case <-started:
	case err := <-reqDone:
		t.Fatalf("pprof request exited before entering handler: %v", err)
	case <-time.After(timeout):
		t.Fatalf("timed out after %v waiting for pprof request to enter handler", timeout)
	}
}

func TestPprofShutdown_GracefulDrainsActiveRequest(t *testing.T) {
	mainLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer mainLn.Close()
	mainServer := &http.Server{ReadHeaderTimeout: time.Second}

	started, release := make(chan struct{}), make(chan struct{})
	pprofLn, pprofServer := startTestPprofServer(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			next.ServeHTTP(w, r)
		})
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveUntilShutdown(ctx, mainServer, mainLn, v1.NewHTTPHandler(false), time.Second, 3*time.Second, pprofServer)
	}()

	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	response := make(chan error, 1)
	go func() {
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		resp, err := client.Get("http://" + pprofLn.Addr().String() + "/debug/pprof/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = errors.New("pprof request did not return 200 OK")
			}
		}
		response <- err
	}()

	waitForPprofRequestStart(t, started, response, 2*time.Second)
	cancel()

	select {
	case err := <-done:
		t.Fatalf("shutdown returned before active pprof request finished: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(release)
	select {
	case err := <-response:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("pprof request did not complete after release")
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("serveUntilShutdown did not return after active pprof request finished")
	}

	conn, err := net.DialTimeout("tcp", pprofLn.Addr().String(), time.Second)
	if conn != nil {
		conn.Close()
	}
	require.Error(t, err, "pprof listener must be closed before shutdown returns")
}

func TestPprofShutdown_DeadlineClosesActiveRequest(t *testing.T) {
	mainLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer mainLn.Close()
	mainServer := &http.Server{ReadHeaderTimeout: time.Second}

	started, finished := make(chan struct{}), make(chan struct{})
	pprofLn, pprofServer := startTestPprofServer(t, func(_ http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
			close(finished)
		})
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveUntilShutdown(ctx, mainServer, mainLn, v1.NewHTTPHandler(false), 0, 10*time.Millisecond, pprofServer)
	}()

	// Keep the client timeout well above forcedCloseTimeout as a cleanup safeguard
	// so server-forced closure is proved independently of client-side timeouts.
	const (
		clientTimeout      = 5 * time.Second
		forcedCloseTimeout = time.Second
	)

	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	requestDone := make(chan error, 1)
	go func() {
		client := &http.Client{Transport: transport, Timeout: clientTimeout}
		resp, err := client.Get("http://" + pprofLn.Addr().String() + "/debug/pprof/")
		if resp != nil {
			resp.Body.Close()
		}
		requestDone <- err
	}()

	waitForPprofRequestStart(t, started, requestDone, 2*time.Second)
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(forcedCloseTimeout):
		t.Fatalf("serveUntilShutdown did not return within %v after shutdown deadline", forcedCloseTimeout)
	}

	select {
	case <-finished:
	case <-time.After(forcedCloseTimeout):
		t.Fatalf("active pprof handler context was not canceled within %v after shutdown deadline", forcedCloseTimeout)
	}

	select {
	case err := <-requestDone:
		require.Error(t, err)
		require.False(t, errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err),
			"expected server-forced connection closure, got timeout error: %v", err)
	case <-time.After(forcedCloseTimeout):
		t.Fatalf("pprof client request did not fail within %v after shutdown deadline", forcedCloseTimeout)
	}

	conn, err := net.DialTimeout("tcp", pprofLn.Addr().String(), time.Second)
	if conn != nil {
		conn.Close()
	}
	require.Error(t, err, "pprof listener must be closed after deadline fallback")
}
