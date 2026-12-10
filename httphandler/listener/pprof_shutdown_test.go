package listener

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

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
