package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/stretchr/testify/require"
)

const mcpStdioHelperEnv = "KUBESCAPE_MCP_STDIO_TEST_HELPER"

const mcpInitializeRequest = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"stdio-test","version":"1"}}}`

func TestMCPStdioHelperProcess(t *testing.T) {
	if os.Getenv(mcpStdioHelperEnv) != "1" {
		t.Skip("only run as a helper process")
	}

	ctx, stop := signal.NotifyContext(
		context.Background(), os.Interrupt, syscall.SIGTERM,
	)
	defer stop()

	os.Args = []string{"kubescape", "mcpserver", "--transport", "stdio"}

	if err := Execute(ctx, "test", "none", "unknown"); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(shared.ExitCode(err))
	}
	os.Exit(0)
}

func newMCPStdioTestCommand(t *testing.T, ctx context.Context) *exec.Cmd {
	t.Helper()

	cmd := exec.CommandContext(ctx, os.Args[0], //nolint:gosec // re-runs the test binary
		"-test.run=^TestMCPStdioHelperProcess$")

	cmd.Env = append(os.Environ(),
		mcpStdioHelperEnv+"=1",
		"KS_LOGGER_NAME=slog",
		"KS_LOGGER=info",
		"KS_CACHE_DIR="+t.TempDir(),
		"KUBESCAPE_WORKSPACE_DIR=",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"HTTP_PROXY=http://127.0.0.1:1",
		"NO_PROXY=",
	)

	cmd.WaitDelay = 5 * time.Second
	return cmd
}

func requireMCPInitializeResponse(t *testing.T, line string) {
	t.Helper()

	var response struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Error   json.RawMessage `json:"error"`
		Result  struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}

	require.NoError(t, json.Unmarshal([]byte(line), &response),
		"stdout must contain a JSON-RPC response, got %q", line)
	require.Equal(t, "2.0", response.JSONRPC,
		"stdout contains non-protocol output: %q", line)
	require.Equal(t, 1, response.ID)
	require.Empty(t, response.Error)
	require.Equal(t, "2024-11-05", response.Result.ProtocolVersion)
	require.Equal(t, "Kubescape MCP Server", response.Result.ServerInfo.Name)
}

func TestMCPStdioProtocolOutputIsolation(t *testing.T) {
	tests := []struct {
		name   string
		signal bool
	}{
		{name: "stdin_EOF"},
		{name: "context_cancellation", signal: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.signal && runtime.GOOS == "windows" {
				t.Skip("sending SIGTERM to a child is not supported on Windows")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			cmd := newMCPStdioTestCommand(t, ctx)

			var stderr bytes.Buffer
			cmd.Stderr = &stderr

			stdin, err := cmd.StdinPipe()
			require.NoError(t, err)

			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)

			require.NoError(t, cmd.Start())

			waited := false
			defer func() {
				_ = stdin.Close()
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()

			_, err = fmt.Fprintln(stdin, mcpInitializeRequest)
			require.NoError(t, err)

			lines := bufio.NewScanner(stdout)

			require.True(t, lines.Scan(),
				"expected an initialize response on stdout")

			requireMCPInitializeResponse(t, lines.Text())

			if tt.signal {
				require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
			} else {
				require.NoError(t, stdin.Close())
			}

			var extra []string
			for lines.Scan() {
				extra = append(extra, lines.Text())
			}
			require.NoError(t, lines.Err())

			err = cmd.Wait()
			waited = true

			require.NoError(t, ctx.Err(), "subprocess timed out")
			if tt.signal {
				var exitErr *exec.ExitError
				require.ErrorAs(t, err, &exitErr,
					"expected cancellation exit, stderr: %s", stderr.String())
				require.Equal(t, 1, exitErr.ExitCode(),
					"unexpected cancellation exit code")
				require.Contains(t, stderr.String(),
					"ERROR: server error: context canceled")
			} else {
				require.NoError(t, err, "stderr: %s", stderr.String())
			}

			require.Empty(t, extra,
				"unexpected additional stdout output: %q", extra)

			require.True(t, strings.Contains(stderr.String(), "Starting MCP server"),
				"startup diagnostics must go to stderr, got %q", stderr.String())
		})
	}
}
