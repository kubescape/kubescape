package cmd

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const registryListOnlyHelperEnv = "KUBESCAPE_REGISTRY_LIST_ONLY_TEST_URL"

func TestRegistryListOnlyCLIHelperProcess(t *testing.T) {
	registryURL := os.Getenv(registryListOnlyHelperEnv)
	if registryURL == "" {
		t.Skip("only run as a helper process")
	}

	os.Args = []string{
		"kubescape", "scan", "image",
		"--registry", "harbor",
		"--registry-url", registryURL,
		"--org", "acme",
		"--allow-http-registry",
		"--list-only",
		"--format", "json",
	}

	if err := Execute(context.Background(), "test", "none", "unknown"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	os.Exit(0)
}

func TestRegistryListOnlyCLIOutputIsolation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/api/v2.0/systeminfo":
			_, _ = w.Write([]byte(`{}`))
		case "/api/v2.0/projects/acme/repositories":
			_, _ = w.Write([]byte(`[{"name":"acme/backend"}]`))
		case "/api/v2.0/projects/acme/repositories/backend/artifacts":
			_, _ = w.Write([]byte(`[{"type":"IMAGE","tags":[{"name":"v2"},{"name":"v1"}]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0], //nolint:gosec // re-runs the test binary
		"-test.run=^TestRegistryListOnlyCLIHelperProcess$")

	cmd.Env = append(os.Environ(),
		registryListOnlyHelperEnv+"="+srv.URL,
		"KS_LOGGER_NAME=slog",
		"KS_LOGGER=info",
		"KS_CACHE_DIR="+t.TempDir(),
		"KUBESCAPE_REGISTRY_TOKEN=",
		"KUBESCAPE_REGISTRY_USERNAME=",
		"KUBESCAPE_REGISTRY_PASSWORD=",
		"KUBESCAPE_REGISTRY_AUTHORITY=",
		"HTTPS_PROXY=http://127.0.0.1:1",
		"HTTP_PROXY=http://127.0.0.1:1",
		"NO_PROXY=localhost,127.0.0.1",
	)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	stdout, err := cmd.Output()

	require.NoError(t, ctx.Err(), "subprocess timed out")
	require.NoError(t, err, "stderr: %s", stderr.String())

	host := strings.TrimPrefix(srv.URL, "http://")
	want := fmt.Sprintf(
		`["registry:%s/acme/backend:v1","registry:%s/acme/backend:v2"]`,
		host, host,
	)

	require.JSONEq(t, want, string(stdout),
		"stdout must contain only the discovery JSON")
}
