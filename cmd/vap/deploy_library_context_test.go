package vap

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeployLibraryCmdCancelsReleaseDownload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/basic-control-configuration.yaml") {
			fmt.Fprint(w, "partial second asset")
			w.(http.Flusher).Flush()
			cancel()
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, "complete asset")
	}))
	defer server.Close()

	origTransport := http.DefaultTransport
	http.DefaultTransport = &redirectTransport{
		baseURL:           strings.TrimPrefix(server.URL, "http://"),
		originalTransport: server.Client().Transport,
	}
	defer func() { http.DefaultTransport = origTransport }()

	var stdout bytes.Buffer
	cmd := getDeployLibraryCmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"--from-release", "v0.11", "--timeout", "2s"})

	err := cmd.ExecuteContext(ctx)
	assert.Empty(t, stdout.String())
	require.ErrorIs(t, err, context.Canceled)
	assert.ErrorContains(t, err, "download basic-control-configuration.yaml from release v0.11")
}
