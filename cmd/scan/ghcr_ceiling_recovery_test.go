package scan

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScanImageCmd_GHCRVersionCeilingRecovery(t *testing.T) {
	const ceiling = 10000
	var oversizedRequests, beforeRequests, afterRequests atomic.Int32
	fullPage := func(tag string) string {
		return fmt.Sprintf(`[{"metadata":{"container":{"tags":[%q]}}}%s]`, tag, strings.Repeat(",{}", 99))
	}
	firstPages := fullPage("v1")
	lastPage := fullPage("last")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/packages":
			fmt.Fprint(w, `[{"name":"before"},{"name":"oversized"},{"name":"after"}]`)
		case "/orgs/acme/packages/container/before/versions":
			beforeRequests.Add(1)
			fmt.Fprint(w, `[{"metadata":{"container":{"tags":["v1"]}}}]`)
		case "/orgs/acme/packages/container/oversized/versions":
			oversizedRequests.Add(1)
			page, err := strconv.Atoi(r.URL.Query().Get("page"))
			if err != nil || page < 1 || page > ceiling {
				http.Error(w, "unexpected version page", http.StatusBadRequest)
				return
			}
			w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com/orgs/acme/packages/container/oversized/versions?page=%d>; rel="next"`, page+1))
			if page == ceiling {
				fmt.Fprint(w, lastPage)
				return
			}
			fmt.Fprint(w, firstPages)
		case "/orgs/acme/packages/container/after/versions":
			afterRequests.Add(1)
			fmt.Fprint(w, `[{"metadata":{"container":{"tags":["v1"]}}}]`)
		default:
			http.NotFound(w, r)
		}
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

	mockKS := &mockScanImageKubescape{}
	cmd := getImageCmd(mockKS, &cautils.ScanInfo{})
	cmd.SetArgs([]string{"nginx:1.27", "--registry", "ghcr", "--org", "acme"})
	err := cmd.Execute()
	var scanned []string
	if mockKS.gotInfo != nil {
		scanned = mockKS.gotInfo.Images
	}
	t.Logf("oversized=%d before=%d after=%d scanned=%v error=%v", oversizedRequests.Load(), beforeRequests.Load(), afterRequests.Load(), scanned, err)
	assert.Equal(t, int32(ceiling), oversizedRequests.Load())
	assert.Equal(t, int32(1), beforeRequests.Load())
	assert.Equal(t, int32(1), afterRequests.Load())
	assert.ErrorContains(t, err, "oversized")
	require.NotNil(t, mockKS.gotInfo)
	assert.ErrorContains(t, mockKS.gotInfo.IncompleteListing, "oversized", "the scanner must be told the list is incomplete")
	assert.Equal(t, []string{
		"nginx:1.27",
		"ghcr.io/acme/after:v1",
		"ghcr.io/acme/before:v1",
		"ghcr.io/acme/oversized:last",
		"ghcr.io/acme/oversized:v1",
	}, scanned)
}
