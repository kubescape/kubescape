package scan

import (
	"bytes"
	"errors"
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

const ghcrVersionPageLimit = 10000

// cappedGHCRPackage serves the GHCR package acme/payroll, whose tag latest is on
// every version page up to the limit. It returns the number of pages read.
func cappedGHCRPackage(t *testing.T) *atomic.Int32 {
	t.Helper()
	var requests atomic.Int32
	body := `[{"metadata":{"container":{"tags":["latest"]}}}` + strings.Repeat(",{}", 99) + "]"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/acme/packages":
			fmt.Fprint(w, `[{"name":"payroll"}]`)
		case "/orgs/acme/packages/container/payroll/versions":
			requests.Add(1)
			page, err := strconv.Atoi(r.URL.Query().Get("page"))
			if err != nil || page < 1 || page > ghcrVersionPageLimit {
				http.Error(w, "unexpected version page", http.StatusBadRequest)
				return
			}
			w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com%s?page=%d>; rel="next"`, r.URL.Path, page+1))
			fmt.Fprint(w, body)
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
	return &requests
}

// --list-only must not pass off a partial list as the whole registry.
func TestScanImageCmd_GHCRIncompleteListingListOnly(t *testing.T) {
	cappedGHCRPackage(t)
	ks := &riskGateKubescape{}
	cmd := getImageCmd(ks, &cautils.ScanInfo{})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--registry", "ghcr", "--org", "acme", "--list-only"})
	err := cmd.Execute()
	var incomplete *imagescan.GHCRIncompleteListingError
	require.ErrorAs(t, err, &incomplete)
	assert.Equal(t, "ghcr.io/acme/payroll:latest\n", out.String())
	assert.Nil(t, ks.scanInfo, "nothing is scanned")
}

func TestScanImageCmd_GHCRIncompleteListingNoMatchingTags(t *testing.T) {
	for _, positional := range []bool{false, true} {
		name := "no images to scan"
		if positional {
			name = "positional image with scan and gate errors"
		}
		t.Run(name, func(t *testing.T) {
			requests := cappedGHCRPackage(t)

			scanErr := errors.New("scan failed")
			ks := &riskGateKubescape{exceeds: true, err: scanErr}
			cmd := getImageCmd(ks, &cautils.ScanInfo{FailThresholdSeverity: "high"})
			args := []string{"--registry", "ghcr", "--org", "acme", "--tag-filter", "v*"}
			if positional {
				args = append(args, "nginx:1.27")
			}
			cmd.SetArgs(args)
			err := cmd.Execute()
			var incomplete *imagescan.GHCRIncompleteListingError
			require.ErrorAs(t, err, &incomplete)
			assert.Equal(t, []string{"acme/payroll"}, incomplete.Packages)
			assert.Equal(t, int32(ghcrVersionPageLimit), requests.Load())
			if !positional {
				assert.Nil(t, ks.scanInfo)
				assert.NotErrorIs(t, err, scanErr)
				return
			}
			require.NotNil(t, ks.scanInfo)
			require.NotNil(t, ks.imgScanInfo)
			assert.ErrorIs(t, ks.imgScanInfo.IncompleteListing, incomplete, "the scanner must be told the list is incomplete")
			assert.Equal(t, []string{"nginx:1.27"}, ks.scanInfo.InputPatterns)
			assert.ErrorIs(t, err, scanErr)
			assert.ErrorContains(t, err, "result exceeds severity threshold: high")
		})
	}
}
