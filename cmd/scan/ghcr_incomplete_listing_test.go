package scan

import (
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

func TestScanImageCmd_GHCRIncompleteListingNoMatchingTags(t *testing.T) {
	const ceiling = 10000
	for _, positional := range []bool{false, true} {
		name := "no images to scan"
		if positional {
			name = "positional image with scan and gate errors"
		}
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			body := `[{"metadata":{"container":{"tags":["latest"]}}}` + strings.Repeat(",{}", 99) + "]"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/orgs/acme/packages":
					fmt.Fprint(w, `[{"name":"app"}]`)
				case "/orgs/acme/packages/container/app/versions":
					requests.Add(1)
					page, err := strconv.Atoi(r.URL.Query().Get("page"))
					if err != nil || page < 1 || page > ceiling {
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
			assert.Equal(t, []string{"acme/app"}, incomplete.Packages)
			assert.Equal(t, int32(ceiling), requests.Load())
			if !positional {
				assert.Nil(t, ks.scanInfo)
				assert.NotErrorIs(t, err, scanErr)
				return
			}
			require.NotNil(t, ks.scanInfo)
			assert.Equal(t, []string{"nginx:1.27"}, ks.scanInfo.InputPatterns)
			assert.ErrorIs(t, err, scanErr)
			assert.ErrorContains(t, err, "result exceeds severity threshold: high")
		})
	}
}
