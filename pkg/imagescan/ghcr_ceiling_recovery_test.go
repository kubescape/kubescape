package imagescan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGHCRAdaptor_ListImagesWithFiltersVersionCeiling(t *testing.T) {
	for _, fatal := range []bool{false, true} {
		name := "multiple incomplete packages"
		if fatal {
			name = "fatal error after incomplete package"
		}
		t.Run(name, func(t *testing.T) {
			var first, second, normal, excluded atomic.Int32
			pageBody := `[{"metadata":{"container":{"tags":["v1","latest","v1"]}}}` + strings.Repeat(",{}", ghcrPerPage-1) + "]"
			lastBody := `[{"metadata":{"container":{"tags":["vlast"]}}}` + strings.Repeat(",{}", ghcrPerPage-1) + "]"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/orgs/acme/packages":
					fmt.Fprint(w, `[{"name":"app-b"},{"name":"app-normal"},{"name":"app-a"},{"name":"excluded"}]`)
					return
				case "/orgs/acme/packages/container/app-normal/versions":
					normal.Add(1)
					if fatal {
						http.Error(w, "access denied", http.StatusForbidden)
						return
					}
					fmt.Fprint(w, `[{"metadata":{"container":{"tags":["v2","latest"]}}}]`)
					return
				case "/orgs/acme/packages/container/app-b/versions":
					first.Add(1)
				case "/orgs/acme/packages/container/app-a/versions":
					second.Add(1)
				default:
					excluded.Add(1)
					http.NotFound(w, r)
					return
				}
				page, err := strconv.Atoi(r.URL.Query().Get("page"))
				if err != nil || page < 1 || page > maxGHCRPaginationPages {
					http.Error(w, "unexpected version page", http.StatusBadRequest)
					return
				}
				w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com%s?page=%d>; rel="next"`, r.URL.Path, page+1))
				if page == maxGHCRPaginationPages {
					fmt.Fprint(w, lastBody)
					return
				}
				fmt.Fprint(w, pageBody)
			}))
			t.Cleanup(srv.Close)
			adaptor := NewGHCRAdaptor(WithGHCRAPIBaseURL(srv.URL), WithGHCRMaxRetries(0))
			require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{}))

			images, err := adaptor.ListImagesWithFilters(context.Background(), "acme", true, RegistryFilters{Package: "app-*", Tag: "v*"})
			assert.Equal(t, int32(maxGHCRPaginationPages), first.Load())
			assert.Equal(t, int32(1), normal.Load())
			assert.Zero(t, excluded.Load())
			var incomplete *GHCRIncompleteListingError
			if fatal {
				require.ErrorContains(t, err, "status 403")
				assert.NotErrorIs(t, err, errGHCRPaginationCeiling)
				assert.False(t, errors.As(err, &incomplete))
				assert.Nil(t, images)
				assert.Zero(t, second.Load())
				return
			}
			require.ErrorAs(t, err, &incomplete)
			assert.ErrorIs(t, err, errGHCRPaginationCeiling)
			assert.Equal(t, []string{"acme/app-a", "acme/app-b"}, incomplete.Packages)
			assert.Equal(t, int32(maxGHCRPaginationPages), second.Load())
			assert.Equal(t, []string{
				"ghcr.io/acme/app-a:v1", "ghcr.io/acme/app-a:vlast",
				"ghcr.io/acme/app-b:v1", "ghcr.io/acme/app-b:vlast",
				"ghcr.io/acme/app-normal:v2",
			}, images)
		})
	}
}

func TestGHCRAdaptor_ListPackageVersionsAtPageCeiling(t *testing.T) {
	for _, hasNext := range []bool{false, true} {
		name := "terminal page at limit"
		if hasNext {
			name = "more pages at limit"
		}
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			body := "[{}" + strings.Repeat(",{}", ghcrPerPage-1) + "]"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				page, err := strconv.Atoi(r.URL.Query().Get("page"))
				if r.URL.Path != "/orgs/acme/packages/container/app/versions" || err != nil || page < 1 || page > maxGHCRPaginationPages {
					http.Error(w, "unexpected version page", http.StatusBadRequest)
					return
				}
				if page < maxGHCRPaginationPages || hasNext {
					w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com%s?page=%d>; rel="next"`, r.URL.Path, page+1))
				}
				fmt.Fprint(w, body)
			}))
			t.Cleanup(srv.Close)
			adaptor := NewGHCRAdaptor(WithGHCRAPIBaseURL(srv.URL), WithGHCRMaxRetries(0))
			require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{}))

			versions, err := adaptor.ListPackageVersions(context.Background(), "acme", true, "app")
			assert.Equal(t, int32(maxGHCRPaginationPages), requests.Load())
			if hasNext {
				assert.ErrorIs(t, err, errGHCRPaginationCeiling)
				assert.Nil(t, versions)
				return
			}
			require.NoError(t, err)
			assert.Len(t, versions, maxGHCRPaginationPages*ghcrPerPage)
		})
	}
}
