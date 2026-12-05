package imagescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGHCRAdaptor_PackageVersionPaginationTerminalAndLimit(t *testing.T) {
	var withNextLink atomic.Bool
	var page100Only atomic.Bool
	var requests atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/orgs/huge-org/packages/container/app/versions" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		page := r.URL.Query().Get("page")
		if page100Only.Load() && page == "2" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if page == "101" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if withNextLink.Load() {
			w.Header().Set("Link", `<https://api.github.com/orgs/huge-org/packages/container/app/versions?page=next>; rel="next"`)
		} else if !page100Only.Load() && page != "100" {
			w.Header().Set("Link", `<https://api.github.com/orgs/huge-org/packages/container/app/versions?page=next>; rel="next"`)
		}
		batch := make([]map[string]any, ghcrPerPage)
		for i := range batch {
			batch[i] = map[string]any{
				"id":   int64(i + 1),
				"name": fmt.Sprintf("sha256:%s-%d", page, i),
				"metadata": map[string]any{
					"package_type": "container",
					"container":    map[string]any{"tags": []string{fmt.Sprintf("v-%s-%d", page, i)}},
				},
			}
		}
		_ = json.NewEncoder(w).Encode(batch)
	}))
	defer srv.Close()

	adaptor := NewGHCRAdaptor(
		WithGHCRAPIBaseURL(srv.URL),
		WithGHCRInsecureHTTPCredentials(),
		WithGHCRMaxRetries(0),
	)
	require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{
		Authority: "ghcr.io",
		Token:     "test-auth-" + t.Name(),
	}))

	// Exactly 100 versions with no rel="next" must stop after page 1 without requesting page 2.
	page100Only.Store(true)
	withNextLink.Store(false)
	requests.Store(0)
	versions, err := adaptor.ListPackageVersions(context.Background(), "huge-org", true, "app")
	require.NoError(t, err)
	assert.Len(t, versions, ghcrPerPage)
	assert.Equal(t, int32(1), requests.Load())

	// Exactly 10,000 versions (page 100 has 100 items, no rel="next") succeeds without requesting page 101.
	page100Only.Store(false)
	withNextLink.Store(false)
	requests.Store(0)
	versions, err = adaptor.ListPackageVersions(context.Background(), "huge-org", true, "app")
	require.NoError(t, err)
	assert.Len(t, versions, 10000)
	assert.Equal(t, int32(100), requests.Load())

	// If rel="next" is still present at page 100, stop at page 100 and report the 10,000-version limit explicitly.
	withNextLink.Store(true)
	requests.Store(0)
	_, err = adaptor.ListPackageVersions(context.Background(), "huge-org", true, "app")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "10000-version pagination limit")
	assert.Equal(t, int32(100), requests.Load())
}
