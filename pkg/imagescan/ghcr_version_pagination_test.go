package imagescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGHCRAdaptor_PackageVersionPaginationTerminalAndBeyond100Pages(t *testing.T) {
	var totalPages atomic.Int32
	var lastPageSize atomic.Int32
	var requests atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/orgs/huge-org/packages/container/app/versions" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		maxPages := int(totalPages.Load())
		page, err := strconv.Atoi(r.URL.Query().Get("page"))
		if err != nil || page < 1 || page > maxPages {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		if page < maxPages {
			w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com/orgs/huge-org/packages/container/app/versions?page=%d>; rel="next"`, page+1))
		}

		count := ghcrPerPage
		if page == maxPages {
			count = int(lastPageSize.Load())
		}
		batch := make([]map[string]any, count)
		for i := range batch {
			batch[i] = map[string]any{
				"id":   int64(i + 1),
				"name": fmt.Sprintf("sha256:%d-%d", page, i),
				"metadata": map[string]any{
					"package_type": "container",
					"container":    map[string]any{"tags": []string{fmt.Sprintf("v-%d-%d", page, i)}},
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
	totalPages.Store(1)
	lastPageSize.Store(ghcrPerPage)
	requests.Store(0)
	versions, err := adaptor.ListPackageVersions(context.Background(), "huge-org", true, "app")
	require.NoError(t, err)
	assert.Len(t, versions, ghcrPerPage)
	assert.Equal(t, int32(1), requests.Load())

	// Exactly 10,000 versions (page 100 has 100 items, no rel="next") succeeds without requesting page 101.
	totalPages.Store(100)
	lastPageSize.Store(ghcrPerPage)
	requests.Store(0)
	versions, err = adaptor.ListPackageVersions(context.Background(), "huge-org", true, "app")
	require.NoError(t, err)
	assert.Len(t, versions, 10000)
	assert.Equal(t, int32(100), requests.Load())

	// More than 10,000 versions (page 100 has rel="next", valid page 101 has 1 item) continues to page 101 and succeeds.
	totalPages.Store(101)
	lastPageSize.Store(1)
	requests.Store(0)
	versions, err = adaptor.ListPackageVersions(context.Background(), "huge-org", true, "app")
	require.NoError(t, err)
	assert.Len(t, versions, 10001)
	assert.Equal(t, int32(101), requests.Load())
}

func TestGHCRAdaptor_ListImagesWithFilters_Pagination(t *testing.T) {
	var packageRequests atomic.Int32
	var versionRequests atomic.Int32
	var skippedRequests atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			page := r.URL.Query().Get("page")

			switch r.URL.Path {
			case "/orgs/acme/packages":
				packageRequests.Add(1)

				switch page {
				case "1":
					w.Header().Set("Link",
						`<https://api.github.com/orgs/acme/packages?page=2>; rel="next"`)

					batch := make([]GHCRPackage, ghcrPerPage)
					for i := range batch {
						batch[i] = GHCRPackage{
							ID:   int64(i + 1),
							Name: fmt.Sprintf("frontend-%03d", i),
						}
					}
					_ = json.NewEncoder(w).Encode(batch)

				case "2":
					_ = json.NewEncoder(w).Encode([]GHCRPackage{
						{ID: 101, Name: "backend-api"},
					})

				default:
					http.Error(w, "unexpected package page", 400)
				}

			case "/orgs/acme/packages/container/backend-api/versions":
				versionRequests.Add(1)

				switch page {
				case "1":
					w.Header().Set("Link",
						`<https://api.github.com/orgs/acme/packages/container/backend-api/versions?page=2>; rel="next"`)

					batch := make([]map[string]any, ghcrPerPage)
					for i := range batch {
						batch[i] = map[string]any{
							"id":   int64(i + 1),
							"name": fmt.Sprintf("sha256:%d", i),
							"metadata": map[string]any{
								"package_type": "container",
								"container": map[string]any{
									"tags": []string{
										fmt.Sprintf("v1.%d", i),
									},
								},
							},
						}
					}
					_ = json.NewEncoder(w).Encode(batch)

				case "2":
					_, _ = w.Write([]byte(`[
						{
							"id":101,
							"name":"sha256:abc",
							"metadata":{
								"package_type":"container",
								"container":{
									"tags":["v2.1","latest","v2.0","v2.1"]
								}
							}
						}
					]`))

				default:
					http.Error(w, "unexpected version page", 400)
				}

			default:
				skippedRequests.Add(1)
				http.NotFound(w, r)
			}
		},
	))
	defer srv.Close()

	adaptor := NewGHCRAdaptor(
		WithGHCRAPIBaseURL(srv.URL),
		WithGHCRInsecureHTTPCredentials(),
		WithGHCRMaxRetries(0),
	)

	require.NoError(t, adaptor.Login(
		context.Background(),
		"ghcr.io",
		RegistryCredentials{
			Authority: "ghcr.io",
			Token:     "test-token",
		},
	))

	images, err := adaptor.ListImagesWithFilters(
		context.Background(),
		"acme",
		true,
		RegistryFilters{
			Package: "backend-*",
			Tag:     "v2.*",
		},
	)

	require.NoError(t, err)

	assert.Equal(t, []string{
		"ghcr.io/acme/backend-api:v2.0",
		"ghcr.io/acme/backend-api:v2.1",
	}, images)

	assert.Equal(t, int32(2), packageRequests.Load())
	assert.Equal(t, int32(2), versionRequests.Load())
	assert.Zero(t, skippedRequests.Load())
}
