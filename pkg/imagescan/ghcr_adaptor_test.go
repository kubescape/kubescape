package imagescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGHCRAdaptor_LoginAndInsecureHTTP(t *testing.T) {
	adaptor := NewGHCRAdaptor(WithGHCRAPIBaseURL("http://127.0.0.1:8080"))
	err := adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{Token: "ghp_secret"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plain http")
	assert.NotContains(t, err.Error(), "ghp_secret")

	err = adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{Password: "ghp_password_only"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plain http")
	assert.NotContains(t, err.Error(), "ghp_password_only")

	// Public/anonymous login over HTTPS succeeds.
	httpsAdaptor := NewGHCRAdaptor()
	require.NoError(t, httpsAdaptor.Login(context.Background(), "", RegistryCredentials{}))
	assert.Contains(t, httpsAdaptor.DescribeAdaptor(), "ghcr.io")
	require.NoError(t, httpsAdaptor.Destroy())
}

func TestGHCRAdaptor_ListImagesSkipsUntaggedAndDeduplicates(t *testing.T) {
	var authHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/my-org/packages":
			_ = json.NewEncoder(w).Encode([]GHCRPackage{
				{ID: 1, Name: "app-a", Visibility: "public"},
				{ID: 2, Name: "app-b", Visibility: "private"},
			})
		case "/orgs/my-org/packages/container/app-a/versions":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 10, "name": "sha256:111", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{"v1.0", "latest"}}}},
				{"id": 11, "name": "sha256:222", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{}}}},
			})
		case "/orgs/my-org/packages/container/app-b/versions":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 20, "name": "sha256:333", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{"v2.0", "v2.0"}}}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adaptor := NewGHCRAdaptor(
		WithGHCRAPIBaseURL(srv.URL),
		WithGHCRInsecureHTTPCredentials(),
	)
	require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{Token: "ghp_testtoken"}))

	images, err := adaptor.ListImages(context.Background(), "my-org", true)
	require.NoError(t, err)
	assert.Equal(t, "Bearer ghp_testtoken", authHeader)
	assert.Equal(t, []string{
		"ghcr.io/my-org/app-a:latest",
		"ghcr.io/my-org/app-a:v1.0",
		"ghcr.io/my-org/app-b:v2.0",
	}, images)
}
func TestGHCRAdaptor_ListImagesWithFilters(t *testing.T) {
	tests := []struct {
		name         string
		filters      RegistryFilters
		wantImages   []string
		wantBackend  int32
		wantFrontend int32
	}{
		{
			name: "no filters",
			wantImages: []string{
				"ghcr.io/my-org/backend-api:latest",
				"ghcr.io/my-org/backend-api:v1.0",
				"ghcr.io/my-org/backend-api:v2.0",
				"ghcr.io/my-org/frontend-web:latest",
				"ghcr.io/my-org/frontend-web:v2.1",
			},
			wantBackend:  1,
			wantFrontend: 1,
		},
		{
			name:    "package filter only",
			filters: RegistryFilters{Package: "backend-*"},
			wantImages: []string{
				"ghcr.io/my-org/backend-api:latest",
				"ghcr.io/my-org/backend-api:v1.0",
				"ghcr.io/my-org/backend-api:v2.0",
			},
			wantBackend: 1,
		},
		{
			name:    "tag filter only",
			filters: RegistryFilters{Tag: "v2.*"},
			wantImages: []string{
				"ghcr.io/my-org/backend-api:v2.0",
				"ghcr.io/my-org/frontend-web:v2.1",
			},
			wantBackend:  1,
			wantFrontend: 1,
		},
		{
			name: "combined filters",
			filters: RegistryFilters{
				Package: "backend-*",
				Tag:     "v2.*",
			},
			wantImages: []string{
				"ghcr.io/my-org/backend-api:v2.0",
			},
			wantBackend: 1,
		},
		{
			name:    "no matching packages",
			filters: RegistryFilters{Package: "missing-*"},
		},
		{
			name:         "no matching tags",
			filters:      RegistryFilters{Tag: "v9.*"},
			wantBackend:  1,
			wantFrontend: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var backendRequests atomic.Int32
			var frontendRequests atomic.Int32

			srv := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")

					switch r.URL.Path {
					case "/orgs/my-org/packages":
						_ = json.NewEncoder(w).Encode([]GHCRPackage{
							{ID: 1, Name: "frontend-web", Visibility: "public"},
							{ID: 2, Name: "backend-api", Visibility: "public"},
						})

					case "/orgs/my-org/packages/container/backend-api/versions":
						backendRequests.Add(1)
						_, _ = w.Write([]byte(`[
							{
								"id": 10,
								"name": "sha256:111",
								"metadata": {
									"package_type": "container",
									"container": {
										"tags": ["v2.0", "latest", "v1.0", "v2.0", ""]
									}
								}
							}
						]`))

					case "/orgs/my-org/packages/container/frontend-web/versions":
						frontendRequests.Add(1)
						_, _ = w.Write([]byte(`[
							{
								"id": 20,
								"name": "sha256:222",
								"metadata": {
									"package_type": "container",
									"container": {
										"tags": ["v2.1", "latest"]
									}
								}
							}
						]`))

					default:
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
			defer func() { _ = adaptor.Destroy() }()

			require.NoError(t, adaptor.Login(
				context.Background(),
				"ghcr.io",
				RegistryCredentials{Token: "ghp_testtoken"},
			))

			images, err := adaptor.ListImagesWithFilters(
				context.Background(),
				"my-org",
				true,
				tt.filters,
			)

			require.NoError(t, err)

			if len(tt.wantImages) == 0 {
				assert.Empty(t, images)
			} else {
				assert.Equal(t, tt.wantImages, images)
			}

			assert.Equal(t, tt.wantBackend, backendRequests.Load())
			assert.Equal(t, tt.wantFrontend, frontendRequests.Load())
		})
	}
}
func TestGHCRAdaptor_EmptyOrgAndPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orgs/empty-org/packages":
			_ = json.NewEncoder(w).Encode([]GHCRPackage{})
		case "/users/alice/packages":
			page := r.URL.Query().Get("page")
			if page == "1" {
				w.Header().Set("Link", `<https://api.github.com/users/alice/packages?page=2>; rel="next"`)
				batch := make([]GHCRPackage, ghcrPerPage)
				for i := range batch {
					batch[i] = GHCRPackage{ID: int64(i + 1), Name: fmt.Sprintf("pkg-%03d", i)}
				}
				_ = json.NewEncoder(w).Encode(batch)
				return
			}
			_ = json.NewEncoder(w).Encode([]GHCRPackage{{ID: 101, Name: "pkg-last"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adaptor := NewGHCRAdaptor(WithGHCRAPIBaseURL(srv.URL))
	require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{}))

	empty, err := adaptor.ListImages(context.Background(), "empty-org", true)
	require.NoError(t, err)
	assert.Empty(t, empty)

	pkgs, err := adaptor.ListUserPackages(context.Background(), "alice")
	require.NoError(t, err)
	assert.Len(t, pkgs, ghcrPerPage+1)
}

func TestGHCRAdaptor_RetriesTransientAndBlocksCrossOriginRedirect(t *testing.T) {
	var attempts atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orgs/retry-org/packages" {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]GHCRPackage{})
			return
		}
		http.Redirect(w, r, other.URL+"/leak", http.StatusFound)
	}))
	defer srv.Close()

	adaptor := NewGHCRAdaptor(
		WithGHCRAPIBaseURL(srv.URL),
		WithGHCRInsecureHTTPCredentials(),
		WithGHCRMaxRetries(1),
		WithGHCRRetryBackoff(time.Millisecond),
	)
	require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{Token: "ghp_secret"}))

	pkgs, err := adaptor.ListOrgPackages(context.Background(), "retry-org")
	require.NoError(t, err)
	assert.Empty(t, pkgs)
	assert.Equal(t, int32(2), attempts.Load())

	_, err = adaptor.ListOrgPackages(context.Background(), "redirect-org")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing registry redirect")
	assert.NotContains(t, err.Error(), "ghp_secret")
}

func TestGHCRAdaptor_UserPackagesAndHTTPErrorsHideToken(t *testing.T) {
	const dummyAuthInput = "test-auth-value-123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]string{"login": "bob"})
		case "/users/alice/packages":
			_ = json.NewEncoder(w).Encode([]GHCRPackage{{ID: 1, Name: "demo", Visibility: "public"}})
		case "/users/alice/packages/container/demo/versions":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 10, "name": "sha256:aaa", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{"v1"}}}},
			})
		case "/orgs/unauth/packages":
			w.WriteHeader(http.StatusUnauthorized)
		case "/orgs/forbidden/packages":
			w.WriteHeader(http.StatusForbidden)
		case "/orgs/missing/packages":
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adaptor := NewGHCRAdaptor(
		WithGHCRAPIBaseURL(srv.URL),
		WithGHCRInsecureHTTPCredentials(),
		WithGHCRMaxRetries(0),
	)
	require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{Token: dummyAuthInput}))

	images, err := adaptor.ListImages(context.Background(), "alice", false)
	require.NoError(t, err)
	assert.Equal(t, []string{"ghcr.io/alice/demo:v1"}, images)

	for _, tc := range []struct {
		org  string
		want string
	}{
		{org: "unauth", want: "status 401"},
		{org: "forbidden", want: "status 403"},
		{org: "missing", want: "status 404"},
	} {
		_, err := adaptor.ListOrgPackages(context.Background(), tc.org)
		require.Error(t, err)
		assert.Contains(t, err.Error(), tc.want)
		assert.NotContains(t, err.Error(), dummyAuthInput)
	}
}

func TestGHCRAdaptor_AuthorityValidation(t *testing.T) {
	adaptor := NewGHCRAdaptor(
		WithGHCRAPIBaseURL("https://api.github.com"),
		WithGHCRMaxRetries(0),
	)

	err := adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{
		Authority: "quay.io",
		Token:     "test-auth-" + t.Name(),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match registry host")

	require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{
		Authority: "https://GHCR.IO/",
		Token:     "test-auth-" + t.Name(),
	}))
}

func TestGHCRAdaptor_UserPrivatePackagesMixedVisibility(t *testing.T) {
	var authUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]string{"login": authUser})
		case "/users/alice/packages":
			_ = json.NewEncoder(w).Encode([]GHCRPackage{
				{ID: 1, Name: "public-app", Visibility: "public"},
				{ID: 2, Name: "secret-app", Visibility: "private"},
			})
		case "/users/alice/packages/container/public-app/versions",
			"/user/packages/container/public-app/versions":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 10, "name": "sha256:pub", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{"v1"}}}},
			})
		case "/user/packages/container/secret-app/versions":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 20, "name": "sha256:priv", "metadata": map[string]any{"package_type": "container", "container": map[string]any{"tags": []string{"v2"}}}},
			})
		default:
			http.NotFound(w, r)
		}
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

	authUser = "alice"
	images, err := adaptor.ListImages(context.Background(), "alice", false)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"ghcr.io/alice/public-app:v1",
		"ghcr.io/alice/secret-app:v2",
	}, images)

	authUser = "bob"
	_, err = adaptor.ListImages(context.Background(), "alice", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status 404")
}

func TestGHCRAdaptor_PackageListingTerminalPageAt10000(t *testing.T) {
	var withNextLink bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/orgs/huge-org/packages" {
			http.NotFound(w, r)
			return
		}
		page := r.URL.Query().Get("page")
		if page == "101" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if withNextLink {
			w.Header().Set("Link", `<https://api.github.com/orgs/huge-org/packages?page=101>; rel="next"`)
		} else if page != "100" {
			w.Header().Set("Link", `<https://api.github.com/orgs/huge-org/packages?page=next>; rel="next"`)
		}
		batch := make([]GHCRPackage, 100)
		for i := range batch {
			batch[i] = GHCRPackage{ID: int64(i + 1), Name: fmt.Sprintf("pkg-%s-%d", page, i)}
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

	// Exactly 10,000 packages (page 100 has 100 items, no rel="next") succeeds without requesting page 101.
	withNextLink = false
	pkgs, err := adaptor.ListOrgPackages(context.Background(), "huge-org")
	require.NoError(t, err)
	assert.Len(t, pkgs, 10000)

	// If rel="next" is still present at page 100, report the 10,000-package limit explicitly.
	withNextLink = true
	_, err = adaptor.ListOrgPackages(context.Background(), "huge-org")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "10000-package pagination limit")
}

func TestGHCRAdaptor_FailedReloginClearsSession(t *testing.T) {
	const oldToken = "old-token"
	var oldTokenRequests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+oldToken {
			oldTokenRequests.Add(1)
		}
		if r.URL.Path != "/orgs/myorg/packages" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]GHCRPackage{{ID: 1, Name: "app"}})
	}))
	defer srv.Close()

	tests := []struct {
		name     string
		registry string
		creds    RegistryCredentials
	}{
		{
			name:     "authority mismatch",
			registry: "ghcr.io",
			creds:    RegistryCredentials{Token: "new-token", Authority: "evil.example.com"},
		},
		{
			name:     "invalid registry",
			registry: "https://",
			creds:    RegistryCredentials{Token: "new-token"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adaptor := NewGHCRAdaptor(
				WithGHCRAPIBaseURL(srv.URL),
				WithGHCRHTTPClient(srv.Client()),
				WithGHCRMaxRetries(0),
			)
			// 1. Initial successful login
			require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{Token: oldToken}))
			pkgs, err := adaptor.ListOrgPackages(context.Background(), "myorg")
			require.NoError(t, err)
			require.Len(t, pkgs, 1)

			// 2. Failed re-login
			require.Error(t, adaptor.Login(context.Background(), tt.registry, tt.creds))
			oldTokenRequests.Store(0)

			// 3. Subsequent calls must fail and must not reuse the old token
			_, err = adaptor.ListOrgPackages(context.Background(), "myorg")
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), "ghcr client not initialized")
			}
			assert.Zero(t, oldTokenRequests.Load(), "old token must not be sent after failed re-login")
		})
	}
}

func TestGHCRAdaptor_RetryAfterBehavior(t *testing.T) {
	t.Run("does not double sleep when Retry-After is honored", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]GHCRPackage{})
		}))
		defer srv.Close()

		transport := srv.Client().Transport.(*http.Transport).Clone()
		transport.DisableKeepAlives = true
		defer transport.CloseIdleConnections()

		synctest.Test(t, func(t *testing.T) {
			adaptor := NewGHCRAdaptor(
				WithGHCRHTTPClient(&http.Client{Transport: transport}),
				WithGHCRAPIBaseURL(srv.URL),
				WithGHCRInsecureHTTPCredentials(),
				WithGHCRMaxRetries(1),
				WithGHCRRetryBackoff(3*time.Second),
			)
			require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{
				Authority: "ghcr.io",
				Token:     "test-auth-" + t.Name(),
			}))

			start := time.Now()
			pkgs, err := adaptor.ListOrgPackages(context.Background(), "retry-after-org")
			elapsed := time.Since(start)

			require.NoError(t, err)
			assert.Empty(t, pkgs)
			assert.Equal(t, int32(2), attempts.Load())
			assert.GreaterOrEqual(t, elapsed, 900*time.Millisecond)
			assert.Less(t, elapsed, 2500*time.Millisecond)
		})
	})

	t.Run("caps ordinary and overflow Retry-After values through GHCR path", func(t *testing.T) {
		for _, header := range []string{"86400", "18446744074", "99999999999999999999999"} {
			t.Run(header, func(t *testing.T) {
				assert.Equal(t, maxQuayRetryAfter, parseRetryAfter(header, 0))

				var attempts atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					attempts.Add(1)
					w.Header().Set("Retry-After", header)
					w.WriteHeader(http.StatusTooManyRequests)
				}))
				defer srv.Close()

				transport := srv.Client().Transport.(*http.Transport).Clone()
				transport.DisableKeepAlives = true
				defer transport.CloseIdleConnections()

				synctest.Test(t, func(t *testing.T) {
					adaptor := NewGHCRAdaptor(
						WithGHCRHTTPClient(&http.Client{Transport: transport}),
						WithGHCRAPIBaseURL(srv.URL),
						WithGHCRInsecureHTTPCredentials(),
						WithGHCRMaxRetries(1),
						WithGHCRRetryBackoff(time.Millisecond),
					)
					require.NoError(t, adaptor.Login(context.Background(), "ghcr.io", RegistryCredentials{
						Authority: "ghcr.io",
						Token:     "test-auth-" + t.Name(),
					}))

					// 400ms exceeds the ~290ms wrapped duration of 18446744074*time.Second,
					// so only a properly capped 60s wait hits context.DeadlineExceeded before attempt 2.
					ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
					defer cancel()

					_, err := adaptor.ListOrgPackages(ctx, "overflow-org")
					require.ErrorIs(t, err, context.DeadlineExceeded)
					assert.Equal(t, int32(1), attempts.Load())
				})
			})
		}
	})
}

func TestGHCRAdaptor_NextLinkParsingAndCycleGuard(t *testing.T) {
	makeVersionsPage := func(prefix string) []map[string]any {
		versions := make([]map[string]any, ghcrPerPage)
		for i := range versions {
			versions[i] = map[string]any{
				"id":   int64(i + 1),
				"name": fmt.Sprintf("sha256:%s-%d", prefix, i),
				"metadata": map[string]any{
					"package_type": "container",
					"container":    map[string]any{"tags": []string{fmt.Sprintf("%s-%d", prefix, i)}},
				},
			}
		}
		return versions
	}

	t.Run("follows next link in subsequent Link header lines", func(t *testing.T) {
		var pageRequests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqNum := pageRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if reqNum == 1 {
				w.Header().Add("Link", `<https://api.github.com/orgs/test-org/packages/container/app/versions?page=1>; rel="prev"`)
				w.Header().Add("Link", `<https://api.github.com/orgs/test-org/packages/container/app/versions?page=2>; rel="next"`)
				require.NoError(t, json.NewEncoder(w).Encode(makeVersionsPage("p1")))
				return
			}
			require.NoError(t, json.NewEncoder(w).Encode(makeVersionsPage("p2")[:1]))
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

		versions, err := adaptor.ListPackageVersions(context.Background(), "test-org", true, "app")
		require.NoError(t, err)
		assert.Len(t, versions, ghcrPerPage+1)
		assert.Equal(t, int32(2), pageRequests.Load())
	})

	t.Run("follows multi-token rel and unquoted rel=next", func(t *testing.T) {
		var pageRequests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqNum := pageRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch reqNum {
			case 1:
				w.Header().Set("Link", `<https://api.github.com/orgs/test-org/packages/container/app/versions?page=2>; rel="collection next"`)
				require.NoError(t, json.NewEncoder(w).Encode(makeVersionsPage("p1")))
			case 2:
				w.Header().Set("Link", `<https://api.github.com/orgs/test-org/packages/container/app/versions?page=3>; rel=next`)
				require.NoError(t, json.NewEncoder(w).Encode(makeVersionsPage("p2")))
			default:
				require.NoError(t, json.NewEncoder(w).Encode(makeVersionsPage("p3")[:1]))
			}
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

		versions, err := adaptor.ListPackageVersions(context.Background(), "test-org", true, "app")
		require.NoError(t, err)
		assert.Len(t, versions, 2*ghcrPerPage+1)
		assert.Equal(t, int32(3), pageRequests.Load())
	})

	t.Run("does not request extra page when rel=next only appears inside URL", func(t *testing.T) {
		var pageRequests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pageRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Link", `<https://api.github.com/orgs/test-org/packages/container/app/versions?rel="next"&page=1>; rel="prev"`)
			require.NoError(t, json.NewEncoder(w).Encode(makeVersionsPage("p1")))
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

		versions, err := adaptor.ListPackageVersions(context.Background(), "test-org", true, "app")
		require.NoError(t, err)
		assert.Len(t, versions, ghcrPerPage)
		assert.Equal(t, int32(1), pageRequests.Load())
	})
}
