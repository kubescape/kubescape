package imagescan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDockerRegistryV2Adaptor(t *testing.T) {
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/_catalog":
			if r.URL.Query().Get("last") == "" {
				w.Header().Set("Link", `</v2/_catalog?last=team/app&n=100>; rel="next"`)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"repositories": []string{"team/app", "other/svc"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"repositories": []string{"team/worker"},
			})
		case "/v2/team/app/tags/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tags": []string{"v1.0.0", "latest"},
			})
		case "/v2/team/worker/tags/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tags": []string{"v2.0.0"},
			})
		case "/v2/other/svc/tags/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tags": []string{"v1"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")

	t.Run("rejects plain HTTP without insecure option", func(t *testing.T) {
		a := NewDockerRegistryV2Adaptor()
		err := a.Login(ctx, srv.URL, RegistryCredentials{Username: "alice", Password: "secret"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain HTTP")
	})

	t.Run("rejects invalid credentials", func(t *testing.T) {
		a := NewDockerRegistryV2Adaptor(WithDockerRegistryV2InsecureHTTPCredentials())
		err := a.Login(ctx, srv.URL, RegistryCredentials{Username: "alice", Password: "wrong"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "401")
	})

	t.Run("lists and filters images with pagination", func(t *testing.T) {
		a := NewDockerRegistryV2Adaptor(WithDockerRegistryV2InsecureHTTPCredentials())
		require.NoError(t, a.Login(ctx, srv.URL, RegistryCredentials{Username: "alice", Password: "secret"}))
		defer func() { _ = a.Destroy() }()

		all, err := a.ListImages(ctx, "")
		require.NoError(t, err)
		assert.Equal(t, []string{
			host + "/other/svc:v1",
			host + "/team/app:latest",
			host + "/team/app:v1.0.0",
			host + "/team/worker:v2.0.0",
		}, all)

		nsOnly, err := a.ListImages(ctx, "team")
		require.NoError(t, err)
		assert.Equal(t, []string{
			host + "/team/app:latest",
			host + "/team/app:v1.0.0",
			host + "/team/worker:v2.0.0",
		}, nsOnly)

		filtered, err := a.ListImagesWithFilters(ctx, "team", RegistryFilters{Package: "team/app", Tag: "v1.*"})
		require.NoError(t, err)
		assert.Equal(t, []string{host + "/team/app:v1.0.0"}, filtered)
	})
}

func TestDockerRegistryV2Adaptor_BearerChallengeAndRealmTrust(t *testing.T) {
	ctx := context.Background()

	var seenService, seenScope string
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		seenService = r.URL.Query().Get("service")
		seenScope = r.URL.Query().Get("scope")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-123"})
	}))
	defer tokenSrv.Close()
	tokenHost := strings.TrimPrefix(tokenSrv.URL, "http://")

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+tokenSrv.URL+`/token",service="registry-one",scope="registry:catalog:*", Bearer realm="https://other.example/token",service="registry-two",scope="repository:team/app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer regSrv.Close()

	t.Run("rejects untrusted separate token realm", func(t *testing.T) {
		a := NewDockerRegistryV2Adaptor(WithDockerRegistryV2InsecureHTTPCredentials())
		err := a.Login(ctx, regSrv.URL, RegistryCredentials{Username: "alice", Password: "secret"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "untrusted docker-v2 token realm host")
	})

	t.Run("allows trusted separate token realm and keeps first challenge params", func(t *testing.T) {
		a := NewDockerRegistryV2Adaptor(
			WithDockerRegistryV2InsecureHTTPCredentials(),
			WithDockerRegistryV2InsecureTokenHTTP(),
			WithDockerRegistryV2TrustedTokenHosts(tokenHost),
		)
		require.NoError(t, a.Login(ctx, regSrv.URL, RegistryCredentials{Username: "alice", Password: "secret"}))
		assert.Equal(t, "registry-one", seenService)
		assert.Equal(t, "registry:catalog:*", seenScope)
	})
}

func TestDockerRegistryV2Adaptor_404AndArtifactTags(t *testing.T) {
	ctx := context.Background()
	digest := strings.Repeat("a", 64)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/_catalog":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"repositories": []string{"mixed/by-digest", "mixed/app"},
			})
		case "/v2/mixed/by-digest/tags/list":
			w.WriteHeader(http.StatusNotFound)
		case "/v2/mixed/app/tags/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tags": []string{
					"v1.0.0",
					"sha256-" + digest,
					"sha256-" + digest + ".sig",
					"sha256-" + digest + ".att",
					"sha256-" + digest + ".sbom",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	a := NewDockerRegistryV2Adaptor(WithDockerRegistryV2InsecureHTTPCredentials())
	require.NoError(t, a.Login(ctx, srv.URL, RegistryCredentials{}))
	defer func() { _ = a.Destroy() }()

	images, err := a.ListImages(ctx, "mixed")
	require.NoError(t, err)
	assert.Equal(t, []string{host + "/mixed/app:v1.0.0"}, images)

	t.Run("fails when second tags page returns 404", func(t *testing.T) {
		pagedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/_catalog":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"repositories": []string{"team/app"},
				})
			case "/v2/team/app/tags/list":
				if r.URL.Query().Get("last") == "" {
					w.Header().Set("Link", `</v2/team/app/tags/list?last=v1&n=100>; rel="next"`)
					_ = json.NewEncoder(w).Encode(map[string]any{"tags": []string{"v1"}})
					return
				}
				w.WriteHeader(http.StatusNotFound)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer pagedSrv.Close()

		a2 := NewDockerRegistryV2Adaptor(WithDockerRegistryV2InsecureHTTPCredentials())
		require.NoError(t, a2.Login(ctx, pagedSrv.URL, RegistryCredentials{}))
		defer func() { _ = a2.Destroy() }()

		_, err := a2.ListImages(ctx, "team")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "404")
	})
}
