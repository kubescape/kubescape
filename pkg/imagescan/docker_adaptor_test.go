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

func TestDockerAdaptor_LoginAndInsecureHTTP(t *testing.T) {
	adaptor := NewDockerAdaptor(WithDockerAPIBaseURL("http://127.0.0.1:8080"))
	err := adaptor.Login(context.Background(), "docker.io", RegistryCredentials{Token: "dckr_pat_" + t.Name()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plain http")

	err = adaptor.Login(context.Background(), "docker.io", RegistryCredentials{Password: "dckr_pw_" + t.Name()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plain http")

	// Authority mismatch fails.
	err = adaptor.Login(context.Background(), "docker.io", RegistryCredentials{
		Authority: "quay.io",
		Token:     "dckr_pat_" + t.Name(),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match registry host")

	// Userinfo in API base URL is rejected.
	badBase := NewDockerAdaptor(WithDockerAPIBaseURL("https://user:pass@hub.docker.com"))
	err = badBase.Login(context.Background(), "docker.io", RegistryCredentials{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must not contain userinfo")

	// Anonymous HTTPS login succeeds.
	httpsAdaptor := NewDockerAdaptor()
	require.NoError(t, httpsAdaptor.Login(context.Background(), "", RegistryCredentials{}))
	require.NoError(t, httpsAdaptor.Destroy())
}

func TestDockerAdaptor_JWTLoginAndListImages(t *testing.T) {
	var authHeader string
	jwtVal := "jwt-" + t.Name()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/users/login":
			require.Equal(t, http.MethodPost, r.Method)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": jwtVal})
		case "/v2/namespaces/myorg/repositories":
			authHeader = r.Header.Get("Authorization")
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
				Results: []DockerRepository{
					{Name: "app-b", Namespace: "myorg"},
					{Name: "app-a", Namespace: "myorg"},
				},
			})
		case "/v2/namespaces/myorg/repositories/app-a/tags":
			_ = json.NewEncoder(w).Encode(dockerTagListResponse{
				Results: []DockerTag{
					{Name: "v1.0"},
					{Name: "latest"},
					{Name: "v1.0"},
					{Name: ""},
				},
			})
		case "/v2/namespaces/myorg/repositories/app-b/tags":
			_ = json.NewEncoder(w).Encode(dockerTagListResponse{
				Results: []DockerTag{{Name: "v2.0"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adaptor := NewDockerAdaptor(
		WithDockerAPIBaseURL(srv.URL),
		WithDockerInsecureHTTPCredentials(),
	)
	testInput := t.Name()
	require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{
		Authority: "docker.io",
		Username:  "alice",
		Password:  testInput,
	}))

	images, err := adaptor.ListImages(context.Background(), " MyOrg ")
	require.NoError(t, err)
	assert.Equal(t, "Bearer "+jwtVal, authHeader)
	assert.Equal(t, []string{
		"docker.io/myorg/app-a:latest",
		"docker.io/myorg/app-a:v1.0",
		"docker.io/myorg/app-b:v2.0",
	}, images)
}

func TestDockerAdaptor_EmptyNamespaceAndPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/namespaces/empty-ns/repositories":
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{})
		case "/v2/namespaces/big-ns/repositories":
			page := r.URL.Query().Get("page")
			if page == "1" {
				batch := make([]DockerRepository, dockerPageSize)
				for i := range batch {
					batch[i] = DockerRepository{Name: fmt.Sprintf("repo-%03d", i)}
				}
				_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
					Next:    "https://hub.docker.com/v2/namespaces/big-ns/repositories?page=2",
					Results: batch,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
				Results: []DockerRepository{{Name: "repo-last"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adaptor := NewDockerAdaptor(WithDockerAPIBaseURL(srv.URL))
	require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{}))

	emptyImgs, err := adaptor.ListImages(context.Background(), "empty-ns")
	require.NoError(t, err)
	assert.Empty(t, emptyImgs)

	repos, err := adaptor.ListRepositories(context.Background(), "big-ns")
	require.NoError(t, err)
	require.Len(t, repos, dockerPageSize+1)
	assert.Equal(t, "repo-last", repos[dockerPageSize].Name)
}

func TestDockerAdaptor_RetriesTransientAndBlocksCrossOriginRedirect(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if r.URL.Path == "/v2/namespaces/retry-ns/repositories" {
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{})
			return
		}
		if r.URL.Path == "/v2/namespaces/redirect-ns/repositories" {
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	adaptor := NewDockerAdaptor(
		WithDockerAPIBaseURL(srv.URL),
		WithDockerInsecureHTTPCredentials(),
		WithDockerMaxRetries(2),
		WithDockerRetryBackoff(10*time.Millisecond),
	)
	require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{Token: "dckr_pat_" + t.Name()}))

	repos, err := adaptor.ListRepositories(context.Background(), "retry-ns")
	require.NoError(t, err)
	assert.Empty(t, repos)
	assert.Equal(t, int32(3), attempts.Load())

	_, err = adaptor.ListRepositories(context.Background(), "redirect-ns")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing registry redirect")
}

func TestDockerAdaptor_HTTPErrorsHideCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/namespaces/unauth/repositories":
			w.WriteHeader(http.StatusUnauthorized)
		case "/v2/namespaces/missing/repositories":
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	token := "dckr_secret_" + t.Name()
	adaptor := NewDockerAdaptor(
		WithDockerAPIBaseURL(srv.URL),
		WithDockerInsecureHTTPCredentials(),
		WithDockerMaxRetries(0),
	)
	require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{Token: token}))

	for _, tc := range []struct {
		ns   string
		want string
	}{
		{ns: "unauth", want: "status 401"},
		{ns: "missing", want: "status 404"},
	} {
		_, err := adaptor.ListRepositories(context.Background(), tc.ns)
		require.Error(t, err)
		assert.Contains(t, err.Error(), tc.want)
		assert.NotContains(t, err.Error(), token)
	}
}

func TestDockerAdaptor_FailedReLoginClearsPreviousSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
			Results: []DockerRepository{{Name: "private-repo"}},
		})
	}))
	defer srv.Close()

	adaptor := NewDockerAdaptor(
		WithDockerAPIBaseURL(srv.URL),
		WithDockerInsecureHTTPCredentials(),
	)
	require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{
		Token: "acct-a-" + t.Name(),
	}))

	// A failed re-login must invalidate account A's session.
	err := adaptor.Login(context.Background(), "quay.io", RegistryCredentials{
		Authority: "quay.io",
		Token:     "acct-b-" + t.Name(),
	})
	require.Error(t, err)

	_, err = adaptor.ListRepositories(context.Background(), "acct-a")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not initialized")
}

func TestDockerAdaptor_DestroyDuringInFlightLoginDoesNotReactivate(t *testing.T) {
	loginStarted := make(chan struct{})
	releaseLogin := make(chan struct{})
	jwtVal := "jwt-" + t.Name()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/users/login" {
			close(loginStarted)
			<-releaseLogin
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"token": jwtVal})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	adaptor := NewDockerAdaptor(
		WithDockerAPIBaseURL(srv.URL),
		WithDockerInsecureHTTPCredentials(),
	)

	loginErrCh := make(chan error, 1)
	go func() {
		loginErrCh <- adaptor.Login(context.Background(), "docker.io", RegistryCredentials{
			Username: "alice",
			Password: t.Name(),
		})
	}()

	<-loginStarted
	require.NoError(t, adaptor.Destroy())
	close(releaseLogin)

	err := <-loginErrCh
	require.Error(t, err)
	assert.Contains(t, err.Error(), "superseded")

	_, err = adaptor.ListRepositories(context.Background(), "alice")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not initialized")
}

func TestDockerAdaptor_ShortNonFinalPageWithNextContinues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		page := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/v2/namespaces/short-ns/repositories":
			if page == "1" {
				_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
					Next:    "https://hub.docker.com/v2/namespaces/short-ns/repositories?page=2",
					Results: []DockerRepository{{Name: "repo-1"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
				Results: []DockerRepository{{Name: "repo-2"}},
			})
		case "/v2/namespaces/short-ns/repositories/repo-1/tags":
			if page == "1" {
				_ = json.NewEncoder(w).Encode(dockerTagListResponse{
					Next:    "https://hub.docker.com/v2/namespaces/short-ns/repositories/repo-1/tags?page=2",
					Results: []DockerTag{{Name: "v1"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(dockerTagListResponse{
				Results: []DockerTag{{Name: "v2"}},
			})
		case "/v2/namespaces/short-ns/repositories/repo-2/tags":
			_ = json.NewEncoder(w).Encode(dockerTagListResponse{
				Results: []DockerTag{{Name: "latest"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adaptor := NewDockerAdaptor(WithDockerAPIBaseURL(srv.URL))
	require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{}))

	images, err := adaptor.ListImages(context.Background(), "short-ns")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"docker.io/short-ns/repo-1:v1",
		"docker.io/short-ns/repo-1:v2",
		"docker.io/short-ns/repo-2:latest",
	}, images)
}

func TestDockerAdaptor_HugeRetryAfterIsCappedNotIgnored(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		// 1e10 seconds overflows time.Duration when multiplied by time.Second.
		w.Header().Set("Retry-After", "10000000000")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	transport := srv.Client().Transport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()

	synctest.Test(t, func(t *testing.T) {
		adaptor := NewDockerAdaptor(
			WithDockerHTTPClient(&http.Client{Transport: transport}),
			WithDockerAPIBaseURL(srv.URL),
			WithDockerInsecureHTTPCredentials(),
			WithDockerMaxRetries(2),
			WithDockerRetryBackoff(time.Millisecond),
		)
		require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{Token: "dckr_pat_" + t.Name()}))

		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, err := adaptor.ListRepositories(ctx, "ns")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, int32(1), attempts.Load(), "the server asked the client to back off, so no retry should have been sent yet")
	})
}

func TestDockerAdaptor_RetryAfterDoesNotDoubleSleep(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
			Results: []DockerRepository{{Name: "nginx"}},
		})
	}))
	defer srv.Close()

	transport := srv.Client().Transport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()

	synctest.Test(t, func(t *testing.T) {
		adaptor := NewDockerAdaptor(
			WithDockerHTTPClient(&http.Client{Transport: transport}),
			WithDockerAPIBaseURL(srv.URL),
			WithDockerInsecureHTTPCredentials(),
			WithDockerMaxRetries(1),
			WithDockerRetryBackoff(3*time.Second),
		)
		require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{Token: "dckr_pat_" + t.Name()}))

		start := time.Now()
		repos, err := adaptor.ListRepositories(context.Background(), "ns")
		elapsed := time.Since(start)

		require.NoError(t, err)
		require.Len(t, repos, 1)
		assert.Equal(t, int32(2), attempts.Load())
		assert.GreaterOrEqual(t, elapsed, 900*time.Millisecond)
		assert.Less(t, elapsed, 2500*time.Millisecond, "Retry-After sleep must not be followed by exponential RetryBackoff sleep")
	})
}

func TestDockerAdaptor_PaginationGuards(t *testing.T) {
	t.Run("rejects repeated next page in repository listing", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
				Results: []DockerRepository{{Name: "repo-1"}},
				Next:    "https://hub.docker.com/v2/namespaces/ns/repositories?page=2",
			})
		}))
		defer srv.Close()

		adaptor := NewDockerAdaptor(WithDockerAPIBaseURL(srv.URL))
		require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{}))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := adaptor.ListRepositories(ctx, "ns")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "repeated next page")
		assert.Equal(t, int32(2), requests.Load())
	})

	t.Run("rejects repeated next page in tag listing", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dockerTagListResponse{
				Results: []DockerTag{{Name: "latest"}},
				Next:    "https://hub.docker.com/v2/namespaces/ns/repositories/repo/tags?page=2",
			})
		}))
		defer srv.Close()

		adaptor := NewDockerAdaptor(WithDockerAPIBaseURL(srv.URL))
		require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{}))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := adaptor.ListTags(ctx, "ns", "repo")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "repeated next page")
		assert.Equal(t, int32(2), requests.Load())
	})

	t.Run("caps runaway distinct next pages", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			page := r.URL.Query().Get("page")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(dockerRepoListResponse{
				Results: []DockerRepository{{Name: "repo-" + page}},
				Next:    "https://hub.docker.com/v2/namespaces/ns/repositories?next=" + page,
			})
		}))
		defer srv.Close()

		adaptor := NewDockerAdaptor(WithDockerAPIBaseURL(srv.URL))
		require.NoError(t, adaptor.Login(context.Background(), "docker.io", RegistryCredentials{}))

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := adaptor.ListRepositories(ctx, "ns")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeded")
	})
}
