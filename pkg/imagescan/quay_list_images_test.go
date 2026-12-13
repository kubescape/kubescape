package imagescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const quayListTestTimeout = 5 * time.Second

func newQuayListTestAdaptor(
	t *testing.T,
	handler http.HandlerFunc,
) (*QuayAdaptor, string) {
	t.Helper()

	server := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")

			if r.URL.Path == "/api/v1/discovery" {
				_, _ = w.Write([]byte(`{"routes":[]}`))
				return
			}

			handler(w, r)
		},
	))
	t.Cleanup(server.Close)

	adaptor := NewQuayAdaptor(
		WithHTTPClient(server.Client()),
		WithMaxRetries(0),
		WithTimeout(quayListTestTimeout),
	)

	require.NoError(t, adaptor.Login(
		context.Background(),
		server.URL,
		RegistryCredentials{},
	))

	return adaptor, adaptor.registryHost
}

func TestQuayAdaptor_ListImages_Pagination(t *testing.T) {
	adaptor, host := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)

			query := r.URL.Query()

			switch r.URL.Path {
			case "/api/v1/repository":
				assert.Equal(t, "testorg", query.Get("namespace"))
				assert.Equal(t, "true", query.Get("public"))

				switch query.Get("next_page") {
				case "":
					_, _ = w.Write([]byte(`{
						"repositories":[{"name":"zeta"}],
						"next_page":"next-token"
					}`))
				case "next-token":
					_, _ = w.Write([]byte(`{
						"repositories":[{"name":"alpha"}],
						"next_page":""
					}`))
				default:
					http.Error(w, "unexpected repository page", 400)
				}

			case "/api/v1/repository/testorg/zeta/tag/":
				assert.Equal(t, "true", query.Get("onlyActiveTags"))
				assert.Equal(t, "100", query.Get("limit"))

				switch query.Get("page") {
				case "1":
					_, _ = w.Write([]byte(`{
						"tags":[{"name":"v2"},{"name":"latest"}],
						"has_additional":true
					}`))
				case "2":
					_, _ = w.Write([]byte(`{
						"tags":[{"name":"latest"},{"name":"v1"}],
						"has_additional":false
					}`))
				default:
					http.Error(w, "unexpected tag page", 400)
				}

			case "/api/v1/repository/testorg/alpha/tag/":
				assert.Equal(t, "1", query.Get("page"))

				_, _ = w.Write([]byte(`{
					"tags":[{"name":"stable"}],
					"has_additional":false
				}`))

			default:
				http.NotFound(w, r)
			}
		},
	)

	images, err := adaptor.ListImages(
		context.Background(), "testorg",
	)

	require.NoError(t, err)

	assert.Equal(t, []string{
		host + "/testorg/alpha:stable",
		host + "/testorg/zeta:latest",
		host + "/testorg/zeta:v1",
		host + "/testorg/zeta:v2",
	}, images)
}

func TestQuayAdaptor_ListImages_RepositoryFailure(t *testing.T) {
	adaptor, _ := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/repository" {
				http.NotFound(w, r)
				return
			}

			if r.URL.Query().Get("next_page") == "" {
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}],
					"next_page":"next-token"
				}`))
				return
			}

			assert.Equal(t, "next-token",
				r.URL.Query().Get("next_page"))

			http.Error(w, "repository API failure",
				http.StatusInternalServerError)
		},
	)

	images, err := adaptor.ListImages(
		context.Background(), "testorg",
	)

	require.Error(t, err)
	assert.Nil(t, images)
}

func TestQuayAdaptor_ListImages_TagFailure(t *testing.T) {
	adaptor, _ := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/":
				switch r.URL.Query().Get("page") {
				case "1":
					_, _ = w.Write([]byte(`{
						"tags":[{"name":"latest"}],
						"has_additional":true
					}`))
				case "2":
					http.Error(w, "tag API failure",
						http.StatusInternalServerError)
				default:
					http.Error(w, "unexpected page", 400)
				}

			default:
				http.NotFound(w, r)
			}
		},
	)

	images, err := adaptor.ListImages(
		context.Background(), "testorg",
	)

	require.Error(t, err)
	assert.Nil(t, images)
}

func TestQuayAdaptor_ListImages_Cancellation(t *testing.T) {
	// Keep both waits well below quayListTestTimeout so a request that ignores
	// caller cancellation fails promptly rather than falling through to the
	// client timeout.
	const (
		cancelWait = time.Second
		callWait   = 2 * time.Second
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	handlerCanceled := make(chan bool, 1)
	adaptor, _ := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/":
				cancel()
				select {
				case <-r.Context().Done():
					handlerCanceled <- true
				case <-time.After(cancelWait):
					handlerCanceled <- false
					_, _ = w.Write([]byte(`{"tags":[{"name":"latest"}],"has_additional":false}`))
				}

			default:
				http.NotFound(w, r)
			}
		},
	)

	type listResult struct {
		images []string
		err    error
	}
	done := make(chan listResult, 1)
	go func() {
		images, err := adaptor.ListImages(ctx, "testorg")
		done <- listResult{images: images, err: err}
	}()

	var res listResult
	select {
	case res = <-done:
	case <-time.After(callWait):
		t.Fatalf("ListImages did not return within %v after caller cancellation (request timeout %v)", callWait, quayListTestTimeout)
	}

	select {
	case canceled := <-handlerCanceled:
		require.True(t, canceled, "server request context was not canceled within %v after caller cancellation", cancelWait)
	case <-time.After(cancelWait):
		t.Fatalf("tag handler did not report cancellation status within %v", cancelWait)
	}

	require.Error(t, res.err)
	assert.ErrorIs(t, res.err, context.Canceled)
	assert.Nil(t, res.images)
}
