package imagescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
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
func TestQuayAdaptor_ListImagesWithFilters(t *testing.T) {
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
				"/testorg/backend-api:latest",
				"/testorg/backend-api:v1.0",
				"/testorg/backend-api:v2.0",
				"/testorg/frontend-web:latest",
				"/testorg/frontend-web:v2.1",
			},
			wantBackend:  2,
			wantFrontend: 1,
		},
		{
			name:    "package filter only",
			filters: RegistryFilters{Package: "backend-*"},
			wantImages: []string{
				"/testorg/backend-api:latest",
				"/testorg/backend-api:v1.0",
				"/testorg/backend-api:v2.0",
			},
			wantBackend: 2,
		},
		{
			name:    "tag filter only",
			filters: RegistryFilters{Tag: "v2.*"},
			wantImages: []string{
				"/testorg/backend-api:v2.0",
				"/testorg/frontend-web:v2.1",
			},
			wantBackend:  2,
			wantFrontend: 1,
		},
		{
			name: "combined filters",
			filters: RegistryFilters{
				Package: "backend-*",
				Tag:     "v2.*",
			},
			wantImages: []string{
				"/testorg/backend-api:v2.0",
			},
			wantBackend: 2,
		},
		{
			name:    "no matching packages",
			filters: RegistryFilters{Package: "missing-*"},
		},
		{
			name:         "no matching tags",
			filters:      RegistryFilters{Tag: "v9.*"},
			wantBackend:  2,
			wantFrontend: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var repositoryRequests atomic.Int32
			var backendRequests atomic.Int32
			var frontendRequests atomic.Int32

			adaptor, host := newQuayListTestAdaptor(t,
				func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/api/v1/repository":
						repositoryRequests.Add(1)

						switch r.URL.Query().Get("next_page") {
						case "":
							_, _ = w.Write([]byte(`{
								"repositories":[{"name":"frontend-web"}],
								"next_page":"next-token"
							}`))
						case "next-token":
							_, _ = w.Write([]byte(`{
								"repositories":[{"name":"backend-api"}],
								"next_page":""
							}`))
						default:
							http.Error(w, "unexpected repository page", 400)
						}

					case "/api/v1/repository/testorg/backend-api/tag/":
						backendRequests.Add(1)

						switch r.URL.Query().Get("page") {
						case "1":
							_, _ = w.Write([]byte(`{
								"tags":[
									{"name":"latest"},
									{"name":"v1.0"},
									{"name":""}
								],
								"has_additional":true
							}`))
						case "2":
							_, _ = w.Write([]byte(`{
								"tags":[
									{"name":"v2.0"},
									{"name":"v2.0"},
									{"name":"latest"}
								],
								"has_additional":false
							}`))
						default:
							http.Error(w, "unexpected tag page", 400)
						}

					case "/api/v1/repository/testorg/frontend-web/tag/":
						frontendRequests.Add(1)

						assert.Equal(t, "1", r.URL.Query().Get("page"))

						_, _ = w.Write([]byte(`{
							"tags":[
								{"name":"v2.1"},
								{"name":"latest"}
							],
							"has_additional":false
						}`))

					default:
						http.NotFound(w, r)
					}
				},
			)
			defer func() { _ = adaptor.Destroy() }()

			images, err := adaptor.ListImagesWithFilters(
				context.Background(),
				"testorg",
				tt.filters,
			)

			require.NoError(t, err)

			var expected []string
			for _, image := range tt.wantImages {
				expected = append(expected, host+image)
			}

			if len(expected) == 0 {
				assert.Empty(t, images)
			} else {
				assert.Equal(t, expected, images)
			}

			assert.Equal(t, int32(2), repositoryRequests.Load())
			assert.Equal(t, tt.wantBackend, backendRequests.Load())
			assert.Equal(t, tt.wantFrontend, frontendRequests.Load())
		})
	}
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

func TestQuayAdaptor_ListImages_RepeatedNextPage(t *testing.T) {
	tests := []struct {
		name      string
		tokens    []string // next_page returned by the 1st, 2nd, ... repository request
		wantError string
		wantCalls int32
	}{
		{
			name:      "same token twice",
			tokens:    []string{"same-token", "same-token"},
			wantError: `quay repository listing repeated next_page token "same-token"`,
			wantCalls: 2,
		},
		{
			name:      "cycle back to an older token",
			tokens:    []string{"token-a", "token-b", "token-a"},
			wantError: `quay repository listing repeated next_page token "token-a"`,
			wantCalls: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			adaptor, _ := newQuayListTestAdaptor(t,
				func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/api/v1/repository" {
						http.NotFound(w, r)
						return
					}

					// Every page adds a new repository so only the token cycle can stop the listing.
					n := int(calls.Add(1))
					token := tt.tokens[(n-1)%len(tt.tokens)]
					_, _ = fmt.Fprintf(w, `{"repositories":[{"name":"repo-%d"}],"next_page":%q}`, n, token)
				},
			)

			images, err := adaptor.ListImages(
				context.Background(), "testorg",
			)

			require.Error(t, err)
			assert.Equal(t, tt.wantError, err.Error())
			assert.Nil(t, images)
			assert.Equal(t, tt.wantCalls, calls.Load())
		})
	}
}

func TestQuayAdaptor_ListImages_EndlessTagPages(t *testing.T) {
	var tagCalls atomic.Int32
	adaptor, _ := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/":
				tagCalls.Add(1)
				_, _ = w.Write([]byte(`{
					"tags":[{"name":"latest"},{"name":"v1"}],
					"has_additional":true
				}`))

			default:
				http.NotFound(w, r)
			}
		},
	)

	images, err := adaptor.ListImages(
		context.Background(), "testorg",
	)

	// Page 1 adds both tags; pages 2 to 12 add nothing, and the 11th stalled page fails.
	require.Error(t, err)
	assert.Equal(t, `quay tag listing for "alpha" made no progress for 11 pages (last page 12)`, err.Error())
	assert.Nil(t, images)
	assert.Equal(t, int32(12), tagCalls.Load())
}

func TestQuayAdaptor_ListImages_TagListingToleratesDuplicateMiddlePage(t *testing.T) {
	var tagCalls atomic.Int32
	adaptor, host := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/":
				tagCalls.Add(1)
				switch r.URL.Query().Get("page") {
				case "1", "2":
					// New pushes after page 1 shift page 1's tags onto page 2.
					_, _ = w.Write([]byte(`{"tags":[{"name":"v4"},{"name":"v3"}],"has_additional":true}`))
				case "3":
					_, _ = w.Write([]byte(`{"tags":[{"name":"v2"},{"name":"v1"}],"has_additional":false}`))
				default:
					http.Error(w, "unexpected tag page", 400)
				}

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
		host + "/testorg/alpha:v1",
		host + "/testorg/alpha:v2",
		host + "/testorg/alpha:v3",
		host + "/testorg/alpha:v4",
	}, images)
	assert.Equal(t, int32(3), tagCalls.Load())
}

func TestQuayAdaptor_ListImages_TagListingToleratesStalledPagesUpToTheLimit(t *testing.T) {
	var tagCalls atomic.Int32
	adaptor, host := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/":
				tagCalls.Add(1)
				page, err := strconv.Atoi(r.URL.Query().Get("page"))
				switch {
				case err != nil || page < 1 || page > 23:
					http.Error(w, "unexpected tag page", 400)
				case page == 1:
					_, _ = w.Write([]byte(`{"tags":[{"name":"v1"}],"has_additional":true}`))
				case page == 12:
					// New tag after 10 stalled pages resets the count.
					_, _ = w.Write([]byte(`{"tags":[{"name":"v2"}],"has_additional":true}`))
				case page == 23:
					_, _ = w.Write([]byte(`{"tags":[{"name":"v3"}],"has_additional":false}`))
				default:
					// Pages 2 to 11 and 13 to 22 repeat v1.
					_, _ = w.Write([]byte(`{"tags":[{"name":"v1"}],"has_additional":true}`))
				}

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
		host + "/testorg/alpha:v1",
		host + "/testorg/alpha:v2",
		host + "/testorg/alpha:v3",
	}, images)
	assert.Equal(t, int32(23), tagCalls.Load())
}

func TestQuayAdaptor_ListImages_SameTagsInTwoRepositories(t *testing.T) {
	var tagCalls atomic.Int32
	adaptor, host := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"},{"name":"mirror"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/", "/api/v1/repository/testorg/mirror/tag/":
				tagCalls.Add(1)
				if r.URL.Query().Get("page") == "1" {
					_, _ = w.Write([]byte(`{"tags":[{"name":"v1"}],"has_additional":true}`))
					return
				}
				_, _ = w.Write([]byte(`{"tags":[{"name":"v2"}],"has_additional":false}`))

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
		host + "/testorg/alpha:v1",
		host + "/testorg/alpha:v2",
		host + "/testorg/mirror:v1",
		host + "/testorg/mirror:v2",
	}, images)
	assert.Equal(t, int32(4), tagCalls.Load())
}

func TestQuayAdaptor_ListImages_EndlessRepositoryPages(t *testing.T) {
	var calls atomic.Int32
	adaptor, _ := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/repository" {
				http.NotFound(w, r)
				return
			}

			// A fresh token on every page, but never a new repository.
			n := calls.Add(1)
			_, _ = fmt.Fprintf(w, `{"repositories":[{"name":"alpha"}],"next_page":"token-%d"}`, n)
		},
	)

	images, err := adaptor.ListImages(
		context.Background(), "testorg",
	)

	// Page 1 adds alpha; pages 2 to 12 add nothing, and the 11th stalled page fails.
	require.Error(t, err)
	assert.Equal(t, "quay repository listing made no progress for 11 pages (last page 12)", err.Error())
	assert.Nil(t, images)
	assert.Equal(t, int32(12), calls.Load())
}

// quayListTestPage renders 100 unique names for one page, e.g. prefix-0007-00 ... prefix-0007-99.
func quayListTestPage(field, prefix string, page int) string {
	var b strings.Builder
	b.WriteString(`{"` + field + `":[`)
	for i := 0; i < 100; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"%s-%04d-%02d"}`, prefix, page, i)
	}
	b.WriteString(`]`)
	return b.String()
}

func TestQuayAdaptor_ListImages_TagListingContinuesPastPage1000(t *testing.T) {
	var tagCalls atomic.Int32
	adaptor, host := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				_, _ = w.Write([]byte(`{
					"repositories":[{"name":"alpha"}]
				}`))

			case "/api/v1/repository/testorg/alpha/tag/":
				tagCalls.Add(1)
				page, err := strconv.Atoi(r.URL.Query().Get("page"))
				if err != nil || page < 1 || page > 1001 {
					http.Error(w, "unexpected tag page", 400)
					return
				}
				_, _ = fmt.Fprintf(w, `%s,"has_additional":%t}`, quayListTestPage("tags", "t", page), page < 1001)

			default:
				http.NotFound(w, r)
			}
		},
	)

	images, err := adaptor.ListImages(
		context.Background(), "testorg",
	)

	require.NoError(t, err)
	require.Equal(t, 100100, len(images))
	assert.Equal(t, host+"/testorg/alpha:t-0001-00", images[0])
	assert.Equal(t, host+"/testorg/alpha:t-1001-99", images[len(images)-1])
	assert.Equal(t, int32(1001), tagCalls.Load())
}

func TestQuayAdaptor_ListImages_RepositoryListingContinuesPastPage1000(t *testing.T) {
	var repositoryCalls, tagCalls atomic.Int32
	adaptor, host := newQuayListTestAdaptor(t,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/repository":
				n := int(repositoryCalls.Add(1))
				page := 1
				if token := r.URL.Query().Get("next_page"); token != "" {
					var err error
					if page, err = strconv.Atoi(strings.TrimPrefix(token, "page-")); err != nil {
						http.Error(w, "unexpected repository page", 400)
						return
					}
				}
				assert.Equal(t, n, page)
				next := ""
				if page < 1001 {
					next = fmt.Sprintf("page-%d", page+1)
				}
				_, _ = fmt.Fprintf(w, `%s,"next_page":%q}`, quayListTestPage("repositories", "repo", page), next)

			case "/api/v1/repository/testorg/repo-1001-99/tag/":
				tagCalls.Add(1)
				_, _ = w.Write([]byte(`{"tags":[{"name":"latest"}],"has_additional":false}`))

			default:
				http.NotFound(w, r)
			}
		},
	)

	// The package filter keeps tag requests to the last repository of the last page.
	images, err := adaptor.ListImagesWithFilters(
		context.Background(), "testorg", RegistryFilters{Package: "repo-1001-99"},
	)

	require.NoError(t, err)
	assert.Equal(t, []string{host + "/testorg/repo-1001-99:latest"}, images)
	assert.Equal(t, int32(1001), repositoryCalls.Load())
	assert.Equal(t, int32(1), tagCalls.Load())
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

func TestNextQuayRepositoryPage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		nextPage     string
		seen         map[string]struct{}
		newRepos     int
		stalledPages int
		pagesFetched int
		wantPage     string
		wantStalled  int
		wantMore     bool
		wantError    string
	}{
		{
			name:         "empty token completes the listing",
			seen:         map[string]struct{}{},
			newRepos:     3,
			pagesFetched: 1,
		},
		{
			name:         "empty last page with no new repositories completes the listing",
			seen:         map[string]struct{}{"page-2": {}},
			pagesFetched: 2,
		},
		{
			name:         "new token with new repositories advances",
			nextPage:     "page-2",
			seen:         map[string]struct{}{},
			newRepos:     1,
			pagesFetched: 1,
			wantPage:     "page-2",
			wantMore:     true,
		},
		{
			name:         "opaque token is not normalized",
			nextPage:     " page-2 ",
			seen:         map[string]struct{}{},
			newRepos:     1,
			pagesFetched: 1,
			wantPage:     " page-2 ",
			wantMore:     true,
		},
		{
			name:         "immediately repeated token is rejected",
			nextPage:     "page-2",
			seen:         map[string]struct{}{"page-2": {}},
			newRepos:     1,
			pagesFetched: 2,
			wantError:    `quay repository listing repeated next_page token "page-2"`,
		},
		{
			name:         "cycle to an older token is rejected",
			nextPage:     "page-2",
			seen:         map[string]struct{}{"page-2": {}, "page-3": {}},
			newRepos:     1,
			pagesFetched: 3,
			wantError:    `quay repository listing repeated next_page token "page-2"`,
		},
		{
			name:         "new token without new repositories counts a stalled page",
			nextPage:     "page-3",
			seen:         map[string]struct{}{"page-2": {}},
			pagesFetched: 2,
			wantPage:     "page-3",
			wantStalled:  1,
			wantMore:     true,
		},
		{
			name:         "new repositories reset the stalled count",
			nextPage:     "page-8",
			seen:         map[string]struct{}{},
			newRepos:     1,
			stalledPages: 5,
			pagesFetched: 7,
			wantPage:     "page-8",
			wantMore:     true,
		},
		{
			name:         "stalled page at the limit advances",
			nextPage:     "page-12",
			seen:         map[string]struct{}{},
			stalledPages: 9,
			pagesFetched: 11,
			wantPage:     "page-12",
			wantStalled:  10,
			wantMore:     true,
		},
		{
			name:         "stalled page just above the limit is rejected",
			nextPage:     "page-13",
			seen:         map[string]struct{}{},
			stalledPages: 10,
			pagesFetched: 12,
			wantStalled:  11,
			wantError:    "quay repository listing made no progress for 11 pages (last page 12)",
		},
		{
			name:         "page 1001 is far below the backstop",
			nextPage:     "page-1002",
			seen:         map[string]struct{}{},
			newRepos:     100,
			pagesFetched: 1001,
			wantPage:     "page-1002",
			wantMore:     true,
		},
		{
			name:         "page just below the backstop advances",
			nextPage:     "page-100000",
			seen:         map[string]struct{}{},
			newRepos:     100,
			pagesFetched: 99999,
			wantPage:     "page-100000",
			wantMore:     true,
		},
		{
			name:         "last allowed page can finish",
			seen:         map[string]struct{}{},
			newRepos:     100,
			pagesFetched: 100000,
		},
		{
			name:         "continuation after the last allowed page is rejected",
			nextPage:     "page-100001",
			seen:         map[string]struct{}{},
			newRepos:     100,
			pagesFetched: 100000,
			wantError:    "quay repository listing exceeded the 100000-page safety limit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			seenBefore := len(tt.seen)
			page, stalled, more, err := nextQuayRepositoryPage(tt.nextPage, tt.seen, tt.newRepos, tt.stalledPages, tt.pagesFetched)

			if tt.wantError != "" {
				require.Error(t, err)
				assert.Equal(t, tt.wantError, err.Error())
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantPage, page)
			assert.Equal(t, tt.wantStalled, stalled)
			assert.Equal(t, tt.wantMore, more)
			if tt.wantMore {
				assert.Contains(t, tt.seen, tt.wantPage)
				assert.Len(t, tt.seen, seenBefore+1)
			} else {
				assert.Len(t, tt.seen, seenBefore)
			}
		})
	}
}

func TestNextQuayTagPage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		hasAdditional bool
		newTags       int
		stalledPages  int
		page          int
		wantStalled   int
		wantMore      bool
		wantError     string
	}{
		{
			name:    "no additional page completes the listing",
			newTags: 5,
			page:    1,
		},
		{
			name: "empty last page completes the listing",
			page: 3,
		},
		{
			name:          "new tags with more pages advances",
			hasAdditional: true,
			newTags:       1,
			page:          1,
			wantMore:      true,
		},
		{
			name:          "page with only seen tags counts a stalled page",
			hasAdditional: true,
			page:          2,
			wantStalled:   1,
			wantMore:      true,
		},
		{
			name:          "empty page with more pages counts a stalled page",
			hasAdditional: true,
			page:          1,
			wantStalled:   1,
			wantMore:      true,
		},
		{
			name:          "new tags reset the stalled count",
			hasAdditional: true,
			newTags:       1,
			stalledPages:  5,
			page:          7,
			wantMore:      true,
		},
		{
			name:          "stalled page at the limit advances",
			hasAdditional: true,
			stalledPages:  9,
			page:          11,
			wantStalled:   10,
			wantMore:      true,
		},
		{
			name:          "stalled page just above the limit is rejected",
			hasAdditional: true,
			stalledPages:  10,
			page:          12,
			wantStalled:   11,
			wantError:     `quay tag listing for "alpha" made no progress for 11 pages (last page 12)`,
		},
		{
			name:          "page 1001 is far below the backstop",
			hasAdditional: true,
			newTags:       100,
			page:          1001,
			wantMore:      true,
		},
		{
			name:          "page just below the backstop advances",
			hasAdditional: true,
			newTags:       100,
			page:          99999,
			wantMore:      true,
		},
		{
			name:    "last allowed page can finish",
			newTags: 100,
			page:    100000,
		},
		{
			name:          "continuation after the last allowed page is rejected",
			hasAdditional: true,
			newTags:       100,
			page:          100000,
			wantError:     `quay tag listing for "alpha" exceeded the 100000-page safety limit`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stalled, more, err := nextQuayTagPage("alpha", tt.hasAdditional, tt.newTags, tt.stalledPages, tt.page)

			if tt.wantError != "" {
				require.Error(t, err)
				assert.Equal(t, tt.wantError, err.Error())
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantStalled, stalled)
			assert.Equal(t, tt.wantMore, more)
		})
	}
}
