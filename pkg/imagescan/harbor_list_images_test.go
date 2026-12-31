package imagescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/distribution/reference"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeHarborArtifact struct {
	Type string
	Tags []string
}

func (f fakeHarborArtifact) MarshalJSON() ([]byte, error) {
	tags := make([]map[string]string, 0, len(f.Tags))
	for _, tag := range f.Tags {
		tags = append(tags, map[string]string{"name": tag})
	}
	return json.Marshal(map[string]any{"type": f.Type, "tags": tags})
}

// fakeHarbor serves paged Harbor v2 repository and artifact listings.
// repoPages and artifactPages are keyed by page number; artifactPages is
// additionally keyed by the escaped repository path segment.
type fakeHarbor struct {
	repoPages     map[string][]string
	artifactPages map[string]map[string][]fakeHarborArtifact
	failPath      string
	rawBody       map[string]string
	onRequest     func(r *http.Request)

	mu       sync.Mutex
	requests []string
}

func (f *fakeHarbor) handler(project string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		f.mu.Lock()
		f.requests = append(f.requests, path+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		if f.onRequest != nil {
			f.onRequest(r)
		}
		if path == "/api/v2.0/systeminfo" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if f.failPath != "" && path+"?"+r.URL.RawQuery == f.failPath {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if body, ok := f.rawBody[path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		page := r.URL.Query().Get("page")
		reposPath := "/api/v2.0/projects/" + project + "/repositories"
		if path == reposPath {
			names := f.repoPages[page]
			repos := make([]map[string]string, 0, len(names))
			for _, name := range names {
				repos = append(repos, map[string]string{"name": name})
			}
			_ = json.NewEncoder(w).Encode(repos)
			return
		}
		if repo, ok := strings.CutPrefix(path, reposPath+"/"); ok {
			if repo, ok = strings.CutSuffix(repo, "/artifacts"); ok {
				artifacts := f.artifactPages[repo][page]
				if artifacts == nil {
					artifacts = []fakeHarborArtifact{}
				}
				_ = json.NewEncoder(w).Encode(artifacts)
				return
			}
		}
		http.NotFound(w, r)
	})
}

func (f *fakeHarbor) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func loginFakeHarbor(t *testing.T, f *fakeHarbor, project string) (*HarborAdaptor, string) {
	t.Helper()
	server := httptest.NewServer(f.handler(project))
	t.Cleanup(server.Close)
	adaptor := NewHarborAdaptor()
	require.NoError(t, adaptor.Login(context.Background(), server.URL, RegistryCredentials{}))
	return adaptor, strings.TrimPrefix(server.URL, "http://")
}

func fillerArtifacts(n int) []fakeHarborArtifact {
	artifacts := make([]fakeHarborArtifact, n)
	for i := range artifacts {
		artifacts[i] = fakeHarborArtifact{Type: "IMAGE"}
	}
	return artifacts
}

func TestHarborListImages_PaginatesAndFilters(t *testing.T) {
	// Repository page 1 is full (100 entries) so page 2 must be requested.
	repoPage1 := []string{"proj/app", "proj/team/app", "other/not-in-project"}
	for i := len(repoPage1); i < harborListPageSize; i++ {
		repoPage1 = append(repoPage1, fmt.Sprintf("other/filler-%d", i))
	}

	// Artifact page 1 is full: a multi-tag image, an untagged image, a chart,
	// a signature and untagged fillers.
	appPage1 := []fakeHarborArtifact{
		{Type: "IMAGE", Tags: []string{"v1", "latest"}},
		{Type: "IMAGE"},
		{Type: "CHART", Tags: []string{"chart-1.0"}},
		{Type: "SIGNATURE", Tags: []string{"sha256-abc.sig"}},
	}
	appPage1 = append(appPage1, fillerArtifacts(harborListPageSize-len(appPage1))...)

	f := &fakeHarbor{
		repoPages: map[string][]string{
			"1": repoPage1,
			"2": {"proj/tools"},
		},
		artifactPages: map[string]map[string][]fakeHarborArtifact{
			"app": {
				"1": appPage1,
				"2": {{Type: "IMAGE", Tags: []string{"v1", "v2"}}},
			},
			"team%252Fapp": {
				"1": {{Type: "IMAGE", Tags: []string{"1.0"}}},
			},
			"tools": {
				"1": {{Type: "CNAB", Tags: []string{"bundle"}}, {Type: "IMAGE", Tags: []string{"stable"}}},
			},
		},
	}
	adaptor, host := loginFakeHarbor(t, f, "proj")

	images, err := adaptor.ListImages(context.Background(), " proj ")
	require.NoError(t, err)
	assert.Equal(t, []string{
		host + "/proj/app:latest",
		host + "/proj/app:v1",
		host + "/proj/app:v2",
		host + "/proj/team/app:1.0",
		host + "/proj/tools:stable",
	}, images)

	assert.Equal(t, []string{
		"/api/v2.0/systeminfo?",
		"/api/v2.0/projects/proj/repositories?page=1&page_size=100",
		"/api/v2.0/projects/proj/repositories?page=2&page_size=100",
		"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=1&page_size=100",
		"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=2&page_size=100",
		"/api/v2.0/projects/proj/repositories/team%252Fapp/artifacts?with_tag=true&page=1&page_size=100",
		"/api/v2.0/projects/proj/repositories/tools/artifacts?with_tag=true&page=1&page_size=100",
	}, f.requested())
}

func TestHarborListImages_EmptyProjectReturnsNoImages(t *testing.T) {
	adaptor, _ := loginFakeHarbor(t, &fakeHarbor{}, "proj")

	images, err := adaptor.ListImages(context.Background(), "proj")
	require.NoError(t, err)
	assert.Empty(t, images)
}

func TestHarborListImages_APIErrorReturnsNil(t *testing.T) {
	tests := []struct {
		name     string
		failPath string
	}{
		{name: "repository page", failPath: "/api/v2.0/projects/proj/repositories?page=2&page_size=100"},
		{name: "artifact page", failPath: "/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=2&page_size=100"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repoPage1 := []string{"proj/app"}
			for i := 1; i < harborListPageSize; i++ {
				repoPage1 = append(repoPage1, fmt.Sprintf("proj/filler-%d", i))
			}
			appPage1 := append([]fakeHarborArtifact{{Type: "IMAGE", Tags: []string{"v1"}}}, fillerArtifacts(harborListPageSize-1)...)
			f := &fakeHarbor{
				repoPages:     map[string][]string{"1": repoPage1},
				artifactPages: map[string]map[string][]fakeHarborArtifact{"app": {"1": appPage1}},
				failPath:      tt.failPath,
			}
			adaptor, _ := loginFakeHarbor(t, f, "proj")

			images, err := adaptor.ListImages(context.Background(), "proj")
			require.ErrorContains(t, err, "harbor api returned status 500")
			assert.Nil(t, images)
		})
	}
}

func TestHarborListImages_MalformedJSON(t *testing.T) {
	tests := []struct {
		name    string
		rawBody map[string]string
		wantErr string
	}{
		{
			name:    "repository list",
			rawBody: map[string]string{"/api/v2.0/projects/proj/repositories": `{"not":"a list"}`},
			wantErr: "failed to decode harbor repository list",
		},
		{
			name:    "artifact list",
			rawBody: map[string]string{"/api/v2.0/projects/proj/repositories/app/artifacts": `[{"type":`},
			wantErr: "failed to decode harbor artifact list",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeHarbor{
				repoPages: map[string][]string{"1": {"proj/app"}},
				rawBody:   tt.rawBody,
			}
			adaptor, _ := loginFakeHarbor(t, f, "proj")

			images, err := adaptor.ListImages(context.Background(), "proj")
			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, images)
		})
	}
}

func TestHarborListImages_ContextCancelled(t *testing.T) {
	t.Run("before first request", func(t *testing.T) {
		f := &fakeHarbor{}
		adaptor, _ := loginFakeHarbor(t, f, "proj")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		images, err := adaptor.ListImages(ctx, "proj")
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, images)
		assert.Equal(t, []string{"/api/v2.0/systeminfo?"}, f.requested())
	})

	t.Run("between requests", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		f := &fakeHarbor{
			repoPages: map[string][]string{"1": {"proj/app", "proj/tools"}},
			artifactPages: map[string]map[string][]fakeHarborArtifact{
				"app":   {"1": {{Type: "IMAGE", Tags: []string{"v1"}}}},
				"tools": {"1": {{Type: "IMAGE", Tags: []string{"v1"}}}},
			},
		}
		f.onRequest = func(r *http.Request) {
			if strings.Contains(r.URL.Path, "/app/artifacts") {
				cancel()
			}
		}
		adaptor, _ := loginFakeHarbor(t, f, "proj")

		images, err := adaptor.ListImages(ctx, "proj")
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, images)
		for _, req := range f.requested() {
			assert.NotContains(t, req, "/tools/artifacts")
		}
	})
}

func TestHarborListImages_PageLimit(t *testing.T) {
	full := make([]map[string]string, harborListPageSize)
	for i := range full {
		full[i] = map[string]string{"name": fmt.Sprintf("other/repo-%d", i)}
	}
	body, err := json.Marshal(full)
	require.NoError(t, err)
	f := &fakeHarbor{rawBody: map[string]string{"/api/v2.0/projects/proj/repositories": string(body)}}
	adaptor, _ := loginFakeHarbor(t, f, "proj")

	images, err := adaptor.ListImages(context.Background(), "proj")
	require.ErrorContains(t, err, fmt.Sprintf("harbor repository list exceeded %d pages", harborListMaxPages))
	assert.Nil(t, images)
}

func TestHarborListImages_InvalidInput(t *testing.T) {
	t.Run("empty project", func(t *testing.T) {
		adaptor, _ := loginFakeHarbor(t, &fakeHarbor{}, "proj")
		images, err := adaptor.ListImages(context.Background(), "  ")
		require.ErrorContains(t, err, "harbor project cannot be empty")
		assert.Nil(t, images)
	})

	t.Run("not logged in", func(t *testing.T) {
		images, err := NewHarborAdaptor().ListImages(context.Background(), "proj")
		require.ErrorContains(t, err, "harbor client not initialized")
		assert.Nil(t, images)
	})

	t.Run("invalid project names send no requests", func(t *testing.T) {
		for _, badProject := range []string{"..", ".", "proj/sub", "proj?x=1", "proj#f", "proj%2e%2e", strings.Repeat("a", 256)} {
			api := &identityHarborAPI{}
			a := &HarborAdaptor{host: "https://harbor.example", client: api}
			images, err := a.ListImages(context.Background(), badProject)
			require.ErrorContains(t, err, "invalid harbor project name", badProject)
			assert.Nil(t, images)
			assert.Empty(t, api.paths, badProject)
		}
	})

	t.Run("invalid server host fails closed", func(t *testing.T) {
		api := &identityHarborAPI{}
		a := &HarborAdaptor{host: "https://harbor.example/sub", client: api}
		images, err := a.ListImages(context.Background(), "proj")
		require.ErrorContains(t, err, "invalid Harbor registry authority")
		assert.Nil(t, images)
		assert.Empty(t, api.paths)
	})

	t.Run("malformed server repository name fails closed", func(t *testing.T) {
		for _, badRepo := range []string{"proj/..", "proj/team/../secret", "proj//app", "proj/app\nevil"} {
			api := &mockHarborAPI{responses: map[string][]byte{
				"/api/v2.0/projects/proj/repositories?page=1&page_size=100": []byte(fmt.Sprintf(`[{"name":%q}]`, badRepo)),
			}}
			a := &HarborAdaptor{host: "https://harbor.example", client: api}
			images, err := a.ListImages(context.Background(), "proj")
			require.ErrorContains(t, err, "invalid harbor repository returned by server", badRepo)
			assert.Nil(t, images)
		}
	})

	t.Run("malformed server tag name fails closed", func(t *testing.T) {
		for _, badTag := range []string{"..", "v1/../../x", "v1\nevil", "v1:extra", strings.Repeat("a", 129)} {
			api := &mockHarborAPI{responses: map[string][]byte{
				"/api/v2.0/projects/proj/repositories?page=1&page_size=100":                             []byte(`[{"name":"proj/app"}]`),
				"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=1&page_size=100": []byte(fmt.Sprintf(`[{"type":"IMAGE","tags":[{"name":%q}]}]`, badTag)),
			}}
			a := &HarborAdaptor{host: "https://harbor.example", client: api}
			images, err := a.ListImages(context.Background(), "proj")
			require.ErrorContains(t, err, "invalid harbor tag returned by server", badTag)
			assert.Nil(t, images)
		}
	})
}

func TestHarborListImages_ReferencesUseHostAndPortWithoutScheme(t *testing.T) {
	api := &mockHarborAPI{responses: map[string][]byte{
		"/api/v2.0/projects/proj/repositories?page=1&page_size=100":                             []byte(`[{"name":"proj/app"}]`),
		"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=1&page_size=100": []byte(`[{"type":"IMAGE","tags":[{"name":"v1"}]}]`),
	}}
	a := &HarborAdaptor{host: "https://harbor.example:8443", client: api}

	images, err := a.ListImages(context.Background(), "proj")
	require.NoError(t, err)
	assert.Equal(t, []string{"harbor.example:8443/proj/app:v1"}, images)
	assertReferenceDomains(t, images, "harbor.example:8443")
}

func TestHarborListImages_LowercasesHost(t *testing.T) {
	api := &mockHarborAPI{responses: map[string][]byte{
		"/api/v2.0/projects/proj/repositories?page=1&page_size=100":                             []byte(`[{"name":"proj/app"}]`),
		"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=1&page_size=100": []byte(`[{"type":"IMAGE","tags":[{"name":"v1"}]}]`),
	}}
	a := &HarborAdaptor{host: "https://Harbor.Example:8443", client: api}

	images, err := a.ListImages(context.Background(), "proj")
	require.NoError(t, err)
	assert.Equal(t, []string{"harbor.example:8443/proj/app:v1"}, images)
}

func TestHarborListImagesWithFilters(t *testing.T) {
	api := &mockHarborAPI{responses: map[string][]byte{
		"/api/v2.0/projects/proj/repositories?page=1&page_size=100":                                     []byte(`[{"name":"proj/backend-api"},{"name":"proj/frontend-web"}]`),
		"/api/v2.0/projects/proj/repositories/backend-api/artifacts?with_tag=true&page=1&page_size=100": []byte(`[{"type":"IMAGE","tags":[{"name":"v1.0"},{"name":"v2.0"},{"name":"latest"}]}]`),
	}}
	a := &HarborAdaptor{host: "https://harbor.example", client: api}

	images, err := a.ListImagesWithFilters(context.Background(), "proj", RegistryFilters{Package: "backend-*", Tag: "v2.*"})
	require.NoError(t, err)
	assert.Equal(t, []string{"harbor.example/proj/backend-api:v2.0"}, images)

	_, err = a.ListImagesWithFilters(context.Background(), "proj", RegistryFilters{Tag: "["})
	require.ErrorContains(t, err, `invalid tag filter "["`)
}

func TestHarborListImages_LowercasesProject(t *testing.T) {
	api := &mockHarborAPI{responses: map[string][]byte{
		"/api/v2.0/projects/proj/repositories?page=1&page_size=100":                             []byte(`[{"name":"proj/app"}]`),
		"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=1&page_size=100": []byte(`[{"type":"IMAGE","tags":[{"name":"v1"}]}]`),
	}}
	a := &HarborAdaptor{host: "https://harbor.example:8443", client: api}

	images, err := a.ListImages(context.Background(), " Proj ")
	require.NoError(t, err)
	assert.Equal(t, []string{"harbor.example:8443/proj/app:v1"}, images)
}

func TestHarborListImages_SingleLabelHostWithPortKeepsRegistryDomain(t *testing.T) {
	api := &mockHarborAPI{responses: map[string][]byte{
		"/api/v2.0/projects/proj/repositories?page=1&page_size=100":                             []byte(`[{"name":"proj/app"}]`),
		"/api/v2.0/projects/proj/repositories/app/artifacts?with_tag=true&page=1&page_size=100": []byte(`[{"type":"IMAGE","tags":[{"name":"v1"}]}]`),
	}}
	a := &HarborAdaptor{host: "https://harbor:443", client: api}

	images, err := a.ListImages(context.Background(), "proj")
	require.NoError(t, err)
	assert.Equal(t, []string{"harbor:443/proj/app:v1"}, images)
	assertReferenceDomains(t, images, "harbor:443")
}

func TestHarborLogin_SingleLabelHostAuthorityMustIncludePort(t *testing.T) {
	creds := RegistryCredentials{Authority: "harbor:443", Username: "robot$user", Password: "secret-password"}
	require.NoError(t, validateRegistryLoginSecurity("https", "harbor:443", creds, false, "WithHarborInsecureHTTPCredentials"))

	creds.Authority = "harbor"
	err := NewHarborAdaptor().Login(context.Background(), "https://harbor:443", creds)
	require.ErrorContains(t, err, `credentials authority does not match registry host "harbor:443"`)
}

func assertReferenceDomains(t *testing.T, images []string, want string) {
	t.Helper()
	for _, image := range images {
		ref, err := reference.ParseNormalizedNamed(image)
		require.NoError(t, err)
		assert.Equal(t, want, reference.Domain(ref), image)
	}
}

// Login must store a normalized registry so that a scheme, port, or stray
// whitespace in the user's input does not leak into image references or break
// the registry identity check on later calls.
func TestHarborLoginNormalizesRegistryHost(t *testing.T) {
	f := &fakeHarbor{
		repoPages:     map[string][]string{"1": {"proj/app"}},
		artifactPages: map[string]map[string][]fakeHarborArtifact{"app": {"1": {{Type: "IMAGE", Tags: []string{"v1"}}}}},
		rawBody: map[string]string{
			"/api/v2.0/projects/proj/repositories/app/artifacts/v1": `{"scan_overview":{"application/vnd.security.vulnerability.report; version=1.1":{"scan_status":"Success","end_time":"2024-01-01T10:00:00Z"}}}`,
		},
	}
	server := httptest.NewServer(f.handler("proj"))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")

	adaptor := NewHarborAdaptor()
	require.NoError(t, adaptor.Login(context.Background(), " "+server.URL+"/ ", RegistryCredentials{}))

	images, err := adaptor.ListImages(context.Background(), "proj")
	require.NoError(t, err)
	assert.Equal(t, []string{host + "/proj/app:v1"}, images)

	statuses, err := adaptor.GetImagesScanStatus(context.Background(), []ContainerImageIdentifier{
		{Registry: host, Repository: "proj/app", Tag: "v1"},
	})
	require.NoError(t, err)
	require.Len(t, statuses, 1)
	assert.True(t, statuses[0].IsScanAvailable)
}
