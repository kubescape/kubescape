package imagescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockGitlabAPI struct {
	responses map[string][]byte
	errors    map[string]error
	callCount map[string]int
}

func (m *mockGitlabAPI) DoGraphQL(ctx context.Context, query string, variables map[string]interface{}) ([]byte, error) {
	if m.callCount == nil {
		m.callCount = make(map[string]int)
	}

	fullPath, ok := variables["fullPath"].(string)
	if !ok {
		return nil, fmt.Errorf("missing fullPath variable")
	}

	key := fullPath
	if strings.Contains(query, "ResolveRegistryProject") {
		// Project discovery is distinct from fetching vulnerability data.
		// Existing fixtures identify which project paths are present, including
		// paths whose subsequent findings request intentionally fails.
		_, hasResponse := m.responses[fullPath]
		_, hasError := m.errors[fullPath]
		if hasResponse || hasError {
			return json.Marshal(map[string]any{"data": map[string]any{"project": map[string]any{"fullPath": fullPath}}})
		}
		return []byte(`{"data":{"project":null}}`), nil
	}
	if after, ok := variables["after"].(string); ok && after != "" {
		key += "_" + after
	}

	m.callCount[key]++

	if err, ok := m.errors[key]; ok {
		return nil, err
	}
	if resp, ok := m.responses[key]; ok {
		return resp, nil
	}
	return nil, fmt.Errorf("mock key not found: %s", key)
}

func TestGitlabAdaptor_DescribeAdaptor(t *testing.T) {
	adaptor := NewGitlabAdaptor()
	assert.Equal(t, "GitLab Container Registry Vulnerability Adaptor", adaptor.DescribeAdaptor())
}

func TestGitlabAdaptor_Login(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/graphql" {
			auth := r.Header.Get("Authorization")
			if auth == "Bearer badtoken" {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte("unauthorized body test snippet"))
				return
			}
			if auth == "Bearer nulluser" {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"data":{"currentUser":null}}`))
				return
			}
			if auth == "Bearer grapherror" {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"errors":[{"message":"Forbidden"}]}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	tests := []struct {
		name        string
		registry    string
		credentials RegistryCredentials
		wantErr     bool
		errMsg      string
	}{
		{
			name:        "valid registry format and auth",
			registry:    server.URL + "/", // Test trailing slash removal
			credentials: RegistryCredentials{Token: "goodtoken"},
			wantErr:     false,
		},
		{
			name:        "auth failure with truncated body",
			registry:    server.URL,
			credentials: RegistryCredentials{Token: "badtoken"},
			wantErr:     true,
			errMsg:      "unauthorized body test snippet",
		},
		{
			name:        "null current user",
			registry:    server.URL,
			credentials: RegistryCredentials{Token: "nulluser"},
			wantErr:     true,
			errMsg:      "invalid token or insufficient scopes",
		},
		{
			name:        "graphql error during login",
			registry:    server.URL,
			credentials: RegistryCredentials{Token: "grapherror"},
			wantErr:     true,
			errMsg:      "graphql error during login: Forbidden",
		},
		{
			name:        "missing token",
			registry:    server.URL,
			credentials: RegistryCredentials{Username: "test", Password: "password"},
			wantErr:     true,
			errMsg:      "requires a personal or project access token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
			err := adaptor.Login(context.Background(), tt.registry, tt.credentials)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGitlabAPIWrapperRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("123456789"))
	}))
	defer server.Close()

	wrapper := &gitlabAPIWrapper{
		baseURL:         server.URL,
		token:           "token",
		httpClient:      server.Client(),
		maxResponseSize: 8,
	}

	body, err := wrapper.DoGraphQL(context.Background(), "query { currentUser { username } }", nil)

	assert.Nil(t, body)
	assert.ErrorContains(t, err, "exceeds the 8-byte limit")
}

func TestGitlabAdaptor_Login_SecurityGuards(t *testing.T) {
	t.Run("refuses credentials over plain http without opt-in and sends no request", func(t *testing.T) {
		var hits int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
		}))
		defer server.Close()

		adaptor := NewGitlabAdaptor()
		err := adaptor.Login(context.Background(), server.URL, RegistryCredentials{Token: "secret-token"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to send credentials over plain http")
		assert.Zero(t, hits)
	})

	t.Run("rejects mismatched credentials authority before network call", func(t *testing.T) {
		var hits int
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
		}))
		defer server.Close()

		adaptor := NewGitlabAdaptor()
		err := adaptor.Login(context.Background(), server.URL, RegistryCredentials{
			Authority: "other-gitlab.example.com",
			Token:     "secret-token",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not match registry host")
		assert.Zero(t, hits)
	})

	t.Run("refuses uppercase HTTP scheme without opt-in", func(t *testing.T) {
		adaptor := NewGitlabAdaptor()
		err := adaptor.Login(context.Background(), "HTTP://127.0.0.1:8080", RegistryCredentials{Token: "secret-token"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refusing to send credentials over plain http")
	})

	t.Run("accepts matching credentials authority with explicit http opt-in", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
		}))
		defer server.Close()

		hostOnly := strings.TrimPrefix(server.URL, "http://")
		adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
		err := adaptor.Login(context.Background(), server.URL, RegistryCredentials{
			Authority: "https://" + strings.ToUpper(hostOnly) + "/",
			Token:     "secret-token",
		})
		require.NoError(t, err)
	})

	t.Run("rejects registry host or authority containing URL userinfo before network call", func(t *testing.T) {
		var hits int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
		}))
		defer server.Close()

		hostOnly := strings.TrimPrefix(server.URL, "http://")
		adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
		for _, badRegistry := range []string{
			"http://user:secret@" + hostOnly,
			"https://user:secret@" + hostOnly,
		} {
			err := adaptor.Login(context.Background(), badRegistry, RegistryCredentials{Token: "secret-token"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "must not contain userinfo")
		}

		err := adaptor.Login(context.Background(), server.URL, RegistryCredentials{
			Authority: "https://user:private-marker@" + hostOnly,
			Token:     "secret-token",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not match registry host")
		assert.Contains(t, err.Error(), hostOnly)
		assert.NotContains(t, err.Error(), "private-marker")
		assert.Zero(t, hits)
	})
}

func TestGitlabAdaptor_GetImagesScanStatus(t *testing.T) {
	mockAPI := &mockGitlabAPI{
		responses: map[string][]byte{
			"my-group/my-project": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"nodes": [
								{ "title": "CVE-2023-1234" }
							]
						}
					}
				}
			}`),
			"my-group/empty-project": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"nodes": []
						}
					}
				}
			}`),
			"my-group/null-project": []byte(`{
				"data": {
					"project": null
				}
			}`),
			"my-group/error-project": []byte(`{
				"errors": [
					{ "message": "Project not found" }
				]
			}`),
			"my-group/malformed-project": []byte(`{ malformed json }`),
		},
		errors: map[string]error{
			"my-group/api-error-project": fmt.Errorf("api error"),
		},
	}

	adaptor := NewGitlabAdaptor()
	adaptor.client = mockAPI

	imageIDs := []ContainerImageIdentifier{
		{Repository: "my-group/my-project/my-image", Hash: "sha256:123"},
		{Repository: "my-group/my-project/my-image2", Hash: "sha256:456"}, // Will test caching since it's the same project
		{Repository: "my-group/empty-project/my-image", Hash: "sha256:456"},
		{Repository: "my-group/null-project/my-image", Hash: "sha256:789"}, // Null project
		{Repository: "my-group/error-project/my-image", Hash: "sha256:789"},
		{Repository: "my-group/api-error-project/my-image", Hash: "sha256:000"},
		{Repository: "invalidformat", Hash: "sha256:111"},
		{Repository: "my-group/malformed-project/my-image", Hash: "sha256:999"},
	}

	statuses, err := adaptor.GetImagesScanStatus(context.Background(), imageIDs)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid gitlab repository format")
	assert.Contains(t, err.Error(), "graphql error: Project not found")
	assert.Contains(t, err.Error(), "project not found or permission denied")
	assert.Contains(t, err.Error(), "api error")
	assert.Contains(t, err.Error(), "failed to parse scan status payload")

	assert.Len(t, statuses, 8)

	assert.True(t, statuses[0].IsScanAvailable)  // Found nodes
	assert.True(t, statuses[1].IsScanAvailable)  // Found nodes (cached!)
	assert.True(t, statuses[2].IsScanAvailable)  // Empty nodes but no GraphQL error means scanned
	assert.False(t, statuses[3].IsScanAvailable) // Null Project
	assert.False(t, statuses[4].IsScanAvailable) // GraphQL Error
	assert.False(t, statuses[5].IsScanAvailable) // API Error
	assert.False(t, statuses[6].IsScanAvailable) // Format Error
	assert.False(t, statuses[7].IsScanAvailable) // Malformed JSON

	for _, s := range statuses {
		assert.Empty(t, s.Status)
		assert.False(t, s.Status.IsTerminal())
	}

	// Verify caching - 'my-group/my-project' should only have 1 call
	assert.Equal(t, 1, mockAPI.callCount["my-group/my-project"])
}

func TestGitlabAdaptor_GetImagesScanStatus_EmptyProjectAndUnmatchedDigestsLeaveStatusUnset(t *testing.T) {
	mockAPI := &mockGitlabAPI{
		responses: map[string][]byte{
			"my-group/empty-project": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"nodes": []
						}
					}
				}
			}`),
			"my-group/scanned-project": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"nodes": [
								{ "title": "CVE-2023-1234" }
							]
						}
					}
				}
			}`),
		},
	}

	adaptor := NewGitlabAdaptor()
	adaptor.client = mockAPI

	t.Run("empty project leaves status unset for multiple unverified digests with cached request", func(t *testing.T) {
		imageIDs := []ContainerImageIdentifier{
			{Repository: "my-group/empty-project/app", Hash: "sha256:unknown"},
			{Repository: "my-group/empty-project/app", Hash: "sha256:unscanned"},
		}

		statuses, err := adaptor.GetImagesScanStatus(context.Background(), imageIDs)
		require.NoError(t, err)
		require.Len(t, statuses, 2)

		for _, status := range statuses {
			assert.True(t, status.IsScanAvailable, "project-level scanning availability is preserved")
			assert.Empty(t, status.Status, "project query does not establish image completion")
			assert.False(t, status.Status.IsTerminal(), "unset status must not be terminal")
		}

		assert.Equal(t, 1, mockAPI.callCount["my-group/empty-project"])
	})

	t.Run("same project with findings leaves status unset for unverified digests with cached request", func(t *testing.T) {
		imageIDs := []ContainerImageIdentifier{
			{Repository: "my-group/scanned-project/app", Hash: "sha256:unknown"},
			{Repository: "my-group/scanned-project/app", Hash: "sha256:unscanned"},
		}

		statuses, err := adaptor.GetImagesScanStatus(context.Background(), imageIDs)
		require.NoError(t, err)
		require.Len(t, statuses, 2)

		for _, status := range statuses {
			assert.True(t, status.IsScanAvailable, "project-level scanning availability is preserved")
			assert.Empty(t, status.Status, "project query does not establish image completion")
			assert.False(t, status.Status.IsTerminal(), "unset status must not be terminal")
		}

		assert.Equal(t, 1, mockAPI.callCount["my-group/scanned-project"])
	})
}

func TestGitlabAdaptor_GetImagesVulnerabilities(t *testing.T) {
	mockAPI := &mockGitlabAPI{
		responses: map[string][]byte{
			"my-group/my-project": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"pageInfo": {
								"hasNextPage": true,
								"endCursor": "cursor123"
							},
							"nodes": [
								{
									"title": "CVE-2023-1234",
									"severity": "High",
									"description": "Test vulnerability",
									"location": {
										"image": "registry.gitlab.com/my-group/my-project/app:latest"
									}
								},
								{
									"title": "CVE-2023-5678",
									"severity": "Low",
									"description": "App Backend vulnerability",
									"location": {
										"image": "registry.gitlab.com/my-group/my-project/app-backend:latest"
									}
								},
								{
									"title": "CVE-2023-0000",
									"severity": "Critical",
									"description": "Digest vulnerability",
									"location": {
										"image": "registry.gitlab.com/my-group/my-project/app@sha256:112233"
									}
								}
							]
						}
					}
				}
			}`),
			"my-group/my-project_cursor123": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"pageInfo": {
								"hasNextPage": false,
								"endCursor": ""
							},
							"nodes": [
								{
									"title": "CVE-2023-9999",
									"severity": "Critical",
									"description": "Page 2 vuln",
									"location": {
										"image": "registry.gitlab.com/my-group/my-project/app:latest"
									}
								}
							]
						}
					}
				}
			}`),
		},
	}

	adaptor := NewGitlabAdaptor()
	adaptor.client = mockAPI

	// Test case 1: Boundary matching. 'app' should NOT match 'app-backend'
	imageIDs := []ContainerImageIdentifier{
		{Repository: "my-group/my-project/app", Tag: "latest"},
		{Repository: "my-group/my-project/app", Tag: "latest"}, // Second one tests cache
	}

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), imageIDs)

	assert.NoError(t, err)
	assert.Len(t, reports, 2)
	assert.Len(t, reports[0].Vulnerabilities, 2) // One from page 1, one from page 2. Excludes app-backend!

	vuln1 := reports[0].Vulnerabilities[0]
	assert.Equal(t, "CVE-2023-1234", vuln1.ID)
	assert.Equal(t, "High", vuln1.Severity)

	vuln2 := reports[0].Vulnerabilities[1]
	assert.Equal(t, "CVE-2023-9999", vuln2.ID)
	assert.Equal(t, "Critical", vuln2.Severity)

	assert.Equal(t, ScanStatusScanned, reports[0].Status)
	assert.Equal(t, ScanStatusScanned, reports[1].Status)

	// Verify caching - 'my-group/my-project' should only have 1 call for base and 1 for paginated
	assert.Equal(t, 1, mockAPI.callCount["my-group/my-project"])
	assert.Equal(t, 1, mockAPI.callCount["my-group/my-project_cursor123"])

	// Test case 2: Digest matching priority
	imageIDsHash := []ContainerImageIdentifier{
		{Repository: "my-group/my-project/app", Hash: "sha256:112233"},
	}

	reportsHash, err := adaptor.GetImagesVulnerabilities(context.Background(), imageIDsHash)
	assert.NoError(t, err)
	assert.Len(t, reportsHash, 1)
	assert.Len(t, reportsHash[0].Vulnerabilities, 1) // Should only match the digest vulnerability!
	assert.Equal(t, ScanStatusScanned, reportsHash[0].Status)

	vulnDigest := reportsHash[0].Vulnerabilities[0]
	assert.Equal(t, "CVE-2023-0000", vulnDigest.ID)

	// Test case 3: Unmatched digest (simulate API limitation)
	imageIDsUnmatched := []ContainerImageIdentifier{
		{Repository: "my-group/my-project/app", Hash: "sha256:unknown"},
	}

	reportsUnmatched, err := adaptor.GetImagesVulnerabilities(context.Background(), imageIDsUnmatched)
	assert.NoError(t, err)
	assert.Len(t, reportsUnmatched, 1)
	assert.Len(t, reportsUnmatched[0].Vulnerabilities, 0) // Should match nothing because the digest isn't present
	assert.Empty(t, reportsUnmatched[0].Status, "unmatched digest must leave status unset")

	// Test case 4: Mixed batch testing cache isolation with unmatched digest
	imageIDsMixed := []ContainerImageIdentifier{
		{Repository: "my-group/my-project/app", Tag: "latest"},
		{Repository: "my-group/my-project/app", Hash: "sha256:unknown"},
	}

	reportsMixed, err := adaptor.GetImagesVulnerabilities(context.Background(), imageIDsMixed)
	assert.NoError(t, err)
	require.Len(t, reportsMixed, 2)
	assert.Equal(t, ScanStatusScanned, reportsMixed[0].Status)
	assert.Len(t, reportsMixed[0].Vulnerabilities, 2)
	assert.Empty(t, reportsMixed[1].Status, "cached project results must not mark unmatched digest as scanned")
	assert.Empty(t, reportsMixed[1].Vulnerabilities)
}

func TestGitlabAdaptor_GetImagesVulnerabilities_SanitizesLinksAndTitles(t *testing.T) {
	mockAPI := &mockGitlabAPI{
		responses: map[string][]byte{
			"sec-group/app-project": []byte(`{
				"data": {
					"project": {
						"vulnerabilities": {
							"pageInfo": {
								"hasNextPage": false
							},
							"nodes": [
								{
									"title": "  CVE-2024-9999  ",
									"severity": "High",
									"description": "Vulnerability with whitespace links",
									"location": {
										"image": "registry.gitlab.com/sec-group/app-project/web:v1"
									},
									"links": [
										{"url": " https://example.com/advisory "},
										{"url": ""},
										{"url": "   "},
										{"url": "https://example.com/advisory"},
										{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-9999"}
									]
								}
							]
						}
					}
				}
			}`),
		},
	}

	adaptor := NewGitlabAdaptor()
	adaptor.client = mockAPI

	imageIDs := []ContainerImageIdentifier{
		{Repository: "sec-group/app-project/web", Tag: "v1"},
	}

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), imageIDs)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	require.Len(t, reports[0].Vulnerabilities, 1)

	vuln := reports[0].Vulnerabilities[0]
	assert.Equal(t, "CVE-2024-9999", vuln.ID)
	assert.Equal(t, []string{
		"https://example.com/advisory",
		"https://nvd.nist.gov/vuln/detail/CVE-2024-9999",
	}, vuln.Links)
}

func TestGitlabAdaptor_GetImagesVulnerabilities_RetrievalErrorDoesNotSetScannerFailure(t *testing.T) {
	mockAPI := &mockGitlabAPI{
		errors: map[string]error{
			"my-group/my-project": fmt.Errorf("network failure querying graphql"),
		},
	}

	adaptor := NewGitlabAdaptor()
	adaptor.client = mockAPI

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		{Repository: "my-group/my-project/app", Tag: "latest"},
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "network failure querying graphql")
	require.Len(t, reports, 1)
	assert.Empty(t, reports[0].Status, "retrieval error must not set scanner status to failed")
	assert.Empty(t, reports[0].Vulnerabilities)
}

func TestGitlabAdaptor_GetImagesVulnerabilitiesRejectsStalledPagination(t *testing.T) {
	tests := []struct {
		name      string
		responses map[string][]byte
		wantError string
		wantCalls map[string]int
	}{
		{
			name: "missing cursor",
			responses: map[string][]byte{
				"my-group/my-project": []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":""},
						"nodes":[]
					}}}
				}`),
			},
			wantError: "without an end cursor",
			wantCalls: map[string]int{"my-group/my-project": 1},
		},
		{
			name: "immediately repeated cursor",
			responses: map[string][]byte{
				"my-group/my-project": []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"cursor-a"},
						"nodes":[]
					}}}
				}`),
				"my-group/my-project_cursor-a": []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"cursor-a"},
						"nodes":[]
					}}}
				}`),
			},
			wantError: "repeated cursor \"cursor-a\"",
			wantCalls: map[string]int{
				"my-group/my-project":          1,
				"my-group/my-project_cursor-a": 1,
			},
		},
		{
			name: "cursor cycle",
			responses: map[string][]byte{
				"my-group/my-project": []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"cursor-a"},
						"nodes":[]
					}}}
				}`),
				"my-group/my-project_cursor-a": []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"cursor-b"},
						"nodes":[]
					}}}
				}`),
				"my-group/my-project_cursor-b": []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"cursor-a"},
						"nodes":[]
					}}}
				}`),
			},
			wantError: "repeated cursor \"cursor-a\"",
			wantCalls: map[string]int{
				"my-group/my-project":          1,
				"my-group/my-project_cursor-a": 1,
				"my-group/my-project_cursor-b": 1,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockAPI := &mockGitlabAPI{responses: tt.responses}
			adaptor := NewGitlabAdaptor()
			adaptor.client = mockAPI

			reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{{
				Repository: "my-group/my-project/app",
				Tag:        "latest",
			}})

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantError)
			require.Len(t, reports, 1)
			assert.Empty(t, reports[0].Vulnerabilities)
			assert.Equal(t, tt.wantCalls, mockAPI.callCount)
		})
	}
}

func TestNextGitLabVulnerabilityCursorEnforcesPageLimit(t *testing.T) {
	seen := make(map[string]struct{})

	cursor, more, err := nextGitLabVulnerabilityCursor(true, "final-cursor", seen, maxGitLabVulnerabilityPages)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "1000-page safety limit")
	assert.Empty(t, cursor)
	assert.False(t, more)
	assert.Empty(t, seen)
}

func TestNextGitLabVulnerabilityCursorAcceptsValidProgress(t *testing.T) {
	tests := []struct {
		name        string
		hasNextPage bool
		endCursor   string
		wantCursor  string
		wantMore    bool
	}{
		{
			name:       "terminal page",
			endCursor:  "ignored-terminal-cursor",
			wantCursor: "",
		},
		{
			name:        "fresh next page",
			hasNextPage: true,
			endCursor:   "cursor-2",
			wantCursor:  "cursor-2",
			wantMore:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seen := map[string]struct{}{"cursor-1": {}}
			cursor, more, err := nextGitLabVulnerabilityCursor(tt.hasNextPage, tt.endCursor, seen, 1)

			require.NoError(t, err)
			assert.Equal(t, tt.wantCursor, cursor)
			assert.Equal(t, tt.wantMore, more)
			if tt.wantMore {
				assert.Contains(t, seen, tt.wantCursor)
			}
		})
	}
}

func TestNormalizeGitlabSeverity(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"CRITICAL", "Critical"},
		{"critical", "Critical"},
		{"HIGH", "High"},
		{"MEDIUM", "Medium"},
		{"LOW", "Low"},
		{"INFO", "Negligible"},
		{"unknown", "Unknown"},
		{"invalid", "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expected, normalizeGitLabSeverity(tt.input))
		})
	}
}

func TestGitlabAdaptor_GetImagesInformation(t *testing.T) {
	adaptor := NewGitlabAdaptor()
	adaptor.client = &mockGitlabAPI{}

	infos, err := adaptor.GetImagesInformation(context.Background(), []ContainerImageIdentifier{{}})
	assert.NoError(t, err)
	assert.Len(t, infos, 1)
}

func TestGitlabAdaptor_Destroy(t *testing.T) {
	adaptor := NewGitlabAdaptor()
	assert.NoError(t, adaptor.Destroy())
}

func TestImageMatches(t *testing.T) {
	t.Run("matches by digest with registry path prefix", func(t *testing.T) {
		id := ContainerImageIdentifier{Repository: "group/app", Hash: "sha256:abc"}
		assert.True(t, imageMatches("registry.gitlab.com/group/app@sha256:abc", id))
	})

	t.Run("matches by tag with no prefix", func(t *testing.T) {
		id := ContainerImageIdentifier{Repository: "app", Tag: "latest"}
		assert.True(t, imageMatches("app:latest", id))
	})

	t.Run("does not match a different repo that happens to share a suffix", func(t *testing.T) {
		id := ContainerImageIdentifier{Repository: "app", Tag: "latest"}
		assert.False(t, imageMatches("registry.gitlab.com/group/webapp:latest", id))
	})

	t.Run("does not match a different repo sharing a suffix, by digest", func(t *testing.T) {
		id := ContainerImageIdentifier{Repository: "app", Hash: "sha256:abc"}
		assert.False(t, imageMatches("registry.gitlab.com/group/myapp@sha256:abc", id))
	})
}

func TestGitlabAPIWrapperErrorSnippetKeepsValidUTF8(t *testing.T) {
	// 199 ASCII bytes followed by a 3-byte rune: the 200-byte cut lands inside it.
	payload := strings.Repeat("a", 199) + "世" + strings.Repeat("b", 50)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(payload))
	}))
	defer server.Close()

	wrapper := &gitlabAPIWrapper{
		baseURL:         server.URL,
		token:           "token",
		httpClient:      server.Client(),
		maxResponseSize: 1 << 20,
	}

	_, err := wrapper.DoGraphQL(context.Background(), "query { currentUser { username } }", nil)

	require.Error(t, err)
	assert.True(t, utf8.ValidString(err.Error()), "error message must stay valid UTF-8: %q", err.Error())
	assert.True(t, strings.HasSuffix(err.Error(), strings.Repeat("a", 199)+"..."))
}

func TestGitlabAdaptor_GetImagesVulnerabilities_StateFilterAndSinglePaginationPerProject(t *testing.T) {
	type graphQLReq struct {
		Query     string                 `json:"query"`
		Variables map[string]interface{} `json:"variables"`
	}

	var vulnCalls atomic.Int32
	var recordedReqs []graphQLReq

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/graphql", r.URL.Path)

		var req graphQLReq
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Query, "currentUser") {
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
			return
		}
		if strings.Contains(req.Query, "ResolveRegistryProject") {
			fullPath, _ := req.Variables["fullPath"].(string)
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{"fullPath": fullPath},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		recordedReqs = append(recordedReqs, req)
		vulnCalls.Add(1)

		// Verify the GraphQL query includes the state filter and defaults to active states.
		assert.Contains(t, req.Query, "state: $states")
		rawStates, ok := req.Variables["states"].([]interface{})
		require.True(t, ok, "expected states variable in GraphQL request")

		states := make([]string, 0, len(rawStates))
		for _, s := range rawStates {
			str, ok := s.(string)
			require.True(t, ok)
			states = append(states, str)
		}

		after, _ := req.Variables["after"].(string)
		if after == "" {
			// Page 1: active findings for v1, plus a dismissed finding that only appears if DISMISSED is requested.
			nodes := []map[string]any{
				{
					"title":    "CVE-2025-0001",
					"severity": "HIGH",
					"location": map[string]any{"image": "registry.gitlab.com/group/app:v1"},
				},
			}
			for _, st := range states {
				if st == GitlabVulnerabilityStateDismissed {
					nodes = append(nodes, map[string]any{
						"title":    "CVE-2025-9999",
						"severity": "CRITICAL",
						"location": map[string]any{"image": "registry.gitlab.com/group/app:v1"},
					})
				}
			}
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{
						"vulnerabilities": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "page-2"},
							"nodes":    nodes,
						},
					},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		if after == "page-2" {
			// Page 2: active findings for v2 and v3.
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{
						"vulnerabilities": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
							"nodes": []map[string]any{
								{
									"title":    "CVE-2025-0002",
									"severity": "CRITICAL",
									"location": map[string]any{"image": "registry.gitlab.com/group/app:v2"},
								},
								{
									"title":    "CVE-2025-0003",
									"severity": "MEDIUM",
									"location": map[string]any{"image": "registry.gitlab.com/group/app:v3"},
								},
							},
						},
					},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		t.Fatalf("unexpected cursor %q", after)
	}))
	defer server.Close()

	images := []ContainerImageIdentifier{
		{Repository: "group/app", Tag: "v1"},
		{Repository: "group/app", Tag: "v2"},
		{Repository: "group/app", Tag: "v3"},
	}

	t.Run("default active states and single pagination run for 3 images in one project", func(t *testing.T) {
		vulnCalls.Store(0)
		recordedReqs = nil

		adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
		require.NoError(t, adaptor.Login(context.Background(), server.URL, RegistryCredentials{Token: "token"}))

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.NoError(t, err)
		require.Len(t, reports, 3)

		// Exactly 1 pagination run (2 pages) for all 3 images in the same project.
		assert.Equal(t, int32(2), vulnCalls.Load())
		require.Len(t, recordedReqs, 2)
		for _, req := range recordedReqs {
			assert.Equal(t, []interface{}{GitlabVulnerabilityStateDetected, GitlabVulnerabilityStateConfirmed}, req.Variables["states"])
		}

		assert.Len(t, reports[0].Vulnerabilities, 1)
		assert.Equal(t, "CVE-2025-0001", reports[0].Vulnerabilities[0].ID)
		assert.Len(t, reports[1].Vulnerabilities, 1)
		assert.Equal(t, "CVE-2025-0002", reports[1].Vulnerabilities[0].ID)
		assert.Len(t, reports[2].Vulnerabilities, 1)
		assert.Equal(t, "CVE-2025-0003", reports[2].Vulnerabilities[0].ID)
	})

	t.Run("custom states option overrides default active states", func(t *testing.T) {
		vulnCalls.Store(0)
		recordedReqs = nil

		adaptor := NewGitlabAdaptor(
			WithGitlabInsecureHTTPCredentials(),
			WithGitlabVulnerabilityStates("detected", "dismissed", "DETECTED"),
		)
		require.NoError(t, adaptor.Login(context.Background(), server.URL, RegistryCredentials{Token: "token"}))

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images[:1])
		require.NoError(t, err)
		require.Len(t, reports, 1)
		require.Len(t, recordedReqs, 2)
		assert.Equal(t, []interface{}{GitlabVulnerabilityStateDetected, GitlabVulnerabilityStateDismissed}, recordedReqs[0].Variables["states"])
		assert.Len(t, reports[0].Vulnerabilities, 2)
	})

	t.Run("empty custom states falls back to default active states", func(t *testing.T) {
		vulnCalls.Store(0)
		recordedReqs = nil

		adaptor := NewGitlabAdaptor(
			WithGitlabInsecureHTTPCredentials(),
			WithGitlabVulnerabilityStates("  ", ""),
		)
		require.NoError(t, adaptor.Login(context.Background(), server.URL, RegistryCredentials{Token: "token"}))

		_, err := adaptor.GetImagesVulnerabilities(context.Background(), images[:1])
		require.NoError(t, err)
		require.Len(t, recordedReqs, 2)
		assert.Equal(t, []interface{}{GitlabVulnerabilityStateDetected, GitlabVulnerabilityStateConfirmed}, recordedReqs[0].Variables["states"])
	})
}

func TestGitlabAdaptor_GetImagesVulnerabilities_PreservesScannedStatusForResolvedOrDismissedOnly(t *testing.T) {
	type graphQLReq struct {
		Query     string                 `json:"query"`
		Variables map[string]interface{} `json:"variables"`
	}

	type findingFixture struct {
		title    string
		severity string
		state    string
		image    string
	}

	fixtures := []findingFixture{
		{
			title:    "CVE-2025-1001",
			severity: "HIGH",
			state:    "DISMISSED",
			image:    "registry.gitlab.com/group/app:dismissed-only",
		},
		{
			title:    "CVE-2025-1002",
			severity: "CRITICAL",
			state:    "RESOLVED",
			image:    "registry.gitlab.com/group/app:resolved-only",
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req graphQLReq
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Query, "currentUser") {
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
			return
		}
		if strings.Contains(req.Query, "ResolveRegistryProject") {
			fullPath, _ := req.Variables["fullPath"].(string)
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{"fullPath": fullPath},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		var requestedStates []string
		if rawStates, ok := req.Variables["states"].([]interface{}); ok {
			for _, s := range rawStates {
				if str, ok := s.(string); ok {
					requestedStates = append(requestedStates, str)
				}
			}
		}

		var nodes []map[string]any
		for _, f := range fixtures {
			if len(requestedStates) > 0 && !slicesContains(requestedStates, f.state) {
				continue
			}
			nodes = append(nodes, map[string]any{
				"id":       f.title,
				"state":    f.state,
				"title":    f.title,
				"severity": f.severity,
				"location": map[string]any{"image": f.image},
			})
		}

		resp, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"project": map[string]any{
					"vulnerabilities": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    nodes,
					},
				},
			},
		})
		require.NoError(t, err)
		_, _ = w.Write(resp)
	}))
	defer server.Close()

	adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
	require.NoError(t, adaptor.Login(context.Background(), server.URL, RegistryCredentials{Token: "token"}))

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		{Repository: "group/app", Tag: "dismissed-only"},
		{Repository: "group/app", Tag: "resolved-only"},
		{Repository: "group/app", Tag: "unscanned-control"},
	})
	require.NoError(t, err)
	require.Len(t, reports, 3)

	assert.Empty(t, reports[0].Vulnerabilities)
	assert.Equal(t, ScanStatusScanned, reports[0].Status)

	assert.Empty(t, reports[1].Vulnerabilities)
	assert.Equal(t, ScanStatusScanned, reports[1].Status)

	assert.Empty(t, reports[2].Vulnerabilities)
	assert.Empty(t, reports[2].Status)
}

func slicesContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func TestGitlabAdaptor_GetImagesVulnerabilities_PropagatesInactiveStateLookupErrors(t *testing.T) {
	type graphQLReq struct {
		Query     string                 `json:"query"`
		Variables map[string]interface{} `json:"variables"`
	}

	var inactiveCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req graphQLReq
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Query, "currentUser") {
			_, _ = w.Write([]byte(`{"data":{"currentUser":{"username":"testuser"}}}`))
			return
		}
		if strings.Contains(req.Query, "ResolveRegistryProject") {
			fullPath, _ := req.Variables["fullPath"].(string)
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{"fullPath": fullPath},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		rawStates, _ := req.Variables["states"].([]interface{})
		var states []string
		for _, s := range rawStates {
			if str, ok := s.(string); ok {
				states = append(states, str)
			}
		}

		if !slicesContains(states, GitlabVulnerabilityStateResolved) && !slicesContains(states, GitlabVulnerabilityStateDismissed) {
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{
						"vulnerabilities": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
							"nodes":    []map[string]any{},
						},
					},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		inactiveCalls.Add(1)
		after, _ := req.Variables["after"].(string)
		if after == "" {
			// Page 1 returns a matching resolved/dismissed node and a next page.
			resp, err := json.Marshal(map[string]any{
				"data": map[string]any{
					"project": map[string]any{
						"vulnerabilities": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "inactive-p2"},
							"nodes": []map[string]any{
								{
									"id":       "dismissed-1",
									"state":    GitlabVulnerabilityStateDismissed,
									"title":    "CVE-2025-2001",
									"location": map[string]any{"image": "registry.gitlab.com/group/app:dismissed-only"},
								},
							},
						},
					},
				},
			})
			require.NoError(t, err)
			_, _ = w.Write(resp)
			return
		}

		// Page 2 fails with a GraphQL error.
		_, _ = w.Write([]byte(`{"errors":[{"message":"inactive probe failed"}]}`))
	}))
	defer server.Close()

	adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
	require.NoError(t, adaptor.Login(context.Background(), server.URL, RegistryCredentials{Token: "token"}))

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		{Repository: "group/app", Tag: "dismissed-only"},
		{Repository: "group/app", Tag: "unknown-other"},
	})
	require.ErrorContains(t, err, "inactive probe failed")
	require.Len(t, reports, 2)
	// Inactive query was cached per project (2 pages total, not repeated for the second image).
	assert.Equal(t, int32(2), inactiveCalls.Load())
	// Preserved partial match for the first image while second remains unset.
	assert.Equal(t, ScanStatusScanned, reports[0].Status)
	assert.Empty(t, reports[1].Status)
}

type scriptedGitLabLookup struct {
	lookup func(query string, variables map[string]interface{}) ([]byte, error)
}

func (s *scriptedGitLabLookup) DoGraphQL(_ context.Context, query string, variables map[string]interface{}) ([]byte, error) {
	if strings.Contains(query, "ResolveRegistryProject") {
		fullPath, _ := variables["fullPath"].(string)
		return json.Marshal(map[string]any{
			"data": map[string]any{
				"project": map[string]any{"fullPath": fullPath},
			},
		})
	}
	return s.lookup(query, variables)
}

func TestGitlabAdaptor_GetImagesVulnerabilities_UnionFallbackConsistency(t *testing.T) {
	const activeEmpty = `{"data":{"project":{"vulnerabilities":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[]}}}}`
	const fallbackEmpty = `{"data":{"project":{"vulnerabilities":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[]}}}}`

	images := []ContainerImageIdentifier{
		{Repository: "example/app", Tag: "v1"},
		{Repository: "example/app", Tag: "v2"},
	}

	t.Run("one union lookup classifies selected findings and inactive evidence", func(t *testing.T) {
		var calls []string
		var fallbackStates []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			switch query {
			case gitLabActiveVulnerabilityQuery:
				calls = append(calls, "active")
				return []byte(activeEmpty), nil
			case gitLabFallbackVulnerabilityQuery:
				calls = append(calls, "fallback")
				fallbackStates, _ = variables["states"].([]string)
				return []byte(`{
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":false,"endCursor":""},
						"nodes":[
							{"id":"vuln-1","state":"DETECTED","title":"TEST-OPENED","severity":"HIGH","location":{"image":"registry.gitlab.com/example/app:v1"}},
							{"id":"vuln-2","state":"DISMISSED","title":"TEST-DISMISSED","severity":"LOW","location":{"image":"registry.gitlab.com/example/app:v2"}}
						]
					}}}
				}`), nil
			default:
				return nil, fmt.Errorf("unexpected query")
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.NoError(t, err)
		require.Len(t, reports, 2)
		assert.Equal(t, []string{"active", "fallback"}, calls)
		assert.Equal(t, []string{
			GitlabVulnerabilityStateDetected,
			GitlabVulnerabilityStateConfirmed,
			GitlabVulnerabilityStateResolved,
			GitlabVulnerabilityStateDismissed,
		}, fallbackStates)

		assert.Equal(t, ScanStatusScanned, reports[0].Status)
		require.Len(t, reports[0].Vulnerabilities, 1)
		assert.Equal(t, "TEST-OPENED", reports[0].Vulnerabilities[0].ID)

		assert.Equal(t, ScanStatusScanned, reports[1].Status)
		assert.Empty(t, reports[1].Vulnerabilities)
	})

	t.Run("metadata error preserves later scan evidence and reports incomplete findings", func(t *testing.T) {
		var cursors []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			if query == gitLabActiveVulnerabilityQuery {
				return []byte(activeEmpty), nil
			}
			require.Equal(t, gitLabFallbackVulnerabilityQuery, query)
			after, _ := variables["after"].(string)
			cursors = append(cursors, after)
			switch after {
			case "":
				return []byte(`{
					"errors":[{"message":"title unavailable","path":["project","vulnerabilities","nodes",0,"title"]}],
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"page-2"},
						"nodes":[{"id":"vuln-1","state":"RESOLVED","title":null,"location":{"image":"registry.gitlab.com/example/app:v1"}}]
					}}}
				}`), nil
			case "page-2":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":false},
					"nodes":[{"id":"vuln-2","state":"DISMISSED","location":{"image":"registry.gitlab.com/example/app:v2"}}]
				}}}}`), nil
			default:
				return nil, fmt.Errorf("unexpected cursor %q", after)
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(t.Context(), images)
		require.ErrorContains(t, err, "title unavailable")
		assert.Equal(t, []string{"", "page-2"}, cursors)
		require.Len(t, reports, 2)
		for _, report := range reports {
			assert.Equal(t, ScanStatusScanned, report.Status, report.ImageID.Tag)
			assert.Empty(t, report.Vulnerabilities)
		}
	})

	t.Run("repeated IDs recover missing images and titles before stopping pagination", func(t *testing.T) {
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			if query == gitLabActiveVulnerabilityQuery {
				return []byte(activeEmpty), nil
			}
			after, _ := variables["after"].(string)
			switch after {
			case "":
				return []byte(`{
					"errors":[{"message":"title unavailable","path":["project","vulnerabilities","nodes",1,"title"]}],
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":true,"endCursor":"page-2"},
						"nodes":[
							{"id":"vuln-1","state":"RESOLVED","location":null},
							{"id":"vuln-2","state":"DETECTED","title":null,"location":{"image":"registry.gitlab.com/example/app:v3"}}
						]
					}}}
				}`), nil
			case "page-2":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-3"},
					"nodes":[
						{"id":"vuln-1","state":"RESOLVED","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-2","state":"DETECTED","title":"TEST-2","severity":"HIGH","location":{"image":"registry.gitlab.com/example/app:v2"}}
					]
				}}}}`), nil
			default:
				t.Errorf("unexpected cursor %q", after)
				return []byte(fallbackEmpty), nil
			}
		}}

		// The second ID has a different image on each page. Only the later
		// image has a finding, but both images have evidence of a scan.
		allImages := append(images, ContainerImageIdentifier{Repository: "example/app", Tag: "v3"})
		reports, err := adaptor.GetImagesVulnerabilities(t.Context(), allImages)
		require.ErrorContains(t, err, "title unavailable")
		require.ErrorContains(t, err, `duplicate vulnerability id "vuln-1"`)
		require.Len(t, reports, 3)
		assert.Equal(t, ScanStatusScanned, reports[0].Status)
		assert.Empty(t, reports[0].Vulnerabilities)
		assert.Equal(t, ScanStatusScanned, reports[1].Status)
		require.Len(t, reports[1].Vulnerabilities, 1)
		assert.Equal(t, "TEST-2", reports[1].Vulnerabilities[0].ID)
		assert.Equal(t, ScanStatusScanned, reports[2].Status)
		assert.Empty(t, reports[2].Vulnerabilities)
	})

	t.Run("a pageInfo error stops the fallback even alongside a metadata error", func(t *testing.T) {
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			if query == gitLabActiveVulnerabilityQuery {
				return []byte(activeEmpty), nil
			}
			require.NotContains(t, variables, "after")
			return []byte(`{
				"errors":[
					{"message":"description unavailable","path":["project","vulnerabilities","nodes",0,"description"]},
					{"message":"bad cursor","path":["project","vulnerabilities","pageInfo","endCursor"]}
				],
				"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"unsafe"},
					"nodes":[{"id":"vuln-1","state":"RESOLVED","location":{"image":"registry.gitlab.com/example/app:v1"}}]
				}}}
			}`), nil
		}}

		reports, err := adaptor.GetImagesVulnerabilities(t.Context(), images[:1])
		require.ErrorContains(t, err, "description unavailable")
		require.Len(t, reports, 1)
		assert.Equal(t, ScanStatusScanned, reports[0].Status)
	})

	t.Run("partial union response keeps evidence and signals error", func(t *testing.T) {
		var calls []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, _ map[string]interface{}) ([]byte, error) {
			switch query {
			case gitLabActiveVulnerabilityQuery:
				calls = append(calls, "active")
				return []byte(activeEmpty), nil
			case gitLabFallbackVulnerabilityQuery:
				calls = append(calls, "fallback")
				return []byte(`{
					"errors":[{"message":"incomplete fixture page"}],
					"data":{"project":{"vulnerabilities":{
						"pageInfo":{"hasNextPage":false,"endCursor":""},
						"nodes":[
							null,
							{"id":"vuln-1","state":"CONFIRMED","title":"TEST-OPENED","location":{"image":"registry.gitlab.com/example/app:v1"}},
							{"id":"vuln-2","state":"RESOLVED","location":{"image":"registry.gitlab.com/example/app:v2"}},
							{"id":"vuln-4","state":null,"title":"TEST-NULL-STATE","location":{"image":"registry.gitlab.com/example/app:v2"}},
							{"id":"vuln-3","state":"DETECTED","title":"OTHER","location":{"image":"registry.gitlab.com/example/other:v3"}}
						]
					}}}
				}`), nil
			default:
				return nil, fmt.Errorf("unexpected query")
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.ErrorContains(t, err, "incomplete fixture page")
		assert.Equal(t, []string{"active", "fallback"}, calls)
		require.Len(t, reports, 2)

		assert.Equal(t, ScanStatusScanned, reports[0].Status)
		require.Len(t, reports[0].Vulnerabilities, 1)
		assert.Equal(t, "TEST-OPENED", reports[0].Vulnerabilities[0].ID)

		assert.Equal(t, ScanStatusScanned, reports[1].Status)
		assert.Empty(t, reports[1].Vulnerabilities)
	})

	t.Run("duplicate vulnerability id across fallback pages signals unstable result", func(t *testing.T) {
		var calls []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			if query == gitLabActiveVulnerabilityQuery {
				calls = append(calls, "active")
				return []byte(activeEmpty), nil
			}
			if query != gitLabFallbackVulnerabilityQuery {
				return nil, fmt.Errorf("unexpected query")
			}
			after, _ := variables["after"].(string)
			calls = append(calls, "fallback:"+after)
			switch after {
			case "":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-2"},
					"nodes":[{"id":"vuln-1","state":"DETECTED","title":"TEST-1","location":{"image":"registry.gitlab.com/example/app:v1"}}]
				}}}}`), nil
			case "page-2":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-3"},
					"nodes":[
						{"id":"vuln-1","state":"DETECTED","title":"TEST-1","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-2","state":"DETECTED","title":"TEST-2","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-1","state":"DETECTED","title":"TEST-1","location":{"image":"registry.gitlab.com/example/app:v2"}}
					]
				}}}}`), nil
			default:
				return nil, fmt.Errorf("unexpected cursor %q", after)
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.ErrorContains(t, err, `duplicate vulnerability id "vuln-1"`)
		require.ErrorContains(t, err, "unstable")
		assert.Equal(t, []string{"active", "fallback:", "fallback:page-2"}, calls)
		require.Len(t, reports, 2)
		assert.Equal(t, ScanStatusScanned, reports[1].Status)
		require.Len(t, reports[1].Vulnerabilities, 1)
		assert.Equal(t, "TEST-1", reports[1].Vulnerabilities[0].ID)
		assert.Equal(t, ScanStatusScanned, reports[0].Status)
		require.Len(t, reports[0].Vulnerabilities, 2)
		assert.Equal(t, "TEST-1", reports[0].Vulnerabilities[0].ID)
		assert.Equal(t, "TEST-2", reports[0].Vulnerabilities[1].ID)
	})

	t.Run("duplicate active IDs retain one titled finding per matching image", func(t *testing.T) {
		var calls []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			if query != gitLabActiveVulnerabilityQuery {
				return nil, fmt.Errorf("unexpected query")
			}
			after, _ := variables["after"].(string)
			calls = append(calls, "active:"+after)
			switch after {
			case "":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-2"},
					"nodes":[
						{"id":"vuln-1","title":"  ","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-2","title":null,"location":{"image":"registry.gitlab.com/example/app:v2"}},
						{"id":"vuln-3","title":"TEST-3","location":{"image":"registry.gitlab.com/example/app:v2"}}
					]
				}}}}`), nil
			case "page-2":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-3"},
					"nodes":[
						{"id":"vuln-1","state":"DETECTED","title":"TEST-1","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-2","state":"DETECTED","title":"TEST-2","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-3","title":"TEST-3","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-3","title":"TEST-3","location":{"image":"example/app:v2"}}
					]
				}}}}`), nil
			default:
				return nil, fmt.Errorf("unexpected cursor %q", after)
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.ErrorContains(t, err, `duplicate vulnerability id "vuln-1"`)
		assert.Equal(t, []string{"active:", "active:page-2"}, calls)
		require.Len(t, reports, 2)
		assert.Equal(t, ScanStatusScanned, reports[1].Status)
		require.Len(t, reports[1].Vulnerabilities, 1)
		assert.Equal(t, "TEST-3", reports[1].Vulnerabilities[0].ID)
		require.Len(t, reports[0].Vulnerabilities, 3)
		assert.Equal(t, "TEST-1", reports[0].Vulnerabilities[0].ID)
		assert.Equal(t, "TEST-2", reports[0].Vulnerabilities[1].ID)
		assert.Equal(t, "TEST-3", reports[0].Vulnerabilities[2].ID)
	})

	t.Run("duplicate vulnerability id on partial error page keeps unique findings", func(t *testing.T) {
		var calls []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, variables map[string]interface{}) ([]byte, error) {
			if query == gitLabActiveVulnerabilityQuery {
				calls = append(calls, "active")
				return []byte(activeEmpty), nil
			}
			if query != gitLabFallbackVulnerabilityQuery {
				return nil, fmt.Errorf("unexpected query")
			}
			after, _ := variables["after"].(string)
			calls = append(calls, "fallback:"+after)
			switch after {
			case "":
				return []byte(`{"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-2"},
					"nodes":[{"id":"vuln-1","state":"DETECTED","title":"TEST-1","location":{"image":"registry.gitlab.com/example/app:v1"}}]
				}}}}`), nil
			case "page-2":
				return []byte(`{"errors":[{"message":"partial fallback error"}],"data":{"project":{"vulnerabilities":{
					"pageInfo":{"hasNextPage":true,"endCursor":"page-3"},
					"nodes":[
						{"id":"vuln-1","state":"DETECTED","title":"TEST-1","location":{"image":"registry.gitlab.com/example/app:v1"}},
						{"id":"vuln-2","state":"DETECTED","title":"TEST-2","location":{"image":"registry.gitlab.com/example/app:v1"}}
					]
				}}}}`), nil
			default:
				return nil, fmt.Errorf("unexpected cursor %q", after)
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images[:1])
		require.ErrorContains(t, err, "partial fallback error")
		require.ErrorContains(t, err, `duplicate vulnerability id "vuln-1"`)
		require.ErrorContains(t, err, "unstable")
		assert.Equal(t, []string{"active", "fallback:", "fallback:page-2"}, calls)
		require.Len(t, reports, 1)
		require.Len(t, reports[0].Vulnerabilities, 2)
		assert.Equal(t, "TEST-1", reports[0].Vulnerabilities[0].ID)
		assert.Equal(t, "TEST-2", reports[0].Vulnerabilities[1].ID)
	})

	t.Run("no evidence leaves status unset", func(t *testing.T) {
		var calls []string
		adaptor := NewGitlabAdaptor()
		adaptor.client = &scriptedGitLabLookup{lookup: func(query string, _ map[string]interface{}) ([]byte, error) {
			switch query {
			case gitLabActiveVulnerabilityQuery:
				calls = append(calls, "active")
				return []byte(activeEmpty), nil
			case gitLabFallbackVulnerabilityQuery:
				calls = append(calls, "fallback")
				return []byte(fallbackEmpty), nil
			default:
				return nil, fmt.Errorf("unexpected query")
			}
		}}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images[:1])
		require.NoError(t, err)
		assert.Equal(t, []string{"active", "fallback"}, calls)
		require.Len(t, reports, 1)
		assert.Empty(t, reports[0].Status)
		assert.Empty(t, reports[0].Vulnerabilities)
	})
}
