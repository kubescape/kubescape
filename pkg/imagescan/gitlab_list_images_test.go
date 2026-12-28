package imagescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var gitlabTagsFirstArgPattern = regexp.MustCompile(`\btags\s*\([^)]*\bfirst\s*:\s*(\d+|\$[A-Za-z_][A-Za-z0-9_]*)`)

func parseGitlabTagsFirstArg(query string, variables map[string]any) (int, error) {
	m := gitlabTagsFirstArgPattern.FindStringSubmatch(query)
	if len(m) < 2 {
		return 0, fmt.Errorf("tags query missing first argument: %q", query)
	}
	raw := m[1]
	if varName, ok := strings.CutPrefix(raw, "$"); ok {
		val, exists := variables[varName]
		if !exists {
			return 0, fmt.Errorf("tags query variable $%s not provided", varName)
		}
		num, ok := val.(float64)
		if !ok || num != float64(int(num)) || int(num) <= 0 {
			return 0, fmt.Errorf("tags query variable $%s has invalid value %#v", varName, val)
		}
		return int(num), nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("tags query has invalid first argument %q", raw)
	}
	return n, nil
}

func TestGitlabAdaptor_ListImages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body struct {
			Query     string                 `json:"query"`
			Variables map[string]interface{} `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Variables != nil && body.Variables["fullPath"] == "my-group/demo" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"project": map[string]any{
						"containerRepositories": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
							"nodes": []map[string]any{
								{"id": "gid://gitlab/ContainerRepository/1", "path": "my-group/demo", "location": "registry.example.com:5050/my-group/demo"},
							},
						},
					},
				},
			})
			return
		}
		if body.Variables != nil && body.Variables["id"] == "gid://gitlab/ContainerRepository/1" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"containerRepository": map[string]any{
						"tags": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
							"nodes": []map[string]any{
								{"name": "v1"},
								{"name": "latest"},
								{"name": "v1"},
							},
						},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"currentUser": map[string]any{"username": "alice"},
			},
		})
	}))
	defer srv.Close()

	adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
	require.NoError(t, adaptor.Login(context.Background(), srv.URL, RegistryCredentials{
		Token: "glpat-" + t.Name(),
	}))

	images, err := adaptor.ListImages(context.Background(), "my-group/demo")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"registry.example.com:5050/my-group/demo:latest",
		"registry.example.com:5050/my-group/demo:v1",
	}, images)
}

func TestGitlabAdaptor_ListImagesTagPaginationOver20(t *testing.T) {
	const (
		totalTags                   = 25
		gitlabTagConnectionMaxNodes = 20
	)
	allTags := make([]string, totalTags)
	expectedImages := make([]string, totalTags)
	for i := range totalTags {
		tag := "v" + string(rune('a'+i))
		allTags[i] = tag
		expectedImages[i] = "registry.example.com/my-group/big:" + tag
	}

	var (
		mu                 sync.Mutex
		requestedPageSizes []int
		handlerErr         error
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Variables != nil && body.Variables["fullPath"] == "my-group/big" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"project": map[string]any{
						"containerRepositories": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
							"nodes": []map[string]any{
								{"id": "gid://gitlab/ContainerRepository/2", "path": "my-group/big", "location": "registry.example.com/my-group/big"},
							},
						},
					},
				},
			})
			return
		}
		if body.Variables != nil && body.Variables["id"] == "gid://gitlab/ContainerRepository/2" {
			first, err := parseGitlabTagsFirstArg(body.Query, body.Variables)
			if err != nil {
				mu.Lock()
				if handlerErr == nil {
					handlerErr = err
				}
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"errors": []map[string]any{{"message": err.Error()}},
				})
				return
			}

			offset := 0
			if cursor, _ := body.Variables["tagCursor"].(string); cursor != "" {
				rawOffset, ok := strings.CutPrefix(cursor, "cursor-")
				if !ok {
					err = fmt.Errorf("unexpected tagCursor %q", cursor)
				} else {
					offset, err = strconv.Atoi(rawOffset)
				}
				if err != nil || offset < 0 || offset > len(allTags) {
					if err == nil {
						err = fmt.Errorf("tagCursor offset %d out of range", offset)
					}
					mu.Lock()
					if handlerErr == nil {
						handlerErr = err
					}
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(map[string]any{
						"errors": []map[string]any{{"message": err.Error()}},
					})
					return
				}
			}

			mu.Lock()
			requestedPageSizes = append(requestedPageSizes, first)
			mu.Unlock()

			// Model GitLab's registry-backed ExternallyPaginatedArrayConnection:
			// the backend fetches up to `first` tags and sets pageInfo/endCursor
			// from that backend page, while the GraphQL connection caps returned
			// nodes at 20—silently omitting tags when `first` exceeds 20.
			registryEnd := min(offset+first, len(allTags))
			hasNextPage := registryEnd < len(allTags)
			endCursor := ""
			if hasNextPage {
				endCursor = fmt.Sprintf("cursor-%d", registryEnd)
			}

			pageTags := allTags[offset:registryEnd]
			if len(pageTags) > gitlabTagConnectionMaxNodes {
				pageTags = pageTags[:gitlabTagConnectionMaxNodes]
			}
			nodes := make([]map[string]any, 0, len(pageTags))
			for _, tag := range pageTags {
				nodes = append(nodes, map[string]any{"name": tag})
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"containerRepository": map[string]any{
						"tags": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": hasNextPage, "endCursor": endCursor},
							"nodes":    nodes,
						},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"currentUser": map[string]any{"username": "alice"},
			},
		})
	}))
	defer srv.Close()

	adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
	require.NoError(t, adaptor.Login(context.Background(), srv.URL, RegistryCredentials{
		Token: "glpat-" + t.Name(),
	}))

	images, err := adaptor.ListImages(context.Background(), "my-group/big")
	require.NoError(t, err)

	mu.Lock()
	gotErr := handlerErr
	gotPageSizes := append([]int(nil), requestedPageSizes...)
	mu.Unlock()

	require.NoError(t, gotErr)
	require.Len(t, gotPageSizes, 2, "expected two tag pages to enumerate 25 tags")
	for _, size := range gotPageSizes {
		assert.Greater(t, size, 0)
		assert.LessOrEqual(t, size, gitlabTagConnectionMaxNodes, "tags query page size must not exceed GitLab's 20-node connection limit")
	}
	assert.Equal(t, expectedImages, images)
}

func TestGitlabAdaptor_ListImages_NullAndInvalidPagination(t *testing.T) {
	t.Run("null containerRepositories", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			var body struct {
				Variables map[string]interface{} `json:"variables"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Variables != nil && body.Variables["fullPath"] == "my-group/null-repos" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"project": map[string]any{"containerRepositories": nil},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"currentUser": map[string]any{"username": "alice"}}})
		}))
		defer srv.Close()

		adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
		require.NoError(t, adaptor.Login(context.Background(), srv.URL, RegistryCredentials{Token: "glpat-" + t.Name()}))
		_, err := adaptor.ListImages(context.Background(), "my-group/null-repos")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "null or inaccessible")
	})

	t.Run("null containerRepository on tag lookup", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			var body struct {
				Variables map[string]interface{} `json:"variables"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Variables != nil && body.Variables["fullPath"] == "my-group/null-tags" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"project": map[string]any{
							"containerRepositories": map[string]any{
								"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
								"nodes": []map[string]any{
									{"id": "gid://gitlab/ContainerRepository/9", "path": "my-group/null-tags", "location": "registry.example.com/my-group/null-tags"},
								},
							},
						},
					},
				})
				return
			}
			if body.Variables != nil && body.Variables["id"] == "gid://gitlab/ContainerRepository/9" {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"containerRepository": nil}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"currentUser": map[string]any{"username": "alice"}}})
		}))
		defer srv.Close()

		adaptor := NewGitlabAdaptor(WithGitlabInsecureHTTPCredentials())
		require.NoError(t, adaptor.Login(context.Background(), srv.URL, RegistryCredentials{Token: "glpat-" + t.Name()}))
		_, err := adaptor.ListImages(context.Background(), "my-group/null-tags")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "null or inaccessible")
	})

	t.Run("empty endCursor with hasNextPage=true", func(t *testing.T) {
		_, _, err := nextGitlabListCursor(gitlabPageInfo{HasNextPage: true, EndCursor: ""}, map[string]bool{}, 1, 1000)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty endCursor")
	})

	t.Run("repeated endCursor", func(t *testing.T) {
		seen := map[string]bool{"c1": true}
		_, _, err := nextGitlabListCursor(gitlabPageInfo{HasNextPage: true, EndCursor: "c1"}, seen, 2, 1000)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "repeated cursor")
	})
}
