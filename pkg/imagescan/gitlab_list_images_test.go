package imagescan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body struct {
			Query     string                 `json:"query"`
			Variables map[string]interface{} `json:"variables"`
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
			cursor, _ := body.Variables["tagCursor"].(string)
			if cursor == "" {
				var nodes []map[string]any
				for i := 1; i <= 20; i++ {
					nodes = append(nodes, map[string]any{"name": "v" + string(rune('a'+i-1))})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"containerRepository": map[string]any{
							"tags": map[string]any{
								"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "cursor-20"},
								"nodes":    nodes,
							},
						},
					},
				})
				return
			}
			var nodes []map[string]any
			for i := 21; i <= 25; i++ {
				nodes = append(nodes, map[string]any{"name": "v" + string(rune('a'+i-1))})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"containerRepository": map[string]any{
						"tags": map[string]any{
							"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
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
	assert.Len(t, images, 25)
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
