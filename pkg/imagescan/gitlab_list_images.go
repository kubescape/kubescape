package imagescan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const gitlabListReposQuery = `
query($fullPath: ID!, $repoCursor: String) {
  project(fullPath: $fullPath) {
    containerRepositories(first: 100, after: $repoCursor) {
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        id
        path
        location
      }
    }
  }
}`

const gitlabListRepoTagsQuery = `
query($id: ContainerRepositoryID!, $tagCursor: String) {
  containerRepository(id: $id) {
    tags(first: 20, after: $tagCursor) {
      pageInfo {
        hasNextPage
        endCursor
      }
      nodes {
        name
      }
    }
  }
}`

type gitlabPageInfo struct {
	HasNextPage bool   `json:"hasNextPage"`
	EndCursor   string `json:"endCursor"`
}

type gitlabListReposResponse struct {
	Data struct {
		Project *struct {
			ContainerRepositories *struct {
				PageInfo gitlabPageInfo `json:"pageInfo"`
				Nodes    []struct {
					ID       string `json:"id"`
					Path     string `json:"path"`
					Location string `json:"location"`
				} `json:"nodes"`
			} `json:"containerRepositories"`
		} `json:"project"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

type gitlabListRepoTagsResponse struct {
	Data struct {
		ContainerRepository *struct {
			Tags *struct {
				PageInfo gitlabPageInfo `json:"pageInfo"`
				Nodes    []struct {
					Name string `json:"name"`
				} `json:"nodes"`
			} `json:"tags"`
		} `json:"containerRepository"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// ListImages enumerates all tagged container image references
// (e.g. registry.gitlab.com/user/project:tag) for the given GitLab project fullPath.
func (a *GitlabAdaptor) ListImages(ctx context.Context, projectPath string) ([]string, error) {
	a.mu.RLock()
	client := a.client
	a.mu.RUnlock()

	if client == nil {
		return nil, errors.New("gitlab client not initialized, call Login first")
	}

	registryHost := "registry.gitlab.com"
	if w, ok := client.(*gitlabAPIWrapper); ok && w.baseURL != "" {
		if _, parsedHost, err := parseRegistryHostAndScheme(w.baseURL); err == nil && parsedHost != "" && !strings.EqualFold(parsedHost, "gitlab.com") {
			registryHost = parsedHost
		}
	}

	projectPath = strings.Trim(strings.TrimSpace(projectPath), "/")
	if projectPath == "" {
		return nil, errors.New("gitlab project path cannot be empty")
	}

	type repoItem struct {
		id       string
		path     string
		location string
	}
	var repos []repoItem
	var repoCursor *string
	seenRepoCursors := make(map[string]bool)
	for page := 1; ; page++ {
		raw, err := client.DoGraphQL(ctx, gitlabListReposQuery, map[string]interface{}{
			"fullPath":   projectPath,
			"repoCursor": repoCursor,
		})
		if err != nil {
			return nil, err
		}
		var resp gitlabListReposResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, fmt.Errorf("failed to decode gitlab container repositories response: %w", err)
		}
		if len(resp.Errors) > 0 {
			return nil, fmt.Errorf("gitlab graphql error: %s", resp.Errors[0].Message)
		}
		if resp.Data.Project == nil || resp.Data.Project.ContainerRepositories == nil {
			return nil, fmt.Errorf("gitlab project %q container repositories are null or inaccessible", projectPath)
		}
		for _, r := range resp.Data.Project.ContainerRepositories.Nodes {
			if r.ID != "" && (strings.TrimSpace(r.Location) != "" || strings.TrimSpace(r.Path) != "") {
				repos = append(repos, repoItem{
					id:       r.ID,
					path:     strings.Trim(strings.TrimSpace(r.Path), "/"),
					location: strings.TrimRight(strings.TrimSpace(r.Location), "/"),
				})
			}
		}
		next, hasMore, err := nextGitlabListCursor(resp.Data.Project.ContainerRepositories.PageInfo, seenRepoCursors, page, 1000)
		if err != nil {
			return nil, err
		}
		if !hasMore {
			break
		}
		repoCursor = next
	}

	seen := make(map[string]struct{})
	var images []string
	for _, repo := range repos {
		var tagCursor *string
		seenTagCursors := make(map[string]bool)
		for page := 1; ; page++ {
			raw, err := client.DoGraphQL(ctx, gitlabListRepoTagsQuery, map[string]interface{}{
				"id":        repo.id,
				"tagCursor": tagCursor,
			})
			if err != nil {
				return nil, err
			}
			var resp gitlabListRepoTagsResponse
			if err := json.Unmarshal(raw, &resp); err != nil {
				return nil, fmt.Errorf("failed to decode gitlab container tags response: %w", err)
			}
			if len(resp.Errors) > 0 {
				return nil, fmt.Errorf("gitlab graphql error: %s", resp.Errors[0].Message)
			}
			if resp.Data.ContainerRepository == nil || resp.Data.ContainerRepository.Tags == nil {
				return nil, fmt.Errorf("gitlab container repository %q (id %s) tags are null or inaccessible", repo.path, repo.id)
			}
			for _, t := range resp.Data.ContainerRepository.Tags.Nodes {
				tag := strings.TrimSpace(t.Name)
				if tag == "" {
					continue
				}
				var ref string
				if repo.location != "" {
					ref = fmt.Sprintf("%s:%s", repo.location, tag)
				} else {
					ref = fmt.Sprintf("%s/%s:%s", registryHost, repo.path, tag)
				}
				if _, dup := seen[ref]; !dup {
					seen[ref] = struct{}{}
					images = append(images, ref)
				}
			}
			next, hasMore, err := nextGitlabListCursor(resp.Data.ContainerRepository.Tags.PageInfo, seenTagCursors, page, 1000)
			if err != nil {
				return nil, err
			}
			if !hasMore {
				break
			}
			tagCursor = next
		}
	}

	sort.Strings(images)
	return images, nil
}

func nextGitlabListCursor(pageInfo gitlabPageInfo, seen map[string]bool, page, maxPages int) (*string, bool, error) {
	if !pageInfo.HasNextPage {
		return nil, false, nil
	}
	cursor := strings.TrimSpace(pageInfo.EndCursor)
	if cursor == "" {
		return nil, false, errors.New("gitlab pagination returned hasNextPage=true with empty endCursor")
	}
	if seen[cursor] {
		return nil, false, fmt.Errorf("gitlab pagination repeated cursor %q", cursor)
	}
	if page >= maxPages {
		return nil, false, fmt.Errorf("gitlab pagination exceeded %d pages", maxPages)
	}
	seen[cursor] = true
	return &cursor, true, nil
}
