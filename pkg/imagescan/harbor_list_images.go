package imagescan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const (
	harborListPageSize = 100
	harborListMaxPages = 1000
)

type harborRepository struct {
	Name string `json:"name"`
}

type harborArtifact struct {
	Type string `json:"type"`
	Tags []struct {
		Name string `json:"name"`
	} `json:"tags"`
}

// ListImages enumerates all tagged container image references
// (e.g. harbor.example.com/project/repo:tag) for the given Harbor project.
func (a *HarborAdaptor) ListImages(ctx context.Context, project string) ([]string, error) {
	return a.ListImagesWithFilters(ctx, project, RegistryFilters{})
}

// ListImagesWithFilters enumerates tagged images matching the supplied filters.
func (a *HarborAdaptor) ListImagesWithFilters(ctx context.Context, project string, filters RegistryFilters) ([]string, error) {
	if err := filters.Validate(); err != nil {
		return nil, err
	}
	client, host, err := a.getSession()
	if err != nil {
		return nil, err
	}
	if _, err := harborRegistryAuthority(host); err != nil {
		return nil, err
	}
	_, cleanHost, err := parseRegistryHostAndScheme(host)
	if err != nil {
		return nil, err
	}
	// Registry hosts are case-insensitive, but credential authority matching on the scan path is not.
	cleanHost = strings.ToLower(cleanHost)

	project = strings.ToLower(strings.TrimSpace(project))
	if project == "" {
		return nil, errors.New("harbor project cannot be empty")
	}
	if err := validateHarborProjectName(project); err != nil {
		return nil, err
	}
	escapedProject := url.PathEscape(project)

	var repos []string
	err = listHarborPages(ctx, client, "repository list", func(page int) string {
		return fmt.Sprintf("/api/v2.0/projects/%s/repositories?page=%d&page_size=%d", escapedProject, page, harborListPageSize)
	}, func(body []byte) (int, error) {
		var resp []harborRepository
		if err := json.Unmarshal(body, &resp); err != nil {
			return 0, err
		}
		for _, r := range resp {
			repo, ok := strings.CutPrefix(strings.TrimSpace(r.Name), project+"/")
			if ok && repo != "" {
				if err := validateHarborRepositoryName(project, repo); err != nil {
					return 0, fmt.Errorf("invalid harbor repository returned by server: %w", err)
				}
				repos = append(repos, repo)
			}
		}
		return len(resp), nil
	})
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	var images []string
	for _, repo := range repos {
		if !filters.MatchesPackage(repo) {
			continue
		}
		err = listHarborPages(ctx, client, "artifact list", func(page int) string {
			return fmt.Sprintf("/api/v2.0/projects/%s/repositories/%s/artifacts?with_tag=true&page=%d&page_size=%d",
				escapedProject, harborRepositoryPathSegment(repo), page, harborListPageSize)
		}, func(body []byte) (int, error) {
			var resp []harborArtifact
			if err := json.Unmarshal(body, &resp); err != nil {
				return 0, err
			}
			for _, artifact := range resp {
				if artifact.Type != "IMAGE" {
					continue
				}
				for _, t := range artifact.Tags {
					tag := strings.TrimSpace(t.Name)
					if tag == "" {
						continue
					}
					if err := validateHarborArtifactRef(tag, false); err != nil {
						return 0, fmt.Errorf("invalid harbor tag returned by server: %w", err)
					}
					if !filters.MatchesTag(tag) {
						continue
					}
					ref := fmt.Sprintf("%s/%s/%s:%s", cleanHost, project, repo, tag)
					if _, dup := seen[ref]; !dup {
						seen[ref] = struct{}{}
						images = append(images, ref)
					}
				}
			}
			return len(resp), nil
		})
		if err != nil {
			return nil, err
		}
	}

	sort.Strings(images)
	return images, nil
}

// listHarborPages requests pages until one holds fewer than harborListPageSize
// items. decode returns the number of items on the page.
func listHarborPages(ctx context.Context, client HarborAPI, what string, pagePath func(page int) string, decode func(body []byte) (int, error)) error {
	for page := 1; page <= harborListMaxPages; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		body, err := client.DoRequest(ctx, http.MethodGet, pagePath(page))
		if err != nil {
			return err
		}
		count, err := decode(body)
		if err != nil {
			return fmt.Errorf("failed to decode harbor %s: %w", what, err)
		}
		if count < harborListPageSize {
			return nil
		}
	}
	return fmt.Errorf("harbor %s exceeded %d pages", what, harborListMaxPages)
}
