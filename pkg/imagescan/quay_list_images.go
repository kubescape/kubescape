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

type quayRepoListResponse struct {
	Repositories []struct {
		Name string `json:"name"`
	} `json:"repositories"`
	NextPage string `json:"next_page"`
}

type quayTagListResponse struct {
	Tags []struct {
		Name string `json:"name"`
	} `json:"tags"`
	HasAdditional bool `json:"has_additional"`
}

// ListImages enumerates all active tagged container image references
// (e.g. quay.io/org/repo:tag) for the given Quay organization/namespace.
func (a *QuayAdaptor) ListImages(ctx context.Context, org string) ([]string, error) {
	return a.ListImagesWithFilters(ctx, org, RegistryFilters{})
}

// ListImagesWithFilters enumerates active tagged images matching the supplied filters.
func (a *QuayAdaptor) ListImagesWithFilters(ctx context.Context, org string, filters RegistryFilters) ([]string, error) {
	if err := filters.Validate(); err != nil {
		return nil, err
	}
	a.mu.RLock()
	client := a.client
	host := a.registryHost
	a.mu.RUnlock()

	if client == nil || host == "" {
		return nil, errors.New("quay client not initialized, call Login first")
	}

	wrapper, ok := client.(*quayAPIWrapper)
	if !ok {
		return nil, errors.New("quay client does not support repository enumeration")
	}

	org = strings.ToLower(strings.TrimSpace(org))
	if org == "" {
		return nil, errors.New("quay organization cannot be empty")
	}

	var repos []string
	nextPage := ""
	for {
		path := fmt.Sprintf("/api/v1/repository?namespace=%s&public=true", url.QueryEscape(org))
		if nextPage != "" {
			path += "&next_page=" + url.QueryEscape(nextPage)
		}
		body, err := wrapper.DoRequest(ctx, http.MethodGet, path)
		if err != nil {
			return nil, err
		}
		var resp quayRepoListResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("failed to decode quay repository list: %w", err)
		}
		for _, r := range resp.Repositories {
			if name := strings.TrimSpace(r.Name); name != "" {
				repos = append(repos, name)
			}
		}
		if resp.NextPage == "" {
			break
		}
		nextPage = resp.NextPage
	}

	seen := make(map[string]struct{})
	var images []string
	for _, repo := range repos {
		if !filters.MatchesPackage(repo) {
			continue
		}
		for page := 1; ; page++ {
			path := fmt.Sprintf("/api/v1/repository/%s/%s/tag/?onlyActiveTags=true&limit=100&page=%d",
				url.PathEscape(org), url.PathEscape(repo), page)
			body, err := wrapper.DoRequest(ctx, http.MethodGet, path)
			if err != nil {
				return nil, err
			}
			var resp quayTagListResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				return nil, fmt.Errorf("failed to decode quay tag list: %w", err)
			}
			for _, t := range resp.Tags {
				tag := strings.TrimSpace(t.Name)
				if tag == "" || !filters.MatchesTag(tag) {
					continue
				}
				ref := fmt.Sprintf("%s/%s/%s:%s", host, org, repo, tag)
				if _, dup := seen[ref]; !dup {
					seen[ref] = struct{}{}
					images = append(images, ref)
				}
			}
			if !resp.HasAdditional {
				break
			}
		}
	}

	sort.Strings(images)
	return images, nil
}
