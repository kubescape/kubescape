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
	// maxQuayRepositoryPages is a last-resort backstop (100 repositories per
	// page, so 10M repositories). A runaway listing is caught earlier by the
	// repeated-token and no-progress checks.
	maxQuayRepositoryPages = 100000
	// maxQuayTagPages is a last-resort backstop per repository (100 tags per
	// page, so 10M tags). A runaway listing is caught earlier by the
	// no-progress check.
	maxQuayTagPages = 100000
	// maxQuayStalledPages is how many pages in a row may add nothing new
	// before a listing counts as stuck. It tolerates a listing that moves
	// while it is read; a moving tag listing exceeds it only if at least
	// 1100 tags are pushed to the repository while it is read.
	maxQuayStalledPages = 10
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
	seenPages := make(map[string]struct{})
	seenRepos := make(map[string]struct{})
	pagesFetched := 0
	stalledRepoPages := 0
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
		newRepos := 0
		for _, r := range resp.Repositories {
			if name := strings.TrimSpace(r.Name); name != "" {
				if _, dup := seenRepos[name]; !dup {
					seenRepos[name] = struct{}{}
					repos = append(repos, name)
					newRepos++
				}
			}
		}
		pagesFetched++
		var more bool
		nextPage, stalledRepoPages, more, err = nextQuayRepositoryPage(resp.NextPage, seenPages, newRepos, stalledRepoPages, pagesFetched)
		if err != nil {
			return nil, err
		}
		if !more {
			break
		}
	}

	seen := make(map[string]struct{})
	var images []string
	for _, repo := range repos {
		if !filters.MatchesPackage(repo) {
			continue
		}
		seenTags := make(map[string]struct{}) // per repository, so it is released before the next one
		stalledTagPages := 0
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
			newTags := 0
			for _, t := range resp.Tags {
				tag := strings.TrimSpace(t.Name)
				if tag == "" {
					continue
				}
				// Count progress before filtering so a tag filter cannot make a valid page look stuck.
				if _, dup := seenTags[tag]; !dup {
					seenTags[tag] = struct{}{}
					newTags++
				}
				if !filters.MatchesTag(tag) {
					continue
				}
				ref := fmt.Sprintf("%s/%s/%s:%s", host, org, repo, tag)
				if _, dup := seen[ref]; !dup {
					seen[ref] = struct{}{}
					images = append(images, ref)
				}
			}
			var more bool
			stalledTagPages, more, err = nextQuayTagPage(repo, resp.HasAdditional, newTags, stalledTagPages, page)
			if err != nil {
				return nil, err
			}
			if !more {
				break
			}
		}
	}

	sort.Strings(images)
	return images, nil
}

// nextQuayRepositoryPage returns the next_page token to request and the
// updated count of consecutive stalled pages, or false once the listing is
// complete. A repeated token can never lead anywhere new and fails at once.
// Pages that announce another page but add no new repository should not
// happen with token paging; they are tolerated like stalled tag pages and
// fail only after more than maxQuayStalledPages in a row.
func nextQuayRepositoryPage(nextPage string, seen map[string]struct{}, newRepos, stalledPages, pagesFetched int) (string, int, bool, error) {
	if nextPage == "" {
		return "", stalledPages, false, nil
	}
	if _, exists := seen[nextPage]; exists {
		return "", stalledPages, false, fmt.Errorf("quay repository listing repeated next_page token %q", nextPage)
	}
	stalledPages = nextQuayStalledPages(stalledPages, newRepos)
	if stalledPages > maxQuayStalledPages {
		return "", stalledPages, false, fmt.Errorf("quay repository listing made no progress for %d pages (last page %d)", stalledPages, pagesFetched)
	}
	if pagesFetched >= maxQuayRepositoryPages {
		return "", stalledPages, false, fmt.Errorf("quay repository listing exceeded the %d-page safety limit", maxQuayRepositoryPages)
	}

	seen[nextPage] = struct{}{}
	return nextPage, stalledPages, true, nil
}

// nextQuayTagPage reports whether another tag page should be requested for
// repo, with the updated count of consecutive stalled pages. Quay pages
// tags by offset over newest-first tags, so pushes during the listing can
// shift already seen tags onto the next page. A page that sets
// has_additional but adds no new tag name is therefore tolerated, and the
// listing fails only after more than maxQuayStalledPages such pages in a
// row.
func nextQuayTagPage(repo string, hasAdditional bool, newTags, stalledPages, page int) (int, bool, error) {
	if !hasAdditional {
		return stalledPages, false, nil
	}
	stalledPages = nextQuayStalledPages(stalledPages, newTags)
	if stalledPages > maxQuayStalledPages {
		return stalledPages, false, fmt.Errorf("quay tag listing for %q made no progress for %d pages (last page %d)", repo, stalledPages, page)
	}
	if page >= maxQuayTagPages {
		return stalledPages, false, fmt.Errorf("quay tag listing for %q exceeded the %d-page safety limit", repo, maxQuayTagPages)
	}

	return stalledPages, true, nil
}

// nextQuayStalledPages counts a page without new items as stalled; any new
// item shows the listing still moves forward and resets the count.
func nextQuayStalledPages(stalledPages, newItems int) int {
	if newItems == 0 {
		return stalledPages + 1
	}
	return 0
}
