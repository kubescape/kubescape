package imagescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

// GitlabAPI defines the interface for GitLab GraphQL interactions to enable mocking
type GitlabAPI interface {
	DoGraphQL(ctx context.Context, query string, variables map[string]interface{}) ([]byte, error)
}

type gitlabAPIWrapper struct {
	baseURL         string
	token           string
	httpClient      *http.Client
	maxResponseSize int64
}

func (w *gitlabAPIWrapper) DoGraphQL(ctx context.Context, query string, variables map[string]interface{}) ([]byte, error) {
	body, err := json.Marshal(map[string]interface{}{
		"query":     query,
		"variables": variables,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.baseURL+"/api/graphql", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := registryAPIHTTPClient(w.httpClient).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, err := readRegistryAPIResponse(resp.Body, w.maxResponseSize)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(bodyBytes)
		if len(snippet) > 200 {
			end := 200
			for end > 0 && !utf8.RuneStart(snippet[end]) {
				end--
			}
			snippet = snippet[:end] + "..."
		}
		return nil, fmt.Errorf("gitlab graphql api returned status %d: %s", resp.StatusCode, snippet)
	}

	return bodyBytes, nil
}

// Default active vulnerability states queried from GitLab GraphQL API.
const (
	GitlabVulnerabilityStateDetected  = "DETECTED"
	GitlabVulnerabilityStateConfirmed = "CONFIRMED"
	GitlabVulnerabilityStateResolved  = "RESOLVED"
	GitlabVulnerabilityStateDismissed = "DISMISSED"
)

var defaultGitLabVulnerabilityStates = []string{
	GitlabVulnerabilityStateDetected,
	GitlabVulnerabilityStateConfirmed,
}

// GitlabAdaptorConfig configures optional behavior for GitlabAdaptor.
type GitlabAdaptorConfig struct {
	// AllowInsecureHTTPCredentials allows transmitting credentials over plain HTTP.
	// This should only be used in local test environments.
	AllowInsecureHTTPCredentials bool
	// VulnerabilityStates restricts which GitLab vulnerability states are fetched.
	// When empty, only active states (DETECTED, CONFIRMED) are queried.
	VulnerabilityStates []string
}

// GitlabAdaptorOption configures optional settings on GitlabAdaptor.
type GitlabAdaptorOption func(*GitlabAdaptorConfig)

// WithGitlabInsecureHTTPCredentials allows transmitting credentials over plain HTTP (e.g. for local test environments).
func WithGitlabInsecureHTTPCredentials() GitlabAdaptorOption {
	return func(c *GitlabAdaptorConfig) {
		c.AllowInsecureHTTPCredentials = true
	}
}

// WithGitlabVulnerabilityStates overrides the GitLab vulnerability states queried by GetImagesVulnerabilities.
// Empty values are ignored; if no non-empty states are provided, the default active states (DETECTED, CONFIRMED) are used.
func WithGitlabVulnerabilityStates(states ...string) GitlabAdaptorOption {
	return func(c *GitlabAdaptorConfig) {
		normalized := make([]string, 0, len(states))
		for _, s := range states {
			trimmed := strings.ToUpper(strings.TrimSpace(s))
			if trimmed != "" && !slices.Contains(normalized, trimmed) {
				normalized = append(normalized, trimmed)
			}
		}
		c.VulnerabilityStates = normalized
	}
}

// GitlabAdaptor implements IContainerImageVulnerabilityAdaptor for GitLab Container Registry.
type GitlabAdaptor struct {
	config GitlabAdaptorConfig
	client GitlabAPI
	mu     sync.RWMutex
}

// NewGitlabAdaptor creates a new GitLab adaptor instance.
func NewGitlabAdaptor(opts ...GitlabAdaptorOption) *GitlabAdaptor {
	var cfg GitlabAdaptorConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &GitlabAdaptor{config: cfg}
}

// Login authenticates with GitLab GraphQL API.
func (a *GitlabAdaptor) Login(ctx context.Context, registry string, credentials RegistryCredentials) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Invalidate any previous session immediately so failed re-login does not leave stale authenticated state
	a.client = nil

	trimmedCreds := credentials.Trimmed()
	if trimmedCreds.Token == "" {
		return fmt.Errorf("gitlab adaptor requires a personal or project access token; username/password is not supported for the GraphQL API")
	}

	scheme, host, err := parseRegistryHostAndScheme(registry)
	if err != nil {
		return err
	}
	if err := validateRegistryLoginSecurity(scheme, host, trimmedCreds, a.config.AllowInsecureHTTPCredentials, "WithGitlabInsecureHTTPCredentials"); err != nil {
		return err
	}

	baseURL := fmt.Sprintf("%s://%s", scheme, host)

	wrapper := &gitlabAPIWrapper{
		baseURL:         baseURL,
		token:           trimmedCreds.Token,
		httpClient:      &http.Client{Timeout: 15 * time.Second},
		maxResponseSize: maxRegistryAPIResponseBytes,
	}

	data, err := wrapper.DoGraphQL(ctx, `query { currentUser { username } }`, nil)
	if err != nil {
		return fmt.Errorf("failed to connect to gitlab graphql api at %s: %w", wrapper.baseURL, err)
	}

	var loginResp struct {
		Data struct {
			CurrentUser *struct {
				Username string `json:"username"`
			} `json:"currentUser"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if err := json.Unmarshal(data, &loginResp); err != nil {
		return fmt.Errorf("failed to parse login response: %w", err)
	}

	if len(loginResp.Errors) > 0 {
		return fmt.Errorf("graphql error during login: %s", loginResp.Errors[0].Message)
	}

	if loginResp.Data.CurrentUser == nil || loginResp.Data.CurrentUser.Username == "" {
		return fmt.Errorf("invalid token or insufficient scopes (currentUser is null)")
	}

	a.client = wrapper
	return nil
}

// DescribeAdaptor provides a string description of the adaptor for help purposes.
func (a *GitlabAdaptor) DescribeAdaptor() string {
	return "GitLab Container Registry Vulnerability Adaptor"
}

// normalizeGitLabSeverity maps GitLab severity to Kubescape severity strings
func normalizeGitLabSeverity(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "Critical"
	case "HIGH":
		return "High"
	case "MEDIUM":
		return "Medium"
	case "LOW":
		return "Low"
	case "INFO":
		return "Negligible"
	default:
		return "Unknown"
	}
}

type gitlabVulnerabilityNode struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Location    struct {
		Image string `json:"image"`
	} `json:"location"`
	Links []struct {
		URL string `json:"url"`
	} `json:"links"`
}

type gitlabGraphQLResponse struct {
	Data struct {
		Project *struct {
			Vulnerabilities *struct {
				PageInfo struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
				Nodes []gitlabVulnerabilityNode `json:"nodes"`
			} `json:"vulnerabilities"`
		} `json:"project"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
		Path    []any  `json:"path"`
	} `json:"errors"`
}

type scanCacheEntry struct {
	isAvailable bool
	err         error
}

// GetImagesScanStatus retrieves the scan status for a list of image identifiers.
func (a *GitlabAdaptor) GetImagesScanStatus(ctx context.Context, imageIDs []ContainerImageIdentifier) ([]ContainerImageScanStatus, error) {
	a.mu.RLock()
	client := a.client
	a.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("gitlab client not initialized, call login first")
	}

	var statuses []ContainerImageScanStatus
	var aggErr error
	cache := make(map[string]scanCacheEntry)
	projectCache := make(map[string]gitLabProjectResolution)

	for _, imageID := range imageIDs {
		status := ContainerImageScanStatus{
			ImageID:         imageID,
			IsScanAvailable: false,
			IsBomAvailable:  false,
		}

		fullPath, err := a.resolveRegistryProjectWithClient(ctx, client, imageID.Repository, projectCache)
		if err != nil {
			fetchErr := fmt.Errorf("failed to resolve gitlab project: %w", err)
			logger.L().Warning("image scan status error, result may be incomplete", helpers.Error(fetchErr))
			aggErr = errors.Join(aggErr, fetchErr)
			statuses = append(statuses, status)
			continue
		}

		if entry, ok := cache[fullPath]; ok {
			status.IsScanAvailable = entry.isAvailable
			if entry.err != nil {
				aggErr = errors.Join(aggErr, entry.err)
			}
			statuses = append(statuses, status)
			continue
		}

		query := `
			query($fullPath: ID!) {
				project(fullPath: $fullPath) {
					vulnerabilities(reportType: [CONTAINER_SCANNING], first: 1) {
						nodes {
							title
						}
					}
				}
			}
		`

		variables := map[string]interface{}{
			"fullPath": fullPath,
		}

		data, err := client.DoGraphQL(ctx, query, variables)
		if err != nil {
			fetchErr := fmt.Errorf("failed to query scan status for repository %s: %w", fullPath, err)
			logger.L().Warning("image scan status error, result may be incomplete", helpers.Error(fetchErr))
			cache[fullPath] = scanCacheEntry{isAvailable: false, err: fetchErr}
			aggErr = errors.Join(aggErr, fetchErr)
			statuses = append(statuses, status)
			continue
		}

		var resp gitlabGraphQLResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			fetchErr := fmt.Errorf("failed to parse scan status payload: %w", err)
			logger.L().Warning("image scan status error, result may be incomplete", helpers.Error(fetchErr))
			cache[fullPath] = scanCacheEntry{isAvailable: false, err: fetchErr}
			aggErr = errors.Join(aggErr, fetchErr)
			statuses = append(statuses, status)
			continue
		}

		if len(resp.Errors) > 0 {
			fetchErr := fmt.Errorf("graphql error: %s", resp.Errors[0].Message)
			logger.L().Warning("image scan status error, result may be incomplete", helpers.Error(fetchErr))
			cache[fullPath] = scanCacheEntry{isAvailable: false, err: fetchErr}
			aggErr = errors.Join(aggErr, fetchErr)
			statuses = append(statuses, status)
			continue
		}

		if resp.Data.Project == nil {
			fetchErr := fmt.Errorf("project not found or permission denied (project is null)")
			logger.L().Warning("image scan status error, result may be incomplete", helpers.Error(fetchErr))
			cache[fullPath] = scanCacheEntry{isAvailable: false, err: fetchErr}
			aggErr = errors.Join(aggErr, fetchErr)
			statuses = append(statuses, status)
			continue
		}

		if resp.Data.Project.Vulnerabilities == nil {
			fetchErr := fmt.Errorf("missing vulnerability connection for repository %s", fullPath)
			cache[fullPath] = scanCacheEntry{err: fetchErr}
			aggErr = errors.Join(aggErr, fetchErr)
			statuses = append(statuses, status)
			continue
		}

		cache[fullPath] = scanCacheEntry{isAvailable: true, err: nil}
		status.IsScanAvailable = true
		statuses = append(statuses, status)
	}

	return statuses, aggErr
}

type vulnCacheEntry struct {
	nodes []gitlabVulnerabilityNode
	err   error
}

const maxGitLabVulnerabilityPages = 1000

// A union fallback combines selected and inactive states that previously
// paginated separately, so it may need up to twice as many pages while
// remaining bounded.
const maxGitLabFallbackVulnerabilityPages = 2 * maxGitLabVulnerabilityPages

func nextGitLabVulnerabilityCursor(hasNextPage bool, endCursor string, seen map[string]struct{}, pagesFetched int) (string, bool, error) {
	return nextGitLabVulnerabilityCursorLimit(hasNextPage, endCursor, seen, pagesFetched, maxGitLabVulnerabilityPages)
}

func nextGitLabVulnerabilityCursorLimit(hasNextPage bool, endCursor string, seen map[string]struct{}, pagesFetched int, maxPages int) (string, bool, error) {
	if !hasNextPage {
		return "", false, nil
	}
	if endCursor == "" {
		return "", false, fmt.Errorf("gitlab vulnerability pagination reported another page without an end cursor")
	}
	if _, exists := seen[endCursor]; exists {
		return "", false, fmt.Errorf("gitlab vulnerability pagination repeated cursor %q", endCursor)
	}
	if pagesFetched >= maxPages {
		return "", false, fmt.Errorf("gitlab vulnerability pagination exceeded the %d-page safety limit", maxPages)
	}

	seen[endCursor] = struct{}{}
	return endCursor, true, nil
}

// imageMatches provides a boundary-safe match for the image location.
func imageMatches(locationImage string, imageID ContainerImageIdentifier) bool {
	return gitLabLocationMatches(locationImage, imageID)
}

func (a *GitlabAdaptor) vulnerabilityStates() []string {
	if len(a.config.VulnerabilityStates) == 0 {
		return slices.Clone(defaultGitLabVulnerabilityStates)
	}
	return slices.Clone(a.config.VulnerabilityStates)
}

func inactiveGitLabVulnerabilityStates(active []string) []string {
	var missing []string
	for _, candidate := range []string{GitlabVulnerabilityStateResolved, GitlabVulnerabilityStateDismissed} {
		if !slices.Contains(active, candidate) {
			missing = append(missing, candidate)
		}
	}
	return missing
}

func gitLabDuplicateVulnerabilityIDError(id string) error {
	return fmt.Errorf("gitlab vulnerability pagination returned duplicate vulnerability id %q, result may be unstable", id)
}

// Track the position of the first usable finding for each ID, or -1 when
// the ID has only been seen on an incomplete node.
func (r *gitlabGraphQLResponse) appendUniqueGitLabNodes(nodes []gitlabVulnerabilityNode, seen map[string]int, fallback bool) ([]gitlabVulnerabilityNode, string) {
	var duplicateID string
	requireTitle := fallback || len(r.Errors) > 0
	for _, node := range r.Data.Project.Vulnerabilities.Nodes {
		id := strings.TrimSpace(node.ID)
		hasImage := strings.TrimSpace(node.Location.Image) != ""
		hasTitle := strings.TrimSpace(node.Title) != ""
		usable := hasImage && (!requireTitle || hasTitle)
		if id != "" {
			pos, repeated := seen[id]
			if repeated && duplicateID == "" {
				duplicateID = id
			}
			if !repeated {
				seen[id] = -1
			} else if pos >= 0 {
				// An error-free active page can contain an untitled node.
				// Upgrade it only for the same image. A different image
				// needs its own record to preserve the earlier evidence.
				usable = hasImage && hasTitle && strings.TrimSpace(nodes[pos].Title) == ""
				if usable && nodes[pos].Location.Image == node.Location.Image {
					nodes[pos] = node
					continue
				}
			}
			if usable {
				seen[id] = len(nodes)
			}
		}

		if usable {
			nodes = append(nodes, node)
		} else if fallback && hasImage {
			// A missing title or repeated ID must not erase evidence for
			// this image or count a second finding for the same ID.
			nodes = append(nodes, gitlabVulnerabilityNode{Location: node.Location})
		}
	}
	return nodes, duplicateID
}

// Only finding metadata can fail independently of scan evidence and the
// pagination cursor. Unscoped errors and errors on the connection must stop it.
func (r *gitlabGraphQLResponse) onlyFindingMetadataErrors() bool {
	for _, failure := range r.Errors {
		path := failure.Path
		if len(path) < 5 || path[0] != "project" || path[1] != "vulnerabilities" || path[2] != "nodes" {
			return false
		}
		// JSON decodes a GraphQL list index into a float64.
		if index, ok := path[3].(float64); !ok || index < 0 || index != float64(int(index)) {
			return false
		}
		switch path[4] {
		case "links": // Includes nested link URLs.
		case "title", "severity", "description":
			if len(path) != 5 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (a *GitlabAdaptor) fetchGitLabVulnerabilityPages(
	ctx context.Context,
	client GitlabAPI,
	fullPath string,
	query string,
	states []string,
	maxPages int,
) ([]gitlabVulnerabilityNode, error) {
	var nodes []gitlabVulnerabilityNode
	var afterCursor string
	hasNextPage := true
	fallback := query == gitLabFallbackVulnerabilityQuery
	var fetchErr, metadataErr error
	seenCursors := make(map[string]struct{})
	seenIDs := make(map[string]int)
	pagesFetched := 0

	for hasNextPage {
		variables := map[string]interface{}{
			"fullPath": fullPath,
			"states":   states,
		}
		if afterCursor != "" {
			variables["after"] = afterCursor
		}

		data, err := client.DoGraphQL(ctx, query, variables)
		if err != nil {
			fetchErr = fmt.Errorf("failed to query vulnerabilities for repository %s: %w", fullPath, err)
			logger.L().Warning("image scan error, result may be incomplete", helpers.Error(fetchErr))
			break
		}

		var resp gitlabGraphQLResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			fetchErr = fmt.Errorf("failed to parse vulnerability payload: %w", err)
			logger.L().Warning("failed to parse vulnerability payload, result may be incomplete", helpers.Error(fetchErr))
			break
		}

		if len(resp.Errors) > 0 {
			graphqlErr := fmt.Errorf("graphql error: %s", resp.Errors[0].Message)
			logger.L().Warning("failed to fetch vulnerabilities due to graphql error, result may be incomplete", helpers.Error(graphqlErr))
			if resp.Data.Project == nil || resp.Data.Project.Vulnerabilities == nil {
				fetchErr = graphqlErr
				break
			}

			if !fallback || !resp.onlyFindingMetadataErrors() {
				fetchErr = graphqlErr
			} else if metadataErr == nil {
				// Keep the first field error even if later pages succeed or fail.
				metadataErr = graphqlErr
			}
		}

		if resp.Data.Project == nil {
			fetchErr = fmt.Errorf("project not found or permission denied (project is null)")
			logger.L().Warning("failed to fetch vulnerabilities due to missing project, result may be incomplete", helpers.Error(fetchErr))
			break
		}

		// A null connection may mean the report is inaccessible. Keep
		// earlier pages, but never silently treat it as the final page.
		if resp.Data.Project.Vulnerabilities == nil {
			fetchErr = fmt.Errorf("missing vulnerability connection for repository %s", fullPath)
			break
		}

		// A vulnerability must appear at most once in a single connection.
		// Seeing one twice across pages means pagination shifted under us, so
		// keep each unique node, stop, and report an unstable listing.
		var duplicateID string
		nodes, duplicateID = resp.appendUniqueGitLabNodes(nodes, seenIDs, fallback)
		if duplicateID != "" {
			fetchErr = errors.Join(fetchErr, gitLabDuplicateVulnerabilityIDError(duplicateID))
			logger.L().Warning("stopping unstable gitlab vulnerability pagination", helpers.Error(fetchErr))
		}
		if fetchErr != nil {
			break
		}
		pagesFetched++

		afterCursor, hasNextPage, fetchErr = nextGitLabVulnerabilityCursorLimit(
			resp.Data.Project.Vulnerabilities.PageInfo.HasNextPage,
			resp.Data.Project.Vulnerabilities.PageInfo.EndCursor,
			seenCursors,
			pagesFetched,
			maxPages,
		)
		if fetchErr != nil {
			logger.L().Warning("stopping invalid gitlab vulnerability pagination, result may be incomplete", helpers.Error(fetchErr))
			break
		}
	}

	return nodes, errors.Join(metadataErr, fetchErr)
}

const gitLabActiveVulnerabilityQuery = `
	query($fullPath: ID!, $after: String, $states: [VulnerabilityState!]) {
		project(fullPath: $fullPath) {
			vulnerabilities(reportType: [CONTAINER_SCANNING], state: $states, sort: detected_desc, after: $after) {
				pageInfo {
					hasNextPage
					endCursor
				}
				nodes {
					id
					title
					severity
					description
					location {
						... on VulnerabilityLocationContainerScanning {
							image
						}
					}
					links {
						url
					}
				}
			}
		}
	}
`

// gitLabFallbackVulnerabilityQuery fetches every relevant vulnerability state
// in one paginated connection. GitLab's GraphQL API exposes no snapshot or
// consistency token, so filtering selected and inactive states separately
// leaves a window where a state change can hide a finding from both lookups.
// One connection keeps the membership stable across those transitions.
const gitLabFallbackVulnerabilityQuery = `
	query($fullPath: ID!, $after: String, $states: [VulnerabilityState!]) {
		project(fullPath: $fullPath) {
			vulnerabilities(reportType: [CONTAINER_SCANNING], state: $states, sort: detected_desc, after: $after) {
				pageInfo {
					hasNextPage
					endCursor
				}
				nodes {
					id
					state
					title
					severity
					description
					location {
						... on VulnerabilityLocationContainerScanning {
							image
						}
					}
					links {
						url
					}
				}
			}
		}
	}
`

func gitLabUnionFallbackResults(nodes []gitlabVulnerabilityNode, selectedStates []string, imageID ContainerImageIdentifier) ([]Vulnerability, bool) {
	selected := make(map[string]struct{}, len(selectedStates))
	for _, state := range selectedStates {
		selected[strings.ToUpper(strings.TrimSpace(state))] = struct{}{}
	}

	var findingNodes []gitlabVulnerabilityNode
	scanned := false
	for _, node := range nodes {
		if !imageMatches(node.Location.Image, imageID) {
			continue
		}
		scanned = true
		state := strings.ToUpper(strings.TrimSpace(node.State))
		_, selectedState := selected[state]
		if state != "" && selectedState && strings.TrimSpace(node.Title) != "" {
			findingNodes = append(findingNodes, node)
		}
	}

	return gitLabVulnerabilitiesForImage(findingNodes, imageID), scanned
}

func gitLabVulnerabilitiesForImage(nodes []gitlabVulnerabilityNode, imageID ContainerImageIdentifier) []Vulnerability {
	vulnerabilities := []Vulnerability{}
	for _, node := range nodes {
		if !imageMatches(node.Location.Image, imageID) {
			if imageID.Tag == "" && imageID.Hash != "" && strings.Contains(node.Location.Image, imageID.Repository) {
				logger.L().Debug("skipped vulnerability because gitlab location lacked matching digest (API limitation?)", helpers.String("image", node.Location.Image), helpers.String("digest", imageID.Hash))
			}
			continue
		}

		var links []string
		for _, l := range node.Links {
			u := strings.TrimSpace(l.URL)
			if u != "" && !slices.Contains(links, u) {
				links = append(links, u)
			}
		}

		vuln := Vulnerability{
			ID:          strings.TrimSpace(node.Title),
			Severity:    normalizeGitLabSeverity(node.Severity),
			Description: node.Description,
			Links:       links,
		}
		vulnerabilities = append(vulnerabilities, vuln)
	}

	return vulnerabilities
}

// GetImagesVulnerabilities retrieves the vulnerability reports for a list of image identifiers.
func (a *GitlabAdaptor) GetImagesVulnerabilities(ctx context.Context, imageIDs []ContainerImageIdentifier) ([]ContainerImageVulnerabilityReport, error) {
	a.mu.RLock()
	client := a.client
	a.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("gitlab client not initialized, call login first")
	}

	var reports []ContainerImageVulnerabilityReport
	var aggErr error
	cache := make(map[string]vulnCacheEntry)
	fallbackCache := make(map[string]vulnCacheEntry)
	projectCache := make(map[string]gitLabProjectResolution)
	states := a.vulnerabilityStates()
	inactiveStates := inactiveGitLabVulnerabilityStates(states)
	fallbackStates := make([]string, 0, len(states)+len(inactiveStates))
	fallbackStates = append(fallbackStates, states...)
	fallbackStates = append(fallbackStates, inactiveStates...)

	for _, imageID := range imageIDs {
		report := ContainerImageVulnerabilityReport{
			ImageID:         imageID,
			Vulnerabilities: []Vulnerability{},
		}

		fullPath, err := a.resolveRegistryProjectWithClient(ctx, client, imageID.Repository, projectCache)
		if err != nil {
			fetchErr := fmt.Errorf("failed to resolve gitlab project: %w", err)
			logger.L().Warning("image scan error, result may be incomplete", helpers.Error(fetchErr))
			aggErr = errors.Join(aggErr, fetchErr)
			reports = append(reports, report)
			continue
		}

		var projectNodes []gitlabVulnerabilityNode
		var projectFetchErr error

		if entry, ok := cache[fullPath]; ok {
			projectNodes = entry.nodes
			projectFetchErr = entry.err
			if entry.err != nil {
				aggErr = errors.Join(aggErr, entry.err)
			}
		} else {
			projectNodes, projectFetchErr = a.fetchGitLabVulnerabilityPages(ctx, client, fullPath, gitLabActiveVulnerabilityQuery, states, maxGitLabVulnerabilityPages)
			cache[fullPath] = vulnCacheEntry{nodes: projectNodes, err: projectFetchErr}
			if projectFetchErr != nil {
				aggErr = errors.Join(aggErr, projectFetchErr)
			}
		}

		report.Vulnerabilities = gitLabVulnerabilitiesForImage(projectNodes, imageID)

		if len(report.Vulnerabilities) > 0 {
			report.Status = ScanStatusScanned
			if projectFetchErr != nil {
				// An unstable page can leave only scan evidence for this
				// image when the titled copy belongs to another tag.
				report.Vulnerabilities = slices.DeleteFunc(report.Vulnerabilities, func(v Vulnerability) bool {
					return v.ID == ""
				})
			}
		} else if projectFetchErr == nil && len(inactiveStates) > 0 {
			entry, ok := fallbackCache[fullPath]
			if !ok {
				nodes, err := a.fetchGitLabVulnerabilityPages(ctx, client, fullPath, gitLabFallbackVulnerabilityQuery, fallbackStates, maxGitLabFallbackVulnerabilityPages)
				entry = vulnCacheEntry{nodes: nodes, err: err}
				fallbackCache[fullPath] = entry
			}
			if entry.err != nil {
				aggErr = errors.Join(aggErr, entry.err)
			}
			findings, scanned := gitLabUnionFallbackResults(entry.nodes, states, imageID)
			if scanned {
				report.Status = ScanStatusScanned
			}
			if len(findings) > 0 {
				report.Vulnerabilities = findings
				report.Status = ScanStatusScanned
			}
		}

		reports = append(reports, report)
	}

	return reports, aggErr
}

// GetImagesInformation retrieves the BOM and manifest information for a list of image identifiers.
// Note: The GitLab GraphQL API does not expose SBOM data, so this always returns an empty BOM.
func (a *GitlabAdaptor) GetImagesInformation(ctx context.Context, imageIDs []ContainerImageIdentifier) ([]ContainerImageInformation, error) {
	a.mu.RLock()
	client := a.client
	a.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("gitlab client not initialized, call login first")
	}

	var infos []ContainerImageInformation

	for _, imageID := range imageIDs {
		info := ContainerImageInformation{
			ImageID: imageID,
			Bom:     []string{},
		}
		infos = append(infos, info)
	}

	return infos, nil
}

// Destroy cleans up any persistent resources used by the adaptor.
func (a *GitlabAdaptor) Destroy() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.client = nil
	return nil
}
