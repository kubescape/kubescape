package imagescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultDockerRegistryHost = "docker.io"
	defaultDockerAPIBaseURL   = "https://hub.docker.com"
	defaultDockerTimeout      = 30 * time.Second
	defaultDockerMaxRetries   = 3
	defaultDockerRetryBackoff = 500 * time.Millisecond
	dockerPageSize            = 100
	maxDockerPaginationPages  = 1000
)

// DockerAdaptorConfig holds configuration for DockerAdaptor.
type DockerAdaptorConfig struct {
	APIBaseURL                   string
	HTTPClient                   *http.Client
	Timeout                      time.Duration
	MaxRetries                   int
	RetryBackoff                 time.Duration
	MaxResponseSize              int64
	AllowInsecureHTTPCredentials bool
}

// DockerAdaptorOption configures DockerAdaptor.
type DockerAdaptorOption func(*DockerAdaptorConfig)

// WithDockerAPIBaseURL overrides the Docker Hub API base URL (used for testing).
func WithDockerAPIBaseURL(baseURL string) DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		c.APIBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
}

// WithDockerHTTPClient overrides the underlying HTTP client.
func WithDockerHTTPClient(client *http.Client) DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		c.HTTPClient = client
	}
}

// WithDockerTimeout sets the per-request HTTP timeout.
func WithDockerTimeout(timeout time.Duration) DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		if timeout > 0 {
			c.Timeout = timeout
		}
	}
}

// WithDockerMaxRetries sets the maximum retry attempts for 429/5xx responses.
func WithDockerMaxRetries(maxRetries int) DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		if maxRetries >= 0 {
			c.MaxRetries = maxRetries
		}
	}
}

// WithDockerRetryBackoff sets the initial exponential backoff duration.
func WithDockerRetryBackoff(backoff time.Duration) DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		if backoff > 0 {
			c.RetryBackoff = backoff
		}
	}
}

// WithDockerMaxResponseSize sets the maximum response body size in bytes.
func WithDockerMaxResponseSize(maxBytes int64) DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		if maxBytes > 0 {
			c.MaxResponseSize = maxBytes
		}
	}
}

// WithDockerInsecureHTTPCredentials allows sending credentials over plain HTTP (for local tests only).
func WithDockerInsecureHTTPCredentials() DockerAdaptorOption {
	return func(c *DockerAdaptorConfig) {
		c.AllowInsecureHTTPCredentials = true
	}
}

func defaultDockerConfig() DockerAdaptorConfig {
	return DockerAdaptorConfig{
		APIBaseURL:      defaultDockerAPIBaseURL,
		Timeout:         defaultDockerTimeout,
		MaxRetries:      defaultDockerMaxRetries,
		RetryBackoff:    defaultDockerRetryBackoff,
		MaxResponseSize: maxRegistryAPIResponseBytes,
	}
}

// DockerRepository represents a repository returned by the Docker Hub v2 API.
type DockerRepository struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	IsPrivate bool   `json:"is_private"`
}

// DockerTag represents a tag returned by the Docker Hub v2 API.
type DockerTag struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type dockerRepoListResponse struct {
	Next    string             `json:"next"`
	Results []DockerRepository `json:"results"`
}

type dockerTagListResponse struct {
	Next    string      `json:"next"`
	Results []DockerTag `json:"results"`
}

type dockerSession struct {
	registryHost string
	apiBaseURL   string
	token        string
	httpClient   *http.Client
}

// DockerAdaptor enumerates repositories and tags from Docker Hub (docker.io).
type DockerAdaptor struct {
	config       DockerAdaptorConfig
	mu           sync.RWMutex
	generation   uint64
	registryHost string
	apiBaseURL   string
	token        string
	httpClient   *http.Client
}

// NewDockerAdaptor creates a new DockerAdaptor with the given options.
func NewDockerAdaptor(opts ...DockerAdaptorOption) *DockerAdaptor {
	cfg := defaultDockerConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &DockerAdaptor{config: cfg}
}

// Login initializes the Docker Hub adaptor, validating registry/API URLs, authority, and credentials.
func (a *DockerAdaptor) Login(ctx context.Context, registry string, credentials RegistryCredentials) error {
	a.mu.Lock()
	a.generation++
	gen := a.generation
	a.registryHost = ""
	a.apiBaseURL = ""
	a.token = ""
	a.httpClient = nil
	a.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(registry) == "" {
		registry = defaultDockerRegistryHost
	}
	_, host, err := parseRegistryHostAndScheme(registry)
	if err != nil {
		return fmt.Errorf("invalid docker registry: %w", err)
	}
	if !isDockerHubHost(host) {
		return fmt.Errorf("unsupported docker registry host %q", host)
	}
	host = defaultDockerRegistryHost

	apiBase := a.config.APIBaseURL
	if apiBase == "" {
		apiBase = defaultDockerAPIBaseURL
	}
	parsedAPI, err := url.Parse(apiBase)
	if err != nil || parsedAPI.Scheme == "" || parsedAPI.Host == "" {
		return errors.New("invalid docker api base url")
	}
	if parsedAPI.User != nil {
		return errors.New("docker api base url must not contain userinfo")
	}

	token := strings.TrimSpace(credentials.Token)
	username := strings.TrimSpace(credentials.Username)
	password := strings.TrimSpace(credentials.Password)
	if token == "" {
		token = password
	}
	effectiveCreds := credentials
	effectiveCreds.Token = token
	if _, authHost, authErr := parseRegistryHostAndScheme(credentials.Authority); authErr == nil && isDockerHubHost(authHost) {
		effectiveCreds.Authority = defaultDockerRegistryHost
	}
	if err := validateRegistryLoginSecurity(parsedAPI.Scheme, host, effectiveCreds, a.config.AllowInsecureHTTPCredentials, "WithDockerInsecureHTTPCredentials()"); err != nil {
		if strings.Contains(credentials.Authority, "@") {
			return fmt.Errorf("credentials authority does not match registry host %q", host)
		}
		return err
	}

	client := registryAPIHTTPClient(a.config.HTTPClient)
	cleanBase := strings.TrimRight(apiBase, "/")

	// If username and password/token are both provided, exchange them for a Docker Hub JWT.
	if username != "" && token != "" {
		jwt, err := a.exchangeJWT(ctx, client, cleanBase, username, token)
		if err != nil {
			return err
		}
		token = jwt
	}

	a.mu.Lock()
	if a.generation != gen {
		a.mu.Unlock()
		return errors.New("docker login superseded by newer login or destroy")
	}
	a.registryHost = host
	a.apiBaseURL = cleanBase
	a.token = token
	a.httpClient = client
	a.mu.Unlock()
	return nil
}

// isDockerHubHost reports whether host is a supported Docker Hub alias.
func isDockerHubHost(host string) bool {
	switch strings.ToLower(host) {
	case "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com", "hub.docker.com":
		return true
	}
	return false
}

func (a *DockerAdaptor) exchangeJWT(ctx context.Context, client *http.Client, baseURL, username, password string) (string, error) {
	payload, err := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		return "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, a.config.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/v2/users/login", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	loginClient := *client
	origCheckRedirect := client.CheckRedirect
	loginClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 {
			initial := via[0].URL
			if !strings.EqualFold(req.URL.Scheme, initial.Scheme) || !strings.EqualFold(req.URL.Host, initial.Host) {
				return fmt.Errorf("refusing login redirect: credentials cannot leave origin %s://%s", initial.Scheme, initial.Host)
			}
		}
		if origCheckRedirect != nil {
			return origCheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}

	resp, err := loginClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("docker hub login failed: %w", err)
	}
	body, readErr := readRegistryAPIResponse(resp.Body, a.config.MaxResponseSize)
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("docker hub login returned status %d", resp.StatusCode)
	}
	if readErr != nil {
		return "", readErr
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("failed to decode docker hub login response: %w", err)
	}
	if strings.TrimSpace(out.Token) == "" {
		return "", errors.New("docker hub login returned empty token")
	}
	return out.Token, nil
}

func (a *DockerAdaptor) sessionSnapshot() (dockerSession, error) {
	a.mu.RLock()
	sess := dockerSession{
		registryHost: a.registryHost,
		apiBaseURL:   a.apiBaseURL,
		token:        a.token,
		httpClient:   a.httpClient,
	}
	a.mu.RUnlock()
	if sess.registryHost == "" || sess.httpClient == nil || sess.apiBaseURL == "" {
		return dockerSession{}, errors.New("docker client not initialized, call Login first")
	}
	return sess, nil
}

// ListRepositories lists all repositories in a Docker Hub namespace/organization.
func (a *DockerAdaptor) ListRepositories(ctx context.Context, namespace string) ([]DockerRepository, error) {
	sess, err := a.sessionSnapshot()
	if err != nil {
		return nil, err
	}
	return a.listRepositoriesWithSession(ctx, sess, namespace)
}

func (a *DockerAdaptor) listRepositoriesWithSession(ctx context.Context, sess dockerSession, namespace string) ([]DockerRepository, error) {
	namespace = strings.ToLower(strings.TrimSpace(namespace))
	if namespace == "" {
		return nil, errors.New("docker namespace cannot be empty")
	}
	var all []DockerRepository
	seenNext := make(map[string]struct{})
	for page := 1; ; page++ {
		path := fmt.Sprintf("/v2/namespaces/%s/repositories?page_size=%d&page=%d",
			url.PathEscape(namespace), dockerPageSize, page)
		var resp dockerRepoListResponse
		if err := a.getJSONWithSession(ctx, sess, path, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Results...)
		hasNext, err := nextDockerPage(resp.Next, seenNext, page, maxDockerPaginationPages, "repository")
		if err != nil {
			return nil, err
		}
		if !hasNext {
			break
		}
	}
	return all, nil
}

// ListTags lists all tags for a Docker Hub repository.
func (a *DockerAdaptor) ListTags(ctx context.Context, namespace, repo string) ([]DockerTag, error) {
	sess, err := a.sessionSnapshot()
	if err != nil {
		return nil, err
	}
	return a.listTagsWithSession(ctx, sess, namespace, repo)
}

func (a *DockerAdaptor) listTagsWithSession(ctx context.Context, sess dockerSession, namespace, repo string) ([]DockerTag, error) {
	namespace = strings.ToLower(strings.TrimSpace(namespace))
	repo = strings.TrimSpace(repo)
	if namespace == "" || repo == "" {
		return nil, errors.New("docker namespace and repository are required")
	}
	var all []DockerTag
	seenNext := make(map[string]struct{})
	for page := 1; ; page++ {
		path := fmt.Sprintf("/v2/namespaces/%s/repositories/%s/tags?page_size=%d&page=%d",
			url.PathEscape(namespace), url.PathEscape(repo), dockerPageSize, page)
		var resp dockerTagListResponse
		if err := a.getJSONWithSession(ctx, sess, path, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Results...)
		hasNext, err := nextDockerPage(resp.Next, seenNext, page, maxDockerPaginationPages, "tag")
		if err != nil {
			return nil, err
		}
		if !hasNext {
			break
		}
	}
	return all, nil
}

func nextDockerPage(next string, seen map[string]struct{}, page, maxPages int, kind string) (bool, error) {
	trimmed := strings.TrimSpace(next)
	if trimmed == "" {
		return false, nil
	}
	if _, dup := seen[trimmed]; dup {
		return false, fmt.Errorf("docker hub %s listing repeated next page %q", kind, trimmed)
	}
	if page >= maxPages {
		return false, fmt.Errorf("docker hub %s listing exceeded %d pages", kind, maxPages)
	}
	seen[trimmed] = struct{}{}
	return true, nil
}

// ListImages enumerates all tagged container image references (e.g. docker.io/library/nginx:latest)
// for the given Docker Hub namespace.
func (a *DockerAdaptor) ListImages(ctx context.Context, namespace string) ([]string, error) {
	sess, err := a.sessionSnapshot()
	if err != nil {
		return nil, err
	}
	namespace = strings.ToLower(strings.TrimSpace(namespace))

	repos, err := a.listRepositoriesWithSession(ctx, sess, namespace)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	var images []string
	for _, repo := range repos {
		repoName := strings.TrimSpace(repo.Name)
		if repoName == "" {
			continue
		}
		tags, err := a.listTagsWithSession(ctx, sess, namespace, repoName)
		if err != nil {
			return nil, err
		}
		for _, t := range tags {
			tag := strings.TrimSpace(t.Name)
			if tag == "" {
				continue
			}
			ref := fmt.Sprintf("%s/%s/%s:%s", sess.registryHost, namespace, repoName, tag)
			if _, dup := seen[ref]; !dup {
				seen[ref] = struct{}{}
				images = append(images, ref)
			}
		}
	}
	sort.Strings(images)
	return images, nil
}

// Destroy releases any state held by the adaptor.
func (a *DockerAdaptor) Destroy() error {
	a.mu.Lock()
	a.generation++
	a.registryHost = ""
	a.apiBaseURL = ""
	a.token = ""
	a.httpClient = nil
	a.mu.Unlock()
	return nil
}

func (a *DockerAdaptor) getJSONWithSession(ctx context.Context, sess dockerSession, path string, out any) error {
	reqURL := sess.apiBaseURL + path
	var lastErr error
	retryAfterSlept := false
	for attempt := 0; attempt <= a.config.MaxRetries; attempt++ {
		if attempt > 0 && !retryAfterSlept {
			backoff := quayExponentialBackoff(a.config.RetryBackoff, attempt-1)
			if err := sleepWithContext(ctx, backoff); err != nil {
				return err
			}
		}
		retryAfterSlept = false

		reqCtx, cancel := context.WithTimeout(ctx, a.config.Timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Accept", "application/json")
		if sess.token != "" {
			req.Header.Set("Authorization", "Bearer "+sess.token)
		}

		resp, err := sess.httpClient.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}

		body, readErr := readRegistryAPIResponse(resp.Body, a.config.MaxResponseSize)
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("docker hub api %s returned status %d", path, resp.StatusCode)
			if retryAfter := resp.Header.Get("Retry-After"); attempt < a.config.MaxRetries && retryAfter != "" {
				if wait := parseRetryAfter(retryAfter, 0); wait > 0 {
					if err := sleepWithContext(ctx, wait); err != nil {
						return err
					}
					retryAfterSlept = true
				}
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("docker hub api %s returned status %d", path, resp.StatusCode)
		}
		if readErr != nil {
			return readErr
		}
		return json.Unmarshal(body, out)
	}
	return lastErr
}
