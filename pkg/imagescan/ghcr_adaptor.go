package imagescan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultGHCRRegistryHost  = "ghcr.io"
	defaultGHCRAPIBaseURL    = "https://api.github.com"
	defaultGHCRTimeout       = 30 * time.Second
	defaultGHCRMaxRetries    = 3
	defaultGHCRRetryBackoff  = 500 * time.Millisecond
	ghcrPerPage              = 100
	maxGHCRPaginatedPackages = 10000
	maxGHCRPaginationPages   = 10000
)

var errGHCRPaginationCeiling = fmt.Errorf("GHCR pagination exceeded %d pages", maxGHCRPaginationPages)

// GHCRIncompleteListingError identifies packages whose version listings reached
// the page limit. The image references returned with this error are incomplete.
type GHCRIncompleteListingError struct {
	Packages []string
}

func (e *GHCRIncompleteListingError) Error() string {
	return fmt.Sprintf("GHCR image listing incomplete for %s: %v", strings.Join(e.Packages, ", "), errGHCRPaginationCeiling)
}

func (e *GHCRIncompleteListingError) Unwrap() error {
	return errGHCRPaginationCeiling
}

// GHCRAdaptorConfig configures a GHCRAdaptor instance.
type GHCRAdaptorConfig struct {
	APIBaseURL                   string
	Timeout                      time.Duration
	MaxRetries                   int
	RetryBackoff                 time.Duration
	MaxResponseSize              int64
	HTTPClient                   *http.Client
	AllowInsecureHTTPCredentials bool
}

// GHCRAdaptorOption is a functional option for configuring GHCRAdaptor.
type GHCRAdaptorOption func(*GHCRAdaptorConfig)

// WithGHCRAPIBaseURL overrides the GitHub REST API base URL (useful for GHES or tests).
func WithGHCRAPIBaseURL(baseURL string) GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		c.APIBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
}

// WithGHCRTimeout sets the per-request timeout.
func WithGHCRTimeout(d time.Duration) GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		if d > 0 {
			c.Timeout = d
		}
	}
}

// WithGHCRMaxRetries sets the maximum number of retries on transient 429/5xx responses.
func WithGHCRMaxRetries(n int) GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		if n >= 0 {
			c.MaxRetries = n
		}
	}
}

// WithGHCRRetryBackoff sets the base retry backoff duration.
func WithGHCRRetryBackoff(d time.Duration) GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		if d > 0 {
			c.RetryBackoff = d
		}
	}
}

// WithGHCRMaxResponseSize sets the maximum response body size in bytes.
func WithGHCRMaxResponseSize(n int64) GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		if n > 0 {
			c.MaxResponseSize = n
		}
	}
}

// WithGHCRHTTPClient sets a custom base HTTP client.
func WithGHCRHTTPClient(client *http.Client) GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		c.HTTPClient = client
	}
}

// WithGHCRInsecureHTTPCredentials allows sending credentials over plain HTTP (for local tests only).
func WithGHCRInsecureHTTPCredentials() GHCRAdaptorOption {
	return func(c *GHCRAdaptorConfig) {
		c.AllowInsecureHTTPCredentials = true
	}
}

func defaultGHCRConfig() GHCRAdaptorConfig {
	return GHCRAdaptorConfig{
		APIBaseURL:      defaultGHCRAPIBaseURL,
		Timeout:         defaultGHCRTimeout,
		MaxRetries:      defaultGHCRMaxRetries,
		RetryBackoff:    defaultGHCRRetryBackoff,
		MaxResponseSize: maxRegistryAPIResponseBytes,
	}
}

// GHCRPackage represents a container package returned by the GitHub Packages REST API.
type GHCRPackage struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
	URL        string `json:"url"`
}

// GHCRPackageVersion represents one version of a GHCR container package.
type GHCRPackageVersion struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Metadata struct {
		PackageType string `json:"package_type"`
		Container   struct {
			Tags []string `json:"tags"`
		} `json:"container"`
	} `json:"metadata"`
}

// GHCRAdaptor enumerates container images and tags in GitHub Container Registry (ghcr.io)
// using the GitHub Packages REST API.
type GHCRAdaptor struct {
	config       GHCRAdaptorConfig
	registryHost string
	apiBaseURL   string
	token        string
	httpClient   *http.Client
	mu           sync.RWMutex
}

// NewGHCRAdaptor creates a new GHCR adaptor with optional functional configuration.
func NewGHCRAdaptor(opts ...GHCRAdaptorOption) *GHCRAdaptor {
	cfg := defaultGHCRConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &GHCRAdaptor{
		config: cfg,
	}
}

// DescribeAdaptor returns a human-readable description of the adaptor.
func (a *GHCRAdaptor) DescribeAdaptor() string {
	return "GitHub Container Registry (ghcr.io) Packages API Adaptor"
}

// Login configures the GHCR registry host, API base URL, and optional bearer token.
func (a *GHCRAdaptor) Login(ctx context.Context, registry string, credentials RegistryCredentials) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Invalidate any previous session immediately so failed re-login does not leave stale authenticated state
	a.registryHost = ""
	a.apiBaseURL = ""
	a.token = ""
	a.httpClient = nil

	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(registry) == "" {
		registry = defaultGHCRRegistryHost
	}
	_, host, err := parseRegistryHostAndScheme(registry)
	if err != nil {
		return fmt.Errorf("invalid ghcr registry: %w", err)
	}

	apiBase := a.config.APIBaseURL
	if apiBase == "" {
		apiBase = defaultGHCRAPIBaseURL
	}
	parsedAPI, err := url.Parse(apiBase)
	if err != nil || parsedAPI.Scheme == "" || parsedAPI.Host == "" {
		return errors.New("invalid ghcr api base url")
	}
	if parsedAPI.User != nil {
		return errors.New("ghcr api base url must not contain userinfo")
	}

	token := strings.TrimSpace(credentials.Token)
	if token == "" {
		token = strings.TrimSpace(credentials.Password)
	}
	effectiveCreds := credentials
	effectiveCreds.Token = token
	if err := validateRegistryLoginSecurity(parsedAPI.Scheme, host, effectiveCreds, a.config.AllowInsecureHTTPCredentials, "WithGHCRInsecureHTTPCredentials()"); err != nil {
		if strings.Contains(credentials.Authority, "@") {
			return fmt.Errorf("credentials authority does not match registry host %q", host)
		}
		return err
	}

	client := registryAPIHTTPClient(a.config.HTTPClient)

	a.registryHost = host
	a.apiBaseURL = strings.TrimRight(apiBase, "/")
	a.token = token
	a.httpClient = client
	return nil
}

// ListOrgPackages lists all container packages in a GitHub organization.
func (a *GHCRAdaptor) ListOrgPackages(ctx context.Context, org string) ([]GHCRPackage, error) {
	return a.listPackages(ctx, org, true)
}

// ListUserPackages lists all container packages owned by a GitHub user.
func (a *GHCRAdaptor) ListUserPackages(ctx context.Context, user string) ([]GHCRPackage, error) {
	return a.listPackages(ctx, user, false)
}

func (a *GHCRAdaptor) listPackages(ctx context.Context, owner string, isOrg bool) ([]GHCRPackage, error) {
	sess, err := a.sessionSnapshot()
	if err != nil {
		return nil, err
	}
	return a.listPackagesWithSession(ctx, sess, owner, isOrg)
}

func fetchGHCRPages[T any](ctx context.Context, a *GHCRAdaptor, sess ghcrSession, maxItems int, limitErrMsg string, buildPath func(page int) string) ([]T, error) {
	var all []T
	for page := 1; ; page++ {
		var batch []T
		headers, err := a.getJSONWithHeaders(ctx, sess, buildPath(page), &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < ghcrPerPage || !hasNextLink(headers.Values("Link")) {
			break
		}
		if maxItems > 0 && page*ghcrPerPage >= maxItems {
			return nil, errors.New(limitErrMsg)
		}
		if page >= maxGHCRPaginationPages {
			return all, errGHCRPaginationCeiling
		}
	}
	return all, nil
}

func (a *GHCRAdaptor) listPackagesWithSession(ctx context.Context, sess ghcrSession, owner string, isOrg bool) ([]GHCRPackage, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return nil, errors.New("ghcr owner cannot be empty")
	}
	scope := "users"
	if isOrg {
		scope = "orgs"
	}
	escapedOwner := url.PathEscape(owner)
	return fetchGHCRPages[GHCRPackage](
		ctx,
		a,
		sess,
		maxGHCRPaginatedPackages,
		fmt.Sprintf("ghcr package listing exceeded %d-package pagination limit", maxGHCRPaginatedPackages),
		func(page int) string {
			return fmt.Sprintf("/%s/%s/packages?package_type=container&per_page=%d&page=%d",
				scope, escapedOwner, ghcrPerPage, page)
		},
	)
}

func hasNextLink(linkHeaders []string) bool {
	_, ok := nextLinkURL(linkHeaders)
	return ok
}

func nextLinkURL(linkHeaders []string) (string, bool) {
	for _, header := range linkHeaders {
		for _, entry := range splitRFC8288Header(header, ',') {
			entry = strings.TrimSpace(entry)
			if !strings.HasPrefix(entry, "<") {
				continue
			}
			gtIdx := strings.IndexByte(entry, '>')
			if gtIdx <= 1 {
				continue
			}
			target := strings.TrimSpace(entry[1:gtIdx])
			if target == "" {
				continue
			}
			if hasNextRel(entry[gtIdx+1:]) {
				return target, true
			}
		}
	}
	return "", false
}

// hasNextRel reports whether a link's parameters make it the next page of the
// current response, following RFC 8288: only the first rel parameter counts
// (section 3.3), quoted values are unescaped (RFC 9110 quoted-pair), and a link
// with a non-empty anchor describes another context (section 3.2), so it is
// not pagination for this response.
func hasNextRel(paramsPart string) bool {
	var rel string
	relSeen := false
	for _, param := range splitRFC8288Header(paramsPart, ';') {
		name, rawVal, ok := strings.Cut(param, "=")
		if !ok {
			continue
		}
		val := unquoteRFC8288(strings.TrimSpace(rawVal))
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "anchor":
			if val != "" {
				return false
			}
		case "rel":
			if !relSeen {
				rel, relSeen = val, true
			}
		}
	}
	for _, r := range strings.Fields(rel) {
		if strings.EqualFold(r, "next") {
			return true
		}
	}
	return false
}

// unquoteRFC8288 returns a parameter value without its quotes, turning each
// quoted-pair (a backslash and the character after it) into that character.
// An unquoted token is returned as is.
func unquoteRFC8288(val string) string {
	if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
		return val
	}
	inner := val[1 : len(val)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

func splitRFC8288Header(s string, sep byte) []string {
	var parts []string
	start := 0
	inAngles := false
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		switch c {
		case '"':
			if !inAngles {
				inQuotes = true
			}
		case '<':
			inAngles = true
		case '>':
			inAngles = false
		case sep:
			if !inAngles {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// ListPackageVersions lists all versions for a container package.
func (a *GHCRAdaptor) ListPackageVersions(ctx context.Context, owner string, isOrg bool, pkgName string) ([]GHCRPackageVersion, error) {
	owner = strings.TrimSpace(owner)
	pkgName = strings.TrimSpace(pkgName)
	if owner == "" || pkgName == "" {
		return nil, errors.New("ghcr owner and package name are required")
	}
	sess, err := a.sessionSnapshot()
	if err != nil {
		return nil, err
	}
	useAuthUserRoute := false
	if !isOrg {
		useAuthUserRoute, err = a.isAuthenticatedUserWithSession(ctx, sess, owner)
		if err != nil {
			return nil, err
		}
	}
	versions, err := a.listPackageVersionsWithSession(ctx, sess, owner, isOrg, pkgName, useAuthUserRoute)
	if err != nil {
		return nil, err
	}
	return versions, nil
}

func (a *GHCRAdaptor) listPackageVersionsWithSession(ctx context.Context, sess ghcrSession, owner string, isOrg bool, pkgName string, useAuthUserRoute bool) ([]GHCRPackageVersion, error) {
	escapedPkg := url.PathEscape(pkgName)
	escapedOwner := url.PathEscape(owner)
	scope := "users"
	if isOrg {
		scope = "orgs"
	}
	// GitHub's package-version API specifies per_page without a 10,000-item cap,
	// so pagination stops on a short page, when Link lacks rel="next", or at the page ceiling.
	return fetchGHCRPages[GHCRPackageVersion](ctx, a, sess, 0, "", func(page int) string {
		if useAuthUserRoute {
			return fmt.Sprintf("/user/packages/container/%s/versions?per_page=%d&page=%d",
				escapedPkg, ghcrPerPage, page)
		}
		return fmt.Sprintf("/%s/%s/packages/container/%s/versions?per_page=%d&page=%d",
			scope, escapedOwner, escapedPkg, ghcrPerPage, page)
	})
}

func (a *GHCRAdaptor) isAuthenticatedUserWithSession(ctx context.Context, sess ghcrSession, owner string) (bool, error) {
	if sess.token == "" {
		return false, nil
	}
	var user struct {
		Login string `json:"login"`
	}
	if err := a.getJSONWithSession(ctx, sess, "/user", &user); err != nil {
		if isGHCRAccessDenied(err) {
			return false, nil
		}
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(user.Login), strings.TrimSpace(owner)), nil
}

// ListImages enumerates all tagged container image references (e.g. ghcr.io/org/pkg:tag)
// for the given organization or user, skipping untagged versions.
// See ListImagesWithFilters for the partial result returned at the version page limit.
func (a *GHCRAdaptor) ListImages(ctx context.Context, owner string, isOrg bool) ([]string, error) {
	return a.ListImagesWithFilters(ctx, owner, isOrg, RegistryFilters{})
}

// ListImagesWithFilters enumerates tagged images matching the supplied filters.
// If a package reaches the version page limit, it returns the discovered images
// along with a GHCRIncompleteListingError.
func (a *GHCRAdaptor) ListImagesWithFilters(ctx context.Context, owner string, isOrg bool, filters RegistryFilters) ([]string, error) {
	if err := filters.Validate(); err != nil {
		return nil, err
	}

	sess, err := a.sessionSnapshot()
	if err != nil {
		return nil, err
	}

	owner = strings.ToLower(strings.TrimSpace(owner))

	pkgs, err := a.listPackagesWithSession(ctx, sess, owner, isOrg)
	if err != nil {
		return nil, err
	}

	useAuthUserRoute := false
	if !isOrg && len(pkgs) > 0 {
		useAuthUserRoute, err = a.isAuthenticatedUserWithSession(ctx, sess, owner)
		if err != nil {
			return nil, err
		}
	}

	seen := make(map[string]struct{})
	var images []string
	var incompletePackages []string
	for _, pkg := range pkgs {
		if !filters.MatchesPackage(pkg.Name) {
			continue
		}
		versions, err := a.listPackageVersionsWithSession(ctx, sess, owner, isOrg, pkg.Name, useAuthUserRoute)
		if err != nil {
			if !errors.Is(err, errGHCRPaginationCeiling) {
				return nil, err
			}
			incompletePackages = append(incompletePackages, owner+"/"+pkg.Name)
		}
		for _, ver := range versions {
			for _, tag := range ver.Metadata.Container.Tags {
				tag = strings.TrimSpace(tag)
				if tag == "" || !filters.MatchesTag(tag) {
					continue
				}
				ref := fmt.Sprintf("%s/%s/%s:%s", sess.registryHost, owner, pkg.Name, tag)
				if _, exists := seen[ref]; !exists {
					seen[ref] = struct{}{}
					images = append(images, ref)
				}
			}
		}
	}
	sort.Strings(images)
	if len(incompletePackages) > 0 {
		sort.Strings(incompletePackages)
		return images, &GHCRIncompleteListingError{Packages: slices.Compact(incompletePackages)}
	}
	return images, nil
}

// Destroy releases any state held by the adaptor.
func (a *GHCRAdaptor) Destroy() error {
	a.mu.Lock()
	a.token = ""
	a.httpClient = nil
	a.mu.Unlock()
	return nil
}

type ghcrSession struct {
	registryHost string
	apiBaseURL   string
	token        string
	httpClient   *http.Client
}

func (a *GHCRAdaptor) sessionSnapshot() (ghcrSession, error) {
	a.mu.RLock()
	sess := ghcrSession{
		registryHost: a.registryHost,
		apiBaseURL:   a.apiBaseURL,
		token:        a.token,
		httpClient:   a.httpClient,
	}
	a.mu.RUnlock()
	if sess.registryHost == "" || sess.httpClient == nil || sess.apiBaseURL == "" {
		return ghcrSession{}, errors.New("ghcr client not initialized, call Login first")
	}
	return sess, nil
}

func (a *GHCRAdaptor) getJSONWithSession(ctx context.Context, sess ghcrSession, path string, out any) error {
	_, err := a.getJSONWithHeaders(ctx, sess, path, out)
	return err
}

func (a *GHCRAdaptor) getJSONWithHeaders(ctx context.Context, sess ghcrSession, path string, out any) (http.Header, error) {
	baseURL := sess.apiBaseURL
	token := sess.token
	client := sess.httpClient

	reqURL := baseURL + path
	var lastErr error
	retryAfterSlept := false
	for attempt := 0; attempt <= a.config.MaxRetries; attempt++ {
		if attempt > 0 && !retryAfterSlept {
			backoff := quayExponentialBackoff(a.config.RetryBackoff, attempt-1)
			if err := sleepWithContext(ctx, backoff); err != nil {
				return nil, err
			}
		}
		retryAfterSlept = false

		reqCtx, cancel := context.WithTimeout(ctx, a.config.Timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}

		body, readErr := readRegistryAPIResponse(resp.Body, a.config.MaxResponseSize)
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("ghcr api %s returned status %d", path, resp.StatusCode)
			if attempt < a.config.MaxRetries {
				if wait := parseRetryAfter(resp.Header.Get("Retry-After"), 0); wait > 0 {
					if err := sleepWithContext(ctx, wait); err != nil {
						return nil, err
					}
					retryAfterSlept = true
				}
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, &ghcrStatusError{status: resp.StatusCode, path: path}
		}
		if readErr != nil {
			return nil, readErr
		}
		return resp.Header, json.Unmarshal(body, out)
	}
	return nil, lastErr
}

// sleepWithContext waits for d or returns early if ctx is canceled.
func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type ghcrStatusError struct {
	status int
	path   string
}

func (e *ghcrStatusError) Error() string {
	return fmt.Sprintf("ghcr api %s returned status %d", e.path, e.status)
}

func isGHCRAccessDenied(err error) bool {
	var statusErr *ghcrStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	return statusErr.status == http.StatusForbidden ||
		statusErr.status == http.StatusNotFound
}
