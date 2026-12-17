package imagescan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
)

const (
	dockerV2PageSize = 100
	dockerV2MaxPages = 1000
)

// DockerRegistryV2Option configures a DockerRegistryV2Adaptor.
type DockerRegistryV2Option func(*DockerRegistryV2Adaptor)

// WithDockerRegistryV2InsecureHTTPCredentials allows sending credentials over plain HTTP.
func WithDockerRegistryV2InsecureHTTPCredentials() DockerRegistryV2Option {
	return func(a *DockerRegistryV2Adaptor) {
		a.allowInsecureHTTP = true
	}
}

// WithDockerRegistryV2InsecureTokenHTTP allows plain HTTP for separately trusted Bearer token realms.
func WithDockerRegistryV2InsecureTokenHTTP() DockerRegistryV2Option {
	return func(a *DockerRegistryV2Adaptor) {
		a.allowInsecureTokenHTTP = true
	}
}

// WithDockerRegistryV2TrustedTokenHosts allows Bearer token exchange with specific
// separate authentication hosts (host or host:port) in addition to the registry host.
func WithDockerRegistryV2TrustedTokenHosts(hosts ...string) DockerRegistryV2Option {
	return func(a *DockerRegistryV2Adaptor) {
		if a.trustedTokenHosts == nil {
			a.trustedTokenHosts = make(map[string]struct{})
		}
		for _, h := range hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" {
				a.trustedTokenHosts[h] = struct{}{}
			}
		}
	}
}

type dockerV2HTTPStatusError struct {
	statusCode int
	url        string
}

func (e *dockerV2HTTPStatusError) Error() string {
	return fmt.Sprintf("docker-v2 GET %s failed: HTTP %d", e.url, e.statusCode)
}

type dockerV2Session struct {
	baseURL  string
	host     string
	username string
	password string
	token    string
}

// DockerRegistryV2Adaptor lists tagged images from an OCI / Docker Registry v2 endpoint.
type DockerRegistryV2Adaptor struct {
	mu                     sync.RWMutex
	httpClient             *http.Client
	allowInsecureHTTP      bool
	allowInsecureTokenHTTP bool
	trustedTokenHosts      map[string]struct{}
	session                *dockerV2Session
	generation             uint64
}

// NewDockerRegistryV2Adaptor creates a new DockerRegistryV2Adaptor.
func NewDockerRegistryV2Adaptor(opts ...DockerRegistryV2Option) *DockerRegistryV2Adaptor {
	a := &DockerRegistryV2Adaptor{}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	a.httpClient = &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if !a.allowInsecureHTTP && req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to non-HTTPS URL %q", req.URL.String())
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return fmt.Errorf("refusing cross-host redirect to %q", req.URL.Host)
			}
			return nil
		},
	}
	return a
}

// Login validates connectivity and credentials against the registry's /v2/ endpoint.
func (a *DockerRegistryV2Adaptor) Login(ctx context.Context, registryURL string, creds RegistryCredentials) error {
	a.mu.Lock()
	a.session = nil
	a.generation++
	gen := a.generation
	a.mu.Unlock()

	raw := strings.TrimSpace(registryURL)
	if raw == "" {
		return errors.New("docker-v2 registry URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid docker-v2 registry URL %q", registryURL)
	}
	if parsed.Scheme == "http" && !a.allowInsecureHTTP {
		return fmt.Errorf("refusing to send credentials over plain HTTP to %q (use --allow-http-registry to override)", parsed.Host)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("unsupported docker-v2 scheme %q", parsed.Scheme)
	}
	if creds.Authority != "" && !strings.EqualFold(NormalizeRegistryAuthority(creds.Authority), parsed.Host) {
		return fmt.Errorf("credential authority %q does not match docker-v2 host %q", creds.Authority, parsed.Host)
	}

	sess := &dockerV2Session{
		baseURL:  parsed.Scheme + "://" + parsed.Host,
		host:     parsed.Host,
		username: creds.Username,
		password: creds.Password,
		token:    creds.Token,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sess.baseURL+"/v2/", nil)
	if err != nil {
		return err
	}
	applyDockerV2Auth(req, sess)

	resp, err := a.doWithBearerChallenge(ctx, sess, req)
	if err != nil {
		return fmt.Errorf("docker-v2 login request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("docker-v2 authentication failed: HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("docker-v2 /v2/ check failed: HTTP %d", resp.StatusCode)
	}

	a.mu.Lock()
	if a.generation != gen {
		a.mu.Unlock()
		return errors.New("docker-v2 login superseded")
	}
	a.session = sess
	a.mu.Unlock()
	return nil
}

// ListImages enumerates all tagged container image references from the registry.
func (a *DockerRegistryV2Adaptor) ListImages(ctx context.Context, namespace string) ([]string, error) {
	return a.ListImagesWithFilters(ctx, namespace, RegistryFilters{})
}

// ListImagesWithFilters enumerates tagged images matching the supplied filters.
func (a *DockerRegistryV2Adaptor) ListImagesWithFilters(ctx context.Context, namespace string, filters RegistryFilters) ([]string, error) {
	a.mu.RLock()
	sess := a.session
	a.mu.RUnlock()
	if sess == nil {
		return nil, errors.New("docker-v2 adaptor is not logged in")
	}

	if err := filters.Validate(); err != nil {
		return nil, err
	}

	ns := strings.Trim(strings.TrimSpace(namespace), "/")
	repos, err := a.listCatalog(ctx, sess)
	if err != nil {
		return nil, err
	}

	seenRepos := make(map[string]struct{})
	seen := make(map[string]struct{})
	var images []string
	for _, repo := range repos {
		repo = strings.Trim(strings.TrimSpace(repo), "/")
		if repo == "" {
			continue
		}
		if _, dup := seenRepos[repo]; dup {
			continue
		}
		seenRepos[repo] = struct{}{}
		if ns != "" && repo != ns && !strings.HasPrefix(repo, ns+"/") {
			continue
		}
		if !filters.MatchesPackage(repo) {
			continue
		}
		tags, err := a.listTags(ctx, sess, repo)
		if err != nil {
			return nil, err
		}
		for _, tag := range tags {
			tag = strings.TrimSpace(tag)
			if tag == "" || !filters.MatchesTag(tag) {
				continue
			}
			if !isValidDockerV2Tag(tag) {
				return nil, fmt.Errorf("invalid docker-v2 tag %q for repository %q", tag, repo)
			}
			if isDockerV2ArtifactTag(tag) {
				continue
			}
			ref := fmt.Sprintf("%s/%s:%s", sess.host, repo, tag)
			if _, dup := seen[ref]; !dup {
				seen[ref] = struct{}{}
				images = append(images, ref)
			}
		}
	}
	sort.Strings(images)
	return images, nil
}

func (a *DockerRegistryV2Adaptor) listCatalog(ctx context.Context, sess *dockerV2Session) ([]string, error) {
	nextURL := fmt.Sprintf("%s/v2/_catalog?n=%d", sess.baseURL, dockerV2PageSize)
	var all []string
	seen := make(map[string]struct{})
	for pageNum := 0; nextURL != ""; pageNum++ {
		if pageNum >= dockerV2MaxPages {
			return nil, fmt.Errorf("docker-v2 catalog pagination exceeded %d pages", dockerV2MaxPages)
		}
		if _, dup := seen[nextURL]; dup {
			return nil, fmt.Errorf("docker-v2 catalog pagination cycle detected at %q", nextURL)
		}
		seen[nextURL] = struct{}{}

		var page struct {
			Repositories []string `json:"repositories"`
		}
		next, err := a.doJSON(ctx, sess, nextURL, &page)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Repositories...)
		nextURL = next
	}
	return all, nil
}

func (a *DockerRegistryV2Adaptor) listTags(ctx context.Context, sess *dockerV2Session, repo string) ([]string, error) {
	if !isValidDockerV2Repo(repo) {
		return nil, fmt.Errorf("invalid docker-v2 repository name %q", repo)
	}
	nextURL := fmt.Sprintf("%s/v2/%s/tags/list?n=%d", sess.baseURL, repo, dockerV2PageSize)
	var all []string
	seen := make(map[string]struct{})
	for pageNum := 0; nextURL != ""; pageNum++ {
		if pageNum >= dockerV2MaxPages {
			return nil, fmt.Errorf("docker-v2 tags pagination exceeded %d pages", dockerV2MaxPages)
		}
		if _, dup := seen[nextURL]; dup {
			return nil, fmt.Errorf("docker-v2 tags pagination cycle detected at %q", nextURL)
		}
		seen[nextURL] = struct{}{}

		var page struct {
			Tags []string `json:"tags"`
		}
		next, err := a.doJSON(ctx, sess, nextURL, &page)
		if err != nil {
			var statusErr *dockerV2HTTPStatusError
			if pageNum == 0 && errors.As(err, &statusErr) && statusErr.statusCode == http.StatusNotFound {
				logger.L().Ctx(ctx).Warning(fmt.Sprintf("skipping docker-v2 repository %q: tags/list returned HTTP 404", repo))
				return nil, nil
			}
			return nil, err
		}
		all = append(all, page.Tags...)
		nextURL = next
	}
	return all, nil
}

func (a *DockerRegistryV2Adaptor) validateOutboundURL(sess *dockerV2Session, targetURL string) error {
	parsed, err := url.Parse(targetURL)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid docker-v2 pagination URL %q", targetURL)
	}
	if !a.allowInsecureHTTP && parsed.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS docker-v2 request to %q", targetURL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("unsupported docker-v2 scheme %q", parsed.Scheme)
	}
	if !strings.EqualFold(parsed.Host, sess.host) {
		return fmt.Errorf("refusing cross-origin docker-v2 request to %q (expected %q)", parsed.Host, sess.host)
	}
	return nil
}

func (a *DockerRegistryV2Adaptor) doJSON(ctx context.Context, sess *dockerV2Session, targetURL string, out any) (string, error) {
	if err := a.validateOutboundURL(sess, targetURL); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	applyDockerV2Auth(req, sess)

	resp, err := a.doWithBearerChallenge(ctx, sess, req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", &dockerV2HTTPStatusError{statusCode: resp.StatusCode, url: targetURL}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
		return "", fmt.Errorf("docker-v2 decode %s: %w", targetURL, err)
	}
	baseURL := resp.Request.URL
	if baseURL == nil {
		baseURL, _ = url.Parse(targetURL)
	}
	next, err := parseNextLink(baseURL, strings.Join(resp.Header.Values("Link"), ","))
	if err != nil {
		return "", err
	}
	if next != "" {
		if err := a.validateOutboundURL(sess, next); err != nil {
			return "", err
		}
	}
	return next, nil
}

func applyDockerV2Auth(req *http.Request, sess *dockerV2Session) {
	if sess.token != "" {
		req.Header.Set("Authorization", "Bearer "+sess.token)
	} else if sess.username != "" || sess.password != "" {
		req.SetBasicAuth(sess.username, sess.password)
	}
}

func (a *DockerRegistryV2Adaptor) doWithBearerChallenge(ctx context.Context, sess *dockerV2Session, req *http.Request) (*http.Response, error) {
	resp, err := a.httpClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || sess.token != "" {
		return resp, err
	}
	realm, service, scope, ok := parseBearerChallenge(resp.Header.Values("WWW-Authenticate"))
	if !ok {
		return resp, nil
	}
	_ = resp.Body.Close()

	token, err := a.exchangeBearerToken(ctx, sess, realm, service, scope)
	if err != nil {
		return nil, err
	}
	retryReq := req.Clone(ctx)
	retryReq.Header.Set("Authorization", "Bearer "+token)
	return a.httpClient.Do(retryReq)
}

func (a *DockerRegistryV2Adaptor) exchangeBearerToken(ctx context.Context, sess *dockerV2Session, realm, service, scope string) (string, error) {
	parsed, err := url.Parse(realm)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid docker-v2 bearer realm %q", realm)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("unsupported docker-v2 token scheme %q", parsed.Scheme)
	}
	isSameHost := strings.EqualFold(parsed.Host, sess.host)
	if !isSameHost {
		if _, trusted := a.trustedTokenHosts[strings.ToLower(parsed.Host)]; !trusted {
			return "", fmt.Errorf("refusing untrusted docker-v2 token realm host %q (expected %q)", parsed.Host, sess.host)
		}
		if parsed.Scheme != "https" && !a.allowInsecureTokenHTTP {
			return "", fmt.Errorf("refusing non-HTTPS docker-v2 token request to separate host %q", realm)
		}
	} else if !a.allowInsecureHTTP && parsed.Scheme != "https" {
		return "", fmt.Errorf("refusing non-HTTPS docker-v2 token request to %q", realm)
	}
	q := parsed.Query()
	if service != "" {
		q.Set("service", service)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	parsed.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", err
	}
	if sess.username != "" || sess.password != "" {
		req.SetBasicAuth(sess.username, sess.password)
	}
	tokenClient := *a.httpClient
	tokenClient.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if r.URL.Scheme != "https" {
			if strings.EqualFold(r.URL.Host, sess.host) {
				if !a.allowInsecureHTTP {
					return fmt.Errorf("refusing redirect to non-HTTPS URL %q", r.URL.String())
				}
			} else if !a.allowInsecureTokenHTTP {
				return fmt.Errorf("refusing non-HTTPS docker-v2 token redirect to separate host %q", r.URL.Host)
			}
		}
		if len(via) > 0 && !strings.EqualFold(r.URL.Host, via[0].URL.Host) {
			return fmt.Errorf("refusing cross-host redirect to %q", r.URL.Host)
		}
		return nil
	}
	resp, err := tokenClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("docker-v2 token request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("docker-v2 token request failed: HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return "", fmt.Errorf("docker-v2 decode token response: %w", err)
	}
	if tok.Token != "" {
		return tok.Token, nil
	}
	if tok.AccessToken != "" {
		return tok.AccessToken, nil
	}
	return "", errors.New("docker-v2 token response missing token")
}

func parseBearerChallenge(headers []string) (realm, service, scope string, ok bool) {
	for _, header := range headers {
		segments := splitHeaderList(header)
		for i := 0; i < len(segments); i++ {
			s := strings.TrimSpace(segments[i])
			if len(s) < len("Bearer ") || !strings.EqualFold(s[:len("Bearer ")], "Bearer ") {
				continue
			}
			var cRealm, cService, cScope string
			firstParam := strings.TrimSpace(s[len("Bearer "):])
			applyParam := func(raw string) bool {
				kv := strings.SplitN(strings.TrimSpace(raw), "=", 2)
				if len(kv) != 2 || strings.ContainsAny(strings.TrimSpace(kv[0]), " \t") {
					return false
				}
				k := strings.ToLower(strings.TrimSpace(kv[0]))
				v := unquoteHeaderParam(strings.TrimSpace(kv[1]))
				switch k {
				case "realm":
					cRealm = v
				case "service":
					cService = v
				case "scope":
					cScope = v
				}
				return true
			}
			if applyParam(firstParam) {
				for i+1 < len(segments) {
					if !applyParam(segments[i+1]) {
						break
					}
					i++
				}
			}
			if cRealm != "" {
				return cRealm, cService, cScope, true
			}
		}
	}
	return "", "", "", false
}

func unquoteHeaderParam(v string) string {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return v
	}
	inner := v[1 : len(v)-1]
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

func splitOutsideQuotes(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(c)
			continue
		}
		if c == sep && !inQuotes {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func parseNextLink(base *url.URL, linkHeader string) (string, error) {
	var parseErr error
	for _, part := range splitHeaderList(linkHeader) {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "<") {
			continue
		}
		end := strings.Index(part, ">")
		if end <= 1 {
			continue
		}
		target := part[1:end]
		paramStr := strings.TrimSpace(part[end+1:])
		isNext := false
		for _, param := range splitOutsideQuotes(paramStr, ';') {
			kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "rel") {
				relVal := unquoteHeaderParam(strings.TrimSpace(kv[1]))
				for _, tok := range strings.Fields(relVal) {
					if strings.EqualFold(tok, "next") {
						isNext = true
						break
					}
				}
			}
		}
		if !isNext {
			continue
		}
		if base == nil {
			return target, nil
		}
		relURL, err := url.Parse(target)
		if err != nil {
			if parseErr == nil {
				parseErr = fmt.Errorf("invalid docker-v2 next link %q: %w", target, err)
			}
			continue
		}
		return base.ResolveReference(relURL).String(), nil
	}
	return "", parseErr
}

var dockerV2PathComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
var dockerV2ArtifactTagPattern = regexp.MustCompile(`^sha256-[0-9a-fA-F]{64}(?:\.(?:sig|att|sbom))?$`)

func isDockerV2ArtifactTag(tag string) bool {
	return dockerV2ArtifactTagPattern.MatchString(tag)
}

func isValidDockerV2Repo(repo string) bool {
	if repo == "" || len(repo) > 255 {
		return false
	}
	for _, seg := range strings.Split(repo, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if !dockerV2PathComponent.MatchString(seg) {
			return false
		}
	}
	return true
}

func isValidDockerV2Tag(tag string) bool {
	if tag == "" || len(tag) > 128 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		isWord := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if i == 0 {
			if !isWord {
				return false
			}
			continue
		}
		if !isWord && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// splitHeaderList splits a comma-separated HTTP header value while ignoring
// commas inside double-quoted strings or <...> URI angle brackets.
func splitHeaderList(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuotes := false
	inAngles := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' && !inAngles {
			inQuotes = !inQuotes
			cur.WriteByte(c)
			continue
		}
		if !inQuotes {
			if c == '<' {
				inAngles = true
			} else if c == '>' {
				inAngles = false
			} else if c == ',' && !inAngles {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

// Destroy releases any state held by the adaptor.
func (a *DockerRegistryV2Adaptor) Destroy() error {
	a.mu.Lock()
	a.generation++
	a.session = nil
	a.mu.Unlock()
	return nil
}
