package imagescan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/adrg/xdg"
	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/grypeerr"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/dotnet"
	"github.com/anchore/grype/grype/matcher/golang"
	"github.com/anchore/grype/grype/matcher/java"
	"github.com/anchore/grype/grype/matcher/javascript"
	"github.com/anchore/grype/grype/matcher/python"
	"github.com/anchore/grype/grype/matcher/ruby"
	"github.com/anchore/grype/grype/matcher/stock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/stereoscope"
	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/image"
	stereoscopeDocker "github.com/anchore/stereoscope/pkg/image/docker"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/sourceproviders"
	"github.com/anchore/syft/syft/source/stereoscopesource"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	containerregistryV1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	containerregistryV1Types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/hashicorp/go-cleanhttp"
	"github.com/hashicorp/go-getter"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/wagoodman/go-progress"
)

const (
	defaultGrypeListingURL = "https://grype.anchore.io/databases"
	defaultDBDirName       = "grypedb"
)

// ErrVulnerabilityDBStale identifies the shared fail-closed condition returned
// by EnforceDBAge. Callers can distinguish it from one image job's failure.
var ErrVulnerabilityDBStale = errors.New("vulnerability DB is stale")

// ErrRegistryAuthorityMissing is returned when workload image credentials omit a registry authority.
var ErrRegistryAuthorityMissing = errors.New("registry credentials for --scan-images require registry authority")

// RedactDBURLCredentials strips embedded userinfo from a custom database URL
// and conservatively masks opaque or unparseable inputs so credentials are never
// emitted to logs or error messages.
func RedactDBURLCredentials(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "<redacted>"
	}
	if u.Opaque != "" {
		if u.Scheme != "" {
			return u.Scheme + ":<redacted>"
		}
		return "<redacted>"
	}
	if u.Scheme != "" || strings.HasPrefix(trimmed, "//") {
		if hasHiddenDBURLUserinfo(trimmed, u) {
			// Drop everything from "//" through the last '@'.
			prefix, rest, _ := strings.Cut(trimmed, "//")
			return prefix + "//" + rest[strings.LastIndex(rest, "@")+1:]
		}
		cloned := *u
		cloned.User = nil
		return cloned.String()
	}
	return "<redacted>"
}

// hasHiddenDBURLUserinfo reports whether u parsed without userinfo although an
// '@' follows "//". A raw '/', '?' or '#' in a token or password ends the
// authority early; when the text before it still parses as a host (a token
// part such as abc, or alice:123), the user name becomes the host and the
// rest of the secret moves into the path, query or fragment.
func hasHiddenDBURLUserinfo(rawURL string, u *url.URL) bool {
	if u == nil || u.User != nil {
		return false
	}
	_, rest, found := strings.Cut(rawURL, "//")
	return found && strings.Contains(rest, "@")
}

type RegistryCredentials struct {
	// RepositoryPath is the normalized pull-secret path used when selecting
	// credentials for a mapped scan. An empty path covers the whole registry.
	RepositoryPath string `json:"-" yaml:"-"`

	// TargetImage confines a CLI login to the one image without a named
	// pull secret when the same authority matches both scan attempts.
	TargetImage string `json:"-" yaml:"-"`

	Authority string
	Username  string
	Password  string
	Token     string

	// FromServiceAccount marks a pull secret that the workload does not name
	// itself. Such a credential does not replace the ones the user passed.
	FromServiceAccount bool

	// Fallback marks a login that the kubelet would not use. It is only tried
	// after every other login, including the keychain, has failed.
	Fallback bool
}

func (c RegistryCredentials) hasAuthenticator() bool {
	return strings.TrimSpace(c.Token) != "" || (strings.TrimSpace(c.Username) != "" && strings.TrimSpace(c.Password) != "")
}

// ValidateWorkloadAuthority requires explicit credentials for workload images
// to be scoped to a registry. Anonymous scans need no authority.
func (c RegistryCredentials) ValidateWorkloadAuthority() error {
	if strings.TrimSpace(c.Authority) == "" && c.hasAuthenticator() {
		return ErrRegistryAuthorityMissing
	}
	return nil
}

func (c RegistryCredentials) Trimmed() RegistryCredentials {
	return RegistryCredentials{
		Authority: strings.TrimSpace(c.Authority),
		Username:  strings.TrimSpace(c.Username),
		Password:  strings.TrimSpace(c.Password),
		Token:     strings.TrimSpace(c.Token),
	}
}

// NewDefaultDBConfig builds the Grype distribution/installation configs.
// failOnStale opts into the strict freshness gate: when an update will be
// attempted (shouldUpdate), grype's RequireUpdateCheck is enabled so a failed
// update check surfaces as a load error instead of silently serving the stale
// cache. A successful check that finds nothing newer still proceeds, leaving
// the warn-only path for genuinely stale upstream data.
func NewDefaultDBConfig(grypeURL string, skipDBUpdate bool, failOnStale bool) (distribution.Config, installation.Config, bool, error) {
	dir := filepath.Join(xdg.CacheHome, defaultDBDirName)
	finalURL := defaultGrypeListingURL

	cleanedGrypeURL := strings.TrimSpace(grypeURL)

	if cleanedGrypeURL != "" {
		safeURL := RedactDBURLCredentials(cleanedGrypeURL)
		logger.L().Info("Using custom Grype database URL", helpers.String("url", safeURL))

		if u, err := url.Parse(cleanedGrypeURL); err == nil && hasHiddenDBURLUserinfo(cleanedGrypeURL, u) {
			// The database would be fetched from the wrong host, with the
			// rest of the secret in its path, query or fragment.
			return distribution.Config{}, installation.Config{}, false, fmt.Errorf("invalid grype DB URL %q: '@' after the host; percent-encode '/', '?', '#' and '@' in its user info and path", safeURL)
		}

		parsed, err := url.ParseRequestURI(cleanedGrypeURL)
		if err != nil {
			return distribution.Config{}, installation.Config{}, false, fmt.Errorf("invalid grype DB URL %q: malformed URL", safeURL)
		}

		if parsed.Host == "" {
			return distribution.Config{}, installation.Config{}, false, fmt.Errorf("invalid grype DB URL: missing host")
		}

		if parsed.Scheme != "https" && parsed.Scheme != "http" {
			return distribution.Config{}, installation.Config{}, false, fmt.Errorf("invalid scheme: %s", parsed.Scheme)
		}

		if strings.EqualFold(parsed.Scheme, "http") && parsed.User != nil {
			return distribution.Config{}, installation.Config{}, false, errors.New("refusing to send Grype database URL credentials over plain http; use https instead")
		}

		finalURL = cleanedGrypeURL
	}

	shouldUpdate := !skipDBUpdate

	return distribution.Config{
		LatestURL:          finalURL,
		RequireUpdateCheck: shouldUpdate && failOnStale,
	}, installation.Config{
		DBRootDir: dir,
	}, shouldUpdate, nil
}

func getMatchers(useDefaultMatchers bool) []match.Matcher {
	if useDefaultMatchers {
		return matcher.NewDefaultMatchers(defaultMatcherConfig())
	}
	return matcher.NewDefaultMatchers(
		matcher.Config{
			Java: java.MatcherConfig{
				ExternalSearchConfig: java.ExternalSearchConfig{MavenBaseURL: "https://search.maven.org/solrsearch/select"},
				UseCPEs:              true,
			},
			Ruby:       ruby.MatcherConfig{UseCPEs: true},
			Python:     python.MatcherConfig{UseCPEs: true},
			Dotnet:     dotnet.MatcherConfig{UseCPEs: true},
			Javascript: javascript.MatcherConfig{UseCPEs: true},
			Golang:     golang.MatcherConfig{UseCPEs: true},
			Stock:      stock.MatcherConfig{UseCPEs: true},
		},
	)
}

func defaultMatcherConfig() matcher.Config {
	return matcher.Config{
		Java: java.MatcherConfig{
			ExternalSearchConfig: java.ExternalSearchConfig{MavenBaseURL: "https://search.maven.org/solrsearch/select"},
			UseCPEs:              false,
		},
		Ruby:       ruby.MatcherConfig{UseCPEs: false},
		Python:     python.MatcherConfig{UseCPEs: false},
		Dotnet:     dotnet.MatcherConfig{UseCPEs: false},
		Javascript: javascript.MatcherConfig{UseCPEs: false},
		Golang: golang.MatcherConfig{
			UseCPEs:                                false,
			AlwaysUseCPEForStdlib:                  true,
			AllowMainModulePseudoVersionComparison: false,
		},
		Stock: stock.MatcherConfig{UseCPEs: true},
	}
}

func validateDBLoad(loadErr error, status *vulnerability.ProviderStatus) error {
	if loadErr != nil {
		return fmt.Errorf("failed to load vulnerability db: %w", loadErr)
	}
	if status == nil {
		return fmt.Errorf("unable to determine the status of the vulnerability db")
	}
	if status.Error != nil {
		return fmt.Errorf("db could not be loaded: %w", status.Error)
	}
	return nil
}

// DefaultMaxDBAge matches grype upstream's max-allowed-built-age default (5 days).
// A successfully loaded DB older than this is usable but stale: results may miss recent CVEs.
const DefaultMaxDBAge = 5 * 24 * time.Hour

// Env vars for non-CLI paths (httphandler/MCP construct ScanInfo programmatically,
// so CLI flags never reach them).
const (
	envFailOnStaleDB = "KS_FAIL_ON_STALE_DB"
	envMaxDBAge      = "KS_MAX_DB_AGE"
)

// dbNowFunc is injectable so age-gate tests stay hermetic.
var dbNowFunc = time.Now

// CheckDBAge reports whether a loaded vulnerability DB is stale.
// It never fails: unknown (zero Built) and future Built (clock skew) yield a
// warning with stale=false. Callers decide whether stale=true is fatal.
// maxAge <= 0 selects DefaultMaxDBAge.
func CheckDBAge(status *vulnerability.ProviderStatus, maxAge time.Duration) (warn string, stale bool) {
	if status == nil {
		return "", false
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxDBAge
	}
	built := status.Built
	if built.IsZero() {
		return "vulnerability DB build time is unknown; results may miss recent CVEs", false
	}
	now := dbNowFunc().UTC()
	builtUTC := built.UTC()
	if now.Before(builtUTC) {
		return fmt.Sprintf("vulnerability DB built in the future (%s); possible clock skew, treating as fresh", builtUTC.Format(time.RFC3339)), false
	}
	age := now.Sub(builtUTC)
	if age <= maxAge {
		return "", false
	}
	days := int(age.Hours() / 24)
	return fmt.Sprintf("vulnerability DB was built %s (%d days ago), older than max allowed age %s; results may miss recent CVEs",
		builtUTC.Format("2006-01-02"), days, maxAge), true
}

// ResolveDBAgeGate merges explicit CLI values with KS_* env fallbacks using
// tri-state presence: an explicitly passed flag (even false/zero) always wins
// over the environment; the environment applies only when the flag was left
// at its default. Precedence: CLI (when set) → env → default.
// Returns the effective fail flag and max age (<=0 still means DefaultMaxDBAge;
// callers pass it straight to CheckDBAge). An unparseable env value is
// ignored (warned) rather than failing the scan.
func ResolveDBAgeGate(failFlag, failSet bool, maxAge time.Duration, maxSet bool) (bool, time.Duration) {
	fail := failFlag
	if !failSet {
		if v, ok := os.LookupEnv(envFailOnStaleDB); ok {
			if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
				fail = b
			} else {
				logger.L().Warning(fmt.Sprintf("ignoring invalid %s=%q (want bool)", envFailOnStaleDB, v))
			}
		}
	}
	if !maxSet {
		if v, ok := os.LookupEnv(envMaxDBAge); ok {
			if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil && d > 0 {
				maxAge = d
			} else {
				logger.L().Warning(fmt.Sprintf("ignoring invalid %s=%q (want positive duration like 120h)", envMaxDBAge, v))
			}
		}
	}
	return fail, maxAge
}

// EnforceDBAge warns on any stale/unknown DB and returns a fatal error only when
// the caller opted into fail-closed (failOnStale) AND the DB was loaded without
// a fresh update (shouldUpdate=false).
//
// Both failOnStale and maxAge must already be resolved (see ResolveDBAgeGate);
// this function performs no environment lookup itself.
//
// A stale DB served after a requested update means the update check succeeded
// but upstream has nothing newer — warn only, never fail. Callers running the
// strict gate pass RequireUpdateCheck through NewDefaultDBConfig, so a failed
// update check surfaces as a load error before this function is ever reached.
// Patch (always shouldUpdate=true) therefore warns but never fails. Must be
// called once per invocation right after service creation, before scanning.
func EnforceDBAge(svc *Service, shouldUpdate bool, failOnStale bool, maxAge time.Duration) error {
	if svc == nil {
		return nil
	}
	warn, stale := CheckDBAge(svc.VulnDBStatus(), maxAge)
	if warn != "" {
		if !shouldUpdate {
			logger.L().Warning(warn + " (database update was skipped — run once without --skip-db-update to refresh it)")
		} else if stale {
			logger.L().Warning(warn + " (upstream database itself appears stale — freshest available was used)")
		} else {
			logger.L().Warning(warn)
		}
	}
	if stale && failOnStale && !shouldUpdate {
		return fmt.Errorf("%w: %s (use --max-db-age to allow older databases, or refresh the DB)", ErrVulnerabilityDBStale, warn)
	}
	return nil
}

const maxInspectableAuthBodyBytes = 1 << 20

// httpsOnlyAuthTransport wraps a scanner-owned RoundTripper (never mutating
// http.DefaultTransport) and refuses any plain-HTTP request that carries
// credentials in Authorization headers, URL userinfo, query parameters, or
// OAuth form bodies (such as refresh_token / IdentityToken exchanges).
type httpsOnlyAuthTransport struct {
	base http.RoundTripper
}

func (t *httpsOnlyAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil && req.URL != nil && strings.EqualFold(req.URL.Scheme, "http") {
		if err := rejectPlainHTTPCredentials(req); err != nil {
			return nil, err
		}
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func rejectPlainHTTPCredentials(req *http.Request) error {
	if req.Header.Get("Authorization") != "" || req.URL.User != nil {
		return fmt.Errorf("refusing to send registry credentials over plain http to %s", req.URL.Host)
	}
	if hasCredentialQueryParam(req.URL.RawQuery) {
		return fmt.Errorf("refusing to send registry credentials over plain http to %s", req.URL.Host)
	}
	if req.Body != nil {
		limited := io.LimitReader(req.Body, maxInspectableAuthBodyBytes+1)
		bodyBytes, err := io.ReadAll(limited)
		_ = req.Body.Close()
		if err != nil {
			return fmt.Errorf("failed to inspect plain http request body for credentials: %w", err)
		}
		if len(bodyBytes) > maxInspectableAuthBodyBytes {
			return fmt.Errorf("refusing oversized plain http request body to %s", req.URL.Host)
		}
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
		if hasCredentialQueryParam(string(bodyBytes)) {
			return fmt.Errorf("refusing to send registry credentials over plain http to %s", req.URL.Host)
		}
	}
	return nil
}

func hasCredentialQueryParam(raw string) bool {
	if raw == "" {
		return false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		lower := strings.ToLower(raw)
		return strings.Contains(lower, "refresh_token") ||
			strings.Contains(lower, "password") ||
			strings.Contains(lower, "client_secret") ||
			strings.Contains(lower, "access_token")
	}
	for _, key := range []string{"refresh_token", "password", "client_secret", "access_token"} {
		if values.Get(key) != "" {
			return true
		}
	}
	return false
}

// NormalizeRegistryAuthority trims whitespace, strips a case-insensitive
// "https://" scheme, trailing slashes, and a trailing /v1 or /v2 API version
// path, and lowercases the result for registry authority matching. Plain
// "http://" authorities and empty/scheme-only values (such as "https://" or
// "https:///") are never stripped into an empty wildcard authority.
func NormalizeRegistryAuthority(authority string) string {
	trimmed := strings.TrimSpace(authority)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) >= len("http://") && strings.EqualFold(trimmed[:len("http://")], "http://") {
		return strings.ToLower(trimmed)
	}
	candidate := trimmed
	const httpsPrefix = "https://"
	if len(candidate) >= len(httpsPrefix) && strings.EqualFold(candidate[:len(httpsPrefix)], httpsPrefix) {
		candidate = candidate[len(httpsPrefix):]
	}
	candidate = strings.TrimRight(candidate, "/")
	if slashIdx := strings.IndexByte(candidate, '/'); slashIdx >= 0 {
		hostPart := candidate[:slashIdx]
		pathPart := strings.ToLower(candidate[slashIdx:])
		if hostPart != "" && (pathPart == "/v1" || pathPart == "/v2") {
			candidate = hostPart
		}
	}
	if candidate == "" || strings.HasPrefix(candidate, "/") {
		// Preserve non-empty malformed inputs (e.g. "https://", "https:///",
		// "https:///v1/", "/") so they cannot escalate into wildcard credentials.
		return strings.ToLower(trimmed)
	}
	return strings.ToLower(candidate)
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isExplicitLocalInputPath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, `\`) || strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, `..\`) {
		return true
	}
	if runtime.GOOS == "windows" {
		if vol := filepath.VolumeName(s); vol != "" {
			// Distinguish Windows drive paths (e.g. C:\..., C:/..., C:foo)
			// from one-letter registry hosts with a port+path (e.g. a:5000/app).
			rest := s[len(vol):]
			if len(vol) == 2 && isASCIIAlpha(vol[0]) && vol[1] == ':' {
				return rest == "" || rest[0] == '\\' || rest[0] == '/' || !strings.Contains(rest, "/")
			}
			return true
		}
	}
	return false
}

func selectorTargetsRemoteOrDaemonSource(prefix string) bool {
	if prefix == "" {
		return false
	}
	trimmed := strings.TrimSuffix(prefix, ":")
	lastColon := strings.LastIndexByte(trimmed, ':')
	inner := strings.ToLower(trimmed[lastColon+1:])
	switch inner {
	case "registry", "oci-registry", "oci-model", "pull", "docker", "podman", "containerd":
		return true
	default:
		return false
	}
}

func normalizeRegistryHostOnly(ref string) string {
	slashIdx := strings.IndexByte(ref, '/')
	if slashIdx <= 0 {
		return ref
	}
	hostSeg := ref[:slashIdx]
	if !looksLikeRegistryHost(hostSeg) {
		return ref
	}
	return strings.ToLower(hostSeg) + ref[slashIdx:]
}

func normalizeRegistryReferenceForRemote(userInput string) string {
	trimmed := strings.TrimSpace(userInput)
	if trimmed == "" {
		return userInput
	}
	return normalizeRegistryHostOnly(trimmed)
}

func peelOptionalRegistrySelector(s string) (prefix, rest string, isLocalScheme bool) {
	pos := 0
	for {
		rem := s[pos:]
		colonOffset := strings.IndexByte(rem, ':')
		if colonOffset <= 0 {
			return s[:pos], rem, false
		}
		if slashOffset := strings.IndexByte(rem[:colonOffset], '/'); slashOffset >= 0 {
			return s[:pos], rem, false
		}
		scheme := strings.ToLower(rem[:colonOffset])
		switch scheme {
		case "docker-archive", "oci-archive", "oci-dir", "dir", "file", "sbom", "purl",
			"local-file", "local-directory", "singularity", "snap":
			return "", s, true
		case "image":
			pos += colonOffset + 1
		case "docker", "podman", "containerd", "oci-registry", "oci-model", "registry", "daemon", "pull":
			prefixEnd := pos + colonOffset + 1
			return s[:prefixEnd], s[prefixEnd:], false
		default:
			return s[:pos], rem, false
		}
	}
}

func looksLikeRegistryHost(segment string) bool {
	return strings.EqualFold(segment, "localhost") || strings.ContainsAny(segment, ".:")
}

// normalizeImageRefRegistryHost lowercases only an explicit registry host
// segment in userInput so go-containerregistry and stereoscope's case-sensitive
// credential lookups match normalized authorities, while leaving repository
// paths, tags, digests, and local filesystem/archive inputs untouched.
func normalizeImageRefRegistryHost(userInput string) string {
	trimmed := strings.TrimSpace(userInput)
	if trimmed == "" {
		return userInput
	}

	prefix, rest, isLocal := peelOptionalRegistrySelector(trimmed)
	if isLocal || rest == "" || isExplicitLocalInputPath(rest) {
		return userInput
	}
	if !selectorTargetsRemoteOrDaemonSource(prefix) {
		if isExplicitLocalInputPath(trimmed) {
			return userInput
		}
		if _, err := os.Stat(trimmed); err == nil {
			return userInput
		}
		if prefix != "" {
			if _, err := os.Stat(rest); err == nil {
				return userInput
			}
		}
	}

	return prefix + normalizeRegistryHostOnly(rest)
}

func normalizeDockerHubRegistry(registry string) string {
	lower := strings.ToLower(strings.TrimSpace(registry))
	switch lower {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return "index.docker.io"
	default:
		return lower
	}
}

func sanitizeCredentialsForTransport(userInput string, creds RegistryCredentials) RegistryCredentials {
	return sanitizeCredentialsForTransportWithMode(userInput, creds, false)
}

func sanitizeCredentialsForTransportWithMode(userInput string, creds RegistryCredentials, literalImageRef bool) RegistryCredentials {
	if !creds.hasAuthenticator() {
		return creds
	}
	trimmed := creds.Trimmed()
	if strings.HasPrefix(strings.ToLower(trimmed.Authority), "http://") {
		logger.L().Warning("refusing to send registry credentials over plain http", helpers.String("authority", trimmed.Authority))
		return RegistryCredentials{}
	}
	var parseTarget string
	if literalImageRef {
		parseTarget = normalizeRegistryReferenceForRemote(userInput)
	} else {
		normalizedInput := normalizeImageRefRegistryHost(userInput)
		var isLocal bool
		_, parseTarget, isLocal = peelOptionalRegistrySelector(strings.TrimSpace(normalizedInput))
		if isLocal {
			return creds
		}
	}
	ref, err := name.ParseReference(strings.TrimSpace(parseTarget))
	if err != nil {
		return creds
	}
	targetRegistry := ref.Context().RegistryStr()
	if trimmed.Authority != "" {
		authHost := NormalizeRegistryAuthority(trimmed.Authority)
		if normalizeDockerHubRegistry(authHost) != normalizeDockerHubRegistry(targetRegistry) {
			// Credentials are scoped to a different registry than the target image.
			return RegistryCredentials{}
		}
	}
	return creds
}

var providerRegistryOptionsHook func(*image.RegistryOptions)

func extractRegistryHostFromInput(userInput string) (string, bool) {
	trimmed := strings.TrimSpace(userInput)
	if trimmed == "" || isExplicitLocalInputPath(trimmed) {
		return "", false
	}
	_, rest, isLocal := peelOptionalRegistrySelector(trimmed)
	if isLocal || rest == "" || isExplicitLocalInputPath(rest) {
		return "", false
	}
	ref, err := name.ParseReference(strings.TrimSpace(rest))
	if err != nil {
		return "", false
	}
	return ref.Context().RegistryStr(), true
}

func getRegistryOptions(creds RegistryCredentials, keychain authn.Keychain) *image.RegistryOptions {
	return getRegistryOptionsForTarget("", creds, keychain)
}

func getRegistryOptionsForTarget(userInput string, creds RegistryCredentials, keychain authn.Keychain) *image.RegistryOptions {
	var syftCreds []image.RegistryCredentials
	if creds.hasAuthenticator() {
		trimmed := creds.Trimmed()
		normAuth := NormalizeRegistryAuthority(trimmed.Authority)
		if targetHost, ok := extractRegistryHostFromInput(userInput); ok && normAuth != "" &&
			targetHost != normAuth &&
			normalizeDockerHubRegistry(NormalizeRegistryAuthority(targetHost)) == normalizeDockerHubRegistry(normAuth) {
			// Preserve the exact input registry host casing so stereoscope's case-sensitive
			// authority lookup matches without modifying userInput passed to pkg.Provide.
			syftCreds = append(syftCreds, image.RegistryCredentials{
				Authority: targetHost,
				Username:  trimmed.Username,
				Password:  trimmed.Password,
				Token:     trimmed.Token,
			})
		}
		syftCreds = append(syftCreds, image.RegistryCredentials{
			// stereoscope matches non-Docker-Hub authorities by exact equality
			// and Docker Hub aliases by lowercase host strings, so normalize
			// casing, https:// scheme, and registry API path suffixes here.
			Authority: normAuth,
			Username:  trimmed.Username,
			Password:  trimmed.Password,
			Token:     trimmed.Token,
		})
	}
	return &image.RegistryOptions{
		Credentials: syftCreds,
		// Explicit Credentials above still win per-registry (see
		// image.RegistryOptions.Authenticator). keychain is the composed,
		// build-once fallback chain from newRegistryKeychain - see its
		// docstring for the precedence within it.
		Keychain: keychain,
	}
}

func getProviderConfig(creds RegistryCredentials, sources []string, options ScanOptions, keychain authn.Keychain) pkg.ProviderConfig {
	return getProviderConfigForTarget("", creds, sources, options, keychain)
}

func getProviderConfigForTarget(userInput string, creds RegistryCredentials, sources []string, options ScanOptions, keychain authn.Keychain) pkg.ProviderConfig {
	regOpts := getRegistryOptionsForTarget(userInput, creds, keychain)
	if providerRegistryOptionsHook != nil {
		providerRegistryOptionsHook(regOpts)
	}
	pc := pkg.ProviderConfig{
		SyftProviderConfig: pkg.SyftProviderConfig{
			RegistryOptions: regOpts,
			SBOMOptions:     syft.DefaultCreateSBOMConfig(),
			Sources:         sources,
			Platform:        options.Platform,
		},
		SynthesisConfig: pkg.SynthesisConfig{
			GenerateMissingCPEs: true,
		},
	}
	return pc
}

// Service is a facade for image scanning functionality.
//
// It performs image scanning and everything needed in between.
type Service struct {
	useDefaultMatchers bool
	vp                 vulnerability.Provider
	// sources specifies allowed provider sources (nil = all providers).
	// Used by MCP server to restrict scans to remote registry providers.
	sources []string
	// dbStatus carries the loaded vulnerability DB status so scan results can
	// surface DB freshness (ProviderStatus.Built). Nil when the DB failed to load.
	dbStatus *vulnerability.ProviderStatus
	// keychain is the composed, build-once fallback used when no explicit
	// RegistryCredentials/imagePullSecret matches a registry. See
	// newRegistryKeychain for what it's composed of and in what order. It's
	// built once per Service, but that does not itself cache credentials
	// across images - each Resolve() call (once per image pull) re-runs the
	// wrapped keychain; see acrKeychainRefreshInterval's comment for why.
	keychain authn.Keychain
}

// vulnerabilityExceptionFilter is a grype ignore filter for the vulnerability IDs
// that exceptions waive.
type vulnerabilityExceptionFilter map[string]struct{}

func newVulnerabilityExceptionFilter(vulnerabilityExceptions []string) vulnerabilityExceptionFilter {
	waived := vulnerabilityExceptionFilter{}
	for _, exception := range vulnerabilityExceptions {
		if trimmed := strings.TrimSpace(exception); trimmed != "" {
			waived[trimmed] = struct{}{}
		}
	}
	return waived
}

// IgnoreMatch ignores a match whose own ID is waived, or whose related IDs are.
// Grype names a package matched through the GitHub advisory database by its GHSA
// ID and lists the CVE as related, and an exception names the CVE. A distro's
// advisory (an Oracle ELSA, an Amazon ALAS) can fix several CVEs and lists them
// all: waiving one of them says nothing about the others, so the match is ignored
// only when every CVE is waived.
func (waived vulnerabilityExceptionFilter) IgnoreMatch(m match.Match) []match.IgnoreRule {
	if _, ok := waived[m.Vulnerability.ID]; ok {
		return []match.IgnoreRule{{Vulnerability: m.Vulnerability.ID}}
	}
	var applied []match.IgnoreRule
	seen, openCVEs, cves := map[string]struct{}{}, 0, 0
	for _, related := range m.Vulnerability.RelatedVulnerabilities {
		if _, ok := seen[related.ID]; ok {
			continue
		}
		seen[related.ID] = struct{}{}
		_, isWaived := waived[related.ID]
		if isWaived {
			applied = append(applied, match.IgnoreRule{Vulnerability: related.ID, IncludeAliases: true})
		}
		if strings.HasPrefix(related.ID, "CVE-") {
			cves++
			if !isWaived {
				openCVEs++
			}
		}
	}
	if cves > 1 && openCVEs > 0 {
		return nil
	}
	return applied
}

func getIgnoredMatches(vulnerabilityExceptions []string, vp vulnerability.Provider, packages []pkg.Package, pkgContext pkg.Context, useDefaultMatchers bool) (*match.Matches, []match.IgnoredMatch, error) {
	vulnMatcher := grype.VulnerabilityMatcher{
		VulnerabilityProvider: vp,
		Matchers:              getMatchers(useDefaultMatchers),
	}

	remainingMatches, ignoredMatches, err := vulnMatcher.FindMatches(packages, pkgContext)
	if err != nil {
		if !errors.Is(err, grypeerr.ErrAboveSeverityThreshold) {
			return nil, nil, err
		}
	}

	waived := newVulnerabilityExceptionFilter(vulnerabilityExceptions)
	if len(waived) == 0 || remainingMatches == nil {
		return remainingMatches, ignoredMatches, nil
	}
	kept, excepted := match.ApplyIgnoreFilters(remainingMatches.Sorted(), waived)
	remaining := match.NewMatches(kept...)
	return &remaining, append(ignoredMatches, excepted...), nil
}

// Filter the remaining matches based on severity exceptions.
func filterMatchesBasedOnSeverity(severityExceptions []string, remainingMatches match.Matches, vp vulnerability.Provider) match.Matches {
	if len(severityExceptions) == 0 {
		return remainingMatches
	}

	filteredMatches := match.NewMatches()

	for m := range remainingMatches.Enumerate() {
		matchSeverity, isUnknown := MatchSeverity(m, vp)
		if isUnknown {
			filteredMatches.Add(m)
			continue
		}

		// Skip this match if the severity of this match is present in severityExceptions.
		excludeSeverity := false
		for _, sever := range severityExceptions {
			trimmed := strings.TrimSpace(sever)
			if trimmed == "" {
				continue
			}
			if strings.EqualFold(matchSeverity.String(), trimmed) {
				excludeSeverity = true
				break
			}
		}

		if !excludeSeverity {
			filteredMatches.Add(m)
		}
	}

	return filteredMatches
}

func (s *Service) Scan(ctx context.Context, userInput string, creds RegistryCredentials, vulnerabilityExceptions, severityExceptions []string) (*cautils.ImageScanData, error) {
	return s.ScanWithOptions(ctx, userInput, creds, vulnerabilityExceptions, severityExceptions, ScanOptions{})
}

var registryBaseTransport = func() *http.Transport {
	return http.DefaultTransport.(*http.Transport).Clone()
}

func applyRegistryTLSConfig(base *http.Transport, tlsCfg *tls.Config) {
	if base == nil || tlsCfg == nil {
		return
	}
	if base.TLSClientConfig == nil {
		base.TLSClientConfig = tlsCfg
		return
	}
	if base.TLSClientConfig.RootCAs == nil && tlsCfg.RootCAs != nil {
		base.TLSClientConfig.RootCAs = tlsCfg.RootCAs
	}
	if tlsCfg.InsecureSkipVerify {
		// Propagate caller's explicitly configured RegistryOptions.InsecureSkipTLSVerify.
		base.TLSClientConfig.InsecureSkipVerify = tlsCfg.InsecureSkipVerify
	}
	if len(base.TLSClientConfig.Certificates) == 0 && len(tlsCfg.Certificates) > 0 {
		base.TLSClientConfig.Certificates = tlsCfg.Certificates
	}
	if tlsCfg.MinVersion > base.TLSClientConfig.MinVersion {
		base.TLSClientConfig.MinVersion = tlsCfg.MinVersion
	}
}

func prepareGuardedRemoteClient(ctx context.Context, ref name.Reference, creds RegistryCredentials, keychain authn.Keychain, fetchPlatform *image.Platform) (*image.RegistryOptions, []remote.Option, http.RoundTripper, error) {
	regOpts := getRegistryOptions(creds, keychain)
	if providerRegistryOptionsHook != nil {
		providerRegistryOptionsHook(regOpts)
	}
	tlsCfg, err := regOpts.TLSConfig(ref.Context().RegistryStr())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to configure TLS transport: %w", err)
	}
	baseTransport := registryBaseTransport()
	applyRegistryTLSConfig(baseTransport, tlsCfg)
	guardedTransport := &httpsOnlyAuthTransport{base: baseTransport}

	remoteOpts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithTransport(guardedTransport),
	}
	if fetchPlatform != nil {
		remoteOpts = append(remoteOpts, remote.WithPlatform(containerregistryV1.Platform{
			OS:           fetchPlatform.OS,
			Architecture: fetchPlatform.Architecture,
			Variant:      fetchPlatform.Variant,
		}))
	}
	if auth := regOpts.Authenticator(ref.Context().RegistryStr()); auth != nil && auth != authn.Anonymous {
		remoteOpts = append(remoteOpts, remote.WithAuth(auth))
	} else if regOpts.Keychain != nil {
		remoteOpts = append(remoteOpts, remote.WithAuthFromKeychain(regOpts.Keychain))
	} else {
		remoteOpts = append(remoteOpts, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	}
	return regOpts, remoteOpts, guardedTransport, nil
}

func packagesFromSyftSBOM(srcDesc source.Description, s *sbom.SBOM) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	d := distro.FromRelease(s.Artifacts.LinuxDistribution, nil)
	pkgCatalog := removePackagesByOverlap(s.Artifacts.Packages, s.Relationships, d)
	packages := pkg.FromCollection(pkgCatalog, pkg.SynthesisConfig{
		GenerateMissingCPEs: true,
	})
	if d != nil {
		for i := range packages {
			if packages[i].Distro == nil {
				packages[i].Distro = d
			}
		}
	}
	return packages, pkg.Context{
		Source: &srcDesc,
		Distro: d,
	}, s, nil
}

// registryScan records the exact platform manifest and authenticated transport
// used for this scan. Local sources never populate it.
type registryScan struct {
	digest    string
	opts      []remote.Option
	transport http.RoundTripper
}

var hostArch = func() string {
	return runtime.GOARCH
}

// provideFromRegistryWithGuard pulls a remote registry image using a
// scanner-owned httpsOnlyAuthTransport (without mutating http.DefaultTransport)
// and catalogs packages via Syft with full context cancellation support.
func (target *registryScan) provideFromRegistryWithGuard(ctx context.Context, userInput string, creds RegistryCredentials, options ScanOptions, keychain authn.Keychain) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	return target.provideRegistryImageWithGuard(ctx, userInput, creds, options, keychain, false, false)
}

func (target *registryScan) provideRegistryImageWithGuard(ctx context.Context, userInput string, creds RegistryCredentials, options ScanOptions, keychain authn.Keychain, useHostDefaultPlatform, allowModelFallback bool) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	normalizedInput := normalizeRegistryReferenceForRemote(userInput)
	ref, err := name.ParseReference(strings.TrimSpace(normalizedInput))
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("invalid registry reference %q: %w", userInput, err)
	}

	var requiredPlatform *image.Platform
	if options.Platform != "" {
		requiredPlatform, err = image.NewPlatform(options.Platform)
		if err != nil {
			return nil, pkg.Context{}, nil, err
		}
	}
	indexSelectPlatform := requiredPlatform
	if indexSelectPlatform == nil && useHostDefaultPlatform {
		indexSelectPlatform = &image.Platform{
			Architecture: hostArch(),
			OS:           "linux",
		}
	}

	regOpts, remoteOpts, guardedTransport, err := prepareGuardedRemoteClient(ctx, ref, creds, keychain, indexSelectPlatform)
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}

	descriptor, err := remote.Get(ref, remoteOpts...)
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}
	if allowModelFallback && isOCIModelManifest(descriptor.Manifest) {
		return provideOCIModelFromDescriptorWithGuard(ctx, normalizedInput, ref, descriptor, remoteOpts)
	}

	effectivePlatform := requiredPlatform
	if effectivePlatform == nil {
		if indexSelectPlatform != nil && descriptor.MediaType.IsIndex() {
			effectivePlatform = indexSelectPlatform
		} else {
			descriptor.Platform = nil
		}
	}

	isSchema1 := false
	v1Img, err := descriptor.Image()
	if errors.Is(err, remote.ErrSchema1) &&
		(descriptor.MediaType == containerregistryV1Types.DockerManifestSchema1 || descriptor.MediaType == containerregistryV1Types.DockerManifestSchema1Signed) {
		isSchema1 = true
		descriptor.Platform = nil
		v1Img, err = descriptor.Schema1()
	}
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}
	if effectivePlatform != nil {
		var givenOS, givenArch, givenVariant string
		if isSchema1 {
			givenOS, givenArch, givenVariant = schema1IndependentPlatform(descriptor.Manifest)
		} else {
			cfgFile, cfgErr := v1Img.ConfigFile()
			if cfgErr != nil {
				return nil, pkg.Context{}, nil, fmt.Errorf("failed to get image config from registry: %w", cfgErr)
			}
			givenOS, givenArch, givenVariant = cfgFile.OS, cfgFile.Architecture, cfgFile.Variant
		}
		if err := validateRequestedPlatform(effectivePlatform, givenOS, givenArch, givenVariant); err != nil {
			return nil, pkg.Context{}, nil, err
		}
	}

	tmpDirGen := stereoscopeFile.NewTempDirGenerator("kubescape-imagescan")
	defer func() {
		_ = tmpDirGen.Cleanup()
	}()
	imageTempDir, err := tmpDirGen.NewDirectory("oci-registry-image")
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}

	repoDigest := fmt.Sprintf("%s/%s@%s", ref.Context().RegistryStr(), ref.Context().RepositoryStr(), descriptor.Digest.String())
	metadata := []image.AdditionalMetadata{
		image.WithRepoDigests(repoDigest),
	}
	if manifestBytes, mErr := v1Img.RawManifest(); mErr == nil {
		metadata = append(metadata, image.WithManifest(manifestBytes))
	}
	if effectivePlatform != nil {
		metadata = append(metadata,
			image.WithArchitecture(effectivePlatform.Architecture, effectivePlatform.Variant),
			image.WithOS(effectivePlatform.OS),
		)
	}

	img := image.New(v1Img, tmpDirGen, imageTempDir, metadata...)
	if err := img.Read(ctx); err != nil {
		return nil, pkg.Context{}, nil, err
	}

	src := stereoscopesource.New(img, stereoscopesource.ImageConfig{
		Reference:       normalizedInput,
		Platform:        effectivePlatform,
		RegistryOptions: regOpts,
	})
	defer func() {
		_ = src.Close()
	}()

	s, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}
	if s == nil {
		return nil, pkg.Context{}, nil, errors.New("no SBOM provided")
	}

	// Do not resolve the mutable tag again when looking up attestations.
	if digest, digestErr := v1Img.Digest(); digestErr == nil {
		target.digest = ref.Context().Digest(digest.String()).String()
		target.opts = remoteOpts
		target.transport = guardedTransport
	}
	return packagesFromSyftSBOM(src.Describe(), s)
}

func schema1IndependentPlatform(rawManifest []byte) (string, string, string) {
	if len(rawManifest) == 0 {
		return "", "", ""
	}
	var manifest struct {
		Architecture string `json:"architecture"`
		History      []struct {
			V1Compatibility string `json:"v1Compatibility"`
		} `json:"history"`
	}
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return "", "", ""
	}
	var osName, arch, variant string
	if len(manifest.History) > 0 && strings.TrimSpace(manifest.History[0].V1Compatibility) != "" {
		var compat struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
		}
		if err := json.Unmarshal([]byte(manifest.History[0].V1Compatibility), &compat); err != nil {
			return "", "", ""
		}
		osName = strings.TrimSpace(compat.OS)
		arch = strings.TrimSpace(compat.Architecture)
		variant = strings.TrimSpace(compat.Variant)
	}
	topArch := strings.TrimSpace(manifest.Architecture)
	if arch != "" && topArch != "" && !strings.EqualFold(arch, topArch) {
		return "", "", ""
	}
	if arch == "" {
		arch = topArch
	}
	return osName, arch, variant
}

func validateRequestedPlatform(platform *image.Platform, givenOS, givenArch, givenVariant string) error {
	if platform == nil {
		return nil
	}
	if givenArch == "" || givenOS == "" {
		return &image.ErrPlatformMismatch{
			ExpectedPlatform: platform.String(),
			Err:              fmt.Errorf("missing architecture or OS from image config when user specified platform=%q", platform.String()),
		}
	}
	platformStr := fmt.Sprintf("%s/%s", givenOS, givenArch)
	if givenVariant != "" {
		platformStr += "/" + givenVariant
	}
	actualPlatform, err := containerregistryV1.ParsePlatform(platformStr)
	if err != nil || actualPlatform == nil {
		return &image.ErrPlatformMismatch{
			ExpectedPlatform: platform.String(),
			Err:              fmt.Errorf("failed to parse platform from image config (%q): %w", platformStr, err),
		}
	}
	if actualPlatform.OS != platform.OS ||
		actualPlatform.Architecture != platform.Architecture ||
		(platform.Variant != "" && actualPlatform.Variant != platform.Variant) {
		return &image.ErrPlatformMismatch{
			ExpectedPlatform: platform.String(),
			Err:              fmt.Errorf("image platform=%q does not match user specified platform=%q", actualPlatform.String(), platform.String()),
		}
	}
	return nil
}

// removePackagesByOverlap mirrors Grype's overlap policy for explicit-source
// SBOMs so binaries whose versions prefix-match an overlapping OS package are
// filtered out before vulnerability matching.
func removePackagesByOverlap(catalog *syftPkg.Collection, relationships []artifact.Relationship, dst *distro.Distro) *syftPkg.Collection {
	byOverlap := make(map[artifact.ID]artifact.Relationship)
	for _, r := range relationships {
		if r.Type == artifact.OwnershipByFileOverlapRelationship {
			byOverlap[r.To.ID()] = r
		}
	}

	out := syftPkg.NewCollection()
	comprehensiveDistroFeed := distroFeedIsComprehensive(dst)
	for p := range catalog.Enumerate() {
		if r, ok := byOverlap[p.ID()]; ok {
			if from := catalog.Package(r.From.ID()); from != nil && excludeOverlappingPackage(comprehensiveDistroFeed, p, *from) {
				continue
			}
		}
		out.Add(p)
	}
	return out
}

func excludeOverlappingPackage(comprehensiveDistroFeed bool, p, parent syftPkg.Package) bool {
	if !strings.HasPrefix(parent.Version, p.Version) && !strings.HasPrefix(p.Version, parent.Version) {
		return false
	}
	if comprehensiveDistroFeed && isOSPackage(parent) && !isOSPackage(p) {
		return true
	}
	return p.Type == syftPkg.BinaryPkg
}

func distroFeedIsComprehensive(dst *distro.Distro) bool {
	if dst == nil || dst.Type == distro.AmazonLinux {
		return false
	}
	comprehensiveDistros := []distro.Type{
		distro.Azure,
		distro.Debian,
		distro.Mariner,
		distro.RedHat,
		distro.Ubuntu,
	}
	for _, d := range comprehensiveDistros {
		if strings.EqualFold(string(d), dst.Name()) {
			return true
		}
		for _, n := range dst.IDLike {
			if strings.EqualFold(string(d), n) {
				return true
			}
		}
	}
	return false
}

func isOSPackage(p syftPkg.Package) bool {
	switch p.Type {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg:
		return true
	default:
		return false
	}
}

var (
	cachedSyftSourceInfoOnce        sync.Once
	cachedAllSyftSourceTags         []string
	cachedNonRegSyftSources         []string
	cachedNonRegSyftSourcesWithSnap []string
	cachedNonRegPullSources         []string
	cachedNonRegImageSources        []string
)

func syftSourceInfo() (allTags, nonReg, nonRegWithSnap, nonRegPull, nonRegImage []string) {
	cachedSyftSourceInfoOnce.Do(func() {
		tagSeen := make(map[string]struct{})
		nonRegSeen := make(map[string]struct{})
		nonRegWithSnapSeen := make(map[string]struct{})
		pullSeen := make(map[string]struct{})
		imageSeen := make(map[string]struct{})
		for _, p := range sourceproviders.All("", nil) {
			name := p.Value.Name()
			isRegistry := name == image.OciRegistrySource || name == "oci-model"
			hasPullTag := false
			hasImageTag := false
			for _, tag := range p.Tags {
				if _, ok := tagSeen[tag]; !ok {
					tagSeen[tag] = struct{}{}
					cachedAllSyftSourceTags = append(cachedAllSyftSourceTags, tag)
				}
				switch tag {
				case stereoscope.RegistryTag:
					isRegistry = true
				case stereoscope.PullTag:
					hasPullTag = true
				case stereoscopesource.ImageTag:
					hasImageTag = true
				}
			}
			if isRegistry || name == image.ContainersStorageSource {
				continue
			}
			if _, ok := nonRegWithSnapSeen[name]; !ok {
				nonRegWithSnapSeen[name] = struct{}{}
				cachedNonRegSyftSourcesWithSnap = append(cachedNonRegSyftSourcesWithSnap, name)
			}
			// Exclude snap during un-targeted registry fallback so remote snapcraft.io lookups
			// don't precede registry pulls, while retaining local snap when a file exists on disk.
			if name != "snap" {
				if _, ok := nonRegSeen[name]; !ok {
					nonRegSeen[name] = struct{}{}
					cachedNonRegSyftSources = append(cachedNonRegSyftSources, name)
				}
			}
			if hasPullTag {
				if _, ok := pullSeen[name]; !ok {
					pullSeen[name] = struct{}{}
					cachedNonRegPullSources = append(cachedNonRegPullSources, name)
				}
			}
			if hasImageTag {
				if _, ok := imageSeen[name]; !ok {
					imageSeen[name] = struct{}{}
					cachedNonRegImageSources = append(cachedNonRegImageSources, name)
				}
			}
		}
	})
	return cachedAllSyftSourceTags, cachedNonRegSyftSources, cachedNonRegSyftSourcesWithSnap, cachedNonRegPullSources, cachedNonRegImageSources
}

func expandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

func hasExistingLocalRegularFile(userInput string) bool {
	expanded := expandHomePath(userInput)
	info, err := os.Stat(expanded)
	return err == nil && info.Mode().IsRegular()
}

func isExplicitGrypeLiteralInput(userInput string) bool {
	return strings.TrimSpace(userInput) == "" ||
		strings.HasPrefix(userInput, "pkg:") ||
		strings.HasPrefix(userInput, "purl:") ||
		strings.HasPrefix(userInput, "cpe:") ||
		strings.HasPrefix(userInput, "sbom:")
}

func isRecognizedImageArchiveFile(path string) bool {
	preInfo, err := os.Stat(path)
	if err != nil || !preInfo.Mode().IsRegular() {
		return false
	}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".sif") {
		return true
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() {
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}

	header := make([]byte, 512)
	n, _ := io.ReadFull(f, header)
	if n > 0 && (bytes.Contains(header[:n], []byte("SIF_MAGIC")) || bytes.HasPrefix(header[:n], []byte("#!/usr/bin/env run-singularity"))) {
		return true
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	if n >= 2 && header[0] == 0x1f && header[1] == 0x8b {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return false
		}
		defer func() {
			_ = gz.Close()
		}()
		_, err = tar.NewReader(gz).Next()
		return err == nil
	}
	_, err = tar.NewReader(f).Next()
	return err == nil
}

func shouldStopOnLocalImageProbeError(userInput string, probeErr error) bool {
	if isExplicitLocalInputPath(userInput) {
		return true
	}
	var platformErr *image.ErrPlatformMismatch
	if errors.As(probeErr, &platformErr) || errors.Is(probeErr, stereoscopeDocker.ErrMultipleManifests) {
		return true
	}
	expanded := expandHomePath(userInput)
	info, statErr := os.Stat(expanded)
	if statErr != nil {
		return false
	}
	if info.IsDir() {
		_, err := layout.FromPath(expanded)
		return err == nil
	}
	if !info.Mode().IsRegular() {
		return false
	}
	return isRecognizedImageArchiveFile(expanded)
}

func isFileBackedScheme(scheme string) bool {
	switch scheme {
	case "file", "local-file", "dir", "oci-dir", "local-directory", "oci-archive", "docker-archive", "singularity", "snap":
		return true
	default:
		return false
	}
}

func rejectNonRegularLocalTarget(p string) error {
	expanded := expandHomePath(p)
	info, err := os.Stat(expanded)
	if err != nil {
		return nil
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return fmt.Errorf("local image path %q is not a regular file or directory", p)
	}
	return nil
}

// provideWithGuard resolves PURL, CPE, SBOM, local file/archive/directory, and
// local daemon sources with unmodified userInput via pkg.Provide, while routing
// all OCI registry and OCI model pulls through transport-guarded providers so
// every HTTP request (including redirects and token exchanges) enforces
// httpsOnlyAuthTransport.
func (target *registryScan) provideWithGuard(ctx context.Context, userInput string, creds RegistryCredentials, options ScanOptions, keychain authn.Keychain) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	allTags, nonRegistrySources, nonRegistryWithSnap, nonRegistryPullSources, nonRegistryImageSources := syftSourceInfo()
	if isExplicitGrypeLiteralInput(userInput) {
		switch {
		case strings.HasPrefix(userInput, "sbom:"):
			if err := rejectNonRegularLocalTarget(strings.TrimPrefix(userInput, "sbom:")); err != nil {
				return nil, pkg.Context{}, nil, err
			}
		case strings.HasPrefix(userInput, "purl:"):
			if err := rejectNonRegularLocalTarget(strings.TrimPrefix(userInput, "purl:")); err != nil {
				return nil, pkg.Context{}, nil, err
			}
		}
		return pkg.Provide(userInput, getProviderConfigForTarget(userInput, RegistryCredentials{}, nonRegistrySources, options, nil))
	}

	schemeSource, strippedInput := stereoscope.ExtractSchemeSource(userInput, allTags...)
	switch schemeSource {
	case image.OciRegistrySource:
		return target.provideRegistryImageWithGuard(ctx, strippedInput, creds, options, keychain, true, false)
	case stereoscope.RegistryTag:
		return target.provideRegistryImageWithGuard(ctx, strippedInput, creds, options, keychain, true, true)
	case stereoscope.PullTag:
		if packages, pkgContext, syftSBOM, err := pkg.Provide(strippedInput, getProviderConfigForTarget(strippedInput, RegistryCredentials{}, nonRegistryPullSources, options, nil)); err == nil {
			return packages, pkgContext, syftSBOM, nil
		}
		return target.provideRegistryImageWithGuard(ctx, strippedInput, creds, options, keychain, true, false)
	case stereoscopesource.ImageTag:
		if err := rejectNonRegularLocalTarget(strippedInput); err != nil {
			return nil, pkg.Context{}, nil, err
		}
		packages, pkgContext, syftSBOM, err := pkg.Provide(strippedInput, getProviderConfigForTarget(strippedInput, RegistryCredentials{}, nonRegistryImageSources, options, nil))
		if err == nil {
			return packages, pkgContext, syftSBOM, nil
		}
		if shouldStopOnLocalImageProbeError(strippedInput, err) {
			return nil, pkg.Context{}, nil, err
		}
		return target.provideRegistryImageWithGuard(ctx, strippedInput, creds, options, keychain, true, false)
	case "oci-model":
		return provideOCIModelFromRegistryWithGuard(ctx, strippedInput, creds, options, keychain)
	case "":
		if err := rejectNonRegularLocalTarget(userInput); err != nil {
			return nil, pkg.Context{}, nil, err
		}
		sources := nonRegistrySources
		if hasExistingLocalRegularFile(userInput) {
			sources = nonRegistryWithSnap
		}
		// Auto-detect non-registry sources first without passing registry credentials
		// so unguarded local probes (e.g. containerd daemon) cannot transmit them
		// over plaintext HTTP, and preserve userInput verbatim for filesystem matching.
		packages, pkgContext, syftSBOM, err := pkg.Provide(userInput, getProviderConfigForTarget(userInput, RegistryCredentials{}, sources, options, nil))
		if err == nil {
			return packages, pkgContext, syftSBOM, nil
		}
		if isExplicitLocalInputPath(userInput) {
			return nil, pkg.Context{}, nil, err
		}
		if _, statErr := os.Stat(userInput); statErr == nil {
			return nil, pkg.Context{}, nil, err
		}
		return target.provideRegistryImageWithGuard(ctx, userInput, creds, options, keychain, true, true)
	default:
		if isFileBackedScheme(schemeSource) {
			if err := rejectNonRegularLocalTarget(strippedInput); err != nil {
				return nil, pkg.Context{}, nil, err
			}
		}
		// Explicit non-registry scheme (e.g., dir:, file:, docker:, podman:,
		// docker-archive:, oci-archive:, oci-dir:, snap:, containers-storage:).
		return pkg.Provide(strippedInput, getProviderConfigForTarget(strippedInput, creds, []string{schemeSource}, options, keychain))
	}
}

// ScanWithOptions scans an image using explicit source-selection options. In
// particular, Platform prevents a multi-architecture image index from silently
// resolving to the architecture of the machine running Kubescape.
func (s *Service) ScanWithOptions(ctx context.Context, userInput string, creds RegistryCredentials, vulnerabilityExceptions, severityExceptions []string, options ScanOptions) (*cautils.ImageScanData, error) {
	platform, err := NormalizePlatform(options.Platform)
	if err != nil {
		return nil, err
	}
	options.Platform = platform
	creds = sanitizeCredentialsForTransportWithMode(userInput, creds, options.LiteralImageRef)

	var (
		packages   []pkg.Package
		pkgContext pkg.Context
		syftSBOM   *sbom.SBOM
	)
	var target registryScan
	if len(s.sources) > 0 {
		packages, pkgContext, syftSBOM, err = target.provideFromRegistryWithGuard(ctx, userInput, creds, options, s.keychain)
	} else if options.LiteralImageRef {
		packages, pkgContext, syftSBOM, err = target.provideRegistryImageWithGuard(ctx, userInput, creds, options, s.keychain, true, true)
	} else {
		packages, pkgContext, syftSBOM, err = target.provideWithGuard(ctx, userInput, creds, options, s.keychain)
	}
	if err != nil {
		return nil, err
	}

	filteredMatches, ignoredMatches, err := s.MatchPackages(packages, pkgContext, vulnerabilityExceptions, severityExceptions)
	if err != nil {
		return nil, err
	}

	if options.OnMatchesReady != nil {
		options.OnMatchesReady()
	}

	var vexStatuses map[string]cautils.VexStatus
	if target.digest != "" {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		vexCtx, vexCancel, ok := vexEnrichmentContext(ctx, defaultVEXLookupTimeout, options.VEXDeadline)
		if !ok {
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, ctx.Err()
			}
			logger.L().Warning("Skipping VEX lookup because caller deadline expired after vulnerability matching", helpers.Error(ctx.Err()))
		} else {
			defer vexCancel()
			vexStatuses, err = newVexClientWithTransport(target.opts, target.transport).GetVexStatuses(vexCtx, target.digest)
			if err == nil {
				err = checkVEXMatches(filteredMatches, vexStatuses)
			}
			if err != nil {
				if errors.Is(ctx.Err(), context.Canceled) {
					return nil, ctx.Err()
				}
				// An optional attestation failure or deadline expiration must
				// never discard already-computed vulnerability findings.
				vexStatuses = nil
				logger.L().Warning("Failed to fetch VEX statuses", helpers.Error(err))
			}
		}
	}

	pb := cautils.ImageScanData{
		Context:               pkgContext,
		IgnoredMatches:        ignoredMatches,
		Image:                 userInput,
		Platform:              platform,
		Matches:               filteredMatches,
		Packages:              packages,
		SBOM:                  syftSBOM,
		VulnerabilityProvider: s.vp,
		VexStatuses:           vexStatuses,
	}

	applyDBFreshness(&pb, s.dbStatus)

	return &pb, nil
}

// MatchPackages matches an already-built package list against the loaded
// vulnerability DB, applying the same vulnerability and severity exceptions as
// ScanWithOptions. It lets callers assess software that is not shipped as an
// image, such as cluster components identified only by their version.
func (s *Service) MatchPackages(packages []pkg.Package, pkgContext pkg.Context, vulnerabilityExceptions, severityExceptions []string) (match.Matches, []match.IgnoredMatch, error) {
	if s.vp == nil {
		return match.Matches{}, nil, errors.New("vulnerability database is not loaded")
	}

	remainingMatches, ignoredMatches, err := getIgnoredMatches(vulnerabilityExceptions, s.vp, packages, pkgContext, s.useDefaultMatchers)
	if err != nil {
		return match.Matches{}, nil, err
	}

	return filterMatchesBasedOnSeverity(severityExceptions, *remainingMatches, s.vp), ignoredMatches, nil
}

// applyDBFreshness sets VulnDBBuilt on the scan result from the loaded DB
// status. It is a no-op when the status is nil or the build time is unknown.
func applyDBFreshness(pb *cautils.ImageScanData, status *vulnerability.ProviderStatus) {
	if status != nil && !status.Built.IsZero() {
		pb.VulnDBBuilt = &status.Built
	}
}

// MatchSeverity resolves the severity of a single image-scan match.
// It prefers the embedded match metadata and falls back to a provider lookup.
// The second return is true when the severity cannot be determined: the
// embedded metadata is missing, unparseable or Unknown AND the provider is
// nil, errored, or also reports Unknown. Callers implementing a severity
// threshold must treat unknown as exceeding (fail closed): an indeterminate
// CVE must not silently pass. Negligible is a determinate severity and is
// never reported as unknown. Surrounding whitespace in metadata is trimmed via
// ParseSeverity to match shared.ValidateSeverity.
func MatchSeverity(m match.Match, vp vulnerability.Provider) (vulnerability.Severity, bool) {
	metadata := m.Vulnerability.Metadata
	if metadata == nil || ParseSeverity(metadata.Severity) == vulnerability.UnknownSeverity {
		if vp == nil {
			return vulnerability.UnknownSeverity, true
		}
		var err error
		//nolint:staticcheck // fallback for matches without a known embedded severity
		metadata, err = vp.VulnerabilityMetadata(m.Vulnerability.Reference)
		if err != nil {
			return vulnerability.UnknownSeverity, true
		}
	}
	if metadata == nil {
		return vulnerability.UnknownSeverity, true
	}
	severity := ParseSeverity(metadata.Severity)
	return severity, severity == vulnerability.UnknownSeverity
}

// IsDefinitivelyUnfixable reports whether grype has determined a CVE to be
// unfixable (not-fixed/wont-fix). Unknown and empty fix states do not qualify:
// absence of fix information cannot prove unfixability.
func IsDefinitivelyUnfixable(state vulnerability.FixState) bool {
	return state == vulnerability.FixStateNotFixed || state == vulnerability.FixStateWontFix
}

// ExceedsSeverityThreshold returns true if vulnerabilities in the scan results exceed the severity threshold, false otherwise.
//
// Values equal to the threshold are considered failing, too. When onlyFixable is true, a CVE only
// counts toward the threshold if grype reports a fix state of "fixed" for it.
// Vulnerabilities whose severity cannot be determined count as exceeding any
// set threshold (fail closed, mirroring the posture gate): the single
// exception is onlyFixable with a definitively unfixable CVE (not-fixed or
// wont-fix), which keeps the flag's contract. Unknown severity with an
// unknown or empty fix state still fails.
func (s *Service) ExceedsSeverityThreshold(severity vulnerability.Severity, matches match.Matches, onlyFixable bool) bool {
	if severity == vulnerability.UnknownSeverity {
		return false
	}
	// Drain matches.Enumerate() fully: it is fed by a goroutine over an
	// unbuffered channel, so any early return would strand the producer and
	// leak a goroutine per call. Collect the verdict, decide once at the end.
	exceeds, unknownCount := false, 0
	for m := range matches.Enumerate() {
		matchSeverity, unknown := MatchSeverity(m, s.vp)
		if unknown {
			// Fail closed: an indeterminate CVE must not silently pass.
			// The onlyFixable carve-out is preserved only when grype
			// definitively reports the CVE as unfixable (not-fixed/wont-fix);
			// an unknown or empty fix state cannot prove that, so it fails.
			if onlyFixable && IsDefinitivelyUnfixable(m.Vulnerability.Fix.State) {
				continue
			}
			unknownCount++
			continue
		}

		if matchSeverity < severity {
			continue
		}

		if onlyFixable && m.Vulnerability.Fix.State != vulnerability.FixStateFixed {
			continue
		}

		exceeds = true
	}
	if unknownCount > 0 {
		logger.L().Warning("vulnerabilities with unknown severity counted toward the severity threshold",
			helpers.Int("count", unknownCount))
		return true
	}
	return exceeds
}

func (s *Service) Close() {
	_ = s.vp.Close()
}

// VulnDBStatus exposes the loaded DB status so callers can age-gate it
// (see CheckDBAge/EnforceDBAge) without breaking the constructor signature.
func (s *Service) VulnDBStatus() *vulnerability.ProviderStatus {
	if s == nil {
		return nil
	}
	return s.dbStatus
}

type ctxDistributionClient struct {
	ctx          context.Context
	cfg          distribution.Config
	inner        distribution.Client
	latestClient *http.Client
	dbClient     *http.Client
}

func newCtxDistributionClient(ctx context.Context, cfg distribution.Config) (distribution.Client, error) {
	// A mirror can send a complete JSON value and never finish the response.
	if cfg.CheckTimeout <= 0 {
		cfg.CheckTimeout = distribution.DefaultConfig().CheckTimeout
	}
	var caPEM []byte
	if cfg.CACert != "" {
		var err error
		caPEM, err = readBoundedCACert(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("unable to configure root CAs for curator: %w", err)
		}
	}
	innerCfg := cfg
	innerCfg.CACert = ""
	inner, err := distribution.NewClient(innerCfg)
	if err != nil {
		return nil, err
	}
	latestClient, err := buildDBHTTPClientWithPEM(cfg.CACert, caPEM, cfg.CheckTimeout)
	if err != nil {
		return nil, err
	}
	dbClient, err := buildDBHTTPClientWithPEM(cfg.CACert, caPEM, cfg.UpdateTimeout)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return &ctxDistributionClient{
		ctx:          ctx,
		cfg:          cfg,
		inner:        inner,
		latestClient: latestClient,
		dbClient:     dbClient,
	}, nil
}

func buildDBHTTPClient(caCertPath string, timeout time.Duration) (*http.Client, error) {
	var caPEM []byte
	if caCertPath != "" {
		var err error
		caPEM, err = readBoundedCACert(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("unable to configure root CAs for curator: %w", err)
		}
	}
	return buildDBHTTPClientWithPEM(caCertPath, caPEM, timeout)
}

func buildDBHTTPClientWithPEM(caCertPath string, pemBytes []byte, timeout time.Duration) (*http.Client, error) {
	// As in Grype, this does not depend on http.DefaultTransport, which a Go
	// caller can replace with a RoundTripper of another type.
	transport := cleanhttp.DefaultTransport()
	if caCertPath != "" {
		rootCAs := x509.NewCertPool()
		rootCAs.AppendCertsFromPEM(pemBytes)
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: redirectCheckTransport{transport},
	}, nil
}

// readBoundedCACert reads a custom CA bundle without lexical path cleaning so
// symlinked parent components (e.g. link/../ca.pem) resolve via the kernel,
// while still enforcing regular-file checks, O_NONBLOCK, and GetMaxFileSize.
func readBoundedCACert(caCertPath string) ([]byte, error) {
	info, err := os.Stat(caCertPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CA certificate path is not a regular file: %s", caCertPath)
	}
	file, err := os.OpenFile(caCertPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CA certificate path is not a regular file: %s", caCertPath)
	}
	limit := filesizelimit.GetMaxFileSize()
	if info.Size() > limit {
		return nil, fmt.Errorf("CA certificate file exceeds maximum allowed size (%d bytes): %s", limit, caCertPath)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("CA certificate file exceeds maximum allowed size (%d bytes): %s", limit, caCertPath)
	}
	return data, nil
}

// redirectCheckTransport rejects a redirect whose Location is not a valid URL,
// and a response that is not valid HTTP. They would be rejected without it too,
// but with the whole Location or response line in the text of the error, and
// that can contain credentials.
type redirectCheckTransport struct {
	http.RoundTripper
}

var errMalformedDBResponse = errors.New("malformed HTTP response")

func (t redirectCheckTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var answered atomic.Bool
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotFirstResponseByte: func() { answered.Store(true) },
	})
	resp, err := t.RoundTripper.RoundTrip(req.WithContext(ctx))
	if err != nil {
		// Most errors about a response that can't be read have no type of their
		// own, and quote it. A lost connection, a timeout or a connection closed
		// inside the headers is not one of them.
		var netErr net.Error
		closed := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if answered.Load() && !closed && !errors.As(err, &netErr) {
			return nil, errMalformedDBResponse
		}
		return nil, err
	}
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return resp, nil
	}
	if _, err := req.URL.Parse(resp.Header.Get("Location")); err != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("redirect with HTTP status %d has an invalid Location header", resp.StatusCode)
	}
	return resp, nil
}

// redactDBError removes the database URL and the text of a malformed response
// from err. They can contain credentials, and the caller logs the error.
func redactDBError(err error) error {
	for {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
			continue
		}
		// go-getter adds the URL to some errors itself.
		inner := errors.Unwrap(err)
		if inner == nil || !strings.Contains(err.Error(), "://") {
			break
		}
		err = inner
	}
	// A bad trailer is only found while the body is read, and a proxy's answer
	// and an HTTP/2 header are found before redirectCheckTransport sees a
	// response. The standard library has no type for them.
	var headerErr textproto.ProtocolError
	if errors.As(err, &headerErr) {
		return errMalformedDBResponse
	}
	// go-getter's own checksum and source errors end with a decoded URL, which
	// can contain any text, including the words the check below looks for.
	// Keep their reason and hide the URL before looking at the text.
	if redacted, ok := redactGetterURLError(err.Error()); ok {
		return errors.New(redacted)
	}
	if strings.Contains(err.Error(), "malformed HTTP") || quotedResponseError.MatchString(err.Error()) {
		return errMalformedDBResponse
	}
	// An error with no cause inside can still name a URL, such as a checksum
	// file that has no checksum in it. Keep the reason.
	if redacted, ok := redactDBURLs(err.Error()); ok {
		return errors.New(redacted)
	}
	return err
}

// quotedResponseError matches the errors of net/http and its HTTP/2 client
// that quote a header, a pseudo-header, a trailer or a transfer encoding of
// the response.
var quotedResponseError = regexp.MustCompile(`(?i)(?:bad|invalid empty) Content-Length|multiple Content-Length|transfer encodings?\b|invalid header field|(?:invalid|duplicate) pseudo-header|(?:bad|invalid) Trailer key`)

var (
	dbURLScheme       = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://`)
	dbQuotedURLInText = regexp.MustCompile(`(?s)'[A-Za-z][A-Za-z0-9+.-]*://[^']*'|"[A-Za-z][A-Za-z0-9+.-]*://[^"]*"`)
)

// redactGetterURLError hides the URL at the end of the checksum and source
// errors of go-getter. It decodes checksum=file: and source URLs before
// formatting them, so decoded spaces or ": " sequences belong to the URL itself.
func redactGetterURLError(text string) (string, bool) {
	for _, prefix := range []string{"no checksum found in: ", "invalid source string: "} {
		if strings.HasPrefix(text, prefix) {
			if loc := dbURLScheme.FindStringIndex(text[len(prefix):]); loc != nil {
				return text[:len(prefix)+loc[0]] + "<url>", true
			}
		}
	}
	return text, false
}

func redactDBURLs(text string) (string, bool) {
	if redacted, ok := redactGetterURLError(text); ok {
		return redacted, true
	}
	if !dbURLScheme.MatchString(text) {
		return text, false
	}
	redacted := dbQuotedURLInText.ReplaceAllStringFunc(text, func(match string) string {
		quote := match[:1]
		return quote + "<url>" + quote
	})
	for {
		loc := dbURLScheme.FindStringIndex(redacted)
		if loc == nil {
			break
		}
		rest := redacted[loc[0]:]
		if sep := strings.Index(rest, ": "); sep >= 0 {
			redacted = redacted[:loc[0]] + "<url>" + rest[sep:]
			continue
		}
		redacted = redacted[:loc[0]] + "<url>"
		break
	}
	return redacted, true
}

func (c *ctxDistributionClient) latestURL() string {
	u := c.cfg.LatestURL
	if !strings.HasSuffix(u, ".json") {
		u = strings.TrimRight(u, "/")
		u = fmt.Sprintf("%s/v%d/%s", u, v6.ModelVersion, distribution.LatestFileName)
	}
	return u
}

func (c *ctxDistributionClient) userAgent() string {
	return fmt.Sprintf("%s %s", c.cfg.ID.Name, c.cfg.ID.Version)
}

func (c *ctxDistributionClient) Latest() (*distribution.LatestDocument, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.latestURL(), nil)
	if err != nil {
		return nil, err
	}
	if c.cfg.ID.Name != "" {
		req.Header.Set("User-Agent", c.userAgent())
	}
	resp, err := c.latestClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("unable to download listing: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unable to download listing: unexpected HTTP status %d", resp.StatusCode)
	}

	// Grype decodes only the first JSON value. Count its read-ahead and any
	// remaining bytes together, allowing one extra byte to distinguish an
	// exact fit from an oversized listing without buffering the whole body.
	const maxLatestListingBytes = 4 << 20 // 4 MiB
	body := &io.LimitedReader{R: resp.Body, N: maxLatestListingBytes + 1}
	doc, err := distribution.NewLatestFromReader(body)
	if err == nil {
		_, err = io.Copy(io.Discard, body)
	}
	if body.N == 0 {
		return nil, fmt.Errorf("response exceeds maximum allowed size of %d bytes", maxLatestListingBytes)
	}
	if err != nil {
		return nil, err
	}
	return doc, nil
}

func (c *ctxDistributionClient) IsUpdateAvailable(current *v6.Description) (*distribution.Archive, error) {
	latestDoc, err := c.Latest()
	if err != nil {
		if c.ctx.Err() != nil {
			return nil, c.ctx.Err()
		}
		// Returned even when the check is not required: without it the curator
		// records a successful check. The caller decides whether it is fatal.
		return nil, fmt.Errorf("check for vulnerability database update failed: %w", redactDBError(err))
	}
	if latestDoc == nil {
		return nil, nil
	}
	switch latestDoc.Status {
	case distribution.StatusDeprecated:
		logger.L().Warning("this version of Kubescape will soon stop receiving vulnerability database updates, please update Kubescape")
	case distribution.StatusEndOfLife:
		logger.L().Warning("this version of Kubescape is no longer receiving vulnerability database updates, please update Kubescape")
	}
	if !supersedesDB(latestDoc.Description, current) {
		return nil, nil
	}
	archive := latestDoc.Archive
	return &archive, nil
}

// supersedesDB reports whether candidate should replace the current database. As
// in Grype, any candidate is better than no database, and one with another schema
// model is not an update, because this version can't read it.
func supersedesDB(candidate v6.Description, current *v6.Description) bool {
	if current == nil {
		return true
	}
	if !current.SchemaVersion.Valid() || !candidate.SchemaVersion.Valid() {
		logger.L().Warning("skipping the vulnerability database update: the schema version is missing")
		return false
	}
	if candidate.SchemaVersion.Model != current.SchemaVersion.Model {
		logger.L().Warning("skipping the vulnerability database update: it has a different schema",
			helpers.Int("current", current.SchemaVersion.Model), helpers.Int("available", candidate.SchemaVersion.Model))
		return false
	}
	return candidate.Built.After(current.Built.Time)
}

func (c *ctxDistributionClient) ResolveArchiveURL(archive distribution.Archive) (string, error) {
	return c.inner.ResolveArchiveURL(archive)
}

// maxUnpackedDBBytes is Grype's limit for the unpacked database.
const maxUnpackedDBBytes = 5 * stereoscopeFile.GB

// isArchiveURL reports whether go-getter unpacks the file at archiveURL with one
// of decompressors. Like go-getter, it looks at the extension only when the
// archive parameter, which the listing URL can set, does not name a format or
// turn unpacking off.
func isArchiveURL(archiveURL string, decompressors map[string]getter.Decompressor) bool {
	u, err := url.Parse(archiveURL)
	if err != nil {
		return false
	}
	if format := u.Query().Get("archive"); format != "" {
		return decompressors[format] != nil
	}
	for extension := range decompressors {
		if strings.HasSuffix(u.Path, "."+extension) {
			return true
		}
	}
	return false
}

func (c *ctxDistributionClient) Download(archiveURL, dest string, downloadProgress *progress.Manual) (string, error) {
	if downloadProgress != nil {
		defer downloadProgress.SetCompleted()
	}
	decompressors := getter.LimitedDecompressors(0, maxUnpackedDBBytes)
	// go-getter treats any other file as a page that names the real source.
	if !isArchiveURL(archiveURL, decompressors) {
		return "", errors.New("unable to download db: non-archive sources are not supported")
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return "", fmt.Errorf("unable to create db download root dir: %w", err)
	}
	tempDir, err := os.MkdirTemp(dest, "grype-db-download")
	if err != nil {
		return "", fmt.Errorf("unable to create db client temp dir: %w", err)
	}
	httpGetter := &getter.HttpGetter{
		Client:      c.dbClient,
		ReadTimeout: c.cfg.UpdateTimeout,
	}
	if c.cfg.ID.Name != "" {
		httpGetter.Header = http.Header{"User-Agent": []string{c.userAgent()}}
	}
	client := &getter.Client{
		Ctx: c.ctx,
		Src: archiveURL,
		Dst: tempDir,
		Dir: true,
		Getters: map[string]getter.Getter{
			"https": httpGetter,
			"http":  httpGetter,
		},
		Decompressors: decompressors,
	}
	if err := client.Get(); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", fmt.Errorf("unable to download db: %w", redactDBError(err))
	}
	return tempDir, nil
}

// NewVulnerabilityDB loads the Grype vulnerability DB, after updating it when
// update is set.
func NewVulnerabilityDB(distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	return loadVulnerabilityDB(context.Background(), distCfg, installCfg, update)
}

// loadVulnerabilityDB uses Grype's own client only for a listing that is not
// fetched over HTTP, because that client can't be canceled and has no timeout.
// It also reads the custom CA bundle without a limit, even without an update,
// blocks on a FIFO, and can get another file than the one checked here.
func loadVulnerabilityDB(ctx context.Context, distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	if !update || usesHTTP(distCfg.LatestURL) {
		return NewVulnerabilityDBWithContext(ctx, distCfg, installCfg, update)
	}
	if distCfg.CACert != "" {
		// The bundle is not used for a listing from a file or a bucket, but it
		// still has to be valid.
		if _, err := readBoundedCACert(distCfg.CACert); err != nil {
			return nil, nil, fmt.Errorf("unable to create distribution client: unable to configure root CAs for curator: %w", err)
		}
		distCfg.CACert = ""
	}
	return grype.LoadVulnerabilityDB(distCfg, installCfg, update)
}

// usesHTTP reports whether the listing at listingURL is fetched over HTTP. A URL
// that can't be parsed counts as one, so that its error does not show it.
func usesHTTP(listingURL string) bool {
	u, err := url.Parse(listingURL)
	return err != nil || u.Scheme == "http" || u.Scheme == "https"
}

// NewVulnerabilityDBWithContext loads the Grype vulnerability DB while binding
// listing and archive fetches to ctx so stalled mirrors abort promptly. Without
// update it only reads the local database: distCfg is not used, so a custom CA
// bundle that can't be read does not prevent offline use.
func NewVulnerabilityDBWithContext(ctx context.Context, distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	// The curator only uses its client to update or import a database.
	var client distribution.Client
	if update {
		var err error
		client, err = newCtxDistributionClient(ctx, distCfg)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to create distribution client: %w", err)
		}
	}
	c, err := installation.NewCurator(installCfg, client)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to create curator: %w", err)
	}
	if update {
		if _, err := c.Update(); err != nil {
			if ctx != nil && ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			if distCfg.RequireUpdateCheck {
				return nil, nil, fmt.Errorf("unable to update db: %w", err)
			}
			logger.L().Warning("error updating vulnerability db", helpers.Error(err))
		}
	}
	s := c.Status()
	if s.Error != nil {
		return nil, nil, s.Error
	}
	rdr, err := c.Reader()
	if err != nil {
		return nil, nil, fmt.Errorf("unable to create db reader: %w", err)
	}
	return v6.NewVulnerabilityProvider(rdr), &s, nil
}

func NewScanService(distCfg distribution.Config, installCfg installation.Config) (*Service, error) {
	return NewScanServiceWithMatchers(distCfg, installCfg, true)
}

func NewScanServiceWithMatchers(distCfg distribution.Config, installCfg installation.Config, useDefaultMatchers bool) (*Service, error) {
	return NewScanServiceWithMatchersAndSources(distCfg, installCfg, useDefaultMatchers, nil, true)
}

// NewRemoteOnlyScanService creates a Service restricted to remote registry sources only,
// preventing resolution of local files or local daemon images (used by MCP server).
func NewRemoteOnlyScanService(distCfg distribution.Config, installCfg installation.Config) (*Service, error) {
	return NewRemoteOnlyScanServiceWithContext(context.Background(), distCfg, installCfg)
}

// NewRemoteOnlyScanServiceWithContext creates a remote-only Service while binding
// vulnerability DB fetches to ctx.
func NewRemoteOnlyScanServiceWithContext(ctx context.Context, distCfg distribution.Config, installCfg installation.Config) (*Service, error) {
	vp, status, err := NewVulnerabilityDBWithContext(ctx, distCfg, installCfg, true)
	if err = validateDBLoad(err, status); err != nil {
		return nil, wrapDBLoadError(err, true)
	}
	return &Service{
		vp:                 vp,
		dbStatus:           status,
		useDefaultMatchers: true,
		sources:            []string{"registry"},
		keychain:           newRegistryKeychain(),
	}, nil
}

func NewScanServiceWithMatchersAndSources(distCfg distribution.Config, installCfg installation.Config, useDefaultMatchers bool, sources []string, shouldUpdate bool) (*Service, error) {
	return NewScanServiceWithContext(context.Background(), distCfg, installCfg, useDefaultMatchers, sources, shouldUpdate)
}

// NewScanServiceWithContext is NewScanServiceWithMatchersAndSources with a ctx
// that stops the download of the vulnerability DB.
func NewScanServiceWithContext(ctx context.Context, distCfg distribution.Config, installCfg installation.Config, useDefaultMatchers bool, sources []string, shouldUpdate bool) (*Service, error) {
	vp, status, err := loadVulnerabilityDB(ctx, distCfg, installCfg, shouldUpdate)
	if err = validateDBLoad(err, status); err != nil {
		return nil, wrapDBLoadError(err, shouldUpdate)
	}
	return &Service{
		vp:                 vp,
		dbStatus:           status,
		useDefaultMatchers: useDefaultMatchers,
		sources:            sources,
		keychain:           newRegistryKeychain(),
	}, nil
}

// NewScanServiceWithVulnerabilityProvider creates a Service backed by a caller-supplied
// vulnerability provider while wiring the registry keychain.
func NewScanServiceWithVulnerabilityProvider(vp vulnerability.Provider, useDefaultMatchers bool) *Service {
	return &Service{
		vp:                 vp,
		useDefaultMatchers: useDefaultMatchers,
		keychain:           newRegistryKeychain(),
	}
}

// wrapDBLoadError adds a hint when the database update was skipped and the
// load failed, so users know the local database must be usable first. The
// wording is neutral because the failure may be a missing, corrupt, or
// incompatible local database, not only an absent one.
func wrapDBLoadError(err error, shouldUpdate bool) error {
	if shouldUpdate {
		return err
	}
	return fmt.Errorf("%w; the local vulnerability database could not be used (update was skipped) — run once without --skip-db-update to download it", err)
}

// ParseSeverity returns a Grype severity given a severity string
//
// Used as a thin wrapper for ease of access from one image scan package.
// Surrounding whitespace is trimmed to match shared.ValidateSeverity, which
// accepts padded values; grype only lowercases, so "high " would otherwise
// parse as UnknownSeverity and silently disable the threshold gate.
func ParseSeverity(severity string) vulnerability.Severity {
	return vulnerability.ParseSeverity(strings.TrimSpace(severity))
}
