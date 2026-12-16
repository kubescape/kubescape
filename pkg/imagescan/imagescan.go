package imagescan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"sync/atomic"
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
	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source/stereoscopesource"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	containerregistryV1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	containerregistryV1Types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/hashicorp/go-getter"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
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
	Authority string
	Username  string
	Password  string
	Token     string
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
	if !creds.hasAuthenticator() {
		return creds
	}
	trimmed := creds.Trimmed()
	if strings.HasPrefix(strings.ToLower(trimmed.Authority), "http://") {
		logger.L().Warning("refusing to send registry credentials over plain http", helpers.String("authority", trimmed.Authority))
		return RegistryCredentials{}
	}
	ref, err := name.ParseReference(strings.TrimSpace(userInput))
	if err != nil {
		return creds
	}
	targetRegistry := ref.Context().RegistryStr()
	if trimmed.Authority != "" {
		authHost := strings.TrimPrefix(strings.TrimPrefix(trimmed.Authority, "https://"), "HTTPS://")
		if normalizeDockerHubRegistry(authHost) != normalizeDockerHubRegistry(targetRegistry) {
			// Credentials are scoped to a different registry than the target image.
			return RegistryCredentials{}
		}
	}
	return creds
}

func getRegistryOptions(creds RegistryCredentials, keychain authn.Keychain) *image.RegistryOptions {
	var syftCreds []image.RegistryCredentials
	if creds.hasAuthenticator() {
		trimmed := creds.Trimmed()
		syftCreds = append(syftCreds, image.RegistryCredentials{
			Authority: trimmed.Authority,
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
	regOpts := getRegistryOptions(creds, keychain)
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
	vexClient          VexClient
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

var hostArch = func() string {
	return runtime.GOARCH
}

// provideFromRegistryWithGuard pulls a remote registry image using a
// scanner-owned httpsOnlyAuthTransport (without mutating http.DefaultTransport)
// and catalogs packages via Syft with full context cancellation support.
func provideFromRegistryWithGuard(ctx context.Context, userInput string, creds RegistryCredentials, options ScanOptions, keychain authn.Keychain) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	ref, err := name.ParseReference(strings.TrimSpace(userInput))
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("invalid registry reference %q: %w", userInput, err)
	}

	var explicitPlatform *image.Platform
	if options.Platform != "" {
		explicitPlatform, err = image.NewPlatform(options.Platform)
		if err != nil {
			return nil, pkg.Context{}, nil, err
		}
	}
	fetchPlatform := explicitPlatform
	if fetchPlatform == nil {
		// Mirror stereoscope's oci.defaultPlatformIfNil: resolve multi-arch indexes
		// to the host architecture under linux, then clear the default below for
		// single-manifest images so they never fail with a host-arch mismatch.
		fetchPlatform, _ = image.NewPlatform(fmt.Sprintf("linux/%s", hostArch()))
	}

	regOpts := getRegistryOptions(creds, keychain)
	tlsCfg, err := regOpts.TLSConfig(ref.Context().RegistryStr())
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("unable to configure TLS transport: %w", err)
	}
	baseTransport := registryBaseTransport()
	if baseTransport.TLSClientConfig == nil && tlsCfg != nil {
		baseTransport.TLSClientConfig = tlsCfg
	}
	guardedTransport := &httpsOnlyAuthTransport{base: baseTransport}

	remoteOpts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithTransport(guardedTransport),
	}
	if auth := regOpts.Authenticator(ref.Context().RegistryStr()); auth != nil && auth != authn.Anonymous {
		remoteOpts = append(remoteOpts, remote.WithAuth(auth))
	} else if regOpts.Keychain != nil {
		remoteOpts = append(remoteOpts, remote.WithAuthFromKeychain(regOpts.Keychain))
	} else {
		remoteOpts = append(remoteOpts, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	}
	if fetchPlatform != nil {
		remoteOpts = append(remoteOpts, remote.WithPlatform(containerregistryV1.Platform{
			OS:           fetchPlatform.OS,
			Architecture: fetchPlatform.Architecture,
			Variant:      fetchPlatform.Variant,
		}))
	}

	descriptor, err := remote.Get(ref, remoteOpts...)
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}
	if explicitPlatform == nil {
		switch descriptor.MediaType {
		case containerregistryV1Types.OCIManifestSchema1, containerregistryV1Types.DockerManifestSchema1, containerregistryV1Types.DockerManifestSchema1Signed, containerregistryV1Types.DockerManifestSchema2:
			fetchPlatform = nil
			descriptor.Platform = nil
		}
	}
	v1Img, err := descriptor.Image()
	if errors.Is(err, remote.ErrSchema1) {
		if fetchPlatform != nil {
			descriptor.Platform = &containerregistryV1.Platform{
				Architecture: fetchPlatform.Architecture,
				OS:           fetchPlatform.OS,
			}
		}
		v1Img, err = descriptor.Schema1()
		if err != nil {
			return nil, pkg.Context{}, nil, fmt.Errorf("failed to get image from registry (schemav1 fallback): %w", err)
		}
	} else if err != nil {
		return nil, pkg.Context{}, nil, err
	}
	if explicitPlatform != nil {
		cfgFile, cfgErr := v1Img.ConfigFile()
		if cfgErr != nil {
			return nil, pkg.Context{}, nil, fmt.Errorf("failed to get image config from registry: %w", cfgErr)
		}
		if err := validateRequestedPlatform(explicitPlatform, cfgFile.OS, cfgFile.Architecture, cfgFile.Variant); err != nil {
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
	if fetchPlatform != nil {
		metadata = append(metadata,
			image.WithArchitecture(fetchPlatform.Architecture, fetchPlatform.Variant),
			image.WithOS(fetchPlatform.OS),
		)
	}

	img := image.New(v1Img, tmpDirGen, imageTempDir, metadata...)
	if err := img.Read(ctx); err != nil {
		return nil, pkg.Context{}, nil, err
	}

	src := stereoscopesource.New(img, stereoscopesource.ImageConfig{
		Reference:       userInput,
		Platform:        fetchPlatform,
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

	srcDesc := src.Describe()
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

// ScanWithOptions scans an image using explicit source-selection options. In
// particular, Platform prevents a multi-architecture image index from silently
// resolving to the architecture of the machine running Kubescape.
func (s *Service) ScanWithOptions(ctx context.Context, userInput string, creds RegistryCredentials, vulnerabilityExceptions, severityExceptions []string, options ScanOptions) (*cautils.ImageScanData, error) {
	platform, err := NormalizePlatform(options.Platform)
	if err != nil {
		return nil, err
	}
	options.Platform = platform
	creds = sanitizeCredentialsForTransport(userInput, creds)

	var (
		packages   []pkg.Package
		pkgContext pkg.Context
		syftSBOM   *sbom.SBOM
	)
	if len(s.sources) > 0 || options.LiteralImageRef {
		packages, pkgContext, syftSBOM, err = provideFromRegistryWithGuard(ctx, userInput, creds, options, s.keychain)
	} else {
		packages, pkgContext, syftSBOM, err = pkg.Provide(userInput, getProviderConfig(creds, s.sources, options, s.keychain))
	}
	if err != nil {
		return nil, err
	}

	filteredMatches, ignoredMatches, err := s.MatchPackages(packages, pkgContext, vulnerabilityExceptions, severityExceptions)
	if err != nil {
		return nil, err
	}

	vexStatuses, err := s.vexClient.GetVexStatuses(ctx, userInput)
	if err != nil {
		// Log error but continue scanning
		logger.L().Warning("Failed to fetch VEX statuses", helpers.Error(err))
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
// never reported as unknown.
func MatchSeverity(m match.Match, vp vulnerability.Provider) (vulnerability.Severity, bool) {
	metadata := m.Vulnerability.Metadata
	if metadata == nil || vulnerability.ParseSeverity(metadata.Severity) == vulnerability.UnknownSeverity {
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
	severity := vulnerability.ParseSeverity(metadata.Severity)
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
	inner, err := distribution.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	latestClient, err := buildDBHTTPClient(cfg.CACert, cfg.CheckTimeout)
	if err != nil {
		return nil, err
	}
	dbClient, err := buildDBHTTPClient(cfg.CACert, cfg.UpdateTimeout)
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
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caCertPath != "" {
		rootCAs := x509.NewCertPool()
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("unable to configure root CAs for curator: %w", err)
		}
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
	if errors.As(err, &headerErr) || strings.Contains(err.Error(), "malformed HTTP") || quotedResponseError.MatchString(err.Error()) {
		return errMalformedDBResponse
	}
	// An error with no cause inside can still name a URL, such as a checksum
	// file that has no checksum in it. Keep the reason.
	if text := err.Error(); dbURLInText.MatchString(text) {
		return errors.New(dbURLInText.ReplaceAllString(text, "<url>"))
	}
	return err
}

// quotedResponseError matches the errors of net/http and its HTTP/2 client
// that quote a header, a trailer or a transfer encoding of the response.
var quotedResponseError = regexp.MustCompile(`(?i)(?:bad|invalid empty) Content-Length|multiple Content-Length|transfer encodings?\b|invalid header field|(?:bad|invalid) Trailer key`)

var dbURLInText = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://\S*`)

func (c *ctxDistributionClient) latestURL() string {
	u := c.cfg.LatestURL
	if !strings.HasSuffix(u, ".json") {
		u = strings.TrimRight(u, "/")
		u = fmt.Sprintf("%s/v%d/%s", u, v6.ModelVersion, distribution.LatestFileName)
	}
	return u
}

func (c *ctxDistributionClient) Latest() (*distribution.LatestDocument, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.latestURL(), nil)
	if err != nil {
		return nil, err
	}
	if c.cfg.ID.Name != "" {
		req.Header.Set("User-Agent", fmt.Sprintf("%s %s", c.cfg.ID.Name, c.cfg.ID.Version))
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
	return distribution.NewLatestFromReader(resp.Body)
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
	if current == nil || latestDoc.Built.After(current.Built.Time) {
		archive := latestDoc.Archive
		return &archive, nil
	}
	return nil, nil
}

func (c *ctxDistributionClient) ResolveArchiveURL(archive distribution.Archive) (string, error) {
	return c.inner.ResolveArchiveURL(archive)
}

func (c *ctxDistributionClient) Download(archiveURL, dest string, downloadProgress *progress.Manual) (string, error) {
	if downloadProgress != nil {
		defer downloadProgress.SetCompleted()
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
	client := &getter.Client{
		Ctx: c.ctx,
		Src: archiveURL,
		Dst: tempDir,
		Dir: true,
		Getters: map[string]getter.Getter{
			"https": httpGetter,
			"http":  httpGetter,
		},
	}
	if err := client.Get(); err != nil {
		_ = os.RemoveAll(tempDir)
		return "", fmt.Errorf("unable to download db: %w", redactDBError(err))
	}
	return tempDir, nil
}

func NewVulnerabilityDB(distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	return grype.LoadVulnerabilityDB(distCfg, installCfg, update)
}

// NewVulnerabilityDBWithContext loads the Grype vulnerability DB while binding
// listing and archive fetches to ctx so stalled mirrors abort promptly.
func NewVulnerabilityDBWithContext(ctx context.Context, distCfg distribution.Config, installCfg installation.Config, update bool) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	client, err := newCtxDistributionClient(ctx, distCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to create distribution client: %w", err)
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
		vexClient:          NewVexClient(),
		sources:            []string{"registry"},
		keychain:           newRegistryKeychain(),
	}, nil
}

func NewScanServiceWithMatchersAndSources(distCfg distribution.Config, installCfg installation.Config, useDefaultMatchers bool, sources []string, shouldUpdate bool) (*Service, error) {
	vp, status, err := NewVulnerabilityDB(distCfg, installCfg, shouldUpdate)
	if err = validateDBLoad(err, status); err != nil {
		return nil, wrapDBLoadError(err, shouldUpdate)
	}
	return &Service{
		vp:                 vp,
		dbStatus:           status,
		useDefaultMatchers: useDefaultMatchers,
		vexClient:          NewVexClient(),
		sources:            sources,
		keychain:           newRegistryKeychain(),
	}, nil
}

// NewScanServiceWithVulnerabilityProvider creates a Service backed by a caller-supplied
// vulnerability provider while wiring the standard VEX client and registry keychain.
func NewScanServiceWithVulnerabilityProvider(vp vulnerability.Provider, useDefaultMatchers bool) *Service {
	return &Service{
		vp:                 vp,
		useDefaultMatchers: useDefaultMatchers,
		vexClient:          NewVexClient(),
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
