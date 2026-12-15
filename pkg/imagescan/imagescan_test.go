package imagescan

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adrg/xdg"

	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft/artifact"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	containerregistryV1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	containerregistryV1Types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type thresholdStubVulnerabilityProvider struct {
	metadataByID map[string]*vulnerability.Metadata
	errByID      map[string]error
}

func (s thresholdStubVulnerabilityProvider) PackageSearchNames(grypepkg.Package) []string {
	return nil
}

func (s thresholdStubVulnerabilityProvider) FindVulnerabilities(...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	return nil, nil
}

func (s thresholdStubVulnerabilityProvider) VulnerabilityMetadata(ref vulnerability.Reference) (*vulnerability.Metadata, error) {
	if err, ok := s.errByID[ref.ID]; ok {
		return nil, err
	}

	if metadata, ok := s.metadataByID[ref.ID]; ok {
		return metadata, nil
	}

	return nil, errors.New("metadata not found")
}

func (s thresholdStubVulnerabilityProvider) Close() error {
	return nil
}

func makeThresholdTestMatch(id string) match.Match {
	return match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{
				ID:        id,
				Namespace: "nvd",
			},
		},
		Package: grypepkg.Package{
			ID:      grypepkg.ID("pkg-" + id),
			Name:    "pkg-" + id,
			Version: "1.0.0",
		},
	}
}

func makeThresholdTestMatchWithFixState(id string, state vulnerability.FixState) match.Match {
	m := makeThresholdTestMatch(id)
	m.Vulnerability.Fix.State = state
	return m
}

func makeThresholdTestMatchWithMetadata(id, severity string) match.Match {
	m := makeThresholdTestMatch(id)
	m.Vulnerability.Metadata = &vulnerability.Metadata{Severity: severity}
	return m
}

type stubVulnerabilityProvider struct {
	metadataByID map[string]*vulnerability.Metadata
	errByID      map[string]error
}

func (s stubVulnerabilityProvider) PackageSearchNames(grypepkg.Package) []string {
	return nil
}

func (s stubVulnerabilityProvider) FindVulnerabilities(...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	return nil, nil
}

func (s stubVulnerabilityProvider) VulnerabilityMetadata(ref vulnerability.Reference) (*vulnerability.Metadata, error) {
	if err, ok := s.errByID[ref.ID]; ok {
		return nil, err
	}

	if metadata, ok := s.metadataByID[ref.ID]; ok {
		return metadata, nil
	}

	return nil, errors.New("metadata not found")
}

func (s stubVulnerabilityProvider) Close() error {
	return nil
}

func makeTestMatch(id string) match.Match {
	return match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{
				ID:        id,
				Namespace: "nvd",
			},
		},
		Package: grypepkg.Package{
			ID:      grypepkg.ID("pkg-" + id),
			Name:    "pkg-" + id,
			Version: "1.0.0",
		},
	}
}

func matchIDs(matches match.Matches) []string {
	ids := make([]string, 0, matches.Count())
	for m := range matches.Enumerate() {
		ids = append(ids, m.Vulnerability.ID)
	}
	return ids
}

func TestApplyDBFreshness(t *testing.T) {
	builtAt := time.Now().Add(-48 * time.Hour).Truncate(time.Second)

	tests := []struct {
		name    string
		status  *vulnerability.ProviderStatus
		wantSet bool
	}{
		{
			name:    "nil status leaves field unset",
			status:  nil,
			wantSet: false,
		},
		{
			name:    "zero Built leaves field unset",
			status:  &vulnerability.ProviderStatus{},
			wantSet: false,
		},
		{
			name: "Built is surfaced",
			status: &vulnerability.ProviderStatus{
				Built: builtAt,
			},
			wantSet: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pb := &cautils.ImageScanData{}
			applyDBFreshness(pb, tt.status)
			if tt.wantSet {
				require.NotNil(t, pb.VulnDBBuilt)
				assert.Equal(t, builtAt, *pb.VulnDBBuilt)
			} else {
				assert.Nil(t, pb.VulnDBBuilt)
			}
		})
	}
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		name string
		want vulnerability.Severity
	}{
		{
			name: "",
			want: vulnerability.UnknownSeverity,
		},
		{
			name: "unknown",
			want: vulnerability.UnknownSeverity,
		},
		{
			name: "important",
			want: vulnerability.UnknownSeverity,
		},
		{
			name: "negligible",
			want: vulnerability.NegligibleSeverity,
		},
		{
			name: "low",
			want: vulnerability.LowSeverity,
		},
		{
			name: "medium",
			want: vulnerability.MediumSeverity,
		},
		{
			name: "high",
			want: vulnerability.HighSeverity,
		},
		{
			name: "critical",
			want: vulnerability.CriticalSeverity,
		},
		{
			name: "HiGh",
			want: vulnerability.HighSeverity,
		},
		{
			name: " high",
			want: vulnerability.HighSeverity,
		},
		{
			name: "high ",
			want: vulnerability.HighSeverity,
		},
		{
			name: "high\r",
			want: vulnerability.HighSeverity,
		},
		{
			name: "\tCritical\n",
			want: vulnerability.CriticalSeverity,
		},
		{
			name: "   ",
			want: vulnerability.UnknownSeverity,
		},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.name), func(t *testing.T) {
			got := ParseSeverity(tt.name)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGetProviderConfig(t *testing.T) {
	tests := []struct {
		name      string
		creds     RegistryCredentials
		wantCreds []image.RegistryCredentials
	}{
		{
			name: "Both Non Empty",
			creds: RegistryCredentials{
				Username: "username",
				Password: "password",
			},
			wantCreds: []image.RegistryCredentials{{Username: "username", Password: "password"}},
		},
		{
			name: "Password Empty",
			creds: RegistryCredentials{
				Username: "username",
				Password: "",
			},
			wantCreds: nil,
		},
		{
			name: "Username Empty",
			creds: RegistryCredentials{
				Username: "",
				Password: "password",
			},
			wantCreds: nil,
		},
		{
			name: "Both empty",
			creds: RegistryCredentials{
				Username: "",
				Password: "",
			},
			wantCreds: nil,
		},
		{
			name: "Token with authority",
			creds: RegistryCredentials{
				Authority: "registry.example.com",
				Token:     "token",
			},
			wantCreds: []image.RegistryCredentials{{Authority: "registry.example.com", Token: "token"}},
		},
		{
			name: "Whitespace-only username and password treated as empty",
			creds: RegistryCredentials{
				Username: "   ",
				Password: "   ",
			},
			wantCreds: nil,
		},
		{
			name: "Whitespace-only token treated as empty",
			creds: RegistryCredentials{
				Authority: "registry.example.com",
				Token:     "   ",
			},
			wantCreds: nil,
		},
		{
			name: "Whitespace-padded credentials trimmed",
			creds: RegistryCredentials{
				Authority: "  registry.example.com  ",
				Username:  "  user  ",
				Password:  "  pass  ",
			},
			wantCreds: []image.RegistryCredentials{{Authority: "registry.example.com", Username: "user", Password: "pass"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			providerConfig := getProviderConfig(tt.creds, nil, ScanOptions{}, nil)
			assert.NotNil(t, providerConfig)
			assert.Equal(t, true, providerConfig.GenerateMissingCPEs)
			assert.Equal(t, tt.wantCreds, providerConfig.RegistryOptions.Credentials)
		})
	}
}

func TestNewScanServiceWithDefaultMatchers(t *testing.T) {
	// Test the Service struct creation with different useDefaultMatchers values
	// This test doesn't require a real database

	// Test with default matchers enabled
	svcWithDefault := &Service{
		useDefaultMatchers: true,
	}
	assert.True(t, svcWithDefault.useDefaultMatchers)

	// Test with default matchers disabled
	svcWithoutDefault := &Service{
		useDefaultMatchers: false,
	}
	assert.False(t, svcWithoutDefault.useDefaultMatchers)
}

func TestNewScanServiceWithMatchers(t *testing.T) {
	// Test the Service struct creation with different useDefaultMatchers values
	// This test doesn't require a real database

	// Test with default matchers enabled
	svcWithDefault := &Service{
		useDefaultMatchers: true,
	}
	assert.True(t, svcWithDefault.useDefaultMatchers)

	// Test with default matchers disabled
	svcWithoutDefault := &Service{
		useDefaultMatchers: false,
	}
	assert.False(t, svcWithoutDefault.useDefaultMatchers)
}

func TestNewScanServiceWithMatchersIntegration(t *testing.T) {
	if testing.Short() || os.Getenv("KUBESCAPE_INTEGRATION_TESTS") != "1" {
		t.Skip("skipping integration test; set KUBESCAPE_INTEGRATION_TESTS=1 to run")
	}
	// Test the actual NewScanServiceWithMatchers function
	distCfg, installCfg, _, _ := NewDefaultDBConfig("", false, false)

	// Test with default matchers enabled
	svcWithDefault, err := NewScanServiceWithMatchers(distCfg, installCfg, true)
	require.NoError(t, err)
	defer svcWithDefault.Close()
	assert.True(t, svcWithDefault.useDefaultMatchers)
	// The registry keychain fallback (docker config, then any cloud-provider
	// keychains such as Azure's) must be wired in for every Service the
	// constructor produces, or image pulls silently lose that fallback.
	assert.NotNil(t, svcWithDefault.keychain)

	// Test with default matchers disabled
	svcWithoutDefault, err := NewScanServiceWithMatchers(distCfg, installCfg, false)
	require.NoError(t, err)
	defer svcWithoutDefault.Close()
	assert.False(t, svcWithoutDefault.useDefaultMatchers)
}

func TestExceedsSeverityThreshold(t *testing.T) {
	provider := thresholdStubVulnerabilityProvider{
		metadataByID: map[string]*vulnerability.Metadata{
			"CVE-high":         {Severity: vulnerability.HighSeverity.String()},
			"CVE-low":          {Severity: vulnerability.LowSeverity.String()},
			"CVE-high-fixed":   {Severity: vulnerability.HighSeverity.String()},
			"CVE-high-unfixed": {Severity: vulnerability.HighSeverity.String()},
		},
		errByID: map[string]error{
			"CVE-error": errors.New("lookup failed"),
		},
	}

	tests := []struct {
		name        string
		threshold   vulnerability.Severity
		matches     match.Matches
		onlyFixable bool
		want        bool
	}{
		{
			name:      "unknown threshold never fails the scan",
			threshold: vulnerability.UnknownSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-high"),
			),
			onlyFixable: false,
			want:        false,
		},
		{
			name:      "match equal to threshold fails the scan",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-high"),
				makeThresholdTestMatch("CVE-low"),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "metadata errors fail closed when no remaining match exceeds threshold",
			threshold: vulnerability.MediumSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-error"),
				makeThresholdTestMatch("CVE-low"),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "embedded metadata gates when provider lookup fails",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithMetadata("CVE-error", vulnerability.CriticalSeverity.String()),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "empty embedded severity falls back to provider metadata",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithMetadata("CVE-high", ""),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "unrecognized embedded severity falls back to provider metadata",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithMetadata("CVE-high", "important"),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "explicit unknown embedded severity falls back to provider metadata",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithMetadata("CVE-high", vulnerability.UnknownSeverity.String()),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "onlyFixable ignores an unfixable CVE at or above threshold",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithFixState("CVE-high-unfixed", vulnerability.FixStateNotFixed),
			),
			onlyFixable: true,
			want:        false,
		},
		{
			name:      "onlyFixable still fails on a fixable CVE at or above threshold",
			threshold: vulnerability.HighSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithFixState("CVE-high-fixed", vulnerability.FixStateFixed),
			),
			onlyFixable: true,
			want:        true,
		},
		{
			name:      "unknown severity fails closed on a set threshold",
			threshold: vulnerability.LowSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-error"),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "unknown severity with unresolvable provider entry fails closed",
			threshold: vulnerability.LowSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-unknown-no-provider"),
			),
			onlyFixable: false,
			want:        true,
		},
		{
			name:      "unknown severity respects onlyFixable for definitively unfixable CVEs",
			threshold: vulnerability.LowSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithFixState("CVE-error", vulnerability.FixStateNotFixed),
			),
			onlyFixable: true,
			want:        false,
		},
		{
			name:      "unknown severity with unknown fix state still fails when onlyFixable",
			threshold: vulnerability.LowSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-error"),
			),
			onlyFixable: true,
			want:        true,
		},
		{
			name:      "negligible severity still passes a low threshold",
			threshold: vulnerability.LowSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatchWithMetadata("CVE-negligible", vulnerability.NegligibleSeverity.String()),
			),
			onlyFixable: false,
			want:        false,
		},
		{
			name:      "negligible threshold with unknown severity fails closed",
			threshold: vulnerability.NegligibleSeverity,
			matches: match.NewMatches(
				makeThresholdTestMatch("CVE-error"),
			),
			onlyFixable: false,
			want:        true,
		},
	}

	svc := &Service{vp: provider}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, svc.ExceedsSeverityThreshold(tt.threshold, tt.matches, tt.onlyFixable))
		})
	}
}

// countingThresholdProvider counts provider lookups to prove the gate visits
// every match: matches.Enumerate() is fed by a goroutine over an unbuffered
// channel, so stopping early would strand the producer and leak a goroutine.
type countingThresholdProvider struct {
	thresholdStubVulnerabilityProvider
	calls *int
}

func (s countingThresholdProvider) VulnerabilityMetadata(ref vulnerability.Reference) (*vulnerability.Metadata, error) {
	(*s.calls)++
	return s.thresholdStubVulnerabilityProvider.VulnerabilityMetadata(ref)
}

func TestExceedsSeverityThresholdDrainsAllMatches(t *testing.T) {
	var calls int
	provider := countingThresholdProvider{
		thresholdStubVulnerabilityProvider: thresholdStubVulnerabilityProvider{},
		calls:                              &calls,
	}
	const n = 25
	ms := make([]match.Match, 0, n)
	for i := 0; i < n; i++ {
		// No embedded metadata and no stub entry: every match needs a
		// (failing) provider lookup, so each must be visited.
		ms = append(ms, makeThresholdTestMatch(fmt.Sprintf("CVE-unknown-%d", i)))
	}
	svc := &Service{vp: provider}
	assert.True(t, svc.ExceedsSeverityThreshold(vulnerability.LowSeverity, match.NewMatches(ms...), false))
	assert.Equal(t, n, calls, "every unknown match must be visited; stopping early leaks the Enumerate producer goroutine")
}

func TestExceedsSeverityThresholdNilProvider(t *testing.T) {
	svc := &Service{}
	matches := match.NewMatches(makeThresholdTestMatch("CVE-anything"))
	assert.True(t, svc.ExceedsSeverityThreshold(vulnerability.LowSeverity, matches, false),
		"nil provider with unknown severity must fail closed")
}

// TestExceedsSeverityThresholdPaddedThreshold pins that a threshold accepted
// by shared.ValidateSeverity with surrounding whitespace still enforces the
// gate, instead of parsing as UnknownSeverity and passing the scan.
func TestExceedsSeverityThresholdPaddedThreshold(t *testing.T) {
	svc := &Service{}
	matches := match.NewMatches(makeThresholdTestMatchWithMetadata("CVE-critical", vulnerability.CriticalSeverity.String()))
	for _, threshold := range []string{"high", "High", " high", "high ", "high\r", "\thigh\n"} {
		t.Run(fmt.Sprintf("%q", threshold), func(t *testing.T) {
			assert.True(t, svc.ExceedsSeverityThreshold(ParseSeverity(threshold), matches, false))
		})
	}
}

func TestMatchSeverity(t *testing.T) {
	provider := thresholdStubVulnerabilityProvider{
		metadataByID: map[string]*vulnerability.Metadata{
			"CVE-high": {Severity: vulnerability.HighSeverity.String()},
		},
		errByID: map[string]error{
			"CVE-error": errors.New("lookup failed"),
		},
	}

	t.Run("embedded known severity wins without provider", func(t *testing.T) {
		sev, unknown := MatchSeverity(makeThresholdTestMatchWithMetadata("CVE-x", vulnerability.CriticalSeverity.String()), nil)
		assert.False(t, unknown)
		assert.Equal(t, vulnerability.CriticalSeverity, sev)
	})
	t.Run("nil metadata with nil provider is unknown", func(t *testing.T) {
		_, unknown := MatchSeverity(makeThresholdTestMatch("CVE-x"), nil)
		assert.True(t, unknown)
	})
	t.Run("provider fallback resolves", func(t *testing.T) {
		sev, unknown := MatchSeverity(makeThresholdTestMatch("CVE-high"), provider)
		assert.False(t, unknown)
		assert.Equal(t, vulnerability.HighSeverity, sev)
	})
	t.Run("provider error is unknown", func(t *testing.T) {
		_, unknown := MatchSeverity(makeThresholdTestMatch("CVE-error"), provider)
		assert.True(t, unknown)
	})
	t.Run("provider unknown severity is unknown", func(t *testing.T) {
		p := thresholdStubVulnerabilityProvider{
			metadataByID: map[string]*vulnerability.Metadata{
				"CVE-u": {Severity: vulnerability.UnknownSeverity.String()},
			},
		}
		_, unknown := MatchSeverity(makeThresholdTestMatch("CVE-u"), p)
		assert.True(t, unknown)
	})
	t.Run("negligible is determinate", func(t *testing.T) {
		sev, unknown := MatchSeverity(makeThresholdTestMatchWithMetadata("CVE-n", vulnerability.NegligibleSeverity.String()), nil)
		assert.False(t, unknown)
		assert.Equal(t, vulnerability.NegligibleSeverity, sev)
	})
	t.Run("provider returning nil metadata without error is unknown without panic", func(t *testing.T) {
		_, unknown := MatchSeverity(makeThresholdTestMatch("CVE-not-found"), provider)
		assert.True(t, unknown)
	})
}

func TestValidateDBLoad(t *testing.T) {
	tests := []struct {
		name    string
		loadErr error
		status  *vulnerability.ProviderStatus
		wantErr string
	}{
		{
			name:    "load error is wrapped",
			loadErr: errors.New("boom"),
			wantErr: "failed to load vulnerability db: boom",
		},
		{
			name:    "nil status is rejected",
			wantErr: "unable to determine the status of the vulnerability db",
		},
		{
			name: "status error is wrapped",
			status: &vulnerability.ProviderStatus{
				Error: errors.New("status failure"),
			},
			wantErr: "db could not be loaded: status failure",
		},
		{
			name:   "valid status passes",
			status: &vulnerability.ProviderStatus{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDBLoad(tt.loadErr, tt.status)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
			assert.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestNewDefaultDBConfig(t *testing.T) {
	tests := []struct {
		name             string
		grypeURL         string
		skipDBUpdate     bool
		failOnStale      bool
		wantURL          string
		wantErr          string
		wantDir          string
		wantUpdate       bool
		wantRequireCheck bool
	}{
		{
			name:       "default config uses bundled database URL",
			wantURL:    defaultGrypeListingURL,
			wantDir:    filepath.Join(xdg.CacheHome, defaultDBDirName),
			wantUpdate: true,
		},
		{
			name:         "skip database update sets shouldUpdate to false",
			skipDBUpdate: true,
			wantURL:      defaultGrypeListingURL,
			wantDir:      filepath.Join(xdg.CacheHome, defaultDBDirName),
			wantUpdate:   false,
		},
		{
			name:             "strict gate requires the update check when updating",
			failOnStale:      true,
			wantURL:          defaultGrypeListingURL,
			wantDir:          filepath.Join(xdg.CacheHome, defaultDBDirName),
			wantUpdate:       true,
			wantRequireCheck: true,
		},
		{
			name:         "strict gate without update requires nothing",
			skipDBUpdate: true,
			failOnStale:  true,
			wantURL:      defaultGrypeListingURL,
			wantDir:      filepath.Join(xdg.CacheHome, defaultDBDirName),
			wantUpdate:   false,
		},
		{
			name:       "custom http URL overrides default",
			grypeURL:   "http://example.com/custom-db/listing.json",
			wantURL:    "http://example.com/custom-db/listing.json",
			wantDir:    filepath.Join(xdg.CacheHome, defaultDBDirName),
			wantUpdate: true,
		},
		{
			name:     "custom URL without host is rejected",
			grypeURL: "http:///custom-db/listing.json",
			wantErr:  "invalid grype DB URL: missing host",
		},
		{
			name:     "unsupported URL scheme is rejected",
			grypeURL: "ftp://example.com/custom-db/listing.json",
			wantErr:  "invalid scheme: ftp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			distCfg, installCfg, shouldUpdate, err := NewDefaultDBConfig(tt.grypeURL, tt.skipDBUpdate, tt.failOnStale)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.EqualError(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantURL, distCfg.LatestURL)
			assert.Equal(t, tt.wantDir, installCfg.DBRootDir)
			assert.Equal(t, tt.wantUpdate, shouldUpdate)
			assert.Equal(t, tt.wantRequireCheck, distCfg.RequireUpdateCheck)
		})
	}
}

func TestDefaultMatcherConfig(t *testing.T) {
	cfg := defaultMatcherConfig()
	assert.Equal(t, "https://search.maven.org/solrsearch/select", cfg.Java.MavenBaseURL)
	assert.False(t, cfg.Java.UseCPEs)
	assert.False(t, cfg.Ruby.UseCPEs)
	assert.False(t, cfg.Python.UseCPEs)
	assert.False(t, cfg.Dotnet.UseCPEs)
	assert.False(t, cfg.Javascript.UseCPEs)
	assert.False(t, cfg.Golang.UseCPEs)
	assert.True(t, cfg.Golang.AlwaysUseCPEForStdlib)
	assert.False(t, cfg.Golang.AllowMainModulePseudoVersionComparison)
	assert.True(t, cfg.Stock.UseCPEs)
}

func TestNewDefaultDBConfig_SanitizationHarden(t *testing.T) {
	tests := []struct {
		name        string
		inputURL    string
		wantHost    string
		wantDefault bool
		wantErr     bool
	}{
		{
			name:        "valid URL with leading trailing spaces",
			inputURL:    "  https://custom-registry.io/db   ",
			wantHost:    "custom-registry.io",
			wantDefault: false,
			wantErr:     false,
		},
		{
			name:        "valid URL with trailing newline",
			inputURL:    "https://custom-registry.io/db\n",
			wantHost:    "custom-registry.io",
			wantDefault: false,
			wantErr:     false,
		},
		{
			name:        "whitespace only input falls back to default",
			inputURL:    "   ",
			wantDefault: true,
			wantErr:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			distCfg, _, _, err := NewDefaultDBConfig(tt.inputURL, false, false)

			if (err != nil) != tt.wantErr {
				t.Fatalf("NewDefaultDBConfig() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.wantDefault {
				if distCfg.LatestURL != defaultGrypeListingURL {
					t.Fatalf("expected default URL %q, got %q", defaultGrypeListingURL, distCfg.LatestURL)
				}
				return
			}

			if !strings.Contains(distCfg.LatestURL, tt.wantHost) {
				t.Fatalf("expected URL to contain host %q, got %q", tt.wantHost, distCfg.LatestURL)
			}
		})
	}
}

func TestFilterMatchesBasedOnSeverity(t *testing.T) {
	provider := stubVulnerabilityProvider{
		metadataByID: map[string]*vulnerability.Metadata{
			"CVE-high": {
				Severity: "high",
			},
			"CVE-medium": {
				Severity: "medium",
			},
		},
		errByID: map[string]error{
			"CVE-error": errors.New("lookup failed"),
		},
	}

	remainingMatches := match.NewMatches(
		makeTestMatch("CVE-high"),
		makeTestMatch("CVE-medium"),
		makeTestMatch("CVE-error"),
	)

	t.Run("nil severity exceptions keep all matches", func(t *testing.T) {
		filtered := filterMatchesBasedOnSeverity(nil, remainingMatches, provider)
		assert.ElementsMatch(t, []string{"CVE-high", "CVE-medium", "CVE-error"}, matchIDs(filtered))
	})

	t.Run("empty severity exceptions keep all matches", func(t *testing.T) {
		filtered := filterMatchesBasedOnSeverity([]string{}, remainingMatches, provider)
		assert.ElementsMatch(t, []string{"CVE-high", "CVE-medium", "CVE-error"}, matchIDs(filtered))
	})

	t.Run("metadata lookup errors preserve matches", func(t *testing.T) {
		filtered := filterMatchesBasedOnSeverity([]string{"HIGH"}, remainingMatches, provider)
		assert.ElementsMatch(t, []string{"CVE-medium", "CVE-error"}, matchIDs(filtered))
	})

	t.Run("embedded severity filters out match with nil provider without panic", func(t *testing.T) {
		embeddedMatches := match.NewMatches(
			makeThresholdTestMatchWithMetadata("CVE-high", "High"),
			makeThresholdTestMatchWithMetadata("CVE-low", "Low"),
		)
		filtered := filterMatchesBasedOnSeverity([]string{"High"}, embeddedMatches, nil)
		assert.ElementsMatch(t, []string{"CVE-low"}, matchIDs(filtered))
	})

	t.Run("embedded severity preferred when provider errors", func(t *testing.T) {
		m := makeThresholdTestMatchWithMetadata("CVE-error", "High")
		matches := match.NewMatches(m)
		filtered := filterMatchesBasedOnSeverity([]string{"High"}, matches, provider)
		assert.Empty(t, matchIDs(filtered))
	})

	t.Run("provider returning nil metadata without error preserves match without panic", func(t *testing.T) {
		matches := match.NewMatches(makeTestMatch("CVE-not-found"))
		filtered := filterMatchesBasedOnSeverity([]string{"High"}, matches, provider)
		assert.ElementsMatch(t, []string{"CVE-not-found"}, matchIDs(filtered))
	})

	t.Run("whitespace trimmed on severity exceptions", func(t *testing.T) {
		filtered := filterMatchesBasedOnSeverity([]string{" HIGH ", "  "}, remainingMatches, provider)
		assert.ElementsMatch(t, []string{"CVE-medium", "CVE-error"}, matchIDs(filtered))
	})
}

func TestGetMatchers(t *testing.T) {
	t.Run("default matchers", func(t *testing.T) {
		matchers := getMatchers(true)
		assert.NotNil(t, matchers)
		assert.NotEmpty(t, matchers)
	})

	t.Run("custom matchers", func(t *testing.T) {
		matchers := getMatchers(false)
		assert.NotNil(t, matchers)
		assert.NotEmpty(t, matchers)
	})
}

func TestNewScanServiceIntegration(t *testing.T) {
	if testing.Short() || os.Getenv("KUBESCAPE_INTEGRATION_TESTS") != "1" {
		t.Skip("skipping integration test; set KUBESCAPE_INTEGRATION_TESTS=1 to run")
	}
	distCfg, installCfg, _, _ := NewDefaultDBConfig("", false, false)

	svc, err := NewScanService(distCfg, installCfg)
	require.NoError(t, err)
	defer svc.Close()
	assert.True(t, svc.useDefaultMatchers)
}

func TestWrapDBLoadError(t *testing.T) {
	baseErr := errors.New("failed to load vulnerability db: boom")
	t.Run("update enabled returns original error", func(t *testing.T) {
		assert.Equal(t, baseErr, wrapDBLoadError(baseErr, true))
	})
	t.Run("skip update adds actionable hint", func(t *testing.T) {
		got := wrapDBLoadError(baseErr, false)
		assert.ErrorIs(t, got, baseErr)
		assert.ErrorContains(t, got, "local vulnerability database could not be used")
		assert.ErrorContains(t, got, "--skip-db-update")
	})
}

func TestCheckDBAge(t *testing.T) {
	fixedNow := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	oldNow := dbNowFunc
	dbNowFunc = func() time.Time { return fixedNow }
	defer func() { dbNowFunc = oldNow }()

	maxAge := 5 * 24 * time.Hour
	tests := []struct {
		name      string
		status    *vulnerability.ProviderStatus
		maxAge    time.Duration
		wantWarn  bool
		wantStale bool
	}{
		{"nil status is fresh", nil, maxAge, false, false},
		{"zero Built warns but never fails", &vulnerability.ProviderStatus{}, maxAge, true, false},
		{"fresh DB is silent", &vulnerability.ProviderStatus{Built: fixedNow.Add(-24 * time.Hour)}, maxAge, false, false},
		{"boundary is fresh", &vulnerability.ProviderStatus{Built: fixedNow.Add(-maxAge)}, maxAge, false, false},
		{"stale DB warns and flags", &vulnerability.ProviderStatus{Built: fixedNow.Add(-10 * 24 * time.Hour)}, maxAge, true, true},
		{"future Built warns but never fails", &vulnerability.ProviderStatus{Built: fixedNow.Add(time.Hour)}, maxAge, true, false},
		{"custom max age honored", &vulnerability.ProviderStatus{Built: fixedNow.Add(-8 * 24 * time.Hour)}, 10 * 24 * time.Hour, false, false},
		{"non-positive max age selects default", &vulnerability.ProviderStatus{Built: fixedNow.Add(-10 * 24 * time.Hour)}, 0, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warn, stale := CheckDBAge(tt.status, tt.maxAge)
			assert.Equal(t, tt.wantStale, stale)
			if tt.wantWarn {
				assert.NotEmpty(t, warn)
			} else {
				assert.Empty(t, warn)
			}
		})
	}
}

func TestEnforceDBAge(t *testing.T) {
	fixedNow := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	oldNow := dbNowFunc
	dbNowFunc = func() time.Time { return fixedNow }
	defer func() { dbNowFunc = oldNow }()

	stale := &vulnerability.ProviderStatus{Built: fixedNow.Add(-30 * 24 * time.Hour)}
	fresh := &vulnerability.ProviderStatus{Built: fixedNow.Add(-time.Hour)}

	t.Run("nil service is a no-op", func(t *testing.T) {
		assert.NoError(t, EnforceDBAge(nil, false, true, 0))
	})
	t.Run("fresh DB never errors", func(t *testing.T) {
		assert.NoError(t, EnforceDBAge(&Service{dbStatus: fresh}, false, true, 0))
	})
	t.Run("stale DB warns only by default", func(t *testing.T) {
		assert.NoError(t, EnforceDBAge(&Service{dbStatus: stale}, false, false, 0))
	})
	t.Run("stale DB with skipped update and flag fails", func(t *testing.T) {
		err := EnforceDBAge(&Service{dbStatus: stale}, false, true, 0)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--max-db-age")
	})
	t.Run("stale DB that was just updated warns only even with flag", func(t *testing.T) {
		assert.NoError(t, EnforceDBAge(&Service{dbStatus: stale}, true, true, 0))
	})
	t.Run("unknown build time never fails", func(t *testing.T) {
		assert.NoError(t, EnforceDBAge(&Service{dbStatus: &vulnerability.ProviderStatus{}}, false, true, 0))
	})
}

func TestResolveDBAgeGate(t *testing.T) {
	t.Run("flags pass through", func(t *testing.T) {
		fail, maxAge := ResolveDBAgeGate(true, true, time.Hour, true)
		assert.True(t, fail)
		assert.Equal(t, time.Hour, maxAge)
	})
	t.Run("env fallback applies when flags unset", func(t *testing.T) {
		t.Setenv("KS_FAIL_ON_STALE_DB", "true")
		t.Setenv("KS_MAX_DB_AGE", "72h")
		fail, maxAge := ResolveDBAgeGate(false, false, 0, false)
		assert.True(t, fail)
		assert.Equal(t, 72*time.Hour, maxAge)
	})
	t.Run("explicit false beats env true", func(t *testing.T) {
		t.Setenv("KS_FAIL_ON_STALE_DB", "true")
		fail, _ := ResolveDBAgeGate(false, true, 0, false)
		assert.False(t, fail)
	})
	t.Run("explicit zero beats env duration", func(t *testing.T) {
		t.Setenv("KS_MAX_DB_AGE", "2160h")
		_, maxAge := ResolveDBAgeGate(false, false, 0, true)
		assert.Equal(t, time.Duration(0), maxAge)
	})
	t.Run("invalid env is ignored", func(t *testing.T) {
		t.Setenv("KS_FAIL_ON_STALE_DB", "notabool")
		t.Setenv("KS_MAX_DB_AGE", "bogus")
		fail, maxAge := ResolveDBAgeGate(false, false, 0, false)
		assert.False(t, fail)
		assert.Equal(t, time.Duration(0), maxAge)
	})
}

func TestLoadVulnerabilityDBStrictFailsOnCheckError(t *testing.T) {
	unreachable := distribution.Config{
		LatestURL:          "http://127.0.0.1:9/definitely-not-here",
		RequireUpdateCheck: true,
	}
	installCfg := installation.Config{DBRootDir: t.TempDir()}

	// Strict gate: a failed update check surfaces as a load error instead of
	// silently serving the (absent/stale) cache.
	_, _, err := NewVulnerabilityDB(unreachable, installCfg, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to update db")

	// Lenient default: the same failure is swallowed by grype and surfaces
	// later as a missing/unusable local database, never as an update error.
	unreachable.RequireUpdateCheck = false
	_, _, err = NewVulnerabilityDB(unreachable, installCfg, true)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "unable to update db")
}

// TestPatchBoundaryStaysWarnOnly replays patch's exact boundary contract: it
// pins fail=false as if explicitly passed (so even KS_FAIL_ON_STALE_DB=true
// cannot enable strictness), builds the DB config without the update check,
// and enforces warn-only on a stale cache. A transient mirror failure must
// therefore never abort patching when a usable cache exists.
func TestPatchBoundaryStaysWarnOnly(t *testing.T) {
	t.Setenv("KS_FAIL_ON_STALE_DB", "true")
	t.Setenv("KS_MAX_DB_AGE", "72h")

	fixedNow := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	oldNow := dbNowFunc
	dbNowFunc = func() time.Time { return fixedNow }
	defer func() { dbNowFunc = oldNow }()

	// Patch boundary: strict pinned off, warning threshold still env-resolved.
	fail, maxDBAge := ResolveDBAgeGate(false, true, 0, false)
	assert.False(t, fail)
	assert.Equal(t, 72*time.Hour, maxDBAge)

	distCfg, _, shouldUpdate, err := NewDefaultDBConfig("", false, fail)
	require.NoError(t, err)
	assert.True(t, shouldUpdate)
	assert.False(t, distCfg.RequireUpdateCheck)

	// Usable-but-stale cache under a failed refresh: warn-only, never fatal.
	stale := &vulnerability.ProviderStatus{Built: fixedNow.Add(-30 * 24 * time.Hour)}
	assert.NoError(t, EnforceDBAge(&Service{dbStatus: stale}, shouldUpdate, fail, maxDBAge))
}

func TestMatchPackages(t *testing.T) {
	goNamespace := "github:language:" + syftpkg.Go.String()
	provider := mock.VulnerabilityProvider(
		vulnerability.Vulnerability{
			PackageName: "github.com/containerd/containerd",
			Constraint:  version.MustGetConstraint("< 1.7.27", version.GolangFormat),
			Reference: vulnerability.Reference{
				ID:        "CVE-2024-40635",
				Namespace: goNamespace,
				Internal:  vulnerability.Metadata{Severity: "Medium"},
			},
		},
		vulnerability.Vulnerability{
			PackageName: "github.com/containerd/containerd",
			Constraint:  version.MustGetConstraint("< 1.7.20", version.GolangFormat),
			Reference: vulnerability.Reference{
				ID:        "CVE-0000-0001",
				Namespace: goNamespace,
				Internal:  vulnerability.Metadata{Severity: "High"},
			},
		},
	)

	containerd := func(v string) []grypepkg.Package {
		return []grypepkg.Package{{
			ID:       grypepkg.ID("containerd-" + v),
			Name:     "github.com/containerd/containerd",
			Version:  v,
			Type:     syftpkg.GoModulePkg,
			Language: syftpkg.Go,
		}}
	}

	tests := []struct {
		name                    string
		version                 string
		vulnerabilityExceptions []string
		severityExceptions      []string
		wantMatches             []string
		wantIgnored             []string
	}{
		{
			name:        "vulnerable version matches every affected CVE",
			version:     "v1.7.11",
			wantMatches: []string{"CVE-2024-40635", "CVE-0000-0001"},
		},
		{
			name:        "partially fixed version matches only the open CVE",
			version:     "v1.7.20",
			wantMatches: []string{"CVE-2024-40635"},
		},
		{
			name:    "fixed version has no matches",
			version: "v1.7.27",
		},
		{
			name:                    "vulnerability exceptions move matches to ignored",
			version:                 "v1.7.11",
			vulnerabilityExceptions: []string{"CVE-0000-0001"},
			wantMatches:             []string{"CVE-2024-40635"},
			wantIgnored:             []string{"CVE-0000-0001"},
		},
		{
			name:               "severity exceptions drop matches",
			version:            "v1.7.11",
			severityExceptions: []string{"MEDIUM"},
			wantMatches:        []string{"CVE-0000-0001"},
		},
		{
			name:               "severity exceptions ignore case",
			version:            "v1.7.11",
			severityExceptions: []string{"medium"},
			wantMatches:        []string{"CVE-0000-0001"},
		},
	}

	for _, useDefaultMatchers := range []bool{true, false} {
		svc := &Service{vp: provider, useDefaultMatchers: useDefaultMatchers}
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/defaultMatchers=%t", tt.name, useDefaultMatchers), func(t *testing.T) {
				matches, ignored, err := svc.MatchPackages(containerd(tt.version), grypepkg.Context{}, tt.vulnerabilityExceptions, tt.severityExceptions)
				require.NoError(t, err)
				assert.ElementsMatch(t, tt.wantMatches, matchIDs(matches))

				ignoredIDs := make([]string, 0, len(ignored))
				for _, m := range ignored {
					ignoredIDs = append(ignoredIDs, m.Vulnerability.ID)
				}
				assert.ElementsMatch(t, tt.wantIgnored, ignoredIDs)
			})
		}
	}
}

func TestMatchPackagesUsesDistroContext(t *testing.T) {
	provider := mock.VulnerabilityProvider(vulnerability.Vulnerability{
		PackageName: "kernel",
		Constraint:  version.MustGetConstraint("< 5.10.209-198.858.amzn2", version.RpmFormat),
		Reference: vulnerability.Reference{
			ID:        "CVE-2024-1086",
			Namespace: "amazon:distro:amazonlinux:2",
			Internal:  vulnerability.Metadata{Severity: "High"},
		},
	})
	svc := &Service{vp: provider, useDefaultMatchers: true}

	kernel := func(v string, d *distro.Distro) []grypepkg.Package {
		return []grypepkg.Package{{
			ID:      grypepkg.ID("kernel-" + v),
			Name:    "kernel",
			Version: v,
			Type:    syftpkg.RpmPkg,
			Distro:  d,
		}}
	}
	amzn2 := distro.New(distro.AmazonLinux, "2", "")

	tests := []struct {
		name        string
		packages    []grypepkg.Package
		wantMatches []string
	}{
		{
			name:        "vulnerable kernel on the advisory distro matches",
			packages:    kernel("5.10.205-195.807.amzn2", amzn2),
			wantMatches: []string{"CVE-2024-1086"},
		},
		{
			name:     "fixed kernel does not match",
			packages: kernel("5.10.209-198.858.amzn2", amzn2),
		},
		{
			name:     "same kernel version on another distro does not match",
			packages: kernel("5.10.205-195.807.amzn2", distro.New(distro.RedHat, "9", "")),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches, _, err := svc.MatchPackages(tt.packages, grypepkg.Context{}, nil, nil)
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.wantMatches, matchIDs(matches))
		})
	}
}

func TestMatchPackagesNilProvider(t *testing.T) {
	svc := &Service{}
	matches, ignored, err := svc.MatchPackages(nil, grypepkg.Context{}, nil, nil)
	require.Error(t, err)
	assert.Zero(t, matches.Count())
	assert.Empty(t, ignored)
}

func captureImagescanLogs(t *testing.T) func() string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "imagescan-log-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })

	prev := logger.L().GetWriter()
	logger.L().SetWriter(f)
	t.Cleanup(func() { logger.L().SetWriter(prev) })

	return func() string {
		require.NoError(t, f.Sync())
		b, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		return string(b)
	}
}

func TestNewDefaultDBConfig_UserinfoEndedByRawSeparator(t *testing.T) {
	// A raw '/', '?' or '#' in the user info ends the authority. Where the text
	// before it still parses as a host, url.Parse reports no user info at all.
	for _, raw := range []string{
		"https://abc/def+ghiSECRET@mirror.example.com/listing.json",
		"https://alice:123?pwSECRET@mirror.example.com/listing.json",
		"https://alice:123/pwSECRET@mirror.example.com/listing.json",
		"https://tokSECRET#rest@mirror.example.com/listing.json",
		"https://alice:123#pwSECRET@mirror.example.com/listing.json",
		"https://alice:/pwSECRET@mirror.example.com/listing.json",
		"http://alice:123?pwSECRET@mirror.example.com/listing.json",
	} {
		t.Run(raw, func(t *testing.T) {
			assert.Equal(t, strings.SplitN(raw, "//", 2)[0]+"//mirror.example.com/listing.json", RedactDBURLCredentials(raw))

			readLogs := captureImagescanLogs(t)
			_, _, _, err := NewDefaultDBConfig(raw, true, false)
			require.Error(t, err, "the database would be fetched from the wrong host")
			assert.NotContains(t, err.Error(), "SECRET")
			assert.NotContains(t, err.Error(), "alice")
			assert.NotContains(t, err.Error(), "abc")

			logs := readLogs()
			assert.NotContains(t, logs, "SECRET")
			assert.NotContains(t, logs, "alice")
			assert.NotContains(t, logs, "abc")
		})
	}
}

func TestNewDefaultDBConfig_CredentialRedactionAndHTTPGuard(t *testing.T) {
	t.Run("https URL with userinfo keeps fetch URL functional and redacts logs", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		distCfg, _, _, err := NewDefaultDBConfig("https://alice:dbCredValue99@mirror.example.com/custom-db/listing.json", false, false)
		require.NoError(t, err)
		assert.Equal(t, "https://alice:dbCredValue99@mirror.example.com/custom-db/listing.json", distCfg.LatestURL)

		logs := readLogs()
		assert.Contains(t, logs, "https://mirror.example.com/custom-db/listing.json")
		assert.NotContains(t, logs, "dbCredValue99")
		assert.NotContains(t, logs, "alice")
	})

	t.Run("https URL with single bearer-style username redacts logs", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("https://bearerValueOnly88@mirror.example.com/custom-db/listing.json", false, false)
		require.NoError(t, err)

		logs := readLogs()
		assert.Contains(t, logs, "https://mirror.example.com/custom-db/listing.json")
		assert.NotContains(t, logs, "bearerValueOnly88")
	})

	t.Run("http URL with embedded credentials is rejected without leaking credentials", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("http://alice:dbCredValue99@mirror.example.com/custom-db/listing.json", false, false)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "dbCredValue99")
		assert.NotContains(t, err.Error(), "alice")

		logs := readLogs()
		assert.NotContains(t, logs, "dbCredValue99")
		assert.NotContains(t, logs, "alice")
	})

	t.Run("malformed credentialed URL does not leak credentials in error or logs", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("https://alice:a'bCred77@mirror.example.com/%zz", false, false)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "a'bCred77")
		assert.NotContains(t, err.Error(), "alice")

		logs := readLogs()
		assert.NotContains(t, logs, "a'bCred77")
		assert.NotContains(t, logs, "alice")
	})

	t.Run("unsupported scheme with credentials does not leak credentials", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("ftp://alice:dbCredValue99@mirror.example.com/listing.json", false, false)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "dbCredValue99")
		assert.NotContains(t, err.Error(), "alice")

		logs := readLogs()
		assert.NotContains(t, logs, "dbCredValue99")
		assert.NotContains(t, logs, "alice")
	})

	t.Run("malformed userinfo containing whitespace uses placeholder in error and logs", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("https://alice:db Secret99@mirror.example.com/listing.json", false, false)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "Secret99")
		assert.NotContains(t, err.Error(), "alice")

		logs := readLogs()
		assert.NotContains(t, logs, "Secret99")
		assert.NotContains(t, logs, "alice")
	})

	t.Run("opaque URL with credentials is masked in error and logs", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("https:alice:dbCredValue99@mirror.example.com/listing.json", false, false)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "dbCredValue99")
		assert.NotContains(t, err.Error(), "alice")

		logs := readLogs()
		assert.NotContains(t, logs, "dbCredValue99")
		assert.NotContains(t, logs, "alice")
	})

	t.Run("parser error cause fragments with credentials are not exposed", func(t *testing.T) {
		readLogs := captureImagescanLogs(t)
		_, _, _, err := NewDefaultDBConfig("https://alice:dbCredValue99?@mirror.example.com/listing.json", false, false)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "dbCredValue99")
		assert.NotContains(t, err.Error(), "alice")
		assert.Nil(t, errors.Unwrap(err))

		logs := readLogs()
		assert.NotContains(t, logs, "dbCredValue99")
		assert.NotContains(t, logs, "alice")
	})
}

type staticTestKeychain struct{}

func (staticTestKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	return authn.FromConfig(authn.AuthConfig{Username: "u", Password: "p"}), nil
}

type staticIdentityTokenKeychain struct{}

func (staticIdentityTokenKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	return authn.FromConfig(authn.AuthConfig{IdentityToken: "secret-identity-token"}), nil
}

func TestHTTPOnlyCredentialGuard(t *testing.T) {
	// 1. Plain-HTTP authenticated requests must be refused at the scanner transport without mutating http.DefaultTransport.
	var plainSawAuth bool
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			plainSawAuth = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()

	guarded := &httpsOnlyAuthTransport{base: http.DefaultTransport.(*http.Transport).Clone()}
	client := &http.Client{Transport: guarded}
	req, err := http.NewRequest(http.MethodGet, plainSrv.URL+"/v2/", nil)
	require.NoError(t, err)
	req.SetBasicAuth("alice", "secret")
	resp, err := client.Do(req)
	require.Error(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	assert.Contains(t, err.Error(), "plain http")
	assert.False(t, plainSawAuth, "plain-HTTP server must never receive Authorization header")

	// 2. End-to-end HTTP bearer challenge with Docker keychain IdentityToken (refresh_token in POST body)
	// must be refused before refresh_token is transmitted over plaintext HTTP.
	var sawRefreshToken atomic.Bool
	var bearerSrv *httptest.Server
	bearerSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:ns/img:pull"`, bearerSrv.URL))
			w.WriteHeader(http.StatusUnauthorized)
		case "/token":
			_ = r.ParseForm()
			if r.Form.Get("refresh_token") != "" {
				sawRefreshToken.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"should-not-reach"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer bearerSrv.Close()

	bearerHost := strings.TrimPrefix(bearerSrv.URL, "http://")
	_, _, _, err = provideFromRegistryWithGuard(context.Background(), bearerHost+"/ns/img:v1", RegistryCredentials{}, ScanOptions{}, staticIdentityTokenKeychain{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plain http")
	assert.False(t, sawRefreshToken.Load(), "plaintext HTTP bearer realm must never receive keychain IdentityToken refresh_token")

	// 3. Trusted HTTPS on a private IP (127.0.0.1) must preserve both explicit and keychain credentials,
	// and concurrent requests using both guarded transport and http.DefaultClient must be race-free.
	var mu sync.Mutex
	var authHeaders []string
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	tlsBase := http.DefaultTransport.(*http.Transport).Clone()
	tlsBase.TLSClientConfig.RootCAs = pool
	tlsClient := &http.Client{Transport: &httpsOnlyAuthTransport{base: tlsBase}}

	tlsHost := strings.TrimPrefix(tlsSrv.URL, "https://")
	explicitCreds := sanitizeCredentialsForTransport(tlsHost+"/ns/img:v1", RegistryCredentials{
		Authority: tlsHost,
		Username:  "alice",
		Password:  "secret",
	})
	require.True(t, explicitCreds.hasAuthenticator(), "explicit creds for private-IP HTTPS registry must be preserved")

	regOpts := getRegistryOptions(explicitCreds, staticTestKeychain{})
	explicitAuth := regOpts.Authenticator(tlsHost)
	explicitCfg, err := explicitAuth.Authorization()
	require.NoError(t, err)
	reqExplicit, err := http.NewRequest(http.MethodGet, tlsSrv.URL+"/v2/", nil)
	require.NoError(t, err)
	reqExplicit.SetBasicAuth(explicitCfg.Username, explicitCfg.Password)
	r1, err := tlsClient.Do(reqExplicit)
	require.NoError(t, err)
	_ = r1.Body.Close()

	kcOpts := getRegistryOptions(RegistryCredentials{}, staticTestKeychain{})
	kcAuth, err := kcOpts.Keychain.Resolve(stubResource{registry: tlsHost})
	require.NoError(t, err)
	kcCfg, err := kcAuth.Authorization()
	require.NoError(t, err)
	reqKC, err := http.NewRequest(http.MethodGet, tlsSrv.URL+"/v2/", nil)
	require.NoError(t, err)
	reqKC.SetBasicAuth(kcCfg.Username, kcCfg.Password)
	r2, err := tlsClient.Do(reqKC)
	require.NoError(t, err)
	_ = r2.Body.Close()

	// Concurrent requests against http.DefaultClient + guarded transport.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, gErr := http.DefaultClient.Get(plainSrv.URL + "/v2/")
			if gErr == nil {
				_ = r.Body.Close()
			}
			tReq, _ := http.NewRequest(http.MethodGet, tlsSrv.URL+"/v2/", nil)
			tReq.SetBasicAuth("alice", "secret")
			tr, tErr := tlsClient.Do(tReq)
			if tErr == nil {
				_ = tr.Body.Close()
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	assert.GreaterOrEqual(t, len(authHeaders), 2)
	assert.NotEmpty(t, authHeaders[0])
	assert.NotEmpty(t, authHeaders[1])

	// 4. Docker Hub aliases match, while unrelated authorities are filtered.
	hubCreds := RegistryCredentials{
		Authority: "docker.io",
		Username:  "alice",
		Password:  "secret",
	}
	assert.Equal(t, hubCreds, sanitizeCredentialsForTransport("python:3.11-slim", hubCreds))
	assert.Equal(t, RegistryCredentials{}, sanitizeCredentialsForTransport("python:3.11-slim", RegistryCredentials{
		Authority: "10.0.0.5:5000",
		Username:  "alice",
		Password:  "secret",
	}))
}

func TestRemovePackagesByOverlap(t *testing.T) {
	osPkg := syftpkg.Package{
		Name:    "python3.9",
		Version: "3.9.2-1",
		Type:    syftpkg.DebPkg,
	}
	osPkg.SetID()

	matchingBin := syftpkg.Package{
		Name:    "python",
		Version: "3.9.2",
		Type:    syftpkg.BinaryPkg,
	}
	matchingBin.SetID()

	mismatchedBin := syftpkg.Package{
		Name:    "python-custom",
		Version: "3.11.0",
		Type:    syftpkg.BinaryPkg,
	}
	mismatchedBin.SetID()

	independentBin := syftpkg.Package{
		Name:    "jq",
		Version: "1.6",
		Type:    syftpkg.BinaryPkg,
	}
	independentBin.SetID()

	catalog := syftpkg.NewCollection(osPkg, matchingBin, mismatchedBin, independentBin)
	relationships := []artifact.Relationship{
		{From: osPkg, To: matchingBin, Type: artifact.OwnershipByFileOverlapRelationship},
		{From: osPkg, To: mismatchedBin, Type: artifact.OwnershipByFileOverlapRelationship},
	}
	dst := &distro.Distro{Type: distro.Debian}

	filtered := removePackagesByOverlap(catalog, relationships, dst)
	assert.NotNil(t, filtered.Package(osPkg.ID()))
	assert.Nil(t, filtered.Package(matchingBin.ID()), "overlapping binary with matching version prefix must be dropped")
	assert.NotNil(t, filtered.Package(mismatchedBin.ID()), "overlapping binary with non-matching version must be retained")
	assert.NotNil(t, filtered.Package(independentBin.ID()), "non-overlapping binary must be retained")
}

func buildAlpinePkgTestImage(t *testing.T, pkgName, osName, arch string) containerregistryV1.Image {
	t.Helper()

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	apkInstalled := fmt.Sprintf("P:%s\nV:1.2.4-r2\nA:x86_64\n\n", pkgName)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: "lib/apk/db/installed",
		Mode: 0o644,
		Size: int64(len(apkInstalled)),
	}))
	_, err := tw.Write([]byte(apkInstalled))
	require.NoError(t, err)
	require.NoError(t, tw.Close())

	layerBytes := tarBuf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(layerBytes)), nil
	})
	require.NoError(t, err)

	img, err := mutate.AppendLayers(empty.Image, layer)
	require.NoError(t, err)
	cf, err := img.ConfigFile()
	require.NoError(t, err)
	cf.OS = osName
	cf.Architecture = arch
	img, err = mutate.ConfigFile(img, cf)
	require.NoError(t, err)
	return img
}

func buildAlpineMuslTestImage(t *testing.T) containerregistryV1.Image {
	return buildAlpinePkgTestImage(t, "musl", "linux", "amd64")
}

func TestProvideFromRegistryWithGuard_LayeredImageAndPlatformMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(registry.New())
	defer srv.Close()

	prevBase := registryBaseTransport
	registryBaseTransport = func() *http.Transport {
		return srv.Client().Transport.(*http.Transport).Clone()
	}
	t.Cleanup(func() { registryBaseTransport = prevBase })

	img := buildAlpineMuslTestImage(t)

	host := strings.TrimPrefix(srv.URL, "https://")
	imageRef := host + "/ns/layered:v1"
	parsedRef, err := name.ParseReference(imageRef)
	require.NoError(t, err)
	require.NoError(t, remote.Write(parsedRef, img, remote.WithTransport(srv.Client().Transport)))

	// 1. Scanning the layered image with matching platform succeeds and catalogs musl from the layer.
	pkgs, _, sbomDoc, err := provideFromRegistryWithGuard(context.Background(), imageRef, RegistryCredentials{}, ScanOptions{Platform: "linux/amd64"}, nil)
	require.NoError(t, err)
	require.NotNil(t, sbomDoc)
	require.NotEmpty(t, pkgs)
	foundMusl := false
	for _, p := range pkgs {
		if p.Name == "musl" && p.Version == "1.2.4-r2" {
			foundMusl = true
			break
		}
	}
	assert.True(t, foundMusl, "expected musl package to be cataloged from layered image")

	// 2. Requesting linux/arm64 against a single linux/amd64 manifest must return ErrPlatformMismatch.
	_, _, _, err = provideFromRegistryWithGuard(context.Background(), imageRef, RegistryCredentials{}, ScanOptions{Platform: "linux/arm64"}, nil)
	var mismatchErr *image.ErrPlatformMismatch
	require.ErrorAs(t, err, &mismatchErr)
}

func newOfflineTLSRegistryForHosts(t *testing.T, dnsNames []string, handler http.Handler) (*httptest.Server, *http.Transport) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsedCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(parsedCert)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	targetAddr := srv.Listener.Addr().String()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, targetAddr)
	}
	return srv, transport
}

func TestScanWithOptions_LiteralImageRefBypassesGrypeSelectors(t *testing.T) {
	regHandler := registry.New()
	var mu sync.Mutex
	var requestedPaths []string
	_, transport := newOfflineTLSRegistryForHosts(t,
		[]string{"index.docker.io", "registry-1.docker.io"},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			requestedPaths = append(requestedPaths, r.URL.Path)
			mu.Unlock()
			regHandler.ServeHTTP(w, r)
		}),
	)

	prevBase := registryBaseTransport
	registryBaseTransport = func() *http.Transport { return transport.Clone() }
	t.Cleanup(func() { registryBaseTransport = prevBase })

	img := buildAlpineMuslTestImage(t)
	for _, refStr := range []string{"index.docker.io/library/sbom:1.0", "index.docker.io/library/dir:dir1"} {
		parsedRef, err := name.ParseReference(refStr)
		require.NoError(t, err)
		require.NoError(t, remote.Write(parsedRef, img, remote.WithTransport(transport)))
	}

	const localCycloneDXSBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "type": "library",
      "name": "local-sbom-package",
      "version": "9.9.9",
      "purl": "pkg:golang/example.com/local-sbom-package@9.9.9"
    }
  ]
}`

	svc := &Service{
		vp:        stubVulnerabilityProvider{},
		vexClient: NewVexClient(),
		sources:   nil, // mirrors workload image scan Service (core/core/scan.go)
	}

	assertPkgNames := func(t *testing.T, data *cautils.ImageScanData) []string {
		t.Helper()
		names := make([]string, 0, len(data.Packages))
		for _, p := range data.Packages {
			names = append(names, p.Name)
		}
		return names
	}

	t.Run("missing local file fails in Grype selector mode but resolves registry image in literal mode", func(t *testing.T) {
		tmpDir := t.TempDir()
		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(tmpDir))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		mu.Lock()
		requestedPaths = nil
		mu.Unlock()

		_, err = svc.ScanWithOptions(context.Background(), "sbom:1.0", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: false})
		require.Error(t, err)
		assert.ErrorIs(t, err, os.ErrNotExist)
		mu.Lock()
		assert.Empty(t, requestedPaths, "non-literal sbom:1.0 must fail opening local file without hitting registry")
		mu.Unlock()

		res, err := svc.ScanWithOptions(context.Background(), "sbom:1.0", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, "sbom:1.0", res.Image)
		assert.Contains(t, assertPkgNames(t, res), "musl")
		mu.Lock()
		assert.Contains(t, requestedPaths, "/v2/library/sbom/manifests/1.0")
		mu.Unlock()
	})

	t.Run("existing local SBOM file hijacks selector mode but literal mode pulls OCI registry image", func(t *testing.T) {
		tmpDir := t.TempDir()
		sbomFile := filepath.Join(tmpDir, "1.0")
		require.NoError(t, os.WriteFile(sbomFile, []byte(localCycloneDXSBOM), 0o600))
		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(tmpDir))
		// Registered after t.TempDir() so LIFO cleanup restores WD and collects any
		// unclosed *os.File opened by Grype's syftSBOMProvider before TempDir RemoveAll (Windows).
		t.Cleanup(func() {
			_ = os.Chdir(origWD)
			for i := 0; i < 10; i++ {
				runtime.GC()
				if err := os.Remove(sbomFile); err == nil || errors.Is(err, os.ErrNotExist) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		})

		mu.Lock()
		requestedPaths = nil
		mu.Unlock()

		localRes, err := svc.ScanWithOptions(context.Background(), "sbom:1.0", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: false})
		require.NoError(t, err)
		assert.Contains(t, assertPkgNames(t, localRes), "local-sbom-package")
		localRes = nil
		mu.Lock()
		assert.Empty(t, requestedPaths, "CLI selector sbom:1.0 must still read local SBOM file")
		mu.Unlock()

		literalRes, err := svc.ScanWithOptions(context.Background(), "sbom:1.0", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, err)
		pkgNames := assertPkgNames(t, literalRes)
		assert.Contains(t, pkgNames, "musl")
		assert.NotContains(t, pkgNames, "local-sbom-package", "literal mode must never ingest local SBOM file 1.0")
		mu.Lock()
		assert.Contains(t, requestedPaths, "/v2/library/sbom/manifests/1.0")
		mu.Unlock()
	})

	t.Run("existing local directory is ignored when scanning dir:dir1 in literal mode", func(t *testing.T) {
		tmpDir := t.TempDir()
		apkDir := filepath.Join(tmpDir, "dir1", "lib", "apk", "db")
		require.NoError(t, os.MkdirAll(apkDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(apkDir, "installed"), []byte("P:local-dir-pkg\nV:2.0.0\nA:x86_64\n\n"), 0o600))
		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(tmpDir))
		t.Cleanup(func() {
			_ = os.Chdir(origWD)
			runtime.GC()
		})

		mu.Lock()
		requestedPaths = nil
		mu.Unlock()

		localRes, err := svc.ScanWithOptions(context.Background(), "dir:dir1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: false})
		require.NoError(t, err)
		assert.Contains(t, assertPkgNames(t, localRes), "local-dir-pkg")
		localRes = nil
		mu.Lock()
		assert.Empty(t, requestedPaths, "CLI selector dir:dir1 must scan local directory")
		mu.Unlock()

		literalRes, err := svc.ScanWithOptions(context.Background(), "dir:dir1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, err)
		pkgNames := assertPkgNames(t, literalRes)
		assert.Contains(t, pkgNames, "musl")
		assert.NotContains(t, pkgNames, "local-dir-pkg")
		mu.Lock()
		assert.Contains(t, requestedPaths, "/v2/library/dir/manifests/dir1")
		mu.Unlock()
	})
}

func TestProvideFromRegistryWithGuard_DefaultPlatformAndSchema1(t *testing.T) {
	nonHostArch := "arm64"
	if runtime.GOARCH == "arm64" {
		nonHostArch = "amd64"
	}

	regHandler := registry.New()
	hostImg := buildAlpinePkgTestImage(t, "host-arch-pkg", "linux", runtime.GOARCH)
	otherImg := buildAlpinePkgTestImage(t, "other-arch-pkg", "linux", nonHostArch)
	singleNonHostImg := buildAlpinePkgTestImage(t, "single-nonhost-pkg", "linux", nonHostArch)

	schema1Img := buildAlpineMuslTestImage(t)
	layers, err := schema1Img.Layers()
	require.NoError(t, err)
	require.Len(t, layers, 1)
	blobDigest, err := layers[0].Digest()
	require.NoError(t, err)
	blobRC, err := layers[0].Compressed()
	require.NoError(t, err)
	blobBytes, err := io.ReadAll(blobRC)
	require.NoError(t, err)
	require.NoError(t, blobRC.Close())

	schema1ManifestBytes := []byte(fmt.Sprintf(
		`{"schemaVersion":1,"name":"ns/schema1","tag":"v1","architecture":"amd64","fsLayers":[{"blobSum":%q}]}`,
		blobDigest.String(),
	))
	schema1Hash, _, err := containerregistryV1.SHA256(bytes.NewReader(schema1ManifestBytes))
	require.NoError(t, err)

	_, transport := newOfflineTLSRegistryForHosts(t,
		[]string{"offline.registry.local"},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/ns/schema1/manifests/v1":
				w.Header().Set("Content-Type", string(containerregistryV1Types.DockerManifestSchema1))
				w.Header().Set("Docker-Content-Digest", schema1Hash.String())
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(schema1ManifestBytes)))
				if r.Method != http.MethodHead {
					_, _ = w.Write(schema1ManifestBytes)
				}
				return
			case "/v2/ns/schema1/blobs/" + blobDigest.String():
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Docker-Content-Digest", blobDigest.String())
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(blobBytes)))
				if r.Method != http.MethodHead {
					_, _ = w.Write(blobBytes)
				}
				return
			}
			regHandler.ServeHTTP(w, r)
		}),
	)

	prevBase := registryBaseTransport
	registryBaseTransport = func() *http.Transport { return transport.Clone() }
	t.Cleanup(func() { registryBaseTransport = prevBase })

	singleRef, err := name.ParseReference("offline.registry.local/ns/single:v1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(singleRef, singleNonHostImg, remote.WithTransport(transport)))

	idx := mutate.IndexMediaType(empty.Index, containerregistryV1Types.OCIImageIndex)
	idx = mutate.AppendManifests(idx,
		mutate.IndexAddendum{
			Add: otherImg,
			Descriptor: containerregistryV1.Descriptor{
				Platform: &containerregistryV1.Platform{OS: "linux", Architecture: nonHostArch},
			},
		},
		mutate.IndexAddendum{
			Add: hostImg,
			Descriptor: containerregistryV1.Descriptor{
				Platform: &containerregistryV1.Platform{OS: "linux", Architecture: runtime.GOARCH},
			},
		},
	)
	multiRef, err := name.ParseReference("offline.registry.local/ns/multi:v1")
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(multiRef, idx, remote.WithTransport(transport)))

	nonHostOnlyIdx := mutate.IndexMediaType(empty.Index, containerregistryV1Types.OCIImageIndex)
	nonHostOnlyIdx = mutate.AppendManifests(nonHostOnlyIdx,
		mutate.IndexAddendum{
			Add: otherImg,
			Descriptor: containerregistryV1.Descriptor{
				Platform: &containerregistryV1.Platform{OS: "linux", Architecture: nonHostArch},
			},
		},
	)
	nonHostOnlyRef, err := name.ParseReference("offline.registry.local/ns/multi-nonhost:v1")
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(nonHostOnlyRef, nonHostOnlyIdx, remote.WithTransport(transport)))

	svc := &Service{
		vp:        stubVulnerabilityProvider{},
		vexClient: NewVexClient(),
	}

	pkgNames := func(res *cautils.ImageScanData) []string {
		out := make([]string, 0, len(res.Packages))
		for _, p := range res.Packages {
			out = append(out, p.Name)
		}
		return out
	}

	t.Run("multi-arch index defaults to linux/runtime.GOARCH when Platform is empty", func(t *testing.T) {
		res, scanErr := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/multi:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, scanErr)
		names := pkgNames(res)
		assert.Contains(t, names, "host-arch-pkg")
		assert.NotContains(t, names, "other-arch-pkg")
	})

	t.Run("multi-arch index selects non-host simulated architecture including single-arch index when Platform is empty", func(t *testing.T) {
		prevHostArch := hostArch
		hostArch = func() string { return nonHostArch }
		t.Cleanup(func() { hostArch = prevHostArch })

		res, scanErr := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/multi:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, scanErr)
		names := pkgNames(res)
		assert.Contains(t, names, "other-arch-pkg")
		assert.NotContains(t, names, "host-arch-pkg")

		resOnly, scanErrOnly := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/multi-nonhost:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, scanErrOnly)
		assert.Contains(t, pkgNames(resOnly), "other-arch-pkg")
	})

	t.Run("single-manifest non-host architecture does not trigger platform mismatch when Platform is empty", func(t *testing.T) {
		res, scanErr := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/single:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, scanErr)
		assert.Contains(t, pkgNames(res), "single-nonhost-pkg")
	})

	t.Run("Docker schema1 manifest succeeds without and with explicit Platform", func(t *testing.T) {
		resDefault, errDefault := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/schema1:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, errDefault)
		assert.Contains(t, pkgNames(resDefault), "musl")

		resExplicit, errExplicit := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/schema1:v1", RegistryCredentials{}, nil, nil, ScanOptions{Platform: "linux/amd64", LiteralImageRef: true})
		require.NoError(t, errExplicit)
		assert.Contains(t, pkgNames(resExplicit), "musl")
	})
}
