package imagescan

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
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

// TestMatchSeverity_TrimsEmbeddedMetadata pins that an embedded severity with
// surrounding whitespace matches the package's trimming ParseSeverity wrapper,
// including in the severity-exception filter.
func TestMatchSeverity_TrimsEmbeddedMetadata(t *testing.T) {
	const paddedSeverity = " Critical "
	m := makeThresholdTestMatchWithMetadata("CVE-padded", paddedSeverity)

	wrapperSeverity := ParseSeverity(paddedSeverity)
	sev, unknown := MatchSeverity(m, nil)
	filtered := filterMatchesBasedOnSeverity([]string{"Critical"}, match.NewMatches(m), nil)
	kept := filtered.Sorted()
	t.Logf("ParseSeverity(%q) -> %s", paddedSeverity, wrapperSeverity)
	t.Logf("MatchSeverity(metadata.Severity=%q) -> severity=%s unknown=%t", paddedSeverity, sev, unknown)
	t.Logf("filterMatchesBasedOnSeverity([\"Critical\"]) -> kept=%d", len(kept))

	assert.Equal(t, vulnerability.CriticalSeverity, wrapperSeverity)
	assert.Equal(t, wrapperSeverity, sev)
	assert.False(t, unknown)
	assert.Empty(t, kept, "a Critical severity exception must exclude a padded Critical match")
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
	_, _, _, err = new(registryScan).provideFromRegistryWithGuard(context.Background(), bearerHost+"/ns/img:v1", RegistryCredentials{}, ScanOptions{}, staticIdentityTokenKeychain{})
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
	t.Setenv("DOCKER_CONFIG", t.TempDir())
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
	pkgs, _, sbomDoc, err := new(registryScan).provideFromRegistryWithGuard(context.Background(), imageRef, RegistryCredentials{}, ScanOptions{Platform: "linux/amd64"}, nil)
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
	_, _, _, err = new(registryScan).provideFromRegistryWithGuard(context.Background(), imageRef, RegistryCredentials{}, ScanOptions{Platform: "linux/arm64"}, nil)
	var mismatchErr *image.ErrPlatformMismatch
	require.ErrorAs(t, err, &mismatchErr)
}

func TestGetRegistryOptions_NormalizesAuthority(t *testing.T) {
	const testPassword = "placeholder-not-a-secret"

	t.Run("mixed-case and https authorities authenticate via stereoscope and transport guard", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			authority string
			imageRef  string
			targetReg string
		}{
			{
				name:      "mixed-case custom registry",
				authority: "Mirror.Example.Com:8443",
				imageRef:  "mirror.example.com:8443/team/app:v1",
				targetReg: "mirror.example.com:8443",
			},
			{
				name:      "https-prefixed mixed-case custom registry",
				authority: "Https://Mirror.Example.Com:8443",
				imageRef:  "mirror.example.com:8443/team/app:v1",
				targetReg: "mirror.example.com:8443",
			},
			{
				name:      "https-prefixed with trailing slash and mixed-case image host",
				authority: "https://Mirror.Example.Com:8443/",
				imageRef:  "Mirror.Example.Com:8443/team/app:v1",
				targetReg: "mirror.example.com:8443",
			},
			{
				name:      "https-prefixed with /v2/ suffix",
				authority: "https://Mirror.Example.Com:8443/v2/",
				imageRef:  "mirror.example.com:8443/team/app:v1",
				targetReg: "mirror.example.com:8443",
			},
			{
				name:      "mixed-case Docker Hub alias",
				authority: "INDEX.DOCKER.IO",
				imageRef:  "library/nginx:1.25",
				targetReg: "index.docker.io",
			},
			{
				name:      "https-prefixed Docker Hub /v1/ key",
				authority: "https://index.docker.io/v1/",
				imageRef:  "library/nginx:1.25",
				targetReg: "docker.io",
			},
			{
				name:      "https-prefixed Docker Hub alias with mixed-case image host",
				authority: "https://Registry-1.Docker.IO/",
				imageRef:  "INDEX.DOCKER.IO/library/nginx:1.25",
				targetReg: "docker.io",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				creds := RegistryCredentials{
					Authority: tc.authority,
					Username:  "alice",
					Password:  testPassword,
				}
				sanitized := sanitizeCredentialsForTransport(tc.imageRef, creds)
				require.True(t, sanitized.hasAuthenticator(), "sanitizeCredentialsForTransport must retain creds for %q", tc.authority)

				regOpts := getRegistryOptions(sanitized, nil)
				auth := regOpts.Authenticator(tc.targetReg)
				require.NotNil(t, auth)

				cfg, err := auth.Authorization()
				require.NoError(t, err)
				require.NotNil(t, cfg)
				assert.Equal(t, "alice", cfg.Username)
				assert.Equal(t, testPassword, cfg.Password)
			})
		}
	})

	t.Run("malformed scheme/slash and sub-path authorities never degrade into wildcard", func(t *testing.T) {
		for _, authority := range []string{
			"https://",
			"https:///",
			"https:///v1/",
			"/",
			"/v1/",
			"http://mirror.example.com/",
			"https://mirror.example.com/team/v1",
		} {
			regOpts := getRegistryOptions(RegistryCredentials{
				Authority: authority,
				Username:  "alice",
				Password:  testPassword,
			}, nil)
			assert.Nil(t, regOpts.Authenticator("mirror.example.com"), "authority=%q must not authorize mirror.example.com", authority)
		}
	})

	t.Run("normalizeImageRefRegistryHost lowercases only registry host while preserving repo/tag casing and local inputs", func(t *testing.T) {
		localDir := t.TempDir()
		localFile := filepath.Join(localDir, "Mixed.Name.tar")
		require.NoError(t, os.WriteFile(localFile, []byte("tar"), 0o600))
		relDir := filepath.Join(localDir, "HostLike.Dir")
		require.NoError(t, os.MkdirAll(relDir, 0o755))
		relFile := filepath.Join(relDir, "img.tar")
		require.NoError(t, os.WriteFile(relFile, []byte("tar"), 0o600))
		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(localDir))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		assert.Equal(t, "mirror.example.com:8443/Team/App:V1-Beta", normalizeImageRefRegistryHost("Mirror.Example.Com:8443/Team/App:V1-Beta"))
		assert.Equal(t, "registry:mirror.example.com/Team/App:V1-Beta", normalizeImageRefRegistryHost("registry:Mirror.Example.Com/Team/App:V1-Beta"))
		assert.Equal(t, "image:mirror.example.com:8443/team/app@sha256:ABCDEF", normalizeImageRefRegistryHost("image:Mirror.Example.Com:8443/team/app@sha256:ABCDEF"))
		assert.Equal(t, "index.docker.io/library/nginx:1.25", normalizeImageRefRegistryHost("INDEX.DOCKER.IO/library/nginx:1.25"))
		assert.Equal(t, "localhost:5000/team/app:V1", normalizeImageRefRegistryHost("LOCALHOST:5000/team/app:V1"))
		assert.Equal(t, "MyOrg/App:V1", normalizeImageRefRegistryHost("MyOrg/App:V1"))
		assert.Equal(t, "docker:27-dind", normalizeImageRefRegistryHost("docker:27-dind"))
		assert.Equal(t, "oci-archive:/Tmp/MyDir/img.tar", normalizeImageRefRegistryHost("oci-archive:/Tmp/MyDir/img.tar"))
		assert.Equal(t, "./Mixed.Dir/img.tar", normalizeImageRefRegistryHost("./Mixed.Dir/img.tar"))
		assert.Equal(t, localFile, normalizeImageRefRegistryHost(localFile))
		assert.Equal(t, "HostLike.Dir/img.tar", normalizeImageRefRegistryHost("HostLike.Dir/img.tar"))
		assert.Equal(t, "registry:hostlike.dir/img.tar", normalizeImageRefRegistryHost("registry:HostLike.Dir/img.tar"))
		assert.Equal(t, "image:HostLike.Dir/img.tar", normalizeImageRefRegistryHost("image:HostLike.Dir/img.tar"))
		if runtime.GOOS != "windows" {
			assert.False(t, isExplicitLocalInputPath("a:5000/team/app:v1"))
			assert.Equal(t, "a:5000/team/app:v1", normalizeImageRefRegistryHost("a:5000/team/app:v1"))
		}

		prefix, rest, isLocal := peelOptionalRegistrySelector("image:registry:Mirror.Example.Com:8443/team/app:v1")
		assert.False(t, isLocal)
		assert.Equal(t, "image:registry:", prefix)
		assert.Equal(t, "Mirror.Example.Com:8443/team/app:v1", rest)

		nestedPrefixes := strings.Repeat("image:", 10000)
		prefix, rest, isLocal = peelOptionalRegistrySelector(nestedPrefixes + "Mirror.Example.Com:8443/team/app:v1")
		assert.False(t, isLocal)
		assert.Equal(t, nestedPrefixes, prefix)
		assert.Equal(t, "Mirror.Example.Com:8443/team/app:v1", rest)

		_, _, isLocal = peelOptionalRegistrySelector(nestedPrefixes + "dir:/tmp/x")
		assert.True(t, isLocal)
	})
}

type recordingFallbackKeychain struct {
	calls atomic.Int32
}

func (k *recordingFallbackKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	k.calls.Add(1)
	return authn.FromConfig(authn.AuthConfig{Username: "fallback-keychain", Password: "wrong"}), nil
}

func newBasicAuthOCIRegistryHandler(t *testing.T, wantUser, wantPass string) (http.Handler, *[]string, *sync.Mutex) {
	t.Helper()
	regHandler := registry.New()
	var mu sync.Mutex
	var paths []string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != wantUser || pass != wantPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="test-registry"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		regHandler.ServeHTTP(w, r)
	})
	return handler, &paths, &mu
}

func newTLSHostRegistryServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *http.Transport) {
	srv, transport, _ := newTLSHostRegistryServerWithCA(t, dnsName, handler)
	return srv, transport
}

func newTLSHostRegistryServerWithCA(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *http.Transport, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	parsedCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(caPath, caPEM, 0o600))

	srv := httptest.NewUnstartedServer(handler)
	if strings.EqualFold(dnsName, "localhost") {
		ln, lErr := net.Listen("tcp", "localhost:0")
		require.NoError(t, lErr)
		if srv.Listener != nil {
			_ = srv.Listener.Close()
		}
		srv.Listener = ln
	}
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
	return srv, transport, caPath
}

func TestScanWithOptions_MixedCaseImageHostUsesExplicitCredentials(t *testing.T) {
	const testPassword = "placeholder-not-a-secret"
	img := buildAlpineMuslTestImage(t)

	t.Run("direct registry path matches mixed-case image host without keychain fallback", func(t *testing.T) {
		handler, paths, mu := newBasicAuthOCIRegistryHandler(t, "alice", testPassword)
		srv, transport := newTLSHostRegistryServer(t, "mirror.example.com", handler)

		prevBase := registryBaseTransport
		registryBaseTransport = func() *http.Transport { return transport.Clone() }
		t.Cleanup(func() { registryBaseTransport = prevBase })

		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		require.NoError(t, err)

		mixedRef := fmt.Sprintf("Mirror.Example.Com:%s/team/app:V1-Beta", port)
		pushRef, err := name.ParseReference(fmt.Sprintf("mirror.example.com:%s/team/app:V1-Beta", port))
		require.NoError(t, err)
		pushTransport := transport.Clone()
		require.NoError(t, remote.Write(pushRef, img,
			remote.WithTransport(pushTransport),
			remote.WithAuth(&authn.Basic{Username: "alice", Password: testPassword}),
		))

		for _, authority := range []string{
			fmt.Sprintf("Mirror.Example.Com:%s", port),
			fmt.Sprintf("mirror.example.com:%s", port),
			fmt.Sprintf("Https://Mirror.Example.Com:%s/", port),
		} {
			t.Run("authority="+authority, func(t *testing.T) {
				mu.Lock()
				*paths = nil
				mu.Unlock()

				kc := &recordingFallbackKeychain{}
				svc := &Service{
					vp:       stubVulnerabilityProvider{},
					sources:  []string{"registry"},
					keychain: kc,
				}
				res, scanErr := svc.ScanWithOptions(
					context.Background(),
					mixedRef,
					RegistryCredentials{Authority: authority, Username: "alice", Password: testPassword},
					nil, nil, ScanOptions{},
				)
				require.NoError(t, scanErr)
				require.NotNil(t, res)
				assert.Equal(t, mixedRef, res.Image)
				assert.Zero(t, kc.calls.Load(), "explicit credentials must authenticate without falling back to keychain")
				require.NotEmpty(t, res.Packages)

				mu.Lock()
				recordedPaths := append([]string(nil), *paths...)
				mu.Unlock()
				assert.Contains(t, recordedPaths, "/v2/team/app/manifests/V1-Beta", "tag case must remain intact")
			})
		}
		t.Run("one-letter mixed-case host with port reaches guarded registry on non-Windows", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("not applicable on Windows")
			}
			aHandler, aPaths, aMu := newBasicAuthOCIRegistryHandler(t, "alice", testPassword)
			aSrv, aTransport := newTLSHostRegistryServer(t, "a", aHandler)

			prevBase := registryBaseTransport
			registryBaseTransport = func() *http.Transport { return aTransport.Clone() }
			t.Cleanup(func() { registryBaseTransport = prevBase })

			_, aPort, splitErr := net.SplitHostPort(aSrv.Listener.Addr().String())
			require.NoError(t, splitErr)

			aPushRef, parseErr := name.ParseReference(fmt.Sprintf("a:%s/team/app:V1-Beta", aPort))
			require.NoError(t, parseErr)
			require.NoError(t, remote.Write(aPushRef, img,
				remote.WithTransport(aTransport.Clone()),
				remote.WithAuth(&authn.Basic{Username: "alice", Password: testPassword}),
			))

			kc := &recordingFallbackKeychain{}
			svc := &Service{
				vp:       stubVulnerabilityProvider{},
				sources:  nil,
				keychain: kc,
			}
			res, scanErr := svc.ScanWithOptions(
				context.Background(),
				fmt.Sprintf("A:%s/team/app:V1-Beta", aPort),
				RegistryCredentials{Authority: fmt.Sprintf("https://A:%s/v2/", aPort), Username: "alice", Password: testPassword},
				nil, nil, ScanOptions{},
			)
			require.NoError(t, scanErr)
			require.NotNil(t, res)
			assert.Zero(t, kc.calls.Load())
			require.NotEmpty(t, res.Packages)

			aMu.Lock()
			assert.Contains(t, *aPaths, "/v2/team/app/manifests/V1-Beta")
			aMu.Unlock()
		})
	})

	t.Run("stereoscope provider path matches mixed-case image host without keychain fallback", func(t *testing.T) {
		handler, paths, mu := newBasicAuthOCIRegistryHandler(t, "alice", testPassword)
		srv, transport, caPath := newTLSHostRegistryServerWithCA(t, "localhost", handler)

		prevHook := providerRegistryOptionsHook
		providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
			opts.CAFileOrDir = caPath
		}
		t.Cleanup(func() { providerRegistryOptionsHook = prevHook })

		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		require.NoError(t, err)

		mixedRef := fmt.Sprintf("LocalHost:%s/team/app:V1-Beta", port)
		pushRef, err := name.ParseReference(fmt.Sprintf("localhost:%s/team/app:V1-Beta", port))
		require.NoError(t, err)
		require.NoError(t, remote.Write(pushRef, img,
			remote.WithTransport(transport),
			remote.WithAuth(&authn.Basic{Username: "alice", Password: testPassword}),
		))

		for _, authority := range []string{
			fmt.Sprintf("LocalHost:%s", port),
			fmt.Sprintf("localhost:%s", port),
			fmt.Sprintf("https://LOCALHOST:%s/", port),
		} {
			t.Run("authority="+authority, func(t *testing.T) {
				mu.Lock()
				*paths = nil
				mu.Unlock()

				kc := &recordingFallbackKeychain{}
				svc := &Service{
					vp:       stubVulnerabilityProvider{},
					sources:  nil, // triggers pkg.Provide + getProviderConfigForTarget (stereoscope provider path)
					keychain: kc,
				}
				res, scanErr := svc.ScanWithOptions(
					context.Background(),
					mixedRef,
					RegistryCredentials{Authority: authority, Username: "alice", Password: testPassword},
					nil, nil, ScanOptions{},
				)
				require.NoError(t, scanErr)
				require.NotNil(t, res)
				assert.Equal(t, mixedRef, res.Image)
				assert.Zero(t, kc.calls.Load(), "explicit credentials must authenticate on stereoscope path without keychain fallback")
				require.NotEmpty(t, res.Packages)

				mu.Lock()
				recordedPaths := append([]string(nil), *paths...)
				mu.Unlock()
				assert.Contains(t, recordedPaths, "/v2/team/app/manifests/V1-Beta", "tag case must remain intact")
			})
		}
	})

	t.Run("mixed-case host does not match lowercase local directory in pkg.Provide", func(t *testing.T) {
		tmpDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "case_probe"), []byte("x"), 0o600))
		_, statErr := os.Stat(filepath.Join(tmpDir, "CASE_PROBE"))
		if !errors.Is(statErr, os.ErrNotExist) {
			t.Skip("filesystem is case-insensitive")
		}

		origWD, err := os.Getwd()
		require.NoError(t, err)
		require.NoError(t, os.Chdir(tmpDir))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		// 1. Bare mixed-case host/path must not fall back to lowercase local dir mirror.invalid/team/app.
		trapDir := filepath.Join(tmpDir, "mirror.invalid", "team", "app", "lib", "apk", "db")
		require.NoError(t, os.MkdirAll(trapDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(trapDir, "installed"), []byte("P:local-dir-trap-pkg\nV:9.9.9\nA:x86_64\n\n"), 0o600))

		svc := &Service{
			vp:      stubVulnerabilityProvider{},
			sources: nil,
		}
		_, bareErr := svc.ScanWithOptions(context.Background(), "Mirror.Invalid/team/app", RegistryCredentials{}, nil, nil, ScanOptions{})
		require.Error(t, bareErr, "mixed-case host reference must not scan lowercase local directory mirror.invalid/team/app")

		// 2. End-to-end authenticated registry pull when lowercase local dir localhost:<port>/team/app:V1-Beta exists on POSIX filesystems.
		handler, paths, mu := newBasicAuthOCIRegistryHandler(t, "alice", testPassword)
		srv, transport, caPath := newTLSHostRegistryServerWithCA(t, "localhost", handler)
		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		require.NoError(t, err)

		colonTrapDir := filepath.Join(tmpDir, fmt.Sprintf("localhost:%s", port), "team", "app:V1-Beta", "lib", "apk", "db")
		if mkErr := os.MkdirAll(colonTrapDir, 0o755); mkErr == nil {
			require.NoError(t, os.WriteFile(filepath.Join(colonTrapDir, "installed"), []byte("P:local-dir-trap-pkg\nV:9.9.9\nA:x86_64\n\n"), 0o600))

			prevHook := providerRegistryOptionsHook
			providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
				opts.CAFileOrDir = caPath
			}
			t.Cleanup(func() { providerRegistryOptionsHook = prevHook })

			pushRef, err := name.ParseReference(fmt.Sprintf("localhost:%s/team/app:V1-Beta", port))
			require.NoError(t, err)
			require.NoError(t, remote.Write(pushRef, img,
				remote.WithTransport(transport),
				remote.WithAuth(&authn.Basic{Username: "alice", Password: testPassword}),
			))

			kc := &recordingFallbackKeychain{}
			authSvc := &Service{
				vp:       stubVulnerabilityProvider{},
				sources:  nil,
				keychain: kc,
			}
			mixedRef := fmt.Sprintf("LocalHost:%s/team/app:V1-Beta", port)
			res, scanErr := authSvc.ScanWithOptions(
				context.Background(),
				mixedRef,
				RegistryCredentials{Authority: fmt.Sprintf("https://LOCALHOST:%s/", port), Username: "alice", Password: testPassword},
				nil, nil, ScanOptions{},
			)
			require.NoError(t, scanErr)
			require.NotNil(t, res)
			assert.Equal(t, mixedRef, res.Image)
			assert.Zero(t, kc.calls.Load())

			var pkgNames []string
			for _, p := range res.Packages {
				pkgNames = append(pkgNames, p.Name)
			}
			assert.Contains(t, pkgNames, "musl")
			assert.NotContains(t, pkgNames, "local-dir-trap-pkg", "must pull OCI registry image instead of scanning lowercase local directory")

			mu.Lock()
			assert.Contains(t, *paths, "/v2/team/app/manifests/V1-Beta")
			mu.Unlock()
		}
	})
}

func TestScanWithOptions_ProviderPathEnforcesHTTPOnlyCredentialGuard(t *testing.T) {
	const testPassword = "placeholder-not-a-secret"

	t.Run("plain HTTP Basic auth on loopback and RFC1918 IPs with https-prefixed authority sends no credentials", func(t *testing.T) {
		var plainSawAuth atomic.Bool
		var plainSawPing atomic.Bool
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || r.URL.User != nil || r.URL.RawQuery != "" {
				plainSawAuth.Store(true)
			}
			plainSawPing.Store(true)
			w.Header().Set("WWW-Authenticate", `Basic realm="plain-test"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer plainSrv.Close()

		plainHost := strings.TrimPrefix(plainSrv.URL, "http://")
		_, port, err := net.SplitHostPort(plainHost)
		require.NoError(t, err)

		for _, tc := range []struct {
			name         string
			imageRef     string
			creds        RegistryCredentials
			routeRFC1918 bool
		}{
			{
				name:     "loopback IP with https /v2/ authority",
				imageRef: fmt.Sprintf("%s/team/app:v1", plainHost),
				creds:    RegistryCredentials{Authority: fmt.Sprintf("https://%s/v2/", plainHost), Username: "alice", Password: testPassword},
			},
			{
				name:     "loopback IP with mixed-case Https authority",
				imageRef: fmt.Sprintf("%s/team/app:v1", plainHost),
				creds:    RegistryCredentials{Authority: fmt.Sprintf("Https://%s/", plainHost), Username: "alice", Password: testPassword},
			},
			{
				name:     "explicit registry scheme with https /v2/ authority",
				imageRef: fmt.Sprintf("registry:%s/team/app:v1", plainHost),
				creds:    RegistryCredentials{Authority: fmt.Sprintf("https://%s/v2/", plainHost), Username: "alice", Password: testPassword},
			},
			{
				name:     "explicit pull scheme with https /v2/ authority",
				imageRef: fmt.Sprintf("pull:%s/team/app:v1", plainHost),
				creds:    RegistryCredentials{Authority: fmt.Sprintf("https://%s/v2/", plainHost), Username: "alice", Password: testPassword},
			},
			{
				name:     "explicit image scheme with https /v2/ authority",
				imageRef: fmt.Sprintf("image:%s/team/app:v1", plainHost),
				creds:    RegistryCredentials{Authority: fmt.Sprintf("https://%s/v2/", plainHost), Username: "alice", Password: testPassword},
			},
			{
				name:         "RFC1918 IP with https /v2/ authority",
				imageRef:     fmt.Sprintf("10.0.0.5:%s/team/app:v1", port),
				creds:        RegistryCredentials{Authority: fmt.Sprintf("https://10.0.0.5:%s/v2/", port), Username: "alice", Password: testPassword},
				routeRFC1918: true,
			},
			{
				name:         "RFC1918 IP Bearer Token with https /v2/ authority",
				imageRef:     fmt.Sprintf("10.0.0.5:%s/team/app:v1", port),
				creds:        RegistryCredentials{Authority: fmt.Sprintf("https://10.0.0.5:%s/v2/", port), Token: "secret-bearer-token"},
				routeRFC1918: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				plainSawAuth.Store(false)
				plainSawPing.Store(false)

				if tc.routeRFC1918 {
					prevBase := registryBaseTransport
					dialer := &net.Dialer{Timeout: 5 * time.Second}
					targetAddr := plainSrv.Listener.Addr().String()
					registryBaseTransport = func() *http.Transport {
						tr := http.DefaultTransport.(*http.Transport).Clone()
						tr.Proxy = nil
						tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
							return dialer.DialContext(ctx, network, targetAddr)
						}
						return tr
					}
					t.Cleanup(func() { registryBaseTransport = prevBase })
				}

				kc := &recordingFallbackKeychain{}
				svc := &Service{
					vp:       stubVulnerabilityProvider{},
					sources:  nil, // default provider path (Scan / CLI / cluster scans)
					keychain: kc,
				}
				_, scanErr := svc.ScanWithOptions(
					context.Background(),
					tc.imageRef,
					tc.creds,
					nil, nil, ScanOptions{},
				)
				require.Error(t, scanErr)
				assert.Contains(t, scanErr.Error(), "plain http")
				assert.True(t, plainSawPing.Load(), "ping /v2/ without credentials is expected before auth challenge")
				assert.False(t, plainSawAuth.Load(), "plain-HTTP registry must never receive credentials")
			})
		}
	})

	t.Run("plain HTTP Bearer token challenge blocks Basic and IdentityToken requests before /token", func(t *testing.T) {
		var sawTokenRequest atomic.Bool
		var plainSawAuth atomic.Bool
		var bearerSrv *httptest.Server
		bearerSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || r.URL.User != nil {
				plainSawAuth.Store(true)
			}
			switch r.URL.Path {
			case "/v2/":
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="registry",scope="repository:team/app:pull"`, bearerSrv.URL))
				w.WriteHeader(http.StatusUnauthorized)
			case "/token":
				sawTokenRequest.Store(true)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"token":"should-not-reach"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer bearerSrv.Close()

		host := strings.TrimPrefix(bearerSrv.URL, "http://")

		svc := &Service{
			vp:       stubVulnerabilityProvider{},
			sources:  nil,
			keychain: staticIdentityTokenKeychain{},
		}

		// Explicit Username/Password credentials with https:///v2/ authority
		_, err := svc.ScanWithOptions(
			context.Background(),
			host+"/team/app:v1",
			RegistryCredentials{Authority: "https://" + host + "/v2/", Username: "alice", Password: testPassword},
			nil, nil, ScanOptions{},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain http")
		assert.False(t, sawTokenRequest.Load(), "plain HTTP /token endpoint must not be reached with Basic creds")
		assert.False(t, plainSawAuth.Load())

		// Keychain IdentityToken refresh_token POST fallback
		_, err = svc.ScanWithOptions(
			context.Background(),
			host+"/team/app:v1",
			RegistryCredentials{},
			nil, nil, ScanOptions{},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain http")
		assert.False(t, sawTokenRequest.Load(), "plain HTTP /token endpoint must not be reached with IdentityToken")
		assert.False(t, plainSawAuth.Load())
	})

	t.Run("HTTPS to HTTP redirects on default provider path block credential forwarding", func(t *testing.T) {
		var plainSawAny atomic.Bool
		plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || strings.Contains(r.URL.RawQuery, "token") || r.URL.Path == "/v2/leaked" {
				plainSawAny.Store(true)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="downgraded"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer plainTarget.Close()

		// 1. HTTPS /v2/ ping redirecting to plain HTTP 401 Basic challenge.
		pingRedirectTLS, _, pingCAPath := newTLSHostRegistryServerWithCA(t, "localhost", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plainTarget.URL+"/v2/", http.StatusFound)
		}))
		_, pingPort, err := net.SplitHostPort(pingRedirectTLS.Listener.Addr().String())
		require.NoError(t, err)

		prevHook := providerRegistryOptionsHook
		providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
			opts.CAFileOrDir = pingCAPath
		}
		t.Cleanup(func() { providerRegistryOptionsHook = prevHook })

		svc := &Service{
			vp:       stubVulnerabilityProvider{},
			sources:  nil,
			keychain: &recordingFallbackKeychain{},
		}
		_, err = svc.ScanWithOptions(
			context.Background(),
			fmt.Sprintf("LocalHost:%s/team/app:v1", pingPort),
			RegistryCredentials{Authority: fmt.Sprintf("https://LOCALHOST:%s/v2/", pingPort), Username: "alice", Password: testPassword},
			nil, nil, ScanOptions{},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain http")
		assert.False(t, plainSawAny.Load(), "redirected plain HTTP server must never receive credentials")

		// 2. Authenticated HTTPS manifest request redirecting to plain HTTP with credential query parameter.
		var sawAuthedManifest atomic.Bool
		var sawBadAuth atomic.Bool
		var sawDowngraded atomic.Bool
		plainDowngradeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawDowngraded.Store(true)
			w.WriteHeader(http.StatusOK)
		}))
		defer plainDowngradeSrv.Close()

		manifestRedirectTLS, _, manifestCAPath := newTLSHostRegistryServerWithCA(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "alice" || pass != testPassword {
				if r.URL.Path != "/v2/" && r.Header.Get("Authorization") != "" {
					sawBadAuth.Store(true)
				}
				w.Header().Set("WWW-Authenticate", `Basic realm="tls-registry"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/v2/" {
				w.WriteHeader(http.StatusOK)
				return
			}
			sawAuthedManifest.Store(true)
			http.Redirect(w, r, plainDowngradeSrv.URL+"/downgraded?access_token=secret-token", http.StatusFound)
		}))
		tlsHost := strings.TrimPrefix(manifestRedirectTLS.URL, "https://")
		providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
			opts.CAFileOrDir = manifestCAPath
		}

		_, err = svc.ScanWithOptions(
			context.Background(),
			tlsHost+"/team/app:v1",
			RegistryCredentials{Authority: "https://" + tlsHost + "/v2/", Username: "alice", Password: testPassword},
			nil, nil, ScanOptions{},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain http")
		assert.False(t, sawBadAuth.Load(), "manifest registry must never receive wrong credentials")
		assert.True(t, sawAuthedManifest.Load(), "initial TLS manifest request should have authenticated")
		assert.False(t, sawDowngraded.Load(), "HTTP redirect hop must be rejected before leaving transport")
	})

	t.Run("non-registry local directory and PURL inputs remain functional on default provider path", func(t *testing.T) {
		tmpDir := t.TempDir()
		dbDir := filepath.Join(tmpDir, "lib", "apk", "db")
		require.NoError(t, os.MkdirAll(dbDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dbDir, "installed"), []byte("P:musl\nV:1.2.4-r2\nA:x86_64\n\n"), 0o600))

		svc := &Service{
			vp:      stubVulnerabilityProvider{},
			sources: nil,
		}

		dirRes, err := svc.ScanWithOptions(context.Background(), "dir:"+tmpDir, RegistryCredentials{}, nil, nil, ScanOptions{})
		require.NoError(t, err)
		require.NotNil(t, dirRes)
		require.Len(t, dirRes.Packages, 1)
		assert.Equal(t, "musl", dirRes.Packages[0].Name)

		bareDirRes, err := svc.ScanWithOptions(context.Background(), tmpDir, RegistryCredentials{}, nil, nil, ScanOptions{})
		require.NoError(t, err)
		require.NotNil(t, bareDirRes)
		require.Len(t, bareDirRes.Packages, 1)
		assert.Equal(t, "musl", bareDirRes.Packages[0].Name)

		purlRes, err := svc.ScanWithOptions(context.Background(), "pkg:golang/example.com/mod@v1.2.3", RegistryCredentials{}, nil, nil, ScanOptions{})
		require.NoError(t, err)
		require.NotNil(t, purlRes)
		require.Len(t, purlRes.Packages, 1)
		assert.Equal(t, "example.com/mod", purlRes.Packages[0].Name)

		// Verify image: preserves local OCI directory source resolution before falling back to registry.
		ociImg := buildAlpineMuslTestImage(t)
		ociTarPath := filepath.Join(tmpDir, "local-alpine.tar")
		require.NoError(t, tarball.WriteToFile(ociTarPath, mustParseTag(t, "local-alpine:v1"), ociImg))
		imgArchiveRes, err := svc.ScanWithOptions(context.Background(), "image:"+ociTarPath, RegistryCredentials{}, nil, nil, ScanOptions{})
		require.NoError(t, err)
		require.NotNil(t, imgArchiveRes)
		require.NotEmpty(t, imgArchiveRes.Packages)
	})
}

func mustParseTag(t *testing.T, raw string) name.Tag {
	t.Helper()
	tag, err := name.NewTag(raw)
	require.NoError(t, err)
	return tag
}

func TestScanWithOptions_OCIModelGuardedTransport(t *testing.T) {
	const testPassword = "placeholder-not-a-secret"

	// Construct minimal SafeTensors OCI model artifact blobs.
	cfgBytes := []byte(`{"config":{"format":"safetensors","tensor_count":1}}`)
	stHeader := []byte(`{"weight":{"dtype":"F16","shape":[2,2],"data_offsets":[0,8]}}`)
	var stBuf bytes.Buffer
	require.NoError(t, binary.Write(&stBuf, binary.LittleEndian, uint64(len(stHeader))))
	stBuf.Write(stHeader)
	stBuf.Write(make([]byte, 8))
	stBlob := stBuf.Bytes()

	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := fmt.Sprintf("sha256:%x", cfgSum)
	layerSum := sha256.Sum256(stBlob)
	layerDigest := fmt.Sprintf("sha256:%x", layerSum)

	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.docker.ai.model.config.v0.1+json",
			"digest":    cfgDigest,
			"size":      len(cfgBytes),
		},
		"layers": []map[string]any{
			{
				"mediaType": "application/vnd.docker.ai.safetensors",
				"digest":    layerDigest,
				"size":      len(stBlob),
			},
		},
	})
	require.NoError(t, err)

	var seenAuths []string
	var authMu sync.Mutex
	modelHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if authHdr != "" {
			authMu.Lock()
			seenAuths = append(seenAuths, authHdr)
			authMu.Unlock()
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != testPassword {
			w.Header().Set("WWW-Authenticate", `Basic realm="model-registry"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/org/model/manifests/v1":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(manifestBytes)
		case "/v2/org/model/blobs/" + cfgDigest:
			w.Header().Set("Content-Type", "application/vnd.docker.ai.model.config.v0.1+json")
			_, _ = w.Write(cfgBytes)
		case "/v2/org/model/blobs/" + layerDigest:
			w.Header().Set("Content-Type", "application/vnd.docker.ai.safetensors")
			_, _ = w.Write(stBlob)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	t.Run("private HTTPS OCI model uses scoped explicit credential and catalogs packages", func(t *testing.T) {
		srv, _, caPath := newTLSHostRegistryServerWithCA(t, "localhost", modelHandler)
		_, port, splitErr := net.SplitHostPort(srv.Listener.Addr().String())
		require.NoError(t, splitErr)

		prevHook := providerRegistryOptionsHook
		providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
			opts.CAFileOrDir = caPath
		}
		t.Cleanup(func() { providerRegistryOptionsHook = prevHook })

		kc := &recordingFallbackKeychain{}
		svc := &Service{
			vp:       stubVulnerabilityProvider{},
			sources:  nil,
			keychain: kc,
		}

		ref := fmt.Sprintf("oci-model:LocalHost:%s/org/model:v1", port)
		res, scanErr := svc.ScanWithOptions(
			context.Background(),
			ref,
			RegistryCredentials{Authority: fmt.Sprintf("https://LOCALHOST:%s/v2/", port), Username: "alice", Password: testPassword},
			nil, nil, ScanOptions{},
		)
		require.NoError(t, scanErr)
		require.NotNil(t, res)
		assert.Equal(t, ref, res.Image)
		assert.Zero(t, kc.calls.Load())
		require.NotEmpty(t, res.Packages)

		// Mismatched authority must never send explicit credentials to the model registry.
		mismatchUser := "mismatched-user"
		mismatchPass := "mismatched-secret"
		expectedMismatchHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte(mismatchUser+":"+mismatchPass))
		authMu.Lock()
		seenAuths = nil
		authMu.Unlock()
		_, mismatchErr := svc.ScanWithOptions(
			context.Background(),
			ref,
			RegistryCredentials{Authority: "https://other.example.com/v2/", Username: mismatchUser, Password: mismatchPass},
			nil, nil, ScanOptions{},
		)
		require.Error(t, mismatchErr)
		authMu.Lock()
		for _, hdr := range seenAuths {
			assert.NotEqual(t, expectedMismatchHeader, hdr, "mismatched explicit credential must never be sent to oci-model registry")
		}
		authMu.Unlock()
	})

	t.Run("plain HTTP OCI model blocks credentials before wire", func(t *testing.T) {
		var plainSawAuth atomic.Bool
		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				plainSawAuth.Store(true)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="plain-model"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer plainSrv.Close()

		host := strings.TrimPrefix(plainSrv.URL, "http://")
		_, port, splitErr := net.SplitHostPort(host)
		require.NoError(t, splitErr)

		prevBase := registryBaseTransport
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		targetAddr := plainSrv.Listener.Addr().String()
		registryBaseTransport = func() *http.Transport {
			tr := http.DefaultTransport.(*http.Transport).Clone()
			tr.Proxy = nil
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, targetAddr)
			}
			return tr
		}
		t.Cleanup(func() { registryBaseTransport = prevBase })

		svc := &Service{
			vp:       stubVulnerabilityProvider{},
			sources:  nil,
			keychain: &recordingFallbackKeychain{},
		}
		_, err := svc.ScanWithOptions(
			context.Background(),
			fmt.Sprintf("oci-model:10.0.0.5:%s/org/model:v1", port),
			RegistryCredentials{Authority: fmt.Sprintf("https://10.0.0.5:%s/v2/", port), Username: "alice", Password: testPassword},
			nil, nil, ScanOptions{},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain http")
		assert.False(t, plainSawAuth.Load())
	})
}

func TestProvideFromRegistry_DefaultPlatformAndNonStandardManifest(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	img := buildAlpineMuslTestImage(t)
	rawManifest, err := img.RawManifest()
	require.NoError(t, err)
	rawConfig, err := img.RawConfigFile()
	require.NoError(t, err)
	cfgDigest, err := img.ConfigName()
	require.NoError(t, err)
	layers, err := img.Layers()
	require.NoError(t, err)
	require.Len(t, layers, 1)
	layerDigest, err := layers[0].Digest()
	require.NoError(t, err)
	rc, err := layers[0].Compressed()
	require.NoError(t, err)
	layerBytes, err := io.ReadAll(rc)
	_ = rc.Close()
	require.NoError(t, err)

	manifestSum := sha256.Sum256(rawManifest)
	manifestDigest := fmt.Sprintf("sha256:%x", manifestSum)
	indexBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     string(containerregistryV1Types.OCIImageIndex),
		"manifests": []map[string]any{
			{
				"mediaType": string(containerregistryV1Types.DockerManifestSchema2),
				"digest":    manifestDigest,
				"size":      len(rawManifest),
				"platform": map[string]string{
					"architecture": "amd64",
					"os":           "linux",
				},
			},
		},
	})
	require.NoError(t, err)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/ns/index-amd64/manifests/v1":
			w.Header().Set("Content-Type", string(containerregistryV1Types.OCIImageIndex))
			_, _ = w.Write(indexBytes)
		case "/v2/ns/index-amd64/manifests/" + manifestDigest:
			w.Header().Set("Content-Type", string(containerregistryV1Types.DockerManifestSchema2))
			_, _ = w.Write(rawManifest)
		case "/v2/ns/octet-single/manifests/v1":
			// Non-standard single-manifest content-type (application/octet-stream) on amd64 image.
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(rawManifest)
		case "/v2/ns/index-amd64/blobs/" + cfgDigest.String(), "/v2/ns/octet-single/blobs/" + cfgDigest.String():
			w.Header().Set("Content-Type", "application/vnd.docker.container.image.v1+json")
			_, _ = w.Write(rawConfig)
		case "/v2/ns/index-amd64/blobs/" + layerDigest.String(), "/v2/ns/octet-single/blobs/" + layerDigest.String():
			w.Header().Set("Content-Type", "application/vnd.docker.image.rootfs.diff.tar.gzip")
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prevBase := registryBaseTransport
	registryBaseTransport = func() *http.Transport {
		return srv.Client().Transport.(*http.Transport).Clone()
	}
	t.Cleanup(func() { registryBaseTransport = prevBase })
	host := strings.TrimPrefix(srv.URL, "https://")

	// 1. Restricted path (provideFromRegistryWithGuard) preserves existing provider default (linux/amd64 index child works even on non-amd64 hosts).
	var target registryScan
	pkgs, _, _, err := target.provideFromRegistryWithGuard(context.Background(), host+"/ns/index-amd64:v1", RegistryCredentials{}, ScanOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, host+"/ns/index-amd64@"+manifestDigest, target.digest, "VEX must describe the selected platform, not the index")
	require.NotEmpty(t, pkgs)

	// 2. Unrestricted provider path does not reject single-image manifests served with application/octet-stream when Platform == "".
	pkgs, _, _, err = new(registryScan).provideWithGuard(context.Background(), host+"/ns/octet-single:v1", RegistryCredentials{}, ScanOptions{}, nil)
	require.NoError(t, err)
	require.NotEmpty(t, pkgs)
}

func TestSyftSourceInfo_SnapAndLocalFileSelection(t *testing.T) {
	_, nonReg, nonRegWithSnap, nonRegPull, nonRegImage := syftSourceInfo()
	assert.NotContains(t, nonReg, "snap", "un-targeted missing refs must not probe remote snap before registry fallback")
	assert.Contains(t, nonRegWithSnap, "snap", "existing local files must retain local snap provider")
	snapIdx := -1
	fileIdx := -1
	for i, s := range nonRegWithSnap {
		switch s {
		case "snap":
			snapIdx = i
		case "local-file":
			fileIdx = i
		}
	}
	assert.NotEqual(t, -1, snapIdx)
	assert.NotEqual(t, -1, fileIdx)
	assert.Less(t, snapIdx, fileIdx, "local snap must appear before generic local-file")
	assert.NotContains(t, nonRegPull, "oci-registry")
	assert.NotContains(t, nonRegImage, "oci-registry")

	tmpFile := filepath.Join(t.TempDir(), "sample.snap")
	require.NoError(t, os.WriteFile(tmpFile, []byte("not-a-real-snap"), 0o600))
	assert.True(t, hasExistingLocalRegularFile(tmpFile))
	assert.False(t, hasExistingLocalRegularFile(filepath.Dir(tmpFile)))
	assert.False(t, hasExistingLocalRegularFile(filepath.Join(t.TempDir(), "missing.snap")))
}

func TestNormalizeRegistryReferenceForRemote_PreservesHostPortColons(t *testing.T) {
	assert.Equal(t, "docker:5000/team/app:V1", normalizeRegistryReferenceForRemote("Docker:5000/team/app:V1"))
	assert.Equal(t, "registry.example.com:8443/team/App:V1", normalizeRegistryReferenceForRemote("Registry.Example.Com:8443/team/App:V1"))

	const testPassword = "placeholder-not-a-secret"
	img := buildAlpineMuslTestImage(t)
	handler, paths, mu := newBasicAuthOCIRegistryHandler(t, "alice", testPassword)
	srvLocal, transportLocal := newTLSHostRegistryServer(t, "localhost", handler)
	_, localPort, err := net.SplitHostPort(strings.TrimPrefix(srvLocal.URL, "https://"))
	require.NoError(t, err)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	localTargetAddr := srvLocal.Listener.Addr().String()
	prevBase := registryBaseTransport
	registryBaseTransport = func() *http.Transport {
		tr := transportLocal.Clone()
		tr.TLSClientConfig.ServerName = "localhost"
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, localTargetAddr)
		}
		return tr
	}
	t.Cleanup(func() { registryBaseTransport = prevBase })

	seedRef := mustParseTag(t, fmt.Sprintf("127.0.0.1:%s/team/app:v1", localPort))
	require.NoError(t, remote.Write(seedRef, img, remote.WithTransport(srvLocal.Client().Transport), remote.WithAuth(&authn.Basic{Username: "alice", Password: testPassword})))

	kc := &recordingFallbackKeychain{}
	svc := &Service{
		vp:       stubVulnerabilityProvider{},
		sources:  nil,
		keychain: kc,
	}

	mixedSelectorRef := fmt.Sprintf("registry:Docker:%s/team/app:v1", localPort)
	mu.Lock()
	*paths = nil
	mu.Unlock()
	res, scanErr := svc.ScanWithOptions(
		context.Background(),
		mixedSelectorRef,
		RegistryCredentials{Authority: fmt.Sprintf("https://docker:%s/", localPort), Username: "alice", Password: testPassword},
		nil, nil, ScanOptions{},
	)
	require.NoError(t, scanErr)
	require.NotNil(t, res)
	assert.Zero(t, kc.calls.Load())
	mu.Lock()
	assert.Contains(t, *paths, "/v2/team/app/manifests/v1")
	mu.Unlock()
}

func TestScanWithOptions_BareAndRegistryOCIModelFallback(t *testing.T) {
	const testPassword = "placeholder-not-a-secret"

	cfgBytes := []byte(`{"config":{"format":"safetensors","tensor_count":1}}`)
	stHeader := []byte(`{"weight":{"dtype":"F16","shape":[2,2],"data_offsets":[0,8]}}`)
	var stBuf bytes.Buffer
	require.NoError(t, binary.Write(&stBuf, binary.LittleEndian, uint64(len(stHeader))))
	stBuf.Write(stHeader)
	stBuf.Write(make([]byte, 8))
	stBlob := stBuf.Bytes()

	cfgDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(cfgBytes))
	layerDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(stBlob))
	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.docker.ai.model.config.v0.1+json",
			"digest":    cfgDigest,
			"size":      len(cfgBytes),
		},
		"layers": []map[string]any{
			{
				"mediaType": safetensorsLayerMediaType,
				"digest":    layerDigest,
				"size":      len(stBlob),
			},
		},
	})
	require.NoError(t, err)

	modelHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != testPassword {
			w.Header().Set("WWW-Authenticate", `Basic realm="model-fallback"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/org/model/manifests/v1":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(manifestBytes)
		case "/v2/org/model/blobs/" + cfgDigest:
			w.Header().Set("Content-Type", "application/vnd.docker.ai.model.config.v0.1+json")
			_, _ = w.Write(cfgBytes)
		case "/v2/org/model/blobs/" + layerDigest:
			w.Header().Set("Content-Type", safetensorsLayerMediaType)
			_, _ = w.Write(stBlob)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	srv, _, caPath := newTLSHostRegistryServerWithCA(t, "localhost", modelHandler)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)

	prevHook := providerRegistryOptionsHook
	providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
		opts.CAFileOrDir = caPath
	}
	t.Cleanup(func() { providerRegistryOptionsHook = prevHook })

	kc := &recordingFallbackKeychain{}
	svc := &Service{
		vp:       stubVulnerabilityProvider{},
		sources:  nil,
		keychain: kc,
	}
	creds := RegistryCredentials{
		Authority: fmt.Sprintf("https://LOCALHOST:%s/v2/", port),
		Username:  "alice",
		Password:  testPassword,
	}

	for _, tc := range []struct {
		name string
		ref  string
	}{
		{name: "bare reference", ref: fmt.Sprintf("LocalHost:%s/org/model:v1", port)},
		{name: "explicit registry selector", ref: fmt.Sprintf("registry:LocalHost:%s/org/model:v1", port)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, scanErr := svc.ScanWithOptions(context.Background(), tc.ref, creds, nil, nil, ScanOptions{})
			require.NoError(t, scanErr)
			require.NotNil(t, res)
			assert.Equal(t, tc.ref, res.Image)
			assert.Zero(t, kc.calls.Load())
			require.NotEmpty(t, res.Packages)
			assert.Equal(t, "model", res.Packages[0].Name)
		})
	}
}

func TestOCIModel_SameDigestCompanionDoesNotMaskWeightAndSizeOverflow(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	tempDir := t.TempDir()
	sharedDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	layerFiles := make(map[string]modelLayerFileInfo)
	// Store weight first, then companion with the SAME digest in reverse order of Syft's priority.
	require.NoError(t, storeGuardedModelBlob(tempDir, sharedDigest, ".safetensors", safetensorsLayerMediaType, []byte("weights-header"), layerFiles))
	require.NoError(t, storeGuardedModelBlob(tempDir, sharedDigest, ".model.file", modelFileMediaType, []byte(`{"model_type":"llama"}`), layerFiles))
	require.NoError(t, storeGuardedModelBlob(tempDir, sharedDigest, ".license", licenseMediaType, []byte("spdx-id: Apache-2.0\n"), layerFiles))

	resolver := newGuardedModelFileResolver(layerFiles, "example.com/org/model:v1")

	stLocs, err := resolver.FilesByMediaType(safetensorsLayerMediaType)
	require.NoError(t, err)
	require.Len(t, stLocs, 1, "companion layers with identical digest must not mask SafeTensors weight layer")
	stRC, err := resolver.FileContentsByLocation(stLocs[0])
	require.NoError(t, err)
	stBytes, err := io.ReadAll(stRC)
	_ = stRC.Close()
	require.NoError(t, err)
	assert.Equal(t, []byte("weights-header"), stBytes)

	compLocs, err := resolver.FilesByMediaType(modelFileMediaType)
	require.NoError(t, err)
	require.Len(t, compLocs, 1)
	compRC, err := resolver.FileContentsByLocation(compLocs[0])
	require.NoError(t, err)
	compBytes, err := io.ReadAll(compRC)
	_ = compRC.Close()
	require.NoError(t, err)
	assert.Equal(t, []byte(`{"model_type":"llama"}`), compBytes)

	licLocs, err := resolver.FilesByMediaType(licenseMediaType)
	require.NoError(t, err)
	require.Len(t, licLocs, 1)

	t.Run("end-to-end same-digest companion does not hide weight metadata", func(t *testing.T) {
		cfgBytes := []byte(`{"config":{"format":"safetensors","tensor_count":1}}`)
		stHeader := []byte(`{"weight":{"dtype":"F16","shape":[2,2],"data_offsets":[0,8]}}`)
		var stBuf bytes.Buffer
		require.NoError(t, binary.Write(&stBuf, binary.LittleEndian, uint64(len(stHeader))))
		stBuf.Write(stHeader)
		stBuf.Write(make([]byte, 8))
		stBlob := stBuf.Bytes()

		cfgDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(cfgBytes))
		stDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(stBlob))
		manifestBytes, mErr := json.Marshal(map[string]any{
			"schemaVersion": 2,
			"mediaType":     "application/vnd.oci.image.manifest.v1+json",
			"config": map[string]any{
				"mediaType": "application/vnd.docker.ai.model.config.v0.1+json",
				"digest":    cfgDigest,
				"size":      len(cfgBytes),
			},
			"layers": []map[string]any{
				{"mediaType": safetensorsLayerMediaType, "digest": stDigest, "size": len(stBlob)},
				{"mediaType": modelFileMediaType, "digest": stDigest, "size": len(stBlob)},
			},
		})
		require.NoError(t, mErr)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/":
				w.WriteHeader(http.StatusOK)
			case "/v2/org/dup-digest/manifests/v1":
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				_, _ = w.Write(manifestBytes)
			case "/v2/org/dup-digest/blobs/" + cfgDigest:
				w.Header().Set("Content-Type", "application/vnd.docker.ai.model.config.v0.1+json")
				_, _ = w.Write(cfgBytes)
			case "/v2/org/dup-digest/blobs/" + stDigest:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(stBlob)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		prevBase := registryBaseTransport
		registryBaseTransport = func() *http.Transport {
			return srv.Client().Transport.(*http.Transport).Clone()
		}
		t.Cleanup(func() { registryBaseTransport = prevBase })

		host := strings.TrimPrefix(srv.URL, "https://")
		pkgs, _, syftSBOM, scanErr := provideOCIModelFromRegistryWithGuard(
			context.Background(),
			host+"/org/dup-digest:v1",
			RegistryCredentials{},
			ScanOptions{},
			nil,
		)
		require.NoError(t, scanErr)
		require.Len(t, pkgs, 1)
		require.NotNil(t, syftSBOM)
		syftPkgs := syftSBOM.Artifacts.Packages.Sorted()
		require.Len(t, syftPkgs, 1)
		stMeta, ok := syftPkgs[0].Metadata.(syftpkg.SafeTensorsModelInfo)
		require.True(t, ok, "expected syftpkg.SafeTensorsModelInfo metadata, got %T", syftPkgs[0].Metadata)
		assert.Equal(t, uint64(4), stMeta.Parameters, "SafeTensors shard parameters must be preserved when sharing digest with companion layer")
		assert.NotEmpty(t, stMeta.MetadataHash)
	})

	t.Run("rejects negative and int64-overflowing model layer sizes", func(t *testing.T) {
		cfgBytes := []byte(`{"config":{"format":"safetensors","tensor_count":1}}`)
		cfgDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(cfgBytes))

		for _, tc := range []struct {
			name   string
			layers []map[string]any
		}{
			{
				name: "negative size",
				layers: []map[string]any{
					{"mediaType": safetensorsLayerMediaType, "digest": sharedDigest, "size": -1},
				},
			},
			{
				name: "int64 sum overflow",
				layers: []map[string]any{
					{"mediaType": safetensorsLayerMediaType, "digest": sharedDigest, "size": int64(math.MaxInt64)},
					{"mediaType": modelFileMediaType, "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size": int64(1)},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				manifestBytes, mErr := json.Marshal(map[string]any{
					"schemaVersion": 2,
					"mediaType":     "application/vnd.oci.image.manifest.v1+json",
					"config": map[string]any{
						"mediaType": "application/vnd.docker.ai.model.config.v0.1+json",
						"digest":    cfgDigest,
						"size":      len(cfgBytes),
					},
					"layers": tc.layers,
				})
				require.NoError(t, mErr)

				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v2/":
						w.WriteHeader(http.StatusOK)
					case "/v2/org/bad-size/manifests/v1":
						w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
						_, _ = w.Write(manifestBytes)
					case "/v2/org/bad-size/blobs/" + cfgDigest:
						w.Header().Set("Content-Type", "application/vnd.docker.ai.model.config.v0.1+json")
						_, _ = w.Write(cfgBytes)
					default:
						w.WriteHeader(http.StatusOK)
					}
				}))
				defer srv.Close()

				prevBase := registryBaseTransport
				registryBaseTransport = func() *http.Transport {
					return srv.Client().Transport.(*http.Transport).Clone()
				}
				t.Cleanup(func() { registryBaseTransport = prevBase })

				host := strings.TrimPrefix(srv.URL, "https://")
				_, _, _, scanErr := provideOCIModelFromRegistryWithGuard(
					context.Background(),
					host+"/org/bad-size:v1",
					RegistryCredentials{},
					ScanOptions{},
					nil,
				)
				require.Error(t, scanErr)
				assert.Contains(t, scanErr.Error(), "invalid layer size")
			})
		}
	})
}

func TestProvideWithGuard_ImageSelectorFallsBackPastNonImageFile(t *testing.T) {
	const testPassword = "placeholder-not-a-secret"
	img := buildAlpineMuslTestImage(t)
	handler, paths, mu := newBasicAuthOCIRegistryHandler(t, "alice", testPassword)
	srv, _, caPath := newTLSHostRegistryServerWithCA(t, "localhost", handler)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)

	seedRef := mustParseTag(t, fmt.Sprintf("localhost:%s/team/app:v1", port))
	require.NoError(t, remote.Write(seedRef, img, remote.WithTransport(srv.Client().Transport), remote.WithAuth(&authn.Basic{Username: "alice", Password: testPassword})))

	prevHook := providerRegistryOptionsHook
	providerRegistryOptionsHook = func(opts *image.RegistryOptions) {
		opts.CAFileOrDir = caPath
	}
	t.Cleanup(func() { providerRegistryOptionsHook = prevHook })

	// Place an ordinary non-image regular file at the relative image reference path.
	workDir := t.TempDir()
	localNonImageRel := filepath.Join(fmt.Sprintf("localhost:%s", port), "team", "app:v1")
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(workDir, localNonImageRel)), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(workDir, localNonImageRel), []byte("ordinary text file, not an image archive"), 0o600))

	// Also place a corrupt explicit local tar archive to verify recognized archives still fail locally.
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "broken.tar"), []byte("not-a-valid-tar"), 0o600))

	origWD, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(workDir))
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	svc := &Service{
		vp:       stubVulnerabilityProvider{},
		sources:  nil,
		keychain: &recordingFallbackKeychain{},
	}

	mu.Lock()
	*paths = nil
	mu.Unlock()

	res, scanErr := svc.ScanWithOptions(
		context.Background(),
		fmt.Sprintf("image:localhost:%s/team/app:v1", port),
		RegistryCredentials{Authority: fmt.Sprintf("https://localhost:%s/", port), Username: "alice", Password: testPassword},
		nil, nil, ScanOptions{},
	)
	require.NoError(t, scanErr)
	require.NotNil(t, res)
	require.NotEmpty(t, res.Packages)
	mu.Lock()
	assert.Contains(t, *paths, "/v2/team/app/manifests/v1")
	mu.Unlock()

	_, brokenErr := svc.ScanWithOptions(context.Background(), "image:broken.tar", RegistryCredentials{}, nil, nil, ScanOptions{})
	require.Error(t, brokenErr)
}

func TestProvideRegistryImageWithGuard_Schema1IndependentPlatform(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	img := buildAlpineMuslTestImage(t)
	layers, err := img.Layers()
	require.NoError(t, err)
	require.Len(t, layers, 1)
	layerDigest, err := layers[0].Digest()
	require.NoError(t, err)
	rc, err := layers[0].Compressed()
	require.NoError(t, err)
	layerBytes, err := io.ReadAll(rc)
	_ = rc.Close()
	require.NoError(t, err)

	fsLayers := []map[string]string{{"blobSum": layerDigest.String()}}
	withoutPlatformManifest, err := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"fsLayers":      fsLayers,
	})
	require.NoError(t, err)

	amd64CompatJSON, err := json.Marshal(map[string]string{"os": "linux", "architecture": "amd64"})
	require.NoError(t, err)
	withAMD64Manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"architecture":  "amd64",
		"fsLayers":      fsLayers,
		"history":       []map[string]string{{"v1Compatibility": string(amd64CompatJSON)}},
	})
	require.NoError(t, err)

	conflictingCompatJSON, err := json.Marshal(map[string]string{"os": "linux", "architecture": "arm64"})
	require.NoError(t, err)
	conflictingManifest, err := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"architecture":  "amd64",
		"fsLayers":      fsLayers,
		"history":       []map[string]string{{"v1Compatibility": string(conflictingCompatJSON)}},
	})
	require.NoError(t, err)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/schema1/no-meta/manifests/v1":
			w.Header().Set("Content-Type", string(containerregistryV1Types.DockerManifestSchema1))
			_, _ = w.Write(withoutPlatformManifest)
		case "/v2/schema1/amd64/manifests/v1":
			w.Header().Set("Content-Type", string(containerregistryV1Types.DockerManifestSchema1))
			_, _ = w.Write(withAMD64Manifest)
		case "/v2/schema1/conflict/manifests/v1":
			w.Header().Set("Content-Type", string(containerregistryV1Types.DockerManifestSchema1))
			_, _ = w.Write(conflictingManifest)
		case "/v2/schema1/no-meta/blobs/" + layerDigest.String(),
			"/v2/schema1/amd64/blobs/" + layerDigest.String(),
			"/v2/schema1/conflict/blobs/" + layerDigest.String():
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prevBase := registryBaseTransport
	registryBaseTransport = func() *http.Transport {
		return srv.Client().Transport.(*http.Transport).Clone()
	}
	t.Cleanup(func() { registryBaseTransport = prevBase })

	host := strings.TrimPrefix(srv.URL, "https://")

	// 1. Schema-1 without independent metadata succeeds when no platform is requested.
	pkgs, _, _, err := new(registryScan).provideRegistryImageWithGuard(context.Background(), host+"/schema1/no-meta:v1", RegistryCredentials{}, ScanOptions{}, nil, false, false)
	require.NoError(t, err)
	require.NotEmpty(t, pkgs)

	// 2. Schema-1 without independent metadata does NOT certify a requested platform.
	_, _, _, err = new(registryScan).provideRegistryImageWithGuard(context.Background(), host+"/schema1/no-meta:v1", RegistryCredentials{}, ScanOptions{Platform: "linux/amd64"}, nil, false, false)
	var platformErr *image.ErrPlatformMismatch
	require.ErrorAs(t, err, &platformErr)

	// 3. Schema-1 with independent linux/amd64 metadata succeeds for linux/amd64 and rejects linux/arm64 and linux/arm/v7.
	pkgs, _, _, err = new(registryScan).provideRegistryImageWithGuard(context.Background(), host+"/schema1/amd64:v1", RegistryCredentials{}, ScanOptions{Platform: "linux/amd64"}, nil, false, false)
	require.NoError(t, err)
	require.NotEmpty(t, pkgs)

	_, _, _, err = new(registryScan).provideRegistryImageWithGuard(context.Background(), host+"/schema1/amd64:v1", RegistryCredentials{}, ScanOptions{Platform: "linux/arm64"}, nil, false, false)
	require.ErrorAs(t, err, &platformErr)

	_, _, _, err = new(registryScan).provideRegistryImageWithGuard(context.Background(), host+"/schema1/amd64:v1", RegistryCredentials{}, ScanOptions{Platform: "linux/arm/v7"}, nil, false, false)
	require.ErrorAs(t, err, &platformErr)

	// 4. Schema-1 with conflicting top-level architecture vs v1Compatibility does not falsely match.
	_, _, _, err = new(registryScan).provideRegistryImageWithGuard(context.Background(), host+"/schema1/conflict:v1", RegistryCredentials{}, ScanOptions{Platform: "linux/amd64"}, nil, false, false)
	require.ErrorAs(t, err, &platformErr)

	// 5. OCI index referencing a Schema-1 child does not decode the index itself as Schema-1.
	amd64Digest, _, err := containerregistryV1.SHA256(bytes.NewReader(withAMD64Manifest))
	require.NoError(t, err)
	schema1IndexManifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     string(containerregistryV1Types.OCIImageIndex),
		"manifests": []map[string]any{
			{
				"mediaType": string(containerregistryV1Types.DockerManifestSchema1),
				"digest":    amd64Digest.String(),
				"size":      len(withAMD64Manifest),
				"platform": map[string]string{
					"os":           "linux",
					"architecture": "amd64",
				},
			},
		},
	})
	require.NoError(t, err)
	schema1IndexDigest, _, err := containerregistryV1.SHA256(bytes.NewReader(schema1IndexManifest))
	require.NoError(t, err)
	indexSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/schema1/index/manifests/v1":
			w.Header().Set("Content-Type", string(containerregistryV1Types.OCIImageIndex))
			w.Header().Set("Docker-Content-Digest", schema1IndexDigest.String())
			_, _ = w.Write(schema1IndexManifest)
		case "/v2/schema1/index/manifests/" + amd64Digest.String():
			w.Header().Set("Content-Type", string(containerregistryV1Types.DockerManifestSchema1))
			w.Header().Set("Docker-Content-Digest", amd64Digest.String())
			_, _ = w.Write(withAMD64Manifest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer indexSrv.Close()
	registryBaseTransport = func() *http.Transport {
		return indexSrv.Client().Transport.(*http.Transport).Clone()
	}
	indexHost := strings.TrimPrefix(indexSrv.URL, "https://")
	_, _, _, err = new(registryScan).provideRegistryImageWithGuard(context.Background(), indexHost+"/schema1/index:v1", RegistryCredentials{}, ScanOptions{Platform: "linux/amd64"}, nil, false, false)
	require.ErrorIs(t, err, remote.ErrSchema1)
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
	t.Setenv("DOCKER_CONFIG", t.TempDir())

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
	for _, refStr := range []string{"index.docker.io/library/sbom:1.0", "index.docker.io/library/dir:dir1", "index.docker.io/library/registry:2"} {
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
		vp:      stubVulnerabilityProvider{},
		sources: nil, // mirrors workload image scan Service (core/core/scan.go)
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

		func() {
			localRes, err := svc.ScanWithOptions(context.Background(), "sbom:1.0", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: false})
			require.NoError(t, err)
			assert.Contains(t, assertPkgNames(t, localRes), "local-sbom-package")
		}()
		runtime.GC()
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

		func() {
			localRes, err := svc.ScanWithOptions(context.Background(), "dir:dir1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: false})
			require.NoError(t, err)
			assert.Contains(t, assertPkgNames(t, localRes), "local-dir-pkg")
		}()
		runtime.GC()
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

	t.Run("sanitizeCredentialsForTransportWithMode scopes selector-named literal images cleanly", func(t *testing.T) {
		quayCreds := RegistryCredentials{Authority: "https://quay.io", Username: "alice", Password: "placeholder-not-a-secret"}
		dockerCreds := RegistryCredentials{Authority: "https://docker.io", Username: "alice", Password: "placeholder-not-a-secret"}

		assert.Equal(t, RegistryCredentials{}, sanitizeCredentialsForTransportWithMode("sbom:1.0", quayCreds, true))
		assert.Equal(t, RegistryCredentials{}, sanitizeCredentialsForTransportWithMode("registry:2", quayCreds, true))
		assert.Equal(t, dockerCreds, sanitizeCredentialsForTransportWithMode("registry:2", dockerCreds, true))
		assert.Equal(t, dockerCreds, sanitizeCredentialsForTransportWithMode("sbom:1.0", dockerCreds, true))

		res, err := svc.ScanWithOptions(context.Background(), "registry:2", dockerCreds, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, err)
		assert.Contains(t, assertPkgNames(t, res), "musl")
	})
}

func TestProvideFromRegistryWithGuard_DefaultPlatformAndSchema1(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())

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

	amd64CompatBytes, err := json.Marshal(map[string]string{"os": "linux", "architecture": "amd64"})
	require.NoError(t, err)
	schema1ManifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"name":          "ns/schema1",
		"tag":           "v1",
		"architecture":  "amd64",
		"fsLayers":      []map[string]string{{"blobSum": blobDigest.String()}},
		"history":       []map[string]string{{"v1Compatibility": string(amd64CompatBytes)}},
	})
	require.NoError(t, err)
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

	mislabeledIdx := mutate.IndexMediaType(empty.Index, containerregistryV1Types.OCIImageIndex)
	mislabeledIdx = mutate.AppendManifests(mislabeledIdx,
		mutate.IndexAddendum{
			Add: otherImg,
			Descriptor: containerregistryV1.Descriptor{
				Platform: &containerregistryV1.Platform{OS: "linux", Architecture: runtime.GOARCH},
			},
		},
	)
	mislabeledRef, err := name.ParseReference("offline.registry.local/ns/mislabeled-multi:v1")
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(mislabeledRef, mislabeledIdx, remote.WithTransport(transport)))

	svc := &Service{
		vp: stubVulnerabilityProvider{},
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

	t.Run("Docker schema1 manifest succeeds without and with matching explicit Platform and rejects mismatch", func(t *testing.T) {
		resDefault, errDefault := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/schema1:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.NoError(t, errDefault)
		assert.Contains(t, pkgNames(resDefault), "musl")

		resExplicit, errExplicit := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/schema1:v1", RegistryCredentials{}, nil, nil, ScanOptions{Platform: "linux/amd64", LiteralImageRef: true})
		require.NoError(t, errExplicit)
		assert.Contains(t, pkgNames(resExplicit), "musl")

		var platformErr *image.ErrPlatformMismatch
		_, errMismatch := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/schema1:v1", RegistryCredentials{}, nil, nil, ScanOptions{Platform: "linux/arm64", LiteralImageRef: true})
		require.ErrorAs(t, errMismatch, &platformErr)
	})

	t.Run("multi-arch index rejects child manifest whose config mismatches host default platform when Platform is empty", func(t *testing.T) {
		var platformErr *image.ErrPlatformMismatch
		_, errMismatch := svc.ScanWithOptions(context.Background(), "offline.registry.local/ns/mislabeled-multi:v1", RegistryCredentials{}, nil, nil, ScanOptions{LiteralImageRef: true})
		require.ErrorAs(t, errMismatch, &platformErr)
	})
}
