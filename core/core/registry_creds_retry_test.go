package core

import (
	"context"
	"errors"
	"net"
	"testing"

	stereoscopeimage "github.com/anchore/stereoscope/pkg/image"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A login that is also passed explicitly stays explicit when it is merged with
// the same login of a service account, so the keychain is not tried after it.
func TestCredentialsForImageKeepsExplicitLogins(t *testing.T) {
	login := func(authority string, fromServiceAccount bool) imagescan.RegistryCredentials {
		return imagescan.RegistryCredentials{Authority: authority, Username: "user", Password: containerTypesPlaceholderPassword, FromServiceAccount: fromServiceAccount}
	}
	const registry = "registry.example.com"
	tests := []struct {
		name  string
		creds []imagescan.RegistryCredentials
		want  []string
	}{
		{name: "only from a service account", creds: []imagescan.RegistryCredentials{login(registry, true)}, want: []string{"user", ""}},
		{name: "the same login, service account first", creds: []imagescan.RegistryCredentials{login(registry, true), login(registry, false)}, want: []string{"user"}},
		{name: "the same login, service account last", creds: []imagescan.RegistryCredentials{login(registry, false), login(registry, true)}, want: []string{"user"}},
		{name: "the same login without a registry", creds: []imagescan.RegistryCredentials{login("", true), login("", false)}, want: []string{"user"}},
		{name: "explicit for another registry", creds: []imagescan.RegistryCredentials{login(registry, true), login("other.example.com", false)}, want: []string{"user", ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, registryUsers(credentialsForImage(pullSecretTestImage, tt.creds)))
		})
	}
}

type refusingImageScanService map[string]error

func (s refusingImageScanService) Scan(_ context.Context, image string, credentials imagescan.RegistryCredentials, _, _ []string) (*cautils.ImageScanData, error) {
	if err := s[image+" "+credentials.Username]; err != nil {
		return nil, err
	}
	return &cautils.ImageScanData{Image: image}, nil
}

func (s refusingImageScanService) ScanWithOptions(ctx context.Context, image string, credentials imagescan.RegistryCredentials, vulnExceptions, sevExceptions []string, _ imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	return s.Scan(ctx, image, credentials, vulnExceptions, sevExceptions)
}

const (
	pullSecretTestDigest         = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pullSecretTestImmutableImage = "registry.example.com/team-a/app@" + pullSecretTestDigest
	pullSecretTestTaggedDigest   = "registry.example.com/team-a/app:1.0@" + pullSecretTestDigest
)

// Retaining a platform mismatch across later failed credential attempts is safe
// only when the image reference is pinned to an immutable digest; for a mutable
// tag, a later failure must be returned rather than masked by stale platform
// evidence.
func TestImageScanKeepsPlatformMismatchAcrossCredentials(t *testing.T) {
	const (
		mirrorImage          = "mirror.example.com/team-a/app:1.0"
		mirrorImmutableImage = "mirror.example.com/team-a/app@" + pullSecretTestDigest
	)
	mismatch := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}
	refused := errors.New("UNAUTHORIZED: authentication required")
	creds := []imagescan.RegistryCredentials{{Authority: "registry.example.com", Username: "builder-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true}}
	mapping := map[string]string{"registry.example.com": "mirror.example.com"}

	tests := []struct {
		name            string
		image           string
		creds           []imagescan.RegistryCredentials
		svc             refusingImageScanService
		mapping         map[string]string
		wantErr         bool
		wantUnavailable bool
	}{
		{
			name:            "immutable digest: keychain refused keeps mismatch",
			image:           pullSecretTestImmutableImage,
			svc:             refusingImageScanService{pullSecretTestImmutableImage + " builder-user": mismatch, pullSecretTestImmutableImage + " ": refused},
			wantErr:         true,
			wantUnavailable: true,
		},
		{
			name:            "tag plus immutable digest: keychain refused keeps mismatch",
			image:           pullSecretTestTaggedDigest,
			svc:             refusingImageScanService{pullSecretTestTaggedDigest + " builder-user": mismatch, pullSecretTestTaggedDigest + " ": refused},
			wantErr:         true,
			wantUnavailable: true,
		},
		{
			name:  "immutable digest: keychain accepted",
			image: pullSecretTestImmutableImage,
			svc:   refusingImageScanService{pullSecretTestImmutableImage + " builder-user": mismatch},
		},
		{
			name:    "immutable digest: no mismatch",
			image:   pullSecretTestImmutableImage,
			svc:     refusingImageScanService{pullSecretTestImmutableImage + " builder-user": refused, pullSecretTestImmutableImage + " ": refused},
			wantErr: true,
		},
		{
			name:    "immutable digest: registry not reachable afterwards, mirror refused",
			image:   pullSecretTestImmutableImage,
			mapping: mapping,
			svc: refusingImageScanService{
				pullSecretTestImmutableImage + " builder-user": mismatch,
				pullSecretTestImmutableImage + " ":             &net.DNSError{Err: "no such host", Name: "registry.example.com", IsNotFound: true},
				mirrorImmutableImage + " ":                     refused,
			},
			wantErr: true,
		},
		{
			name:            "mutable tag: keychain refused does not retain stale mismatch",
			image:           pullSecretTestImage,
			svc:             refusingImageScanService{pullSecretTestImage + " builder-user": mismatch, pullSecretTestImage + " ": refused},
			wantErr:         true,
			wantUnavailable: false,
		},
		{
			name:            "mutable tag: all credentials see mismatch",
			image:           pullSecretTestImage,
			svc:             refusingImageScanService{pullSecretTestImage + " builder-user": mismatch, pullSecretTestImage + " ": mismatch},
			wantErr:         true,
			wantUnavailable: true,
		},
		{
			name:  "mutable tag: keychain accepted",
			image: pullSecretTestImage,
			svc:   refusingImageScanService{pullSecretTestImage + " builder-user": mismatch},
		},
		{
			name:    "mutable tag: registry not reachable afterwards, mirror refused",
			image:   pullSecretTestImage,
			mapping: mapping,
			svc: refusingImageScanService{
				pullSecretTestImage + " builder-user": mismatch,
				pullSecretTestImage + " ":             &net.DNSError{Err: "no such host", Name: "registry.example.com", IsNotFound: true},
				mirrorImage + " ":                     refused,
			},
			wantErr: true,
		},
		{
			name:            "registry selector with immutable digest: keychain refused keeps mismatch",
			image:           "registry:" + pullSecretTestImmutableImage,
			svc:             refusingImageScanService{"registry:" + pullSecretTestImmutableImage + " builder-user": mismatch, "registry:" + pullSecretTestImmutableImage + " ": refused},
			wantErr:         true,
			wantUnavailable: true,
		},
		{
			name:            "implicit latest tag: keychain refused does not retain stale mismatch",
			image:           "registry.example.com/team-a/app",
			svc:             refusingImageScanService{"registry.example.com/team-a/app builder-user": mismatch, "registry.example.com/team-a/app ": refused},
			wantErr:         true,
			wantUnavailable: false,
		},
		{
			name:  "malformed digest: later credential refused does not retain stale mismatch",
			image: "registry.example.com/team-a/app@sha256:short",
			creds: []imagescan.RegistryCredentials{
				{Authority: "registry.example.com", Username: "builder-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true},
				{Authority: "registry.example.com", Username: "second-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true},
			},
			svc:             refusingImageScanService{"registry.example.com/team-a/app@sha256:short builder-user": mismatch, "registry.example.com/team-a/app@sha256:short second-user": refused},
			wantErr:         true,
			wantUnavailable: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testCreds := creds
			if tt.creds != nil {
				testCreds = tt.creds
			}
			_, err := scanWithRegistryMapping(context.Background(), tt.svc, tt.image, testCreds, tt.mapping, nil, nil, "")

			assert.Equal(t, tt.wantErr, err != nil)
			assert.Equal(t, tt.wantUnavailable, isUnavailablePlatformError(err))
		})
	}
}

type cancellingImageScanService struct {
	refusingImageScanService
	cancelOn string
	cancel   context.CancelFunc
}

func (s cancellingImageScanService) Scan(ctx context.Context, image string, credentials imagescan.RegistryCredentials, vulnExceptions, sevExceptions []string) (*cautils.ImageScanData, error) {
	if image+" "+credentials.Username == s.cancelOn {
		s.cancel()
		return nil, ctx.Err()
	}
	return s.refusingImageScanService.Scan(ctx, image, credentials, vulnExceptions, sevExceptions)
}

// A scan that is cancelled in its last attempt must not be reported as an image
// without the platform, because such an image is skipped.
func TestImageScanReportsCancellationAfterPlatformMismatch(t *testing.T) {
	const mirrorImage = "mirror.example.com/team-a/app:1.0"
	creds := []imagescan.RegistryCredentials{{Authority: "registry.example.com", Username: "builder-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true}}
	refusals := refusingImageScanService{
		pullSecretTestImage + " builder-user": &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")},
		pullSecretTestImage + " ":             &net.DNSError{Err: "no such host", Name: "registry.example.com", IsNotFound: true},
	}

	tests := []struct {
		name     string
		cancelOn string
		mapping  map[string]string
	}{
		{name: "original image", cancelOn: pullSecretTestImage + " "},
		{name: "mirror", cancelOn: mirrorImage + " ", mapping: map[string]string{"registry.example.com": "mirror.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			svc := cancellingImageScanService{refusingImageScanService: refusals, cancelOn: tt.cancelOn, cancel: cancel}

			_, err := scanWithRegistryMapping(ctx, svc, pullSecretTestImage, creds, tt.mapping, nil, nil, "")

			assert.ErrorIs(t, err, context.Canceled)
			assert.False(t, isUnavailablePlatformError(err))
		})
	}
}

// The service account reads the original image, which lacks the platform. Then the
// registry is not reachable and the mirror is tried. Only the mirror can tell now whether
// the platform is skipped, a mirror that nobody could read is a failed scan.
func TestImageScanOrchestratorReportsFailedMirrorAfterPlatformMismatch(t *testing.T) {
	const mirrorImage = "mirror.example.com/team-a/app:1.0"
	typedMismatch := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}
	textMismatch := errors.New("no child with platform linux/arm64 in index " + pullSecretTestImage)
	unreachable := func(host string) error { return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true} }
	refused := errors.New("UNAUTHORIZED: authentication required")

	tests := []struct {
		name      string
		image     string
		mirrorImg string
		original  error
		mirror    error
		noMapping bool
		wantSkip  bool
		wantData  bool
	}{
		{name: "mirror refused", image: pullSecretTestImage, mirrorImg: mirrorImage, original: typedMismatch, mirror: refused},
		{name: "mirror refused, mismatch without a type", image: pullSecretTestImage, mirrorImg: mirrorImage, original: textMismatch, mirror: refused},
		{name: "mirror not reachable", image: pullSecretTestImage, mirrorImg: mirrorImage, original: typedMismatch, mirror: unreachable("mirror.example.com")},
		{name: "mirror lacks the platform", image: pullSecretTestImage, mirrorImg: mirrorImage, original: typedMismatch, mirror: typedMismatch, wantSkip: true},
		{name: "mirror has the platform", image: pullSecretTestImage, mirrorImg: mirrorImage, original: typedMismatch, wantData: true},
		{name: "no mirror, immutable digest keeps skip", image: pullSecretTestImmutableImage, original: typedMismatch, noMapping: true, wantSkip: true},
		{name: "no mirror, mutable tag reports later failure", image: pullSecretTestImage, original: typedMismatch, noMapping: true, wantSkip: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := refusingImageScanService{
				tt.image + " builder-user": tt.original,
				tt.image + " ":             unreachable("registry.example.com"),
			}
			if tt.mirrorImg != "" {
				svc[tt.mirrorImg+" "] = tt.mirror
			}
			job := ImageScanJob{
				Image: tt.image, Platform: "linux/arm64", SkipUnavailablePlatform: true,
				RegistryCredentials: []imagescan.RegistryCredentials{{Authority: "registry.example.com", Username: "builder-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true}},
			}
			if !tt.noMapping {
				job.RegistryMapping = map[string]string{"registry.example.com": "mirror.example.com"}
			}
			orchestrator := NewImageScanOrchestrator(svc, 1)

			results := orchestrator.ScanImages(context.Background(), []ImageScanJob{job})

			require.Len(t, results, 1)
			wantError := !tt.wantSkip && !tt.wantData
			assert.Equal(t, tt.wantSkip, results[0].SkipReason != nil, "skipped")
			assert.Equal(t, tt.wantData, results[0].ScanData != nil, "scanned")
			assert.Equal(t, wantError, results[0].Error != nil, "failed")
			assert.Equal(t, wantError, orchestrator.GetErrorAggregator().HasErrors(), "reported")
		})
	}
}

type tagChangingImageScanService struct {
	attempts int
	onSecond func(image string, creds imagescan.RegistryCredentials) (*cautils.ImageScanData, error)
}

func (s *tagChangingImageScanService) Scan(_ context.Context, image string, creds imagescan.RegistryCredentials, _, _ []string) (*cautils.ImageScanData, error) {
	s.attempts++
	if s.attempts == 1 {
		// First attempt resolves the tag to manifest v1, which lacks the inferred platform.
		return nil, &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("manifest v1 only has linux/amd64")}
	}
	// Between attempts, the mutable tag moved to manifest v2.
	return s.onSecond(image, creds)
}

func (s *tagChangingImageScanService) ScanWithOptions(ctx context.Context, image string, creds imagescan.RegistryCredentials, vulnExceptions, sevExceptions []string, _ imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	return s.Scan(ctx, image, creds, vulnExceptions, sevExceptions)
}

// When a mutable tag changes between credential retries so the first manifest
// lacked the inferred platform and the updated manifest fails to pull, the
// orchestrator must report the scan error rather than skipping the job based on
// stale platform evidence from the old manifest.
func TestImageScanOrchestratorMutableTagChangeBetweenRetries(t *testing.T) {
	pullErr := errors.New("500 internal server error pulling updated manifest v2")
	authErr := errors.New("UNAUTHORIZED: authentication required for updated manifest v2")
	mismatchV2 := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("manifest v2 also lacks linux/arm64")}

	tests := []struct {
		name     string
		image    string
		onSecond func(string, imagescan.RegistryCredentials) (*cautils.ImageScanData, error)
		wantSkip bool
		wantData bool
		wantErr  error
	}{
		{
			name:  "mutable tag changes and updated manifest fails to pull",
			image: pullSecretTestImage,
			onSecond: func(string, imagescan.RegistryCredentials) (*cautils.ImageScanData, error) {
				return nil, pullErr
			},
			wantErr: pullErr,
		},
		{
			name:  "mutable tag changes and later credential is unauthorized",
			image: pullSecretTestImage,
			onSecond: func(string, imagescan.RegistryCredentials) (*cautils.ImageScanData, error) {
				return nil, authErr
			},
			wantErr: authErr,
		},
		{
			name:  "mutable tag changes to manifest with inferred platform and succeeds",
			image: pullSecretTestImage,
			onSecond: func(image string, _ imagescan.RegistryCredentials) (*cautils.ImageScanData, error) {
				return &cautils.ImageScanData{Image: image}, nil
			},
			wantData: true,
		},
		{
			name:  "mutable tag changes to manifest that also lacks platform",
			image: pullSecretTestImage,
			onSecond: func(string, imagescan.RegistryCredentials) (*cautils.ImageScanData, error) {
				return nil, mismatchV2
			},
			wantSkip: true,
		},
		{
			name:  "immutable digest retains platform mismatch across later auth failure",
			image: pullSecretTestImmutableImage,
			onSecond: func(string, imagescan.RegistryCredentials) (*cautils.ImageScanData, error) {
				return nil, authErr
			},
			wantSkip: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &tagChangingImageScanService{onSecond: tt.onSecond}
			job := ImageScanJob{
				Image:                   tt.image,
				Platform:                "linux/arm64",
				SkipUnavailablePlatform: true,
				RegistryCredentials: []imagescan.RegistryCredentials{
					{Authority: "registry.example.com", Username: "builder-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true},
				},
			}
			orchestrator := NewImageScanOrchestrator(svc, 1)

			results := orchestrator.ScanImages(context.Background(), []ImageScanJob{job})

			require.Len(t, results, 1)
			assert.Equal(t, 2, svc.attempts, "both service-account and keychain attempts should run")
			assert.Equal(t, tt.wantSkip, results[0].SkipReason != nil, "skipped")
			assert.Equal(t, tt.wantData, results[0].ScanData != nil, "scanned")
			if tt.wantErr != nil {
				require.ErrorIs(t, results[0].Error, tt.wantErr)
				assert.True(t, orchestrator.GetErrorAggregator().HasErrors())
			} else {
				assert.NoError(t, results[0].Error)
				assert.False(t, orchestrator.GetErrorAggregator().HasErrors())
			}
		})
	}
}

// Once a login has read the mirror and the platform is missing there, the
// explicit login cannot help and must not use up the time left for the scan.
func TestExplicitCredentialsAreNotTriedWhenMirrorLacksPlatform(t *testing.T) {
	const (
		host   = "registry.example.com"
		mirror = "mirror.example.com"
	)
	unreachable := &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	mismatch := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := cancellingImageScanService{
		refusingImageScanService: refusingImageScanService{
			pullSecretTestImage + " encoded":   unreachable,
			mirror + "/team-a/app:1.0 encoded": mismatch,
		},
		cancelOn: mirror + "/team-a/app:1.0 explicit",
		cancel:   cancel,
	}
	credentials := []imagescan.RegistryCredentials{
		{Authority: host, Username: "encoded", Password: containerTypesPlaceholderPassword},
		{Authority: mirror, Username: "encoded", Password: containerTypesPlaceholderPassword},
		{Authority: mirror, Username: "explicit", Password: conflictingExplicitPassword, Fallback: true},
	}

	_, err := scanWithRegistryMapping(ctx, svc, pullSecretTestImage, credentials, map[string]string{host: mirror}, nil, nil, "")

	assert.True(t, isUnavailablePlatformError(err), "got: %v", err)
}

// expiringContext expires right after the check that follows the attempt which
// armed it, so before the next login is considered.
type expiringContext struct {
	context.Context
	cancel context.CancelFunc
	armed  bool
}

func (c *expiringContext) Err() error {
	err := c.Context.Err()
	if c.armed {
		c.cancel()
	}
	return err
}

type expiringImageScanService struct {
	refusingImageScanService
	expireAfter string
	ctx         *expiringContext
}

func (s expiringImageScanService) Scan(ctx context.Context, image string, credentials imagescan.RegistryCredentials, vulnExceptions, sevExceptions []string) (*cautils.ImageScanData, error) {
	s.ctx.armed = image+" "+credentials.Username == s.expireAfter
	return s.refusingImageScanService.Scan(ctx, image, credentials, vulnExceptions, sevExceptions)
}

// Without the explicit login, no further cancellation check follows the attempt
// that found the platform missing. Having one queued must not add it.
func TestQueuedExplicitCredentialsKeepPlatformMismatch(t *testing.T) {
	const (
		host        = "registry.example.com"
		mirror      = "mirror.example.com"
		mirrorImage = mirror + "/team-a/app:1.0"
	)
	unreachable := &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	mismatch := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}
	tests := []struct {
		name        string
		refusals    refusingImageScanService
		expireAfter string
	}{
		{
			name:        "original image",
			refusals:    refusingImageScanService{pullSecretTestImage + " encoded": mismatch},
			expireAfter: pullSecretTestImage + " encoded",
		},
		{
			name: "mapped image",
			refusals: refusingImageScanService{
				pullSecretTestImage + " encoded": unreachable,
				mirrorImage + " encoded":         mismatch,
			},
			expireAfter: mirrorImage + " encoded",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx := &expiringContext{Context: parent, cancel: cancel}
			svc := expiringImageScanService{refusingImageScanService: tt.refusals, expireAfter: tt.expireAfter, ctx: ctx}
			var credentials []imagescan.RegistryCredentials
			for _, authority := range []string{host, mirror} {
				credentials = append(credentials,
					imagescan.RegistryCredentials{Authority: authority, Username: "encoded", Password: containerTypesPlaceholderPassword},
					imagescan.RegistryCredentials{Authority: authority, Username: "explicit", Password: conflictingExplicitPassword, Fallback: true})
			}

			_, err := scanWithRegistryMapping(ctx, svc, pullSecretTestImage, credentials, map[string]string{host: mirror}, nil, nil, "")

			require.Error(t, parent.Err(), "the scan expired")
			assert.True(t, isUnavailablePlatformError(err), "got: %v", err)
		})
	}
}
