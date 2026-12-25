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

// The image has no manifest for the platform. That a later credential is refused
// must not turn the skipped platform into a failed scan.
func TestImageScanKeepsPlatformMismatchAcrossCredentials(t *testing.T) {
	const mirrorImage = "mirror.example.com/team-a/app:1.0"
	mismatch := &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}
	refused := errors.New("UNAUTHORIZED: authentication required")
	creds := []imagescan.RegistryCredentials{{Authority: "registry.example.com", Username: "builder-user", Password: containerTypesPlaceholderPassword, FromServiceAccount: true}}
	mapping := map[string]string{"registry.example.com": "mirror.example.com"}

	tests := []struct {
		name            string
		svc             refusingImageScanService
		mapping         map[string]string
		wantErr         bool
		wantUnavailable bool
	}{
		{name: "keychain refused", svc: refusingImageScanService{pullSecretTestImage + " builder-user": mismatch, pullSecretTestImage + " ": refused}, wantErr: true, wantUnavailable: true},
		{name: "keychain accepted", svc: refusingImageScanService{pullSecretTestImage + " builder-user": mismatch}},
		{name: "no mismatch", svc: refusingImageScanService{pullSecretTestImage + " builder-user": refused, pullSecretTestImage + " ": refused}, wantErr: true},
		{name: "registry not reachable afterwards, mirror refused", mapping: mapping, svc: refusingImageScanService{
			pullSecretTestImage + " builder-user": mismatch,
			pullSecretTestImage + " ":             &net.DNSError{Err: "no such host", Name: "registry.example.com", IsNotFound: true},
			mirrorImage + " ":                     refused,
		}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := scanWithRegistryMapping(context.Background(), tt.svc, pullSecretTestImage, creds, tt.mapping, nil, nil, "")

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
		original  error
		mirror    error
		noMapping bool
		wantSkip  bool
		wantData  bool
	}{
		{name: "mirror refused", original: typedMismatch, mirror: refused},
		{name: "mirror refused, mismatch without a type", original: textMismatch, mirror: refused},
		{name: "mirror not reachable", original: typedMismatch, mirror: unreachable("mirror.example.com")},
		{name: "mirror lacks the platform", original: typedMismatch, mirror: typedMismatch, wantSkip: true},
		{name: "mirror has the platform", original: typedMismatch, wantData: true},
		{name: "no mirror", original: typedMismatch, noMapping: true, wantSkip: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := refusingImageScanService{
				pullSecretTestImage + " builder-user": tt.original,
				pullSecretTestImage + " ":             unreachable("registry.example.com"),
				mirrorImage + " ":                     tt.mirror,
			}
			job := ImageScanJob{
				Image: pullSecretTestImage, Platform: "linux/arm64", SkipUnavailablePlatform: true,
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
