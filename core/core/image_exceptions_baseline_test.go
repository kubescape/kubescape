package core

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	scannedDigest = "sha256:" + strings.Repeat("a", 64)
	otherDigest   = "sha256:" + strings.Repeat("b", 64)
)

func scanImagesForExceptions(t *testing.T, svc *mockImageScanService, format string, registryMapping map[string]string, images ...string) []cautils.ImageScanData {
	t.Helper()
	jobs := buildImageScanJobs(&ksmetav1.ImageScanInfo{Images: images}, &cautils.ScanInfo{Format: format, RegistryMapping: registryMapping}, nil)
	results := resultshandling.NewResultsHandler(nil, nil, nil)
	require.NoError(t, scanImageJobs(context.Background(), svc, 1, jobs, results))
	return results.ImageScanData
}

func generateImageExceptions(t *testing.T, imageScanData []cautils.ImageScanData) []VulnerabilitiesIgnorePolicy {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.exceptions.json")
	ep := printerv2.NewExceptionsPrinter()
	require.NoError(t, ep.SetWriter(context.Background(), path))
	require.NoError(t, ep.ActionPrint(context.Background(), nil, imageScanData))
	require.NoError(t, ep.CloseWriter())

	policies, err := GetImageExceptionsFromFile(path)
	require.NoError(t, err)
	return policies
}

func waivedVulnerabilities(t *testing.T, policies []VulnerabilitiesIgnorePolicy, image string) []string {
	t.Helper()
	vulns, _, err := getUniqueVulnerabilitiesAndSeverities(policies, image, true)
	require.NoError(t, err)
	return vulns
}

func vulnerableImage(svc *mockImageScanService, scanned, reported string) {
	svc.dataByImage[scanned] = &cautils.ImageScanData{Image: reported, Matches: match.NewMatches(
		baselineImageMatch("CVE-2024-0001", "Critical", "openssl", "3.0.11"),
		baselineImageMatch("GHSA-jc7w-c686-c4v9", "High", "requests", "2.31.0"),
	)}
}

func TestGeneratedImageExceptionsRoundTrip(t *testing.T) {
	image := "registry.example.com:5000/team/api:v1.2"
	svc := newMockImageScanService(0)
	vulnerableImage(svc, image, image)

	policies := generateImageExceptions(t, scanImagesForExceptions(t, svc, "json,exceptions", nil, image))

	require.Len(t, policies, 1)
	waived := waivedVulnerabilities(t, policies, image)
	assert.Contains(t, waived, "CVE-2024-0001")
	assert.Contains(t, waived, "GHSA-jc7w-c686-c4v9")
	for _, other := range []string{
		"registry.example.com:5000/team/api:v1.3",
		"registry.example.com:5000/team/api-gateway:v1.2",
		"registry.example.com:5000/other/api:v1.2",
		"registry-example.com:5000/team/api:v1.2",
		"docker.io/library/api:v1.2",
	} {
		assert.Empty(t, waivedVulnerabilities(t, policies, other), other)
	}
}

func TestGeneratedImageExceptionsUseTheNormalizedDockerHubTarget(t *testing.T) {
	svc := newMockImageScanService(0)
	vulnerableImage(svc, "nginx", "nginx")

	policies := generateImageExceptions(t, scanImagesForExceptions(t, svc, "exceptions", nil, "nginx"))

	for _, spelling := range []string{"nginx", "nginx:latest", "docker.io/library/nginx:latest"} {
		assert.Contains(t, waivedVulnerabilities(t, policies, spelling), "CVE-2024-0001", spelling)
	}
}

func TestGeneratedImageExceptionsTargetTheRequestedImageAfterRegistryMapping(t *testing.T) {
	original := "internal.registry.svc/team/app:v2"
	mapped := "registry.example.com/team/app:v2"
	svc := newMockImageScanService(0)
	svc.errByImage[original] = &net.DNSError{Err: "no such host", Name: "internal.registry.svc"}
	vulnerableImage(svc, mapped, mapped)

	data := scanImagesForExceptions(t, svc, "exceptions", map[string]string{"internal.registry.svc": "registry.example.com"}, original)
	policies := generateImageExceptions(t, data)

	require.Len(t, data, 1)
	assert.Equal(t, mapped, data[0].Image)
	assert.Contains(t, waivedVulnerabilities(t, policies, original), "CVE-2024-0001")
	assert.Empty(t, waivedVulnerabilities(t, policies, mapped))
}

func TestGeneratedImageExceptionsPinADigestOnlyReference(t *testing.T) {
	image := "registry.example.com/team/api@" + scannedDigest
	svc := newMockImageScanService(0)
	vulnerableImage(svc, image, image)

	policies := generateImageExceptions(t, scanImagesForExceptions(t, svc, "exceptions", nil, image))

	assert.Contains(t, waivedVulnerabilities(t, policies, image), "CVE-2024-0001")
	assert.Empty(t, waivedVulnerabilities(t, policies, "registry.example.com/team/api@"+otherDigest))
	assert.Empty(t, waivedVulnerabilities(t, policies, "registry.example.com/team/api:v1@"+otherDigest))
}

func TestGeneratedImageExceptionsSkipTagAndDigestReferences(t *testing.T) {
	for _, image := range []string{
		"registry.example.com/team/api:v1@" + scannedDigest,
		"registry:registry.example.com/team/api:v1@" + scannedDigest,
	} {
		t.Run(image, func(t *testing.T) {
			svc := newMockImageScanService(0)
			vulnerableImage(svc, image, image)

			data := scanImagesForExceptions(t, svc, "exceptions", nil, image)

			require.Len(t, data, 1)
			assert.Nil(t, data[0].ExceptionTarget)
			assert.Empty(t, generateImageExceptions(t, data))
		})
	}
}

func TestImageExceptionTargetsAreOnlyResolvedForExceptionsOutput(t *testing.T) {
	image := "registry.example.com/team/api:v1"
	for _, format := range []string{"", "pretty-printer", "json", "sarif,json"} {
		t.Run(format, func(t *testing.T) {
			svc := newMockImageScanService(0)
			vulnerableImage(svc, image, image)

			data := scanImagesForExceptions(t, svc, format, nil, image)

			require.Len(t, data, 1)
			assert.Nil(t, data[0].ExceptionTarget)
		})
	}
}

func TestGeneratedImageExceptionsKeepARegistryImageNamedLikeAPlainFile(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("nginx", []byte("not an image"), 0o600))
	svc := newMockImageScanService(0)
	vulnerableImage(svc, "image:nginx", "image:nginx")

	data := scanImagesForExceptions(t, svc, "exceptions", nil, "image:nginx")
	policies := generateImageExceptions(t, data)

	require.Len(t, data, 1)
	require.NotNil(t, data[0].ExceptionTarget)
	require.Len(t, policies, 1)
	assert.Contains(t, waivedVulnerabilities(t, policies, "image:nginx"), "CVE-2024-0001")
	assert.Contains(t, waivedVulnerabilities(t, policies, "nginx:latest"), "CVE-2024-0001")
}

func TestImageExceptionTargetAgreesWithTheExceptionsLoader(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("nginx", []byte("not an image"), 0o600))
	writeDockerTarball(t, "app.tar")
	require.NoError(t, os.Mkdir("layout", 0o700))

	for _, input := range []string{
		"alpine:3.20",
		"image:nginx",
		"nginx",
		"image:./app.tar",
		"./app.tar",
		"docker-archive:./app.tar",
		"oci-dir:./layout",
		"docker:nginx:1.27",
		"registry:quay.io/team/api:v1",
		"registry.example.com/team/api@" + scannedDigest,
	} {
		t.Run(input, func(t *testing.T) {
			want, _, err := imageAttributesForExceptions(input, osStatExists)
			got := imageExceptionTarget(input)
			if err != nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, want, *got)
		})
	}
}
