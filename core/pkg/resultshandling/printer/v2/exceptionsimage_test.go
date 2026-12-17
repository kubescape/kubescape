package printer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func printImageExceptions(t *testing.T, imageScanData []cautils.ImageScanData) []imageExceptionPolicy {
	t.Helper()
	output := filepath.Join(t.TempDir(), "baseline.exceptions.json")
	ep := NewExceptionsPrinter()
	require.NoError(t, ep.SetWriter(context.Background(), output))
	require.NoError(t, ep.ActionPrint(context.Background(), nil, imageScanData))
	require.NoError(t, ep.CloseWriter())

	raw, err := os.ReadFile(output)
	require.NoError(t, err)
	var policies []imageExceptionPolicy
	require.NoError(t, json.Unmarshal(raw, &policies))
	return policies
}

func TestImageExceptionsListEveryReportedVulnerabilityPerImage(t *testing.T) {
	policies := printImageExceptions(t, []cautils.ImageScanData{{
		Image: "nginx:1.27",
		Matches: match.NewMatches(
			containerScanningMatch("CVE-2024-0002", "High", "zlib", "a"),
			containerScanningMatch("CVE-2024-0001", "Critical", "openssl", "a"),
			containerScanningMatch("CVE-2024-0001", "Critical", "openssl", "b"),
			containerScanningMatch("GHSA-jc7w-c686-c4v9", "Medium", "requests", "a"),
		),
		ExceptionTarget: &cautils.ImageExceptionAttributes{Registry: "docker.io", Organization: "library", ImageName: "nginx", ImageTag: "1.27"},
	}})

	assert.Equal(t, []imageExceptionPolicy{{
		Metadata: imageExceptionMetadata{Name: "docker.io/library/nginx:1.27"},
		Kind:     "VulnerabilitiesIgnorePolicy",
		Targets: []imageExceptionTarget{{
			DesignatorType: "Attributes",
			Attributes:     cautils.ImageExceptionAttributes{Registry: `^docker\.io$`, Organization: "^library$", ImageName: "^nginx$", ImageTag: `^1\.27$`},
		}},
		Vulnerabilities: []string{"CVE-2024-0001", "CVE-2024-0002", "GHSA-jc7w-c686-c4v9"},
		Severities:      []string{},
	}}, policies)
}

func TestImageExceptionsMergePlatformsOfOneImage(t *testing.T) {
	target := &cautils.ImageExceptionAttributes{Registry: "docker.io", Organization: "library", ImageName: "app", ImageTag: "1.0"}
	policies := printImageExceptions(t, []cautils.ImageScanData{
		{Image: "app:1.0", Platform: "linux/amd64", Matches: match.NewMatches(containerScanningMatch("CVE-2024-0001", "High", "glibc", "a")), ExceptionTarget: target},
		{Image: "app:1.0", Platform: "linux/arm64", Matches: match.NewMatches(containerScanningMatch("CVE-2024-0003", "High", "glibc", "a")), ExceptionTarget: target},
	})

	require.Len(t, policies, 1)
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0003"}, policies[0].Vulnerabilities)
}

func TestImageExceptionsSkipImagesWithoutTargetsOrFindings(t *testing.T) {
	policies := printImageExceptions(t, []cautils.ImageScanData{
		{Image: "docker-archive:app.tar", Matches: match.NewMatches(containerScanningMatch("CVE-2024-0001", "High", "glibc", "a"))},
		{Image: "distroless:latest", ExceptionTarget: &cautils.ImageExceptionAttributes{Registry: "docker.io", Organization: "library", ImageName: "distroless", ImageTag: "latest"}},
		{
			Image:           "app:2.0",
			Matches:         match.NewMatches(containerScanningMatch("CVE-2024-0004", "Critical", "curl", "a"), containerScanningMatch("CVE-2024-0005", "High", "tar", "a")),
			VexStatuses:     map[string]cautils.VexStatus{"CVE-2024-0004": {Status: "not_affected"}, "CVE-2024-0005": {Status: "under_investigation"}},
			ExceptionTarget: &cautils.ImageExceptionAttributes{Registry: "docker.io", Organization: "library", ImageName: "app", ImageTag: "2.0"},
		},
	})

	require.Len(t, policies, 1)
	assert.Equal(t, "docker.io/library/app:2.0", policies[0].Metadata.Name)
	assert.Equal(t, []string{"CVE-2024-0005"}, policies[0].Vulnerabilities)
}

func TestImageExceptionsWriteAnEmptyArrayWithoutFindings(t *testing.T) {
	policies := printImageExceptions(t, []cautils.ImageScanData{{Image: "distroless:latest"}})
	assert.NotNil(t, policies)
	assert.Empty(t, policies)
}

func TestImageExceptionPatternsMatchOnlyTheScannedImage(t *testing.T) {
	attrs := exactImageAttributes(cautils.ImageExceptionAttributes{Registry: "registry.example.com:5000", Organization: "team/app", ImageName: "api", ImageTag: "v1.2+build"})

	assert.Equal(t, `^registry\.example\.com:5000$`, attrs.Registry)
	assert.Equal(t, `^v1\.2\+build$`, attrs.ImageTag)
	assert.Equal(t, "^$", exactImageAttributes(cautils.ImageExceptionAttributes{}).Organization)
}

func TestImageReferenceNamesThePolicyTarget(t *testing.T) {
	assert.Equal(t, "quay.io/api:v1", imageReference(cautils.ImageExceptionAttributes{Registry: "quay.io", ImageName: "api", ImageTag: "v1"}))
	assert.Equal(t, "docker.io/library/nginx@sha256:abc", imageReference(cautils.ImageExceptionAttributes{Registry: "docker.io", Organization: "library", ImageName: "nginx", ImageTag: "sha256:abc"}))
}
