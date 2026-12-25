package printer_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/distro"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/anonymizer"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	printerv2 "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secondaryPrivateTestImage = "registry.internal.example.com:5000/billing/worker:v2.0.0"

// gitLabDockerImageNameWithoutTag reproduces GitLab's
// Locations::ContainerScanning#docker_image_name_without_tag
// (ee/lib/gitlab/ci/reports/security/locations/container_scanning.rb):
// split at the last ":", and keep the full string only when the suffix looks
// like a non-hex version; otherwise drop the suffix (returning "" when there
// is no ":").
func gitLabDockerImageNameWithoutTag(imageName string) string {
	idx := strings.LastIndex(imageName, ":")
	if idx == -1 {
		return ""
	}
	base := imageName[:idx]
	version := imageName[idx+1:]
	if gitLabVersionSemverLike(version) {
		return imageName
	}
	return base
}

func gitLabVersionSemverLike(version string) bool {
	if version == "" || version == "latest" {
		return false
	}
	isHexHash := len(version) >= 8 && len(version) <= 128
	if isHexHash {
		for i := 0; i < len(version); i++ {
			c := version[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				isHexHash = false
				break
			}
		}
		if isHexHash {
			return false
		}
	}
	// Gem::Version.correct? matches [0-9]+(.[0-9a-zA-Z]+)*(-[0-9a-zA-Z-]+)?
	if version[0] < '0' || version[0] > '9' {
		return false
	}
	for i := 0; i < len(version); i++ {
		c := version[i]
		isAlnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlnum && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func gitLabContainerFingerprintData(locationImage, pkgName string) string {
	return gitLabDockerImageNameWithoutTag(locationImage) + ":" + pkgName
}

type parsedGitLabContainerReport struct {
	Vulnerabilities []struct {
		ID       string `json:"id"`
		Location struct {
			Dependency struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"dependency"`
			Image           string `json:"image"`
			OperatingSystem string `json:"operating_system"`
		} `json:"location"`
	} `json:"vulnerabilities"`
}

func TestGitLabContainerScanningActionPrint_HideKeepsDistinctGitLabIdentitiesAndRedactsDistro(t *testing.T) {
	output := filepath.Join(t.TempDir(), "gl-container-hide.json")

	pod1 := podResourceWithImage("payments-api", "prod", privateTestImage)
	pod2 := podResourceWithImage("billing-worker", "prod", secondaryPrivateTestImage)
	session := printerv2.ConfigurationOutputFixtureForTest(t, 1)
	session.AllResources[pod1.GetID()] = pod1
	session.AllResources[pod2.GetID()] = pod2

	scan1 := buildTestImageScanDataWithSource(privateTestImage)
	scan1.Platform = "linux/amd64"
	scan1.Context.Distro = distro.New(distro.Alpine, "3.20.1", "")

	// Same CVE/package across two distinct images must remain distinct in GitLab.
	scan2 := buildTestImageScanDataWithSource(secondaryPrivateTestImage)
	scan2.Platform = "linux/amd64"
	scan2.Context.Distro = distro.New(distro.Ubuntu, "22.04", "")

	handler := &resultshandling.ResultsHandler{
		ScanData:      session,
		ImageScanData: []cautils.ImageScanData{scan1, scan2},
	}
	require.NoError(t, anonymizer.Apply(handler))

	pseudo1 := handler.ImageScanData[0].Image
	pseudo2 := handler.ImageScanData[1].Image
	require.True(t, strings.HasPrefix(pseudo1, "img-"))
	require.True(t, strings.HasPrefix(pseudo2, "img-"))
	require.NotEqual(t, pseudo1, pseudo2)

	scanInfo := &cautils.ScanInfo{Hide: true, ScanImages: true}
	cp := resultshandling.NewPrinter(context.Background(), printer.GitLabContainerScanningFormat, scanInfo, "")
	require.NoError(t, cp.SetWriter(context.Background(), output))
	t.Cleanup(func() { _ = resultshandling.ClosePrinter(cp) })
	require.NoError(t, cp.ActionPrint(context.Background(), handler.ScanData, handler.ImageScanData))

	raw, err := os.ReadFile(output)
	require.NoError(t, err)

	reportStr := string(raw)
	for _, secret := range []string{
		privateTestImage, secondaryPrivateTestImage,
		"registry.internal.example.com", "payments/api", "billing/worker", "v1.4.2", "v2.0.0",
		"alpine", "3.20.1", "ubuntu", "22.04",
	} {
		assert.NotContains(t, reportStr, secret)
	}

	var parsed parsedGitLabContainerReport
	require.NoError(t, json.Unmarshal(raw, &parsed))
	wantPerImage := scan1.Matches.Count()
	require.Equal(t, wantPerImage, scan2.Matches.Count())
	require.Len(t, parsed.Vulnerabilities, wantPerImage*2, "two distinct hidden images sharing the same packages and CVEs must not collapse")

	for i := 0; i < wantPerImage; i++ {
		v0 := parsed.Vulnerabilities[i]
		v1 := parsed.Vulnerabilities[wantPerImage+i]

		assert.Equal(t, pseudo1+":latest", v0.Location.Image)
		assert.Equal(t, pseudo2+":latest", v1.Location.Image)
		assert.Equal(t, "Unknown (linux/amd64)", v0.Location.OperatingSystem)
		assert.Equal(t, "Unknown (linux/amd64)", v1.Location.OperatingSystem)
		assert.NotEqual(t, v0.ID, v1.ID)

		pkg0 := v0.Location.Dependency.Package.Name
		pkg1 := v1.Location.Dependency.Package.Name
		require.Equal(t, pkg0, pkg1)

		assert.Equal(t, pseudo1, gitLabDockerImageNameWithoutTag(v0.Location.Image))
		assert.Equal(t, pseudo2, gitLabDockerImageNameWithoutTag(v1.Location.Image))
		assert.NotEqual(t,
			gitLabContainerFingerprintData(v0.Location.Image, pkg0),
			gitLabContainerFingerprintData(v1.Location.Image, pkg1),
			"GitLab fingerprint_data must remain distinct across hidden images",
		)
	}
}

func TestGitLabContainerScanningActionPrint_EncryptKeepsDistinctGitLabIdentitiesAndRedactsDistro(t *testing.T) {
	output := filepath.Join(t.TempDir(), "gl-container-encrypt.json")

	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	masterKey, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)

	pod1 := podResourceWithImage("payments-api", "prod", privateTestImage)
	pod2 := podResourceWithImage("billing-worker", "prod", secondaryPrivateTestImage)
	session := printerv2.ConfigurationOutputFixtureForTest(t, 1)
	session.AllResources[pod1.GetID()] = pod1
	session.AllResources[pod2.GetID()] = pod2

	scan1 := buildTestImageScanDataWithSource(privateTestImage)
	scan1.Platform = "linux/amd64"
	scan1.Context.Distro = distro.New(distro.Alpine, "3.20.1", "")

	scan2 := buildTestImageScanDataWithSource(secondaryPrivateTestImage)
	scan2.Platform = "linux/amd64"
	scan2.Context.Distro = distro.New(distro.Ubuntu, "22.04", "")

	handler := &resultshandling.ResultsHandler{
		ScanData:      session,
		ImageScanData: []cautils.ImageScanData{scan1, scan2},
	}
	require.NoError(t, anonymizer.ApplyEncrypted(handler, dek, masterKey))

	enc1 := handler.ImageScanData[0].Image
	enc2 := handler.ImageScanData[1].Image
	require.True(t, strings.HasPrefix(enc1, "ENC[AES256_GCM,"))
	require.True(t, strings.HasPrefix(enc2, "ENC[AES256_GCM,"))
	require.NotEqual(t, enc1, enc2)

	scanInfo := &cautils.ScanInfo{EncryptionEnabled: true, ScanImages: true}
	cp := resultshandling.NewPrinter(context.Background(), printer.GitLabContainerScanningFormat, scanInfo, "")
	require.NoError(t, cp.SetWriter(context.Background(), output))
	t.Cleanup(func() { _ = resultshandling.ClosePrinter(cp) })
	require.NoError(t, cp.ActionPrint(context.Background(), handler.ScanData, handler.ImageScanData))

	raw, err := os.ReadFile(output)
	require.NoError(t, err)

	reportStr := string(raw)
	for _, secret := range []string{
		privateTestImage, secondaryPrivateTestImage,
		"registry.internal.example.com", "payments/api", "billing/worker", "v1.4.2", "v2.0.0",
		"alpine", "3.20.1", "ubuntu", "22.04",
	} {
		assert.NotContains(t, reportStr, secret)
	}

	var parsed parsedGitLabContainerReport
	require.NoError(t, json.Unmarshal(raw, &parsed))
	wantPerImage := scan1.Matches.Count()
	require.Equal(t, wantPerImage, scan2.Matches.Count())
	require.Len(t, parsed.Vulnerabilities, wantPerImage*2, "two distinct encrypted images sharing the same packages and CVEs must not collapse")

	reportKey, err := reportcrypto.DEKFromMetadata(&handler.ScanData.Report.Metadata, masterKey)
	require.NoError(t, err)

	for i := 0; i < wantPerImage; i++ {
		v0 := parsed.Vulnerabilities[i]
		v1 := parsed.Vulnerabilities[wantPerImage+i]

		assert.Equal(t, enc1+":latest", v0.Location.Image)
		assert.Equal(t, enc2+":latest", v1.Location.Image)
		assert.Equal(t, "Unknown (linux/amd64)", v0.Location.OperatingSystem)
		assert.Equal(t, "Unknown (linux/amd64)", v1.Location.OperatingSystem)
		assert.NotEqual(t, v0.ID, v1.ID)

		pkg0 := v0.Location.Dependency.Package.Name
		pkg1 := v1.Location.Dependency.Package.Name
		require.Equal(t, pkg0, pkg1)

		assert.Equal(t, enc1, gitLabDockerImageNameWithoutTag(v0.Location.Image))
		assert.Equal(t, enc2, gitLabDockerImageNameWithoutTag(v1.Location.Image))
		assert.NotEqual(t,
			gitLabContainerFingerprintData(v0.Location.Image, pkg0),
			gitLabContainerFingerprintData(v1.Location.Image, pkg1),
			"GitLab fingerprint_data must remain distinct across encrypted images",
		)

		dec0, err := reportKey.DecryptString(strings.TrimSuffix(v0.Location.Image, ":latest"))
		require.NoError(t, err)
		assert.Equal(t, privateTestImage, dec0)

		dec1, err := reportKey.DecryptString(strings.TrimSuffix(v1.Location.Image, ":latest"))
		require.NoError(t, err)
		assert.Equal(t, secondaryPrivateTestImage, dec1)
	}
}

func TestGitLabContainerScanningActionPrint_OrdinaryImageNamedLikePseudonymPreservesTagAndDistro(t *testing.T) {
	output := filepath.Join(t.TempDir(), "gl-container-ordinary-img-prefix.json")
	ordinaryImage := "img-0123456789abcdef0123456789abcdef"

	scan := buildTestImageScanDataWithSource(ordinaryImage)
	scan.Platform = "linux/amd64"
	scan.Context.Distro = distro.New(distro.Alpine, "3.20.1", "")

	// Explicit unprotected scan: no --hide or --encrypt.
	scanInfo := &cautils.ScanInfo{ScanImages: true}
	cp := resultshandling.NewPrinter(context.Background(), printer.GitLabContainerScanningFormat, scanInfo, "")
	require.NoError(t, cp.SetWriter(context.Background(), output))
	t.Cleanup(func() { _ = resultshandling.ClosePrinter(cp) })
	require.NoError(t, cp.ActionPrint(context.Background(), nil, []cautils.ImageScanData{scan}))

	raw, err := os.ReadFile(output)
	require.NoError(t, err)

	var parsed parsedGitLabContainerReport
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Len(t, parsed.Vulnerabilities, scan.Matches.Count())

	for _, v := range parsed.Vulnerabilities {
		assert.Equal(t, ordinaryImage+":latest", v.Location.Image)
		assert.Equal(t, "alpine 3.20.1 (linux/amd64)", v.Location.OperatingSystem)
		assert.Equal(t, ordinaryImage, gitLabDockerImageNameWithoutTag(v.Location.Image))
	}
}
