package core

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func exceptionRegexScanFixture(policyCount, imageCount int) (*ksmetav1.ImageScanInfo, []VulnerabilitiesIgnorePolicy) {
	policies := make([]VulnerabilitiesIgnorePolicy, policyCount)
	for i := range policies {
		policies[i] = VulnerabilitiesIgnorePolicy{
			Targets: []Target{{DesignatorType: "Attributes", Attributes: Attributes{
				Registry:     `^quay\.io$`,
				Organization: "^kubescape$",
				ImageName:    fmt.Sprintf("^app-%d$", i),
				ImageTag:     `^v[0-9]+\.[0-9]+\.[0-9]+$`,
			}}},
			Vulnerabilities: []string{"CVE-2024-0001"},
		}
	}
	images := make([]string, imageCount)
	for i := range images {
		images[i] = fmt.Sprintf("quay.io/kubescape/app-%d:v1.2.3", i%policyCount)
	}
	return &ksmetav1.ImageScanInfo{Images: images, Exceptions: "exceptions.json"}, policies
}

// TestBuildImageScanJobsCompilesExceptionRegexesOncePerScan: the whole run must
// allocate less than compiling one pattern per image per policy would.
func TestBuildImageScanJobsCompilesExceptionRegexesOncePerScan(t *testing.T) {
	const policyCount, imageCount = 50, 100
	imgScanInfo, policies := exceptionRegexScanFixture(policyCount, imageCount)
	scanInfo := &cautils.ScanInfo{}

	// Guard against a vacuous measurement: every image must resolve its exception.
	jobs := buildImageScanJobs(imgScanInfo, scanInfo, policies)
	require.Len(t, jobs, imageCount)
	for _, job := range jobs {
		require.NoError(t, job.ExceptionErr)
		require.ElementsMatch(t, []string{"CVE-2024-0001", "cve-2024-0001"}, job.VulnerabilityExceptions)
	}

	compileAllocs := testing.AllocsPerRun(10, func() {
		regexp.MustCompile(policies[0].Targets[0].Attributes.Registry)
	})
	scanAllocs := testing.AllocsPerRun(5, func() {
		buildImageScanJobs(imgScanInfo, scanInfo, policies)
	})
	perCallFloor := float64(imageCount*policyCount) * compileAllocs
	assert.Lessf(t, scanAllocs, perCallFloor,
		"building %d jobs against %d policies allocated %.0f times; recompiling one pattern per image per policy costs %.0f",
		imageCount, policyCount, scanAllocs, perCallFloor)
}

func BenchmarkBuildImageScanJobsWithExceptions(b *testing.B) {
	imgScanInfo, policies := exceptionRegexScanFixture(50, 5000)
	scanInfo := &cautils.ScanInfo{}
	b.ReportAllocs()
	for b.Loop() {
		buildImageScanJobs(imgScanInfo, scanInfo, policies)
	}
}

// TestImageExceptionRegexCacheMatchesPerCallPath: one cache reused for every image
// gives the same matches and invalid-pattern logs as a new cache per call.
func TestImageExceptionRegexCacheMatchesPerCallPath(t *testing.T) {
	policy := func(name string, targets ...Attributes) VulnerabilitiesIgnorePolicy {
		p := VulnerabilitiesIgnorePolicy{
			Metadata:        Metadata{Name: name},
			Vulnerabilities: []string{strings.ToUpper("CVE-" + name)},
			Severities:      []string{name},
		}
		for _, attrs := range targets {
			p.Targets = append(p.Targets, Target{DesignatorType: "Attributes", Attributes: attrs})
		}
		return p
	}
	policies := []VulnerabilitiesIgnorePolicy{
		policy("anchored", Attributes{Registry: `^quay\.io$`, Organization: "^kubescape$", ImageName: "^kubescape-cli$", ImageTag: `^v3\.`}),
		policy("unanchored", Attributes{ImageName: "scape"}),
		policy("empty", Attributes{}),
		policy("alternation", Attributes{Registry: `^(docker|quay)\.io$`, ImageName: "^(nginx|redis)$"}),
		policy("invalid-registry", Attributes{Registry: "["}),
		// Fields after a mismatch are not evaluated, so these log only for quay.io.
		policy("invalid-organization", Attributes{Registry: `^quay\.io$`, Organization: "["}),
		policy("invalid-name", Attributes{Registry: `^quay\.io$`, ImageName: "("}),
		policy("invalid-tag", Attributes{Registry: `^quay\.io$`, ImageTag: "("}),
		policy("second-target", Attributes{Registry: "^nomatch$"}, Attributes{Registry: `^ghcr\.io$`}),
		policy("no-targets"),
	}
	_, invalidPatternErr := regexp.Compile(policies[4].Targets[0].Attributes.Registry)
	require.Error(t, invalidPatternErr)

	images := []struct {
		name     string
		attrs    Attributes
		want     []string
		invalids int
	}{
		{"quay image", Attributes{Registry: "quay.io", Organization: "kubescape", ImageName: "kubescape-cli", ImageTag: "v3.0.0"}, []string{"anchored", "unanchored", "empty"}, 4},
		{"docker hub image", Attributes{Registry: "docker.io", Organization: "library", ImageName: "nginx", ImageTag: "1.27"}, []string{"empty", "alternation"}, 1},
		{"empty tag", Attributes{Registry: "docker.io", Organization: "library", ImageName: "redis"}, []string{"empty", "alternation"}, 1},
		{"partial name match", Attributes{Registry: "ghcr.io", Organization: "acme", ImageName: "landscape-api", ImageTag: "latest"}, []string{"unanchored", "empty", "second-target"}, 1},
		{"zero attributes", Attributes{}, []string{"empty"}, 1},
	}

	shared := imageExceptionRegexCache{}
	paths := []struct {
		name  string
		cache func() imageExceptionRegexCache
	}{
		{"one cache reused for every image", func() imageExceptionRegexCache { return shared }},
		{"new cache per call", func() imageExceptionRegexCache { return imageExceptionRegexCache{} }},
	}

	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			logged := captureLoggerOutput(t)
			wantInvalids := 0
			for _, image := range images {
				wantInvalids += image.invalids
				var wantVulns, wantSeverities []string
				for _, name := range image.want {
					id := strings.ToUpper("CVE-" + name)
					wantVulns = append(wantVulns, id, strings.ToLower(id))
					wantSeverities = append(wantSeverities, strings.ToUpper(name))
				}
				vulns, severities := matchPolicies(path.cache(), policies, image.attrs)
				// The lists come out of a map, so their order is unspecified.
				assert.ElementsMatch(t, wantVulns, vulns, image.name)
				assert.ElementsMatch(t, wantSeverities, severities, image.name)
			}
			output := logged()
			assert.Contains(t, output, fmt.Sprintf("Failed to generate regular expression: %s", invalidPatternErr))
			assert.Equal(t, wantInvalids, strings.Count(output, "Failed to generate regular expression: "))
		})
	}
}
