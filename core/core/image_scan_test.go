package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/klauspost/compress/zstd"
	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry/telemetrytest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetImageExceptionsFromFile(t *testing.T) {
	tests := []struct {
		filePath         string
		expectedPolicies []VulnerabilitiesIgnorePolicy
		expectedErr      error
	}{
		{
			filePath: "./testdata/exceptions.json",
			expectedPolicies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "medium-severity-vulnerabilites-exceptions",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "docker.io",
								Organization: "",
								ImageName:    "",
								ImageTag:     "",
							},
						},
					},
					Vulnerabilities: []string{},
					Severities:      []string{"medium"},
				},
				{
					Metadata: Metadata{
						Name: "exclude-allowed-hostPath-control",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "",
								Organization: "",
								ImageName:    "",
								ImageTag:     "",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2023-42366", "CVE-2023-42365"},
					Severities:      []string{"critical", "low"},
				},
				{
					Metadata: Metadata{
						Name: "regex-example",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "quay.*",
								Organization: "kube*",
								ImageName:    "kubescape*",
								ImageTag:     "v2*",
							},
						},
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "docker.io",
								Organization: ".*",
								ImageName:    "kube*",
								ImageTag:     "v3*",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2023-6879", "CVE-2023-44487"},
					Severities:      []string{"critical", "low"},
				},
			},
			expectedErr: nil,
		},
		{
			filePath:         "./testdata/empty_exceptions.json",
			expectedPolicies: []VulnerabilitiesIgnorePolicy{},
			expectedErr:      nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.filePath, func(t *testing.T) {
			policies, err := GetImageExceptionsFromFile(tt.filePath)
			assert.Equal(t, tt.expectedPolicies, policies)
			assert.Equal(t, tt.expectedErr, err)
		})
	}
}

func TestGetImageExceptionsFromFileRejectsInvalidTargetRegex(t *testing.T) {
	tests := []struct {
		name string
		set  func(*Attributes)
	}{
		{name: "registry", set: func(a *Attributes) { a.Registry = "[" }},
		{name: "organization", set: func(a *Attributes) { a.Organization = "[" }},
		{name: "imageName", set: func(a *Attributes) { a.ImageName = "[" }},
		{name: "imageTag", set: func(a *Attributes) { a.ImageTag = "[" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attributes := Attributes{
				Registry:     ".*",
				Organization: ".*",
				ImageName:    ".*",
				ImageTag:     ".*",
			}
			tt.set(&attributes)

			policies := []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{Name: "invalid-pattern"},
					Kind:     "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{DesignatorType: "Attributes", Attributes: attributes},
					},
				},
			}
			data, err := json.Marshal(policies)
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), "exceptions.json")
			require.NoError(t, os.WriteFile(path, data, 0o600))

			got, err := GetImageExceptionsFromFile(path)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.ErrorContains(t, err, `policy "invalid-pattern" target 0 field `+tt.name)
			assert.ErrorContains(t, err, "invalid regular expression")
		})
	}
}

func TestGetImageExceptionsFromFileRejectsUnknownFields(t *testing.T) {
	tests := []struct {
		name          string
		jsonContent   string
		expectedError string
	}{
		{
			name: "misspelled image_name in attributes",
			jsonContent: `[
				{
					"metadata": {"name": "test-policy"},
					"kind": "VulnerabilitiesIgnorePolicy",
					"targets": [
						{
							"designatorType": "Attributes",
							"attributes": {
								"registry": "docker.io",
								"image_name": "nginx"
							}
						}
					],
					"vulnerabilities": ["CVE-2024-0001"],
					"severities": ["CRITICAL"]
				}
			]`,
			expectedError: `unknown field "image_name"`,
		},
		{
			name: "misspelled attribute instead of attributes",
			jsonContent: `[
				{
					"metadata": {"name": "test-policy"},
					"kind": "VulnerabilitiesIgnorePolicy",
					"targets": [
						{
							"designatorType": "Attributes",
							"attribute": {
								"registry": "docker.io"
							}
						}
					],
					"vulnerabilities": ["CVE-2024-0001"]
				}
			]`,
			expectedError: `unknown field "attribute"`,
		},
		{
			name: "misspelled vulnerability instead of vulnerabilities",
			jsonContent: `[
				{
					"metadata": {"name": "test-policy"},
					"kind": "VulnerabilitiesIgnorePolicy",
					"targets": [
						{
							"designatorType": "Attributes",
							"attributes": {
								"imageName": "nginx"
							}
						}
					],
					"vulnerability": ["CVE-2024-0001"]
				}
			]`,
			expectedError: `unknown field "vulnerability"`,
		},
		{
			name: "misspelled severity instead of severities",
			jsonContent: `[
				{
					"metadata": {"name": "test-policy"},
					"kind": "VulnerabilitiesIgnorePolicy",
					"targets": [
						{
							"designatorType": "Attributes",
							"attributes": {
								"imageName": "nginx"
							}
						}
					],
					"severity": ["CRITICAL"]
				}
			]`,
			expectedError: `unknown field "severity"`,
		},
		{
			name: "unexpected trailing data",
			jsonContent: `[
				{
					"metadata": {"name": "test-policy"},
					"kind": "VulnerabilitiesIgnorePolicy",
					"targets": [],
					"vulnerabilities": []
				}
			] trailing data`,
			expectedError: "unexpected data after JSON array",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "exceptions.json")
			require.NoError(t, os.WriteFile(path, []byte(tt.jsonContent), 0o600))

			policies, err := GetImageExceptionsFromFile(path)
			require.Error(t, err)
			assert.Nil(t, policies)
			assert.ErrorContains(t, err, tt.expectedError)
		})
	}
}

func TestGetAttributesFromImage(t *testing.T) {
	tests := []struct {
		imageName          string
		expectedAttributes Attributes
		expectedErr        error
	}{
		{
			imageName: "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedAttributes: Attributes{
				Registry:     "quay.io",
				Organization: "kubescape",
				ImageName:    "kubescape-cli",
				ImageTag:     "v3.0.0",
			},
			expectedErr: nil,
		},
		{
			imageName: "alpine",
			expectedAttributes: Attributes{
				Registry:     "docker.io",
				Organization: "library",
				ImageName:    "alpine",
				ImageTag:     "latest",
			},
			expectedErr: nil,
		},
		{
			// registry image with no organization path (previously panicked)
			imageName: "myregistry.io/myimage:v1",
			expectedAttributes: Attributes{
				Registry:     "myregistry.io",
				Organization: "",
				ImageName:    "myimage",
				ImageTag:     "v1",
			},
			expectedErr: nil,
		},
		{
			// registry with a port, no organization, default tag
			imageName: "localhost:5000/myimage",
			expectedAttributes: Attributes{
				Registry:     "localhost:5000",
				Organization: "",
				ImageName:    "myimage",
				ImageTag:     "latest",
			},
			expectedErr: nil,
		},
		{
			// multi-segment organization path
			imageName: "gcr.io/team/sub/myimage:v2",
			expectedAttributes: Attributes{
				Registry:     "gcr.io",
				Organization: "team/sub",
				ImageName:    "myimage",
				ImageTag:     "v2",
			},
			expectedErr: nil,
		},
		{
			// Regression: a digest-pinned reference's digest ("sha256:...")
			// contains a colon. Splitting the name:tag segment on ":" without
			// accounting for the digest used to leave "@sha256" stuck onto
			// ImageName and the raw hash treated as ImageTag, which silently
			// broke isTargetImage's exception-policy matching for these images.
			imageName: "myregistry.io/myimage@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			expectedAttributes: Attributes{
				Registry:     "myregistry.io",
				Organization: "",
				ImageName:    "myimage",
				ImageTag:     "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			},
			expectedErr: nil,
		},
		{
			// Both an explicit tag and a digest: the explicit tag must win
			// over the digest for ImageTag, and ImageName must still exclude
			// both suffixes.
			imageName: "myregistry.io/myimage:v1@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			expectedAttributes: Attributes{
				Registry:     "myregistry.io",
				Organization: "",
				ImageName:    "myimage",
				ImageTag:     "v1",
			},
			expectedErr: nil,
		},
		{
			// Docker Hub short form, digest only: exercises the "library"
			// organization default landing alongside a digest fallback tag.
			imageName: "alpine@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			expectedAttributes: Attributes{
				Registry:     "docker.io",
				Organization: "library",
				ImageName:    "alpine",
				ImageTag:     "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			},
			expectedErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.imageName, func(t *testing.T) {
			attributes, err := getAttributesFromImage(tt.imageName)
			assert.Equal(t, tt.expectedErr, err)
			assert.Equal(t, tt.expectedAttributes, attributes)
		})
	}
}

func TestRegexStringMatch(t *testing.T) {
	tests := []struct {
		pattern  string
		target   string
		expected bool
	}{
		{
			pattern:  ".*",
			target:   "quay.io",
			expected: true,
		},
		{
			pattern:  "kubescape",
			target:   "kubescape",
			expected: true,
		},
		{
			pattern:  "kubescape*",
			target:   "kubescape-cli",
			expected: true,
		},
		{
			pattern:  "",
			target:   "v3.0.0",
			expected: true,
		},
		{
			pattern:  "docker.io",
			target:   "quay.io",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.target+"/"+tt.pattern, func(t *testing.T) {
			assert.Equal(t, tt.expected, regexStringMatch(tt.pattern, tt.target))
		})
	}
}

func TestIsTargetImage(t *testing.T) {
	tests := []struct {
		targets    []Target
		attributes Attributes
		expected   bool
	}{
		{
			targets: []Target{
				{
					Attributes: Attributes{
						Registry:     "docker.io",
						Organization: ".*",
						ImageName:    ".*",
						ImageTag:     "",
					},
				},
			},
			attributes: Attributes{
				Registry:     "quay.io",
				Organization: "kubescape",
				ImageName:    "kubescape-cli",
				ImageTag:     "v3.0.0",
			},
			expected: false,
		},
		{
			targets: []Target{
				{
					Attributes: Attributes{
						Registry:     "quay.io",
						Organization: "kubescape",
						ImageName:    "kubescape*",
						ImageTag:     "",
					},
				},
			},
			attributes: Attributes{
				Registry:     "quay.io",
				Organization: "kubescape",
				ImageName:    "kubescape-cli",
				ImageTag:     "v3.0.0",
			},
			expected: true,
		},
		{
			targets: []Target{
				{
					Attributes: Attributes{
						Registry:     "docker.io",
						Organization: "library",
						ImageName:    "alpine",
						ImageTag:     "",
					},
				},
			},
			attributes: Attributes{
				Registry:     "docker.io",
				Organization: "library",
				ImageName:    "alpine",
				ImageTag:     "latest",
			},
			expected: true,
		},
		{
			targets: []Target{
				{
					Attributes: Attributes{
						Registry:     "quay.io",
						Organization: "kubescape",
						ImageName:    "kubescape*",
						ImageTag:     "",
					},
				},
				{
					Attributes: Attributes{
						Registry:     "docker.io",
						Organization: "library",
						ImageName:    "alpine",
						ImageTag:     "",
					},
				},
			},
			attributes: Attributes{
				Registry:     "docker.io",
				Organization: "library",
				ImageName:    "alpine",
				ImageTag:     "latest",
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.attributes.Registry+"/"+tt.attributes.ImageName, func(t *testing.T) {
			assert.Equal(t, tt.expected, isTargetImage(imageExceptionRegexCache{}, tt.targets, tt.attributes))
		})
	}
}

// TestIsTargetImage_DigestPinnedImage exercises isTargetImage against
// attributes computed by getAttributesFromImage from a real digest-pinned
// image reference, rather than hand-built Attributes - a hand-built
// Attributes{ImageName: "kubescape-cli"} would already encode the post-fix
// parsing result and pass regardless of whether getAttributesFromImage is
// actually fixed, defeating the point of a regression test.
func TestIsTargetImage_DigestPinnedImage(t *testing.T) {
	const digestPinnedImage = "quay.io/kubescape/kubescape-cli@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	attributes, err := getAttributesFromImage(digestPinnedImage)
	assert.NoError(t, err)

	tests := []struct {
		name     string
		target   Attributes
		expected bool
	}{
		{
			// regexStringMatch is unanchored, so an unanchored pattern
			// matched even against the pre-fix parser (whose ImageName was
			// "kubescape-cli@sha256") - this case is not a regression,
			// unanchored patterns worked both before and after the fix.
			name: "unanchored imageName target matches (not a regression)",
			target: Attributes{
				Registry:     "quay.io",
				Organization: "kubescape",
				ImageName:    "kubescape-cli",
			},
			expected: true,
		},
		{
			// This is the case the parsing fix actually changes: pre-fix,
			// ImageName was "kubescape-cli@sha256" and "^kubescape-cli$"
			// would not match it; post-fix, ImageName is the clean
			// "kubescape-cli" and the anchored pattern matches.
			name: "anchored imageName target matches (the actual fix)",
			target: Attributes{
				Registry:     "quay.io",
				Organization: "kubescape",
				ImageName:    "^kubescape-cli$",
			},
			expected: true,
		},
		{
			// Pins the documented ImageTag-fallback limitation: a policy
			// that targets a specific tag (not "") cannot match a purely
			// digest-pinned image, because ImageTag holds the digest rather
			// than a tag the policy author could have written. This is a
			// known, documented gap (see the ImageTag-fallback comment in
			// getAttributesFromImage), not something this test expects to
			// start passing.
			name: "tag-targeting policy does not match (documented gap)",
			target: Attributes{
				Registry:     "quay.io",
				Organization: "kubescape",
				ImageName:    "kubescape-cli",
				ImageTag:     "v3.*",
			},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			targets := []Target{{Attributes: tt.target}}
			assert.Equal(t, tt.expected, isTargetImage(imageExceptionRegexCache{}, targets, attributes))
		})
	}
}

func TestGetVulnerabilitiesAndSeverities(t *testing.T) {
	tests := []struct {
		policies                []VulnerabilitiesIgnorePolicy
		image                   string
		expectedVulnerabilities []string
		expectedSeverities      []string
	}{
		{
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "vulnerabilites-exceptions",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "",
								Organization: "kubescape*",
								ImageName:    "",
								ImageTag:     "",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2023-42365"},
					Severities:      []string{},
				},
				{
					Metadata: Metadata{
						Name: "exclude-allowed-hostPath-control",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "docker.io",
								Organization: "",
								ImageName:    "",
								ImageTag:     "",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2023-42366", "CVE-2023-42365"},
					Severities:      []string{"critical", "low"},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"CVE-2023-42365", "cve-2023-42365"},
			expectedSeverities:      []string{},
		},
		{
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "medium-severity-vulnerabilites-exceptions",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "",
								Organization: "",
								ImageName:    "",
								ImageTag:     "",
							},
						},
					},
					Vulnerabilities: []string{},
					Severities:      []string{"medium"},
				},
				{
					Metadata: Metadata{
						Name: "exclude-allowed-hostPath-control",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "quay.io",
								Organization: "",
								ImageName:    "",
								ImageTag:     "",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2023-42366", "CVE-2023-42365"},
					Severities:      []string{},
				},
			},
			image:                   "alpine",
			expectedVulnerabilities: []string{},
			expectedSeverities:      []string{"MEDIUM"},
		},
		{
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "regex-example",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry:     "quay.io",
								Organization: "kube*",
								ImageName:    "kubescape*",
								ImageTag:     ".*",
							},
						},
					},
					Vulnerabilities: []string{},
					Severities:      []string{"critical"},
				},
				{
					Metadata: Metadata{
						Name: "only-for-docker-registry",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "docker.io",
								ImageTag: "v3*",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2023-42366", "CVE-2022-28391"},
					Severities:      []string{"high"},
				},
				{
					Metadata: Metadata{
						Name: "exclude-allowed-hostPath-control",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								ImageTag: "v3*",
							},
						},
					},
					Vulnerabilities: []string{"CVE-2022-30065", "CVE-2022-28391"},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"CVE-2022-28391", "CVE-2022-30065", "cve-2022-28391", "cve-2022-30065"},
			expectedSeverities:      []string{"CRITICAL"},
		},
		{
			// A lowercase-suffix GHSA ID on its own must reach grype in
			// original, uppercase, and lowercase form, because grype's
			// IgnoreRule matching is case-sensitive and the advisory is
			// reported with a mixed casing (see issue #1870).
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "ghsa-lowercase-only",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "quay.io",
							},
						},
					},
					Vulnerabilities: []string{"GHSA-jc7w-c686-c4v9"},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"GHSA-JC7W-C686-C4V9", "GHSA-jc7w-c686-c4v9", "ghsa-jc7w-c686-c4v9"},
			expectedSeverities:      []string{},
		},
		{
			// When users list the same GHSA ID in both cases, each variant
			// is preserved so the filter still works regardless of how the
			// advisory is reported.
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "ghsa-mixed-and-upper",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "quay.io",
							},
						},
					},
					Vulnerabilities: []string{"GHSA-jc7w-c686-c4v9", "GHSA-JC7W-C686-C4V9"},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"GHSA-JC7W-C686-C4V9", "GHSA-jc7w-c686-c4v9", "ghsa-jc7w-c686-c4v9"},
			expectedSeverities:      []string{},
		},
		{
			// An all-uppercase GHSA ID must also produce the canonical
			// mixed-case form (uppercase prefix, lowercase suffix), which
			// neither ToUpper nor ToLower yields (issue #5796).
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "ghsa-uppercase-only",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "quay.io",
							},
						},
					},
					Vulnerabilities: []string{"GHSA-JC7W-C686-C4V9"},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"GHSA-JC7W-C686-C4V9", "GHSA-jc7w-c686-c4v9", "ghsa-jc7w-c686-c4v9"},
			expectedSeverities:      []string{},
		},
		{
			// An all-lowercase GHSA ID must also produce the canonical
			// mixed-case form (issue #5796).
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "ghsa-lowercase-whole-id",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "quay.io",
							},
						},
					},
					Vulnerabilities: []string{"ghsa-jc7w-c686-c4v9"},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"GHSA-JC7W-C686-C4V9", "GHSA-jc7w-c686-c4v9", "ghsa-jc7w-c686-c4v9"},
			expectedSeverities:      []string{},
		},
		{
			// Empty or whitespace-only entries are skipped so they cannot
			// produce an empty IgnoreRule that grype would treat as a
			// match-everything wildcard, and surrounding whitespace from a
			// hand-edited exceptions file is tolerated.
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "edge-empty-whitespace",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "quay.io",
							},
						},
					},
					Vulnerabilities: []string{"", "   ", "  CVE-2024-1234  "},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"CVE-2024-1234", "cve-2024-1234"},
			expectedSeverities:      []string{},
		},
		{
			// An all-lowercase CVE ID must produce exactly two forms (original
			// + uppercase), not three — the lowercase variant equals the
			// original so it must not be re-added as a duplicate key.
			policies: []VulnerabilitiesIgnorePolicy{
				{
					Metadata: Metadata{
						Name: "lowercase-cve",
					},
					Kind: "VulnerabilitiesIgnorePolicy",
					Targets: []Target{
						{
							DesignatorType: "Attributes",
							Attributes: Attributes{
								Registry: "quay.io",
							},
						},
					},
					Vulnerabilities: []string{"cve-2023-1234"},
					Severities:      []string{},
				},
			},
			image:                   "quay.io/kubescape/kubescape-cli:v3.0.0",
			expectedVulnerabilities: []string{"CVE-2023-1234", "cve-2023-1234"},
			expectedSeverities:      []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.image, func(t *testing.T) {
			vulnerabilities, severities, err := getUniqueVulnerabilitiesAndSeverities(tt.policies, tt.image, true)
			assert.NoError(t, err)
			sort.Strings(tt.expectedVulnerabilities)
			sort.Strings(vulnerabilities)
			assert.Equal(t, tt.expectedVulnerabilities, vulnerabilities)
			assert.Equal(t, tt.expectedSeverities, severities)
		})
	}
}

// TestGHSAExceptionCasingWaivedByGrype feeds the IDs emitted for a GHSA
// exception into grype's own case-sensitive IgnoreRule matching, proving the
// canonical advisory ID is waived whichever single casing the user wrote
// (kubescape issue #5796), while an unrelated finding is left alone.
func TestGHSAExceptionCasingWaivedByGrype(t *testing.T) {
	const canonical = "GHSA-jc7w-c686-c4v9"
	for _, input := range []string{"GHSA-JC7W-C686-C4V9", "ghsa-jc7w-c686-c4v9", canonical} {
		t.Run(input, func(t *testing.T) {
			policies := []VulnerabilitiesIgnorePolicy{{
				Kind:            "VulnerabilitiesIgnorePolicy",
				Targets:         []Target{{DesignatorType: "Attributes", Attributes: Attributes{Registry: "quay.io"}}},
				Vulnerabilities: []string{input},
			}}
			ids, _, err := getUniqueVulnerabilitiesAndSeverities(policies, "quay.io/kubescape/kubescape-cli:v3.0.0", true)
			require.NoError(t, err)

			rules := make([]match.IgnoreRule, 0, len(ids))
			for _, id := range ids {
				rules = append(rules, match.IgnoreRule{Vulnerability: id})
			}

			matches := match.NewMatches(
				match.Match{
					Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: canonical}},
					Package:       pkg.Package{ID: pkg.ID("advised"), Name: "advised"},
				},
				match.Match{
					Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2023-42365"}},
					Package:       pkg.Package{ID: pkg.ID("other"), Name: "other"},
				},
			)

			remaining, ignored := match.ApplyIgnoreRules(matches, rules)
			require.Len(t, ignored, 1)
			assert.Equal(t, canonical, ignored[0].Vulnerability.ID)
			remainingIDs := make([]string, 0, remaining.Count())
			for _, m := range remaining.Sorted() {
				remainingIDs = append(remainingIDs, m.Vulnerability.ID)
			}
			assert.Equal(t, []string{"CVE-2023-42365"}, remainingIDs)
		})
	}
}

func TestApplyRegistryMapping(t *testing.T) {
	tests := []struct {
		name            string
		image           string
		registryMapping map[string]string
		expected        string
		expectMatched   bool
		expectErr       bool
	}{
		{
			name:            "OpenShift internal to external",
			image:           "image-registry.openshift-image-registry.svc:5000/namespace/image:tag",
			registryMapping: map[string]string{"image-registry.openshift-image-registry.svc:5000": "registry.company.com"},
			expected:        "registry.company.com/namespace/image:tag",
			expectMatched:   true,
		},
		{
			name:            "Docker Hub short to alternative",
			image:           "nginx",
			registryMapping: map[string]string{"docker.io": "my.registry.local:8080"},
			expected:        "my.registry.local:8080/library/nginx",
			expectMatched:   true,
		},
		{
			name:            "Quay to alternative",
			image:           "quay.io/kubescape/kubescape:latest",
			registryMapping: map[string]string{"quay.io": "internal.quay.mirror"},
			expected:        "internal.quay.mirror/kubescape/kubescape:latest",
			expectMatched:   true,
		},
		{
			name:            "No mapping matched — fully qualified",
			image:           "quay.io/kubescape/kubescape:latest",
			registryMapping: map[string]string{"docker.io": "internal.quay.mirror"},
			expected:        "quay.io/kubescape/kubescape:latest",
			expectMatched:   false,
		},
		{
			name:            "No mapping matched — short name returns original",
			image:           "nginx",
			registryMapping: map[string]string{"quay.io": "mirror.local"},
			expected:        "nginx",
			expectMatched:   false,
		},
		{
			name:            "Empty mapping returns original",
			image:           "nginx",
			registryMapping: map[string]string{},
			expected:        "nginx",
			expectMatched:   false,
		},
		{
			name:            "Invalid fallback registry with scheme",
			image:           "image-registry.openshift-image-registry.svc:5000/namespace/image:tag",
			registryMapping: map[string]string{"image-registry.openshift-image-registry.svc:5000": "https://registry.company.com"},
			expectErr:       true,
		},
		{
			name:            "Invalid fallback registry with trailing slash",
			image:           "image-registry.openshift-image-registry.svc:5000/namespace/image:tag",
			registryMapping: map[string]string{"image-registry.openshift-image-registry.svc:5000": "registry.company.com/"},
			expectErr:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, matched, err := applyRegistryMapping(tt.image, tt.registryMapping)
			if tt.expectErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expected, result)
				assert.Equal(t, tt.expectMatched, matched)
			}
		})
	}
}

// TestApplyRegistryMappingSourceSelectors verifies reference normalization and
// source preservation for explicit providers, including unchanged local inputs.
func TestApplyRegistryMappingSourceSelectors(t *testing.T) {
	for _, selector := range []string{"docker", "podman", "containerd", "oci-registry", "oci-model", "registry", "daemon", "pull", "image"} {
		t.Run(selector, func(t *testing.T) {
			input := selector + ":nginx:alpine"
			mapped, matched, err := applyRegistryMapping(input, map[string]string{"docker.io": "mirror.example.com"})
			require.NoError(t, err)
			assert.True(t, matched)
			assert.Equal(t, selector+":mirror.example.com/library/nginx:alpine", mapped)

			unchanged, matched, err := applyRegistryMapping(input, map[string]string{"quay.io": "mirror.example.com"})
			require.NoError(t, err)
			assert.False(t, matched)
			assert.Equal(t, input, unchanged)
		})
	}
	for _, input := range []string{"oci-archive:nginx.tar", "docker-archive:nginx.tar", "dir:nginx", "sbom:nginx.json"} {
		t.Run(input, func(t *testing.T) {
			unchanged, matched, err := applyRegistryMapping(input, map[string]string{"docker.io": "mirror.example.com"})
			require.NoError(t, err)
			assert.False(t, matched)
			assert.Equal(t, input, unchanged)
		})
	}
}

// TestApplyRegistryMappingSelectorReferenceDetails keeps tags, digests and
// registry ports intact while stripping only the outer source selector.
func TestApplyRegistryMappingSelectorReferenceDetails(t *testing.T) {
	digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tt := range []struct {
		input, source, want string
	}{
		{"registry:internal.example:5000/team/app:v2@" + digest, "internal.example:5000", "registry:mirror.example.com/team/app:v2@" + digest},
		{"image:dir:latest", "docker.io", "image:mirror.example.com/library/dir:latest"},
	} {
		t.Run(tt.input, func(t *testing.T) {
			mapped, matched, err := applyRegistryMapping(tt.input, map[string]string{tt.source: "mirror.example.com"})
			require.NoError(t, err)
			assert.True(t, matched)
			assert.Equal(t, tt.want, mapped)
		})
	}
}

func TestApplyRegistryMapping_DockerAliasesAndMixedCaseKeys(t *testing.T) {
	tests := []struct {
		name            string
		image           string
		registryMapping map[string]string
		want            string
		wantMatched     bool
	}{
		{
			name:            "index.docker.io mapping key matches short Docker Hub image",
			image:           "nginx:1.25",
			registryMapping: map[string]string{"index.docker.io": "mirror.example.com"},
			want:            "mirror.example.com/library/nginx:1.25",
			wantMatched:     true,
		},
		{
			name:            "registry-1.docker.io mapping key matches Docker Hub image",
			image:           "docker.io/team/app:v2",
			registryMapping: map[string]string{"registry-1.docker.io": "mirror.example.com"},
			want:            "mirror.example.com/team/app:v2",
			wantMatched:     true,
		},
		{
			name:            "mixed-case mapping key matches canonical lowercase host",
			image:           "quay.io/kubescape/kubescape:latest",
			registryMapping: map[string]string{"Quay.IO": "internal.quay.local"},
			want:            "internal.quay.local/kubescape/kubescape:latest",
			wantMatched:     true,
		},
		{
			name:  "exact canonical docker.io key takes precedence over Docker Hub alias",
			image: "nginx:1.25",
			registryMapping: map[string]string{
				"docker.io":       "preferred.mirror.example.com",
				"index.docker.io": "alias.mirror.example.com",
			},
			want:        "preferred.mirror.example.com/library/nginx:1.25",
			wantMatched: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matched, err := applyRegistryMapping(tt.image, tt.registryMapping)
			require.NoError(t, err)
			assert.Equal(t, tt.wantMatched, matched)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsResolutionError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "nil error",
			err:      nil,
			expected: false,
		},
		{
			name:     "DNS error (typed)",
			err:      fmt.Errorf("get descriptor: %w", &net.DNSError{Err: "no such host", Name: "registry.svc", IsNotFound: true}),
			expected: true,
		},
		{
			name:     "connection refused (typed)",
			err:      fmt.Errorf("dial tcp 10.0.0.1:5000: %w", syscall.ECONNREFUSED),
			expected: true,
		},
		{
			name:     "host unreachable (typed)",
			err:      fmt.Errorf("dial tcp: %w", syscall.EHOSTUNREACH),
			expected: true,
		},
		{
			name:     "timeout (net.Error interface)",
			err:      fmt.Errorf("connect: %w", &net.DNSError{Err: "i/o timeout", IsTimeout: true}),
			expected: true,
		},
		{
			name:     "string fallback — no such host",
			err:      errors.New("Get https://registry.svc:5000/v2/: dial tcp: lookup registry.svc: no such host"),
			expected: true,
		},
		{
			name:     "string fallback — connection refused",
			err:      errors.New("Get https://registry.svc:5000/v2/: dial tcp 10.0.0.1:5000: connect: connection refused"),
			expected: true,
		},
		{
			name:     "string fallback — i/o timeout",
			err:      errors.New("Get https://registry.svc:5000/v2/: dial tcp 10.0.0.1:5000: i/o timeout"),
			expected: true,
		},
		{
			name:     "auth failure — should NOT match",
			err:      errors.New("UNAUTHORIZED: authentication required"),
			expected: false,
		},
		{
			name:     "manifest not found — should NOT match",
			err:      errors.New("name unknown: manifest unknown"),
			expected: false,
		},
		{
			name:     "bad certificate — should NOT match",
			err:      errors.New("x509: certificate signed by unknown authority"),
			expected: false,
		},
		{
			name:     "rate limited — should NOT match",
			err:      errors.New("TOOMANYREQUESTS: retry later"),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, isResolutionError(tt.err))
		})
	}
}

func TestGetImageExceptionsFromFile_OversizedFileRejected(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "oversized_exceptions.json")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxImageExceptionsBytes+1))
	require.NoError(t, f.Close())

	_, err = GetImageExceptionsFromFile(filePath)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrImageExceptionsTooLarge)
}

func TestGetImageExceptionsFromFile_NonRegularFileRejected(t *testing.T) {
	// /dev/null is a character device, not a regular file
	if _, err := os.Stat("/dev/null"); err == nil {
		_, err := GetImageExceptionsFromFile("/dev/null")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrImageExceptionsNotRegular)
	}
}

func TestGetImageExceptionsFromFile_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	_, err := GetImageExceptionsFromFile(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrImageExceptionsNotRegular)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestOpenLocalRegularFile_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	f, err := openLocalRegularFile(dir)
	if f != nil {
		_ = f.Close()
	}
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrImageInputNotRegular)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestOpenLocalRegularFile_NonRegularFileRejected(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		f, err := openLocalRegularFile("/dev/null")
		if f != nil {
			_ = f.Close()
		}
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrImageInputNotRegular)
	}
}

func TestOpenLocalRegularFile_EmptyPath(t *testing.T) {
	_, err := openLocalRegularFile("   ")
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestReadBoundedBlob_OversizedRejected(t *testing.T) {
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "100")
	dir := t.TempDir()
	blobPath := filepath.Join(dir, "oversized_blob")
	require.NoError(t, os.WriteFile(blobPath, bytes.Repeat([]byte("a"), 150), 0o600))

	_, err := readBoundedBlob(blobPath)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrImageBlobTooLarge)
}

func TestIsRawSBOMInput_DirectoryReturnsFalse(t *testing.T) {
	dir := t.TempDir()
	assert.False(t, isRawSBOMInput(dir))
}

func TestOverlayTarEntryBody_OversizedRejected(t *testing.T) {
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "100")
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "oversized.tar")

	f, err := os.Create(tarPath)
	require.NoError(t, err)
	tw := tar.NewWriter(f)

	payload := bytes.Repeat([]byte("x"), 150)
	hdr := &tar.Header{
		Name: "blobs/layer.tar",
		Mode: 0o600,
		Size: int64(len(payload)),
	}
	require.NoError(t, tw.WriteHeader(hdr))
	_, err = tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())

	_, err = overlayTarEntryBody(tarPath, "blobs/layer.tar")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrImageBlobTooLarge)
}

func TestValidateLocalImageInput_ValidArchiveLargerThanLimitAccepted(t *testing.T) {
	// Preserve streaming local-image support: whole archives larger than GetMaxFileSize()
	// must be accepted so the scanner can stream them.
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "100")
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "large.tar")
	require.NoError(t, os.WriteFile(tarPath, bytes.Repeat([]byte("x"), 200), 0o600))

	assert.NoError(t, validateLocalImageInput("docker-archive:"+tarPath))
	assert.NoError(t, validateLocalImageInput("oci-archive:"+tarPath))
	assert.NoError(t, validateLocalImageInput(tarPath))

	info := &ksmetav1.ImageScanInfo{
		Images: []string{"docker-archive:" + tarPath},
	}
	jobs := buildImageScanJobs(info, &cautils.ScanInfo{}, nil)
	require.Len(t, jobs, 1)
	assert.NoError(t, jobs[0].InputErr)
}

func TestScanWithRegistryMapping_ArchiveLargerThanLimitStreamsToScanner(t *testing.T) {
	// Preserves streaming local-image support: archives exceeding GetMaxFileSize()
	// must not be rejected prior to scanner dispatch.
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "100")
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "large.tar")
	require.NoError(t, os.WriteFile(tarPath, bytes.Repeat([]byte("x"), 200), 0o600))

	mockSvc := newMockImageScanService(0)
	_, err := scanWithRegistryMapping(
		context.Background(),
		mockSvc,
		"docker-archive:"+tarPath,
		nil,
		nil,
		nil,
		nil,
		"",
	)
	require.NoError(t, err)
	assert.Equal(t, 1, mockSvc.scanCalls, "scanner should be dispatched for valid archive larger than limit")
}

func TestIsOCILayoutDir_LayerBlobLargerThanLimitAccepted(t *testing.T) {
	// OCI layout directory with layer blobs larger than GetMaxFileSize() must be accepted
	// and streamed rather than rejected based on blob size.
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "500")
	dir := t.TempDir()

	// Create an incompressible layer blob payload whose compressed size exceeds the 500 byte limit
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	payload := make([]byte, 50000)
	for i := range payload {
		payload[i] = byte((i*37 + 13) % 256)
	}
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "large.bin", Mode: 0o600, Size: int64(len(payload))}))
	_, err := tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	largeLayerCompressed := gzipBytes(t, buf.Bytes())
	require.Greater(t, len(largeLayerCompressed), 500, "compressed layer blob must exceed limit")

	goodIndex, _, _, _, _, goodBlobs := ociLayoutContentWithLayers(largeLayerCompressed)
	goodDir := filepath.Join(dir, "goodlayerdir")
	require.NoError(t, os.MkdirAll(goodDir, 0o755))
	for digest, body := range goodBlobs {
		writeBlob(t, goodDir, digest, body)
	}
	require.NoError(t, os.WriteFile(filepath.Join(goodDir, "index.json"), goodIndex, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(goodDir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600))

	assert.True(t, isOCILayoutDir(goodDir), "OCI layout with layer larger than limit must be accepted")
}

func TestIsOCILayoutTarball_LayerEntryLargerThanLimitAccepted(t *testing.T) {
	// OCI layout tarball with layer entries larger than GetMaxFileSize() must be accepted
	// and streamed rather than rejected based on blob size.
	t.Setenv("KUBESCAPE_MAX_FILE_SIZE", "500")
	dir := t.TempDir()

	// Create an incompressible layer blob payload whose compressed size exceeds the 500 byte limit
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	payload := make([]byte, 50000)
	for i := range payload {
		payload[i] = byte((i*37 + 13) % 256)
	}
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "large.bin", Mode: 0o600, Size: int64(len(payload))}))
	_, err := tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	largeLayerCompressed := gzipBytes(t, buf.Bytes())
	require.Greater(t, len(largeLayerCompressed), 500, "compressed layer blob must exceed limit")

	goodIndex, _, _, _, _, goodBlobs := ociLayoutContentWithLayers(largeLayerCompressed)
	goodArchive := filepath.Join(dir, "goodlayer.tar")
	goodMembers := []tarMember{
		{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{name: "index.json", body: goodIndex},
	}
	for digest, body := range goodBlobs {
		goodMembers = append(goodMembers, tarMember{name: blobEntry(digest), body: body})
	}
	writeTarOrdered(t, goodArchive, goodMembers)

	assert.True(t, isOCILayoutTarball(goodArchive), "OCI layout tarball with layer entry larger than limit must be accepted")
}

func TestValidateLocalImageInput_RegistryImageIsAllowed(t *testing.T) {
	assert.NoError(t, validateLocalImageInput("alpine:latest"))
	assert.NoError(t, validateLocalImageInput("quay.io/kubescape/kubescape:v3.0.0"))
	assert.NoError(t, validateLocalImageInput("image:nginx:latest"))
}

func TestValidateLocalImageInput_DirectoryHandling(t *testing.T) {
	dir := t.TempDir()
	// Plain directory without scheme should be recognized as valid dir
	assert.NoError(t, validateLocalImageInput(dir))
	// Scheme dir: on actual dir
	assert.NoError(t, validateLocalImageInput("dir:"+dir))

	// Scheme dir: on a file should fail
	filePath := filepath.Join(dir, "file.txt")
	require.NoError(t, os.WriteFile(filePath, []byte("content"), 0o600))
	err := validateLocalImageInput("dir:" + filePath)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrImageInputNotRegular)
}

func TestResolveLocalImageTarget_RegistryReferencesWithTarSuffixNotClassifiedAsLocal(t *testing.T) {
	// Registry references with tags or repo names ending in .tar, .tgz, .tar.gz, .sif
	// must NOT be classified as local files when they do not exist on disk.
	tests := []struct {
		image string
	}{
		{"registry.example/team/app:release.tar"},
		{"registry.example:5000/team/app:release.tar"},
		{"myregistry.io/org/repo:archive.tgz"},
		{"myregistry.io/org/repo:model.sif"},
		{"registry:registry.example/team/app:release.tar"},
		{"docker:registry.example/team/app:release.tar"},
		{"image:registry.example/team/app:release.tar"},
		{"nginx:release.tar"},
	}

	for _, tt := range tests {
		t.Run(tt.image, func(t *testing.T) {
			path, isLocal := resolveLocalImageTarget(tt.image)
			assert.False(t, isLocal, "expected %q to not be classified as a local target, got path %q", tt.image, path)
			assert.Empty(t, path)

			// validateLocalImageInput must return nil for registry references
			err := validateLocalImageInput(tt.image)
			assert.NoError(t, err, "expected validateLocalImageInput to succeed for registry reference %q", tt.image)
		})
	}
}

func TestResolveLocalImageTarget_MissingLocalArchivesFailFast(t *testing.T) {
	// Explicit local selectors and unambiguous filesystem paths MUST be classified as local
	// targets, and fail with ErrNotExist if the file is missing.
	tests := []struct {
		image string
	}{
		{"docker-archive:/nonexistent/path/archive.tar"},
		{"docker-archive:release.tar"},
		{"oci-archive:/nonexistent/path/archive.tar"},
		{"/nonexistent/absolute/path/archive.tar"},
		{"./nonexistent/relative/path/archive.tar"},
		{"../nonexistent/relative/path/archive.tar"},
	}

	for _, tt := range tests {
		t.Run(tt.image, func(t *testing.T) {
			path, isLocal := resolveLocalImageTarget(tt.image)
			assert.True(t, isLocal, "expected %q to be classified as a local target", tt.image)
			assert.NotEmpty(t, path)

			// validateLocalImageInput must fail with not exist
			err := validateLocalImageInput(tt.image)
			require.Error(t, err, "expected validateLocalImageInput to fail for missing local archive %q", tt.image)
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestScanImage_NilParametersReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	exceeds, err := ks.ScanImage(nil, &cautils.ScanInfo{})
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized image scan parameters")
	assert.False(t, exceeds)

	exceeds, err = ks.ScanImage(&ksmetav1.ImageScanInfo{}, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized scan parameters")
	assert.False(t, exceeds)

	exceeds, err = ks.ScanImage(nil, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized image scan parameters")
	assert.False(t, exceeds)
}

func TestScanImageContext_NilParametersReturnsError(t *testing.T) {
	ks := NewKubescape(context.Background())
	exceeds, err := ks.ScanImageContext(context.Background(), nil, &cautils.ScanInfo{})
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized image scan parameters")
	assert.False(t, exceeds)

	exceeds, err = ks.ScanImageContext(context.Background(), &ksmetav1.ImageScanInfo{}, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized scan parameters")
	assert.False(t, exceeds)

	var nilKS *Kubescape
	exceeds, err = nilKS.ScanImageContext(context.Background(), nil, nil)
	assert.Error(t, err)
	assert.EqualError(t, err, "uninitialized image scan parameters")
	assert.False(t, exceeds)
}

func TestGetImageExceptionsFromFileExpirationDate(t *testing.T) {
	tests := []struct {
		name       string
		expiration string
		wantErr    string
	}{
		{name: "no expiration"},
		{name: "rfc3339 timestamp", expiration: "2026-12-31T18:00:00+05:30"},
		{name: "date only", expiration: "2026-12-31"},
		{name: "unsupported layout", expiration: "31/12/2026", wantErr: `image exception policy "temporary": expirationDate "31/12/2026" is neither an RFC 3339 timestamp`},
		{name: "impossible date", expiration: "2026-02-30", wantErr: `expirationDate "2026-02-30"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal([]VulnerabilitiesIgnorePolicy{{
				Metadata:        Metadata{Name: "temporary"},
				Kind:            "VulnerabilitiesIgnorePolicy",
				Targets:         []Target{{DesignatorType: "Attributes", Attributes: Attributes{ImageName: "nginx"}}},
				Vulnerabilities: []string{"CVE-2024-0001"},
				ExpirationDate:  tt.expiration,
			}})
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "exceptions.json")
			require.NoError(t, os.WriteFile(path, data, 0o600))

			got, err := GetImageExceptionsFromFile(path)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, tt.expiration, got[0].ExpirationDate)
		})
	}
}

func TestSplitExpiredImageExceptions(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	policies := []VulnerabilitiesIgnorePolicy{
		{Metadata: Metadata{Name: "permanent"}, Vulnerabilities: []string{"CVE-2024-0001"}},
		{Metadata: Metadata{Name: "expired-timestamp"}, Vulnerabilities: []string{"CVE-2024-0002"}, ExpirationDate: "2026-06-15T11:59:59Z"},
		{Metadata: Metadata{Name: "expires-now"}, Vulnerabilities: []string{"CVE-2024-0003"}, ExpirationDate: "2026-06-15T12:00:00Z"},
		{Metadata: Metadata{Name: "last-day"}, Vulnerabilities: []string{"CVE-2024-0004"}, ExpirationDate: "2026-06-15"},
		{Metadata: Metadata{Name: "expired-day"}, Vulnerabilities: []string{"CVE-2024-0005"}, ExpirationDate: "2026-06-14"},
		{Vulnerabilities: []string{"CVE-2024-0006"}, ExpirationDate: "2026-01-01"},
		{Metadata: Metadata{Name: "future-offset"}, Vulnerabilities: []string{"CVE-2024-0007"}, ExpirationDate: "2026-06-15T17:01:00+05:00"},
	}

	active, expired := splitExpiredImageExceptions(policies, now)

	names := make([]string, 0, len(active))
	for _, p := range active {
		names = append(names, p.Metadata.Name)
	}
	assert.Equal(t, []string{"permanent", "last-day", "future-offset"}, names)
	assert.Equal(t, []string{"expired-timestamp", "expires-now", "expired-day", "#5"}, expired)
}

func TestExpiredImageExceptionNoLongerWaivesVulnerability(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	target := []Target{{DesignatorType: "Attributes", Attributes: Attributes{Registry: "docker.io", ImageName: "nginx"}}}
	policies := []VulnerabilitiesIgnorePolicy{
		{Metadata: Metadata{Name: "expired"}, Targets: target, Vulnerabilities: []string{"CVE-2024-0001"}, Severities: []string{"low"}, ExpirationDate: "2026-06-01"},
		{Metadata: Metadata{Name: "active"}, Targets: target, Vulnerabilities: []string{"CVE-2024-0002"}, ExpirationDate: "2026-07-01"},
	}

	active, _ := splitExpiredImageExceptions(policies, now)
	vulns, severities, err := getUniqueVulnerabilitiesAndSeverities(active, "nginx:1.27", true)

	require.NoError(t, err)
	assert.Contains(t, vulns, "CVE-2024-0002")
	assert.NotContains(t, vulns, "CVE-2024-0001")
	assert.Empty(t, severities)
}

func TestFindUnanchoredImageExceptionPatterns(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	policies := []VulnerabilitiesIgnorePolicy{
		{
			Kind:           "VulnerabilitiesIgnorePolicy",
			ExpirationDate: "2026-06-01",
			Targets: []Target{
				{DesignatorType: "Attributes", Attributes: Attributes{ImageName: "expired-ignored"}},
			},
		},
		{
			Metadata: Metadata{Name: "unanchored"},
			Kind:     "VulnerabilitiesIgnorePolicy",
			Targets: []Target{
				{
					DesignatorType: "Attributes",
					Attributes: Attributes{
						Registry:     "docker.io",
						Organization: "^library$",
						ImageName:    "nginx",
						ImageTag:     "^1.27",
					},
				},
			},
		},
		{
			Metadata: Metadata{Name: "anchored"},
			Kind:     "VulnerabilitiesIgnorePolicy",
			Targets: []Target{
				{
					DesignatorType: "Attributes",
					Attributes: Attributes{
						Registry:     "^docker\\.io$",
						Organization: "^(nginx|redis)$",
						ImageName:    "^(nginx$|redis$)",
						ImageTag:     "",
					},
				},
			},
		},
		{
			Metadata: Metadata{Name: "regex-tricky"},
			Kind:     "VulnerabilitiesIgnorePolicy",
			Targets: []Target{
				{
					DesignatorType: "Attributes",
					Attributes: Attributes{
						Registry:  "^nginx$|redis$",
						ImageName: "^nginx\\$",
					},
				},
			},
		},
		{
			Kind: "VulnerabilitiesIgnorePolicy",
			Targets: []Target{
				{
					DesignatorType: "Attributes",
					Attributes: Attributes{
						ImageTag: "latest$",
					},
				},
			},
		},
	}

	got := findUnanchoredImageExceptionPatterns(policies, now)
	assert.Equal(t, []unanchoredImageExceptionPattern{
		{policy: "unanchored", targetIndex: 0, field: "registry", pattern: "docker.io"},
		{policy: "unanchored", targetIndex: 0, field: "imageName", pattern: "nginx"},
		{policy: "unanchored", targetIndex: 0, field: "imageTag", pattern: "^1.27"},
		{policy: "regex-tricky", targetIndex: 0, field: "registry", pattern: "^nginx$|redis$"},
		{policy: "regex-tricky", targetIndex: 0, field: "imageName", pattern: "^nginx\\$"},
		{policy: "#4", targetIndex: 0, field: "imageTag", pattern: "latest$"},
	}, got)
}

func buildSyntheticTarLayer(t testing.TB, filename string, payload []byte) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: filename,
		Mode: 0o600,
		Size: int64(len(payload)),
	}))
	if len(payload) > 0 {
		_, err := tw.Write(payload)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, err := gw.Write(tarBuf.Bytes())
	require.NoError(t, err)
	require.NoError(t, gw.Close())
	return gzBuf.Bytes()
}

func buildSyntheticOCITarball(t testing.TB, outPath string, layers [][]byte) {
	t.Helper()
	indexBody, _, _, _, _, blobs := ociLayoutContentWithLayers(layers...)
	members := []tarMember{
		{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{name: "index.json", body: indexBody},
	}
	for digest, body := range blobs {
		members = append(members, tarMember{name: blobEntry(digest), body: body})
	}
	f, err := os.Create(outPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	tw := tar.NewWriter(f)
	for _, m := range members {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: m.name,
			Mode: 0o644,
			Size: int64(len(m.body)),
		}))
		_, err := tw.Write(m.body)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, f.Close())
}

func TestValidateLayerStream_GzipBombExceedsBudget(t *testing.T) {
	// 2 MiB of zeros compresses to a few KiB in gzip, simulating a decompression bomb.
	zeros := make([]byte, 2<<20)
	layer := buildSyntheticTarLayer(t, "zeros.bin", zeros)
	require.Less(t, len(layer), 32<<10)

	budget := &imageClassifyBudget{
		ctx:        context.Background(),
		maxBytes:   1 << 20, // 1 MiB budget < 2 MiB payload
		maxEntries: defaultImageClassifyMaxEntries,
		maxLayers:  defaultImageClassifyMaxLayers,
	}
	err := validateLayerStreamWithBudget(bytes.NewReader(layer), budget)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "budget exceeded")
}

type repeatingTarEntriesReader struct {
	block     [512]byte
	remaining int
	offset    int
}

func newRepeatingTarEntriesReader(count int) *repeatingTarEntriesReader {
	var hdrBuf bytes.Buffer
	tw := tar.NewWriter(&hdrBuf)
	_ = tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o644, Size: 0})
	// Grab only the 512-byte header block (without EOF zero blocks).
	var block [512]byte
	copy(block[:], hdrBuf.Bytes()[:512])
	return &repeatingTarEntriesReader{
		block:     block,
		remaining: count,
	}
}

func (r *repeatingTarEntriesReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := 0
	for len(p) > 0 && r.remaining > 0 {
		chunk := copy(p, r.block[r.offset:])
		p = p[chunk:]
		n += chunk
		r.offset += chunk
		if r.offset == len(r.block) {
			r.offset = 0
			r.remaining--
		}
	}
	return n, nil
}

func TestWalkLayerTar_ExceedsMaxEntriesBudget(t *testing.T) {
	assert.Equal(t, 1_000_000, defaultImageClassifyMaxEntries)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Use a deterministic injected entry limit so slower CI runners never hit
	// the wall-clock deadline before reaching the entry cap.
	budget := &imageClassifyBudget{
		ctx:          ctx,
		maxBytes:     defaultImageClassifyMinBytes,
		maxTempBytes: defaultImageClassifyMinBytes,
		maxEntries:   1_000,
		maxLayers:    defaultImageClassifyMaxLayers,
	}

	err := walkLayerTarWithBudget(newRepeatingTarEntriesReader(2_000), budget)
	require.Error(t, err)
	assert.ErrorIs(t, err, errImageClassifyBudgetExceeded)
	assert.Contains(t, err.Error(), "tar entry budget exceeded")
}

func TestWalkLayerTar_DeadlineExceeded(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	defer cancel()

	budget, budgetCancel := newImageClassifyBudget(ctx, 0)
	defer budgetCancel()

	err := walkLayerTarWithBudget(newRepeatingTarEntriesReader(10), budget)
	require.Error(t, err)
	assert.ErrorIs(t, err, errImageClassifyBudgetExceeded)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestValidateLayerStream_ZstdHugeWindowRejected(t *testing.T) {
	// Zstandard frame header: magic (0x28b52ffd), FHD=0x00 (window descriptor present),
	// Window_Descriptor=0x90 (exponent=18 => 256 MiB window, between our 128 MiB cap
	// and klauspost/zstd's default 512 MiB limit), followed by a valid empty last raw block.
	window256MiBFrame := []byte{
		0x28, 0xb5, 0x2f, 0xfd,
		0x00,
		0x90,
		0x01, 0x00, 0x00,
	}

	// Default zstd decoder (512 MiB window limit) must accept this frame.
	defaultDec, err := zstd.NewReader(bytes.NewReader(window256MiBFrame))
	require.NoError(t, err)
	_, readErr := io.ReadAll(defaultDec)
	defaultDec.Close()
	require.NoError(t, readErr, "default zstd decoder must accept 256 MiB window frame")

	budget, cancel := newImageClassifyBudget(context.Background(), 0)
	defer cancel()

	err = validateLayerStreamWithBudget(bytes.NewReader(window256MiBFrame), budget)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "window size exceeded")
}

func TestValidateLayerStream_GzipTrailingMemberRejected(t *testing.T) {
	t.Setenv(envImageClassifyMaxBytes, "104857600")
	layer := buildSyntheticTarLayer(t, "a.txt", []byte("one"))
	trailing := append(append([]byte{}, layer...), layer...)

	budget, cancel := newImageClassifyBudget(context.Background(), 0)
	defer cancel()

	err := validateLayerStreamWithBudget(bytes.NewReader(trailing), budget)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trailing data")
}

func TestValidateLayerStream_GzipTarSpanningMembersAccepted(t *testing.T) {
	t.Setenv(envImageClassifyMaxBytes, "104857600")
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	payload := bytes.Repeat([]byte("a"), 2048)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: int64(len(payload))}))
	_, err := tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())

	rawTar := tarBuf.Bytes()
	mid := len(rawTar) / 2
	var multiGzip bytes.Buffer
	for _, chunk := range [][]byte{rawTar[:mid], rawTar[mid:]} {
		gw := gzip.NewWriter(&multiGzip)
		_, wErr := gw.Write(chunk)
		require.NoError(t, wErr)
		require.NoError(t, gw.Close())
	}

	budget, cancel := newImageClassifyBudget(context.Background(), 0)
	defer cancel()

	require.NoError(t, validateLayerStreamWithBudget(bytes.NewReader(multiGzip.Bytes()), budget))
}

func TestValidateLayerStream_GzipZeroPaddingAccepted(t *testing.T) {
	t.Setenv(envImageClassifyMaxBytes, "104857600")
	// Valid single-member gzipped tar with extra zero padding inside the member.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: 3}))
	_, err := tw.Write([]byte("one"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	tarBuf.Write(make([]byte, 4096))

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, err = gw.Write(tarBuf.Bytes())
	require.NoError(t, err)
	require.NoError(t, gw.Close())

	budget, cancel := newImageClassifyBudget(context.Background(), 0)
	defer cancel()

	require.NoError(t, validateLayerStreamWithBudget(bytes.NewReader(gzBuf.Bytes()), budget))
}

func TestBudgetReader_DoesNotExposeOverBudgetBytes(t *testing.T) {
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "empty.txt", Mode: 0o600, Size: 0}))
	require.NoError(t, tw.Close())
	exactSize := int64(tarBuf.Len())

	// Exact fit must succeed.
	exactBudget := &imageClassifyBudget{ctx: context.Background(), maxBytes: exactSize, maxTempBytes: exactSize, maxEntries: 100, maxLayers: 10}
	require.NoError(t, walkLayerTarWithBudget(bytes.NewReader(tarBuf.Bytes()), exactBudget))

	// One byte below must fail with budget exceeded rather than returning EOF.
	shortBudget := &imageClassifyBudget{ctx: context.Background(), maxBytes: exactSize - 1, maxTempBytes: exactSize - 1, maxEntries: 100, maxLayers: 10}
	err := walkLayerTarWithBudget(bytes.NewReader(tarBuf.Bytes()), shortBudget)
	require.Error(t, err)
	assert.ErrorIs(t, err, errImageClassifyBudgetExceeded)
}

func TestIsOCILayoutTarball_50LayersOpenedOnce(t *testing.T) {
	t.Setenv(envImageClassifyMaxBytes, "104857600")
	layers := make([][]byte, 50)
	for i := range layers {
		layers[i] = buildSyntheticTarLayer(t, "file-"+strconv.Itoa(i)+".txt", []byte("layer-"+strconv.Itoa(i)))
	}
	archivePath := filepath.Join(t.TempDir(), "oci-50-layers.tar")
	buildSyntheticOCITarball(t, archivePath, layers)

	origOpen := openLocalRegularFileFunc
	t.Cleanup(func() { openLocalRegularFileFunc = origOpen })

	openCount := 0
	openLocalRegularFileFunc = func(p string) (*os.File, error) {
		if filepath.Clean(p) == filepath.Clean(archivePath) {
			openCount++
		}
		return origOpen(p)
	}

	assert.True(t, isOCILayoutTarball(archivePath))
	assert.Equal(t, 1, openCount, "50-layer OCI tarball must be opened exactly once")
}

func TestIsOCILayoutTarball_DuplicateLayerOverlayAndBudgetCap(t *testing.T) {
	t.Setenv(envImageClassifyMaxBytes, "104857600")
	layer := buildSyntheticTarLayer(t, "hello.txt", []byte("hello-world"))
	indexBody, _, _, _, _, blobs := ociLayoutContentWithLayers(layer)

	var layerDigest string
	for digest := range blobs {
		if len(blobs[digest]) == len(layer) && bytes.Equal(blobs[digest], layer) {
			layerDigest = digest
			break
		}
	}
	require.NotEmpty(t, layerDigest)

	// Write a shorter invalid prefix first, then overlay the valid layer on top
	// (no-truncate overlay replaces it completely when len(valid) >= len(prefix)).
	archivePath := filepath.Join(t.TempDir(), "dup-layer.tar")
	members := []tarMember{
		{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{name: "index.json", body: indexBody},
	}
	for digest, body := range blobs {
		if digest == layerDigest {
			members = append(members,
				tarMember{name: blobEntry(digest), body: []byte("corrupt")},
				tarMember{name: blobEntry(digest), body: body},
			)
		} else {
			members = append(members, tarMember{name: blobEntry(digest), body: body})
		}
	}
	writeTarOrdered(t, archivePath, members)

	assert.True(t, isOCILayoutTarball(archivePath), "duplicate layer overlay must succeed")

	// With KS_IMAGE_CLASSIFY_MAX_BYTES smaller than the layer, duplicate handling must fail closed.
	t.Setenv(envImageClassifyMaxBytes, "16")
	assert.False(t, isOCILayoutTarball(archivePath), "duplicate layer exceeding budget must fail closed")

	// Cumulative temporary writes exceeding maxTempBytes must fail specifically with
	// temporary write budget exceeded even when the final layer fits maxBytes.
	var uncompBuf bytes.Buffer
	tw := tar.NewWriter(&uncompBuf)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: 1}))
	_, err := tw.Write([]byte("x"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	uncompLayer := uncompBuf.Bytes() // 2048 bytes

	dupArchivePath := filepath.Join(t.TempDir(), "dup-temp-cap.tar")
	dupIdx, _, _, _, _, dupBlobs := ociLayoutContentWithLayers(uncompLayer)
	var dupLayerDigest string
	for digest, body := range dupBlobs {
		if len(body) == len(uncompLayer) && bytes.Equal(body, uncompLayer) {
			dupLayerDigest = digest
			break
		}
	}
	require.NotEmpty(t, dupLayerDigest)
	dupMembers := []tarMember{
		{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{name: "index.json", body: dupIdx},
	}
	for digest, body := range dupBlobs {
		if digest == dupLayerDigest {
			dupMembers = append(dupMembers,
				tarMember{name: blobEntry(digest), body: body},
				tarMember{name: blobEntry(digest), body: body},
			)
		} else {
			dupMembers = append(dupMembers, tarMember{name: blobEntry(digest), body: body})
		}
	}
	writeTarOrdered(t, dupArchivePath, dupMembers)

	layerSize := int64(len(uncompLayer))
	tempBudget := &imageClassifyBudget{
		ctx:          context.Background(),
		maxBytes:     layerSize + 512,
		maxTempBytes: layerSize + 512, // single layer fits, 2 copies (2*layerSize) exceed
		maxEntries:   100,
		maxLayers:    10,
	}
	f, err := os.Open(dupArchivePath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	err = validateTarLayerSpans(f, []tarEntrySpan{
		{offset: 0, size: layerSize},
		{offset: 0, size: layerSize},
	}, "blobs/test", tempBudget)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "temporary write budget exceeded")
}

func TestImageClassifyCache_MemoizesByPathSizeMtime(t *testing.T) {
	t.Setenv(envImageClassifyMaxBytes, "104857600")
	layer := buildSyntheticTarLayer(t, "hello.txt", []byte("cached-layer"))
	archivePath := filepath.Join(t.TempDir(), "cached.tar")
	buildSyntheticOCITarball(t, archivePath, [][]byte{layer})

	origOpen := openLocalRegularFileFunc
	t.Cleanup(func() { openLocalRegularFileFunc = origOpen })

	openCount := 0
	openLocalRegularFileFunc = func(p string) (*os.File, error) {
		if filepath.Clean(p) == filepath.Clean(archivePath) {
			openCount++
		}
		return origOpen(p)
	}

	ctx := withImageClassifyCache(context.Background())
	assert.True(t, isOCILayoutTarballWithCtx(ctx, archivePath))
	assert.True(t, isOCILayoutTarballWithCtx(ctx, archivePath))
	assert.True(t, isOCILayoutTarballWithCtx(ctx, filepath.Clean(archivePath)))
	assert.Equal(t, 1, openCount, "repeated classification within same ScanImageContext must hit memoization cache")

	// Updating mtime invalidates the cache key.
	future := time.Now().Add(time.Minute)
	require.NoError(t, os.Chtimes(archivePath, future, future))
	assert.True(t, isOCILayoutTarballWithCtx(ctx, archivePath))
	assert.Equal(t, 2, openCount, "mtime change must invalidate memoization cache")
}

func BenchmarkIsOCILayoutTarball_20Layers(b *testing.B) {
	b.Setenv(envImageClassifyMaxBytes, "104857600")
	layers := make([][]byte, 20)
	for i := range layers {
		layers[i] = buildSyntheticTarLayer(b, "file-"+strconv.Itoa(i)+".txt", []byte("benchmark-layer-"+strconv.Itoa(i)))
	}
	archivePath := filepath.Join(b.TempDir(), "bench-20-layers.tar")
	buildSyntheticOCITarball(b, archivePath, layers)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !isOCILayoutTarball(archivePath) {
			b.Fatal("expected valid 20-layer OCI tarball")
		}
	}
}

func TestScanImageTelemetryCompleteness(t *testing.T) {
	setupTelemetry := func(t *testing.T) context.Context {
		t.Helper()
		collector, err := telemetrytest.Start()
		require.NoError(t, err)
		t.Cleanup(collector.Close)
		cfg, err := telemetry.ResolveConfig(collector.Endpoint(), "v3.1.0")
		require.NoError(t, err)
		shutdown, err := telemetry.Setup(context.Background(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = shutdown(context.Background()) })
		return telemetry.WithScanCompleteness(context.Background())
	}

	t.Run("missing exceptions file marks scan incomplete", func(t *testing.T) {
		ctx := setupTelemetry(t)
		ks := NewKubescape(ctx)
		_, err := ks.ScanImageContext(ctx, &ksmetav1.ImageScanInfo{
			Images:     []string{"nginx:latest"},
			Exceptions: filepath.Join(t.TempDir(), "missing.json"),
		}, &cautils.ScanInfo{})
		require.Error(t, err)
		assert.True(t, telemetry.ScanIncomplete(ctx))
	})

	t.Run("printer error after complete image jobs does not mark scan incomplete", func(t *testing.T) {
		ctx := setupTelemetry(t)
		rh := resultshandling.NewResultsHandler(nil, nil, nil)
		published, err := publishImageScanResultsWithError(ctx, rh, &cautils.ScanInfo{
			ScanType: cautils.ScanTypeImage,
			Format:   "invalid-format",
			Output:   filepath.Join(t.TempDir(), "out.txt"),
		}, nil, nil)
		require.Error(t, err)
		assert.False(t, published)
		assert.False(t, telemetry.ScanIncomplete(ctx))
	})

	t.Run("printer error after partial image failure marks scan incomplete", func(t *testing.T) {
		ctx := setupTelemetry(t)
		rh := resultshandling.NewResultsHandler(nil, nil, nil)
		published, err := publishImageScanResultsWithError(ctx, rh, &cautils.ScanInfo{
			ScanType: cautils.ScanTypeImage,
			Format:   "invalid-format",
			Output:   filepath.Join(t.TempDir(), "out.txt"),
		}, errors.New("sibling failed"), nil)
		require.Error(t, err)
		assert.False(t, published)
		assert.True(t, telemetry.ScanIncomplete(ctx))
	})
}
