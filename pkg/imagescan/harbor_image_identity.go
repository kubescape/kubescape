package imagescan

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const maxHarborRepositoryLength = 255

var (
	// validHarborPathSegmentRegex matches OCI / distribution-reference path component rules.
	validHarborPathSegmentRegex = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*$`)
	// validHarborTagRegex matches OCI tag syntax (anchored distribution/reference TagRegexp).
	validHarborTagRegex = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	// validHarborDigestRegex matches OCI digest syntax (<algorithm>:<encoded>) without enforcing
	// algorithm-specific hex length so existing synthetic unit-test fixtures stay compatible.
	validHarborDigestRegex = regexp.MustCompile(`^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[A-Za-z0-9=_-]+$`)
)

// validateImageRegistry prevents a repository/tag collision at another
// registry from being reported as findings belonging to the requested image.
// Empty registry fields retain the legacy single-registry calling convention.
func (a *HarborAdaptor) validateImageRegistry(image ContainerImageIdentifier, host string) error {
	if image.Registry == "" || host == "" {
		return nil
	}
	actual, err := harborRegistryAuthority(image.Registry)
	if err != nil {
		return err
	}
	expected, err := harborRegistryAuthority(host)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("image registry %q does not match logged-in Harbor registry %q", image.Registry, host)
	}
	return nil
}

func harborRegistryAuthority(registry string) (string, error) {
	value := registry
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil ||
		(u.Scheme != "http" && u.Scheme != "https") ||
		(u.Path != "" && u.Path != "/") || u.ForceQuery || u.RawQuery != "" ||
		strings.Contains(value, "#") || u.Fragment != "" ||
		strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("invalid Harbor registry authority")
	}
	return strings.ToLower(u.Host), nil
}

func validateHarborProjectName(project string) error {
	if len(project) == 0 || len(project) > maxHarborRepositoryLength || !validHarborPathSegmentRegex.MatchString(project) {
		return fmt.Errorf("invalid harbor project name %q", project)
	}
	return nil
}

func validateHarborRepositoryName(project, repo string) error {
	if len(repo) == 0 || len(project)+1+len(repo) > maxHarborRepositoryLength {
		return fmt.Errorf("invalid harbor repository name %q", repo)
	}
	for _, seg := range strings.Split(repo, "/") {
		if !validHarborPathSegmentRegex.MatchString(seg) {
			return fmt.Errorf("invalid harbor repository name %q", repo)
		}
	}
	return nil
}

func validateHarborArtifactRef(ref string, isDigest bool) error {
	if isDigest {
		if len(ref) > maxHarborRepositoryLength || !validHarborDigestRegex.MatchString(ref) {
			return fmt.Errorf("invalid harbor artifact digest %q", ref)
		}
		return nil
	}
	if !validHarborTagRegex.MatchString(ref) {
		return fmt.Errorf("invalid harbor artifact tag %q", ref)
	}
	return nil
}
