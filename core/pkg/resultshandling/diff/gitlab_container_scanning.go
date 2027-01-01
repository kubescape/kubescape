package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

type diffGitLabContainerScanningReport struct {
	Version         string                    `json:"version"`
	Scan            diffGitLabScan            `json:"scan"`
	Vulnerabilities []diffGitLabContainerVuln `json:"vulnerabilities"`
}

type diffGitLabContainerVuln struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Solution    string                 `json:"solution,omitempty"`
	Identifiers []diffGitLabIdentifier `json:"identifiers"`
	Location    diffGitLabContainerLoc `json:"location"`
}

type diffGitLabContainerLoc struct {
	Dependency      diffGitLabDependency `json:"dependency"`
	OperatingSystem string               `json:"operating_system"`
	Image           string               `json:"image"`
}

type diffGitLabDependency struct {
	Package diffGitLabPackage `json:"package"`
	Version string            `json:"version"`
}

type diffGitLabPackage struct {
	Name string `json:"name"`
}

// PrintVulnerabilityGitLabContainerScanning writes new image vulnerabilities at
// or above threshold as a GitLab Container Scanning JSON report (schema v15.0.7).
func PrintVulnerabilityGitLabContainerScanning(w io.Writer, cs *VulnerabilityChangeSet, threshold string) error {
	vulns := newVulnerabilitiesAtOrAbove(cs, threshold)
	sortVulnerabilityChanges(vulns)

	fallbackImage := "unknown:latest"
	// Computed diffs always have a findingImages map. A missing entry means
	// the owner is unknown, even if HeadImages lists only one named image.
	if cs != nil && cs.findingImages == nil && len(cs.HeadImages) > 0 && strings.TrimSpace(cs.HeadImages[0]) != "" {
		fallbackImage = strings.TrimSpace(cs.HeadImages[0])
	}

	out := make([]diffGitLabContainerVuln, 0, len(vulns))
	for _, v := range vulns {
		id := defaultIfEmpty(v.ID, "kubescape-vuln")
		pkg := defaultIfEmpty(v.Package, "unknown")
		ver := defaultIfEmpty(v.Version, "unknown")
		sev := gitLabSeverity(v.Severity)
		image := fallbackImage
		if cs != nil {
			if owner, ok := cs.findingImages[vulnerabilityFindingKey(v)]; ok && owner != "" {
				image = owner
			}
		}
		solution := ""
		if len(v.FixedIn) > 0 {
			solution = fmt.Sprintf("Upgrade %s to %s", pkg, strings.Join(v.FixedIn, ", "))
		}
		out = append(out, diffGitLabContainerVuln{
			ID:          containerScanningVulnID(image, v),
			Name:        truncateUTF8(fmt.Sprintf("%s in %s", id, pkg), 255),
			Description: fmt.Sprintf("New vulnerability %s (%s) introduced in %s@%s", id, defaultIfEmpty(v.Severity, "unknown"), pkg, ver),
			Severity:    sev,
			Solution:    solution,
			Identifiers: []diffGitLabIdentifier{{
				Type:  containerScanningIdentifierType(id),
				Name:  id,
				Value: id,
			}},
			Location: diffGitLabContainerLoc{
				Dependency: diffGitLabDependency{
					Package: diffGitLabPackage{Name: pkg},
					Version: ver,
				},
				OperatingSystem: "Unknown",
				Image:           image,
			},
		})
	}

	scanner := diffGitLabScanner{
		ID:      diffScannerID,
		Name:    diffToolName,
		URL:     diffToolURI,
		Version: "diff",
		Vendor:  diffGitLabVendor{Name: diffToolName},
	}
	report := diffGitLabContainerScanningReport{
		Version: diffGitLabVer,
		Scan: diffGitLabScan{
			Analyzer:  scanner,
			Scanner:   scanner,
			Type:      "container_scanning",
			StartTime: diffGitLabTime,
			EndTime:   diffGitLabTime,
			Status:    "success",
		},
		Vulnerabilities: out,
	}
	return encodeJSON(w, report)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut]
}

func containerScanningIdentifierType(id string) string {
	upper := strings.ToUpper(strings.TrimSpace(id))
	switch {
	case strings.HasPrefix(upper, "CVE-"):
		return "cve"
	case strings.HasPrefix(upper, "GHSA-"):
		return "ghsa"
	default:
		return "kubescape"
	}
}

func containerScanningVulnID(image string, v VulnerabilityChange) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{image, v.ID, v.Package, v.Version, v.Type, v.PURL}, "\x00")))
	return hex.EncodeToString(sum[:])
}
