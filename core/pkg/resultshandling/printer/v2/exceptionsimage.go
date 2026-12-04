package printer

import (
	"regexp"
	"slices"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
)

const (
	imageExceptionKind           = "VulnerabilitiesIgnorePolicy"
	imageExceptionDesignatorType = "Attributes"
)

type imageExceptionPolicy struct {
	Metadata        imageExceptionMetadata `json:"metadata"`
	Kind            string                 `json:"kind"`
	Targets         []imageExceptionTarget `json:"targets"`
	Vulnerabilities []string               `json:"vulnerabilities"`
	Severities      []string               `json:"severities"`
}

type imageExceptionMetadata struct {
	Name string `json:"name"`
}

type imageExceptionTarget struct {
	DesignatorType string                           `json:"designatorType"`
	Attributes     cautils.ImageExceptionAttributes `json:"attributes"`
}

func imageExceptionPolicies(imageScanData []cautils.ImageScanData) []imageExceptionPolicy {
	policies := make([]imageExceptionPolicy, 0, len(imageScanData))
	byTarget := make(map[cautils.ImageExceptionAttributes]int, len(imageScanData))
	for i := range imageScanData {
		data := &imageScanData[i]
		if data.ExceptionTarget == nil {
			continue
		}
		idx, seen := byTarget[*data.ExceptionTarget]
		if !seen {
			idx = len(policies)
			byTarget[*data.ExceptionTarget] = idx
			policies = append(policies, imageExceptionPolicy{
				Metadata:   imageExceptionMetadata{Name: imageReference(*data.ExceptionTarget)},
				Kind:       imageExceptionKind,
				Targets:    []imageExceptionTarget{{DesignatorType: imageExceptionDesignatorType, Attributes: exactImageAttributes(*data.ExceptionTarget)}},
				Severities: []string{},
			})
		}
		policies[idx].Vulnerabilities = append(policies[idx].Vulnerabilities, unsuppressedVulnerabilityIDs(data)...)
	}

	kept := policies[:0]
	for _, policy := range policies {
		slices.Sort(policy.Vulnerabilities)
		policy.Vulnerabilities = slices.Compact(policy.Vulnerabilities)
		if len(policy.Vulnerabilities) > 0 {
			kept = append(kept, policy)
		}
	}
	return kept
}

func unsuppressedVulnerabilityIDs(data *cautils.ImageScanData) []string {
	var ids []string
	for m := range data.Matches.Enumerate() {
		id := m.Vulnerability.ID
		if status := data.VexStatuses[id].Status; status == "not_affected" || status == "fixed" {
			continue
		}
		ids = append(ids, id)
	}
	return ids
}

func imageReference(attrs cautils.ImageExceptionAttributes) string {
	reference := attrs.Registry + "/"
	if attrs.Organization != "" {
		reference += attrs.Organization + "/"
	}
	reference += attrs.ImageName
	if strings.Contains(attrs.ImageTag, ":") {
		return reference + "@" + attrs.ImageTag
	}
	return reference + ":" + attrs.ImageTag
}

func exactImageAttributes(attrs cautils.ImageExceptionAttributes) cautils.ImageExceptionAttributes {
	return cautils.ImageExceptionAttributes{
		Registry:     anchoredPattern(attrs.Registry),
		Organization: anchoredPattern(attrs.Organization),
		ImageName:    anchoredPattern(attrs.ImageName),
		ImageTag:     anchoredPattern(attrs.ImageTag),
	}
}

func anchoredPattern(value string) string {
	return "^" + regexp.QuoteMeta(value) + "$"
}
