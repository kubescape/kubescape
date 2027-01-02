package imagescan

import (
	"slices"
	"strings"
)

// CanonicalDockerAuthority normalizes host (trimmed and lowercased) and maps
// Docker Hub registry aliases to "docker.io".
func CanonicalDockerAuthority(host string) string {
	normalized := strings.ToLower(strings.TrimSpace(host))
	switch normalized {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return "docker.io"
	default:
		return normalized
	}
}

// LookupRegistryMapping resolves a mapping entry for registry, preferring an
// exact canonical key match first and otherwise selecting the
// lexicographically smallest Docker-Hub alias or case-variant key.
func LookupRegistryMapping(registryMapping map[string]string, registry string) (matchedKey, altRegistry string, ok bool) {
	if len(registryMapping) == 0 {
		return "", "", false
	}
	if altRegistry, exists := registryMapping[registry]; exists {
		return registry, altRegistry, true
	}
	trimmedRegistry := strings.TrimSpace(registry)
	if altRegistry, exists := registryMapping[trimmedRegistry]; exists {
		return trimmedRegistry, altRegistry, true
	}
	targetCanonical := CanonicalDockerAuthority(trimmedRegistry)
	if targetCanonical == "" {
		return "", "", false
	}
	var matchedKeys []string
	for key := range registryMapping {
		if CanonicalDockerAuthority(key) == targetCanonical {
			matchedKeys = append(matchedKeys, key)
		}
	}
	if len(matchedKeys) == 0 {
		return "", "", false
	}
	slices.Sort(matchedKeys)
	bestKey := matchedKeys[0]
	return bestKey, registryMapping[bestKey], true
}
