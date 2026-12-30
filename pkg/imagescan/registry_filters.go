package imagescan

import (
	"fmt"
	"path"
)

// RegistryFilters restricts registry enumeration by package name and tag.
// Empty patterns match all values. Patterns use path.Match syntax.
type RegistryFilters struct {
	Package string
	Tag     string
}

// Validate checks both filter patterns before registry enumeration.
func (f RegistryFilters) Validate() error {
	if _, err := path.Match(f.Package, ""); err != nil {
		return fmt.Errorf("invalid package filter %q: %w", f.Package, err)
	}

	if _, err := path.Match(f.Tag, ""); err != nil {
		return fmt.Errorf("invalid tag filter %q: %w", f.Tag, err)
	}

	return nil
}

// MatchesPackage reports whether a package name matches the filter.
func (f RegistryFilters) MatchesPackage(name string) bool {
	return matchesRegistryPattern(f.Package, name)
}

// MatchesTag reports whether an image tag matches the filter.
func (f RegistryFilters) MatchesTag(tag string) bool {
	return matchesRegistryPattern(f.Tag, tag)
}

func matchesRegistryPattern(pattern, value string) bool {
	if pattern == "" {
		return true
	}

	matched, err := path.Match(pattern, value)
	return err == nil && matched
}
