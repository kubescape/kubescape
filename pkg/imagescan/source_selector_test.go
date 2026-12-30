package imagescan

import (
	"testing"

	"github.com/anchore/stereoscope"
	"github.com/anchore/syft/syft/source/sourceproviders"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Scan passes no sources, so grype takes the provider from the input's scheme; registry: must leave only registry providers, no container daemons.
func TestRegistrySelectorSelectsOnlyRegistryProviders(t *testing.T) {
	config := getProviderConfig(RegistryCredentials{}, nil, ScanOptions{}, nil)
	require.Empty(t, config.Sources)

	providers := sourceproviders.All("", nil)
	var tags []string
	for _, p := range providers {
		tags = append(tags, p.Tags...)
	}
	selector, input := stereoscope.ExtractSchemeSource("registry:harbor.example.com/p/a:v1", tags...)
	assert.Equal(t, "registry", selector)
	assert.Equal(t, "harbor.example.com/p/a:v1", input)

	var selected []string
	for _, p := range providers {
		if p.HasTag(selector) {
			selected = append(selected, p.Value.Name())
		}
	}
	assert.ElementsMatch(t, []string{"oci-registry", "oci-model"}, selected)
}
