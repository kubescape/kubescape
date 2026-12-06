package scan

import (
	"context"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateImageCmdInputs(t *testing.T) {
	require.NoError(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "", ""))
	require.Error(t, validateImageCmdInputs(nil, "", "", ""))
	require.ErrorContains(t, validateImageCmdInputs([]string{"nginx:latest"}, "", "my-org", ""), "--org and --user require --registry")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "", ""), "--registry requires --org or --user")
	require.ErrorContains(t, validateImageCmdInputs(nil, "ghcr", "my-org", "alice"), "--org and --user cannot be used together")
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "my-org", ""))
	require.NoError(t, validateImageCmdInputs(nil, "ghcr", "", "alice"))
}

func TestEnumerateRegistryImages_UnsupportedProvider(t *testing.T) {
	_, err := enumerateRegistryImages(context.Background(), "unknown", "my-org", "", shared.ImageCredentials{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported --registry provider")
}
