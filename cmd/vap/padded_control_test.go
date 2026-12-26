package vap

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeneratePolicyAcceptsPaddedControlID(t *testing.T) {
	result, err := GeneratePolicy(GeneratePolicyOptions{ControlID: "c-57"})
	require.NoError(t, err)
	assert.Equal(t, "C-0057", result.ControlID)
}
