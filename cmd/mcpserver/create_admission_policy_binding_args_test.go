package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCreateAdmissionPolicyBindingRejectsUnknownArgument(t *testing.T) {
	result := createAdmissionPolicyBinding(map[string]any{"binding_name": "b", "policy_name": "p", "namespace": "staging"})
	assert.True(t, result.IsError)
}
