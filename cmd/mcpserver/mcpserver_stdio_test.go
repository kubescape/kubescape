package mcpserver

import (
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/lsp"
	"github.com/stretchr/testify/assert"
)

func TestGetMCPServerCmd_ClaimsStdout(t *testing.T) {
	cmd := GetMCPServerCmd()
	assert.Equal(t, "true", cmd.Annotations[lsp.StdoutAnnotation])
}
