package mcpserver

import (
	"strings"
	"testing"

	"github.com/kubescape/storage/pkg/mcp/tools"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The CLI also serves list_controls, so its configuration summaries tool asks
// the client to use it. Storage's endpoint serves the same tool without
// list_controls, so the shared description must stay as storage defines it.
func TestStorageToolsAddListControlsHint(t *testing.T) {
	shared := tools.Tools(storageReader{}, storageToolOptions...)
	sharedSummary := findTool(t, shared, "list_configuration_security_scan_summaries")
	assert.NotContains(t, sharedSummary.Tool.Description, "list_controls",
		"the shared description must not name a tool storage does not serve")

	cliTools := newRegisteredStorageToolTestServer().storageTools()
	cliSummary := findTool(t, cliTools, "list_configuration_security_scan_summaries")
	assert.Contains(t, cliSummary.Tool.Description, "Use list_controls for what a control checks.")
	assert.True(t, strings.HasSuffix(cliSummary.Tool.Description, listControlsHint),
		"the hint is appended to the shared description: %q", cliSummary.Tool.Description)

	for _, tool := range cliTools {
		if tool.Tool.Name == "list_configuration_security_scan_summaries" {
			continue
		}
		assert.NotContains(t, tool.Tool.Description, "list_controls",
			"%s must not advertise list_controls", tool.Tool.Name)
	}
}

func TestWithListControlsHintIsIdempotent(t *testing.T) {
	list := withListControlsHint(withListControlsHint(newRegisteredStorageToolTestServer().storageTools()))
	summary := findTool(t, list, "list_configuration_security_scan_summaries")
	assert.Equal(t, 1, strings.Count(summary.Tool.Description, "list_controls"))
}

func findTool(t *testing.T, list []server.ServerTool, name string) server.ServerTool {
	t.Helper()
	for _, tool := range list {
		if tool.Tool.Name == name {
			return tool
		}
	}
	require.FailNow(t, "tool is not registered", name)
	return server.ServerTool{}
}
