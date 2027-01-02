package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
)

// WhatToFixFirst answers what_to_fix_first for a caller that is not an MCP
// client, such as the prioritize command. It takes the tool's arguments and
// returns the tool's JSON answer, so both read the same stored reports, accept
// the same arguments and rank the same way.
func WhatToFixFirst(ctx context.Context, args map[string]any) ([]byte, error) {
	return whatToFixFirstCLI(ctx, args, false)
}

// WhatToFixFirstEveryFinding is WhatToFixFirst with every ranked workload and
// every one of its findings in the answer, for a report that must cover the
// whole scope, such as SARIF for GitHub Code Scanning, which treats a missing
// result as fixed. limit and top_findings are refused.
func WhatToFixFirstEveryFinding(ctx context.Context, args map[string]any) ([]byte, error) {
	return whatToFixFirstCLI(ctx, args, true)
}

func whatToFixFirstCLI(ctx context.Context, args map[string]any, every bool) ([]byte, error) {
	if args == nil {
		args = map[string]any{}
	}
	// The ranking reads the cluster through lazily made clients and uses no
	// server state, so a bare server is enough.
	res := (&KubescapeMcpserver{}).callWhatToFixFirstScoped(ctx, args, every)
	text, err := singleTextResult(res)
	if err != nil {
		return nil, err
	}
	if res.IsError {
		return nil, errors.New(toolErrorMessage(text))
	}
	return []byte(text), nil
}

func singleTextResult(res *mcp.CallToolResult) (string, error) {
	if res == nil || len(res.Content) != 1 {
		return "", errors.New("the ranking returned no answer")
	}
	text, ok := res.Content[0].(mcp.TextContent)
	if !ok {
		return "", errors.New("the ranking returned an answer that is not text")
	}
	return text.Text, nil
}

// toolErrorMessage reads the message of a ToolError, falling back to the text
// as given.
func toolErrorMessage(text string) string {
	var te ToolError
	if err := json.Unmarshal([]byte(text), &te); err != nil || te.Message == "" {
		return text
	}
	return fmt.Sprintf("%s: %s", te.Code, te.Message)
}
