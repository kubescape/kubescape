package mcpserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWhatToFixFirstRefusesBadArgumentsBeforeTouchingTheCluster(t *testing.T) {
	_, err := WhatToFixFirst(context.Background(), map[string]any{"min_severity": "Severe"})
	require.ErrorContains(t, err, "min_severity must be one of")

	_, err = WhatToFixFirst(context.Background(), map[string]any{"exposure": "nowhere"})
	require.ErrorContains(t, err, "exposure must be a comma-separated list")

	_, err = WhatToFixFirst(context.Background(), map[string]any{"limit": 0})
	require.ErrorContains(t, err, "limit must be between 1 and 50")
}
