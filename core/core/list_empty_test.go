package core

import (
	"bytes"
	"context"
	"testing"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrettyPrintControlsNoMatches(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, prettyPrintControls(context.Background(), []metav1.ControlListEntry{}, &buf))
	assert.Equal(t, "No controls match the given filters.\n", buf.String())
}

func TestPrettyPrintControlsWithMatchesPrintsTable(t *testing.T) {
	var buf bytes.Buffer
	entries := []metav1.ControlListEntry{{ID: "C-0057", Name: "Privileged container", Frameworks: []string{"NSA"}}}
	require.NoError(t, prettyPrintControls(context.Background(), entries, &buf))
	assert.Contains(t, buf.String(), "C-0057")
	assert.NotContains(t, buf.String(), "No controls match")
}
