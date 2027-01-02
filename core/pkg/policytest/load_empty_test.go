package policytest

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvaluateCaseWithoutObjects(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "input"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "input", "resource.txt"), []byte("kind: Pod"), 0o600))

	_, err := EvaluateCase(context.Background(), RuleUnderTest{}, Case{Dir: dir})
	assert.ErrorContains(t, err, "no Kubernetes object")
}
