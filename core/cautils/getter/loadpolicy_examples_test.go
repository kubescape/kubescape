package getter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseExceptionsKeepsShippedExamples(t *testing.T) {
	files, err := filepath.Glob("../../../examples/exceptions/*.json")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		buf, err := os.ReadFile(file)
		require.NoError(t, err)
		var entries []any
		require.NoError(t, unmarshalPolicy(buf, &entries), file)
		kept, err := ParseExceptions(buf)
		require.NoError(t, err, file)
		assert.Len(t, kept, len(entries), file)
	}
}
