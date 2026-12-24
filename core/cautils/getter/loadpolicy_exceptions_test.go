package getter

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetExceptionsDropsAccidentalMatchAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exceptions.json")
	require.NoError(t, os.WriteFile(path, []byte(`[
		{"name": "both-misspelled", "resource": [], "posturePolicy": []},
		{"name": "policies-misspelled", "resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod"}}], "posturePolicy": [{"controlID": "C-0057"}]},
		{"name": "resources-misspelled", "resource": [], "posturePolicies": [{"controlID": "C-0057"}]},
		{"name": "control-id-misspelled", "resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod"}}], "posturePolicies": [{"controlIDs": "C-0057"}]},
		{"name": "resources-only", "resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod"}}]},
		{"name": "policies-only", "posturePolicies": [{"controlID": "C-0057"}]},
		{"name": "extra-key", "note": "x", "resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod"}}], "posturePolicies": [{"controlID": "C-0057"}]}
	]`), 0o600))

	exceptions, err := NewLoadPolicy([]string{path}).GetExceptions(context.Background(), "")
	require.NoError(t, err)

	names := make([]string, 0, len(exceptions))
	for _, exception := range exceptions {
		names = append(names, exception.Name)
	}
	assert.Equal(t, []string{"resources-only", "policies-only", "extra-key"}, names)
}
