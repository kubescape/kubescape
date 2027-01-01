package lsp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
)

// One invalid entry makes a scan drop the whole file, valid siblings included,
// so no Exclude edit is offered and the user is told which entry is at fault.
func TestExcludeWithheldOnRejectedFile(t *testing.T) {
	const valid = `{"name":"ok","actions":["disable"],"resources":[{"designatorType":"Attributes","attributes":{"kind":"Pod","name":"redis"}}]}`
	const invalid = `{"name":"bad","note":"ticket 123","actions":["disable"],"resources":[{"designatorType":"Attributes","attributes":{"kind":"Pod","name":"web"}}]}`
	path := filepath.Join(t.TempDir(), "exceptions.json")
	require.NoError(t, os.WriteFile(path, []byte("["+valid+","+invalid+"]"), 0o600))

	var rejected error
	actions := buildExcludeCodeActions(
		[]fileFinding{{ControlID: "C-0017", ResourceKind: "Pod", ResourceName: "web"}},
		nil,
		&protocol.CodeActionParams{},
		path,
		func(string) (document, bool) { return document{}, false },
		excludeCapabilities{useDocChanges: true, supportsCreate: true, onRejected: func(err error) { rejected = err }},
	)

	assert.Empty(t, actions)
	assert.ErrorContains(t, rejected, `invalid exception at index 1 (name "bad")`)
}
