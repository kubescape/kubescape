package lsp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A file the scan rejects covers nothing, so it must not withhold the Exclude quick fix.
func TestExcludeOfferedWhenScanIgnoresCoveringEntry(t *testing.T) {
	text := `[{"name":"e","note":"ticket 123","actions":["disable"],"resources":[{"designatorType":"Attributes","attributes":{"kind":"Pod","name":"redis","namespace":"default"}}]}]`

	doc, err := prepareExceptionsDocument(text, encodingUTF8, false)
	require.NoError(t, err)

	insert, offered, err := doc.buildInsertion(fileFinding{ControlID: "C-0017", ResourceKind: "Pod", ResourceName: "redis", ResourceNamespace: "default"})
	require.NoError(t, err)
	assert.True(t, offered)
	assert.Contains(t, insert, "C-0017")
	assert.Contains(t, doc.usedNames, "e")
	assert.Equal(t, len(text)-1, doc.insertStart, "the invalid entry stays in the file")
}
