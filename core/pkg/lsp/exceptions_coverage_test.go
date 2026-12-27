package lsp

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A file the scan rejects covers nothing, and the editor says which entry is at fault.
func TestExceptionsDocumentRejectsWhatAScanRejects(t *testing.T) {
	text := `[{"name":"e","note":"ticket 123","actions":["disable"],"resources":[{"designatorType":"Attributes","attributes":{"kind":"Pod","name":"redis","namespace":"default"}}]}]`

	_, err := prepareExceptionsDocument(text, encodingUTF8, false)
	assert.ErrorContains(t, err, `invalid exception at index 0 (name "e")`)
}
