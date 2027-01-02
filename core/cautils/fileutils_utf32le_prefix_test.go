package cautils

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// utf16LE encodes s as UTF-16LE without a byte order mark.
func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

// A UTF-16LE file whose first character is NUL starts with FF FE 00 00, the
// UTF-32LE byte order mark. The two can't be told apart, so the whole file is
// skipped, even the valid workload after "---". The skip has to say why, and
// the other files in the directory are still scanned.
func TestLoadFiles_UTF32LEPrefixIsSkippedWithReason(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	require.NoError(t, os.WriteFile(good, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: good-pod\n"), 0o600))

	ambiguous := filepath.Join(dir, "ambiguous.yaml")
	data := append([]byte{0xFF, 0xFE}, utf16LE("\x00\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: later-pod\n")...)
	require.NoError(t, os.WriteFile(ambiguous, data, 0o600))

	workloads, skips, err := LoadResourcesFromFiles(context.Background(), dir, dir, nil)
	require.NoError(t, err)
	assert.Len(t, workloads[good], 1)
	assert.Empty(t, workloads[ambiguous])
	require.Len(t, skips, 1)
	assert.Equal(t, ambiguous, skips[0].Path)
	assert.Contains(t, skips[0].Reason, "UTF-32LE")
	assert.Contains(t, skips[0].Reason, "first character is NUL")
}
