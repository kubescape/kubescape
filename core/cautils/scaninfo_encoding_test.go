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

func TestSetUseArtifactsFrom_AcceptsByteOrderMarks(t *testing.T) {
	const framework = `{"name":"custom-fw","controls":[]}`

	utf16Bytes := func(order binary.AppendByteOrder) []byte {
		var out []byte
		for _, unit := range utf16.Encode([]rune("\ufeff" + framework)) {
			out = order.AppendUint16(out, unit)
		}
		return out
	}

	for name, content := range map[string][]byte{
		"plain UTF-8":          []byte(framework),
		"UTF-8 with BOM":       []byte("\ufeff" + framework),
		"UTF-16 little-endian": utf16Bytes(binary.LittleEndian),
		"UTF-16 big-endian":    utf16Bytes(binary.BigEndian),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "framework.json")
			require.NoError(t, os.WriteFile(path, content, 0o600))

			scanInfo := &ScanInfo{UseArtifactsFrom: dir}
			require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

			assert.Equal(t, []string{path}, scanInfo.UseFrom)
		})
	}
}
