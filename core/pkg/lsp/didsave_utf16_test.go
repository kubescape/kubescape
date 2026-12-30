package lsp

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

func TestDidSaveWithoutTextUTF16(t *testing.T) {
	const editorText = "apiVersion: v1\nkind: Pod\n"
	for _, tc := range []struct {
		name      string
		disk      []byte
		wantSaved bool
	}{
		{"UTF-16LE", encodeUTF16(editorText, binary.LittleEndian), true},
		{"UTF-16BE", encodeUTF16(editorText, binary.BigEndian), true},
		{"different content", encodeUTF16("# formatted\n"+editorText, binary.BigEndian), false},
		{"malformed UTF-16", []byte{0xff, 0xfe, 0x61}, false},
		{"read error", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pod.yaml")
			if tc.disk != nil {
				require.NoError(t, os.WriteFile(path, tc.disk, 0o600))
			}
			docURI := uriFromPath(path)
			srv := newServer(nil, 0)
			srv.state = stateReady
			srv.coord = newCoordinator(srv.docs, nil, nil, nil)
			srv.docs.openWithText(docURI, path, editorText, 2, true)

			require.NoError(t, srv.DidSave(context.Background(), &protocol.DidSaveTextDocumentParams{
				TextDocument: protocol.TextDocumentIdentifier{URI: uri.URI(docURI)},
			}))

			doc, ok := srv.docs.get(path)
			require.True(t, ok)
			require.Equal(t, editorText, doc.text)
			require.EqualValues(t, 2, doc.version)
			require.Equal(t, !tc.wantSaved, doc.dirty)
			_, scheduled := srv.coord.saves[pathKey(path)]
			require.Equal(t, tc.wantSaved, scheduled)
			require.Equal(t, tc.wantSaved, len(srv.coord.wake) == 1)
		})
	}
}
