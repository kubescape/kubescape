package lsp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

// The server must publish a document's diagnostics under the URI the client
// opened it with. go.lsp.dev/uri rewrites a URI it decodes into VS Code's form
// ("@" becomes "%40", "file:///C:/" becomes "file:///c%3A/"), and clients that
// send the other form, such as Neovim, Zed or Helix, would get diagnostics for
// a document they never opened. The LSP specification asks both sides to keep
// to the form the other one uses for exactly this reason.
func TestDiagnosticsUseTheURITheClientOpened(t *testing.T) {
	for _, name := range []string{"pod@1.yaml", "a+b.yaml", "values=prod.yaml"} {
		t.Run(name, func(t *testing.T) {
			var path string
			s := startSession(t, func(string) map[string][]protocol.Diagnostic {
				return map[string][]protocol.Diagnostic{path: {{
					Severity: protocol.DiagnosticSeverityWarning,
					Code:     protocol.String("C-0017"),
					Source:   protocol.NewOptional("kubescape"),
					Message:  protocol.String("Immutable container filesystem"),
				}}}
			})
			s.start()
			var clientURI string
			path, clientURI = s.manifest(name)
			canonical, err := uri.Parse(clientURI)
			require.NoError(t, err)
			require.NotEqual(t, clientURI, string(canonical), "the test needs a URI the uri package rewrites")

			s.open(clientURI, 1)
			s.notify("textDocument/didSave", map[string]any{"textDocument": map[string]any{"uri": clientURI}})
			p := s.diagnostics()
			assert.Equal(t, clientURI, p["uri"])
			require.Len(t, p["diagnostics"], 1)
			<-s.scanned

			// Closing clears the diagnostics: they have to go to the same URI too,
			// or the client keeps showing the old ones.
			s.notify("textDocument/didClose", map[string]any{"textDocument": map[string]any{"uri": clientURI}})
			p = s.diagnostics()
			assert.Equal(t, clientURI, p["uri"])
			assert.Empty(t, p["diagnostics"])
		})
	}
}
