// Package lsp is Kubescape's Language Server Protocol server: it publishes the
// findings of a local scan of Kubernetes manifests as diagnostics.
//
// Version 1 is save-triggered. The server tracks the documents the editor opens,
// and when one is saved it scans the workspace as it is on disk, so what is
// scanned is what was saved: text that has not been saved is not scanned.
package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"go.lsp.dev/jsonrpc2"
	"go.lsp.dev/protocol"
	"go.lsp.dev/uri"
)

type state int

const (
	stateNew      state = iota // before initialize
	stateStarting              // initialized, before the initialized notification
	stateReady
	stateShutdown // after shutdown, before exit
)

// server implements the protocol methods the server supports. Every other
// method is answered "method not found" by the embedded UnimplementedServer, and
// no capability is advertised for it.
type server struct {
	// lastRejected is the exceptions-file error last shown to the user.
	rejectedMu   sync.Mutex
	lastRejected string

	protocol.UnimplementedServer

	scan           func(ctx context.Context, paths []string) (scanFindings, error)
	fix            fixPlanner
	debounce       time.Duration
	scanOnChange   bool
	exceptionsPath string

	docs *documentStore

	mu                            sync.Mutex
	state                         state
	roots                         []string
	supportsDocumentChanges       bool
	supportsCreateFile            bool
	supportsResolveCodeActionEdit bool
	coord                         *coordinator
	stop                          context.CancelFunc // ends the coordinator

	// life is the context of the session, which carries the client; the
	// coordinator's lifetime is derived from it, not from a request's.
	life context.Context

	exit chan int // receives the exit code once, on exit
}

func newServer(scan func(context.Context, []string) (scanFindings, error), debounce time.Duration) *server {
	return &server{
		scan:     scan,
		debounce: debounce,
		docs:     newDocumentStore(),
		exit:     make(chan int, 1),
	}
}

// supported are the methods the server implements. A request for any other is
// answered "method not found" and a notification of any other is dropped, before
// its parameters are looked at: the server does not pretend to handle a method it
// does not implement.
var supported = map[string]bool{
	protocol.MethodInitialize:                         true,
	protocol.MethodInitialized:                        true,
	protocol.MethodShutdown:                           true,
	protocol.MethodExit:                               true,
	protocol.MethodTextDocumentDidOpen:                true,
	protocol.MethodTextDocumentDidChange:              true,
	protocol.MethodTextDocumentDidSave:                true,
	protocol.MethodTextDocumentDidClose:               true,
	protocol.MethodTextDocumentHover:                  true,
	protocol.MethodTextDocumentCodeAction:             true,
	protocol.MethodCodeActionResolve:                  true,
	protocol.MethodWorkspaceDidChangeWorkspaceFolders: true,
	protocol.MethodWorkspaceDidChangeConfiguration:    true,
	protocol.MethodWorkspaceDidChangeWatchedFiles:     true,
	protocol.MethodSetTrace:                           true,
	protocol.MethodCancelRequest:                      true,
}

// handler is the handler of the connection: the protocol's dispatch, with the
// session's lifecycle and the error codes the specification asks for.
//
// Messages are handled one at a time, in the order they arrive. A notification
// that opens, changes, saves or closes a document is meaningless if it overtakes
// another, so none is handled concurrently.
func (s *server) handler() jsonrpc2.Handler {
	dispatch := protocol.ServerHandler(s, jsonrpc2.MethodNotFoundHandler)
	return func(ctx context.Context, req *jsonrpc2.Request) (any, error) {
		method := req.Method()
		if !supported[method] {
			return jsonrpc2.MethodNotFoundHandler(ctx, req)
		}
		if method == protocol.MethodCancelRequest {
			// Requests are answered synchronously; accept $/cancelRequest cleanly
			// so editors like Neovim and Zed do not receive method-not-found noise.
			return nil, nil
		}
		if req.IsCall() && method != protocol.MethodInitialize {
			s.mu.Lock()
			st := s.state
			s.mu.Unlock()
			switch st {
			case stateNew, stateStarting:
				return nil, notInitialized()
			case stateShutdown:
				return nil, jsonrpc2.NewError(jsonrpc2.InvalidRequest, "the server is shut down: only exit is accepted")
			}
		}
		if method == protocol.MethodTextDocumentDidOpen {
			ctx = withClientDocumentURI(ctx, req.Params())
		}
		result, err := dispatch(ctx, req)
		if err != nil && !req.IsCall() {
			// A notification has no response to carry an error, and one returned
			// from its handler would end the connection. It is logged, and the
			// session goes on.
			logger.L().Warning("a notification could not be handled", helpers.String("method", method), helpers.Error(err))
			return nil, nil
		}
		if errors.Is(err, jsonrpc2.ErrParse) {
			// The frame was valid JSON; it is the parameters that could not be read.
			return nil, jsonrpc2.Errorf(jsonrpc2.InvalidParams, "invalid parameters for %s: %v", method, err)
		}
		return result, err
	}
}

// clientDocumentURIKey carries textDocument.uri of a didOpen exactly as the
// client sent it.
type clientDocumentURIKey struct{}

// withClientDocumentURI keeps the document URI of a didOpen as the client wrote
// it. go.lsp.dev/uri rewrites every URI it decodes into VS Code's form ("@"
// becomes "%40", "file:///C:/" becomes "file:///c%3A/"), and a client that uses
// another form would not recognize the diagnostics and edits sent back for it.
// The LSP specification asks each side to answer in the form the other uses.
func withClientDocumentURI(ctx context.Context, params []byte) context.Context {
	var p struct {
		TextDocument struct {
			URI string `json:"uri"`
		} `json:"textDocument"`
	}
	if json.Unmarshal(params, &p) != nil || p.TextDocument.URI == "" {
		return ctx
	}
	return context.WithValue(ctx, clientDocumentURIKey{}, p.TextDocument.URI)
}

// clientDocumentURI is the URI to publish for a document the client opened as
// decoded: the client's own spelling of it when that names the same document.
func clientDocumentURI(ctx context.Context, decoded uri.URI) string {
	raw, _ := ctx.Value(clientDocumentURIKey{}).(string)
	if raw == "" {
		return string(decoded)
	}
	if parsed, err := uri.Parse(raw); err != nil || parsed != decoded {
		return string(decoded)
	}
	return raw
}

func notInitialized() error {
	return jsonrpc2.NewError(jsonrpc2.ServerNotInitialized, "the server is not initialized")
}

func (s *server) Initialize(_ context.Context, params *protocol.InitializeParams) (*protocol.InitializeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateNew {
		return nil, jsonrpc2.NewError(jsonrpc2.InvalidRequest, "the server is already initialized")
	}
	s.roots = workspaceRoots(params)
	s.supportsDocumentChanges = clientSupportsDocumentChanges(params)
	s.supportsCreateFile = clientSupportsCreateFile(params)
	s.supportsResolveCodeActionEdit = clientSupportsResolveCodeActionEdit(params)
	s.state = stateStarting

	save := protocol.Boolean(true) // a save is reported, without its text
	full := protocol.TextDocumentSyncKindFull
	open := true
	hover := protocol.Boolean(true)
	resolveProvider := true
	foldersSupported := true
	return &protocol.InitializeResult{
		Capabilities: protocol.ServerCapabilities{
			TextDocumentSync: &protocol.TextDocumentSyncOptions{
				OpenClose: &open,
				Change:    &full,
				Save:      save,
			},
			HoverProvider: hover,
			CodeActionProvider: &protocol.CodeActionOptions{
				CodeActionKinds: []protocol.CodeActionKind{
					codeActionKindQuickFixKubescape,
					codeActionKindSourceFixAllKubescape,
				},
				ResolveProvider: &resolveProvider,
			},
			Workspace: &protocol.WorkspaceOptions{
				WorkspaceFolders: &protocol.WorkspaceFoldersServerCapabilities{
					Supported:           &foldersSupported,
					ChangeNotifications: protocol.Boolean(true),
				},
			},
		},
		ServerInfo: protocol.ServerInfo{Name: "kubescape"},
	}, nil
}

// workspaceRoots are the folders the client opened, from workspaceFolders or,
// failing that, rootUri. Only local folders can be scanned.
func workspaceRoots(params *protocol.InitializeParams) []string {
	if params == nil {
		return nil
	}
	var roots []string
	if folders, ok := params.WorkspaceFolders.Get(); ok {
		for _, f := range folders {
			if p, err := pathFromURI(string(f.URI)); err == nil {
				roots = append(roots, p)
			}
		}
	}
	// rootUri is deprecated, and is what clients that predate workspaceFolders
	// send.
	if rootURI := params.RootURI; len(roots) == 0 && rootURI != nil { //nolint:staticcheck // see above
		if p, err := pathFromURI(string(*rootURI)); err == nil {
			roots = append(roots, p)
		}
	}
	// rootPath is an older fallback used by minimal clients when neither
	// workspaceFolders nor rootUri is set.
	if len(roots) == 0 {
		if rootPath, ok := params.RootPath.Get(); ok && rootPath != "" { //nolint:staticcheck // legacy client fallback
			roots = append(roots, rootPath)
		}
	}
	return roots
}

// clientSupportsDocumentChanges reports whether the client explicitly
// advertised support for versioned WorkspaceEdit.documentChanges. Per LSP 3.17,
// clients that omit workspaceEdit.documentChanges or set it to false only
// support plain WorkspaceEdit.changes.
func clientSupportsDocumentChanges(params *protocol.InitializeParams) bool {
	if params == nil || params.Capabilities.Workspace == nil || params.Capabilities.Workspace.WorkspaceEdit == nil {
		return false
	}
	if dc := params.Capabilities.Workspace.WorkspaceEdit.DocumentChanges; dc != nil {
		return *dc
	}
	return false
}

func (s *server) useDocumentChanges() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.supportsDocumentChanges
}

func clientSupportsCreateFile(params *protocol.InitializeParams) bool {
	if params == nil || params.Capabilities.Workspace == nil || params.Capabilities.Workspace.WorkspaceEdit == nil {
		return false
	}
	return slices.Contains(params.Capabilities.Workspace.WorkspaceEdit.ResourceOperations, protocol.ResourceOperationKindCreate)
}

func (s *server) canCreateFiles() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.supportsCreateFile
}

func clientSupportsResolveCodeActionEdit(params *protocol.InitializeParams) bool {
	if params == nil || params.Capabilities.TextDocument == nil || params.Capabilities.TextDocument.CodeAction == nil {
		return false
	}
	ca := params.Capabilities.TextDocument.CodeAction
	if ca.DataSupport == nil || !*ca.DataSupport {
		return false
	}
	return slices.Contains(ca.ResolveSupport.Properties, "edit")
}

func (s *server) canResolveCodeActionEdit() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.supportsResolveCodeActionEdit
}

func (s *server) isExceptionsPath(path string) bool {
	if s.exceptionsPath == "" || path == "" {
		return false
	}
	return canonicalKey(path) == canonicalKey(s.exceptionsPath)
}

func (s *server) Initialized(context.Context, *protocol.InitializedParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateStarting {
		return nil
	}
	// A request's context ends with the request; the coordinator lives as long as
	// the session.
	life, cancel := context.WithCancel(s.life)
	client, ok := protocol.ClientFromContext(life)
	if !ok {
		cancel()
		return errors.New("no client to publish diagnostics to")
	}
	s.coord = newCoordinator(s.docs, s.roots, s.scan, client.PublishDiagnostics)
	s.coord.notify = client.ShowMessage
	s.coord.scanOnChange = s.scanOnChange
	s.coord.exceptionsPath = s.exceptionsPath
	if s.debounce > 0 {
		s.coord.debounce = s.debounce
	}
	s.stop = cancel
	s.coord.start(life)
	s.state = stateReady
	return nil
}

// ready returns the coordinator if the server is initialized and not shut down.
func (s *server) ready() *coordinator {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateReady {
		return nil
	}
	return s.coord
}

func (s *server) Shutdown(context.Context) error {
	s.mu.Lock()
	switch s.state {
	case stateNew, stateStarting:
		s.mu.Unlock()
		return notInitialized()
	case stateShutdown:
		s.mu.Unlock()
		return jsonrpc2.NewError(jsonrpc2.InvalidRequest, "the server is already shut down")
	}
	s.state = stateShutdown
	stop, coord := s.stop, s.coord
	s.mu.Unlock()

	// Scans in progress are cancelled, and nothing is published after this.
	stop()
	coord.stop()
	return nil
}

// Exit ends the session: with code 0 after a shutdown, 1 without one.
func (s *server) Exit(context.Context) error {
	s.mu.Lock()
	code := 1
	if s.state == stateShutdown {
		code = 0
	}
	s.mu.Unlock()
	select {
	case s.exit <- code:
	default:
	}
	return nil
}

var didOpenBeforeReverifyHook func(path string)

func (s *server) DidOpen(ctx context.Context, params *protocol.DidOpenTextDocumentParams) error {
	if s.ready() == nil {
		return nil
	}
	item := params.TextDocument
	path, err := pathFromURI(string(item.URI))
	if err != nil {
		logger.L().Debug("ignoring a document that is not a local file", helpers.String("uri", string(item.URI)), helpers.Error(err))
		return nil
	}
	// A document can open with changes that aren't saved yet, as when an editor
	// restores one after a restart. Its lines aren't the file's, so it is left
	// as it is until it is saved, like a document changed since its last save.
	dirty := !matchesDisk(path, item.Text)
	s.docs.openWithText(clientDocumentURI(ctx, item.URI), path, item.Text, item.Version, dirty)
	if didOpenBeforeReverifyHook != nil {
		didOpenBeforeReverifyHook(path)
	}
	// If an external process wrote to the file on disk between the initial disk
	// comparison and registration, re-verify and mark the document dirty so it
	// is not left observed as clean while differing from disk.
	if !dirty && !matchesDisk(path, item.Text) {
		s.docs.changeWithText(path, item.Text, item.Version)
		dirty = true
	}
	if s.isExceptionsPath(path) {
		// If the opened buffer differs from disk (initially or on reverify),
		// its original save encoding cannot be inferred safely from disk; mark
		// it unknown so size checks bound both UTF-8 and UTF-16 on save.
		if dirty {
			s.docs.setExceptionsEncoding(path, encodingUnknown, false)
		} else {
			enc, utf8BOM, err := probeExceptionsEncoding(s.exceptionsPath)
			if err != nil {
				enc = encodingUnknown
				utf8BOM = false
			}
			s.docs.setExceptionsEncoding(path, enc, utf8BOM)
		}
	}
	return nil
}

// matchesDisk reports whether text is what the file at path holds. A byte order
// mark, which editors leave out of the text they send, and Windows line endings
// don't count as differences. A UTF-16 file is compared as the decoded text the
// editor sends.
func matchesDisk(path, text string) bool {
	data, err := readBounded(path)
	if err != nil {
		return false
	}
	if data, err = textencoding.DecodeUTF16(data); err != nil {
		return false
	}
	return normalizeTextForDiskCompare(string(data)) == normalizeTextForDiskCompare(text)
}

func normalizeTextForDiskCompare(s string) string {
	return strings.ReplaceAll(strings.TrimPrefix(s, "\ufeff"), "\r\n", "\n")
}

func (s *server) DidChange(_ context.Context, params *protocol.DidChangeTextDocumentParams) error {
	coord := s.ready()
	if coord == nil || params == nil {
		return nil
	}
	path, err := pathFromURI(string(params.TextDocument.URI))
	if err != nil {
		return nil
	}
	text, hasText := latestChangeText(params.ContentChanges)
	if !hasText {
		if existing, ok := s.docs.get(path); ok {
			text = existing.text
		}
	}
	if s.docs.changeWithText(path, text, params.TextDocument.Version) && s.scanOnChange {
		if d, ok := s.docs.get(path); ok {
			coord.changed(d)
		}
	}
	return nil
}

func latestChangeText(changes []protocol.TextDocumentContentChangeEvent) (string, bool) {
	if len(changes) == 0 {
		return "", false
	}
	last := changes[len(changes)-1]
	switch c := last.(type) {
	case *protocol.TextDocumentContentChangeWholeDocument:
		return c.Text, true
	case *protocol.TextDocumentContentChangePartial:
		return c.Text, true
	default:
		return "", false
	}
}

func (s *server) DidSave(_ context.Context, params *protocol.DidSaveTextDocumentParams) error {
	coord := s.ready()
	if coord == nil || params == nil {
		return nil
	}
	path, err := pathFromURI(string(params.TextDocument.URI))
	if err != nil {
		return nil
	}
	if s.isExceptionsPath(path) {
		savedMatchesDisk := false
		if params.Text != nil {
			_, savedMatchesDisk = s.docs.savedWithText(path, params.Text)
		} else {
			data, readErr := readBounded(path)
			if readErr == nil {
				if decoded, decErr := textencoding.DecodeUTF16(data); decErr == nil {
					_, _, savedMatchesDisk = s.docs.savedWithDiskCheck(path, string(decoded), true)
				} else {
					// Disk holds undecodable bytes (for example UTF-32LE or invalid UTF-16);
					// keep the open buffer dirty and preserve its unverified encoding state.
					s.docs.markDirty(path)
				}
			} else {
				_, _, savedMatchesDisk = s.docs.savedWithDiskCheck(path, "", false)
			}
		}
		if savedMatchesDisk {
			enc, utf8BOM, err := probeExceptionsEncoding(s.exceptionsPath)
			if err != nil {
				enc = encodingUnknown
				utf8BOM = false
			}
			s.docs.setExceptionsEncoding(path, enc, utf8BOM)
		}
		coord.exceptionsChanged()
		return nil
	}
	if params.Text != nil {
		if d, open := s.docs.savedWithText(path, params.Text); open {
			coord.saved(d)
		}
		return nil
	}
	data, err := readBounded(path)
	if err == nil {
		// Keep malformed UTF-16 as raw bytes so it cannot match editor text.
		if decoded, decodeErr := textencoding.DecodeUTF16(data); decodeErr == nil {
			data = decoded
		}
	}
	if d, open, matches := s.docs.savedWithDiskCheck(path, string(data), err == nil); open {
		if matches {
			coord.saved(d)
		} else {
			coord.diskMismatch(d)
		}
	}
	return nil
}

func (s *server) DidClose(_ context.Context, params *protocol.DidCloseTextDocumentParams) error {
	coord := s.ready()
	if coord == nil {
		return nil
	}
	path, err := pathFromURI(string(params.TextDocument.URI))
	if err != nil {
		return nil
	}
	if d, open := s.docs.close(path); open {
		coord.closed(d)
	}
	return nil
}

func (s *server) DidChangeWorkspaceFolders(_ context.Context, params *protocol.DidChangeWorkspaceFoldersParams) error {
	coord := s.ready()
	if coord == nil || params == nil {
		return nil
	}
	var added, removed []string
	for _, f := range params.Event.Added {
		if p, err := pathFromURI(string(f.URI)); err == nil {
			added = append(added, p)
		}
	}
	for _, f := range params.Event.Removed {
		if p, err := pathFromURI(string(f.URI)); err == nil {
			removed = append(removed, p)
		}
	}
	coord.updateRoots(added, removed)
	return nil
}

func (s *server) DidChangeConfiguration(_ context.Context, _ *protocol.DidChangeConfigurationParams) error {
	return nil
}

func (s *server) DidChangeWatchedFiles(_ context.Context, params *protocol.DidChangeWatchedFilesParams) error {
	coord := s.ready()
	if coord == nil || params == nil || s.exceptionsPath == "" {
		return nil
	}
	for _, change := range params.Changes {
		if p, err := pathFromURI(string(change.URI)); err == nil && s.isExceptionsPath(p) {
			coord.exceptionsChanged()
			break
		}
	}
	return nil
}

func (s *server) SetTrace(_ context.Context, _ *protocol.SetTraceParams) error {
	return nil
}

// close ends the coordinator, if it was started. It is safe to call twice.
func (s *server) close() {
	s.mu.Lock()
	stop, coord := s.stop, s.coord
	s.mu.Unlock()
	if stop != nil {
		stop()
		coord.stop()
	}
}
