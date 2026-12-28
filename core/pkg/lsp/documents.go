package lsp

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// document is what the server knows of an open text document, including its
// latest in-memory text so hover, code actions, and optional live-buffer scans
// can inspect the exact version the editor holds.
type document struct {
	uri                string // as the client sent it, used when publishing
	path               string
	text               string
	version            int32
	dirty              bool // changed in the editor since it was last saved
	openID             uint64
	exceptionsEncoding exceptionsEncoding
	exceptionsUTF8BOM  bool
}

// documentStore tracks the open documents. It is safe for concurrent use.
type documentStore struct {
	mu     sync.Mutex
	nextID uint64
	docs   map[string]document // by pathKey
}

func newDocumentStore() *documentStore {
	return &documentStore{docs: make(map[string]document)}
}

// pathKey is how paths are compared: Windows and macOS file systems are, by
// default, case insensitive.
func pathKey(path string) string {
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(path)
	}
	return path
}

func (s *documentStore) open(uri, path string, version int32, dirty bool) {
	s.openWithText(uri, path, "", version, dirty)
}

func (s *documentStore) openWithText(uri, path, text string, version int32, dirty bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	s.docs[pathKey(path)] = document{uri: uri, path: path, text: text, version: version, dirty: dirty, openID: s.nextID}
}

// change records a new version and marks the document dirty. It reports whether
// the document is open.
func (s *documentStore) change(path string, version int32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	if !ok {
		return false
	}
	d.version, d.dirty = version, true
	s.docs[pathKey(path)] = d
	return true
}

func (s *documentStore) changeWithText(path, text string, version int32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	if !ok {
		return false
	}
	d.text, d.version, d.dirty = text, version, true
	s.docs[pathKey(path)] = d
	return true
}

// saved marks the document as matching the disk and returns it.
func (s *documentStore) saved(path string) (document, bool) {
	return s.savedWithText(path, nil)
}

// savedWithText marks the document as matching the disk and returns it. When text
// is non-nil (for example from didSave.text), it replaces the stored buffer.
func (s *documentStore) savedWithText(path string, text *string) (document, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	if !ok {
		return document{}, false
	}
	if text != nil {
		d.text = *text
	}
	d.dirty = false
	s.docs[pathKey(path)] = d
	return d, true
}

// savedWithDiskCheck handles didSave when the client omitted text. If diskOK is
// true and diskText differs from the synchronized editor buffer (for example due
// to an external formatter), the editor buffer and version are preserved and
// marked dirty so disk-based results are not applied against the wrong text.
func (s *documentStore) savedWithDiskCheck(path, diskText string, diskOK bool) (document, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	if !ok {
		return document{}, false, false
	}
	if diskOK && normalizeTextForDiskCompare(diskText) != normalizeTextForDiskCompare(d.text) {
		d.dirty = true
		s.docs[pathKey(path)] = d
		return d, true, false
	}
	d.dirty = false
	s.docs[pathKey(path)] = d
	return d, true, true
}

func (s *documentStore) markDirty(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	if !ok {
		return
	}
	d.dirty = true
	s.docs[pathKey(path)] = d
}

func (s *documentStore) setExceptionsEncoding(path string, enc exceptionsEncoding, utf8BOM bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	if !ok {
		return
	}
	d.exceptionsEncoding = enc
	d.exceptionsUTF8BOM = utf8BOM
	s.docs[pathKey(path)] = d
}

// close forgets the document and returns it.
func (s *documentStore) close(path string) (document, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	delete(s.docs, pathKey(path))
	return d, ok
}

func (s *documentStore) get(path string) (document, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.docs[pathKey(path)]
	return d, ok
}

// getByCanonical looks up an open document by lexical path first, and if not
// found, matches any open document whose path resolves to the same canonical
// (symlink-resolved) path. When multiple aliases are open, the most recently
// opened buffer is returned deterministically.
func (s *documentStore) getByCanonical(path string) (document, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.docs[pathKey(path)]; ok {
		return d, true
	}
	target := canonicalKey(path)
	var matched document
	found := false
	for _, d := range s.docs {
		if canonicalKey(d.path) == target {
			if !found || d.openID > matched.openID {
				matched = d
				found = true
			}
		}
	}
	return matched, found
}

// snapshot returns the open documents.
func (s *documentStore) snapshot() []document {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]document, 0, len(s.docs))
	for _, d := range s.docs {
		out = append(out, d)
	}
	return out
}

// existing returns the paths that name something on disk.
func existing(paths []string) []string {
	var out []string
	for _, p := range paths {
		if fileExists(p) {
			out = append(out, p)
		}
	}
	return out
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
