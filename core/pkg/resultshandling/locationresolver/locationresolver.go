package locationresolver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/olmbundle"
	"github.com/kubescape/kubescape/v4/core/pkg/openshifttemplate"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/kubescape/v4/internal/jsonstream"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/mikefarah/yq/v4/pkg/yqlib"
	"go.yaml.in/yaml/v4"
)

const (
	// defaultMaxFileSize bounds manifest files parsed from disk (32 MiB), preventing
	// uncontrolled memory allocation from oversized inputs or decompression bombs (CWE-400).
	defaultMaxFileSize = filesizelimit.DefaultMaxFileSize
	maxFileSizeEnvVar  = filesizelimit.MaxFileSizeEnvVar
)

var (
	// ErrManifestNotRegular is returned when a manifest file is not a regular file (e.g. FIFO, directory, device).
	ErrManifestNotRegular = errors.New("manifest is not a regular file")
	// ErrManifestTooLarge is returned when a manifest file exceeds the maximum allowed size limit.
	ErrManifestTooLarge = errors.New("manifest exceeds maximum size limit")
)

// getMaxFileSize returns the maximum allowed size in bytes for a manifest file,
// configurable via KUBESCAPE_MAX_FILE_SIZE, defaulting to defaultMaxFileSize (32 MiB).
// math.MaxInt64 is rejected to avoid integer overflow in limit+1 calculations.
func getMaxFileSize() int64 {
	return filesizelimit.GetMaxFileSize()
}

func openManifestFile(path string) (*os.File, error) {
	cleanPath := filepath.Clean(path)
	preStat, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}
	if preStat.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrManifestNotRegular)
	}
	if !preStat.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrManifestNotRegular, path)
	}

	file, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrManifestNotRegular)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("%w: %q", ErrManifestNotRegular, path)
	}
	return file, nil
}

// PathLocationResolver finds where in a manifest a rule's path points. It
// decodes every document in the file once and resolves paths against a chosen
// document by index.
//
// It resolves any path a rule emits - fix, review, delete or failed - which is
// why it is no longer named for fix paths alone. SARIF's related locations
// already sent review paths through it before the rename.
type PathLocationResolver struct {
	yqlibEvaluator yqlib.Evaluator
	yamlPath       string
	yamlNodes      []*yqlib.CandidateNode
	identityOnce   sync.Once
	identities     map[[2]string][]documentIdentity
	// workloadDocuments maps the index the scanner gives a workload to where
	// it is in yamlNodes; see IndexedByWorkload.
	workloadDocuments []WorkloadDocument
	// unmatched is why an indexed file's workloads couldn't be matched to its
	// documents. Its workloads then have no location rather than another's.
	unmatched error
	// asRead holds, by document index, a copy of a document taken before the
	// first path was resolved in it. yq creates the missing nodes of a path it
	// traverses, so resolving a field a document lacks adds it, empty, to
	// yamlNodes; RawDocument reads the copy to return the document as read.
	asReadMu sync.Mutex
	asRead   map[int]*yqlib.CandidateNode
	// decoded holds, by document index, what decodeDocument returned, so that
	// a List is not decoded again for each of its items. asReadMu guards it.
	decoded map[int]decodedDocument
}

// Option configures a PathLocationResolver.
type Option func(l *PathLocationResolver, data []byte)

// WorkloadDocument is where a workload the scanner read from a file is. It is
// an alias of an unnamed type so that cautils, which this package's tests
// import, can return it without importing this package.
type WorkloadDocument = struct {
	// Document is the position of the workload's document in the file, or -1
	// when it isn't known.
	Document int
	// Items leads from the document to a workload that is an item of a List
	// or a YAML list: at each level, its index in the List's items or in the
	// sequence. For an object that a ClusterServiceVersion installs, the
	// olmbundle.Object.Position of its entry follows. It is empty for a workload
	// that is a whole document.
	Items []int
}

// IndexedByWorkload makes ResolveLocation take the index the scanner gives a
// workload ("<path>:<n>") rather than a document's position in the file. The two
// differ once a document yields no workload, such as an empty or comment-only
// one, or several, as a List does. workloadDocuments maps one to the other for
// the file's content; cautils.WorkloadDocuments is the scanner's own mapping.
func IndexedByWorkload(workloadDocuments func(data []byte) ([]WorkloadDocument, error)) Option {
	return func(l *PathLocationResolver, data []byte) {
		l.workloadDocuments, l.unmatched = workloadDocuments(data)
	}
}

// FixPathLocationResolver is the resolver's previous name, kept so code
// importing this package keeps compiling.
//
// Deprecated: use PathLocationResolver.
type FixPathLocationResolver = PathLocationResolver

// NewFixPathLocationResolver is the constructor's previous name.
//
// Deprecated: use NewPathLocationResolver.
func NewFixPathLocationResolver(yamlPath string) (*PathLocationResolver, error) {
	return NewPathLocationResolver(yamlPath)
}

type Location struct {
	Line   int
	Column int
}

func NewPathLocationResolver(yamlPath string, opts ...Option) (*PathLocationResolver, error) {
	data, err := ReadManifest(yamlPath)
	if err != nil {
		return nil, err
	}
	return NewPathLocationResolverFromBytes(yamlPath, data, opts...)
}

// ReadManifest reads a bounded regular file for location resolution.
func ReadManifest(yamlPath string) ([]byte, error) {
	file, err := openManifestFile(yamlPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	limit := getMaxFileSize()
	info, err := file.Stat()
	if err == nil && info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, yamlPath, limit)
	}

	readLimit := limit
	if readLimit < math.MaxInt64 {
		readLimit++
	}

	data, err := io.ReadAll(io.LimitReader(file, readLimit))
	if err != nil {
		return nil, fmt.Errorf("error reading manifest %s: %w", yamlPath, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrManifestTooLarge, yamlPath, limit)
	}
	return data, nil
}

// NewPathLocationResolverFromBytes resolves against the exact bytes the caller
// validated, without reopening a path that may have changed.
func NewPathLocationResolverFromBytes(yamlPath string, data []byte, opts ...Option) (*PathLocationResolver, error) {
	var err error
	// The scanner reads a UTF-16 file as text, so the same is done here: the
	// JSON stream check below looks for "{" in the raw bytes.
	if data, err = textencoding.DecodeUTF16(data); err != nil {
		return nil, fmt.Errorf("error reading manifest %s: %w", yamlPath, err)
	}

	// Leading-content preprocessing swallows leading "---" markers, which would
	// renumber the documents relative to the raw file.
	prefs := yqlib.ConfiguredYamlPreferences
	prefs.LeadingContentPreProcessing = false

	var yamlNodes []*yqlib.CandidateNode
	// The scanner reads JSON objects written one after another as one document
	// each. As a whole they aren't YAML, so each is decoded on its own and its
	// positions are moved to where it is in the file.
	if objects, _ := jsonstream.Objects(data); len(objects) > 1 {
		for _, object := range objects {
			nodes, err := decodeYAMLDocuments(prefs, object.Data)
			if err != nil {
				return nil, err
			}
			lines := newDecoderLines(object)
			for _, node := range nodes {
				moveNode(node, lines)
			}
			yamlNodes = append(yamlNodes, nodes...)
		}
	} else if yamlNodes, err = decodeYAMLDocuments(prefs, data); err != nil {
		return nil, err
	}

	evaluator := yqlib.NewAllAtOnceEvaluator()
	yqlib.GetLogger().SetLevel(slog.LevelError)

	resolver := &PathLocationResolver{
		yamlPath:       yamlPath,
		yqlibEvaluator: evaluator,
		yamlNodes:      yamlNodes,
	}
	for _, opt := range opts {
		opt(resolver, data)
	}
	return resolver, nil
}

func decodeYAMLDocuments(prefs yqlib.YamlPreferences, data []byte) ([]*yqlib.CandidateNode, error) {
	yamlDecoder := yqlib.NewYamlDecoder(prefs)
	if err := yamlDecoder.Init(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	yamlNodes := make([]*yqlib.CandidateNode, 0)
	for {
		yamlNode, err := yamlDecoder.Decode()
		if errors.Is(err, io.EOF) {
			return yamlNodes, nil
		} else if err != nil {
			return nil, err
		}
		yamlNode.EvaluateTogether = true
		yamlNodes = append(yamlNodes, yamlNode)
	}
}

// decoderLines maps the lines of an object, as the YAML decoder counts them, to
// where they start in the file. The decoder also breaks lines at U+0085, U+2028
// and U+2029, even inside a string, while a line of the file (for LSP and
// SARIF) ends only at "\n", "\r\n" or "\r". Every line break of the file is one
// for the decoder too, so a decoder line never spans two file lines.
//
// Only the lines that start after one of those three characters are kept. Any
// other line starts at column 1 of the next file line, or where the object
// starts for the first one, so blank lines take no memory.
type decoderLines struct {
	// line and column are where the object starts in the file. count is how
	// many lines the decoder sees in it.
	line, column, count int
	// unicodeBreaks are the decoder lines that start after U+0085, U+2028 or
	// U+2029, in order.
	unicodeBreaks []unicodeBreak
}

type unicodeBreak struct{ line, column int }

func newDecoderLines(object jsonstream.Object) decoderLines {
	lines := decoderLines{line: object.Line, column: object.Column, count: 1}
	column := object.Column
	data := object.Data
	for i := 0; i < len(data); {
		if b := data[i]; b < utf8.RuneSelf {
			i++
			if b == '\r' || b == '\n' {
				if b == '\r' && i < len(data) && data[i] == '\n' {
					i++
				}
				lines.count++
				column = 1
			} else {
				column++
			}
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		i += size
		column++
		if r == '\u0085' || r == '\u2028' || r == '\u2029' {
			lines.count++
			lines.unicodeBreaks = append(lines.unicodeBreaks, unicodeBreak{lines.count, column})
		}
	}
	return lines
}

// start returns where in the file decoder line n starts.
func (l decoderLines) start(n int) (line, column int) {
	// The Unicode breaks up to line n start decoder lines but not file lines.
	k := sort.Search(len(l.unicodeBreaks), func(i int) bool { return l.unicodeBreaks[i].line > n })
	line = l.line + n - 1 - k
	switch {
	case k > 0 && l.unicodeBreaks[k-1].line == n:
		return line, l.unicodeBreaks[k-1].column
	case n == 1:
		return line, l.column
	default:
		return line, 1
	}
}

// moveNode moves the positions of a node decoded from an object on its own to
// where it is in the file.
func moveNode(node *yqlib.CandidateNode, lines decoderLines) {
	if node.Line > 0 && node.Line <= lines.count {
		line, column := lines.start(node.Line)
		node.Line, node.Column = line, column+node.Column-1
	}
	for _, child := range node.Content {
		moveNode(child, lines)
	}
}

// ResolveLocation returns where in the manifest the given path points.
//
// A path whose field is absent is the normal case rather than an error: a fix
// path routinely names a field that has to be *added*. Resolution then walks
// back up a segment at a time until something exists, so the caller is pointed
// at the enclosing block. A path that resolves to nothing at all yields the
// zero Location, which callers read as "no line".
//
// With IndexedByWorkload, nodeIndex is the index the scanner gives the workload
// ("<path>:<n>"), and names its document even when an empty, comment-only or
// non-Kubernetes document comes before it. For a workload inside a List or a
// YAML list, path is resolved in its item. A workload that can't be placed has
// no location, nor has one of a file whose workloads can't be matched to its
// documents. Otherwise, and in a file without workloads, nodeIndex is the
// document's position in the file.
func (l *PathLocationResolver) ResolveLocation(path string, nodeIndex int) (Location, error) {
	location, _, err := l.ResolveLocationWithPrecision(path, nodeIndex)
	return location, err
}

// ResolveLocationWithPrecision also reports whether the location belongs to the
// requested field. An ancestor or alias location can still guide the reader.
func (l *PathLocationResolver) ResolveLocationWithPrecision(path string, nodeIndex int) (Location, bool, error) {
	if l.unmatched != nil {
		return Location{}, false, l.unmatched
	}
	if len(l.workloadDocuments) > 0 {
		if nodeIndex < 0 || nodeIndex >= len(l.workloadDocuments) {
			return Location{}, false, fmt.Errorf("workload index [%d] out of range [%d]", nodeIndex, len(l.workloadDocuments))
		}
		workload := l.workloadDocuments[nodeIndex]
		if workload.Document < 0 || workload.Document >= len(l.yamlNodes) {
			return Location{}, false, fmt.Errorf("workload [%d] can't be placed in the file", nodeIndex)
		}
		l.keepAsRead(workload.Document)
		item, section := listItem(l.yamlNodes[workload.Document], workload.Items)
		if item == nil {
			return Location{}, false, fmt.Errorf("workload [%d] can't be placed in the file", nodeIndex)
		}
		if section >= 0 {
			path = olmbundle.SourcePath(section, path)
		}
		return l.resolveIn(path, item)
	}
	if nodeIndex < 0 || nodeIndex >= len(l.yamlNodes) {
		return Location{}, false, fmt.Errorf("node index [%d] out of range [%d]", nodeIndex, len(l.yamlNodes))
	}
	l.keepAsRead(nodeIndex)
	return l.resolveIn(path, l.yamlNodes[nodeIndex])
}

// listItem follows items from a document to the item of a List or YAML list
// it names, or returns nil if the document has no such item. For an entry of a
// ClusterServiceVersion, it also returns the section it is in, otherwise -1.
func listItem(node *yqlib.CandidateNode, items []int) (*yqlib.CandidateNode, int) {
	section := -1
	kind := "" // of node, which an item of a typed list can leave out
	for len(items) > 0 {
		node = unalias(node)
		if keys := installedListPath(node, items); keys != nil {
			for _, key := range keys {
				if node = unalias(mappingValue(node, key)); node == nil || (node.Kind != yqlib.MappingNode && node.Kind != yqlib.SequenceNode) {
					return nil, -1
				}
			}
			section, items = items[0], items[1:]
		} else if node.Kind == yqlib.MappingNode {
			field := "items"
			kind = typeField(node, "kind", kind)
			if kind == openshifttemplate.Kind {
				field, kind = openshifttemplate.ObjectsField, ""
			}
			kind = strings.TrimSuffix(kind, "List")
			if node = unalias(mappingValue(node, field)); node == nil {
				return nil, -1
			}
		}
		i := items[0]
		if node.Kind != yqlib.SequenceNode || i < 0 || i >= len(node.Content) {
			return nil, -1
		}
		node, items = node.Content[i], items[1:]
	}
	return node, section
}

// installedListPath returns the keys that lead from a ClusterServiceVersion to
// the list that items starts with the number of, or nil for any other node.
func installedListPath(node *yqlib.CandidateNode, items []int) []string {
	if node.Kind != yqlib.MappingNode || len(items) < 2 {
		return nil
	}
	kind, apiVersion := unalias(mappingValue(node, "kind")), unalias(mappingValue(node, "apiVersion"))
	if kind == nil || apiVersion == nil || !olmbundle.Is(map[string]any{"kind": kind.Value, "apiVersion": apiVersion.Value}) {
		return nil
	}
	return olmbundle.SectionPath(items[0])
}

// typeField returns the kind or apiVersion of a mapping, or inherited if it has
// none.
func typeField(mapping *yqlib.CandidateNode, key, inherited string) string {
	if value := unalias(mappingValue(mapping, key)); value != nil && value.Tag != "!!null" && value.Value != "" {
		return value.Value
	}
	return inherited
}

// mappingValue returns the value of key in a mapping, or nil. As in YAML 1.1
// merges, which the loader applies, a key of the mapping itself comes first,
// then the mappings merged in with "<<", in their order. As in yaml.v3, only a
// "<<" with the merge tag merges: a quoted "<<" is an ordinary key.
func mappingValue(mapping *yqlib.CandidateNode, key string) *yqlib.CandidateNode {
	return mappingValueSeen(mapping, key, map[*yqlib.CandidateNode]bool{})
}

// mappingValueSeen is mappingValue that skips the mappings in seen. Each
// mapping is searched once, so a mapping that merges itself ends, and anchors
// that merge the same mapping on many paths stay linear.
func mappingValueSeen(mapping *yqlib.CandidateNode, key string, seen map[*yqlib.CandidateNode]bool) *yqlib.CandidateNode {
	if seen[mapping] {
		return nil
	}
	seen[mapping] = true
	var merged []*yqlib.CandidateNode
	for k := 0; k+1 < len(mapping.Content); k += 2 {
		switch name, value := mapping.Content[k], mapping.Content[k+1]; {
		case name.Value == key:
			return value
		case name.Value == "<<" && name.Tag == "!!merge":
			if value = unalias(value); value.Kind == yqlib.SequenceNode {
				merged = append(merged, value.Content...)
			} else {
				merged = append(merged, value)
			}
		}
	}
	for _, m := range merged {
		if m = unalias(m); m.Kind == yqlib.MappingNode {
			if value := mappingValueSeen(m, key, seen); value != nil {
				return value
			}
		}
	}
	return nil
}

// aliasBoundary follows segments from root and returns the node where the path
// leaves the nodes written for root: an alias, or a mapping whose key only
// comes from a "<<" merge. The rest of the path is written under the anchor,
// for another object, so its line would be that object's; and yq, following
// the path there, would add the missing nodes to the anchor. It returns nil if
// the path stays in root's own nodes or a segment is missing.
func aliasBoundary(root *yqlib.CandidateNode, segments []pathparse.Segment) *yqlib.CandidateNode {
	node := root
	for _, segment := range segments {
		if node.Kind == yqlib.AliasNode {
			return node
		}
		if node.Kind != yqlib.MappingNode {
			return nil
		}
		value := ownMappingValue(node, segment.Key)
		if value == nil {
			if mappingValue(node, segment.Key) != nil {
				return node
			}
			return nil
		}
		node = value
		if segment.Index >= 0 {
			if node.Kind == yqlib.AliasNode {
				return node
			}
			if node.Kind != yqlib.SequenceNode || segment.Index >= len(node.Content) {
				return nil
			}
			node = node.Content[segment.Index]
		}
	}
	if node.Kind == yqlib.AliasNode {
		return node
	}
	return nil
}

// ownMappingValue returns the value of key among the mapping's own keys, not
// the ones merged into it, or nil.
func ownMappingValue(mapping *yqlib.CandidateNode, key string) *yqlib.CandidateNode {
	for k := 0; k+1 < len(mapping.Content); k += 2 {
		if name := mapping.Content[k]; name.Value == key && !isMergeKey(name) {
			return mapping.Content[k+1]
		}
	}
	return nil
}

// isMergeKey reports whether name is a "<<" key with the merge tag.
func isMergeKey(name *yqlib.CandidateNode) bool {
	return name.Value == "<<" && name.Tag == "!!merge"
}

// ownPath follows segments through the keys root's mappings write themselves,
// as ownMappingValue reads them, and returns the node the path ends on, or nil
// if a segment is missing. merged reports whether a mapping on the way has a
// "<<" merge key: yq applies a merge over the keys written before it, so there
// it may find another object's node for the path.
func ownPath(root *yqlib.CandidateNode, segments []pathparse.Segment) (node *yqlib.CandidateNode, merged bool) {
	node = root
	for _, segment := range segments {
		if node.Kind != yqlib.MappingNode {
			return nil, merged
		}
		for k := 0; k+1 < len(node.Content); k += 2 {
			merged = merged || isMergeKey(node.Content[k])
		}
		if node = ownMappingValue(node, segment.Key); node == nil {
			return nil, merged
		}
		if segment.Index >= 0 {
			if node.Kind != yqlib.SequenceNode || segment.Index >= len(node.Content) {
				return nil, merged
			}
			node = node.Content[segment.Index]
		}
	}
	return node, merged
}

// unalias returns the node an alias stands for, or node itself.
func unalias(node *yqlib.CandidateNode) *yqlib.CandidateNode {
	if node != nil && node.Kind == yqlib.AliasNode && node.Alias != nil {
		return node.Alias
	}
	return node
}

// ResolveDocumentLocation resolves path in the document at docIndex (its position
// in yamlNodes, as returned by FindDocumentIndex) directly, without remapping through
// workloadDocuments.
func (l *PathLocationResolver) ResolveDocumentLocation(path string, docIndex int) (Location, error) {
	if docIndex < 0 || docIndex >= len(l.yamlNodes) {
		return Location{}, fmt.Errorf("document index [%d] out of range [%d]", docIndex, len(l.yamlNodes))
	}
	l.keepAsRead(docIndex)
	location, _, err := l.resolveIn(path, l.yamlNodes[docIndex])
	return location, err
}

// keepAsRead copies document docIndex, the first time a path is about to be
// resolved in it, for RawDocument.
func (l *PathLocationResolver) keepAsRead(docIndex int) {
	l.asReadMu.Lock()
	defer l.asReadMu.Unlock()
	if _, ok := l.asRead[docIndex]; ok {
		return
	}
	if l.asRead == nil {
		l.asRead = make(map[int]*yqlib.CandidateNode)
	}
	l.asRead[docIndex] = l.yamlNodes[docIndex].Copy()
}

// resolveIn resolves path in the object at root: a document, or an item of one.
func (l *PathLocationResolver) resolveIn(path string, root *yqlib.CandidateNode) (Location, bool, error) {
	// A malformed path is rejected before any walking up. Walking up exists for
	// a well-formed path whose field is absent; applied to a path that could
	// not be read, it would hand back the line of some ancestor as though the
	// rule had named it.
	segments, err := pathparse.ParsePath(path)
	if err != nil {
		return Location{}, false, err
	}
	// A path with no segments ("" or "=value") names no field. ownPath would
	// return root itself, and the root's line would read as a finding on the
	// whole object, so leave it unresolved, as the walk up below does.
	if len(segments) == 0 {
		return Location{}, false, nil
	}
	if boundary := aliasBoundary(root, segments); boundary != nil {
		return Location{Line: boundary.Line, Column: boundary.Column}, false, nil
	}
	own, merged := ownPath(root, segments)
	if own != nil && own.Line != 0 {
		return Location{Line: own.Line, Column: own.Column}, true, nil
	}
	if merged {
		// yq would look for the missing field in the anchor, too.
		return Location{}, false, fmt.Errorf("path %q: a field missing beside a \"<<\" merge has no certain line", path)
	}

	// Walking up drops a parsed segment rather than trimming text off the
	// expression. A trailing ".<segment>" regex cannot see that a bracketed key
	// holds dots of its own, so on
	// metadata.labels[app.kubernetes.io/name] it would peel the key apart one
	// fragment at a time and ask yq about paths that never existed.
	exact := true
	for len(segments) > 0 {
		yamlExpression := segmentsToYamlExpression(segments)

		candidateNodes, err := l.yqlibEvaluator.EvaluateNodes(yamlExpression, root)
		if err != nil {
			return Location{}, false, fmt.Errorf("failed to evaluate yaml expression %q: %w", yamlExpression, err)
		}

		if backElement := candidateNodes.Back(); backElement != nil {
			candidateNode := backElement.Value.(*yqlib.CandidateNode)
			if candidateNode.Line != 0 {
				return Location{Line: candidateNode.Line, Column: candidateNode.Column}, exact, nil
			}
		}

		segments = segments[:len(segments)-1]
		exact = false
	}
	return Location{}, false, nil
}

// segmentsToYamlExpression renders parsed segments as a yq expression.
//
// Every key is bracketed and quoted, including ones that would be legal bare.
// Kubernetes label and annotation keys carry dots and slashes -
// "app.kubernetes.io/name" - and yq reads a bare dot as a path separator, so
// the unquoted spelling is either a different path or a parse error. Quoting
// uniformly means one rendering to reason about instead of a rule about which
// keys need it.
func segmentsToYamlExpression(segments []pathparse.Segment) string {
	if len(segments) == 0 {
		return "."
	}

	var b strings.Builder
	b.WriteByte('.')
	for _, segment := range segments {
		b.WriteByte('[')
		b.WriteString(quoteYamlKey(segment.Key))
		b.WriteByte(']')
		if segment.Index >= 0 {
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(segment.Index))
			b.WriteByte(']')
		}
	}
	return b.String()
}

// quoteYamlKey renders a map key as a double-quoted yq string, escaping the two
// characters that would otherwise end the string early or start an escape.
func quoteYamlKey(key string) string {
	return `"` + yamlKeyEscaper.Replace(key) + `"`
}

var yamlKeyEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// FixPathToValidYamlExpression renders a path as the yq expression that selects
// it, or "" for a malformed path - the same convention fixhandler's function of
// this name uses for input it refuses. Retained for callers outside this
// package; ResolveLocation works from the parsed segments directly.
func FixPathToValidYamlExpression(fixPath string) string {
	segments, err := pathparse.ParsePath(fixPath)
	if err != nil {
		return ""
	}
	return segmentsToYamlExpression(segments)
}

// DocumentCount returns the number of YAML documents in the resolved file.
func (l *PathLocationResolver) DocumentCount() int {
	return len(l.yamlNodes)
}

// FindDocumentIndex returns the index of the document matching the given kind,
// name, and optional namespace. It returns ok=true only when exactly one document
// in the manifest matches. If zero or multiple documents match, it returns false.
func (l *PathLocationResolver) FindDocumentIndex(kind, name, namespace string) (int, bool) {
	if len(l.yamlNodes) == 0 || kind == "" || name == "" {
		return 0, false
	}
	l.identityOnce.Do(l.indexDocumentIdentities)
	matched := -1
	for _, candidate := range l.identities[[2]string{kind, name}] {
		if len(candidate.items) > 0 {
			continue
		}
		if namespace == "" || candidate.namespace == "" || candidate.namespace == namespace {
			if matched != -1 {
				return 0, false
			}
			matched = candidate.index
		}
	}
	if matched == -1 {
		return 0, false
	}
	return matched, true
}

// FindWorkload is FindDocumentIndex for a workload that may also be an item of
// a List or a YAML list: it returns where the one workload of the file
// matching apiVersion, kind, name and optional namespace is. Items are known
// only to a resolver made with IndexedByWorkload; without it, only whole
// documents are.
//
// Of several workloads of that kind and name, the one that has the apiVersion
// and the namespace itself is the match. A namespace transformer cannot have
// moved another one there, as Kustomize refuses to build two resources with one
// ID; an ID includes the apiVersion, so one of another apiVersion could have
// been. A templated apiVersion could render to any, so it is not compared. When
// none has the namespace, the transformer that set it could have moved any of
// them, so only a sole workload without a namespace matches. A workload the file
// holds twice is not found.
func (l *PathLocationResolver) FindWorkload(apiVersion, kind, name, namespace string) (WorkloadDocument, bool) {
	if len(l.yamlNodes) == 0 || kind == "" || name == "" {
		return WorkloadDocument{}, false
	}
	l.identityOnce.Do(l.indexDocumentIdentities)
	candidates := l.identities[[2]string{kind, name}]
	if len(candidates) == 1 {
		only := candidates[0]
		if namespace != "" && only.namespace != "" && only.namespace != namespace {
			return WorkloadDocument{}, false
		}
		return WorkloadDocument{Document: only.index, Items: only.items}, true
	}
	var match WorkloadDocument
	found := false
	for _, candidate := range candidates {
		if candidate.namespace != namespace || (!candidate.templatedVersion && candidate.apiVersion != apiVersion) {
			continue
		}
		if found {
			return WorkloadDocument{}, false
		}
		match, found = WorkloadDocument{Document: candidate.index, Items: candidate.items}, true
	}
	return match, found
}

// RawWorkload is RawDocument for a workload FindWorkload returned.
func (l *PathLocationResolver) RawWorkload(workload WorkloadDocument) (map[string]any, error) {
	if len(workload.Items) == 0 {
		return l.RawDocument(workload.Document)
	}
	if workload.Document < 0 || workload.Document >= len(l.yamlNodes) {
		return nil, fmt.Errorf("document index [%d] out of range [%d]", workload.Document, len(l.yamlNodes))
	}
	document, err := l.decodeDocument(workload.Document)
	if err != nil {
		return nil, err
	}
	item, err := itemOf(document, workload.Items)
	if err != nil {
		return nil, err
	}
	return copyDecoded(item).(map[string]any), nil
}

type decodedDocument struct {
	value any
	err   error
}

// decodeDocument returns the document at docIndex decoded as it was read, as
// RawDocument does, but decodes it only once. The whole document is decoded,
// so that an item can use an anchor another item defines. Callers share the
// result and must not change it.
func (l *PathLocationResolver) decodeDocument(docIndex int) (any, error) {
	l.asReadMu.Lock()
	defer l.asReadMu.Unlock()
	document, ok := l.decoded[docIndex]
	if !ok {
		node := l.yamlNodes[docIndex]
		if asRead, ok := l.asRead[docIndex]; ok {
			node = asRead
		}
		document.err = decodeCandidateNode(node, &document.value)
		if l.decoded == nil {
			l.decoded = make(map[int]decodedDocument)
		}
		l.decoded[docIndex] = document
	}
	return document.value, document.err
}

// copyDecoded returns a deep copy of a value decoded from YAML.
func copyDecoded(value any) any {
	switch value := value.(type) {
	case map[string]any:
		copied := make(map[string]any, len(value))
		for k, v := range value {
			copied[k] = copyDecoded(v)
		}
		return copied
	case map[any]any:
		copied := make(map[any]any, len(value))
		for k, v := range value {
			copied[k] = copyDecoded(v)
		}
		return copied
	case []any:
		copied := make([]any, len(value))
		for i, v := range value {
			copied[i] = copyDecoded(v)
		}
		return copied
	}
	return value
}

// itemOf follows items in a decoded document, as listItem follows them in its
// nodes.
func itemOf(value any, items []int) (map[string]any, error) {
	for _, i := range items {
		if mapping, ok := value.(map[string]any); ok {
			if olmbundle.Is(mapping) {
				return nil, errors.New("the object is not in the document as it is installed")
			}
			if mapping["kind"] == openshifttemplate.Kind {
				value = mapping[openshifttemplate.ObjectsField]
			} else {
				value = mapping["items"]
			}
		}
		sequence, ok := value.([]any)
		if !ok || i < 0 || i >= len(sequence) {
			return nil, fmt.Errorf("the document has no item %v", items)
		}
		value = sequence[i]
	}
	item, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("item %v is not a mapping", items)
	}
	return item, nil
}

// ResolveWorkloadLocation is ResolveDocumentLocation for a workload FindWorkload
// returned.
func (l *PathLocationResolver) ResolveWorkloadLocation(path string, workload WorkloadDocument) (Location, error) {
	if len(workload.Items) == 0 {
		return l.ResolveDocumentLocation(path, workload.Document)
	}
	if workload.Document < 0 || workload.Document >= len(l.yamlNodes) {
		return Location{}, fmt.Errorf("document index [%d] out of range [%d]", workload.Document, len(l.yamlNodes))
	}
	l.keepAsRead(workload.Document)
	item, section := listItem(l.yamlNodes[workload.Document], workload.Items)
	if item == nil {
		return Location{}, fmt.Errorf("document [%d] has no item %v", workload.Document, workload.Items)
	}
	if section >= 0 {
		path = olmbundle.SourcePath(section, path)
	}
	location, _, err := l.resolveIn(path, item)
	return location, err
}

type documentIdentity struct {
	apiVersion string
	// templatedVersion is set when the apiVersion is a template action, and so
	// unknown before it is rendered.
	templatedVersion bool
	namespace        string
	index            int
	// items leads from the document to the workload when it is an item of a
	// List, as WorkloadDocument.Items does. FindDocumentIndex skips such
	// identities.
	items []int
}

func (l *PathLocationResolver) indexDocumentIdentities() {
	l.identities = make(map[[2]string][]documentIdentity)
	for i, node := range l.yamlNodes {
		var doc struct {
			// A node, so that a value that is not a string, as an unrendered
			// template action is, does not hide the document.
			APIVersion yaml.Node `yaml:"apiVersion"`
			Kind       string    `yaml:"kind"`
			Metadata   struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
		}
		if err := decodeCandidateNode(node, &doc); err != nil {
			continue
		}
		apiVersion, templated := "", false
		if !doc.APIVersion.IsZero() {
			// An action without quotes reads as a mapping, not a string.
			err := doc.APIVersion.Decode(&apiVersion)
			templated = err != nil || strings.Contains(apiVersion, "{{")
		}
		key := [2]string{doc.Kind, doc.Metadata.Name}
		l.identities[key] = append(l.identities[key], documentIdentity{apiVersion: apiVersion, templatedVersion: templated, namespace: doc.Metadata.Namespace, index: i})
	}
	// The items of a List are found where the scanner read its workloads.
	for _, workload := range l.workloadDocuments {
		if len(workload.Items) == 0 || workload.Document < 0 || workload.Document >= len(l.yamlNodes) {
			continue
		}
		document, err := l.decodeDocument(workload.Document)
		if err != nil {
			continue
		}
		item, err := itemOf(document, workload.Items)
		if err != nil {
			continue
		}
		apiVersion, _ := item["apiVersion"].(string)
		kind, _ := item["kind"].(string)
		metadata, _ := item["metadata"].(map[string]any)
		name, _ := metadata["name"].(string)
		namespace, _ := metadata["namespace"].(string)
		key := [2]string{kind, name}
		l.identities[key] = append(l.identities[key], documentIdentity{apiVersion: apiVersion, templatedVersion: strings.Contains(apiVersion, "{{"), namespace: namespace, index: workload.Document, items: workload.Items})
	}
}

// RawDocument decodes and returns the document at docIndex as a map, as it
// was read: without the empty nodes resolving paths in it may have added.
func (l *PathLocationResolver) RawDocument(docIndex int) (map[string]any, error) {
	if docIndex < 0 || docIndex >= len(l.yamlNodes) {
		return nil, fmt.Errorf("document index [%d] out of range [%d]", docIndex, len(l.yamlNodes))
	}
	node := l.yamlNodes[docIndex]
	l.asReadMu.Lock()
	if asRead, ok := l.asRead[docIndex]; ok {
		node = asRead
	}
	l.asReadMu.Unlock()
	var doc map[string]any
	if err := decodeCandidateNode(node, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// decodeCandidateNode decodes node into out, with its aliases and merges
// resolved as the loader resolves them.
func decodeCandidateNode(node *yqlib.CandidateNode, out any) error {
	yamlNode, err := node.MarshalYAML()
	if err != nil {
		return err
	}
	// MarshalYAML converts an alias without the node it stands for, and
	// decoding such an alias dereferences nil.
	if err := linkAliases(yamlNode, map[string]*yaml.Node{}); err != nil {
		return err
	}
	return yamlNode.Decode(out)
}

// linkAliases points each alias under node at the node of the latest anchor of
// its name before it, as YAML resolves an alias. The anchor is looked up by
// name in node itself, not through the yqlib alias: in a copy of a document,
// that alias still points into the original, which resolving paths may have
// changed.
func linkAliases(node *yaml.Node, anchors map[string]*yaml.Node) error {
	if node.Kind == yaml.AliasNode {
		target, ok := anchors[node.Value]
		if !ok {
			return fmt.Errorf("line %d: alias %q has no anchor before it", node.Line, node.Value)
		}
		node.Alias = target
		return nil
	}
	if node.Anchor != "" {
		anchors[node.Anchor] = node
	}
	for _, child := range node.Content {
		if err := linkAliases(child, anchors); err != nil {
			return err
		}
	}
	return nil
}
