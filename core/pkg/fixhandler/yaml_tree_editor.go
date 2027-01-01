package fixhandler

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/olmbundle"
	"github.com/kubescape/kubescape/v4/core/pkg/openshifttemplate"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"gopkg.in/yaml.v3"
)

// YAMLTreeEditor edits source spans selected through yaml.Node trees. The
// encoder is used only for new fragments, never for untouched documents.
type YAMLTreeEditor struct{}

type yamlSourceEdit struct {
	start, end int
	text       string
}

type yamlSource struct {
	text    string
	lines   []int
	parents map[*yaml.Node]*yaml.Node
	// crlf reports whether the file has CRLF line breaks. It is only set if text
	// is a section of the file.
	crlf func() bool
}

// Apply preserves pipeline order. Each operation is resolved against a fresh
// tree, so insertions cannot leave stale offsets for subsequent operations.
// All work is in memory: an error returns no partially remediated content.
func (e YAMLTreeEditor) Apply(ctx context.Context, source, expression string) (string, error) {
	return e.apply(ctx, source, expression, nil)
}

// ApplyFixes verifies the planned resource identities before editing the
// source. It returns the patched content and the expressions in apply order.
func (e YAMLTreeEditor) ApplyFixes(ctx context.Context, source string, fixes []ResourceFixInfo) (string, []string, error) {
	expressions := fileFixExpressions(fixes)
	patched, err := e.apply(ctx, source, strings.Join(expressions, " | "), fixes)
	return patched, expressions, err
}

func (YAMLTreeEditor) apply(ctx context.Context, source, expression string, fixes []ResourceFixInfo) (string, error) {
	return PrepareYAML(source).apply(ctx, expression, fixes)
}

// PreparedYAML is a YAML source with its documents decoded once, so that many
// expressions can be applied to the same source without decoding it again.
// Apply edits a copy of the source and never changes the decoded documents, so
// one PreparedYAML can serve many expressions. It is not safe for concurrent use.
type PreparedYAML struct {
	source     string
	docs       []yaml.Node
	docsErr    error
	targets    []manifestDocument
	targetsErr error
	targetsSet bool
	// sections splits source, so that an edit only reads its own document.
	sections []yamlSection
}

// PrepareYAML decodes source for later calls to Apply.
func PrepareYAML(source string) *PreparedYAML {
	docs, err := decodeDocumentRoots(source)
	return &PreparedYAML{source: source, docs: docs, docsErr: err, sections: splitYAMLSections(source)}
}

// Apply is YAMLTreeEditor.Apply on the prepared source.
func (p *PreparedYAML) Apply(ctx context.Context, expression string) (string, error) {
	return p.apply(ctx, expression, nil)
}

func (p *PreparedYAML) apply(ctx context.Context, expression string, fixes []ResourceFixInfo) (string, error) {
	source := p.source
	ops, err := parseYAMLOperations(expression)
	if err != nil {
		return "", err
	}
	if p.docsErr != nil {
		return "", p.docsErr
	}
	docs := p.docs
	if len(ops) == 0 {
		return source, nil
	}
	if !p.targetsSet {
		p.targets, p.targetsErr = yamlWorkloadDocuments(docs)
		p.targetsSet = true
	}
	targets, err := p.targets, p.targetsErr
	if err != nil {
		return "", err
	}
	if len(fixes) > 0 {
		if err := verifyFixTargets(fixes, targets); err != nil {
			return "", err
		}
	}
	var expanded []yamlOperation
	for _, op := range ops {
		if op.document < 0 {
			for i := range targets {
				copy := op
				copy.document = i
				expanded = append(expanded, copy)
			}
		} else {
			expanded = append(expanded, op)
		}
	}
	ops = expanded
	// Find the section of every edit first: this can join the sections again.
	for _, op := range ops {
		if op.document < len(targets) && targets[op.document].unsupportedErr == "" {
			p.section(targets[op.document].sourceIndex)
		}
	}
	edited := make(map[int]yamlSection)
	text := func(i int) string {
		if section, ok := edited[i]; ok {
			return section.text
		}
		return p.sections[i].text
	}
	// The sections as edited so far, since an edit can remove the last CRLF.
	crlf := func() bool {
		for i := range p.sections {
			if strings.Contains(text(i), windowsNewline) {
				return true
			}
		}
		return false
	}
	for i, op := range ops {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if op.document >= len(targets) {
			return "", fmt.Errorf("YAML edit %d: document index %d out of range", i+1, op.document)
		}
		if targets[op.document].unsupportedErr != "" {
			return "", fmt.Errorf("%s", targets[op.document].unsupportedErr)
		}
		at, document := p.section(targets[op.document].sourceIndex)
		section, ok := edited[at]
		if !ok {
			section = p.sections[at]
		}
		section.source.crlf = crlf
		edits, err := section.source.walk(section.docs[document].Content[0], op.path, op)
		if err != nil {
			return "", fmt.Errorf("YAML edit %d in document %d: %w", i+1, op.document, err)
		}
		if len(edits) == 0 {
			continue
		}
		patched, err := applyYAMLSourceEdits(section.text, edits)
		if err != nil {
			return "", err
		}
		docs, err := decodeDocumentRoots(patched)
		// A section has to stay one document that ends with its line. If it does
		// not, only the whole file shows what the edits do.
		if len(p.sections) > 1 && (err != nil || len(docs) != 1 || (at < len(p.sections)-1 && !strings.HasSuffix(patched, "\n"))) {
			p.joinSections()
			return p.apply(ctx, expression, fixes)
		}
		if err != nil {
			return "", fmt.Errorf("YAML edit %d produced invalid YAML: %w", i+1, err)
		}
		section.text, section.docs = patched, docs
		section.source = newYAMLSource(patched, docs)
		edited[at] = section
	}
	if len(edited) == 0 {
		return source, nil
	}
	var patched strings.Builder
	patched.Grow(len(source))
	for i := range p.sections {
		patched.WriteString(text(i))
	}
	return patched.String(), nil
}

func applyYAMLSourceEdits(source string, edits []yamlSourceEdit) (string, error) {
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	last := len(source)
	for _, edit := range edits {
		if edit.start < 0 || edit.end < edit.start || edit.end > last {
			return "", fmt.Errorf("overlapping or invalid YAML source edits")
		}
		source = source[:edit.start] + edit.text + source[edit.end:]
		last = edit.start
	}
	return source, nil
}

// yamlSection is a part of a source that starts with a document marker, or the
// whole source.
type yamlSection struct {
	text string
	// line is the number of lines before the section.
	line int
	// docs and source are set when an edit first needs the section.
	docs   []yaml.Node
	source *yamlSource
}

// splitYAMLSections splits text before each "---" line. Such a line always
// starts a document, also in a scalar. A file with directives or "..." lines is
// not split, as those say something about the document next to them.
func splitYAMLSections(text string) []yamlSection {
	whole := []yamlSection{{text: text}}
	if strings.HasPrefix(text, "%") || strings.Contains(text, "\n%") || strings.Contains(text, "\n...") {
		return whole
	}
	var sections []yamlSection
	start, line := 0, 0
	for at := 0; ; {
		next := strings.Index(text[at:], "\n---")
		if next < 0 {
			break
		}
		at += next + 1
		if !isDocumentMarker(strings.TrimRight(text[at:yamlLineEnd(text, at)], yamlLineBreaks)) {
			continue
		}
		sections = append(sections, yamlSection{text: text[start:at], line: line})
		line += len(yamlLineStarts(text[start:at])) - 1
		start = at
	}
	if start == 0 {
		return whole
	}
	return append(sections, yamlSection{text: text[start:], line: line})
}

// joinSections makes this and later edits work on the whole source.
func (p *PreparedYAML) joinSections() {
	p.sections = []yamlSection{{text: p.source}}
}

// section returns the section that holds a document of the source, and the
// index of the document in it. If the section does not read as that one
// document, the source is not split at all.
func (p *PreparedYAML) section(document int) (int, int) {
	if len(p.sections) > 1 {
		root := p.docs[document].Content[0]
		at := sort.Search(len(p.sections), func(i int) bool { return p.sections[i].line >= root.Line }) - 1
		section := &p.sections[at]
		if section.source != nil {
			return at, 0
		}
		docs, err := decodeDocumentRoots(section.text)
		if err == nil && len(docs) == 1 && len(docs[0].Content) == 1 && docs[0].Content[0].Line+section.line == root.Line {
			section.docs, section.source = docs, newYAMLSource(section.text, docs)
			return at, 0
		}
		p.joinSections()
	}
	if whole := &p.sections[0]; whole.source == nil {
		whole.docs, whole.source = p.docs, newYAMLSource(p.source, p.docs)
	}
	return 0, document
}

// Scanner paths index the workloads produced by a file, not empty documents.
// Keep this translation within remediation. Generic YAML remains supported
// for the public editor's existing callers and fixtures when no workload exists.
func yamlWorkloadDocuments(docs []yaml.Node) ([]manifestDocument, error) {
	var workloads, nonempty []manifestDocument
	for i := range docs {
		if len(docs[i].Content) == 0 {
			continue
		}
		n := docs[i].Content[0]
		if n.Tag == "!!null" {
			continue
		}
		doc := manifestDocument{sourceIndex: i}
		// The scanner reads every manifest in a sequence document, so reserve
		// one wrapped target slot per manifest to keep subsequent workload
		// indexes aligned with their YAML documents.
		var items []any
		if n.Kind == yaml.SequenceNode && n.Decode(&items) == nil && sequenceHoldsManifest(items) {
			identities := collectSequenceIdentities(items)
			for _, id := range identities {
				workloads = append(workloads, manifestDocument{
					sourceIndex:    i,
					identity:       id,
					unsupportedErr: "unsupported YAML edit: resources inside a YAML list",
				})
			}
			if len(identities) == 0 {
				nonempty = append(nonempty, manifestDocument{
					sourceIndex:    i,
					unsupportedErr: "unsupported YAML edit: resources inside a YAML list",
				})
			}
			continue
		}
		var obj map[string]any
		// Valid non-workload YAML may use complex keys. Keep it in nonempty
		// without blocking workload documents.
		if n.Kind == yaml.MappingNode && n.Decode(&obj) == nil {
			if isListWrapperMap(obj) {
				identities := collectListIdentities(obj)
				for _, id := range identities {
					workloads = append(workloads, manifestDocument{
						sourceIndex:    i,
						identity:       id,
						unsupportedErr: "unsupported YAML edit: resources inside a List wrapper",
					})
				}
				if len(identities) == 0 {
					nonempty = append(nonempty, manifestDocument{
						sourceIndex:    i,
						unsupportedErr: "unsupported YAML edit: resources inside a List wrapper",
					})
				}
				continue
			}
			doc.object = obj
			if objectsenvelopes.NewObject(obj) != nil {
				doc.identity = manifestIdentityOf(obj)
				workloads = append(workloads, doc)
				for _, id := range installedIdentities(obj) {
					workloads = append(workloads, manifestDocument{
						sourceIndex:    i,
						identity:       id,
						unsupportedErr: "unsupported YAML edit: resources installed by a ClusterServiceVersion",
					})
				}
			}
		}
		nonempty = append(nonempty, doc)
	}
	if len(workloads) > 0 {
		return workloads, nil
	}
	return nonempty, nil
}

// sequenceHoldsManifest reports whether a sequence, or a sequence inside it,
// holds a mapping with apiVersion. The scanner reads every such item
// (cautils.sequenceObjects), a typed list like an unnamed PodList included, so
// any of them can shift the workload indexes. yaml.v3 decodes an item with a
// non-string key as map[any]any, while the scanner turns its keys into strings
// and still reads it, so both map types are checked.
func sequenceHoldsManifest(items []any) bool {
	for _, item := range items {
		switch v := item.(type) {
		case map[string]any:
			if _, hasAPIVersion := v["apiVersion"]; hasAPIVersion {
				return true
			}
		case map[any]any:
			if _, hasAPIVersion := v["apiVersion"]; hasAPIVersion {
				return true
			}
		case []any:
			if sequenceHoldsManifest(v) {
				return true
			}
		}
	}
	return false
}

func isListWrapperMap(obj map[string]any) bool {
	kind, _ := obj["kind"].(string)
	if kind == "List" || openshifttemplate.Is(obj) {
		return true
	}
	if !strings.HasSuffix(kind, "List") {
		return false
	}
	metadata, _ := obj["metadata"].(map[string]any)
	name, _ := metadata["name"].(string)
	generateName, _ := metadata["generateName"].(string)
	return name == "" && generateName == ""
}

func collectListIdentities(obj map[string]any) []manifestIdentity {
	if openshifttemplate.Is(obj) {
		// Those the scanner reads, with the parameters replaced.
		var identities []manifestIdentity
		for _, object := range cautils.OpenShiftTemplateObjects(obj) {
			identities = append(identities, manifestIdentityOf(object))
		}
		return identities
	}
	items, _ := obj["items"].([]any)
	listKind, _ := obj["kind"].(string)
	listAPIVersion, _ := obj["apiVersion"].(string)
	if listKind == "" || listKind == "List" || !strings.HasSuffix(listKind, "List") {
		return collectSequenceIdentities(items)
	}

	itemKind := strings.TrimSuffix(listKind, "List")
	normalized := make([]any, 0, len(items))
	for _, raw := range items {
		var m map[string]any
		switch v := raw.(type) {
		case map[string]any:
			m = make(map[string]any, len(v)+2)
			for k, val := range v {
				m[k] = val
			}
		case map[any]any:
			m = stringifyKeys(v)
		default:
			normalized = append(normalized, raw)
			continue
		}
		if k, _ := m["kind"].(string); k == "" {
			m["kind"] = itemKind
		}
		if av, _ := m["apiVersion"].(string); av == "" && listAPIVersion != "" {
			m["apiVersion"] = listAPIVersion
		}
		normalized = append(normalized, m)
	}
	return collectSequenceIdentities(normalized)
}

func collectSequenceIdentities(items []any) []manifestIdentity {
	var identities []manifestIdentity
	for _, item := range items {
		switch v := item.(type) {
		case map[string]any:
			if _, hasAPIVersion := v["apiVersion"]; !hasAPIVersion {
				continue
			}
			if isListWrapperMap(v) {
				identities = append(identities, collectListIdentities(v)...)
				continue
			}
			if objectsenvelopes.NewObject(v) != nil {
				identities = append(append(identities, manifestIdentityOf(v)), installedIdentities(v)...)
			}
		case map[any]any:
			m := stringifyKeys(v)
			if _, hasAPIVersion := m["apiVersion"]; !hasAPIVersion {
				continue
			}
			if isListWrapperMap(m) {
				identities = append(identities, collectListIdentities(m)...)
				continue
			}
			if objectsenvelopes.NewObject(m) != nil {
				identities = append(append(identities, manifestIdentityOf(m)), installedIdentities(m)...)
			}
		case []any:
			identities = append(identities, collectSequenceIdentities(v)...)
		}
	}
	return identities
}

// installedIdentities returns the identities of the objects that obj installs if
// it is a ClusterServiceVersion. The scanner numbers them after obj.
func installedIdentities(obj map[string]any) []manifestIdentity {
	if !olmbundle.Is(obj) {
		return nil
	}
	objects, _ := olmbundle.Objects(obj)
	var identities []manifestIdentity
	for _, object := range objects {
		identities = append(identities, manifestIdentityOf(object.Object))
	}
	return identities
}

func stringifyKeys(m map[any]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if ks, ok := k.(string); ok {
			out[ks] = v
		}
	}
	return out
}

// yamlLineStarts returns the offset of each line of text.
func yamlLineStarts(text string) []int {
	lines := []int{0}
	for at := yamlLineEnd(text, 0); at > lines[len(lines)-1] && endsInLineBreak(text[:at]); at = yamlLineEnd(text, at) {
		lines = append(lines, at)
	}
	return lines
}

func newYAMLSource(text string, docs []yaml.Node) *yamlSource {
	s := &yamlSource{text: text, lines: yamlLineStarts(text), parents: make(map[*yaml.Node]*yaml.Node)}
	var visit func(*yaml.Node)
	visit = func(n *yaml.Node) {
		for _, c := range n.Content {
			s.parents[c] = n
			visit(c)
		}
	}
	for i := range docs {
		visit(&docs[i])
	}
	return s
}

func (s *yamlSource) offset(n *yaml.Node) int {
	if n.Line < 1 || n.Line > len(s.lines) {
		return -1
	}
	i := s.lines[n.Line-1]
	for column := 1; column < n.Column && i < len(s.text); column++ {
		_, size := utf8.DecodeRuneInString(s.text[i:])
		i += size
	}
	return i
}

// yamlLineBreaks are the characters the parser ends a line at: a line feed, a
// carriage return, and the next line, line separator and paragraph separator
// characters. It numbers the lines by them, in comments and scalars too.
const yamlLineBreaks = "\n\r\u0085\u2028\u2029"

const yamlBlanks = " \t" + yamlLineBreaks

// lineBreakWidth returns the length of the line break text starts with, or 0.
func lineBreakWidth(text string) int {
	if strings.HasPrefix(text, "\r\n") {
		return 2
	}
	if ch, width := utf8.DecodeRuneInString(text); width > 0 && strings.ContainsRune(yamlLineBreaks, ch) {
		return width
	}
	return 0
}

// trimLineBreak returns text without the line break it ends in.
func trimLineBreak(text string) string {
	if before, ok := strings.CutSuffix(text, "\r\n"); ok {
		return before
	}
	_, width := utf8.DecodeLastRuneInString(text)
	return text[:len(text)-width]
}

func endsInLineBreak(text string) bool {
	ch, width := utf8.DecodeLastRuneInString(text)
	return width > 0 && strings.ContainsRune(yamlLineBreaks, ch)
}

// yamlLineEnd returns the offset after the line break that ends the line of
// text at offset.
func yamlLineEnd(text string, offset int) int {
	width := strings.IndexAny(text[offset:], yamlLineBreaks)
	if width < 0 {
		return len(text)
	}
	return offset + width + lineBreakWidth(text[offset+width:])
}

// lineEnd returns the offset after the line break that ends the line at offset.
func (s *yamlSource) lineEnd(offset int) int {
	return yamlLineEnd(s.text, offset)
}

func (s *yamlSource) afterLine(end int) int {
	if endsInLineBreak(s.text[:end]) {
		return end
	}
	return s.lineEnd(end)
}

func (s *yamlSource) inFlow(n *yaml.Node) bool {
	for p := s.parents[n]; p != nil; p = s.parents[p] {
		if p.Style&yaml.FlowStyle != 0 {
			return true
		}
	}
	return false
}

func editableYAMLNode(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return fmt.Errorf("unsupported YAML edit of an alias, anchor or explicit tag")
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if n.Content[i].Tag == "!!merge" {
				return fmt.Errorf("unsupported YAML edit through a merge key")
			}
		}
	}
	return nil
}

func (s *yamlSource) walk(n *yaml.Node, path []yamlPathPart, op yamlOperation) ([]yamlSourceEdit, error) {
	if err := editableYAMLNode(n); err != nil {
		return nil, err
	}
	if n.Tag == "!!null" && len(path) > 0 && op.kind != "del" {
		value, err := missingYAMLPath(path, op)
		if err != nil {
			return nil, err
		}
		return s.replace(n, value)
	}
	if len(path) == 0 {
		if op.kind == "+=" {
			if n.Kind != yaml.SequenceNode {
				return nil, fmt.Errorf("append requires a sequence")
			}
			values := []*yaml.Node{op.value}
			if op.value.Kind == yaml.SequenceNode {
				values = op.value.Content
			}
			return s.insert(n, values)
		}
		return s.replace(n, op.value)
	}
	p := path[0]
	if p.sequence {
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("path requires a sequence")
		}
		if p.wildcard {
			if len(n.Content) == 0 {
				return nil, fmt.Errorf("wildcard has no targets")
			}
			if len(path) == 1 && op.kind == "del" {
				return s.replace(n, &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"})
			}
			var edits []yamlSourceEdit
			for i := range n.Content {
				concrete := append([]yamlPathPart{{sequence: true, index: i}}, path[1:]...)
				x, err := s.walk(n, concrete, op)
				if err != nil {
					return nil, err
				}
				edits = append(edits, x...)
			}
			return edits, nil
		}
		if p.index > len(n.Content) || (p.index == len(n.Content) && op.kind == "del") {
			return nil, fmt.Errorf("sequence index %d out of range", p.index)
		}
		if p.index == len(n.Content) {
			value, err := missingYAMLPath(path[1:], op)
			if err != nil {
				return nil, err
			}
			return s.insert(n, []*yaml.Node{value})
		}
		if len(path) == 1 && op.kind == "del" {
			return s.remove(n, p.index)
		}
		return s.walk(n.Content[p.index], path[1:], op)
	}
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("path requires a mapping")
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == p.key {
			if len(path) == 1 && op.kind == "del" {
				return s.remove(n, i)
			}
			return s.walk(n.Content[i+1], path[1:], op)
		}
	}
	if op.kind == "del" {
		return nil, fmt.Errorf("delete path does not exist")
	}
	value, err := missingYAMLPath(path[1:], op)
	if err != nil {
		return nil, err
	}
	return s.insert(n, []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.key}, value})
}

func missingYAMLPath(path []yamlPathPart, op yamlOperation) (*yaml.Node, error) {
	if len(path) == 0 {
		if op.kind == "+=" && op.value.Kind != yaml.SequenceNode {
			return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{op.value}}, nil
		}
		return op.value, nil
	}
	child, err := missingYAMLPath(path[1:], op)
	if err != nil {
		return nil, err
	}
	p := path[0]
	if p.sequence {
		if p.wildcard || p.index != 0 {
			return nil, fmt.Errorf("cannot create a sparse sequence or wildcard target")
		}
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{child}}, nil
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: p.key}, child}}, nil
}

func sameYAMLValue(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || a.Tag != b.Tag || a.Value != b.Value || len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameYAMLValue(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

func copyYAMLValue(n *yaml.Node) *yaml.Node {
	c := *n
	c.Style = 0
	c.Content = make([]*yaml.Node, len(n.Content))
	for i, child := range n.Content {
		c.Content[i] = copyYAMLValue(child)
	}
	return &c
}

func renderYAMLFragment(n *yaml.Node, indent int) (string, error) {
	var buf bytes.Buffer
	e := yaml.NewEncoder(&buf)
	e.SetIndent(indent)
	if err := e.Encode(n); err != nil {
		return "", err
	}
	if err := e.Close(); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func (s *yamlSource) replace(n, value *yaml.Node) ([]yamlSourceEdit, error) {
	if sameYAMLValue(n, value) {
		return nil, nil
	}
	if err := safeYAMLSubtree(n); err != nil {
		return nil, err
	}
	start, end, err := s.span(n)
	if err != nil {
		return nil, err
	}
	if n.Kind == yaml.ScalarNode && n.Tag != "!!null" {
		var token yaml.Node
		if err := yaml.Unmarshal([]byte(s.text[start:end]), &token); err != nil || len(token.Content) != 1 || !sameYAMLValue(n, token.Content[0]) {
			return nil, fmt.Errorf("unsupported multiline plain scalar edit")
		}
	}
	v := copyYAMLValue(value)
	if v.Kind == yaml.ScalarNode {
		if n.Tag == "!!str" && v.Tag == "!!str" {
			v.Style = n.Style & (yaml.SingleQuotedStyle | yaml.DoubleQuotedStyle)
		}
		// Multiline strings are emitted as quoted tokens, never block scalars
		// whose indentation could change the surrounding mapping.
		if strings.ContainsAny(v.Value, "\r\n") {
			v.Style = yaml.DoubleQuotedStyle
		}
	} else {
		v.Style = n.Style & yaml.FlowStyle
		if s.inFlow(n) || n.Kind == yaml.ScalarNode {
			v.Style = yaml.FlowStyle
		}
	}
	if s.inFlow(n) && s.quotesKeys(n) {
		quoteStrings(v)
	}
	fragment := v
	if v.Kind == yaml.ScalarNode && s.inFlow(n) {
		// Standalone plain scalars may contain commas/brackets that become
		// syntax in a flow collection. Let the encoder quote in that context.
		fragment = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle, Content: []*yaml.Node{v}}
	}
	text, err := renderYAMLFragment(fragment, s.indent(n))
	if err != nil {
		return nil, err
	}
	if fragment != v {
		text = text[1 : len(text)-1]
	}
	column := s.blockColumn(n)
	// An indentless sequence belongs to its mapping key even though both
	// start in the same column. Other replacement kinds need indentation.
	extra := 0
	if p := s.parents[n]; p != nil && p.Kind == yaml.MappingNode && n.Kind == yaml.SequenceNode && n.Style&yaml.FlowStyle == 0 && (v.Kind != yaml.SequenceNode || len(v.Content) == 0) {
		for i := 1; i < len(p.Content); i += 2 {
			if p.Content[i] == n && n.Column == p.Content[i-1].Column {
				extra = s.indent(n)
			}
		}
	}
	if strings.Contains(text, "\n") {
		if n.Kind == yaml.ScalarNode || n.Style&yaml.FlowStyle != 0 {
			return nil, fmt.Errorf("unsupported scalar/flow to block collection replacement")
		}
		text = strings.ReplaceAll(text, "\n", s.newline(start)+strings.Repeat(" ", column+extra))
	}
	text = strings.Repeat(" ", extra) + text
	if start == end && start > 0 && (s.text[start-1] == ':' || s.text[start-1] == '-') {
		text = " " + text
	}
	return []yamlSourceEdit{{start, end, text}}, nil
}

func safeYAMLSubtree(n *yaml.Node) error {
	if err := editableYAMLNode(n); err != nil {
		return err
	}
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return fmt.Errorf("unsupported targeted block scalar edit")
	}
	for _, child := range n.Content {
		if err := safeYAMLSubtree(child); err != nil {
			return err
		}
	}
	return nil
}

// tokenStart skips the anchor and tag in front of the token at offset.
func (s *yamlSource) tokenStart(at int) int {
	for at < len(s.text) && (s.text[at] == '&' || s.text[at] == '!') {
		at = s.skipBlank(s.propertyEnd(at))
	}
	return at
}

// propertyEnd returns where the tag or anchor at offset ends. An anchor also
// ends at a flow indicator, which its name cannot contain.
func (s *yamlSource) propertyEnd(offset int) int {
	ends := yamlBlanks
	if strings.HasPrefix(s.text[offset:], "&") {
		ends += ",[]{}"
	}
	if width := strings.IndexAny(s.text[offset:], ends); width >= 0 {
		return offset + width
	}
	return len(s.text)
}

// skipBlank returns the offset of the first text at or after offset that is
// neither blank nor a comment.
func (s *yamlSource) skipBlank(offset int) int {
	for {
		text := strings.TrimLeft(s.text[offset:], yamlBlanks)
		offset = len(s.text) - len(text)
		if !strings.HasPrefix(text, "#") {
			return offset
		}
		offset = s.lineEnd(offset)
	}
}

// propertiesEnd returns where the tag and anchor of the empty plain scalar at
// offset end, or offset if it has none. It has no token after them: what follows
// is the next node, which may have properties of its own, so only those of n are
// counted. A scalar that is empty but not null has a tag.
func (s *yamlSource) propertiesEnd(offset int, n *yaml.Node) int {
	properties := 0
	if n.Anchor != "" {
		properties++
	}
	if n.Style&yaml.TaggedStyle != 0 || n.Tag != "!!null" {
		properties++
	}
	end := offset
	for at := offset; properties > 0 && at < len(s.text) && (s.text[at] == '&' || s.text[at] == '!'); properties-- {
		end = s.propertyEnd(at)
		at = s.skipBlank(end)
	}
	return end
}

// span finds source-token boundaries, not the length of decoded Node.Value.
func (s *yamlSource) span(n *yaml.Node) (int, int, error) {
	start := s.offset(n)
	if start < 0 || start > len(s.text) {
		return 0, 0, fmt.Errorf("missing YAML source position")
	}
	// An empty value has no token, but its anchor and tag are source text.
	if n.Tag == "!!null" && n.Value == "" {
		return start, s.propertiesEnd(start, n), nil
	}
	// Positions include node properties. Untouched anchored/tagged siblings
	// still need accurate spans when inserting after their containing node.
	if n.Kind == yaml.ScalarNode && n.Value == "" && n.Style&^yaml.TaggedStyle == 0 {
		return start, s.propertiesEnd(start, n), nil
	}
	tokenStart := s.tokenStart(start)
	if n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
		end := tokenStart + 1
		if len(n.Content) > 0 {
			_, last, err := s.span(n.Content[len(n.Content)-1])
			if err != nil {
				return 0, 0, err
			}
			end = last
		}
		if n.Style&yaml.FlowStyle == 0 {
			return start, end, nil
		}
		// yaml.Node already tells us where the last child is. Only separators,
		// comments and the closing delimiter can follow it; do not rescan tokens.
		close := byte('}')
		if n.Kind == yaml.SequenceNode {
			close = ']'
		}
		for end = s.skipBlank(end); end < len(s.text); end = s.skipBlank(end + 1) {
			if s.text[end] == close {
				return start, end + 1, nil
			}
			if s.text[end] != ',' {
				return 0, 0, fmt.Errorf("unsupported flow collection boundary")
			}
		}
		return 0, 0, fmt.Errorf("unterminated flow collection")
	}
	if tokenStart == len(s.text) {
		return 0, 0, fmt.Errorf("missing scalar token")
	}
	if n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0 {
		quote := s.text[tokenStart]
		for i := tokenStart + 1; i < len(s.text); i++ {
			if quote == '"' && s.text[i] == '\\' {
				i++
				continue
			}
			if s.text[i] == quote {
				if quote == '\'' && i+1 < len(s.text) && s.text[i+1] == '\'' {
					i++
					continue
				}
				return start, i + 1, nil
			}
		}
		return 0, 0, fmt.Errorf("unterminated quoted scalar")
	}
	if n.Kind == yaml.AliasNode {
		return start, s.plainLineEnd(start, s.inFlow(n)), nil
	}
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return start, s.blockScalarEnd(tokenStart, n.Value), nil
	}
	end, ok := s.plainScalarEnd(tokenStart, n)
	if !ok {
		return 0, 0, fmt.Errorf("unsupported scalar source span")
	}
	return start, end, nil
}

// plainLineEnd returns where the plain text starting at offset ends on its
// line, before a comment, trailing blanks or, in a flow collection, the
// delimiter after it.
func (s *yamlSource) plainLineEnd(offset int, inFlow bool) int {
	end := offset
	for end < len(s.text) {
		ch := s.text[end]
		if lineBreakWidth(s.text[end:]) > 0 || (ch == '#' && (end == offset || s.text[end-1] == ' ' || s.text[end-1] == '\t')) || (inFlow && strings.IndexByte(",]}", ch) >= 0) {
			break
		}
		end++
	}
	return offset + len(strings.TrimRight(s.text[offset:end], " \t"))
}

// plainScalarEnd returns the end of the plain scalar at offset. A plain scalar
// may continue on the following lines, so its lines are folded the way the
// parser folds them until they make up the parsed value.
func (s *yamlSource) plainScalarEnd(offset int, n *yaml.Node) (int, bool) {
	inFlow := s.inFlow(n)
	end := s.plainLineEnd(offset, inFlow)
	matched := 0
	folded := s.text[offset:end]
	for {
		if !strings.HasPrefix(n.Value[matched:], folded) {
			return 0, false
		}
		matched += len(folded)
		if matched == len(n.Value) {
			return end, true
		}
		// The line breaks up to the next text, as the parser reads them: a line
		// or paragraph separator stays as it is, any other becomes a line feed.
		var breaks []string
		next := end
		for next < len(s.text) {
			ch, width := utf8.DecodeRuneInString(s.text[next:])
			if ch == '\u2028' || ch == '\u2029' {
				breaks = append(breaks, string(ch))
			} else if ch == '\n' || ch == '\u0085' || (ch == '\r' && !strings.HasPrefix(s.text[next+1:], "\n")) {
				breaks = append(breaks, "\n")
			} else if ch != ' ' && ch != '\t' && ch != '\r' {
				break
			}
			next += width
		}
		if len(breaks) == 0 || next == len(s.text) {
			return 0, false
		}
		end = s.plainLineEnd(next, inFlow)
		if end == next {
			return 0, false
		}
		// One line feed folds to a space; blank lines are kept as breaks.
		if breaks[0] == "\n" {
			breaks = breaks[1:]
			if len(breaks) == 0 {
				breaks = []string{" "}
			}
		}
		fold := strings.Join(breaks, "")
		folded = fold + s.text[next:end]
	}
}

// blockScalarEnd returns the end of the literal or folded scalar whose
// indicator is at offset, the line break of its last line included. The scalar
// runs until a line indented less than its content, whatever that line holds:
// a key, a comment or a document marker.
func (s *yamlSource) blockScalarEnd(offset int, value string) int {
	end := s.lineEnd(offset)
	if strings.TrimSpace(value) == "" {
		// No line with text belongs to the scalar, so no line tells how far its
		// content is indented. Blank lines after it change nothing unless kept.
		if value == "" {
			return end
		}
		for end < len(s.text) && strings.TrimSpace(s.text[end:s.lineEnd(end)]) == "" {
			end = s.lineEnd(end)
		}
		return end
	}
	keep := strings.Contains(s.blockScalarHeader(offset), "+")
	indent := -1
	for at := end; at < len(s.text); {
		next := s.lineEnd(at)
		line := strings.TrimRight(s.text[at:next], yamlLineBreaks)
		spaces := leadingSpaces(line)
		switch {
		case indent < 0 && strings.TrimSpace(line) == "":
			// A blank line before the first line with text.
		case indent < 0:
			// With an indentation indicator the first line may be indented
			// further than the content; the value has kept the difference.
			indent = spaces
			for _, l := range strings.FieldsFunc(value, func(ch rune) bool { return strings.ContainsRune(yamlLineBreaks, ch) }) {
				if strings.TrimSpace(l) != "" {
					indent -= leadingSpaces(l)
					break
				}
			}
			end = next
		case spaces == len(line) && spaces <= indent:
			// A blank line is content only when more content follows, or when
			// the scalar keeps its trailing breaks.
			if keep {
				end = next
			}
		case spaces < indent || (indent == 0 && isDocumentMarker(line)):
			return end
		default:
			end = next
		}
		at = next
	}
	return end
}

// blockScalarHeader returns the indicators of the block scalar at offset, such
// as "|", ">-" or "|2+".
func (s *yamlSource) blockScalarHeader(offset int) string {
	end := offset + 1
	for end < len(s.text) && strings.IndexByte("+-123456789", s.text[end]) >= 0 {
		end++
	}
	return s.text[offset:end]
}

func leadingSpaces(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

func isDocumentMarker(line string) bool {
	for _, marker := range []string{"---", "..."} {
		if rest, ok := strings.CutPrefix(line, marker); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			return true
		}
	}
	return false
}

func (s *yamlSource) newline(at int) string {
	end := s.lineEnd(at)
	if end > 1 && s.text[end-2:end] == "\r\n" {
		return "\r\n"
	}
	if end > 0 && s.text[end-1] == '\n' {
		return "\n"
	}
	if s.crlf != nil && s.crlf() {
		return windowsNewline
	}
	return determineNewlineSeparator(s.text)
}

func (s *yamlSource) blockColumn(n *yaml.Node) int {
	if n.Kind == yaml.SequenceNode {
		if n.Style&yaml.FlowStyle == 0 && len(n.Content) > 0 {
			if at, ok := s.dashOffset(n, n.Content[0]); ok {
				return at - s.lineStart(at)
			}
		}
		return n.Column - 1
	}
	if n.Kind == yaml.MappingNode && len(n.Content) > 0 {
		return n.Content[0].Column - 1
	}
	return n.Column - 1
}

func (s *yamlSource) indent(n *yaml.Node) int {
	for p := n; p != nil; p = s.parents[p] {
		if p.Kind != yaml.MappingNode {
			continue
		}
		for i := 1; i < len(p.Content); i += 2 {
			child, key := p.Content[i], p.Content[i-1]
			if child.Kind == yaml.MappingNode && child.Style&yaml.FlowStyle == 0 && child.Line > key.Line && child.Column > key.Column {
				return child.Column - key.Column
			}
		}
	}
	return 2
}

func (s *yamlSource) insert(n *yaml.Node, values []*yaml.Node) ([]yamlSourceEdit, error) {
	if len(values) == 0 {
		return nil, nil
	}
	fragment := &yaml.Node{Kind: n.Kind, Tag: n.Tag}
	for _, v := range values {
		fragment.Content = append(fragment.Content, copyYAMLValue(v))
	}
	start, end, err := s.span(n)
	if err != nil {
		return nil, err
	}
	if n.Style&yaml.FlowStyle != 0 {
		fragment.Style = yaml.FlowStyle
		if s.quotesKeys(n) {
			quoteStrings(fragment)
		}
		text, err := renderYAMLFragment(fragment, s.indent(n))
		if err != nil {
			return nil, err
		}
		text = text[1 : len(text)-1]
		if len(n.Content) > 0 {
			_, last, err := s.span(n.Content[len(n.Content)-1])
			if err != nil {
				return nil, err
			}
			// In a collection written one entry per line, the new entries
			// follow the last one, each on its own line with its indentation,
			// and the closing delimiter keeps its line.
			if prefix, ok := s.entryIndent(n); ok && strings.TrimSpace(s.text[last:end-1]) == "" && strings.Contains(s.text[last:end-1], "\n") {
				step := 1
				if n.Kind == yaml.MappingNode {
					step = 2
				}
				separator := "," + s.newline(last) + prefix
				var entries []string
				for i := 0; i < len(fragment.Content); i += step {
					item := &yaml.Node{Kind: n.Kind, Tag: n.Tag, Style: yaml.FlowStyle, Content: fragment.Content[i : i+step]}
					rendered, err := renderYAMLFragment(item, s.indent(n))
					if err != nil {
						return nil, err
					}
					entries = append(entries, rendered[1:len(rendered)-1])
				}
				return []yamlSourceEdit{{last, last, separator + strings.Join(entries, separator)}}, nil
			}
			tail := strings.TrimSpace(s.text[last : end-1])
			if strings.HasPrefix(tail, ",") {
				text = " " + text
			} else {
				text = ", " + text
			}
		}
		return []yamlSourceEdit{{end - 1, end - 1, text}}, nil
	}
	text, err := renderYAMLFragment(fragment, s.indent(n))
	if err != nil {
		return nil, err
	}
	column := s.blockColumn(n)
	nl := s.newline(start)
	text = withNewline(text, nl)
	text = strings.Repeat(" ", column) + strings.ReplaceAll(text, nl, nl+strings.Repeat(" ", column))
	at := s.afterLine(end)
	if at == len(s.text) && (!endsInLineBreak(s.text) || strings.HasSuffix(s.text, "\r")) {
		return s.insertAtEnd(n, text, nl), nil
	}
	return []yamlSourceEdit{{at, at, text + nl}}, nil
}

// insertAtEnd writes text after n at the end of a file with no final line
// break. If n ends in a block scalar, the scalar's value has no break for its
// last line either, and the break added before text would become part of it.
func (s *yamlSource) insertAtEnd(n *yaml.Node, text, nl string) []yamlSourceEdit {
	at := len(s.text)
	if strings.HasSuffix(s.text, "\r") {
		// The carriage return is a line break already; complete it to CRLF.
		return []yamlSourceEdit{{at, at, "\n" + text}}
	}
	edits := []yamlSourceEdit{{at, at, nl + text}}
	n = lastBlockNode(n)
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
		return edits
	}
	start := s.tokenStart(s.offset(n))
	header := s.blockScalarHeader(start)
	if strings.Contains(header, "-") {
		return edits
	}
	lastLine := s.lines[len(s.lines)-1]
	if strings.TrimSpace(s.text[lastLine:]) == "" && endsInLineBreak(n.Value) {
		// The last line holds only indentation, which the value leaves out.
		return []yamlSourceEdit{{lastLine, at, text}}
	}
	return append(edits, yamlSourceEdit{start, start + len(header), strings.Replace(header, "+", "", 1) + "-"})
}

// lastBlockNode returns the node whose text ends the block collection n, or n
// itself when it is a scalar or a flow collection.
func lastBlockNode(n *yaml.Node) *yaml.Node {
	for len(n.Content) > 0 && n.Style&yaml.FlowStyle == 0 {
		n = n.Content[len(n.Content)-1]
	}
	return n
}

func endsInBlockScalar(n *yaml.Node) bool {
	return lastBlockNode(n).Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0
}

// lineStart returns the offset of the line that holds offset.
func (s *yamlSource) lineStart(offset int) int {
	return s.lines[sort.SearchInts(s.lines, offset+1)-1]
}

// leadingBlockDashes returns the byte offsets of consecutive leading YAML
// block sequence indicators ("-") on line, stopping at comments or content.
func leadingBlockDashes(line string) []int {
	var dashes []int
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' || line[i] == '\t' {
			continue
		}
		if line[i] != '-' {
			break
		}
		if i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t' || lineBreakWidth(line[i+1:]) > 0 {
			dashes = append(dashes, i)
			continue
		}
		break
	}
	return dashes
}

// dashOffset returns the byte offset of the indicator ("-") introducing item
// in block sequence parent. Scanning backwards avoids relying on
// parent.Column, which points at the anchor or tag token rather than the
// indicator column on anchored or tagged sequences.
func (s *yamlSource) dashOffset(parent, item *yaml.Node) (int, bool) {
	lineIdx := item.Line - 1
	if lineIdx < 0 || lineIdx >= len(s.lines) {
		return 0, false
	}
	pos := s.offset(item)
	if pos >= s.lines[lineIdx] {
		prefix := s.text[s.lines[lineIdx]:pos]
		if strings.Contains(prefix, "-") && strings.Trim(prefix, " \t-") == "" {
			// Use the rightmost indicator before item so nested items like
			// "- - a" resolve to the inner sequence's dash.
			return s.lines[lineIdx] + strings.LastIndexByte(prefix, '-'), true
		}
	}
	minLine := max(parent.Line-1, 0)
	for line := lineIdx - 1; line >= minLine; line-- {
		lineStart := s.lines[line]
		text := s.text[lineStart:s.lineEnd(lineStart)]
		trimmed := strings.Trim(text, yamlBlanks)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if dashes := leadingBlockDashes(text); len(dashes) > 0 {
			// On a compact nested line such as "- -", pick the rightmost
			// indicator so inner items resolve to the inner sequence dash.
			return lineStart + dashes[len(dashes)-1], true
		}
		break
	}
	return 0, false
}

// dash returns the offset of the indicator of an item of the block sequence
// parent. The item itself can start on a later line, after comments, and an
// empty item is reported right after its dash.
func (s *yamlSource) dash(parent, item *yaml.Node) int {
	if at, ok := s.dashOffset(parent, item); ok {
		return at
	}
	return s.offset(item)
}

// endsInKeptScalar reports whether n ends in a block scalar that keeps its
// trailing line breaks.
func (s *yamlSource) endsInKeptScalar(n *yaml.Node) bool {
	return endsInBlockScalar(n) && strings.Contains(s.blockScalarHeader(s.tokenStart(s.offset(lastBlockNode(n)))), "+")
}

// quotesKeys reports whether the nearest mapping that holds n, or n itself,
// double-quotes all its keys, as every mapping in a JSON manifest does. New
// keys and strings are then double-quoted too, so the edit stays JSON.
func (s *yamlSource) quotesKeys(n *yaml.Node) bool {
	for p := n; p != nil; p = s.parents[p] {
		if p.Kind != yaml.MappingNode || len(p.Content) == 0 {
			continue
		}
		for i := 0; i < len(p.Content); i += 2 {
			if p.Content[i].Style&yaml.DoubleQuotedStyle == 0 {
				return false
			}
		}
		return true
	}
	return false
}

// quoteStrings double-quotes the plain strings in n, keys included.
func quoteStrings(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" && n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
		n.Style |= yaml.DoubleQuotedStyle
	}
	for _, c := range n.Content {
		quoteStrings(c)
	}
}

// entryIndent returns the text before the last entry of a flow collection on
// its line, when nothing else comes before it there.
func (s *yamlSource) entryIndent(n *yaml.Node) (string, bool) {
	first := n.Content[len(n.Content)-1]
	if n.Kind == yaml.MappingNode {
		first = n.Content[len(n.Content)-2]
	}
	start := s.offset(first)
	if start < 0 {
		return "", false
	}
	prefix := s.text[s.lines[first.Line-1]:start]
	return prefix, strings.Trim(prefix, " \t") == ""
}

// entryBefore returns the entry whose text ends right before the entry of
// parent at index, and the block collection that holds it. The first entry of a
// nested sequence item follows an entry of the sequence around it.
func (s *yamlSource) entryBefore(parent *yaml.Node, index int) (*yaml.Node, *yaml.Node) {
	for index == 0 {
		owner := s.parents[parent]
		if owner == nil || owner.Kind != yaml.SequenceNode {
			return nil, nil
		}
		index = slices.Index(owner.Content, parent)
		parent = owner
	}
	return parent, parent.Content[index-1]
}

// detach returns where a removal that ends at the line at end has to stop, and
// the edits to the comments after it, so that a block scalar before the removed
// entry does not take in the lines after it.
func (s *yamlSource) detach(parent *yaml.Node, index, end int) (int, []yamlSourceEdit) {
	holder, before := s.entryBefore(parent, index)
	if before == nil || !endsInBlockScalar(before) {
		return end, nil
	}
	// The blank lines after a "|+" or ">+" scalar are part of its value, up to
	// the first comment. A comment has to be indented less than the scalar.
	var edits []yamlSourceEdit
	kept := s.endsInKeptScalar(before)
	column := s.blockColumn(holder)
	for at := end; at < len(s.text); at = s.lineEnd(at) {
		line := s.text[at:s.lineEnd(at)]
		text := strings.TrimLeft(line, " \t")
		if strings.TrimSpace(text) == "" {
			if kept && len(edits) == 0 {
				end = s.lineEnd(at)
			}
			continue
		}
		if text[0] != '#' {
			break
		}
		width := len(line) - len(text)
		edits = append(edits, yamlSourceEdit{at, at + width, strings.Repeat(" ", min(width, column))})
	}
	return end, edits
}

func (s *yamlSource) remove(parent *yaml.Node, index int) ([]yamlSourceEdit, error) {
	n := parent.Content[index]
	last := n
	stride := 1
	if parent.Kind == yaml.MappingNode {
		last = parent.Content[index+1]
		stride = 2
	}
	if err := safeYAMLSubtree(last); err != nil {
		return nil, err
	}
	start := s.offset(n)
	_, end, err := s.span(last)
	if err != nil {
		return nil, err
	}
	if parent.Style&yaml.FlowStyle != 0 {
		if at := s.offset(parent); parent.Kind == yaml.MappingNode && !strings.HasPrefix(s.text[s.tokenStart(at):], "{") {
			// The pair in "[a: b, c]" is a mapping without braces. The comma
			// after it belongs to the sequence, which keeps an empty mapping. An
			// empty value is reported in front of its colon.
			if colon := s.skipBlank(end); strings.HasPrefix(s.text[colon:], ":") {
				end = len(s.text) - len(strings.TrimLeft(s.text[colon+1:], " \t"))
			}
			return []yamlSourceEdit{{at, end, "{}"}}, nil
		}
		if index+stride < len(parent.Content) {
			end = s.offset(parent.Content[index+stride])
		} else if index > 0 {
			_, previousEnd, err := s.span(parent.Content[index-1])
			if err != nil {
				return nil, err
			}
			start = previousEnd
		} else if comma := s.skipBlank(end); strings.HasPrefix(s.text[comma:], ",") {
			// A collection left empty cannot keep its trailing comma.
			end = comma + 1
		}
	} else {
		if parent.Kind == yaml.SequenceNode {
			start = s.dash(parent, n)
		}
		lineStart := s.lineStart(start)
		if index == 0 && len(parent.Content) > stride {
			prefix := s.text[lineStart:start]
			if strings.Contains(prefix, "-") && strings.Trim(prefix, " -") == "" {
				// The first entry can share its line with the indicators of the
				// sequences around it. Move those to the next entry, preserving
				// comments between.
				next := s.offset(parent.Content[stride])
				if parent.Kind == yaml.SequenceNode {
					next = s.dash(parent, parent.Content[stride])
				}
				end, comments := s.detach(parent, index, s.afterLine(end))
				return append(comments,
					yamlSourceEdit{lineStart, end, ""},
					yamlSourceEdit{s.lineStart(next), next, prefix},
				), nil
			}
		}
		if len(parent.Content) == stride {
			// An empty block container needs an explicit {} or [] value.
			empty := "{}"
			if parent.Kind == yaml.SequenceNode {
				empty = "[]"
			}
			start = s.offset(parent)
			if owner := s.parents[parent]; owner != nil && owner.Kind == yaml.MappingNode {
				for i := 1; i < len(owner.Content); i += 2 {
					if owner.Content[i] == parent {
						key := owner.Content[i-1]
						// Empty containers must remain values of their key, including
						// when the original sequence used indentless dashes.
						keyEnd := s.lineEnd(s.offset(key))
						if parent.Line > key.Line && strings.TrimSpace(s.text[s.offset(key):keyEnd]) == key.Value+":" {
							return []yamlSourceEdit{{s.offset(key) + len(key.Value) + 1, end, " " + empty}}, nil
						}
						if parent.Kind == yaml.SequenceNode && parent.Column == key.Column {
							empty = strings.Repeat(" ", s.indent(parent)) + empty
						}
					}
				}
			}
			return []yamlSourceEdit{{start, end, empty}}, nil
		}
		start = lineStart
		var comments []yamlSourceEdit
		end, comments = s.detach(parent, index, s.afterLine(end))
		// Keep the file's final-newline convention when removing its last item.
		// The line break of a block scalar before it is part of that value.
		if end == len(s.text) && !endsInLineBreak(s.text[:end]) && start > 0 && (index == 0 || !endsInBlockScalar(parent.Content[index-1])) {
			start = len(trimLineBreak(s.text[:start]))
		}
		return append(comments, yamlSourceEdit{start, end, ""}), nil
	}
	return []yamlSourceEdit{{start, end, ""}}, nil
}
