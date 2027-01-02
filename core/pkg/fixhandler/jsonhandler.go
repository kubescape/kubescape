package fixhandler

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/mikefarah/yq/v4/pkg/yqlib"
)

const defaultJSONIndent = 2

// applyFixToJSONContent evaluates the expression used by the YAML path and
// re-encodes the document while preserving untouched numeric literals.
func applyFixToJSONContent(ctx context.Context, jsonAsString, yamlExpression string, fixes []ResourceFixInfo) (string, error) {
	documents, err := readDocuments(ctx, strings.NewReader(jsonAsString), yqlib.NewJSONDecoder())
	if err != nil {
		return "", err
	}
	integerLiterals := restoreJSONNumberLiterals(jsonAsString, documents)

	if len(fixes) > 0 {
		if documents.Len() != 1 {
			return "", fmt.Errorf("expected one document in the JSON manifest; re-scan and use the new report")
		}
		var obj map[string]any
		doc := documents.Front().Value.(*yqlib.CandidateNode)
		docJSON, err := doc.MarshalJSON()
		if err != nil {
			return "", fmt.Errorf("expected a single resource in the JSON manifest; re-scan and use the new report")
		}
		if err := json.Unmarshal(docJSON, &obj); err != nil {
			return "", fmt.Errorf("expected a single resource in the JSON manifest; re-scan and use the new report")
		}
		if err := verifyFixTargets(fixes, []manifestDocument{{identity: manifestIdentityOf(obj), object: obj}}); err != nil {
			return "", err
		}
	}

	allDocuments := list.New()
	allDocuments.PushBackList(documents)

	fixedNodes, err := evaluateJSONFixOperations(yamlExpression, allDocuments)
	if err != nil {
		return "", fmt.Errorf("error fixing JSON, %w", err)
	}

	layout := detectJSONLayout(jsonAsString)
	indent := layout.indent
	if layout.tabs {
		// The encoder indents with spaces only: one space per level is turned
		// into a tab below.
		indent = 1
	}
	var fixed bytes.Buffer
	printer := yqlib.NewPrinter(
		yqlib.NewJSONEncoder(yqlib.JsonPreferences{Indent: indent}),
		yqlib.NewSinglePrinterWriter(&fixed),
	)
	if err := printer.PrintResults(fixedNodes); err != nil {
		return "", fmt.Errorf("error encoding JSON, %w", err)
	}

	encoded := preserveJSONIntegerLiterals(fixed.String(), fixedNodes, integerLiterals)
	return layout.apply(encoded), nil
}

// evaluateJSONFixOperations validates each path against the current JSON
// document before yq evaluates it. In particular, a mapping key must not
// be reinterpreted as an index into a sequence by the fallback evaluator.
func evaluateJSONFixOperations(expression string, documents *list.List) (*list.List, error) {
	if strings.TrimSpace(expression) == "" {
		return yqlib.NewAllAtOnceEvaluator().EvaluateCandidateNodes(expression, documents)
	}

	parts, err := splitYAMLPipeline(expression)
	if err != nil {
		return nil, err
	}

	for i := 0; i < len(parts); i++ {
		part := strings.TrimSpace(parts[i])

		if separateDocumentSelector.MatchString(part) && i+1 < len(parts) &&
			strings.HasPrefix(strings.TrimSpace(parts[i+1]), ".") {
			i++
			part += " | " + strings.TrimSpace(parts[i])
		}

		operations, err := parseYAMLOperations(part)
		if err != nil {
			return nil, err
		}

		for _, operation := range operations {
			for element := documents.Front(); element != nil; element = element.Next() {
				node := element.Value.(*yqlib.CandidateNode)
				if operation.document >= 0 && node.GetDocument() != uint(operation.document) {
					continue
				}
				if err := validateJSONMappingPath(node, operation.path); err != nil {
					return nil, err
				}
			}
		}

		documents, err = yqlib.NewAllAtOnceEvaluator().EvaluateCandidateNodes(part, documents)
		if err != nil {
			return nil, err
		}
	}

	return documents, nil
}

// validateJSONMappingPath rejects mapping-key operations on existing
// sequences, including sequences reached through wildcard paths.
func validateJSONMappingPath(node *yqlib.CandidateNode, path []yamlPathPart) error {
	if node == nil || len(path) == 0 {
		return nil
	}

	part := path[0]

	if !part.sequence {
		if node.Kind == yqlib.SequenceNode {
			return fmt.Errorf("cannot apply mapping key %q to a JSON sequence; re-scan and use the new report", part.key)
		}

		if node.Kind != yqlib.MappingNode {
			return nil
		}

		// yq treats '*' and '?' in mapping keys as patterns, even when
		// quoted. Fix paths identify literal keys, not mapping patterns.
		// Reject expanded matches rather than editing unintended keys.
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i].Value
			if !matchesJSONMappingKey(key, part.key) {
				continue
			}
			if key != part.key {
				return fmt.Errorf("mapping key %q would match nonliteral key %q; re-scan and use the new report", part.key, key)
			}
			if err := validateJSONMappingPath(node.Content[i+1], path[1:]); err != nil {
				return err
			}
		}
		return nil
	}

	if node.Kind == yqlib.MappingNode {
		return fmt.Errorf("cannot apply sequence index to a JSON mapping; re-scan and use the new report")
	}

	if node.Kind != yqlib.SequenceNode {
		return nil
	}

	if part.wildcard {
		for _, child := range node.Content {
			if err := validateJSONMappingPath(child, path[1:]); err != nil {
				return err
			}
		}
		return nil
	}

	if part.index < 0 || part.index >= len(node.Content) {
		return nil
	}

	return validateJSONMappingPath(node.Content[part.index], path[1:])
}

// matchesJSONMappingKey follows yq's byte-based mapping-key pattern semantics:
// '*' matches zero or more bytes and '?' matches one byte.
func matchesJSONMappingKey(name, pattern string) bool {
	ni, pi := 0, 0
	star, retry := -1, 0

	for ni < len(name) {
		switch {
		case pi < len(pattern) && pattern[pi] == '*':
			star = pi
			retry = ni
			pi++
		case pi < len(pattern) &&
			(pattern[pi] == '?' || pattern[pi] == name[ni]):
			ni++
			pi++
		case star >= 0:
			retry++
			ni = retry
			pi = star + 1
		default:
			return false
		}
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}

	return pi == len(pattern)
}

// jsonLayout is the whitespace a JSON manifest was written with: the indent
// per nesting level, whether it is made of tabs, the line break, and what
// follows the document, such as a final line break or none. JSON has
// nothing else re-encoding could lose, so a fixed file keeps it all and only
// the lines a fix changes differ from the original.
type jsonLayout struct {
	indent  int
	tabs    bool
	newline string
	// end is the whitespace after the document's last character. json.dump
	// in Python and JSON.stringify in JavaScript write no final line break,
	// and the encoder always writes one.
	end string
}

// detectJSONLayout reads the indentation of the first nested line and the
// first line break. A minified document has neither, and re-encoding it
// pretty-printed with LF line breaks is preferable to emitting a single line
// the user then has to read.
func detectJSONLayout(jsonAsString string) jsonLayout {
	layout := jsonLayout{indent: defaultJSONIndent, newline: "\n"}
	layout.end = jsonAsString[len(strings.TrimRight(jsonAsString, " \t\r\n")):]
	if i := strings.IndexByte(jsonAsString, '\n'); i > 0 && jsonAsString[i-1] == '\r' {
		layout.newline = "\r\n"
	}
	for _, line := range strings.Split(jsonAsString, "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || len(trimmed) == len(line) {
			continue
		}
		if line[0] == '\t' {
			layout.tabs = true
		} else if spaces := len(line) - len(strings.TrimLeft(line, " ")); spaces > 0 {
			layout.indent = spaces
		}
		break
	}
	return layout
}

// apply rewrites the encoder's output, indented with spaces (one per level
// when the layout uses tabs) and broken with LF, in the layout. A JSON
// encoder escapes line breaks inside strings, so every line break and every
// line's leading spaces in its output are layout, never content.
func (l jsonLayout) apply(encoded string) string {
	encoded = strings.TrimRight(encoded, "\n")
	if !l.tabs && l.newline == "\n" {
		return encoded + l.end
	}
	lines := strings.Split(encoded, "\n")
	if l.tabs {
		for i, line := range lines {
			trimmed := strings.TrimLeft(line, " ")
			lines[i] = strings.Repeat("\t", len(line)-len(trimmed)) + trimmed
		}
	}
	return strings.Join(lines, l.newline) + l.end
}

// isJSONSource reports whether a scanned file is JSON rather than YAML. The
// report records the type it parsed, and the extension is the fallback for a
// caller that only has the path.
func isJSONSource(filePath string) bool {
	return strings.EqualFold(strings.TrimPrefix(pathExtension(filePath), "."), "json")
}

func pathExtension(filePath string) string {
	if idx := strings.LastIndex(filePath, "."); idx != -1 {
		return filePath[idx:]
	}
	return ""
}

// countDocuments reports how many documents a manifest holds. JSON is always a
// single document; YAML separates them with ---.
func countDocuments(ctx context.Context, filePath string) (int, error) {
	content, err := GetFileString(filePath)
	if err != nil {
		return 0, err
	}
	return countDocumentsInString(ctx, filePath, content)
}

func countDocumentsWithRoot(ctx context.Context, filePath string, root *os.Root) (int, error) {
	if root == nil {
		return countDocuments(ctx, filePath)
	}
	content, err := readManifestFileFromRoot(root, filePath)
	if err != nil {
		return 0, fmt.Errorf("error reading file %s: %w", filePath, err)
	}
	return countDocumentsInString(ctx, filePath, string(content))
}

func countDocumentsInString(ctx context.Context, filePath, content string) (int, error) {
	total, _, err := inspectDocumentsInString(ctx, filePath, content)
	return total, err
}

func inspectDocumentsWithRoot(ctx context.Context, filePath string, root *os.Root) (int, map[int]bool, error) {
	var content string
	if root == nil {
		b, err := readManifestFile(filePath)
		if err != nil {
			return 0, nil, fmt.Errorf("error reading file %s: %w", filePath, err)
		}
		content = string(b)
	} else {
		b, err := readManifestFileFromRoot(root, filePath)
		if err != nil {
			return 0, nil, fmt.Errorf("error reading file %s: %w", filePath, err)
		}
		content = string(b)
	}
	return inspectDocumentsInString(ctx, filePath, content)
}

func inspectDocumentsInString(ctx context.Context, filePath, content string) (int, map[int]bool, error) {
	if !isJSONSource(filePath) {
		docs, err := decodeDocumentRoots(content)
		if err != nil {
			return 0, nil, err
		}
		targets, err := yamlWorkloadDocuments(docs)
		if err != nil {
			return 0, nil, err
		}
		wrapped := make(map[int]bool)
		for i, target := range targets {
			if target.unsupportedErr != "" {
				wrapped[i] = true
			}
		}
		return len(targets), wrapped, nil
	}

	decoder := yqlib.NewJSONDecoder()
	documents, err := readDocuments(ctx, strings.NewReader(content), decoder)
	if err != nil {
		return 0, nil, err
	}
	wrapped := make(map[int]bool)
	idx := 0
	for elem := documents.Front(); elem != nil; elem = elem.Next() {
		if node, ok := elem.Value.(*yqlib.CandidateNode); ok && isWrappedDocumentNode(node) {
			wrapped[idx] = true
		}
		idx++
	}
	return documents.Len(), wrapped, nil
}

func isWrappedDocumentNode(node *yqlib.CandidateNode) bool {
	if node == nil {
		return false
	}
	if node.Kind == yqlib.SequenceNode {
		return true
	}
	if node.Kind != yqlib.MappingNode {
		return false
	}
	// Same rule as the YAML editor's isListWrapperMap: a typed list such as a
	// DeploymentList wraps its items unless it is named, which makes it an
	// object of a kind that merely ends in List.
	kind := mappingValue(node, "kind")
	if kind == nil || !strings.HasSuffix(kind.Value, "List") {
		return false
	}
	if kind.Value == "List" {
		return true
	}
	metadata := mappingValue(node, "metadata")
	for _, key := range []string{"name", "generateName"} {
		if name := mappingValue(metadata, key); name != nil && name.Tag == "!!str" && name.Value != "" {
			return false
		}
	}
	return true
}

// mappingValue returns the value of key in node. When an object repeats a key,
// the last one counts, as it does for the scanner.
func mappingValue(node *yqlib.CandidateNode, key string) *yqlib.CandidateNode {
	if node == nil || node.Kind != yqlib.MappingNode {
		return nil
	}
	var value *yqlib.CandidateNode
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			value = node.Content[i+1]
		}
	}
	return value
}

// restoreJSONNumberLiterals recovers the source text after yq's float64 decode.
// It returns bare integer literals that yq also respells when encoding.
func restoreJSONNumberLiterals(source string, documents *list.List) map[string]struct{} {
	decoder := json.NewDecoder(strings.NewReader(source))
	decoder.UseNumber()
	var literals []string
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		if number, ok := token.(json.Number); ok {
			literals = append(literals, number.String())
		}
	}

	numbers := jsonNumberNodes(documents)
	if len(numbers) != len(literals) {
		return nil
	}

	var integers map[string]struct{}
	for i, node := range numbers {
		literal := literals[i]
		node.Value = literal
		if strings.ContainsAny(literal, ".eE") {
			node.Tag = "!!float"
			continue
		}
		node.Tag = "!!int"
		if _, err := strconv.ParseInt(literal, 10, 64); err != nil {
			// Keep large integers numeric through evaluation and encoding.
			node.Tag = "!!float"
		} else if literal != "-0" {
			continue
		}
		if integers == nil {
			integers = make(map[string]struct{})
		}
		integers[literal] = struct{}{}
	}
	return integers
}

// The encoder writes mapping values and sequence items in document order.
func jsonNumberNodes(documents *list.List) []*yqlib.CandidateNode {
	var numbers []*yqlib.CandidateNode
	var collect func(node *yqlib.CandidateNode)
	collect = func(node *yqlib.CandidateNode) {
		switch node.Kind {
		case yqlib.ScalarNode:
			if node.Tag == "!!int" || node.Tag == "!!float" {
				numbers = append(numbers, node)
			}
		case yqlib.MappingNode:
			for i := 1; i < len(node.Content); i += 2 {
				collect(node.Content[i])
			}
		case yqlib.SequenceNode:
			for _, child := range node.Content {
				collect(child)
			}
		}
	}
	for element := documents.Front(); element != nil; element = element.Next() {
		collect(element.Value.(*yqlib.CandidateNode))
	}
	return numbers
}

// yq writes -0 as 0 through int64 and rounds bare out-of-range integers
// through float64. Use the evaluated nodes to restore just those number
// tokens, so a fix's replacement values and numeric-looking strings survive.
func preserveJSONIntegerLiterals(encoded string, documents *list.List, originals map[string]struct{}) string {
	if len(originals) == 0 {
		return encoded
	}
	numbers := jsonNumberNodes(documents)
	decoder := json.NewDecoder(strings.NewReader(encoded))
	decoder.UseNumber()
	var restored strings.Builder
	i, last := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF && i == len(numbers) && last != 0 {
			restored.WriteString(encoded[last:])
			return restored.String()
		}
		if err != nil {
			return encoded
		}
		number, ok := token.(json.Number)
		if !ok {
			continue
		}
		if i == len(numbers) {
			return encoded
		}
		literal := numbers[i].Value
		i++
		if _, ok := originals[literal]; !ok || number.String() == literal {
			continue
		}
		end := int(decoder.InputOffset())
		restored.WriteString(encoded[last : end-len(number.String())])
		restored.WriteString(literal)
		last = end
	}
}
