package fixhandler

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/mikefarah/yq/v4/pkg/yqlib"
)

const defaultJSONIndent = 2

// applyFixToJSONContent evaluates the same expression the YAML path uses and
// re-encodes the document. The YAML path splices the fixed lines back into the
// original text to keep comments and layout; JSON carries neither, so
// re-encoding loses nothing but the original whitespace.
func applyFixToJSONContent(ctx context.Context, jsonAsString, yamlExpression string, fixes []ResourceFixInfo) (string, error) {
	documents, err := readDocuments(ctx, strings.NewReader(jsonAsString), yqlib.NewJSONDecoder())
	if err != nil {
		return "", err
	}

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
		if err := verifyFixTargets(fixes, []manifestDocument{{identity: manifestIdentityOf(obj)}}); err != nil {
			return "", err
		}
	}

	allDocuments := list.New()
	allDocuments.PushBackList(documents)

	fixedNodes, err := yqlib.NewAllAtOnceEvaluator().EvaluateCandidateNodes(yamlExpression, allDocuments)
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

	return layout.apply(fixed.String()), nil
}

// jsonLayout is the whitespace a JSON manifest was written with: the indent
// per nesting level, whether it is made of tabs, and the line break. JSON has
// nothing else re-encoding could lose, so a fixed file keeps it all and only
// the lines a fix changes differ from the original.
type jsonLayout struct {
	indent  int
	tabs    bool
	newline string
}

// detectJSONLayout reads the indentation of the first nested line and the
// first line break. A minified document has neither, and re-encoding it
// pretty-printed with LF line breaks is preferable to emitting a single line
// the user then has to read.
func detectJSONLayout(jsonAsString string) jsonLayout {
	layout := jsonLayout{indent: defaultJSONIndent, newline: "\n"}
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
	if !l.tabs && l.newline == "\n" {
		return encoded
	}
	lines := strings.Split(encoded, "\n")
	if l.tabs {
		for i, line := range lines {
			trimmed := strings.TrimLeft(line, " ")
			lines[i] = strings.Repeat("\t", len(line)-len(trimmed)) + trimmed
		}
	}
	return strings.Join(lines, l.newline)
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
	decoder := yqlib.NewYamlDecoder(yqlib.ConfiguredYamlPreferences)
	if isJSONSource(filePath) {
		decoder = yqlib.NewJSONDecoder()
	}

	documents, err := readDocuments(ctx, strings.NewReader(content), decoder)
	if err != nil {
		return 0, err
	}
	return documents.Len(), nil
}
