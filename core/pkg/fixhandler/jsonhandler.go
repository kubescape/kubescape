package fixhandler

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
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
	restoreJSONNumberLiterals(jsonAsString, documents)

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

	var fixed bytes.Buffer
	printer := yqlib.NewPrinter(
		yqlib.NewJSONEncoder(yqlib.JsonPreferences{Indent: detectJSONIndent(jsonAsString)}),
		yqlib.NewSinglePrinterWriter(&fixed),
	)
	if err := printer.PrintResults(fixedNodes); err != nil {
		return "", fmt.Errorf("error encoding JSON, %w", err)
	}

	return fixed.String(), nil
}

// detectJSONIndent reads the indentation of the first nested line so a fixed
// file keeps the spacing it was written with. A minified document has none, and
// re-encoding it pretty-printed is preferable to emitting a single line the
// user then has to read.
func detectJSONIndent(jsonAsString string) int {
	for _, line := range strings.Split(jsonAsString, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || len(trimmed) == len(line) {
			continue
		}
		if strings.HasPrefix(trimmed, "\t") {
			return defaultJSONIndent
		}
		return len(line) - len(trimmed)
	}
	return defaultJSONIndent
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

// restoreJSONNumberLiterals gives every number of the decoded documents back
// the text it has in the source. yq decodes a JSON number as a float64, which
// rounds an integer above 2^53 (9007199254740993 becomes 9007199254740992) and
// respells others (1e3 becomes 1000, 1.0 becomes 1), though no fix touches
// them. Its JSON encoder writes an integer exactly and a fractional or
// exponent literal verbatim, so with the source text the numbers a fix leaves
// alone are written as they were.
//
// The source's numbers and the decoded tree's number nodes are both in
// document order: mapping keys are strings, and yq keeps members and items in
// source order. If the counts differ, the documents are left as decoded.
func restoreJSONNumberLiterals(source string, documents *list.List) {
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
	if len(numbers) != len(literals) {
		return
	}

	for i, node := range numbers {
		literal := literals[i]
		if !strings.ContainsAny(literal, ".eE") {
			// An integer beyond int64 can't be written exactly either way.
			if _, err := strconv.ParseInt(literal, 10, 64); err != nil {
				continue
			}
			node.Tag = "!!int"
		} else {
			node.Tag = "!!float"
		}
		node.Value = literal
	}
}
