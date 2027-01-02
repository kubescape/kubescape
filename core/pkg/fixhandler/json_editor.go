package fixhandler

import (
	"context"
	"fmt"
	"slices"

	"github.com/mikefarah/yq/v4/pkg/yqlib"
	"gopkg.in/yaml.v3"
)

// Limit recursion and the depth of any missing maps created by a fix. This
// applies to edit paths, not to unrelated fields in the source document.
const maxJSONEditDepth = 256

// editJSON applies the in-place editor's literal operations to a decoded JSON
// document. The general yq evaluator pads lists and cannot observe cancellation.
func editJSON(ctx context.Context, doc *yqlib.CandidateNode, expression string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	limit := getMaxManifestSize()
	if int64(len(expression)) > limit {
		return fmt.Errorf("JSON edit expression exceeds the manifest size limit")
	}
	ops, err := parseYAMLOperations(expression)
	if err != nil {
		return err
	}
	editor := jsonEditor{remaining: limit}
	for i, op := range ops {
		if op.document > 0 {
			return fmt.Errorf("JSON edit %d: document index %d out of range", i+1, op.document)
		}
		if len(op.path) > maxJSONEditDepth {
			return fmt.Errorf("JSON edit %d: path exceeds %d components", i+1, maxJSONEditDepth)
		}
		if err := editor.apply(ctx, doc, op); err != nil {
			return fmt.Errorf("JSON edit %d: %w", i+1, err)
		}
	}
	return ctx.Err()
}

// jsonEditor edits the fallback's private tree in order. A failed edit discards
// the whole tree. No intermediate document is serialized or returned.
type jsonEditor struct {
	remaining int64
}

// Use the manifest size limit as a shared work budget across all operations.
// Count visited nodes and the bytes of keys and literals, including each copy
// made by a wildcard. Check cancellation throughout the walk.
func (e *jsonEditor) charge(ctx context.Context, text string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.remaining -= 1 + int64(len(text))
	if e.remaining < 0 {
		return fmt.Errorf("JSON edits exceed the manifest size budget")
	}
	return nil
}

func (e *jsonEditor) apply(ctx context.Context, n *yqlib.CandidateNode, op yamlOperation) error {
	if len(op.path) == 0 {
		return e.write(ctx, n, op)
	}
	part := op.path[0]
	op.path = op.path[1:]
	if err := e.charge(ctx, part.key); err != nil {
		return err
	}
	if n.Tag == "!!null" && op.kind != "del" {
		if n.Parent != nil && n.Parent.Kind == yqlib.SequenceNode {
			return fmt.Errorf("cannot edit fields of a null list item; re-scan and use the new report")
		}
		n.Kind, n.Tag, n.Value = yqlib.MappingNode, "!!map", ""
		if part.sequence {
			n.Kind, n.Tag = yqlib.SequenceNode, "!!seq"
		}
	}
	if part.sequence {
		return e.index(ctx, n, part, op)
	}
	if n.Kind != yqlib.MappingNode {
		return fmt.Errorf("path requires a mapping; re-scan and use the new report")
	}
	// As in mappingValue, the last occurrence of a repeated key wins.
	for i := len(n.Content) - 2; i >= 0; i -= 2 {
		if err := e.charge(ctx, ""); err != nil {
			return err
		}
		if n.Content[i].Value == part.key {
			if op.kind == "del" && len(op.path) == 0 {
				n.Content = slices.Delete(n.Content, i, i+2)
				return nil
			}
			return e.apply(ctx, n.Content[i+1], op)
		}
	}
	if op.kind == "del" {
		return fmt.Errorf("delete path does not exist")
	}
	key := &yqlib.CandidateNode{Kind: yqlib.ScalarNode, Tag: "!!str", Value: part.key}
	_, child := n.AddKeyValueChild(key, &yqlib.CandidateNode{Kind: yqlib.ScalarNode, Tag: "!!null"})
	return e.apply(ctx, child, op)
}

func (e *jsonEditor) index(ctx context.Context, n *yqlib.CandidateNode, part yamlPathPart, op yamlOperation) error {
	if n.Kind != yqlib.SequenceNode {
		return fmt.Errorf("path requires a sequence; re-scan and use the new report")
	}
	remove := op.kind == "del" && len(op.path) == 0
	if part.wildcard {
		if len(n.Content) == 0 {
			return fmt.Errorf("wildcard has no targets; re-scan and use the new report")
		}
		if remove {
			n.Content = nil
			return nil
		}
		for _, child := range n.Content {
			if err := e.apply(ctx, child, op); err != nil {
				return err
			}
		}
		return nil
	}
	// A leaf write such as capabilities.drop[0] can append a value.
	// Editing a field of a list item requires that item to still exist.
	if part.index == len(n.Content) && len(op.path) == 0 && !remove {
		n.Content = append(n.Content, &yqlib.CandidateNode{Kind: yqlib.ScalarNode, Tag: "!!null", Parent: n})
	}
	if part.index >= len(n.Content) {
		return fmt.Errorf("sequence index %d out of range; re-scan and use the new report", part.index)
	}
	if remove {
		n.Content = slices.Delete(n.Content, part.index, part.index+1)
		return nil
	}
	return e.apply(ctx, n.Content[part.index], op)
}

func (e *jsonEditor) write(ctx context.Context, n *yqlib.CandidateNode, op yamlOperation) error {
	if op.kind != "+=" {
		return e.setValue(ctx, n, op.value)
	}
	if n.Tag == "!!null" {
		n.Kind, n.Tag, n.Value = yqlib.SequenceNode, "!!seq", ""
	}
	if n.Kind != yqlib.SequenceNode {
		return fmt.Errorf("append requires a sequence")
	}
	values := []*yaml.Node{op.value}
	if op.value.Kind == yaml.SequenceNode {
		values = op.value.Content
	}
	return e.appendValues(ctx, n, values)
}

// Copy the parsed literal into the JSON tree, keeping scalar types and key order.
func (e *jsonEditor) setValue(ctx context.Context, n *yqlib.CandidateNode, value *yaml.Node) error {
	if err := e.charge(ctx, value.Value); err != nil {
		return err
	}
	n.Tag, n.Value, n.Content = value.Tag, value.Value, nil
	switch value.Kind {
	case yaml.MappingNode:
		n.Kind = yqlib.MappingNode
	case yaml.SequenceNode:
		n.Kind = yqlib.SequenceNode
	default:
		n.Kind = yqlib.ScalarNode
	}
	return e.appendValues(ctx, n, value.Content)
}

func (e *jsonEditor) appendValues(ctx context.Context, n *yqlib.CandidateNode, values []*yaml.Node) error {
	for _, value := range values {
		child := n.CreateChild()
		if err := e.setValue(ctx, child, value); err != nil {
			return err
		}
		n.Content = append(n.Content, child)
	}
	return nil
}
