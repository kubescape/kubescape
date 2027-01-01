package cautils

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"
)

// terraformJSONSuffix ends the name of a file in Terraform's JSON syntax, such
// as main.tf.json. Tools that generate configuration, like CDK for Terraform,
// write it.
const terraformJSONSuffix = ".json"

// parseTerraformFile parses a configuration file in the syntax its name says.
// The result always has a *hclsyntax.Body, so that everything that reads a
// configuration treats both syntaxes the same way.
func parseTerraformFile(parser *hclparse.Parser, content []byte, path string) (*hcl.File, hcl.Diagnostics) {
	if strings.HasSuffix(path, terraformJSONSuffix) {
		return parseTerraformJSON(content, path)
	}
	return parser.ParseHCL(content, path)
}

// parseTerraformJSON converts a file in JSON syntax to the native syntax tree
// (https://developer.hashicorp.com/terraform/language/syntax/json). Only the
// blocks that decide the Kubernetes objects are converted.
//
// JSON has no difference between a nested block and an argument that is a map.
// Terraform knows it from the schema of the provider, see
// terraformJSONMapArgument.
func parseTerraformJSON(content []byte, path string) (*hcl.File, hcl.Diagnostics) {
	// The HCL parser has no nesting limit, and running out of stack can't be
	// recovered from. This one has a limit.
	var raw json.RawMessage
	if err := json.Unmarshal(content, &raw); err != nil {
		return nil, hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  "Invalid JSON",
			Detail:   err.Error(),
			Subject:  &hcl.Range{Filename: path, Start: hcl.InitialPos, End: hcl.InitialPos},
		}}
	}
	root, diags := hcljson.ParseExpression(content, path)
	if diags.HasErrors() {
		return nil, diags
	}
	c := terraformJSONConverter{}
	body := &hclsyntax.Body{Attributes: hclsyntax.Attributes{}, SrcRange: root.Range(), EndRange: endOf(root.Range())}
	for _, property := range c.properties(root) {
		switch property.name {
		case "resource":
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 2, c.resourceBody)...)
		case "module":
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 1, c.moduleBody)...)
		case "variable":
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 1, c.variableBody)...)
		case "locals":
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 0, c.argumentsBody)...)
		}
	}
	if c.diags.HasErrors() {
		return nil, c.diags
	}
	return &hcl.File{Body: body, Bytes: content}, nil
}

// terraformJSONMapArguments are the arguments of the kubernetes provider that
// are maps. Every other JSON object in a typed resource is a nested block.
var terraformJSONMapArguments = map[string]bool{
	"annotations":             true,
	"binary_data":             true,
	"binary_data_wo":          true,
	"capacity":                true,
	"data":                    true,
	"data_wo":                 true,
	"default":                 true,
	"default_request":         true,
	"hard":                    true,
	"labels":                  true,
	"limits":                  true,
	"match_labels":            true,
	"max":                     true,
	"max_limit_request_ratio": true,
	"min":                     true,
	"node_selector":           true,
	"options":                 true,
	"requests":                true,
	"volume_attributes":       true,
}

// terraformJSONMapArgument reports whether name is a map argument, and not a
// nested block, of a typed resource. Two names are one in some resources and
// the other in the rest.
func terraformJSONMapArgument(resourceType, name string) bool {
	switch name {
	case "parameters":
		return strings.HasPrefix(resourceType, "kubernetes_storage_class")
	case "selector":
		kind := typedResourceGVK[resourceType].kind
		return kind == "Service" || kind == "ReplicationController"
	}
	return terraformJSONMapArguments[name]
}

// terraformJSONListArguments are the arguments of the kubernetes provider that
// are lists of plain values. An empty array for any other name of a typed
// resource means no blocks. If an argument is missing here, leaving its empty
// list out makes no difference to Kubernetes.
var terraformJSONListArguments = map[string]bool{
	"access_modes":                true,
	"add":                         true,
	"admission_review_versions":   true,
	"api_groups":                  true,
	"api_versions":                true,
	"args":                        true,
	"command":                     true,
	"drop":                        true,
	"except":                      true,
	"external_ips":                true,
	"hostnames":                   true,
	"hosts":                       true,
	"load_balancer_source_ranges": true,
	"mount_options":               true,
	"nameservers":                 true,
	"non_resource_urls":           true,
	"operations":                  true,
	"policy_types":                true,
	"resource_names":              true,
	"resources":                   true,
	"searches":                    true,
	"supplemental_groups":         true,
	"values":                      true,
	"verbs":                       true,
}

type terraformJSONConverter struct {
	diags hcl.Diagnostics
}

type terraformJSONProperty struct {
	name      string
	nameRange hcl.Range
	value     hcl.Expression
}

func (c *terraformJSONConverter) fail(at hcl.Range, format string, args ...any) {
	c.diags = append(c.diags, &hcl.Diagnostic{
		Severity: hcl.DiagError,
		Summary:  "Invalid Terraform JSON configuration",
		Detail:   fmt.Sprintf(format, args...),
		Subject:  &at,
	})
}

// properties returns the properties of the object that stands for a body or
// for the labels of a block. It can also be given as an array of objects, and
// null has none. A property named "//" is a comment.
func (c *terraformJSONConverter) properties(expr hcl.Expression) []terraformJSONProperty {
	if isTerraformJSONNull(expr) {
		return nil
	}
	if items, diags := hcl.ExprList(expr); !diags.HasErrors() {
		var all []terraformJSONProperty
		for _, item := range items {
			all = append(all, c.objectProperties(item)...)
		}
		return all
	}
	return c.objectProperties(expr)
}

func (c *terraformJSONConverter) objectProperties(expr hcl.Expression) []terraformJSONProperty {
	pairs, diags := hcl.ExprMap(expr)
	if diags.HasErrors() {
		c.fail(expr.StartRange(), "A JSON object is required here.")
		return nil
	}
	properties := make([]terraformJSONProperty, 0, len(pairs))
	for _, pair := range pairs {
		if name := terraformJSONText(pair.Key); name != "//" {
			properties = append(properties, terraformJSONProperty{name: name, nameRange: pair.Key.Range(), value: pair.Value})
		}
	}
	return properties
}

// labeledBlocks converts the value of a property to blocks. Each label is one
// more level of objects, with the label as the property name.
func (c *terraformJSONConverter) labeledBlocks(property terraformJSONProperty, labels int, body func(hcl.Expression, []string) *hclsyntax.Body) hclsyntax.Blocks {
	return c.unpackBlocks(property.name, property.nameRange, property.value, labels, nil, body)
}

func (c *terraformJSONConverter) unpackBlocks(blockType string, header hcl.Range, value hcl.Expression, labelsLeft int, labels []string, body func(hcl.Expression, []string) *hclsyntax.Body) hclsyntax.Blocks {
	var blocks hclsyntax.Blocks
	if labelsLeft > 0 {
		for _, property := range c.properties(value) {
			// The block starts at its last label: the properties above it are
			// shared with other blocks.
			withLabel := append(labels[:len(labels):len(labels)], property.name)
			blocks = append(blocks, c.unpackBlocks(blockType, property.nameRange, property.value, labelsLeft-1, withLabel, body)...)
		}
		return blocks
	}
	if isTerraformJSONNull(value) {
		return nil
	}
	items, diags := hcl.ExprList(value)
	if diags.HasErrors() {
		return hclsyntax.Blocks{newTerraformJSONBlock(blockType, header, labels, value, body)}
	}
	for _, item := range items {
		if isTerraformJSONNull(item) {
			continue
		}
		start := header
		if len(items) > 1 {
			start = item.StartRange()
		}
		blocks = append(blocks, newTerraformJSONBlock(blockType, start, labels, item, body))
	}
	return blocks
}

func newTerraformJSONBlock(blockType string, header hcl.Range, labels []string, value hcl.Expression, body func(hcl.Expression, []string) *hclsyntax.Body) *hclsyntax.Block {
	labelRanges := make([]hcl.Range, len(labels))
	for i := range labelRanges {
		labelRanges[i] = header
	}
	return &hclsyntax.Block{
		Type:            blockType,
		Labels:          labels,
		Body:            body(value, labels),
		TypeRange:       header,
		LabelRanges:     labelRanges,
		OpenBraceRange:  value.StartRange(),
		CloseBraceRange: endOf(value.Range()),
	}
}

func newTerraformJSONBody(value hcl.Expression) *hclsyntax.Body {
	return &hclsyntax.Body{Attributes: hclsyntax.Attributes{}, SrcRange: value.Range(), EndRange: endOf(value.Range())}
}

func (c *terraformJSONConverter) setAttribute(body *hclsyntax.Body, property terraformJSONProperty, expr hclsyntax.Expression) {
	if expr == nil {
		return
	}
	if _, exists := body.Attributes[property.name]; exists {
		c.fail(property.nameRange, "The argument %q was already set.", property.name)
		return
	}
	body.Attributes[property.name] = &hclsyntax.Attribute{
		Name:        property.name,
		Expr:        expr,
		SrcRange:    hcl.RangeBetween(property.nameRange, property.value.Range()),
		NameRange:   property.nameRange,
		EqualsRange: endOf(property.nameRange),
	}
}

// argumentsBody converts a body that only has arguments.
func (c *terraformJSONConverter) argumentsBody(value hcl.Expression, _ []string) *hclsyntax.Body {
	body := newTerraformJSONBody(value)
	for _, property := range c.objectProperties(value) {
		c.setAttribute(body, property, c.expression(property.value))
	}
	return body
}

// moduleBody converts a module block. Its source is text without templates.
func (c *terraformJSONConverter) moduleBody(value hcl.Expression, _ []string) *hclsyntax.Body {
	body := newTerraformJSONBody(value)
	for _, property := range c.objectProperties(value) {
		if property.name == "source" {
			c.setAttribute(body, property, terraformJSONLiteral(property.value))
			continue
		}
		c.setAttribute(body, property, c.expression(property.value))
	}
	return body
}

// variableBody converts the arguments of a variable that are read. None of
// them can have templates, and the type is an expression in a string.
func (c *terraformJSONConverter) variableBody(value hcl.Expression, _ []string) *hclsyntax.Body {
	body := newTerraformJSONBody(value)
	for _, property := range c.objectProperties(value) {
		switch property.name {
		case "type":
			c.setAttribute(body, property, c.nativeExpression(property.value))
		case "default", "nullable", "sensitive":
			c.setAttribute(body, property, terraformJSONLiteral(property.value))
		}
	}
	return body
}

func (c *terraformJSONConverter) resourceBody(value hcl.Expression, labels []string) *hclsyntax.Body {
	if _, typed := typedResourceGVK[labels[0]]; !typed {
		// kubernetes_manifest and kubectl_manifest have no blocks that are
		// read, and other resources are only the target of an override.
		return c.argumentsBody(value, labels)
	}
	return c.typedBody(value, labels)
}

// typedBody converts the body of a typed resource or of a block in it.
func (c *terraformJSONConverter) typedBody(value hcl.Expression, labels []string) *hclsyntax.Body {
	resourceType := labels[0]
	nested := func(value hcl.Expression, _ []string) *hclsyntax.Body { return c.typedBody(value, labels) }
	body := newTerraformJSONBody(value)
	for _, property := range c.objectProperties(value) {
		switch {
		case property.name == "dynamic":
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 1, func(value hcl.Expression, _ []string) *hclsyntax.Body {
				return c.dynamicBody(value, nested)
			})...)
		case property.name != "for_each" && isTerraformJSONBlock(property.value) && !terraformJSONMapArgument(resourceType, property.name):
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 0, nested)...)
		case isTerraformJSONEmptyArray(property.value) && !terraformJSONListArguments[property.name] && !resourceMetaAttributes[property.name]:
			// No blocks of this type.
		default:
			c.setAttribute(body, property, c.expression(property.value))
		}
	}
	return body
}

// dynamicBody converts a dynamic block that generates blocks with the content
// that nested converts.
func (c *terraformJSONConverter) dynamicBody(value hcl.Expression, nested func(hcl.Expression, []string) *hclsyntax.Body) *hclsyntax.Body {
	body := newTerraformJSONBody(value)
	for _, property := range c.objectProperties(value) {
		switch property.name {
		case "content":
			body.Blocks = append(body.Blocks, c.labeledBlocks(property, 0, nested)...)
		case "iterator":
			c.setAttribute(body, property, c.nativeExpression(property.value))
		default:
			c.setAttribute(body, property, c.expression(property.value))
		}
	}
	return body
}

// isTerraformJSONBlock reports whether value has the shape of nested blocks: an
// object, or an array that has one.
func isTerraformJSONBlock(value hcl.Expression) bool {
	if _, diags := hcl.ExprMap(value); !diags.HasErrors() {
		return true
	}
	items, diags := hcl.ExprList(value)
	if diags.HasErrors() {
		return false
	}
	for _, item := range items {
		if _, diags := hcl.ExprMap(item); !diags.HasErrors() {
			return true
		}
	}
	return false
}

func isTerraformJSONEmptyArray(value hcl.Expression) bool {
	items, diags := hcl.ExprList(value)
	return !diags.HasErrors() && len(items) == 0
}

// expression converts a value. Strings, and the keys of objects, are templates.
// It returns nil, without a type, for a template that does not parse.
func (c *terraformJSONConverter) expression(expr hcl.Expression) hclsyntax.Expression {
	if pairs, diags := hcl.ExprMap(expr); !diags.HasErrors() {
		object := &hclsyntax.ObjectConsExpr{SrcRange: expr.Range(), OpenRange: expr.StartRange()}
		for _, pair := range pairs {
			key, value := c.expression(pair.Key), c.expression(pair.Value)
			if key != nil && value != nil {
				object.Items = append(object.Items, hclsyntax.ObjectConsItem{KeyExpr: key, ValueExpr: value})
			}
		}
		return object
	}
	if items, diags := hcl.ExprList(expr); !diags.HasErrors() {
		tuple := &hclsyntax.TupleConsExpr{SrcRange: expr.Range(), OpenRange: expr.StartRange()}
		for _, item := range items {
			if converted := c.expression(item); converted != nil {
				tuple.Exprs = append(tuple.Exprs, converted)
			}
		}
		return tuple
	}
	text := terraformJSONText(expr)
	if !strings.Contains(text, "${") && !strings.Contains(text, "%{") {
		return terraformJSONLiteral(expr)
	}
	template, diags := hclsyntax.ParseTemplate([]byte(text), expr.Range().Filename, afterQuote(expr))
	if diags.HasErrors() {
		c.diags = append(c.diags, diags...)
		return nil
	}
	return template
}

// nativeExpression converts a string that holds an expression.
func (c *terraformJSONConverter) nativeExpression(expr hcl.Expression) hclsyntax.Expression {
	parsed, diags := hclsyntax.ParseExpression([]byte(terraformJSONText(expr)), expr.Range().Filename, afterQuote(expr))
	if diags.HasErrors() {
		c.diags = append(c.diags, diags...)
		return nil
	}
	return parsed
}

// terraformJSONLiteral converts a value to what is written, without templates.
func terraformJSONLiteral(expr hcl.Expression) hclsyntax.Expression {
	// Without a context, a string is not read as a template.
	val, _ := expr.Value(nil)
	return &hclsyntax.LiteralValueExpr{Val: val, SrcRange: expr.Range()}
}

// terraformJSONText returns a string as it is written, and an empty string for
// any other value.
func terraformJSONText(expr hcl.Expression) string {
	if _, diags := hcl.ExprMap(expr); !diags.HasErrors() {
		return ""
	}
	if _, diags := hcl.ExprList(expr); !diags.HasErrors() {
		return ""
	}
	if val, _ := expr.Value(nil); val.Type() == cty.String && val.IsKnown() && !val.IsNull() {
		return val.AsString()
	}
	return ""
}

func isTerraformJSONNull(expr hcl.Expression) bool {
	if _, diags := hcl.ExprMap(expr); !diags.HasErrors() {
		return false
	}
	if _, diags := hcl.ExprList(expr); !diags.HasErrors() {
		return false
	}
	val, _ := expr.Value(nil)
	return val.IsNull()
}

func afterQuote(expr hcl.Expression) hcl.Pos {
	pos := expr.Range().Start
	pos.Byte++
	pos.Column++
	return pos
}

func endOf(r hcl.Range) hcl.Range {
	return hcl.Range{Filename: r.Filename, Start: r.End, End: r.End}
}
