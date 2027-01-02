package cautils

import (
	"fmt"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

// SourceLocation is a 1-based line and column in a source file.
type SourceLocation struct {
	Line   int
	Column int
	// Instance is the address of the resource: the module calls that lead to
	// it, its type and name, and the count or for_each keys of each. It does not
	// depend on other resources or calls, nor on the folder that is scanned.
	Instance string
	// UsesFiles is set for an object of a module whose expressions read files.
	// The object can then be the one in a manifest that is scanned as well.
	UsesFiles bool
	// Repository names the remote repository the file was cloned from, without
	// a branch or commit. It is empty for a local input.
	Repository string
	tree       *terraformSourceNode
	// sensitiveFields are the fields returned by SensitiveFields.
	sensitiveFields []SensitiveField
}

// terraformSourceNode holds the resource header and the explicitly written
// fields in the same file. The report's artifact URI always names that file.
type terraformSourceNode struct {
	SourceLocation
	file   string
	fields map[string]*terraformSourceNode
	items  []*terraformSourceNode
	// partial is set when the node may hold fields the tree doesn't have: a
	// computed value, an object key that isn't known, a block that a dynamic
	// block generated, or a field written in another file. FieldOrAncestor
	// doesn't stop at such a node.
	partial bool
}

func newTerraformLocation(r hcl.Range) *terraformSourceNode {
	return &terraformSourceNode{SourceLocation: SourceLocation{Line: r.Start.Line, Column: r.Start.Column}, file: r.Filename}
}

// Field resolves a rule path against the Kubernetes shape produced by conversion.
func (loc SourceLocation) Field(path string) (SourceLocation, bool) {
	s := loc.tree
	if s == nil {
		return SourceLocation{}, false
	}
	parts, err := pathparse.ParsePath(path)
	if err != nil || len(parts) == 0 {
		return SourceLocation{}, false
	}
	for _, part := range parts {
		s = s.fields[part.Key]
		if s == nil {
			return SourceLocation{}, false
		}
		if part.Index >= 0 {
			if part.Index >= len(s.items) {
				return SourceLocation{}, false
			}
			s = s.items[part.Index]
			if s == nil {
				return SourceLocation{}, false
			}
		}
	}
	return s.SourceLocation, true
}

// FieldOrAncestor resolves path like Field and, for a field that the source
// doesn't write, such as one a fix would add, returns the nearest written
// ancestor below the resource block instead. It returns false rather than an
// ancestor when an index in path isn't written, so it never gives another list
// item's location, and when that ancestor may hold fields the tree doesn't
// have.
func (loc SourceLocation) FieldOrAncestor(path string) (SourceLocation, bool) {
	s := loc.tree
	if s == nil {
		return SourceLocation{}, false
	}
	parts, err := pathparse.ParsePath(path)
	if err != nil || len(parts) == 0 {
		return SourceLocation{}, false
	}
	for i, part := range parts {
		next := s.fields[part.Key]
		if next == nil {
			// An index here or later in path names a list item that isn't
			// written either.
			if i == 0 || s.partial || slices.ContainsFunc(parts[i:], func(p pathparse.Segment) bool { return p.Index >= 0 }) {
				return SourceLocation{}, false
			}
			return s.SourceLocation, true
		}
		if part.Index >= 0 {
			if part.Index >= len(next.items) || next.items[part.Index] == nil {
				return SourceLocation{}, false
			}
			next = next.items[part.Index]
		}
		s = next
	}
	return s.SourceLocation, true
}

// SensitiveField is a field whose value comes from a variable declared
// sensitive = true.
type SensitiveField struct {
	// Path consists of the keys of maps (string) and the indexes of lists (int).
	Path []any
	// Text is set if the value is text, or a null in the place of text.
	Text bool
	// Null is set if the field is hidden in the same way if it is null. If it isn't set,
	// it can depend on the value whether the field is known to be sensitive.
	Null bool
	// NullOnly is set if only a null makes the field sensitive: it is null, or its value is
	// next to a null in merge, or a default is in the place of a null. Where workloads share
	// their fields, and with --show-secrets, it isn't hidden.
	NullOnly bool
	// Unset is set if Terraform leaves the field out, as it is null.
	Unset bool
}

// SensitiveFields returns the sensitive fields, also the ones that are null or
// that Terraform leaves out because they are.
func (loc SourceLocation) SensitiveFields() []SensitiveField {
	return loc.sensitiveFields
}

// WithSensitiveFieldsOf returns loc with the sensitive fields of other as well,
// for a resource that was found twice. What only a null makes sensitive in one of
// them can be open in the other, and isn't hidden then.
func (loc SourceLocation) WithSensitiveFieldsOf(other SourceLocation) SourceLocation {
	fieldsOf := func(loc, other SourceLocation) []SensitiveField {
		inOther := map[string]bool{}
		for _, field := range other.sensitiveFields {
			inOther[fmt.Sprintf("%#v", field.Path)] = true
		}
		return slices.DeleteFunc(slices.Clone(loc.sensitiveFields), func(field SensitiveField) bool {
			return field.NullOnly && !inOther[fmt.Sprintf("%#v", field.Path)]
		})
	}
	loc.sensitiveFields = slices.Concat(fieldsOf(loc, other), fieldsOf(other, loc))
	return loc
}

// Positions returns the position of the block and of every field written in it,
// as a value for json.Marshal. Locations with the same positions resolve every
// rule path to the same place.
func (loc SourceLocation) Positions() any {
	return []any{loc.Line, loc.Column, loc.tree.positions()}
}

func (s *terraformSourceNode) positions() any {
	if s == nil {
		return nil
	}
	fields := make(map[string]any, len(s.fields))
	for key, field := range s.fields {
		fields[key] = field.positions()
	}
	items := make([]any, len(s.items))
	for i, item := range s.items {
		items[i] = item.positions()
	}
	return []any{s.Line, s.Column, fields, items}
}

func (s *terraformSourceNode) field(key string, r hcl.Range) *terraformSourceNode {
	if s == nil {
		return nil
	}
	if r.Filename != s.file {
		delete(s.fields, key)
		s.partial = true
		return nil
	}
	if s.fields == nil {
		s.fields = make(map[string]*terraformSourceNode)
	}
	child := newTerraformLocation(r)
	s.fields[key] = child
	return child
}

func (s *terraformSourceNode) item(r hcl.Range) *terraformSourceNode {
	if s == nil {
		return nil
	}
	var child *terraformSourceNode
	if r.Filename == s.file {
		child = newTerraformLocation(r)
	} else {
		s.partial = true
	}
	s.items = append(s.items, child)
	return child
}

// setPartial marks s and every node below it as partial.
func (s *terraformSourceNode) setPartial() {
	if s == nil {
		return
	}
	s.partial = true
	for _, field := range s.fields {
		field.setPartial()
	}
	for _, item := range s.items {
		item.setPartial()
	}
}

// Only literal containers have a source position for each child. A computed
// expression still has a position for the attribute that contains it.
func (s *terraformSourceNode) expression(expr hcl.Expression, ctx *hcl.EvalContext) {
	if s == nil {
		return
	}
	if expr.Range().Filename != s.file {
		s.partial = true
		return
	}
	switch e := unwrapParentheses(expr).(type) {
	case *hclsyntax.ObjectConsExpr:
		for _, item := range e.Items {
			key, diags := item.KeyExpr.Value(ctx)
			if diags.HasErrors() || !key.IsKnown() || key.IsNull() {
				s.partial = true
				continue
			}
			key, err := convert.Convert(key, cty.String)
			if err != nil {
				s.partial = true
				continue
			}
			s.field(key.AsString(), item.KeyExpr.Range()).expression(item.ValueExpr, ctx)
		}
	case *hclsyntax.TupleConsExpr:
		for _, elem := range e.Exprs {
			s.item(elem.Range()).expression(elem, ctx)
		}
	default:
		s.partial = true
	}
}

// terraformManifest is a Kubernetes object converted from a Terraform
// resource block, with the source range of that block.
type terraformManifest struct {
	// resource is the resource's address, such as kubernetes_manifest.web.
	resource string
	object   map[string]interface{}
	// workloads are the Kubernetes objects in object, several for a List. They
	// are set by decodeTerraformManifests.
	workloads []workloadinterface.IMetadata
	source    *terraformSourceNode
	// sensitiveFields are the fields of object whose value is sensitive.
	sensitiveFields []SensitiveField
	// incomplete is set when an attribute, count or for_each of the resource
	// could not be resolved, so object is missing what Terraform would set.
	// Such an object is not scanned: a missing field could hide a
	// misconfiguration.
	incomplete bool
}

func terraformManifestObjects(manifests []terraformManifest) []map[string]interface{} {
	if manifests == nil {
		return nil
	}
	objects := make([]map[string]interface{}, len(manifests))
	for i, m := range manifests {
		objects[i] = m.object
	}
	return objects
}

func terraformWorkloadPath(file string, index int) string {
	return fmt.Sprintf("%s:%d", file, index)
}

// SourceLocations returns the resource and field locations from the last
// GetWorkloads call, keyed by workload path ("<file>:<index>").
func (td *TerraformDirectory) SourceLocations() map[string]SourceLocation {
	return td.sourceLocations
}
