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
	// Instance tells the objects of one resource block apart: the module calls
	// that lead to it, with their count or for_each keys, and the key of the
	// resource itself. It does not depend on other resources or calls, nor on
	// the folder that is scanned. It is empty for a block without instances in
	// a root module.
	Instance string
	// UsesFiles is set for an object of a module whose expressions read files.
	// The object can then be the one in a manifest that is scanned as well.
	UsesFiles bool
	tree      *terraformSourceNode
	// sensitiveFields are the paths returned by SensitiveFields.
	sensitiveFields [][]any
}

// terraformSourceNode holds the resource header and the explicitly written
// fields in the same file. The report's artifact URI always names that file.
type terraformSourceNode struct {
	SourceLocation
	file   string
	fields map[string]*terraformSourceNode
	items  []*terraformSourceNode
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

// SensitiveFields returns the paths of the fields whose value comes from a
// variable declared sensitive = true. A path consists of the keys of maps
// (string) and the indexes of lists (int).
func (loc SourceLocation) SensitiveFields() [][]any {
	return loc.sensitiveFields
}

// WithSensitiveFieldsOf returns loc with the sensitive fields of other as well,
// for a resource that was found twice.
func (loc SourceLocation) WithSensitiveFieldsOf(other SourceLocation) SourceLocation {
	loc.sensitiveFields = slices.Concat(loc.sensitiveFields, other.sensitiveFields)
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
	}
	s.items = append(s.items, child)
	return child
}

// Only literal containers have a source position for each child. A computed
// expression still has a position for the attribute that contains it.
func (s *terraformSourceNode) expression(expr hcl.Expression, ctx *hcl.EvalContext) {
	if s == nil || expr.Range().Filename != s.file {
		return
	}
	switch e := unwrapParentheses(expr).(type) {
	case *hclsyntax.ObjectConsExpr:
		for _, item := range e.Items {
			key, diags := item.KeyExpr.Value(ctx)
			if diags.HasErrors() || !key.IsKnown() || key.IsNull() {
				continue
			}
			key, err := convert.Convert(key, cty.String)
			if err != nil {
				continue
			}
			s.field(key.AsString(), item.KeyExpr.Range()).expression(item.ValueExpr, ctx)
		}
	case *hclsyntax.TupleConsExpr:
		for _, elem := range e.Exprs {
			s.item(elem.Range()).expression(elem, ctx)
		}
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
	// sensitiveFields are the paths in object whose value is sensitive.
	sensitiveFields [][]any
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
