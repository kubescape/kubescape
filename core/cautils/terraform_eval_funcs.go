package cautils

import (
	"fmt"
	"hash"
	"strings"

	ctyyaml "github.com/zclconf/go-cty-yaml"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"gopkg.in/yaml.v3"
)

var (
	startsWithFunc  = stringPredicateFunc("prefix", strings.HasPrefix)
	endsWithFunc    = stringPredicateFunc("suffix", strings.HasSuffix)
	strContainsFunc = stringPredicateFunc("substr", strings.Contains)
	allTrueFunc     = boolListPredicateFunc(false)
	anyTrueFunc     = boolListPredicateFunc(true)
)

func stringPredicateFunc(secondParam string, pred func(string, string) bool) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "str", Type: cty.String},
			{Name: secondParam, Type: cty.String},
		},
		Type: function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			return cty.BoolVal(pred(args[0].AsString(), args[1].AsString())), nil
		},
	})
}

// boolListPredicateFunc implements alltrue (stopOn=false) and anytrue (stopOn=true).
func boolListPredicateFunc(stopOn bool) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{
			{Name: "list", Type: cty.List(cty.Bool), AllowUnknown: true},
		},
		Type: function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			list := args[0]
			if !list.IsKnown() {
				return cty.UnknownVal(cty.Bool), nil
			}
			hasUnknown := false
			for it := list.ElementIterator(); it.Next(); {
				_, elem := it.Element()
				if elem.IsNull() {
					if !stopOn {
						return cty.False, nil
					}
					continue
				}
				if !elem.IsKnown() {
					hasUnknown = true
					continue
				}
				if elem.True() == stopOn {
					return cty.BoolVal(stopOn), nil
				}
			}
			if hasUnknown {
				return cty.UnknownVal(cty.Bool), nil
			}
			return cty.BoolVal(!stopOn), nil
		},
	})
}

var oneFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "list", Type: cty.DynamicPseudoType, AllowUnknown: true},
	},
	Type: func(args []cty.Value) (cty.Type, error) {
		ty := args[0].Type()
		switch {
		case ty.IsListType() || ty.IsSetType():
			return ty.ElementType(), nil
		case ty.IsTupleType():
			elemTypes := ty.TupleElementTypes()
			switch len(elemTypes) {
			case 0:
				return cty.DynamicPseudoType, nil
			case 1:
				return elemTypes[0], nil
			default:
				return cty.NilType, fmt.Errorf("must be a list, set, or tuple value with either zero or one elements")
			}
		case ty == cty.DynamicPseudoType:
			return cty.DynamicPseudoType, nil
		default:
			return cty.NilType, fmt.Errorf("must be a list, set, or tuple value with either zero or one elements")
		}
	},
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		val := args[0]
		if !val.IsKnown() || !val.Length().IsKnown() {
			return cty.UnknownVal(retType), nil
		}
		switch val.LengthInt() {
		case 0:
			return cty.NullVal(retType), nil
		case 1:
			it := val.ElementIterator()
			it.Next()
			_, elem := it.Element()
			return elem, nil
		default:
			return cty.NilVal, fmt.Errorf("must be a list, set, or tuple value with either zero or one elements")
		}
	},
})

var sumFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "list", Type: cty.List(cty.Number), AllowUnknown: true},
	},
	Type: function.StaticReturnType(cty.Number),
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		list := args[0]
		if !list.IsKnown() || !list.Length().IsKnown() {
			return cty.UnknownVal(cty.Number), nil
		}
		if list.LengthInt() == 0 {
			return cty.NilVal, fmt.Errorf("cannot find sum of empty list")
		}
		acc := cty.Zero
		hasUnknown := false
		for it := list.ElementIterator(); it.Next(); {
			_, elem := it.Element()
			if elem.IsNull() {
				return cty.NilVal, fmt.Errorf("cannot sum null value")
			}
			if !elem.IsKnown() {
				hasUnknown = true
				continue
			}
			acc = acc.Add(elem)
		}
		if hasUnknown {
			return cty.UnknownVal(cty.Number), nil
		}
		return acc, nil
	},
})

var listIndexFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "list", Type: cty.DynamicPseudoType, AllowUnknown: true},
		{Name: "value", Type: cty.DynamicPseudoType, AllowUnknown: true},
	},
	Type: func(args []cty.Value) (cty.Type, error) {
		ty := args[0].Type()
		if !ty.IsListType() && !ty.IsTupleType() && ty != cty.DynamicPseudoType {
			return cty.NilType, fmt.Errorf("argument must be a list or tuple")
		}
		return cty.Number, nil
	},
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		list, target := args[0], args[1]
		if !list.IsKnown() || !list.Length().IsKnown() {
			return cty.UnknownVal(cty.Number), nil
		}
		idx := int64(0)
		for it := list.ElementIterator(); it.Next(); idx++ {
			_, elem := it.Element()
			if !elem.IsKnown() || !target.IsKnown() {
				return cty.UnknownVal(cty.Number), nil
			}
			eq := elem.Equals(target)
			if !eq.IsKnown() {
				return cty.UnknownVal(cty.Number), nil
			}
			if eq.True() {
				return cty.NumberIntVal(idx), nil
			}
		}
		return cty.NilVal, fmt.Errorf("item not found")
	},
})

// stringHashFunc implements Terraform's hash functions of a string, such as
// sha256 and base64sha256.
func stringHashFunc(newHash func() hash.Hash, encode func([]byte) string) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "str", Type: cty.String}},
		Type:   function.StaticReturnType(cty.String),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			h := newHash()
			h.Write([]byte(args[0].AsString()))
			return cty.StringVal(encode(h.Sum(nil))), nil
		},
	})
}

// nonsensitiveFunc returns its argument without the mark of a sensitive value.
// In Terraform it declares that a value may be shown.
var nonsensitiveFunc = function.New(&function.Spec{
	Params: []function.Parameter{{
		Name:             "value",
		Type:             cty.DynamicPseudoType,
		AllowNull:        true,
		AllowUnknown:     true,
		AllowDynamicType: true,
		AllowMarked:      true,
	}},
	Type: func(args []cty.Value) (cty.Type, error) {
		return args[0].Type(), nil
	},
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		val, _ := args[0].Unmark()
		return val, nil
	},
})

// yamlDecodeFunc is Terraform's yamldecode, with a limit on the size of the
// decoded value. The document has to be decoded to know the type of the result,
// and an alias stands for a whole value, so a short document can describe a
// value with billions of elements. The size is therefore checked before the
// return type is computed, which is earlier than boundTerraformFunction checks
// the other functions.
var yamlDecodeFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "src", Type: cty.String},
	},
	Type: func(args []cty.Value) (cty.Type, error) {
		if !args[0].IsKnown() {
			return cty.DynamicPseudoType, nil
		}
		src := []byte(args[0].AsString())
		if err := checkYAMLSize(src, maxTerraformFunctionSize); err != nil {
			return cty.NilType, function.NewArgError(0, err)
		}
		return ctyyaml.Standard.ImpliedType(src)
	},
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		return ctyyaml.Standard.Unmarshal([]byte(args[0].AsString()), retType)
	},
})

// checkYAMLSize reports an error if the value described by a YAML document, with
// every alias replaced by what it stands for, is larger than limit. yaml.v3
// keeps aliases as references in a yaml.Node and limits the nesting depth, so
// parsing the document for this check stays proportional to its length.
func checkYAMLSize(src []byte, limit int) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return err
	}
	sizes := map[*yaml.Node]int{}
	var size func(node *yaml.Node) int
	size = func(node *yaml.Node) int {
		if node.Kind == yaml.AliasNode {
			// Anchors are measured when they are defined, which is always
			// before the alias. An alias inside its own anchor has no size yet;
			// the decoder rejects it.
			return sizes[node.Alias]
		}
		total := 1 + len(node.Value)
		for i, child := range node.Content {
			total = saturatingAdd(total, size(child), limit)
			if node.Kind == yaml.MappingNode && i%2 == 0 {
				total = saturatingAdd(total, yamlNumericKeySize(child), limit)
			}
		}
		if node.Anchor != "" {
			sizes[node] = total
		}
		return total
	}
	if size(&doc) > limit {
		return fmt.Errorf("the decoded value exceeds the size limit of %d bytes", limit)
	}
	return nil
}

// yamlNumericKeySize returns the size of a mapping key that the decoder reads
// as a number, or 0 for any other key. Keys become strings with all digits
// written out, so 1e100000000 is a key of 100 MB. Keys tagged !!str or
// !!binary, and quoted keys, are strings already, except that a quoted key
// with an explicit non-string tag still goes through numeric parsing when its
// first byte has no scalar-resolution hint.
func yamlNumericKeySize(key *yaml.Node) int {
	if key.Kind != yaml.ScalarNode {
		return 0
	}
	tagged := key.Style&yaml.TaggedStyle != 0
	if tagged && (key.ShortTag() == "!!str" || key.ShortTag() == "!!binary") {
		return 0
	}
	if key.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0 &&
		(!tagged || yamlQuotedScalarStaysString(key.Value)) {
		return 0
	}
	digits := key.Value
	if tagged {
		// With a tag such as !!float the decoder drops underscores.
		digits = strings.ReplaceAll(digits, "_", "")
	}
	num, err := cty.ParseNumberVal(digits)
	if err != nil {
		return 0
	}
	return terraformNumberSize(num)
}

// yamlQuotedScalarStaysString mirrors go-cty-yaml's scalar resolver table: a
// quoted scalar under a non-string tag is returned as a string when its first
// byte has a resolution hint (the empty string has the default 'N' hint).
// Only an unhinted value such as "_1e9" falls through to numeric parsing.
func yamlQuotedScalarStaysString(value string) bool {
	if value == "" {
		return true
	}
	switch value[0] {
	case '+', '-', '.', 'y', 'Y', 'n', 'N', 't', 'T', 'f', 'F', 'o', 'O', '~':
		return true
	}
	return value[0] >= '0' && value[0] <= '9'
}
