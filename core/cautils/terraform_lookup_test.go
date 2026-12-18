package cautils

import (
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// TestTerraformLookupDefaults checks lookup's three-argument form against
// Terraform's results, in particular a null default: lookup(m, "key", null)
// is a common idiom and must not make the result unknown.
func TestTerraformLookupDefaults(t *testing.T) {
	locals := map[string]cty.Value{
		"labels": cty.MapVal(map[string]cty.Value{"team": cty.StringVal("payments")}),
		"flags":  cty.MapVal(map[string]cty.Value{"privileged": cty.True}),
	}
	tests := []struct {
		name string
		expr string
		want cty.Value
	}{
		{"map key present, null default", `lookup(local.labels, "team", null)`, cty.StringVal("payments")},
		{"map key missing, null default", `lookup(local.labels, "owner", null)`, cty.NullVal(cty.String)},
		{"map bool key present, null default", `lookup(local.flags, "privileged", null)`, cty.True},
		{"object key present, null default", `lookup({team = "payments"}, "team", null)`, cty.StringVal("payments")},
		{"object key missing, null default", `lookup({team = "payments"}, "owner", null)`, cty.NullVal(cty.DynamicPseudoType)},
		{"map key present, typed default", `lookup(local.labels, "team", "none")`, cty.StringVal("payments")},
		{"map key missing, typed default", `lookup(local.labels, "owner", "none")`, cty.StringVal("none")},
		{"map default converted to element type", `lookup(local.labels, "owner", 1)`, cty.StringVal("1")},
		{"object key missing, default keeps its own type", `lookup({a = 1}, "b", "x")`, cty.StringVal("x")},
		{"map key missing, typed null default", `lookup(local.labels, "owner", tostring(null))`, cty.NullVal(cty.String)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := evalBoundedTerraformExpr(t, tt.expr, locals)
			require.False(t, diags.HasErrors(), diags.Error())
			require.True(t, got.IsWhollyKnown(), "lookup must not return an unknown value, got %#v", got)
			assert.True(t, got.RawEquals(tt.want), "got %#v, want %#v", got, tt.want)
		})
	}
}

// TestTerraformLookupUnknownArguments checks that an argument that is not
// known yet, such as a key taken from an unset variable, makes the result
// unknown rather than an error, as on master and in Terraform.
func TestTerraformLookupUnknownArguments(t *testing.T) {
	locals := map[string]cty.Value{
		"labels":  cty.MapVal(map[string]cty.Value{"team": cty.StringVal("payments")}),
		"key":     cty.UnknownVal(cty.String),
		"default": cty.DynamicVal,
		"unknown": cty.UnknownVal(cty.Map(cty.String)),
	}
	tests := []struct {
		name string
		expr string
	}{
		{"object, unknown key, null default", `lookup({team = "payments"}, local.key, null)`},
		{"object, unknown key, typed default", `lookup({team = "payments"}, local.key, "none")`},
		{"object, unknown key, no default", `lookup({team = "payments"}, local.key)`},
		{"map, unknown key, null default", `lookup(local.labels, local.key, null)`},
		{"map, unknown default", `lookup(local.labels, "owner", local.default)`},
		{"unknown map, null default", `lookup(local.unknown, "team", null)`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := evalBoundedTerraformExpr(t, tt.expr, locals)
			require.False(t, diags.HasErrors(), diags.Error())
			assert.False(t, got.IsKnown(), "got %#v, want an unknown value", got)
		})
	}
}

func TestTerraformLookupErrors(t *testing.T) {
	locals := map[string]cty.Value{
		"labels": cty.MapVal(map[string]cty.Value{"team": cty.StringVal("payments")}),
	}
	tests := []struct {
		name string
		expr string
		want string
	}{
		{"map key missing without default", `lookup(local.labels, "owner")`, "lookup failed to find key"},
		{"object key missing without default", `lookup({a = 1}, "b")`, "lookup failed to find key"},
		{"default inconvertible to map element type", `lookup(local.labels, "owner", ["x"])`, "the default value must have the same type as the map elements"},
		{"not a map, null default", `lookup("text", "a", null)`, "requires a map"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, diags := evalBoundedTerraformExpr(t, tt.expr, locals)
			require.True(t, diags.HasErrors())
			assert.Contains(t, diags.Error(), tt.want)
		})
	}
}

// TestExtractTypedResources_LookupNullDefault covers the scan-visible effect:
// a security field set through lookup(..., null) used to be reported as an
// unresolved reference, which left the whole resource out of the scan.
func TestExtractTypedResources_LookupNullDefault(t *testing.T) {
	src := `
resource "kubernetes_pod_v1" "key_present" {
  metadata {
    name      = "key-present"
    namespace = "prod"
  }
  spec {
    container {
      name  = "app"
      image = "nginx"
      security_context {
        privileged = lookup(var.security, "privileged", null)
      }
    }
  }
}

resource "kubernetes_pod_v1" "key_missing" {
  metadata {
    name      = "key-missing"
    namespace = "prod"
  }
  spec {
    container {
      name  = "app"
      image = "nginx"
      security_context {
        privileged = lookup(var.security, "absent", null)
      }
    }
  }
}
`
	evalCtx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"var": cty.ObjectVal(map[string]cty.Value{
				"security": cty.MapVal(map[string]cty.Value{"privileged": cty.True}),
			}),
		},
		Functions: terraformFunctions,
	}
	manifests, errs := extractTypedResources(parseTypedHCL(t, src), evalCtx)
	require.Empty(t, errs)
	require.Len(t, manifests, 2)

	securityContexts := map[string]map[string]interface{}{}
	for _, m := range manifests {
		name := m["metadata"].(map[string]interface{})["name"].(string)
		containers := m["spec"].(map[string]interface{})["containers"].([]interface{})
		securityContexts[name] = containers[0].(map[string]interface{})["securityContext"].(map[string]interface{})
	}
	assert.Equal(t, true, securityContexts["key-present"]["privileged"],
		"lookup with a null default must return the value of a key that exists")
	assert.NotContains(t, securityContexts["key-missing"], "privileged",
		"lookup falling back to a null default leaves the field unset, as Terraform does")
}
