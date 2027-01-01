package fixhandler

import (
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The placeholders are the ones the rules of the regolibrary suggest.
func TestNeedsUserValue(t *testing.T) {
	for value, want := range map[string]bool{
		"YOUR_NAMESPACE":                           true,
		"<your-tls-definition>":                    true,
		"<your encrypted storage class>":           true,
		"--client-ca-file=<path/to/client-ca.crt>": true,
		"--encryption-provider-config=YOUR_VALUE":  true,
		"":                                      false,
		"true":                                  false,
		"1000":                                  false,
		"RuntimeDefault":                        false,
		"--anonymous-auth=false":                false,
		"--authorization-mode=Node,RBAC":        false,
		"test $a < 5 && test $b > 3":            false,
		`["NET_RAW"]`:                           false,
		"registry.example.com/YOUR_team/app:v1": false,
		"<b>text</b>":                           false,
	} {
		assert.Equal(t, want, needsUserValue(value), "%q", value)
	}
}

func TestAddYamlExpressions_PlaceholderInBrackets(t *testing.T) {
	ac := &resourcesresults.ResourceAssociatedControl{
		ControlID:               "C-0263",
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{failedRuleWithFix("spec.tls", "<your-tls-definition>")},
	}

	rfi := &ResourceFixInfo{YamlExpressions: map[string]armotypes.FixPath{}}
	added, skipped := rfi.addYamlExpressionsFromResourceAssociatedControl(0, ac, true)
	assert.Zero(t, added)
	assert.Empty(t, rfi.YamlExpressions)
	require.Len(t, skipped, 1)
	assert.Contains(t, skipped[0], "user-supplied value")

	added, skipped = rfi.addYamlExpressionsFromResourceAssociatedControl(0, ac, false)
	assert.Equal(t, 1, added)
	assert.Empty(t, skipped)
}
