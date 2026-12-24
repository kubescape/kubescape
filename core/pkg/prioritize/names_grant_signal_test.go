package prioritize

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestNamesGrantSignal checks the helper itself. It exists only on this
// branch; empty_resource_name_test.go holds the tests that also compile on
// master and show the change through BlastRadiusSignal.
func TestNamesGrantSignal(t *testing.T) {
	cases := []struct {
		names          []string
		resource, verb string
		want           bool
		why            string
	}{
		{nil, "pods", "create", true, "no restriction"},
		{[]string{""}, "pods", "create", true, "a create carries the empty name"},
		{[]string{"web"}, "pods", "create", false, "a create never carries a real name"},
		{[]string{""}, "secrets", "list", true, "an unfiltered list carries the empty name"},
		{[]string{""}, "secrets", "watch", true, "an unfiltered watch carries the empty name"},
		{[]string{"db-password"}, "secrets", "list", true, "a list filtered to a named Secret reads it"},
		{[]string{""}, "secrets", "get", false, "no Secret is named \"\""},
		{[]string{"db-password"}, "secrets", "get", true, "one named Secret still counts"},
		{[]string{"*"}, "secrets", "get", false, "\"*\" is compared literally and no Secret is named \"*\""},
		{[]string{"*"}, "secrets", "list", false, "a list filtered to \"*\" reads no Secret"},
		{[]string{""}, "deployments", "patch", false, "no Deployment is named \"\""},
		{[]string{"web"}, "deployments", "patch", false, "one named Deployment is narrower than the signal"},
		{[]string{""}, "pods/exec", "create", false, "a subresource create names its pod"},
		{[]string{""}, "serviceaccounts", "impersonate", false, "impersonation names its target"},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, namesGrantSignal(c.names, c.resource, c.verb), "%s %s with resourceNames %q: %s", c.verb, c.resource, c.names, c.why)
	}
}
