package prioritize

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/kubescape/kubescape/v4/core/pkg/attackpath"
	"github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
)

// ExposureSignal classifies a workload's network exposure from the results
// of core/pkg/networkpolicy (in-cluster ingress) and core/pkg/exposure
// (Services, Ingresses and Gateway routes).
//
// externalUnknown is the reason the caller cannot rule out an external path
// it did not see (for example, no permission to list Services, or a
// cross-namespace route whose ReferenceGrant could not be checked); empty
// when every source was read. A workload with a confirmed external path is
// "external" either way; one without is then "unknown", never "open" or
// "isolated", because an external path may exist unseen.
func ExposureSignal(ingress networkpolicy.Exposure, external []exposure.ExposurePath, externalUnknown string) (Exposure, []string, string) {
	if len(external) > 0 {
		via := make([]string, 0, len(external))
		seen := map[string]bool{}
		for _, p := range external {
			v := fmt.Sprintf("%s %s", p.Kind, p.Source)
			if !seen[v] {
				seen[v] = true
				via = append(via, v)
			}
		}
		sort.Strings(via)
		return ExposureExternal, via, ""
	}
	if externalUnknown != "" {
		return ExposureUnknown, nil, externalUnknown
	}
	if ingress.Uncertainty.Code != "" {
		return ExposureUnknown, nil, "an unsupported network policy may apply: " + ingress.Reason
	}
	var via []string
	if ingress.MatchedPolicy != "" {
		via = []string{"NetworkPolicy " + ingress.MatchedPolicy}
	}
	if ingress.Level > networkpolicy.ExposureRestricted {
		return ExposureOpen, via, ingress.Reason
	}
	return ExposureIsolated, via, ingress.Reason
}

// BlastRadiusSignal classifies what a workload's ServiceAccount can do, from
// the RBAC analysis in core/pkg/attackpath. A ServiceAccount is "cluster" when
// it is or can become cluster-admin, holds an unbounded grant, or holds a
// sensitive permission in every namespace; "namespace" when it holds a
// sensitive permission in some namespaces; "none" when no token reaches the
// workload or it holds no sensitive permission.
func BlastRadiusSignal(c attackpath.IdentityContext) (BlastRadius, []string, string) {
	sa := ""
	if c.ServiceAccount != nil {
		sa = fmt.Sprintf("ServiceAccount %s/%s", c.ServiceAccount.Namespace, c.ServiceAccount.Name)
	}
	switch c.Status {
	case attackpath.IdentityWorkloadUnresolved, attackpath.IdentityRBACUnavailable:
		return BlastUnknown, nil, nonEmpty(c.Reason, string(c.Status))
	case attackpath.IdentityTokenNotMounted:
		return BlastNone, nilIfEmpty(sa), "no ServiceAccount token is mounted in the workload"
	}
	p := c.Permissions
	if p == nil {
		return BlastUnknown, nil, nonEmpty(c.Reason, "the RBAC analysis did not run")
	}
	if p.ClusterAdmin {
		return BlastCluster, nilIfEmpty(sa), "can act as cluster-admin"
	}
	if p.Unbounded && !p.ScopeUnknown {
		return BlastCluster, nilIfEmpty(sa), "holds a grant that cannot be bounded"
	}

	clusterWide, namespaced := sensitiveRules(append(append([]rbacgraph.ScopedRule{}, p.DirectRules...), p.GainedRules...))
	switch {
	case len(clusterWide) > 0:
		return BlastCluster, withSA(sa, clusterWide), "holds a sensitive permission in every namespace"
	case len(namespaced) > 0:
		return BlastNamespace, withSA(sa, namespaced), "holds a sensitive permission in its namespace or others"
	}
	// Nothing sensitive was found. That is only a "none" when the analysis
	// could see everything.
	if c.Status == attackpath.IdentityRBACIncomplete || p.Truncated || p.ScopeUnknown {
		return BlastUnknown, nilIfEmpty(sa), "the RBAC analysis was incomplete and found no sensitive permission"
	}
	return BlastNone, nilIfEmpty(sa), "holds no sensitive permission"
}

// sensitive lists the permissions that let a compromised workload take data
// or spread: read Secrets, run or change workloads, change RBAC, mint tokens,
// impersonate, or reach the kubelet.
var sensitive = []struct {
	group, resource string
	verbs           []string
}{
	{"", "secrets", []string{"get", "list", "watch"}},
	{"", "pods", []string{"create"}},
	{"", "pods/exec", []string{"create", "get"}},
	{"", "pods/attach", []string{"create", "get"}},
	{"", "serviceaccounts/token", []string{"create"}},
	{"", "serviceaccounts", []string{"impersonate"}},
	{"", "users", []string{"impersonate"}},
	{"", "groups", []string{"impersonate"}},
	{"", "nodes/proxy", []string{"get", "create"}},
	{"", "replicationcontrollers", []string{"create", "update", "patch"}},
	{"apps", "deployments", []string{"create", "update", "patch"}},
	{"apps", "daemonsets", []string{"create", "update", "patch"}},
	{"apps", "statefulsets", []string{"create", "update", "patch"}},
	{"apps", "replicasets", []string{"create", "update", "patch"}},
	{"batch", "jobs", []string{"create", "update", "patch"}},
	{"batch", "cronjobs", []string{"create", "update", "patch"}},
	{"rbac.authorization.k8s.io", "roles", []string{"create", "update", "patch", "escalate", "bind"}},
	{"rbac.authorization.k8s.io", "clusterroles", []string{"create", "update", "patch", "escalate", "bind"}},
	{"rbac.authorization.k8s.io", "rolebindings", []string{"create", "update", "patch"}},
	{"rbac.authorization.k8s.io", "clusterrolebindings", []string{"create", "update", "patch"}},
}

// clusterScoped lists the sensitive resources that have no namespace. A
// RoleBinding grants only inside its namespace, so a namespaced rule cannot
// grant them: "*/proxy" in a Role does not grant nodes/proxy. clusterroles is
// left out because binding a ClusterRole with a RoleBinding is authorized in
// the RoleBinding's namespace.
var clusterScoped = map[string]bool{
	"nodes/proxy":         true,
	"users":               true,
	"groups":              true,
	"clusterrolebindings": true,
}

// sensitiveRules returns, as short sentences, the sensitive permissions in
// rules, split into cluster-wide (Namespace "") and namespaced ones.
func sensitiveRules(rules []rbacgraph.ScopedRule) (clusterWide, namespaced []string) {
	seen := map[string]bool{}
	for _, r := range rules {
		for _, s := range sensitive {
			if !matches(r.Rule.APIGroups, s.group) || !matchesResource(r.Rule.Resources, s.resource) {
				continue
			}
			if r.Namespace != "" && clusterScoped[s.resource] {
				continue
			}
			for _, v := range s.verbs {
				if r.Namespace != "" && s.resource == "clusterroles" && v != "bind" {
					continue
				}
				if !matches(r.Rule.Verbs, v) || !namesGrantSignal(r.Rule.ResourceNames, s.resource, v) {
					continue
				}
				where := "in every namespace"
				if r.Namespace != "" {
					where = "in namespace " + r.Namespace
				}
				line := fmt.Sprintf("can %s %s %s", v, s.resource, where)
				if seen[line] {
					break
				}
				seen[line] = true
				if r.Namespace == "" {
					clusterWide = append(clusterWide, line)
				} else {
					namespaced = append(namespaced, line)
				}
				break
			}
		}
	}
	sort.Strings(clusterWide)
	sort.Strings(namespaced)
	return clusterWide, namespaced
}

// namesGrantSignal reports whether a rule's resourceNames still let it grant
// verb on resource in the sense this signal counts. An empty list restricts
// nothing. Otherwise the RBAC authorizer compares the list literally with the
// request's name:
//   - a top-level create, and an unfiltered list or watch, carry the empty
//     name, so a rule listing "" grants them on every object, as if it had
//     no restriction;
//   - every other request names an object, and no object is named "", so a
//     listed "" grants nothing there.
//
// A grant limited to real names (e.g. one Deployment) is narrower than this
// signal means, so it does not count, except for Secrets: reading one named
// Secret, directly or by a list filtered to its name, still counts, but only
// for a name a Secret can have (a DNS subdomain, as the API server requires).
// "*" is not a wildcard in resourceNames, and "*", "a/b" or "Upper" name no
// Secret that can exist, so they grant nothing.
func namesGrantSignal(names []string, resource, verb string) bool {
	if len(names) == 0 {
		return true
	}
	unnamed := (verb == "create" && !strings.Contains(resource, "/")) || verb == "list" || verb == "watch"
	if unnamed && slices.Contains(names, "") {
		return true
	}
	if resource != "secrets" {
		return false
	}
	return slices.ContainsFunc(names, isSecretName)
}

// isSecretName reports whether a Secret can have this name. The API server
// validates Secret names as DNS subdomains, so "", "*" and "a/b" all fail.
func isSecretName(name string) bool {
	return len(validation.IsDNS1123Subdomain(name)) == 0
}

func matches(values []string, want string) bool {
	for _, v := range values {
		if v == "*" || v == want {
			return true
		}
	}
	return false
}

// matchesResource is matches for RBAC resources. A rule can also grant a
// subresource on every resource with "*/<subresource>", e.g. "*/exec" grants
// pods/exec.
func matchesResource(values []string, want string) bool {
	if matches(values, want) {
		return true
	}
	_, subresource, ok := strings.Cut(want, "/")
	if !ok || subresource == "" {
		return false
	}
	for _, v := range values {
		if v == "*/"+subresource {
			return true
		}
	}
	return false
}

// withSA puts the ServiceAccount first and keeps at most three permissions,
// so the evidence stays short.
func withSA(sa string, lines []string) []string {
	if len(lines) > 3 {
		lines = append(lines[:3:3], fmt.Sprintf("and %d more", len(lines)-3))
	}
	if sa == "" {
		return lines
	}
	return append([]string{sa}, lines...)
}

func nilIfEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func nonEmpty(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}
