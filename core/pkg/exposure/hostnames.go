package exposure

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// listenerRouteHostnames implements Gateway API hostname intersection.
// Upstream Gateway API CRDs enforce lowercase RFC 1123 hostnames on live
// clusters, but unvalidated manifests can still enter via
// FromUnstructuredGatewayAPI (e.g. attackpath.CollectInputs). Defensively,
// DNS hostnames are normalized to lowercase so mixed-case inputs do not hide
// exposure, while empty wildcard prefixes (".example.com") and degenerate
// "*." patterns are rejected so malformed wildcards do not synthesize bogus
// exposure paths.
// Wildcards match a nonempty DNS prefix and nonempty suffix, including
// multiple labels, but not the suffix's apex. Report the narrower hostname
// when one side is a wildcard: a route for *.example.com on api.example.com
// does not expose every host in example.com through that listener.
func listenerRouteHostnames(listenerHost string, routeHosts []string) []string {
	listenerHost = strings.ToLower(listenerHost)
	if listenerHost != "" && !isValidGatewayHostname(listenerHost) {
		return nil
	}
	if len(routeHosts) == 0 {
		return []string{listenerHost}
	}
	var hosts []string
	for _, routeHost := range routeHosts {
		routeHost = strings.ToLower(routeHost)
		if !isValidGatewayHostname(routeHost) {
			continue
		}
		switch {
		case listenerHost == "", listenerHost == routeHost:
			hosts = append(hosts, routeHost)
		case wildcardHostnameMatches(routeHost, listenerHost):
			hosts = append(hosts, listenerHost)
		case wildcardHostnameMatches(listenerHost, routeHost):
			hosts = append(hosts, routeHost)
		}
	}
	return hosts
}

// hasInvalidHostname reports whether listenerRouteHostnames dropped an input
// for failing validation, as opposed to the two simply not intersecting.
func hasInvalidHostname(listenerHost string, routeHosts []string) bool {
	invalid := func(host string) bool { return !isValidGatewayHostname(strings.ToLower(host)) }
	return (listenerHost != "" && invalid(listenerHost)) || slices.ContainsFunc(routeHosts, invalid)
}

// gatewayHostname is the pattern the Gateway API CRDs put on a Hostname.
var gatewayHostname = regexp.MustCompile(`^(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// isValidGatewayHostname expects a lowercased host. 253 is the CRD's MaxLength.
// The Gateway API does not allow IP addresses, but the CRD pattern lets a dotted
// IPv4 address through, so it is rejected here. The pattern has no colon and
// already rejects IPv6.
func isValidGatewayHostname(host string) bool {
	if _, err := netip.ParseAddr(strings.TrimPrefix(host, "*.")); err == nil {
		return false
	}
	return len(host) <= 253 && gatewayHostname.MatchString(host)
}

func wildcardHostnameMatches(pattern, hostname string) bool {
	if !strings.HasPrefix(pattern, "*.") || !isValidGatewayHostname(pattern) || !isValidGatewayHostname(hostname) {
		return false
	}
	suffix := pattern[1:]
	return len(hostname) > len(suffix) && strings.HasSuffix(hostname, suffix)
}
