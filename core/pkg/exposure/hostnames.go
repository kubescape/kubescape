package exposure

import "strings"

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

func isValidGatewayHostname(host string) bool {
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return false
	}
	if strings.HasPrefix(host, "*.") {
		host = host[2:]
		if host == "" {
			return false
		}
	}
	if strings.Contains(host, "*") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	return true
}

func wildcardHostnameMatches(pattern, hostname string) bool {
	if !strings.HasPrefix(pattern, "*.") || !isValidGatewayHostname(pattern) || !isValidGatewayHostname(hostname) {
		return false
	}
	suffix := pattern[1:]
	return len(hostname) > len(suffix) && strings.HasSuffix(hostname, suffix)
}
