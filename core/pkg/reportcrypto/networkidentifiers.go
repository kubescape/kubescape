package reportcrypto

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
)

// Pseudonym namespaces for the network identifiers --hide and --encrypt protect.
const (
	// A node name is the name of a Node, so it shares that name's namespace and a
	// Pod's nodeName still matches its Node's metadata.name under --hide.
	nodeNamePrefix = "res"
	hostnamePrefix = "host"
	addressPrefix  = "ip"
)

// IdentifierFunc rewrites one identifying value. prefix names the kind of value.
type IdentifierFunc func(prefix, value string) (string, error)

// isNonIdentifying reports whether value names no particular machine or network.
// The controls that read these fields depend on telling such values apart.
// Addresses and ranges are parsed, so every spelling of one is treated alike.
func isNonIdentifying(value string) bool {
	switch value {
	case "", "*", "None", "localhost":
		return true
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Bits() == 0 && prefix.Addr().IsUnspecified()
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	return addr.IsUnspecified() || addr == netip.IPv6Loopback() || addr == netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

// RewriteNetworkIdentifiers applies rewrite to the node names, hostnames and
// addresses written in a Kubernetes object: those of any pod spec it carries,
// and those of a Service, Ingress or NetworkPolicy.
//
// The related objects of a Rego response vector are left to the caller's related
// object traversal, so that each is rewritten exactly once.
//
// Encryption, pseudonymization and decryption all go through this function, so
// the set of protected fields cannot differ between them.
func RewriteNetworkIdentifiers(resource workloadinterface.IMetadata, rewrite IdentifierFunc) error {
	if resource == nil {
		return nil
	}
	if _, isVector := resource.(*objectsenvelopes.RegoResponseVectorObject); isVector {
		return nil
	}
	obj := resource.GetObject()
	if obj == nil {
		return nil
	}

	if err := rewritePodSpecNetwork(obj, rewrite); err != nil {
		return err
	}

	kind, _ := obj["kind"].(string)
	spec, _ := obj["spec"].(map[string]any)
	if spec == nil {
		return nil
	}

	switch kind {
	case "Service":
		return rewriteServiceNetwork(spec, rewrite)
	case "Ingress":
		return rewriteIngressNetwork(spec, rewrite)
	case "NetworkPolicy":
		return rewriteNetworkPolicyNetwork(spec, rewrite)
	case "PersistentVolume":
		return rewriteVolumeHosts(spec, rewrite)
	}
	return nil
}

// rewritePodSpecNetwork looks for pod specs at any depth, so that Pods,
// workload templates and CronJob templates are all covered.
func rewritePodSpecNetwork(node any, rewrite IdentifierFunc) error {
	switch v := node.(type) {
	case map[string]any:
		if _, isPodSpec := v["containers"].([]any); isPodSpec {
			if err := rewritePodSpecFields(v, rewrite); err != nil {
				return err
			}
		}
		for _, child := range v {
			if err := rewritePodSpecNetwork(child, rewrite); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rewritePodSpecNetwork(item, rewrite); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewritePodSpecFields(spec map[string]any, rewrite IdentifierFunc) error {
	// Any nodeName refers to a Node, whose own name is rewritten whatever it
	// is, so no value is exempt: a Node called "localhost" must still match.
	if name, ok := spec["nodeName"].(string); ok && name != "" {
		rewritten, err := rewrite(nodeNamePrefix, name)
		if err != nil {
			return fmt.Errorf("failed to rewrite nodeName: %w", err)
		}
		spec["nodeName"] = rewritten
	}
	for _, field := range []string{"hostname", "subdomain"} {
		if err := rewriteString(spec, field, hostnamePrefix, rewrite); err != nil {
			return err
		}
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if err := forEachObject(spec[field], func(container map[string]any) error {
			return rewriteHandlerHosts(container, rewrite)
		}); err != nil {
			return err
		}
	}
	if err := forEachObject(spec["volumes"], func(volume map[string]any) error {
		return rewriteVolumeHosts(volume, rewrite)
	}); err != nil {
		return err
	}
	if err := forEachObject(spec["hostAliases"], func(alias map[string]any) error {
		if err := rewriteString(alias, "ip", addressPrefix, rewrite); err != nil {
			return err
		}
		return rewriteStrings(alias, "hostnames", hostnamePrefix, rewrite)
	}); err != nil {
		return err
	}
	dns, _ := spec["dnsConfig"].(map[string]any)
	if dns == nil {
		return nil
	}
	if err := rewriteStrings(dns, "nameservers", addressPrefix, rewrite); err != nil {
		return err
	}
	return rewriteStrings(dns, "searches", hostnamePrefix, rewrite)
}

// rewriteHandlerHosts rewrites the hosts a container's probes and lifecycle
// hooks connect to.
func rewriteHandlerHosts(container map[string]any, rewrite IdentifierFunc) error {
	lifecycle, _ := container["lifecycle"].(map[string]any)
	for _, handler := range []any{
		container["livenessProbe"], container["readinessProbe"], container["startupProbe"],
		lifecycle["postStart"], lifecycle["preStop"],
	} {
		actions, _ := handler.(map[string]any)
		for _, name := range []string{"httpGet", "tcpSocket"} {
			action, _ := actions[name].(map[string]any)
			if err := rewriteHost(action, "host", rewrite); err != nil {
				return err
			}
		}
	}
	return nil
}

// rewriteVolumeHosts rewrites the servers of the NFS and iSCSI sources of a pod
// volume or a PersistentVolume.
func rewriteVolumeHosts(volume map[string]any, rewrite IdentifierFunc) error {
	nfs, _ := volume["nfs"].(map[string]any)
	if err := rewriteHost(nfs, "server", rewrite); err != nil {
		return err
	}
	iscsi, _ := volume["iscsi"].(map[string]any)
	if err := rewriteHost(iscsi, "targetPortal", rewrite); err != nil {
		return err
	}
	portals, _ := iscsi["portals"].([]any)
	for i := range portals {
		portal := map[string]any{"portal": portals[i]}
		if err := rewriteHost(portal, "portal", rewrite); err != nil {
			return err
		}
		portals[i] = portal["portal"]
	}
	return nil
}

// rewriteHost rewrites a field that holds a hostname or an address, with or
// without a port.
func rewriteHost(obj map[string]any, field string, rewrite IdentifierFunc) error {
	value, _ := obj[field].(string)
	// An endpoint such as 127.0.0.1:3260 names no machine either.
	if host, _, err := net.SplitHostPort(value); err == nil && isNonIdentifying(host) {
		return nil
	}
	prefix := hostnamePrefix
	if _, err := netip.ParseAddr(value); err == nil {
		prefix = addressPrefix
	} else if _, err := netip.ParseAddrPort(value); err == nil {
		prefix = addressPrefix
	}
	return rewriteString(obj, field, prefix, rewrite)
}

func rewriteServiceNetwork(spec map[string]any, rewrite IdentifierFunc) error {
	for _, field := range []string{"clusterIP", "loadBalancerIP"} {
		if err := rewriteString(spec, field, addressPrefix, rewrite); err != nil {
			return err
		}
	}
	for _, field := range []string{"clusterIPs", "externalIPs", "loadBalancerSourceRanges"} {
		if err := rewriteStrings(spec, field, addressPrefix, rewrite); err != nil {
			return err
		}
	}
	return rewriteString(spec, "externalName", hostnamePrefix, rewrite)
}

func rewriteIngressNetwork(spec map[string]any, rewrite IdentifierFunc) error {
	if err := forEachObject(spec["rules"], func(rule map[string]any) error {
		return rewriteString(rule, "host", hostnamePrefix, rewrite)
	}); err != nil {
		return err
	}
	return forEachObject(spec["tls"], func(tls map[string]any) error {
		return rewriteStrings(tls, "hosts", hostnamePrefix, rewrite)
	})
}

func rewriteNetworkPolicyNetwork(spec map[string]any, rewrite IdentifierFunc) error {
	for direction, peersField := range map[string]string{"ingress": "from", "egress": "to"} {
		if err := forEachObject(spec[direction], func(rule map[string]any) error {
			return forEachObject(rule[peersField], func(peer map[string]any) error {
				block, _ := peer["ipBlock"].(map[string]any)
				if block == nil {
					return nil
				}
				if err := rewriteString(block, "cidr", addressPrefix, rewrite); err != nil {
					return err
				}
				return rewriteStrings(block, "except", addressPrefix, rewrite)
			})
		}); err != nil {
			return err
		}
	}
	return nil
}

func forEachObject(list any, visit func(map[string]any) error) error {
	items, _ := list.([]any)
	for _, item := range items {
		if object, ok := item.(map[string]any); ok {
			if err := visit(object); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteString(obj map[string]any, field, prefix string, rewrite IdentifierFunc) error {
	value, ok := obj[field].(string)
	if !ok || isNonIdentifying(value) {
		return nil
	}
	rewritten, err := rewrite(prefix, value)
	if err != nil {
		return fmt.Errorf("failed to rewrite %s: %w", field, err)
	}
	obj[field] = rewritten
	return nil
}

func rewriteStrings(obj map[string]any, field, prefix string, rewrite IdentifierFunc) error {
	items, _ := obj[field].([]any)
	for i, item := range items {
		value, ok := item.(string)
		if !ok || isNonIdentifying(value) {
			continue
		}
		rewritten, err := rewrite(prefix, value)
		if err != nil {
			return fmt.Errorf("failed to rewrite %s: %w", field, err)
		}
		items[i] = rewritten
	}
	return nil
}

// DecryptNetworkIdentifiers restores the network identifiers of a resource and
// of the related objects a Rego response vector carries.
func DecryptNetworkIdentifiers(resource workloadinterface.IMetadata, dek *ReportKey) error {
	if err := RewriteNetworkIdentifiers(resource, func(_, value string) (string, error) {
		return decryptIfEncrypted(value, dek)
	}); err != nil {
		return err
	}
	return decryptRegoRelatedObjects(resource, func(obj workloadinterface.IMetadata) error {
		return DecryptNetworkIdentifiers(obj, dek)
	})
}
