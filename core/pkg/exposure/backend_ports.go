package exposure

import corev1 "k8s.io/api/core/v1"

type backendPortVerdict uint8

const (
	backendPortUndetermined backendPortVerdict = iota
	backendPortDenied
	backendPortMatched
)

func gatewayBackendPortMatchState(backend backendRef, svc *corev1.Service, routeKind string) backendPortVerdict {
	if svc == nil || len(svc.Spec.Ports) == 0 {
		return backendPortUndetermined
	}
	if backend.Port == nil || *backend.Port < 1 || *backend.Port > 65535 {
		return backendPortDenied
	}

	wantProtocol := corev1.ProtocolTCP
	if routeKind == "UDPRoute" {
		wantProtocol = corev1.ProtocolUDP
	}
	for _, port := range svc.Spec.Ports {
		protocol := port.Protocol
		if protocol == "" {
			protocol = corev1.ProtocolTCP
		}
		if port.Port == *backend.Port && protocol == wantProtocol {
			return backendPortMatched
		}
	}
	return backendPortDenied
}

// serviceBackendPortMatches resolves HTTP backend references against the
// Service's public TCP ports. Container targetPorts and nodePorts are not
// valid substitutes. An omitted Service port protocol defaults to TCP.
func serviceBackendPortMatches(svc *corev1.Service, name string, number int32) bool {
	if svc == nil || len(svc.Spec.Ports) == 0 {
		return true
	}
	if name == "" && (number < 1 || number > 65535) {
		return false
	}
	for _, port := range svc.Spec.Ports {
		protocol := port.Protocol
		if protocol == "" {
			protocol = corev1.ProtocolTCP
		}
		if protocol != corev1.ProtocolTCP {
			continue
		}
		if name != "" {
			if port.Name == name {
				return true
			}
		} else if port.Port == number {
			return true
		}
	}
	return false
}
