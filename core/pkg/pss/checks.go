package pss

import (
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// Baseline allowed capabilities per Kubernetes v1.37 PSS specification.
var baselineAllowedCapabilities = map[string]bool{
	"AUDIT_WRITE":      true,
	"CHOWN":            true,
	"DAC_OVERRIDE":     true,
	"FOWNER":           true,
	"FSETID":           true,
	"KILL":             true,
	"MKNOD":            true,
	"NET_BIND_SERVICE": true,
	"SETFCAP":          true,
	"SETGID":           true,
	"SETPCAP":          true,
	"SETUID":           true,
	"SYS_CHROOT":       true,
}

// Restricted allowed volume types per Kubernetes v1.37 PSS specification.
var restrictedAllowedVolumeTypes = map[string]bool{
	"configMap":             true,
	"csi":                   true,
	"downwardAPI":           true,
	"emptyDir":              true,
	"ephemeral":             true,
	"image":                 true,
	"persistentVolumeClaim": true,
	"projected":             true,
	"secret":                true,
}

const restrictedVolumeTypesList = "configMap, csi, downwardAPI, emptyDir, ephemeral, image, persistentVolumeClaim, projected, secret"

// Safe sysctls allowed under Baseline per Kubernetes v1.37 PSS specification.
// tcp_rmem and tcp_wmem joined the set in v1.32, tcp_slow_start_after_idle
// and tcp_notsent_lowat in v1.37.
var allowedSysctls = map[string]bool{
	"kernel.shm_rmid_forced":              true,
	"net.ipv4.ip_local_port_range":        true,
	"net.ipv4.ip_local_reserved_ports":    true,
	"net.ipv4.ip_unprivileged_port_start": true,
	"net.ipv4.tcp_syncookies":             true,
	"net.ipv4.ping_group_range":           true,
	"net.ipv4.tcp_keepalive_time":         true,
	"net.ipv4.tcp_fin_timeout":            true,
	"net.ipv4.tcp_keepalive_intvl":        true,
	"net.ipv4.tcp_keepalive_probes":       true,
	"net.ipv4.tcp_rmem":                   true,
	"net.ipv4.tcp_wmem":                   true,
	"net.ipv4.tcp_slow_start_after_idle":  true,
	"net.ipv4.tcp_notsent_lowat":          true,
}

// Allowed SELinux type values under Baseline.
var allowedSELinuxTypes = map[string]bool{
	"container_t":        true,
	"container_init_t":   true,
	"container_kvm_t":    true,
	"container_engine_t": true,
}

// checkHostNamespaces implements PSS Baseline §HostNamespaces and §HostProcess (pod scope).
// HostNetwork, HostPID, HostIPC, and windowsOptions.hostProcess must all be false or unset.
func checkHostNamespaces(podSpec corev1.PodSpec) []Violation {
	var violations []Violation
	if podSpec.HostNetwork {
		violations = append(violations, Violation{
			Check:       "HostNetwork",
			Level:       Baseline,
			Subject:     "hostNetwork",
			Description: "pod has hostNetwork enabled",
		})
	}
	if podSpec.HostPID {
		violations = append(violations, Violation{
			Check:       "HostPID",
			Level:       Baseline,
			Subject:     "hostPID",
			Description: "pod has hostPID enabled",
		})
	}
	if podSpec.HostIPC {
		violations = append(violations, Violation{
			Check:       "HostIPC",
			Level:       Baseline,
			Subject:     "hostIPC",
			Description: "pod has hostIPC enabled",
		})
	}
	if sc := podSpec.SecurityContext; sc != nil && sc.WindowsOptions != nil &&
		sc.WindowsOptions.HostProcess != nil && *sc.WindowsOptions.HostProcess {
		violations = append(violations, Violation{
			Check:       "HostProcess",
			Level:       Baseline,
			Subject:     "securityContext.windowsOptions.hostProcess",
			Description: "pod sets windowsOptions.hostProcess to true",
		})
	}
	return violations
}

// checkHostProcess implements PSS Baseline §HostProcess for container scope.
// Windows containers must not set windowsOptions.hostProcess to true.
func checkHostProcess(c corev1.Container, containerType string) []Violation {
	if sc := c.SecurityContext; sc != nil && sc.WindowsOptions != nil &&
		sc.WindowsOptions.HostProcess != nil && *sc.WindowsOptions.HostProcess {
		return []Violation{
			{
				Check:         "HostProcess",
				Level:         Baseline,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "securityContext.windowsOptions.hostProcess",
				Description:   fmt.Sprintf("%s %q sets windowsOptions.hostProcess to true", containerType, c.Name),
			},
		}
	}
	return nil
}

func containerPortSubject(p corev1.ContainerPort) string {
	if p.Name != "" {
		return "portName:" + p.Name
	}
	protocol := p.Protocol
	if protocol == "" {
		protocol = corev1.ProtocolTCP
	}
	return fmt.Sprintf("port:%d/%s", p.ContainerPort, protocol)
}

// checkHostPorts implements PSS Baseline §HostPorts.
// Container ports must not bind a hostPort > 0.
func checkHostPorts(podSpec corev1.PodSpec) []Violation {
	var violations []Violation
	checkPorts := func(containers []corev1.Container, kind string) {
		for _, c := range containers {
			violations = append(violations, checkContainerHostPorts(c, kind)...)
		}
	}

	checkPorts(podSpec.Containers, "container")
	checkPorts(podSpec.InitContainers, "initContainer")
	ephemeral := make([]corev1.Container, 0, len(podSpec.EphemeralContainers))
	for _, ec := range podSpec.EphemeralContainers {
		ephemeral = append(ephemeral, ephemeralToContainer(ec))
	}
	checkPorts(ephemeral, "ephemeralContainer")
	return violations
}

func checkContainerHostPorts(c corev1.Container, containerType string) []Violation {
	// Only unnamed ports sharing containerPort and protocol within the same
	// container can produce duplicate subjects. Include the offending hostPort
	// for those ambiguous ports alone, keeping uniquely identified ports
	// stable when their value changes.
	counts := make(map[string]int)
	for _, p := range c.Ports {
		if p.HostPort > 0 {
			counts[containerPortSubject(p)]++
		}
	}

	var violations []Violation
	for _, p := range c.Ports {
		if p.HostPort <= 0 {
			continue
		}
		subject := containerPortSubject(p)
		if p.Name == "" && counts[subject] > 1 {
			subject = fmt.Sprintf("%s@hostPort:%d", subject, p.HostPort)
		}
		violations = append(violations, Violation{
			Check:         "HostPorts",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       subject,
			Description:   fmt.Sprintf("%s %q binds hostPort %d", containerType, c.Name, p.HostPort),
		})
	}
	return violations
}

// checkVolumes implements PSS Baseline & Restricted §Volumes.
// Baseline: hostPath volumes are forbidden.
// Restricted: only allowed volume types are permitted.
func checkVolumes(podSpec corev1.PodSpec) []Violation {
	var violations []Violation
	for _, vol := range podSpec.Volumes {
		if vol.HostPath != nil {
			violations = append(violations, Violation{
				Check:       "HostPath",
				Level:       Baseline,
				Subject:     "volume:" + vol.Name,
				Description: fmt.Sprintf("pod uses hostPath volume %q", vol.Name),
			})
		}
		volType := volumeTypeName(vol)
		if !restrictedAllowedVolumeTypes[volType] {
			violations = append(violations, Violation{
				Check:       "Volumes",
				Level:       Restricted,
				Subject:     "volume:" + vol.Name,
				Description: fmt.Sprintf("volume %q uses type %q; Restricted allows only: %s", vol.Name, volType, restrictedVolumeTypesList),
			})
		}
	}
	return violations
}

// checkSysctls implements PSS Baseline §Sysctls.
// Sysctls must be unset or limited to the safe sysctls set.
func checkSysctls(podSpec corev1.PodSpec) []Violation {
	if podSpec.SecurityContext == nil {
		return nil
	}
	var violations []Violation
	for _, s := range podSpec.SecurityContext.Sysctls {
		if !allowedSysctls[s.Name] {
			violations = append(violations, Violation{
				Check:       "Sysctls",
				Level:       Baseline,
				Subject:     "sysctl:" + s.Name,
				Description: fmt.Sprintf("sysctl %q is not in the allowed safe sysctls set", s.Name),
			})
		}
	}
	return violations
}

// checkPrivileged implements PSS Baseline §PrivilegedContainers.
// Containers must not run in privileged mode.
func checkPrivileged(c corev1.Container, containerType string) []Violation {
	if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
		return []Violation{
			{
				Check:         "Privileged",
				Level:         Baseline,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "securityContext.privileged",
				Description:   fmt.Sprintf("%s %q is privileged", containerType, c.Name),
			},
		}
	}
	return nil
}

// checkCapabilities implements PSS Baseline & Restricted §Capabilities.
// Baseline: only baseline-allowed capabilities may be added.
// Restricted: must drop ALL; only NET_BIND_SERVICE may be added.
func checkCapabilities(c corev1.Container, containerType string) []Violation {
	var violations []Violation
	sc := c.SecurityContext

	if sc == nil || sc.Capabilities == nil {
		violations = append(violations, Violation{
			Check:         "Capabilities",
			Level:         Restricted,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.capabilities",
			Description:   fmt.Sprintf("%s %q must drop ALL capabilities; securityContext.capabilities is unset", containerType, c.Name),
		})
		return violations
	}

	// Baseline: only allowed capabilities may be added
	for _, cap := range sc.Capabilities.Add {
		if !baselineAllowedCapabilities[string(cap)] {
			violations = append(violations, Violation{
				Check:         "Capabilities",
				Level:         Baseline,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "capabilities.add:" + string(cap),
				Description:   fmt.Sprintf("%s %q adds capability %s; not in Baseline allowed set", containerType, c.Name, cap),
			})
		}
	}

	// Restricted: must drop ALL
	hasDropAll := false
	for _, cap := range sc.Capabilities.Drop {
		if cap == "ALL" {
			hasDropAll = true
			break
		}
	}
	if !hasDropAll {
		violations = append(violations, Violation{
			Check:         "Capabilities",
			Level:         Restricted,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "capabilities.drop",
			Description:   fmt.Sprintf("%s %q capabilities.drop must include ALL", containerType, c.Name),
		})
	}

	// Restricted: only NET_BIND_SERVICE may be added
	for _, cap := range sc.Capabilities.Add {
		if cap != "NET_BIND_SERVICE" {
			violations = append(violations, Violation{
				Check:         "Capabilities",
				Level:         Restricted,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "capabilities.add:" + string(cap),
				Description:   fmt.Sprintf("%s %q adds capability %s; Restricted only allows NET_BIND_SERVICE", containerType, c.Name, cap),
			})
		}
	}

	return violations
}

// checkProcMount implements PSS Baseline & Restricted §ProcMount.
// procMount must be Default or unset. Since v1.35 Baseline allows any value
// for a pod in a user namespace; Restricted keeps the requirement.
func checkProcMount(podSpec corev1.PodSpec, c corev1.Container, containerType string) []Violation {
	if c.SecurityContext != nil && c.SecurityContext.ProcMount != nil && *c.SecurityContext.ProcMount != corev1.DefaultProcMount {
		level := Baseline
		if usesUserNamespace(podSpec) {
			level = Restricted
		}
		return []Violation{
			{
				Check:         "ProcMount",
				Level:         level,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "securityContext.procMount",
				Description:   fmt.Sprintf("%s %q sets procMount %q; must be Default or unset", containerType, c.Name, *c.SecurityContext.ProcMount),
			},
		}
	}
	return nil
}

// checkPodSELinux implements PSS Baseline §SELinux for pod-level settings.
func checkPodSELinux(podSpec corev1.PodSpec) []Violation {
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.SELinuxOptions == nil {
		return nil
	}
	var violations []Violation
	opt := podSpec.SecurityContext.SELinuxOptions
	if opt.User != "" {
		violations = append(violations, Violation{
			Check:       "SELinuxOptions",
			Level:       Baseline,
			Subject:     "securityContext.seLinuxOptions.user",
			Description: fmt.Sprintf("pod sets custom SELinux user %q; must be unset", opt.User),
		})
	}
	if opt.Role != "" {
		violations = append(violations, Violation{
			Check:       "SELinuxOptions",
			Level:       Baseline,
			Subject:     "securityContext.seLinuxOptions.role",
			Description: fmt.Sprintf("pod sets custom SELinux role %q; must be unset", opt.Role),
		})
	}
	if opt.Type != "" && !allowedSELinuxTypes[opt.Type] {
		violations = append(violations, Violation{
			Check:       "SELinuxOptions",
			Level:       Baseline,
			Subject:     "securityContext.seLinuxOptions.type",
			Description: fmt.Sprintf("pod sets custom SELinux type %q; not in allowed set", opt.Type),
		})
	}
	return violations
}

// checkSELinux implements PSS Baseline §SELinux for container-level settings.
func checkSELinux(c corev1.Container, containerType string) []Violation {
	if c.SecurityContext == nil || c.SecurityContext.SELinuxOptions == nil {
		return nil
	}
	var violations []Violation
	opt := c.SecurityContext.SELinuxOptions
	if opt.User != "" {
		violations = append(violations, Violation{
			Check:         "SELinuxOptions",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.seLinuxOptions.user",
			Description:   fmt.Sprintf("%s %q sets custom SELinux user %q; must be unset", containerType, c.Name, opt.User),
		})
	}
	if opt.Role != "" {
		violations = append(violations, Violation{
			Check:         "SELinuxOptions",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.seLinuxOptions.role",
			Description:   fmt.Sprintf("%s %q sets custom SELinux role %q; must be unset", containerType, c.Name, opt.Role),
		})
	}
	if opt.Type != "" && !allowedSELinuxTypes[opt.Type] {
		violations = append(violations, Violation{
			Check:         "SELinuxOptions",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.seLinuxOptions.type",
			Description:   fmt.Sprintf("%s %q sets custom SELinux type %q; not in allowed set", containerType, c.Name, opt.Type),
		})
	}
	return violations
}

// checkPodSeccompProfile implements PSS Baseline §Seccomp at the pod level.
// RuntimeDefault, Localhost, or unset are allowed; other types (such as Unconfined) violate Baseline.
func checkPodSeccompProfile(podSpec corev1.PodSpec) []Violation {
	if podSpec.SecurityContext == nil || podSpec.SecurityContext.SeccompProfile == nil {
		return nil
	}

	if isAllowedSeccompProfileType(podSpec.SecurityContext.SeccompProfile.Type) {
		return nil
	}

	return []Violation{
		{
			Check:       "SeccompProfile",
			Level:       Baseline,
			Subject:     "securityContext.seccompProfile.type",
			Description: "pod seccomp profile must be RuntimeDefault or Localhost",
		},
	}
}

// checkSeccompProfile implements PSS Baseline & Restricted §Seccomp.
// Baseline: a profile the container sets, or inherits from the pod, must be
// RuntimeDefault or Localhost.
// Restricted: profile must be set, to RuntimeDefault or Localhost.
func checkSeccompProfile(podSpec corev1.PodSpec, c corev1.Container, containerType string) []Violation {
	var effectiveProfile *corev1.SeccompProfile
	if c.SecurityContext != nil && c.SecurityContext.SeccompProfile != nil {
		effectiveProfile = c.SecurityContext.SeccompProfile
	} else if podSpec.SecurityContext != nil && podSpec.SecurityContext.SeccompProfile != nil {
		effectiveProfile = podSpec.SecurityContext.SeccompProfile
	}

	var violations []Violation

	if effectiveProfile != nil && !isAllowedSeccompProfileType(effectiveProfile.Type) {
		violations = append(violations, Violation{
			Check:         "SeccompProfile",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.seccompProfile.type",
			Description:   fmt.Sprintf("%s %q has seccomp profile %q", containerType, c.Name, effectiveProfile.Type),
		})
	}

	if effectiveProfile == nil || !isAllowedSeccompProfileType(effectiveProfile.Type) {
		violations = append(violations, Violation{
			Check:         "SeccompProfile",
			Level:         Restricted,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.seccompProfile.type",
			Description:   fmt.Sprintf("%s %q seccomp profile must be RuntimeDefault or Localhost", containerType, c.Name),
		})
	}

	return violations
}

// checkPodAppArmorProfile implements PSS Baseline §AppArmor at the pod level.
// AppArmor profile type must be RuntimeDefault, Localhost, or unset.
func checkPodAppArmorProfile(podSpec corev1.PodSpec) []Violation {
	if podSpec.SecurityContext == nil ||
		podSpec.SecurityContext.AppArmorProfile == nil ||
		isAllowedAppArmorProfileType(podSpec.SecurityContext.AppArmorProfile.Type) {
		return nil
	}
	return []Violation{
		{
			Check:       "AppArmorProfile",
			Level:       Baseline,
			Subject:     "securityContext.appArmorProfile.type",
			Description: fmt.Sprintf("pod has AppArmor profile %q", podSpec.SecurityContext.AppArmorProfile.Type),
		},
	}
}

// checkAppArmorProfile implements PSS Baseline §AppArmor.
// A profile the container sets, or inherits from the pod, must be
// RuntimeDefault or Localhost.
func checkAppArmorProfile(podSpec corev1.PodSpec, c corev1.Container, containerType string) []Violation {
	var effectiveProfile *corev1.AppArmorProfile
	if c.SecurityContext != nil && c.SecurityContext.AppArmorProfile != nil {
		effectiveProfile = c.SecurityContext.AppArmorProfile
	} else if podSpec.SecurityContext != nil && podSpec.SecurityContext.AppArmorProfile != nil {
		effectiveProfile = podSpec.SecurityContext.AppArmorProfile
	}

	var violations []Violation
	if effectiveProfile != nil && !isAllowedAppArmorProfileType(effectiveProfile.Type) {
		violations = append(violations, Violation{
			Check:         "AppArmorProfile",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       "securityContext.appArmorProfile.type",
			Description:   fmt.Sprintf("%s %q has AppArmor profile %q", containerType, c.Name, effectiveProfile.Type),
		})
	}
	return violations
}

// isAllowedSeccompProfileType reports whether t is a seccomp profile type the
// standards accept. Anything else is forbidden, not only Unconfined.
func isAllowedSeccompProfileType(t corev1.SeccompProfileType) bool {
	return t == corev1.SeccompProfileTypeRuntimeDefault || t == corev1.SeccompProfileTypeLocalhost
}

// isAllowedAppArmorProfileType reports whether t is an AppArmor profile type
// the standards accept. Anything else is forbidden, not only Unconfined.
func isAllowedAppArmorProfileType(t corev1.AppArmorProfileType) bool {
	return t == corev1.AppArmorProfileTypeRuntimeDefault || t == corev1.AppArmorProfileTypeLocalhost
}

// usesUserNamespace reports whether the pod runs in its own user namespace
// (hostUsers: false). Root inside such a pod maps to an unprivileged user on
// the host, so since v1.35 the standards relax the runAsNonRoot, runAsUser
// and Baseline procMount restrictions for it.
func usesUserNamespace(podSpec corev1.PodSpec) bool {
	return podSpec.HostUsers != nil && !*podSpec.HostUsers
}

// checkHostProbesAndLifecycle implements PSS Baseline §Host Probes / Lifecycle
// Hooks (v1.34+). The kubelet runs probes and lifecycle hooks from the node's
// network namespace, so a host field lets a pod make the node connect to an
// address of its choosing. The host must be unset in every httpGet and
// tcpSocket handler.
func checkHostProbesAndLifecycle(c corev1.Container, containerType string) []Violation {
	type handler struct {
		field     string
		httpGet   *corev1.HTTPGetAction
		tcpSocket *corev1.TCPSocketAction
	}
	var handlers []handler
	addProbe := func(field string, p *corev1.Probe) {
		if p != nil {
			handlers = append(handlers, handler{field, p.HTTPGet, p.TCPSocket})
		}
	}
	addProbe("livenessProbe", c.LivenessProbe)
	addProbe("readinessProbe", c.ReadinessProbe)
	addProbe("startupProbe", c.StartupProbe)
	if c.Lifecycle != nil {
		if h := c.Lifecycle.PostStart; h != nil {
			handlers = append(handlers, handler{"lifecycle.postStart", h.HTTPGet, h.TCPSocket})
		}
		if h := c.Lifecycle.PreStop; h != nil {
			handlers = append(handlers, handler{"lifecycle.preStop", h.HTTPGet, h.TCPSocket})
		}
	}

	var violations []Violation
	report := func(field, host string) {
		violations = append(violations, Violation{
			Check:         "HostProbesAndLifecycle",
			Level:         Baseline,
			Container:     c.Name,
			ContainerType: containerType,
			Subject:       field + ".host",
			Description:   fmt.Sprintf("%s %q sets %s.host to %q; must be unset", containerType, c.Name, field, host),
		})
	}
	for _, h := range handlers {
		if h.httpGet != nil && h.httpGet.Host != "" {
			report(h.field+".httpGet", h.httpGet.Host)
		}
		if h.tcpSocket != nil && h.tcpSocket.Host != "" {
			report(h.field+".tcpSocket", h.tcpSocket.Host)
		}
	}
	return violations
}

// checkAllowPrivilegeEscalation implements PSS Restricted §AllowPrivilegeEscalation.
// allowPrivilegeEscalation must be false.
func checkAllowPrivilegeEscalation(c corev1.Container, containerType string) []Violation {
	if c.SecurityContext == nil || c.SecurityContext.AllowPrivilegeEscalation == nil || *c.SecurityContext.AllowPrivilegeEscalation {
		return []Violation{
			{
				Check:         "AllowPrivilegeEscalation",
				Level:         Restricted,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "securityContext.allowPrivilegeEscalation",
				Description:   fmt.Sprintf("%s %q allowPrivilegeEscalation must be false", containerType, c.Name),
			},
		}
	}
	return nil
}

// checkRunAsNonRoot implements PSS Restricted §RunAsNonRoot.
// runAsNonRoot must be true at container or pod level, and explicit pod-level false is rejected.
// Any value is allowed for a pod in a user namespace (v1.35+).
func checkRunAsNonRoot(podSpec corev1.PodSpec, c corev1.Container, containerType string) []Violation {
	if usesUserNamespace(podSpec) {
		return nil
	}
	var runAsNonRoot *bool
	if podSpec.SecurityContext != nil &&
		podSpec.SecurityContext.RunAsNonRoot != nil &&
		!*podSpec.SecurityContext.RunAsNonRoot {
		runAsNonRoot = podSpec.SecurityContext.RunAsNonRoot
	} else if c.SecurityContext != nil && c.SecurityContext.RunAsNonRoot != nil {
		runAsNonRoot = c.SecurityContext.RunAsNonRoot
	} else if podSpec.SecurityContext != nil && podSpec.SecurityContext.RunAsNonRoot != nil {
		runAsNonRoot = podSpec.SecurityContext.RunAsNonRoot
	}

	if runAsNonRoot == nil || !*runAsNonRoot {
		return []Violation{
			{
				Check:         "RunAsNonRoot",
				Level:         Restricted,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "securityContext.runAsNonRoot",
				Description:   fmt.Sprintf("%s %q must set runAsNonRoot to true", containerType, c.Name),
			},
		}
	}
	return nil
}

// checkRunAsUser implements PSS Restricted §RunAsUser.
// runAsUser must not be 0 (root). Pod-level 0 is rejected regardless of container overrides.
// Any value is allowed for a pod in a user namespace (v1.35+).
func checkRunAsUser(podSpec corev1.PodSpec, c corev1.Container, containerType string) []Violation {
	if usesUserNamespace(podSpec) {
		return nil
	}
	var runAsUser *int64
	if podSpec.SecurityContext != nil &&
		podSpec.SecurityContext.RunAsUser != nil &&
		*podSpec.SecurityContext.RunAsUser == 0 {
		runAsUser = podSpec.SecurityContext.RunAsUser
	} else if c.SecurityContext != nil && c.SecurityContext.RunAsUser != nil {
		runAsUser = c.SecurityContext.RunAsUser
	} else if podSpec.SecurityContext != nil && podSpec.SecurityContext.RunAsUser != nil {
		runAsUser = podSpec.SecurityContext.RunAsUser
	}

	if runAsUser != nil && *runAsUser == 0 {
		return []Violation{
			{
				Check:         "RunAsUser",
				Level:         Restricted,
				Container:     c.Name,
				ContainerType: containerType,
				Subject:       "securityContext.runAsUser",
				Description:   fmt.Sprintf("%s %q runAsUser must not be 0", containerType, c.Name),
			},
		}
	}
	return nil
}

const appArmorAnnotationPrefix = "container.apparmor.security.beta.kubernetes.io/"

// checkLegacyAppArmor implements PSS Baseline §AppArmor for legacy container annotations (pre-v1.30).
// All annotations matching the container.apparmor.security.beta.kubernetes.io/
// prefix are validated independently at pod scope against an allowlist: empty, "runtime/default",
// or profiles starting with "localhost/". Any other value is forbidden under Baseline.
func checkLegacyAppArmor(annotations map[string]string) []Violation {
	if len(annotations) == 0 {
		return nil
	}

	var violations []Violation
	for k, v := range annotations {
		if strings.HasPrefix(k, appArmorAnnotationPrefix) {
			if !isAllowedLegacyAppArmorValue(v) {
				containerName := strings.TrimPrefix(k, appArmorAnnotationPrefix)
				containerType := "container"
				if containerName == "" {
					containerType = "pod"
				}
				violations = append(violations, Violation{
					Check:         "AppArmorProfile",
					Level:         Baseline,
					Container:     containerName,
					ContainerType: containerType,
					Subject:       "annotation:" + k,
					Description: fmt.Sprintf("%s %q has forbidden legacy AppArmor profile %q; allowed values are empty, %q, or %q",
						containerType, containerName, v, corev1.DeprecatedAppArmorBetaProfileRuntimeDefault, corev1.DeprecatedAppArmorBetaProfileNamePrefix+"*"),
				})
			}
		}
	}

	sort.Slice(violations, func(i, j int) bool {
		return violations[i].Container < violations[j].Container
	})
	return violations
}

func isAllowedLegacyAppArmorValue(profile string) bool {
	return len(profile) == 0 ||
		profile == corev1.DeprecatedAppArmorBetaProfileRuntimeDefault ||
		strings.HasPrefix(profile, corev1.DeprecatedAppArmorBetaProfileNamePrefix)
}

// volumeTypeName returns the name of the active volume source field.
func volumeTypeName(vol corev1.Volume) string {
	vs := vol.VolumeSource
	// A volume with no source is stored as an emptyDir: the API server
	// defaults it that way (SetDefaults_Volume) before admission runs.
	if vs == (corev1.VolumeSource{}) {
		return "emptyDir"
	}
	switch {
	case vs.HostPath != nil:
		return "hostPath"
	case vs.EmptyDir != nil:
		return "emptyDir"
	case vs.GCEPersistentDisk != nil:
		return "gcePersistentDisk"
	case vs.AWSElasticBlockStore != nil:
		return "awsElasticBlockStore"
	case vs.GitRepo != nil:
		return "gitRepo"
	case vs.Secret != nil:
		return "secret"
	case vs.NFS != nil:
		return "nfs"
	case vs.ISCSI != nil:
		return "iscsi"
	case vs.Glusterfs != nil:
		return "glusterfs"
	case vs.PersistentVolumeClaim != nil:
		return "persistentVolumeClaim"
	case vs.RBD != nil:
		return "rbd"
	case vs.FlexVolume != nil:
		return "flexVolume"
	case vs.Cinder != nil:
		return "cinder"
	case vs.CephFS != nil:
		return "cephfs"
	case vs.Flocker != nil:
		return "flocker"
	case vs.DownwardAPI != nil:
		return "downwardAPI"
	case vs.FC != nil:
		return "fc"
	case vs.AzureFile != nil:
		return "azureFile"
	case vs.ConfigMap != nil:
		return "configMap"
	case vs.VsphereVolume != nil:
		return "vsphereVolume"
	case vs.Quobyte != nil:
		return "quobyte"
	case vs.AzureDisk != nil:
		return "azureDisk"
	case vs.PhotonPersistentDisk != nil:
		return "photonPersistentDisk"
	case vs.Projected != nil:
		return "projected"
	case vs.PortworxVolume != nil:
		return "portworxVolume"
	case vs.ScaleIO != nil:
		return "scaleIO"
	case vs.StorageOS != nil:
		return "storageos"
	case vs.CSI != nil:
		return "csi"
	case vs.Ephemeral != nil:
		return "ephemeral"
	case vs.Image != nil:
		return "image"
	default:
		return "unknown"
	}
}

// ephemeralToContainer converts an EphemeralContainer to a standard Container
// to share identical security check logic.
func ephemeralToContainer(ec corev1.EphemeralContainer) corev1.Container {
	return corev1.Container(ec.EphemeralContainerCommon)
}
