package attackpath

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	exposurepkg "github.com/kubescape/kubescape/v4/core/pkg/exposure"
	"github.com/kubescape/kubescape/v4/core/pkg/networkpolicy"
	"github.com/kubescape/kubescape/v4/core/pkg/rbacgraph"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// BuildOptions controls which CVE data and severity threshold to use.
type BuildOptions struct {
	// MinCVESeverity is the minimum vulnexposure.Severity to attach to a
	// workload node. Defaults to SeverityHigh when zero.
	MinCVESeverity vulnexposure.Severity
	// VulnsByWorkload is optional CVE data from an in-cluster scanner.
	// When nil, workload nodes carry no CVEs, paths score lower (no known
	// entry vector) and Graph.HasVulnerabilityData is false.
	VulnsByWorkload map[vulnexposure.Workload][]storagev1beta1.Vulnerability
	// IngressControllers names the workloads whose pods originate traffic for
	// Ingress and Gateway API exposure (the ingress controller or the Gateway
	// data plane). They are the source of the Service -> workload network hop.
	// When empty, a backend that no NetworkPolicy isolates is still reachable
	// (default allow), but a backend that is isolated gets an uncertain hop:
	// the model cannot prove or refute that the controller is admitted.
	//
	// An exposure path does not say which controller serves it, so when several
	// are listed a hop is certain only if every one of them is admitted, and
	// confirmed denied only if every one of them is denied; a mixed or partly
	// unknown answer keeps the edge, uncertain. A listed controller that cannot
	// be resolved from the snapshot also keeps the hop uncertain. List only the
	// controllers that serve the exposure you are analysing.
	IngressControllers []WorkloadRef
}

type hopVerdict int

const (
	hopUnknown hopVerdict = iota
	hopAllowed
	hopDenied
)

// builder carries the state shared by the layers of BuildGraph.
type builder struct {
	g         *Graph
	resources map[string]workloadinterface.IMetadata
	inp       Inputs
	opts      BuildOptions

	npIdx   *networkpolicy.Index // nil when NetworkPolicy evaluation is unavailable
	rbacIdx *rbacgraph.Index     // nil when RBAC evaluation is unavailable

	workloadObjs map[WorkloadRef]map[string]any
	endpoints    map[WorkloadRef]WorkloadEndpointResult

	controllers         []networkpolicy.Endpoint
	controllersResolved bool
	controllersPartial  bool // a configured controller could not be resolved
}

// BuildGraph constructs the full attack graph from one resource snapshot.
// It consumes the Inputs already collected by CollectInputs (including its
// ExposureIndex, availability flags and warnings), the Phase 1 resolvers and
// the ServiceAccount automount index.
//
// Layers: Internet -> Service (exposure), Service -> Workload (NetworkPolicy
// evaluated against the real source and the Service's target ports),
// Workload -> ServiceAccount (token mount), ServiceAccount -> ClusterAdmin
// (RBAC escalation). CVEs are attached to workload nodes.
//
// Nothing is promoted or dropped silently: engine gaps become Warnings,
// individually skipped objects become Skipped, and anything an engine could not
// decide becomes an edge with Certain=false. All edges are added in sorted
// order so the graph is byte-identical across runs.
func BuildGraph(
	resources map[string]workloadinterface.IMetadata,
	inp Inputs,
	opts BuildOptions,
) *Graph {
	if opts.MinCVESeverity == 0 {
		opts.MinCVESeverity = vulnexposure.SeverityHigh
	}
	b := &builder{
		g:            newGraph(),
		resources:    resources,
		inp:          inp,
		opts:         opts,
		workloadObjs: indexWorkloadObjects(resources),
	}
	g := b.g
	g.HasVulnerabilityData = opts.VulnsByWorkload != nil
	g.Warnings = append(g.Warnings, inp.Warnings...)

	internet := Node{ID: nodeID(NodeInternet, "", ""), Kind: NodeInternet, Name: "Internet"}
	clusterAdmin := Node{ID: nodeID(NodeClusterAdmin, "", "cluster-admin"), Kind: NodeClusterAdmin, Name: "cluster-admin"}
	g.addNode(internet)
	g.addNode(clusterAdmin)

	b.initEngines()
	b.addExposureLayer(internet)
	b.addIdentityLayer(clusterAdmin)

	g.finalize()
	return g
}

// initEngines builds the engine indexes the collected Inputs allow and records
// a warning for each engine that cannot be trusted.
func (b *builder) initEngines() {
	if b.inp.ExposureIndex == nil {
		b.g.warn("exposure analysis unavailable: no Internet -> Service edges were built")
	}

	if b.inp.NetworkPolicyUnavailable {
		b.g.warn("NetworkPolicy evaluation unavailable: every network hop is reported as uncertain")
	} else {
		idx, errs := networkpolicy.NewIndex(b.inp.Policies, b.inp.NpNS)
		if len(errs) > 0 {
			// A policy dropped from the index can turn a real Denied into a
			// false Allowed, so the index is not used at all.
			for _, err := range errs {
				b.g.warn("networkpolicy: " + err.Error())
			}
			b.g.warn("NetworkPolicy evaluation unreliable: every network hop is reported as uncertain")
		} else {
			b.npIdx = idx.WithUnsupportedPolicies(b.inp.UnsupportedPolicies).WithCiliumPolicies(b.inp.CiliumPolicies).WithCalicoPolicies(b.inp.CalicoPolicies)
		}
	}

	if b.inp.RBACUnavailable {
		b.g.warn("RBAC evaluation unavailable: no ServiceAccount -> cluster-admin edges were built")
	} else {
		b.rbacIdx = rbacgraph.NewIndex(
			b.inp.Roles, b.inp.ClusterRoles,
			b.inp.RoleBindings, b.inp.ClusterRoleBindings,
			b.inp.ServiceAccounts,
		)
		if !b.inp.BindingInventoryComplete {
			b.rbacIdx.MarkBindingInventoryPartial()
		}
	}
}

// --- Layers 1 and 2: Internet -> Service -> Workload ---

func (b *builder) addExposureLayer(internet Node) {
	expIdx := b.inp.ExposureIndex
	if expIdx == nil {
		return
	}
	services := make(map[exposurepkg.ServiceRef]*corev1.Service, len(b.inp.Services))
	for i := range b.inp.Services {
		svc := &b.inp.Services[i]
		ref := exposurepkg.ServiceRef{Namespace: svc.Namespace, Name: svc.Name}
		if _, dup := services[ref]; !dup {
			services[ref] = svc
		}
	}

	done := make(map[exposurepkg.ServiceRef]bool)
	// ResolveServiceBackends returns Services in namespace/name order.
	for _, sb := range ResolveServiceBackends(b.inp.Services, b.resources) {
		ref := exposurepkg.ServiceRef{Namespace: sb.ServiceNamespace, Name: sb.ServiceName}
		if done[ref] {
			continue
		}
		done[ref] = true

		paths, why := expIdx.ServiceExposureWithCause(ref)
		if len(paths) == 0 && !why.Any() {
			continue // not externally exposed
		}
		svcNode := Node{
			ID:        nodeID(NodeService, sb.ServiceNamespace, sb.ServiceName),
			Kind:      NodeService,
			Namespace: sb.ServiceNamespace,
			Name:      sb.ServiceName,
		}
		b.g.addNode(svcNode)
		ingressLike, otherExposure := b.addExposureEdges(internet.ID, svcNode.ID, paths, why)
		b.addBackendEdges(sb, services[ref], svcNode.ID, ingressLike, otherExposure)
	}
}

// addExposureEdges adds the Internet -> Service edges. Exposure through an
// Ingress or Gateway route is a certain edge. LoadBalancer, NodePort and
// externalIPs exposure is uncertain in v1 (proposal §3.5), and so is an
// exposure the engine reported as unclear: each cause adds its own uncertain
// edge and does not demote the paths the engine did confirm.
// It reports whether an ingress-like path exists and whether any other
// (direct or undetermined) exposure exists.
func (b *builder) addExposureEdges(from, to NodeID, paths []exposurepkg.ExposurePath, why exposurepkg.Uncertainty) (ingressLike, otherExposure bool) {
	paths = slices.Clone(paths)
	slices.SortFunc(paths, func(a, c exposurepkg.ExposurePath) int {
		if r := cmp.Compare(a.Kind, c.Kind); r != 0 {
			return r
		}
		if r := cmp.Compare(a.Source, c.Source); r != 0 {
			return r
		}
		return cmp.Compare(a.Host, c.Host)
	})
	for _, ep := range paths {
		switch ep.Kind {
		case exposurepkg.ExposureIngress:
			ingressLike = true
			b.g.addEdge(Edge{From: from, To: to, Kind: EdgeExposes, Evidence: exposureEvidence(ep), Certain: true})
		case exposurepkg.ExposureHTTPRoute, exposurepkg.ExposureGRPCRoute, exposurepkg.ExposureTCPRoute, exposurepkg.ExposureUDPRoute:
			ingressLike = true
			// Gateway attachment is intentionally included when the parent Gateway
			// is uncollected (exposure/index.go:344–347). ExposurePath carries no
			// per-path certainty signal, so all Gateway routes are marked uncertain.
			b.g.addEdge(Edge{From: from, To: to, Kind: EdgeExposes, Evidence: exposureEvidence(ep) + " (Gateway attachment unverified)", Certain: false})
		default:
			otherExposure = true
			b.g.addEdge(Edge{
				From: from, To: to, Kind: EdgeExposes, Certain: false,
				Evidence: exposureEvidence(ep) + " (external source not modelled)",
			})
		}
	}
	undetermined := func(cause string) {
		b.g.addEdge(Edge{From: from, To: to, Kind: EdgeExposes, Certain: false, Evidence: "exposure undetermined: " + cause})
	}
	if why.Unavailable {
		otherExposure = true
		undetermined("exposure index unavailable")
	}
	if why.ReferenceGrant {
		otherExposure = true
		undetermined("cross-namespace route reference without ReferenceGrant data")
	}
	if why.MirrorBackendGrant {
		otherExposure = true
		undetermined("request mirror on a cross-namespace backend without ReferenceGrant data")
	}
	if why.Hostname {
		// Whatever the hostname becomes, the route goes through a Gateway
		// controller, so beside an Ingress or route path it is not one more
		// direct source and a denied hop stays denied. Otherwise the hop is
		// kept, so the denial is not read as an all-clear.
		otherExposure = otherExposure || !ingressLike
		undetermined("Gateway route or listener hostname is not valid as written")
	}
	return ingressLike, otherExposure
}

func exposureEvidence(ep exposurepkg.ExposurePath) string {
	s := fmt.Sprintf("%s %s", ep.Kind, ep.Source)
	if ep.Host != "" {
		s += " host " + ep.Host
	}
	return s
}

func (b *builder) addBackendEdges(sb ServiceBackend, svc *corev1.Service, svcID NodeID, ingressLike, otherExposure bool) {
	svcName := sb.ServiceNamespace + "/" + sb.ServiceName
	if sb.Selectorless {
		b.g.skip(fmt.Sprintf("Service %s is externally exposed but has no selector; its backends cannot be inferred", svcName))
		return
	}
	for _, ref := range sb.UnresolvedBackends {
		b.g.skip(fmt.Sprintf("Service %s: backend %s %s/%s has conflicting or malformed pod labels and was not resolved", svcName, ref.Kind, ref.Namespace, ref.Name))
	}
	if len(sb.Backends) == 0 && len(sb.UnresolvedBackends) == 0 {
		b.g.skip(fmt.Sprintf("Service %s is externally exposed but its selector matches no collected workload", svcName))
	}
	for _, ref := range sb.Backends {
		verdict, evidence := b.networkHop(svc, ref, ingressLike)
		certain := verdict == hopAllowed
		if verdict == hopDenied {
			if !otherExposure {
				continue // confirmed denied: not an edge
			}
			// The hop is denied for the ingress controller, but the Service is
			// also exposed through a source this model cannot evaluate.
			certain = false
			evidence += "; external-source reachability is not modelled"
		}
		b.g.addNode(b.workloadNode(ref))
		b.g.addEdge(Edge{From: svcID, To: workloadNodeID(ref), Kind: EdgeNetworkReach, Evidence: evidence, Certain: certain})
	}
}

// networkHop decides the Service -> workload hop against the actual source of
// the exposure and the Service's actual target ports, not against the widest
// source class a policy admits (that would call a policy allowing port 9090
// from anywhere a certain hop for an Ingress that targets port 8080).
//
//   - Not ingress-like (LoadBalancer/NodePort/ExternalIP): always uncertain.
//     networkpolicy.Endpoint models a pod, so an external source cannot be
//     evaluated without wrongly admitting it through an empty namespaceSelector.
//   - Backend not isolated for ingress: allowed, any source, any port.
//   - Isolated, ingress controller not identified: uncertain.
//   - Controller identified: Reaches (controller egress AND backend ingress) is
//     evaluated per Service target port, for every configured controller.
//     Allowed on every port by every controller is certain; denied on every
//     port by every controller is a confirmed denial; anything else is
//     uncertain, because the exposure path says neither which Service port it
//     targets nor which controller serves it.
func (b *builder) networkHop(svc *corev1.Service, ref WorkloadRef, ingressLike bool) (hopVerdict, string) {
	if !ingressLike {
		return hopUnknown, "exposure source (LoadBalancer, NodePort, ExternalIP or an unsettled route) is not modelled by NetworkPolicy matching"
	}
	if b.npIdx == nil {
		return hopUnknown, "NetworkPolicy evaluation unavailable"
	}
	if svc == nil {
		return hopUnknown, "Service definition unavailable"
	}
	dst, ok := b.endpointFor(ref)
	if !ok {
		return hopUnknown, "backend pod labels could not be resolved"
	}
	// Resolve controllers before the ingress-isolation check so that an
	// unrestricted backend still gets an egress verdict from the controller.
	controllers := b.controllerEndpoints()
	if !b.npIdx.IsIsolated(dst, networkpolicy.Ingress) && len(controllers) == 0 {
		if b.controllersPartial {
			// Controllers were configured but none resolved; we cannot verify
			// egress, so the hop is uncertain even though ingress is open.
			return hopUnknown, "ingress controllers configured but could not be resolved; egress cannot be verified"
		}
		if exp := b.npIdx.IngressExposure(dst); exp.Uncertainty.Code != "" {
			return hopUnknown, exp.Reason
		}
		return hopAllowed, "no NetworkPolicy isolates the backend for ingress; every source is admitted"
	}
	if len(controllers) == 0 {
		return hopUnknown, "backend is ingress-isolated by NetworkPolicy and the ingress controller is not identified (BuildOptions.IngressControllers)"
	}

	ports := b.servicePorts(svc, ref)
	var allowed, denied int
	for _, spec := range ports {
		if spec == nil {
			continue // target port could not be resolved: neither allowed nor denied
		}
		switch b.portVerdict(controllers, dst, spec) {
		case networkpolicy.Allowed:
			allowed++
		case networkpolicy.Denied:
			denied++
		}
	}
	switch {
	case len(ports) == 0:
		return hopUnknown, "Service declares no ports"
	case b.controllersPartial:
		// A configured controller is missing from the snapshot, and it may be
		// the one serving this exposure: neither an admission nor a denial of
		// the controllers that did resolve is proof.
		return hopUnknown, "an ingress controller could not be resolved, so the verdict of the resolved ones is not conclusive"
	case allowed == len(ports):
		return hopAllowed, "NetworkPolicy admits every configured ingress controller on every Service target port"
	case denied == len(ports):
		return hopDenied, "NetworkPolicy denies every configured ingress controller on every Service target port"
	default:
		return hopUnknown, "NetworkPolicy verdict is unknown or differs between Service target ports or ingress controllers"
	}
}

// portVerdict combines the verdicts of every configured controller for one
// destination port. The exposure path does not say which controller serves it,
// so one admitted controller proves nothing about another that serves a
// different Ingress or Gateway: the result is Allowed only if every controller
// is Allowed, Denied only if every controller is Denied, and Unknown otherwise.
func (b *builder) portVerdict(controllers []networkpolicy.Endpoint, dst networkpolicy.Endpoint, spec *networkpolicy.PortSpec) networkpolicy.Verdict {
	if len(controllers) == 0 {
		return networkpolicy.Unknown
	}
	var allowed, denied int
	for _, src := range controllers {
		v, _, _ := b.npIdx.Reaches(src, dst, spec)
		switch v {
		case networkpolicy.Allowed:
			allowed++
		case networkpolicy.Denied:
			denied++
		}
	}
	switch {
	case allowed == len(controllers):
		return networkpolicy.Allowed
	case denied == len(controllers):
		return networkpolicy.Denied
	default:
		return networkpolicy.Unknown
	}
}

// servicePorts resolves each Service port to the pod port traffic arrives on.
// An entry is nil when the target port is a name that cannot be resolved from
// the backend's container spec.
func (b *builder) servicePorts(svc *corev1.Service, ref WorkloadRef) []*networkpolicy.PortSpec {
	out := make([]*networkpolicy.PortSpec, 0, len(svc.Spec.Ports))
	for _, sp := range svc.Spec.Ports {
		proto := sp.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		var port int32
		switch tp := sp.TargetPort; {
		case tp.Type == intstr.String && tp.StrVal != "":
			port, _ = b.namedContainerPort(ref, tp.StrVal, proto)
		case tp.Type == intstr.Int && tp.IntVal > 0:
			port = tp.IntVal
		default:
			port = sp.Port // targetPort defaults to port
		}
		if port <= 0 {
			out = append(out, nil)
			continue
		}
		out = append(out, &networkpolicy.PortSpec{Protocol: proto, Port: port})
	}
	return out
}

// namedContainerPort resolves a named targetPort from the backend's pod spec.
func (b *builder) namedContainerPort(ref WorkloadRef, name string, proto corev1.Protocol) (int32, bool) {
	obj := b.workloadObjs[ref]
	if obj == nil {
		return 0, false
	}
	raw, found, err := unstructured.NestedFieldNoCopy(obj, workloadinterface.PodSpec(ref.Kind)...)
	spec, isMap := raw.(map[string]any)
	if err != nil || !found || !isMap {
		return 0, false
	}
	regularContainers, _ := containersOf(spec, "containers")
	allInitContainers, _ := containersOf(spec, "initContainers")
	// Kubernetes FindPort resolves named ports from regular containers and only
	// init containers with restartPolicy=Always (sidecar containers).
	// Ordinary setup init containers are excluded.
	// See k8s.io/endpointslice/utils.go (k8s v1.37+).
	containers := slices.Clone(regularContainers)
	for _, c := range allInitContainers {
		if rp, _ := c["restartPolicy"].(string); rp == "Always" {
			containers = append(containers, c)
		}
	}
	for _, c := range containers {
		ports, _ := c["ports"].([]any)
		for _, item := range ports {
			p, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if n, _ := p["name"].(string); n != name {
				continue
			}
			pp := corev1.ProtocolTCP
			if s, _ := p["protocol"].(string); s != "" {
				pp = corev1.Protocol(s)
			}
			if pp != proto {
				continue
			}
			if v, ok := containerPortFromAny(p["containerPort"]); ok {
				return v, true
			}
		}
	}
	return 0, false
}

// containerPortFromAny reads a decoded containerPort. Collected manifests were
// not necessarily validated by an API server, and narrowing an out-of-range
// value to int32 can wrap it into a different, valid-looking port (4294975376
// becomes 8080) and so turn an unresolvable port into a wrong Denied verdict.
// Anything outside 1-65535, or not a whole number, is reported as unresolved.
func containerPortFromAny(v any) (int32, bool) {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int32:
		n = int64(x)
	case int64:
		n = x
	case float64:
		if x != math.Trunc(x) || x < 1 || x > math.MaxUint16 {
			return 0, false
		}
		n = int64(x)
	default:
		return 0, false
	}
	if n < 1 || n > math.MaxUint16 {
		return 0, false
	}
	return int32(n), true
}

// endpointFor resolves a workload to its NetworkPolicy endpoint, resolving all
// collected workloads once.
func (b *builder) endpointFor(ref WorkloadRef) (networkpolicy.Endpoint, bool) {
	if b.endpoints == nil {
		refs := slices.Collect(maps.Keys(b.workloadObjs))
		b.endpoints = make(map[WorkloadRef]WorkloadEndpointResult, len(refs))
		for _, r := range ResolveEndpointsFromResources(b.resources, refs) {
			b.endpoints[r.Ref] = r
		}
	}
	r, ok := b.endpoints[ref]
	return r.Endpoint, ok && r.Resolved
}

// controllerEndpoints resolves BuildOptions.IngressControllers once. A
// controller that cannot be resolved is warned about and makes a denial
// unprovable (controllersPartial).
func (b *builder) controllerEndpoints() []networkpolicy.Endpoint {
	if b.controllersResolved {
		return b.controllers
	}
	b.controllersResolved = true
	if len(b.opts.IngressControllers) == 0 {
		return nil
	}
	for _, res := range ResolveEndpointsFromResources(b.resources, b.opts.IngressControllers) {
		if !res.Resolved {
			b.controllersPartial = true
			b.g.warn(fmt.Sprintf("ingress controller %s %s/%s could not be resolved: %s", res.Ref.Kind, res.Ref.Namespace, res.Ref.Name, res.Reason))
			continue
		}
		b.controllers = append(b.controllers, res.Endpoint)
	}
	return b.controllers
}

// --- Layers 3 and 4: Workload -> ServiceAccount -> ClusterAdmin ---

func (b *builder) addIdentityLayer(clusterAdmin Node) {
	bindings := ResolveServiceAccountBindings(b.resources, ServiceAccountAutomountIndex(b.inp.ServiceAccounts))
	analysed := make(map[NodeID]bool)
	for _, bd := range bindings {
		if bd.Skipped {
			b.g.skip(fmt.Sprintf("%s %s/%s: %s", bd.WorkloadRef.Kind, bd.WorkloadRef.Namespace, bd.WorkloadRef.Name, bd.SkipReason))
			continue
		}
		var certain bool
		switch {
		case bd.TokenMounted:
			certain = true
		case bd.TokenUnknown:
			certain = false // the token may be mounted: keep the edge, flag it
		default:
			continue // token provably not mounted: no runs-as edge (proposal §7)
		}

		wNode := b.workloadNode(bd.WorkloadRef)
		saNode := Node{
			ID:        nodeID(NodeServiceAccount, bd.Namespace, bd.ServiceAccountName),
			Kind:      NodeServiceAccount,
			Namespace: bd.Namespace,
			Name:      bd.ServiceAccountName,
		}
		// The workload node is materialised here, not only in the exposure
		// layer, so an internal workload that is not behind any exposed
		// Service is still a valid search source.
		b.g.addNode(wNode)
		b.g.addNode(saNode)

		evidence := "serviceAccountName=" + bd.ServiceAccountName
		if !certain {
			evidence += "; token mount could not be established statically"
		}
		b.g.addEdge(Edge{From: wNode.ID, To: saNode.ID, Kind: EdgeRunsAs, Evidence: evidence, Certain: certain})

		// Escalation is a property of the ServiceAccount, so it is analysed
		// and its edge added once however many workloads share it.
		if !analysed[saNode.ID] {
			analysed[saNode.ID] = true
			b.addEscalationEdge(saNode, clusterAdmin)
		}
	}
}

func (b *builder) addEscalationEdge(sa, clusterAdmin Node) {
	if b.rbacIdx == nil {
		return
	}
	res := b.rbacIdx.AnalyzeEscalation(rbacgraph.Subject{
		Kind:      rbacgraph.KindServiceAccount,
		Namespace: sa.Namespace,
		Name:      sa.Name,
	})
	switch {
	case res.ClusterAdmin:
		b.g.addEdge(Edge{From: sa.ID, To: clusterAdmin.ID, Kind: EdgeEscalates, Evidence: escalationEvidence(b.rbacIdx, res), Certain: true})
	case res.Truncated:
		// Truncated is only meaningful while ClusterAdmin is false: the search
		// ran out of budget, so cluster-admin is not ruled out.
		b.g.addEdge(Edge{
			From: sa.ID, To: clusterAdmin.ID, Kind: EdgeEscalates, Certain: false,
			Evidence: "RBAC escalation search truncated; cluster-admin not ruled out",
		})
	case res.Undecided:
		b.g.addEdge(Edge{
			From: sa.ID, To: clusterAdmin.ID, Kind: EdgeEscalates, Certain: false,
			Evidence: "RBAC escalation needs a binding name that could not be confirmed as available; cluster-admin not ruled out",
		})
	}
}

// escalationEvidence explains how cluster-admin was reached, citing what
// AnalyzeEscalation counted, without assuming the result carries any
// escalation steps.
func escalationEvidence(idx *rbacgraph.Index, res rbacgraph.EscalationResult) string {
	if res.ClusterAdminPath != nil && len(res.ClusterAdminPath.Edges) > 0 {
		if len(res.ClusterAdminPath.Edges) == 1 {
			e := res.ClusterAdminPath.Edges[0]
			if e.Unbounded && provesClusterAdmin(e) {
				return fmt.Sprintf("%s via %s: %s", res.Start, e.Primitive, e.Detail)
			}
		}
		return "RBAC escalation: " + escalationSteps(res.ClusterAdminPath.Edges)
	}
	// An unbounded cluster-wide finding Start holds itself.
	var reachedFinding *rbacgraph.UnboundedFinding
	for i, u := range res.Unbounded {
		if !provesClusterAdmin(u.Edge) {
			continue
		}
		if u.Subject == res.Start {
			return fmt.Sprintf("%s via %s: %s", u.Subject, u.Edge.Primitive, u.Edge.Detail)
		}
		if reachedFinding == nil {
			reachedFinding = &res.Unbounded[i]
		}
	}
	// The path to a reached identity that holds cluster-admin, not whichever
	// identity happened to be reached last.
	for _, path := range res.Reached {
		if target := pathTarget(path); target != nil && holdsClusterAdmin(idx, *target, res.Granted) {
			return "RBAC escalation: " + escalationSteps(path.Edges)
		}
	}
	// The path to a reached identity, then its unbounded finding.
	if reachedFinding != nil {
		for _, path := range res.Reached {
			if target := pathTarget(path); target != nil && *target == reachedFinding.Subject {
				return "RBAC escalation: " + escalationSteps(append(append([]rbacgraph.EscalationEdge{}, path.Edges...), reachedFinding.Edge))
			}
		}
		return fmt.Sprintf("%s via %s: %s", reachedFinding.Subject, reachedFinding.Edge.Primitive, reachedFinding.Edge.Detail)
	}
	if len(res.Granted) > 0 {
		return fmt.Sprintf("%s via %s: %s", res.Granted[0].Subject, res.Granted[0].Edge.Primitive, res.Granted[0].Edge.Detail)
	}
	return "bound to cluster-admin-equivalent rules (directly or via granted rules)"
}

// provesClusterAdmin reports whether AnalyzeEscalation counts an unbounded
// edge as cluster-admin: a cluster-wide, confirmed grant. Unbounded User or
// ServiceAccount impersonation leaves the targets unknown, not their
// permissions, so it does not count; unbounded Group impersonation reaches
// system:masters, so it does.
func provesClusterAdmin(e rbacgraph.EscalationEdge) bool {
	if e.Scope != "" || e.ScopeUnknown || e.PermissionsUnconfirmed {
		return false
	}
	return e.Primitive != rbacgraph.PrimitiveImpersonate ||
		(e.ImpersonatedKind != rbacgraph.KindUser && e.ImpersonatedKind != rbacgraph.KindServiceAccount)
}

// pathTarget returns the identity a path reaches, or nil for an empty path.
func pathTarget(path rbacgraph.EscalationPath) *rbacgraph.Subject {
	if n := len(path.Edges); n > 0 {
		return path.Edges[n-1].ToSubject
	}
	return nil
}

func escalationSteps(edges []rbacgraph.EscalationEdge) string {
	steps := make([]string, 0, len(edges))
	for _, e := range edges {
		steps = append(steps, string(e.Primitive)+": "+e.Detail)
	}
	return strings.Join(steps, " -> ")
}

// holdsClusterAdmin reports whether subject is a superuser group or holds a
// cluster-admin-equivalent rule, its own or one granted to it during the
// escalation search.
func holdsClusterAdmin(idx *rbacgraph.Index, subject rbacgraph.Subject, granted []rbacgraph.GrantedFinding) bool {
	if rbacgraph.IsSuperuserGroup(subject) || rbacgraph.IsClusterAdminEquivalent(idx.DirectRules(subject)) {
		return true
	}
	for _, g := range granted {
		if g.Subject == subject && rbacgraph.IsClusterAdminEquivalent(g.Edge.GrantedRules) {
			return true
		}
	}
	return false
}

// --- helpers ---

// workloadNode builds the node for a workload, with its CVEs attached.
func (b *builder) workloadNode(ref WorkloadRef) Node {
	n := Node{
		ID:           workloadNodeID(ref),
		Kind:         NodeWorkload,
		Namespace:    ref.Namespace,
		Name:         ref.Name,
		WorkloadKind: ref.Kind,
	}
	if b.opts.VulnsByWorkload != nil {
		key := vulnexposure.Workload{Namespace: ref.Namespace, Kind: ref.Kind, Name: ref.Name}
		n.Vulnerabilities = collectVulnerabilities(b.opts.VulnsByWorkload[key], b.opts.MinCVESeverity)
	}
	return n
}

// collectVulnerabilities keeps the CVEs at or above minSeverity, one entry per
// CVE ID (highest severity, fix available if any copy has one), sorted by
// severity descending, then ID, then fix availability.
//
// A CVE ID qualifies when any copy of it is at or above minSeverity, and only
// qualifying IDs are merged, so a workload dominated by lower-severity
// findings does not pay for them. A finding with no ID cannot be matched with
// any other copy, so each one stands alone: merging them would let the fix of
// one finding mask the missing fix of another.
func collectVulnerabilities(vulns []storagev1beta1.Vulnerability, minSeverity vulnexposure.Severity) []Vulnerability {
	qualifying := make(map[string]bool)
	for _, v := range vulns {
		if v.ID != "" && vulnexposure.ParseSeverity(v.Severity) >= minSeverity {
			qualifying[v.ID] = true
		}
	}

	merged := make(map[string]Vulnerability, len(qualifying))
	var out []Vulnerability
	for _, v := range vulns {
		sev := vulnexposure.ParseSeverity(v.Severity)
		fix := vulnexposure.FixAvailable(v)
		if v.ID == "" {
			if sev >= minSeverity {
				out = append(out, Vulnerability{Severity: sev.String(), FixAvailable: fix})
			}
			continue
		}
		if !qualifying[v.ID] {
			continue
		}
		if cur, seen := merged[v.ID]; seen {
			sev = max(sev, vulnexposure.ParseSeverity(cur.Severity))
			fix = fix || cur.FixAvailable
		}
		merged[v.ID] = Vulnerability{ID: v.ID, Severity: sev.String(), FixAvailable: fix}
	}
	out = slices.AppendSeq(out, maps.Values(merged))

	slices.SortFunc(out, func(a, c Vulnerability) int {
		if r := cmp.Compare(vulnexposure.ParseSeverity(c.Severity), vulnexposure.ParseSeverity(a.Severity)); r != 0 {
			return r
		}
		if r := cmp.Compare(a.ID, c.ID); r != 0 {
			return r
		}
		if a.FixAvailable != c.FixAvailable {
			if a.FixAvailable {
				return -1
			}
			return 1
		}
		return 0
	})
	return out
}

// indexWorkloadObjects maps each supported workload to its collected object.
// For duplicate identities the lowest resource ID wins; conflicting duplicates
// are already unresolved in ResolveEndpointsFromResources.
func indexWorkloadObjects(resources map[string]workloadinterface.IMetadata) map[WorkloadRef]map[string]any {
	out := make(map[WorkloadRef]map[string]any)
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		r := resources[id]
		if !isSupportedWorkloadResource(r) {
			continue
		}
		ref := WorkloadRef{Namespace: r.GetNamespace(), Kind: r.GetKind(), Name: r.GetName()}
		if _, dup := out[ref]; !dup {
			out[ref] = r.GetObject()
		}
	}
	return out
}
