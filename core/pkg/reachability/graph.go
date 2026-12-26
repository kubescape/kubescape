package reachability

import "sort"

// NodeKind identifies the role of a node in the network reachability graph.
type NodeKind string

const (
	NodeExternal    NodeKind = "External"
	NodeGateway     NodeKind = "Gateway"
	NodeIngress     NodeKind = "Ingress"
	NodeService     NodeKind = "Service"
	NodeWorkload    NodeKind = "Workload"
	NodeHostNetwork NodeKind = "HostNetwork"
)

// ReachabilityState represents the evaluated connectivity state of an edge.
type ReachabilityState string

const (
	StateAllow   ReachabilityState = "Allow"
	StateDeny    ReachabilityState = "Deny"
	StateUnknown ReachabilityState = "Unknown"
)

// Node represents an endpoint or routing hop in the reachability graph.
type Node struct {
	ID          string
	Kind        NodeKind
	Namespace   string
	Name        string
	Labels      map[string]string
	HostNetwork bool
	NodeName    string
	CIDR        string
}

// L7Predicate captures HTTP or other L7 matchers on a directed edge.
type L7Predicate struct {
	Method string
	Path   string
	Host   string
}

// Evidence records a policy or routing decision that contributed to an edge state.
type Evidence struct {
	PolicyKind string
	Namespace  string
	Name       string
	Reason     string
}

// Edge represents a directed network reachability edge between two nodes.
type Edge struct {
	SourceID     string
	TargetID     string
	Protocol     string
	Port         int32
	L7Predicates []L7Predicate
	State        ReachabilityState
	Certain      bool
	Evidence     []Evidence
}

// IsPotentiallyReachable returns true for Allow and Unknown states, ensuring
// Unknown paths are never silently treated as Deny.
func (e Edge) IsPotentiallyReachable() bool {
	return e.State == StateAllow || e.State == StateUnknown
}

// Graph holds nodes and directed reachability edges.
type Graph struct {
	Nodes map[string]Node
	Edges []Edge
}

// NewGraph creates an empty reachability Graph.
func NewGraph() *Graph {
	return &Graph{
		Nodes: make(map[string]Node),
	}
}

// AddNode adds or updates a node in the graph.
func (g *Graph) AddNode(n Node) {
	if g.Nodes == nil {
		g.Nodes = make(map[string]Node)
	}
	g.Nodes[n.ID] = n
}

// AddEdge appends a directed edge to the graph.
func (g *Graph) AddEdge(e Edge) {
	g.Edges = append(g.Edges, e)
}

// SortedEdges returns a deterministic copy of the graph's edges.
func (g *Graph) SortedEdges() []Edge {
	out := make([]Edge, len(g.Edges))
	copy(out, g.Edges)
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceID != out[j].SourceID {
			return out[i].SourceID < out[j].SourceID
		}
		if out[i].TargetID != out[j].TargetID {
			return out[i].TargetID < out[j].TargetID
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Port < out[j].Port
	})
	return out
}
