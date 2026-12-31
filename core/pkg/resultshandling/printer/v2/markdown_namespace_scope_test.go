package printer

import (
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
)

// mdResourceRow prints a report in which the one resource of the given
// manifest fails a control, and returns the Markdown output.
func mdResourceRow(t *testing.T, object map[string]any) string {
	t.Helper()
	const id = "resource"
	session := cautils.NewOPASessionObjMock()
	session.AllResources[id] = localworkload.NewLocalWorkload(object)
	ctrl := &reportsummary.ControlSummary{
		ControlID:   "C-0057",
		Name:        "Privileged container",
		ScoreFactor: 8.0,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	ctrl.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, id)
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{"C-0057": *ctrl},
		},
	}
	return mdRunActionPrint(t, session)
}

// A resource whose manifest sets no namespace was labeled cluster-scoped,
// whatever its kind. A file scan's Deployments and Pods rarely set one, so they
// read as cluster-scoped next to a real Namespace or ClusterRole. As in the CSV
// and HTML reports, the cell is now left empty unless the kind is known to be
// cluster-scoped.
func TestMarkdownNamespaceCellOfAResourceWithoutANamespace(t *testing.T) {
	tests := []struct {
		name     string
		object   map[string]any
		expected string
	}{
		{
			name:     "a Deployment without a namespace",
			object:   map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web"}},
			expected: "| web | Deployment |  |",
		},
		{
			name:     "a Pod with an empty namespace",
			object:   map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "web", "namespace": ""}},
			expected: "| web | Pod |  |",
		},
		{
			name:     "a Pod with a null namespace",
			object:   map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "web", "namespace": nil}},
			expected: "| web | Pod |  |",
		},
		{
			name:     "a Role, which is namespaced",
			object:   map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": map[string]any{"name": "reader"}},
			expected: "| reader | Role |  |",
		},
		{
			name:     "a kind whose scope isn't known",
			object:   map[string]any{"apiVersion": "example.com/v1", "kind": "Widget", "metadata": map[string]any{"name": "w"}},
			expected: "| w | Widget |  |",
		},
		{
			name:     "a Namespace",
			object:   map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "team-a"}},
			expected: "| team-a | Namespace | \\<cluster-scoped\\> |",
		},
		{
			name:     "a ClusterRole",
			object:   map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": "admin"}},
			expected: "| admin | ClusterRole | \\<cluster-scoped\\> |",
		},
		{
			name:     "a cluster-scoped kind newer than the kyaml schema",
			object:   map[string]any{"apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass", "metadata": map[string]any{"name": "gpu"}},
			expected: "| gpu | DeviceClass | \\<cluster-scoped\\> |",
		},
		{
			name:     "a resource with a namespace",
			object:   map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "namespace": "prod"}},
			expected: "| web | Deployment | prod |",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := mdResourceRow(t, tt.object)
			assert.Contains(t, out, tt.expected)
		})
	}
}
