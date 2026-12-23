package printer

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loadedFileScanSession loads the given files the way a file scan does, so every
// resource has the ID a scan gives it ("path=<hash>/api=..."), and fails a High
// control on each of them.
func loadedFileScanSession(t *testing.T, files map[string]string) *cautils.OPASessionObj {
	t.Helper()
	t.Setenv("GITHUB_STEP_SUMMARY", "")

	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
	}
	workloads, _, err := cautils.LoadResourcesFromFiles(context.Background(), dir, dir, nil)
	require.NoError(t, err)

	const controlID = "C-0057"
	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
		},
	}
	session.ResourceSource = map[string]reporthandling.Source{}
	ctrlSummary := reportsummary.ControlSummary{
		ControlID:   controlID,
		Name:        "Privileged container",
		ScoreFactor: 8.0,
		StatusInfo:  apis.StatusInfo{InnerStatus: apis.StatusFailed},
	}
	for path, loaded := range workloads {
		relPath, err := filepath.Rel(dir, path)
		require.NoError(t, err)
		for _, w := range loaded {
			id := w.GetID()
			session.AllResources[id] = w
			session.ResourceSource[id] = reporthandling.Source{Path: dir, RelativePath: relPath, FileType: reporthandling.SourceTypeYaml}
			session.ResourcesResult[id] = resourcesresults.Result{
				ResourceID: id,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
					ControlID: controlID,
					Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				}},
			}
			ctrlSummary.Append(&apis.StatusInfo{InnerStatus: apis.StatusFailed}, id)
		}
	}
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{controlID: ctrlSummary},
		},
	}
	return session
}

var annotatedResource = regexp.MustCompile(`::High severity finding on (.*?)\. Remediation: `)

// annotatedResources returns the resource each annotation names, sorted.
func annotatedResources(t *testing.T, output string) []string {
	t.Helper()
	var names []string
	for _, match := range annotatedResource.FindAllStringSubmatch(output, -1) {
		names = append(names, match[1])
	}
	sort.Strings(names)
	return names
}

const (
	privilegedPod = `apiVersion: v1
kind: Pod
metadata:
  name: tool
  namespace: dev
spec:
  containers:
    - name: c
      image: busybox
      securityContext:
        privileged: true
`
	privilegedDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
        - name: web
          image: nginx
          securityContext:
            privileged: true
`
)

// An annotation names its resource by apiVersion, kind, namespace and name, not
// by the scan's resource ID, which starts with a hash of the workload's path.
func TestGitHubActionsPrinter_NamesTheResourceNotItsID(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name:  "one manifest",
			files: map[string]string{"pod.yaml": privilegedPod},
			want:  []string{"v1/Pod/dev/tool"},
		},
		{
			name:  "multi-document file",
			files: map[string]string{"all.yaml": privilegedPod + "---\n" + privilegedDeployment},
			want:  []string{"apps/v1/Deployment/prod/web", "v1/Pod/dev/tool"},
		},
		{
			name:  "multi-document file in the other order",
			files: map[string]string{"all.yaml": privilegedDeployment + "---\n" + privilegedPod},
			want:  []string{"apps/v1/Deployment/prod/web", "v1/Pod/dev/tool"},
		},
		{
			name: "items of a List",
			files: map[string]string{"list.yaml": `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {name: a, namespace: dev}
    spec:
      containers:
        - {name: c, image: busybox, securityContext: {privileged: true}}
  - apiVersion: v1
    kind: Pod
    metadata: {name: b, namespace: prod}
    spec:
      containers:
        - {name: c, image: busybox, securityContext: {privileged: true}}
`},
			want: []string{"v1/Pod/dev/a", "v1/Pod/prod/b"},
		},
		{
			name: "no namespace",
			files: map[string]string{"pod.yaml": `apiVersion: v1
kind: Pod
metadata:
  name: tool
spec:
  containers:
    - {name: c, image: busybox}
`},
			want: []string{"v1/Pod/tool"},
		},
		{
			name: "cluster-scoped resource",
			files: map[string]string{"role.yaml": `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: admin
rules:
  - {apiGroups: ["*"], resources: ["*"], verbs: ["*"]}
`},
			want: []string{"rbac.authorization.k8s.io/v1/ClusterRole/admin"},
		},
		{
			name: "generateName and no name",
			files: map[string]string{"jobs.yaml": `apiVersion: batch/v1
kind: Job
metadata:
  generateName: migrate-
  namespace: dev
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - {name: c, image: busybox}
---
apiVersion: batch/v1
kind: Job
metadata:
  generateName: seed-
  namespace: dev
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - {name: c, image: busybox}
`},
			want: []string{"batch/v1/Job/dev (generateName migrate-)", "batch/v1/Job/dev (generateName seed-)"},
		},
		{
			name: "null metadata",
			files: map[string]string{"pod.yaml": `apiVersion: v1
kind: Pod
metadata: null
spec:
  containers:
    - {name: c, image: busybox}
`},
			want: []string{"v1/Pod"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origWD, err := os.Getwd()
			require.NoError(t, err)
			defer func() { _ = os.Chdir(origWD) }()
			require.NoError(t, os.Chdir(t.TempDir()))

			output := ghOutputFor(t, loadedFileScanSession(t, tt.files))

			assert.Equal(t, tt.want, annotatedResources(t, output))
			assert.NotContains(t, output, "path=")
		})
	}
}

// An RBAC subject is named with the binding that names it: a subject bound
// twice is one resource per binding, and the two must be told apart.
func TestGitHubActionsPrinter_NamesAnRBACSubjectWithItsBinding(t *testing.T) {
	session := rbacSubjectSession(t, rbacSubjectManifest+`---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: again, namespace: demo}
subjects:
- {kind: ServiceAccount, name: ci, namespace: demo}
roleRef: {kind: Role, name: wild, apiGroup: rbac.authorization.k8s.io}
`,
		rbacRole("wild", "rbac.yaml:0"),
		rbacBinding("wild", "wild", "rbac.yaml:1"),
		rbacBinding("again", "wild", "rbac.yaml:2"))
	output := ghOutputFor(t, session)

	assert.Equal(t, []string{
		"ServiceAccount/demo/ci bound by RoleBinding/demo/again",
		"ServiceAccount/demo/ci bound by RoleBinding/demo/wild",
	}, annotatedResources(t, output))
}

// A resource the session does not hold is still named by its ID.
func TestAnnotationResourceName_UnknownResourceKeepsTheID(t *testing.T) {
	assert.Equal(t, "path=1/api=/v1/dev/Pod/tool", annotationResourceName(nil, "path=1/api=/v1/dev/Pod/tool"))
	assert.Equal(t, "v1/Pod/dev/tool", annotationResourceName(localworkload.NewLocalWorkload(map[string]interface{}{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]interface{}{"name": "tool", "namespace": "dev"},
	}), "ignored"))
}
