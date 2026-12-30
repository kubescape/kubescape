package printer

import (
	"os"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// twoPrivilegedContainersPod fails C-0057 on an init container and on the
// second of two containers.
const twoPrivilegedContainersPod = `apiVersion: v1
kind: Pod
metadata:
  name: a
  namespace: dev
spec:
  initContainers:
    - name: init
      image: busybox
      securityContext:
        privileged: true
  containers:
    - name: c
      image: busybox
    - name: d
      image: busybox
      securityContext:
        privileged: true
`

// twoReadWriteContainersPod has readOnlyRootFilesystem set to false in both
// containers, on lines 10 and 14.
const twoReadWriteContainersPod = `apiVersion: v1
kind: Pod
metadata:
  name: a
spec:
  containers:
  - name: c
    image: nginx:1.27
    securityContext:
      readOnlyRootFilesystem: false
  - name: d
    image: nginx:1.27
    securityContext:
      readOnlyRootFilesystem: false
`

const (
	initPrivileged   = "spec.initContainers[0].securityContext.privileged"
	secondPrivileged = "spec.containers[1].securityContext.privileged"
	firstReadOnly    = "spec.containers[0].securityContext.readOnlyRootFilesystem"
	secondReadOnly   = "spec.containers[1].securityContext.readOnlyRootFilesystem"
	secondEscalation = "spec.containers[1].securityContext.allowPrivilegeEscalation"
)

func deletePathEntries(paths ...string) []armotypes.PosturePaths {
	var out []armotypes.PosturePaths
	for _, p := range paths {
		out = append(out, armotypes.PosturePaths{DeletePath: p})
	}
	return out
}

func fixPathEntries(paths ...string) []armotypes.PosturePaths {
	var out []armotypes.PosturePaths
	for _, p := range paths {
		out = append(out, armotypes.PosturePaths{FixPath: armotypes.FixPath{Path: p, Value: "true"}})
	}
	return out
}

// sarifRelatedLines renders SARIF for a file scan of files, where only the
// resource named name fails, with paths, and returns the primary line and the
// line of each related location, keyed by its message.
func sarifRelatedLines(t *testing.T, files map[string]string, name string, paths []armotypes.PosturePaths) (int, map[string]int) {
	t.Helper()
	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	session := loadedFileScanSession(t, files)
	found := false
	for id, res := range session.ResourcesResult {
		if session.AllResources[id].GetName() != name {
			delete(session.ResourcesResult, id)
			continue
		}
		found = true
		res.AssociatedControls[0].ResourceAssociatedRules = []resourcesresults.ResourceAssociatedRule{{
			Name:   "rule",
			Status: apis.StatusFailed,
			Paths:  paths,
		}}
		session.ResourcesResult[id] = res
	}
	require.True(t, found, "no resource named %q", name)

	raw := renderSARIF(t, NewSARIFPrinter(false), session)
	// The schema is read relative to the package folder.
	require.NoError(t, os.Chdir(origWD))
	requireValidSARIF(t, raw)
	results := parseSARIFResults(t, raw)
	require.Len(t, results, 1)
	related := map[string]int{}
	for _, rel := range results[0].RelatedLocations {
		related[*rel.Message.Text] = *rel.PhysicalLocation.Region.StartLine
	}
	return *results[0].Locations[0].PhysicalLocation.Region.StartLine, related
}

// Every delete and fix path of a finding gets a location, not only the one the
// result's primary location points at.
func TestSARIFPrinter_EveryFailedPathGetsALocation(t *testing.T) {
	multiDoc := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n---\n" + twoPrivilegedContainersPod
	list := `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {name: other, namespace: dev}
    spec:
      containers:
        - {name: c, image: busybox, securityContext: {privileged: true}}
  - apiVersion: v1
    kind: Pod
    metadata: {name: a, namespace: dev}
    spec:
      initContainers:
        - {name: init, image: busybox, securityContext: {privileged: true}}
      containers:
        - {name: c, image: busybox}
        - {name: d, image: busybox, securityContext: {privileged: true}}
`
	tests := []struct {
		name        string
		files       map[string]string
		paths       []armotypes.PosturePaths
		wantPrimary int
		wantRelated map[string]int
	}{
		{
			name:        "second delete path",
			files:       map[string]string{"pod.yaml": twoPrivilegedContainersPod},
			paths:       deletePathEntries(secondPrivileged, initPrivileged),
			wantPrimary: 18,
			wantRelated: map[string]int{initPrivileged: 11},
		},
		{
			name:        "second delete path, other order",
			files:       map[string]string{"pod.yaml": twoPrivilegedContainersPod},
			paths:       deletePathEntries(initPrivileged, secondPrivileged),
			wantPrimary: 11,
			wantRelated: map[string]int{secondPrivileged: 18},
		},
		{
			name:        "second fix path",
			files:       map[string]string{"pod.yaml": twoReadWriteContainersPod},
			paths:       fixPathEntries(firstReadOnly, secondReadOnly),
			wantPrimary: 10,
			wantRelated: map[string]int{secondReadOnly: 14},
		},
		{
			// The field is absent, so the path gets the securityContext of its
			// own container, which starts on line 14, as the primary location
			// would.
			name:        "fix path to an absent field",
			files:       map[string]string{"pod.yaml": twoReadWriteContainersPod},
			paths:       fixPathEntries(firstReadOnly, secondEscalation),
			wantPrimary: 10,
			wantRelated: map[string]int{secondEscalation: 14},
		},
		{
			name: "fix path under a null securityContext",
			files: map[string]string{"pod.yaml": `apiVersion: v1
kind: Pod
metadata:
  name: a
spec:
  containers:
  - name: c
    image: nginx:1.27
    securityContext:
      readOnlyRootFilesystem: false
  - name: d
    image: nginx:1.27
    securityContext: null
`},
			paths:       fixPathEntries(firstReadOnly, secondReadOnly),
			wantPrimary: 10,
			wantRelated: map[string]int{secondReadOnly: 13},
		},
		{
			name:        "delete and fix paths together",
			files:       map[string]string{"pod.yaml": twoPrivilegedContainersPod},
			paths:       append(fixPathEntries("spec.containers[1].securityContext.privileged"), deletePathEntries(initPrivileged)...),
			wantPrimary: 18,
			wantRelated: map[string]int{initPrivileged: 11},
		},
		{
			name:        "resource in the second document",
			files:       map[string]string{"all.yaml": multiDoc},
			paths:       deletePathEntries(secondPrivileged, initPrivileged),
			wantPrimary: 23,
			wantRelated: map[string]int{initPrivileged: 16},
		},
		{
			name:        "resource in the first document",
			files:       map[string]string{"all.yaml": twoPrivilegedContainersPod + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n"},
			paths:       deletePathEntries(secondPrivileged, initPrivileged),
			wantPrimary: 18,
			wantRelated: map[string]int{initPrivileged: 11},
		},
		{
			name:        "second item of a List",
			files:       map[string]string{"list.yaml": list},
			paths:       deletePathEntries(secondPrivileged, initPrivileged),
			wantPrimary: 18,
			wantRelated: map[string]int{initPrivileged: 15},
		},
		{
			name:        "one path repeats nothing",
			files:       map[string]string{"pod.yaml": twoPrivilegedContainersPod},
			paths:       deletePathEntries(secondPrivileged),
			wantPrimary: 18,
			wantRelated: map[string]int{},
		},
		{
			// Both absent fields walk up to the same securityContext, which
			// starts on line 10, so a related location would only repeat the
			// primary one.
			name:        "path resolving to the primary location",
			files:       map[string]string{"pod.yaml": twoReadWriteContainersPod},
			paths:       fixPathEntries("spec.containers[0].securityContext.runAsNonRoot", "spec.containers[0].securityContext.allowPrivilegeEscalation"),
			wantPrimary: 10,
			wantRelated: map[string]int{},
		},
		{
			name:        "path that cannot be read",
			files:       map[string]string{"pod.yaml": twoPrivilegedContainersPod},
			paths:       deletePathEntries(secondPrivileged, "spec.containers[1"),
			wantPrimary: 18,
			wantRelated: map[string]int{},
		},
		{
			// A review path keeps its related location even where the primary
			// location is, as before.
			name:        "review path at the primary location",
			files:       map[string]string{"pod.yaml": twoPrivilegedContainersPod},
			paths:       []armotypes.PosturePaths{{DeletePath: secondPrivileged}, {ReviewPath: secondPrivileged}, {DeletePath: initPrivileged}},
			wantPrimary: 18,
			wantRelated: map[string]int{secondPrivileged: 18, initPrivileged: 11},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			primary, related := sarifRelatedLines(t, tt.files, "a", tt.paths)
			assert.Equal(t, tt.wantPrimary, primary)
			assert.Equal(t, tt.wantRelated, related)
		})
	}
}

// originTwoPrivilegedManifest is the file a Kustomize- or Helm-rendered
// Deployment comes from, with a privileged init container and container.
const originTwoPrivilegedManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      initContainers:
      - name: init
        image: busybox
        securityContext:
          privileged: true
      containers:
      - name: app
        image: nginx:1.19
        securityContext:
          privileged: true
`

// A Kustomize- or Helm-rendered resource has no document index, so its paths
// are resolved in the file it came from, as its primary location is, and only
// for fields that come straight from that file.
func TestResolveRelatedLocationsOfARenderedResource(t *testing.T) {
	const (
		appPrivileged     = "spec.template.spec.containers[0].securityContext.privileged"
		initPrivileged    = "spec.template.spec.initContainers[0].securityContext.privileged"
		sidecarPrivileged = "spec.template.spec.containers[1].securityContext.privileged"
	)
	sidecar := map[string]any{"name": "sidecar", "image": "busybox", "securityContext": map[string]any{"privileged": true}}
	tests := []struct {
		name        string
		render      func(map[string]any)
		paths       []armotypes.PosturePaths
		wantPrimary int
		wantRelated map[string]locationresolver.Location
	}{
		{
			name:        "second delete path",
			paths:       deletePathEntries(appPrivileged, initPrivileged),
			wantPrimary: 18,
			wantRelated: map[string]locationresolver.Location{initPrivileged: {Line: 13, Column: 23}},
		},
		{
			name:        "second delete path, other order",
			paths:       deletePathEntries(initPrivileged, appPrivileged),
			wantPrimary: 13,
			wantRelated: map[string]locationresolver.Location{appPrivileged: {Line: 18, Column: 23}},
		},
		{
			name:        "review path",
			paths:       []armotypes.PosturePaths{{DeletePath: appPrivileged}, {ReviewPath: initPrivileged}},
			wantPrimary: 18,
			wantRelated: map[string]locationresolver.Location{initPrivileged: {Line: 13, Column: 23}},
		},
		{
			// The file has no such container, so its line would be another's.
			name: "container the overlay added",
			render: func(rendered map[string]any) {
				spec := rendered["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
				spec["containers"] = append(spec["containers"].([]any), sidecar)
			},
			paths:       deletePathEntries(appPrivileged, sidecarPrivileged),
			wantPrimary: 18,
			wantRelated: nil,
		},
		{
			// The overlay changed the value, so the line in the file holds another one.
			name: "field the overlay changed",
			render: func(rendered map[string]any) {
				spec := rendered["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
				init := spec["initContainers"].([]any)[0].(map[string]any)
				init["securityContext"] = map[string]any{"privileged": "overridden"}
			},
			paths:       deletePathEntries(appPrivileged, initPrivileged),
			wantPrimary: 18,
			wantRelated: nil,
		},
	}
	for _, fileType := range []string{reporthandling.SourceTypeKustomizeDirectory, reporthandling.SourceTypeHelmChart} {
		for _, tt := range tests {
			t.Run(fileType+"/"+tt.name, func(t *testing.T) {
				rendered := renderedFrom(t, originTwoPrivilegedManifest)
				if tt.render != nil {
					tt.render(rendered)
				}
				session, resolver, resourceID := originLocationSession(t, fileType, originTwoPrivilegedManifest, rendered)
				control := &resourcesresults.ResourceAssociatedControl{
					ControlID: "C-0057",
					ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
						Name:   "rule",
						Status: apis.StatusFailed,
						Paths:  tt.paths,
					}},
				}
				primary := resolveFixLocation(session, resolver, control, resourceID)
				assert.Equal(t, tt.wantPrimary, primary.Line)
				assert.Equal(t, tt.wantRelated, resolveRelatedLocations(session, resolver, control, resourceID, primary))
			})
		}
	}
}
