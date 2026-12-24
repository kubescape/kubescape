package printer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// kustomizeBaseManifest is the base file of a Kustomize resource. The overlay
// that rendered it changed the image tag and nothing else.
const kustomizeBaseManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      automountServiceAccountToken: true
      containers:
      - name: app
        image: nginx:1.19
`

// kustomizeLocationSession returns a session holding the Deployment that
// Kustomize rendered from kustomizeBaseManifest, attributed to that file as the
// loader attributes it, and a resolver for the file, as the SARIF, GitLab and
// GitHub Actions printers make one.
func kustomizeLocationSession(t *testing.T) (*cautils.OPASessionObj, *locationresolver.PathLocationResolver, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "base", "deploy.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(kustomizeBaseManifest), 0o600))

	rendered := objectsenvelopes.NewObject(map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "demo", "namespace": "default"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"automountServiceAccountToken": true,
					"containers": []any{
						map[string]any{"name": "app", "image": "nginx:1.21"},
					},
				},
			},
		},
	})
	resourceID := rendered.GetID()

	session := cautils.NewOPASessionObjMock()
	session.ResourceSource = map[string]reporthandling.Source{resourceID: {
		Path:                   root,
		RelativePath:           "base/deploy.yaml",
		FileType:               reporthandling.SourceTypeKustomizeDirectory,
		KustomizeDirectoryName: filepath.Join(root, "overlay"),
	}}
	session.AllResources[resourceID] = rendered

	resolver, err := locationresolver.NewPathLocationResolver(path)
	require.NoError(t, err)
	return session, resolver, resourceID
}

func controlWithFixPath(id, path, value string) *resourcesresults.ResourceAssociatedControl {
	return &resourcesresults.ResourceAssociatedControl{
		ControlID: id,
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
			Paths: []armotypes.PosturePaths{{FixPath: armotypes.FixPath{Path: path, Value: value}}},
		}},
	}
}

// A resource Kustomize rendered has no document index, so its findings were
// all placed on line 1 of its base file in SARIF, GitLab and GitHub Actions,
// though the pretty printer resolves the same fields. They now get the line of
// the field, or of its nearest ancestor in the file, for fields that come
// straight from it.
func TestResolveFixLocationOfAKustomizeResource(t *testing.T) {
	session, resolver, resourceID := kustomizeLocationSession(t)

	// The controls are resolved one after another against one resolver, as a
	// report does: a missing field resolved for one control must not change the
	// answer for the next one.
	tests := []struct {
		name     string
		control  *resourcesresults.ResourceAssociatedControl
		wantLine int
	}{
		{name: "a field of the container that the file leaves out", control: controlWithFixPath("C-0013", "spec.template.spec.containers[0].securityContext.runAsNonRoot", "true"), wantLine: 11},
		{name: "another field under the same missing securityContext", control: controlWithFixPath("C-0016", "spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation", "false"), wantLine: 11},
		{name: "a field the file sets", control: controlWithFixPath("C-0034", "spec.template.spec.automountServiceAccountToken", "false"), wantLine: 9},
		{name: "the same field for a second control", control: controlWithFixPath("C-0190", "spec.template.spec.automountServiceAccountToken", "false"), wantLine: 9},
		{name: "a field the overlay changed falls back to the kind", control: controlWithFixPath("C-0236", "spec.template.spec.containers[0].image", ""), wantLine: 2},
		{name: "a control without a path points at the kind", control: &resourcesresults.ResourceAssociatedControl{ControlID: "C-0030"}, wantLine: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			location := resolveFixLocation(session, resolver, tt.control, resourceID)
			assert.Equal(t, tt.wantLine, location.Line)
		})
	}
}

// A resource that is neither a document of its own nor rendered by Kustomize
// or Helm still falls back to line 1.
func TestResolveFixLocationOfAResourceWithoutASourceDocument(t *testing.T) {
	session, resolver, resourceID := kustomizeLocationSession(t)
	session.ResourceSource[resourceID] = reporthandling.Source{RelativePath: "base/deploy.yaml"}

	location := resolveFixLocation(session, resolver, controlWithFixPath("C-0034", "spec.template.spec.automountServiceAccountToken", "false"), resourceID)
	assert.Equal(t, 1, location.Line)
}

// aliasedOriginManifest anchors its container as &base and reuses it as the
// init container: privileged is on line 14, and the init container is the
// alias on line 16.
const aliasedOriginManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - *base
`

// mergedOriginManifest merges the anchored container into the init container,
// which sets its own name on line 17.
const mergedOriginManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - <<: *base
        name: init
`

// originConfigMap is a document without aliases, 7 lines long.
const originConfigMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: default
data:
  key: value
`

// renderedFrom decodes the Deployment document as Kustomize and Helm render it:
// with its aliases and merges resolved.
func renderedFrom(t *testing.T, document string) map[string]any {
	t.Helper()
	var rendered map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(document), &rendered))
	return rendered
}

// originLocationSession is kustomizeLocationSession for any origin file,
// file type and rendered Deployment.
func originLocationSession(t *testing.T, fileType, fileContent string, rendered map[string]any) (*cautils.OPASessionObj, *locationresolver.PathLocationResolver, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "base", "deploy.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(fileContent), 0o600))

	object := objectsenvelopes.NewObject(rendered)
	resourceID := object.GetID()

	session := cautils.NewOPASessionObjMock()
	session.ResourceSource = map[string]reporthandling.Source{resourceID: {
		Path:                   root,
		RelativePath:           "base/deploy.yaml",
		FileType:               fileType,
		KustomizeDirectoryName: filepath.Join(root, "overlay"),
	}}
	session.AllResources[resourceID] = object

	resolver, err := locationresolver.NewPathLocationResolver(path)
	require.NoError(t, err)
	return session, resolver, resourceID
}

// An origin file that reuses a container with a YAML alias made resolving a
// finding's line panic, which aborted the SARIF, GitLab and GitHub Actions
// reports. A field the init container takes from the anchor gets the line of
// the init container itself, not the other container's line.
func TestResolveFixLocationWithAliasesInTheOriginFile(t *testing.T) {
	const (
		containerPath = "spec.template.spec.containers[0].securityContext.privileged"
		initPath      = "spec.template.spec.initContainers[0].securityContext.privileged"
	)
	tests := []struct {
		name      string
		file      string
		document  string
		path      string
		wantLine  int
		emptyPath bool
	}{
		{name: "the anchored container", file: aliasedOriginManifest, document: aliasedOriginManifest, path: containerPath, wantLine: 14},
		{name: "the container reused with an alias", file: aliasedOriginManifest, document: aliasedOriginManifest, path: initPath, wantLine: 16},
		{name: "a control without a path", file: aliasedOriginManifest, document: aliasedOriginManifest, emptyPath: true, wantLine: 2},
		{name: "the container merged with <<", file: mergedOriginManifest, document: mergedOriginManifest, path: initPath, wantLine: 16},
		{name: "a field the merging container sets", file: mergedOriginManifest, document: mergedOriginManifest, path: "spec.template.spec.initContainers[0].name", wantLine: 17},
		{name: "aliases in the second document only", file: originConfigMap + "---\n" + aliasedOriginManifest, document: aliasedOriginManifest, path: initPath, wantLine: 24},
		{name: "the anchored container in the second document", file: originConfigMap + "---\n" + aliasedOriginManifest, document: aliasedOriginManifest, path: containerPath, wantLine: 22},
		{name: "aliases in the first document of two", file: mergedOriginManifest + "---\n" + originConfigMap, document: mergedOriginManifest, path: initPath, wantLine: 16},
	}
	for _, fileType := range []string{reporthandling.SourceTypeKustomizeDirectory, reporthandling.SourceTypeHelmChart} {
		for _, tt := range tests {
			t.Run(fileType+"/"+tt.name, func(t *testing.T) {
				session, resolver, resourceID := originLocationSession(t, fileType, tt.file, renderedFrom(t, tt.document))
				control := &resourcesresults.ResourceAssociatedControl{ControlID: "C-0057"}
				if !tt.emptyPath {
					control = controlWithFixPath("C-0057", tt.path, "false")
				}

				var location locationresolver.Location
				require.NotPanics(t, func() { location = resolveFixLocation(session, resolver, control, resourceID) })
				assert.Equal(t, tt.wantLine, location.Line)
			})
		}
	}
}

// The pretty printer resolves evidence lines in the origin file the same way,
// and already panicked on an alias there.
func TestResourceTableWithAliasesInTheOriginFile(t *testing.T) {
	paths := []armotypes.PosturePaths{
		{DeletePath: "spec.template.spec.containers[0].securityContext.privileged"},
		{DeletePath: "spec.template.spec.initContainers[0].securityContext.privileged"},
	}
	tests := []struct {
		name     string
		manifest string
		want     []string
	}{
		{name: "alias", manifest: aliasedOriginManifest, want: []string{
			"spec.template.spec.containers[0].securityContext.privileged (current: true) (app) (line 14)",
			"spec.template.spec.initContainers[0].securityContext.privileged (current: true) (app) (line 16)",
		}},
		{name: "merge", manifest: mergedOriginManifest, want: []string{
			"spec.template.spec.containers[0].securityContext.privileged (current: true) (app) (line 14)",
			"spec.template.spec.initContainers[0].securityContext.privileged (current: true) (init) (line 16)",
		}},
	}
	for _, fileType := range []string{reporthandling.SourceTypeKustomizeDirectory, reporthandling.SourceTypeHelmChart} {
		for _, tt := range tests {
			t.Run(fileType+"/"+tt.name, func(t *testing.T) {
				session := kustomizeTestSession(t, tt.manifest, renderedFrom(t, tt.manifest), paths)
				resourceID := "apps/v1/default/Deployment/demo"
				source := session.ResourceSource[resourceID]
				source.FileType = fileType
				session.ResourceSource[resourceID] = source

				var out string
				require.NotPanics(t, func() { out = renderResourceTable(t, session, true) })
				for _, want := range tt.want {
					assert.Contains(t, out, want)
				}
				assert.NotContains(t, out, "initContainers[0].securityContext.privileged (current: true) (app) (line 14)")
			})
		}
	}
}

// mergeBeforeKeysOriginManifest writes the init container's name (line 16) and
// securityContext (line 17) before its "<<" merge.
const mergeBeforeKeysOriginManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo
  namespace: default
spec:
  template:
    spec:
      containers:
      - &base
        name: app
        image: nginx:1
        securityContext:
          privileged: true
      initContainers:
      - name: init
        securityContext:
          runAsUser: 1000
        <<: *base
`

// yq applied the merge over the init container's own name, so its finding got
// the anchored container's name line (11). A field missing under a key written
// before the merge has no certain line, so it falls back to the kind.
func TestResolveFixLocationOfKeysWrittenBeforeAMerge(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		wantLine int
	}{
		{name: "the init container's own name", path: "spec.template.spec.initContainers[0].name", wantLine: 16},
		{name: "its own runAsUser", path: "spec.template.spec.initContainers[0].securityContext.runAsUser", wantLine: 18},
		{name: "a field missing from its own securityContext", path: "spec.template.spec.initContainers[0].securityContext.runAsNonRoot", wantLine: 2},
		{name: "the anchored container", path: "spec.template.spec.containers[0].securityContext.privileged", wantLine: 14},
	}
	for _, fileType := range []string{reporthandling.SourceTypeKustomizeDirectory, reporthandling.SourceTypeHelmChart} {
		for _, tt := range tests {
			t.Run(fileType+"/"+tt.name, func(t *testing.T) {
				session, resolver, resourceID := originLocationSession(t, fileType, mergeBeforeKeysOriginManifest, renderedFrom(t, mergeBeforeKeysOriginManifest))
				var location locationresolver.Location
				require.NotPanics(t, func() {
					location = resolveFixLocation(session, resolver, controlWithFixPath("C-0013", tt.path, "true"), resourceID)
				})
				assert.Equal(t, tt.wantLine, location.Line)
			})
		}
	}
}
