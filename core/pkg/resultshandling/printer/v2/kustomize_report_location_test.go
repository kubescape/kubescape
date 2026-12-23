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
