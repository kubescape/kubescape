package resourcehandler

import (
	"context"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/require"
)

const samplePodYAML = `apiVersion: v1
kind: Pod
metadata:
  name: test-pod
  namespace: default
spec:
  containers:
  - name: nginx
    image: nginx:latest
`

const sampleMultiDocYAML = `apiVersion: v1
kind: Service
metadata:
  name: test-service
  namespace: default
spec:
  ports:
  - port: 80
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: test-deploy
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: test
  template:
    metadata:
      labels:
        app: test
    spec:
      containers:
      - name: web
        image: nginx
`

func TestManifestResourceHandler_ValidYAML(t *testing.T) {
	h := NewManifestResourceHandler([]byte(samplePodYAML))
	session := cautils.NewOPASessionObjMock()
	scanInfo := &cautils.ScanInfo{}

	k8sRes, allRes, extRes, excludedRules, err := h.GetResources(context.Background(), session, scanInfo)
	require.NoError(t, err)
	require.Empty(t, extRes)
	require.NotNil(t, excludedRules)
	require.Len(t, allRes, 1)
	require.NotEmpty(t, session.ResourceSource)

	// Stream resources batch
	batchChan, errChan, _, err := h.StreamResourcesBatches(context.Background(), session, scanInfo)
	require.NoError(t, err)
	batch := <-batchChan
	require.NotNil(t, batch)
	require.Len(t, batch.AllResources, 1)
	require.NoError(t, <-errChan)

	require.Equal(t, "", h.GetCloudProvider())
	require.Nil(t, h.GetClusterAPIServerInfo(context.Background()))
	sz, err := h.EstimateClusterSize(context.Background(), scanInfo)
	require.NoError(t, err)
	require.Equal(t, 0, sz)
	pref, err := h.Preflight(context.Background(), session, scanInfo)
	require.NoError(t, err)
	require.NotNil(t, pref)
	_ = k8sRes
}

func TestManifestResourceHandler_MultiDoc(t *testing.T) {
	h := NewManifestResourceHandler([]byte(sampleMultiDocYAML))
	session := cautils.NewOPASessionObjMock()
	scanInfo := &cautils.ScanInfo{}

	_, allRes, _, _, err := h.GetResources(context.Background(), session, scanInfo)
	require.NoError(t, err)
	require.Len(t, allRes, 2)
}

func TestManifestResourceHandler_Empty(t *testing.T) {
	h := NewManifestResourceHandler([]byte(""))
	session := cautils.NewOPASessionObjMock()
	scanInfo := &cautils.ScanInfo{}

	_, _, _, _, err := h.GetResources(context.Background(), session, scanInfo)
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing manifest input")
}

func TestManifestResourceHandler_NonKubernetesYAML(t *testing.T) {
	h := NewManifestResourceHandler([]byte("foo: bar\nbaz: 123\n"))
	session := cautils.NewOPASessionObjMock()
	scanInfo := &cautils.ScanInfo{}

	_, _, _, _, err := h.GetResources(context.Background(), session, scanInfo)
	require.ErrorIs(t, err, ErrNoScannableResources)
}

// A value of a Template that isn't known doesn't keep the objects from a scan.
func TestManifestResourceHandler_OpenShiftTemplateUnknownValue(t *testing.T) {
	handler := NewManifestResourceHandler([]byte(`apiVersion: template.openshift.io/v1
kind: Template
parameters: [{name: COUNT, required: true}]
objects:
- {apiVersion: apps/v1, kind: Deployment, metadata: {name: web}, spec: {replicas: "${{COUNT}}"}}
`))
	_, resources, _, _, err := handler.GetResources(context.Background(), &cautils.OPASessionObj{}, &cautils.ScanInfo{})
	require.NoError(t, err)
	require.Len(t, resources, 1)
}

// An object of a Template that can't be read doesn't keep the other objects from
// being scanned, and is recorded.
func TestManifestResourceHandler_TemplateSkippedEntry(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	_, resources, _, _, err := NewManifestResourceHandler([]byte(samplePodYAML+`---
apiVersion: template.openshift.io/v1
kind: Template
objects:
- {metadata: {name: none}}
- {apiVersion: v1, kind: Service, metadata: {name: shop}}
`)).GetResources(context.Background(), session, &cautils.ScanInfo{})
	require.NoError(t, err)
	require.Len(t, resources, 2)
	require.Len(t, session.SkippedManifests, 1)
	require.Equal(t, "manifest.yaml", session.SkippedManifests[0].Path)
	require.Contains(t, session.SkippedManifests[0].Reason, "Template.objects[0]: not a Kubernetes object")

	_, _, _, _, err = NewManifestResourceHandler([]byte(samplePodYAML+"---\n{apiVersion: v1, kind: Template, objects: none}\n")).GetResources(context.Background(), session, &cautils.ScanInfo{})
	require.Error(t, err)
}

// An entry of a ClusterServiceVersion that can't be read doesn't keep the other
// objects from being scanned, and is recorded.
func TestManifestResourceHandler_SkippedEntry(t *testing.T) {
	session := cautils.NewOPASessionObjMock()
	_, resources, _, _, err := NewManifestResourceHandler([]byte(samplePodYAML+`---
apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: shop.v1}
spec: {install: {spec: {deployments: [{name: manager, spec: {}}, {spec: {}}]}}}
`)).GetResources(context.Background(), session, &cautils.ScanInfo{})
	require.NoError(t, err)
	require.Len(t, resources, 3)
	require.Len(t, session.SkippedManifests, 1)
	require.Equal(t, "manifest.yaml", session.SkippedManifests[0].Path)
	require.Contains(t, session.SkippedManifests[0].Reason, "spec.install.spec.deployments[1]: name is required")

	_, _, _, _, err = NewManifestResourceHandler([]byte(samplePodYAML+"---\n{apiVersion: v1, kind: List, items: none}\n")).GetResources(context.Background(), session, &cautils.ScanInfo{})
	require.Error(t, err)
}
