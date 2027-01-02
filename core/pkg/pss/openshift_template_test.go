package pss

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLocalWorkloadSources_OpenShiftTemplate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "template.yaml")
	privileged := strings.Replace(listItem("bad"), "      image: nginx\n",
		"      image: nginx\n      securityContext:\n        privileged: ${{ROOT}}\n", 1)
	require.NoError(t, os.WriteFile(path, []byte("apiVersion: template.openshift.io/v1\nkind: Template\nparameters:\n- {name: ROOT, value: 'true'}\nobjects:\n"+listItem("good")+privileged), 0600))

	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	result := AggregateLocal("", workloads, Baseline)
	require.Len(t, result.Results, 2)
	require.Len(t, result.FailingResults(), 1)
	failing := result.FailingResults()[0]
	assert.Equal(t, "bad", failing.Name)
	assert.Equal(t, &Source{File: path, Line: 14, Column: 3, UTF16Column: 3}, failing.Source)
}

func TestParseLocalWorkloadSources_OpenShiftTemplateErrors(t *testing.T) {
	for objects, want := range map[string]string{
		`[{apiVersion: v1, metadata: {name: a}}]`:                     "Template.objects[0]: kind is required",
		`[{apiVersion: v1, kind: Pod, spec: {hostPID: "${{ROOT}}"}}]`: "no value is known for ${{ROOT}}",
		`[{apiVersion: v1, kind: List, items: text}]`:                 "Template.objects[0]: List.items must be an array",
		`text`: "Template.objects must be an array",
	} {
		_, err := ParseLocalWorkloadSourcesFromReader(strings.NewReader("{apiVersion: v1, kind: Template, parameters: [{name: ROOT, required: true}], objects: "+objects+"}"), "stdin")
		assert.ErrorContains(t, err, want)
	}
}

func TestParseLocalWorkloadSources_ClusterServiceVersionInATemplate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "template.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`apiVersion: template.openshift.io/v1
kind: Template
parameters: [{name: ROOT, value: "true"}]
objects:
- apiVersion: operators.coreos.com/v1alpha1
  kind: ClusterServiceVersion
  metadata: {name: shop.v1, namespace: placeholder}
  spec:
    install:
      spec:
        deployments:
        - name: manager
          spec: {template: {spec: {containers: [{name: a, image: nginx, securityContext: {privileged: "${{ROOT}}"}}]}}}
`), 0o600))
	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	result := AggregateLocal("", workloads, Baseline)
	require.Len(t, result.FailingResults(), 1)
	assert.Equal(t, "manager", result.FailingResults()[0].Name)
	assert.Equal(t, 12, result.FailingResults()[0].Source.Line)
}
