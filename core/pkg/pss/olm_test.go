package pss

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLocalWorkloadSources_ClusterServiceVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operator.yaml")
	csv := `apiVersion: operators.coreos.com/v1alpha1
kind: ClusterServiceVersion
metadata: {name: shop.v1, namespace: placeholder}
spec:
  install:
    strategy: deployment
    spec:
      clusterPermissions:
      - serviceAccountName: manager
        rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
      deployments:
      - name: manager
        spec:
          replicas: 1
          selector: {matchLabels: {app: shop}}
          template:
            metadata: {labels: {app: shop}}
            spec:
              containers:
              - name: manager
                image: nginx
                securityContext: {privileged: true}
`
	require.NoError(t, os.WriteFile(path, []byte(csv), 0o600))
	workloads, err := ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	result := AggregateLocal("", workloads, Baseline)
	require.Len(t, result.FailingResults(), 1)
	assert.Equal(t, "manager", result.FailingResults()[0].Name)
	assert.Equal(t, &Source{File: path, Line: 12, Column: 9, UTF16Column: 9}, result.FailingResults()[0].Source)

	list := "apiVersion: v1\nkind: List\nitems:\n- " + strings.ReplaceAll(strings.TrimSpace(csv), "\n", "\n  ") + "\n"
	require.NoError(t, os.WriteFile(path, []byte(list), 0o600))
	workloads, err = ParseLocalWorkloadSources([]string{path})
	require.NoError(t, err)
	require.Len(t, workloads, 1)
	assert.Equal(t, 15, workloads[0].Source.Line)

	_, err = ParseLocalWorkloadSourcesFromReader(strings.NewReader(strings.Replace(csv, "- name: manager\n        spec", "- spec", 1)), "stdin")
	assert.ErrorContains(t, err, "deployments[0]: name is required")
}
