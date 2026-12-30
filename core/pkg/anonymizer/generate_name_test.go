package anonymizer

import (
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateNameJob(metadata map[string]any) workloadinterface.IMetadata {
	return workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   metadata,
	})
}

func jobMetadata(t *testing.T, resource workloadinterface.IMetadata) map[string]any {
	t.Helper()
	metadata, ok := resource.GetObject()["metadata"].(map[string]any)
	require.True(t, ok)
	return metadata
}

// metadata.generateName names a resource that has no name, so --hide and
// --encrypt transform it as they transform metadata.name.
func TestTransformResourceMetadata_GenerateName(t *testing.T) {
	key, err := reportcrypto.NewReportKey(make([]byte, 32))
	require.NoError(t, err)
	transformers := map[string]func() Transformer{
		"hide":    func() Transformer { return NewMappingTransformer() },
		"encrypt": func() Transformer { return NewEncryptionTransformer(key) },
	}
	for mode, newTransformer := range transformers {
		t.Run(mode+"/generateName and no name", func(t *testing.T) {
			job := generateNameJob(map[string]any{"generateName": "confidential-project-", "namespace": "dev"})
			require.NoError(t, transformResourceMetadata(job, newTransformer()))

			metadata := jobMetadata(t, job)
			generateName, _ := metadata["generateName"].(string)
			assert.NotEmpty(t, generateName)
			assert.NotContains(t, generateName, "confidential-project")
			_, hasName := metadata["name"]
			assert.False(t, hasName, "a name must not be added")
		})
		t.Run(mode+"/name and generateName", func(t *testing.T) {
			job := generateNameJob(map[string]any{"name": "confidential-project-x7k2p", "generateName": "confidential-project-", "namespace": "dev"})
			require.NoError(t, transformResourceMetadata(job, newTransformer()))

			metadata := jobMetadata(t, job)
			for _, field := range []string{"name", "generateName"} {
				value, _ := metadata[field].(string)
				assert.NotEmpty(t, value, field)
				assert.NotContains(t, value, "confidential-project", field)
			}
		})
		t.Run(mode+"/no generateName", func(t *testing.T) {
			job := generateNameJob(map[string]any{"name": "web", "namespace": "dev"})
			require.NoError(t, transformResourceMetadata(job, newTransformer()))

			_, hasGenerateName := jobMetadata(t, job)["generateName"]
			assert.False(t, hasGenerateName, "an empty generateName must not be added")
		})
		t.Run(mode+"/empty generateName", func(t *testing.T) {
			job := generateNameJob(map[string]any{"name": "web", "generateName": ""})
			require.NoError(t, transformResourceMetadata(job, newTransformer()))

			assert.Equal(t, "", jobMetadata(t, job)["generateName"])
		})
	}
}

// Under --hide the same generateName gives the same pseudonym, so two Jobs
// from one template still read alike, and different ones stay apart.
func TestTransformResourceMetadata_GenerateNamePseudonymIsStable(t *testing.T) {
	transformer := NewMappingTransformer()
	pseudonym := func(generateName string) string {
		job := generateNameJob(map[string]any{"generateName": generateName})
		require.NoError(t, transformResourceMetadata(job, transformer))
		value, _ := jobMetadata(t, job)["generateName"].(string)
		return value
	}
	first, again, other := pseudonym("migrate-"), pseudonym("migrate-"), pseudonym("seed-")
	assert.Equal(t, first, again)
	assert.NotEqual(t, first, other)
	assert.True(t, strings.HasPrefix(first, "res-"), first)
}
