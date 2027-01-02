package lsp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A JSON manifest may escape "/", which the YAML editor cannot read.
func TestPlanFixes_JSONManifestWithAnEscapedSolidus(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	manifestPath := filepath.Join(dir, "pod.json")
	const manifest = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","annotations":{"note":"a\/b"}},"spec":{"containers":[{"name":"app","image":"nginx"}]}}`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0o600))

	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(manifest), &obj))
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath("pod.json:0")
	resource := &reporthandling.Resource{
		ResourceID: lw.GetID(),
		Object:     lw.GetObject(),
		Source:     &reporthandling.Source{FileType: reporthandling.SourceTypeJson, Path: dir},
	}
	report, err := json.Marshal(&reporthandlingv2.PostureReport{
		Metadata: reporthandlingv2.Metadata{
			ScanMetadata: reporthandlingv2.ScanMetadata{ScanningTarget: reporthandlingv2.Directory},
			ContextMetadata: reporthandlingv2.ContextMetadata{
				DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{BasePath: dir},
			},
		},
		Results: []resourcesresults.Result{{
			ResourceID:  resource.GetID(),
			RawResource: resource,
			AssociatedControls: []resourcesresults.ResourceAssociatedControl{{
				ControlID: "C-0017",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
				ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{{
					Name:   "immutable-container-filesystem",
					Status: apis.StatusFailed,
					Paths: []armotypes.PosturePaths{{FixPath: armotypes.FixPath{
						Path:  "spec.containers[0].securityContext.readOnlyRootFilesystem",
						Value: "true",
					}}},
				}},
			}},
		}},
		Resources: []reporthandling.Resource{*resource},
	})
	require.NoError(t, err)

	plan, err := planFixesWithFixHandler(context.Background(), fixPlanRequest{
		filePath:      manifestPath,
		documentText:  manifest,
		reportBytes:   report,
		workspaceRoot: dir,
	})

	require.NoError(t, err)
	var patched struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Containers []struct {
				SecurityContext map[string]bool `json:"securityContext"`
			} `json:"containers"`
		} `json:"spec"`
	}
	require.NoError(t, json.Unmarshal([]byte(plan.patchedText), &patched))
	assert.Equal(t, "a/b", patched.Metadata.Annotations["note"])
	require.Len(t, patched.Spec.Containers, 1)
	assert.True(t, patched.Spec.Containers[0].SecurityContext["readOnlyRootFilesystem"])
}
