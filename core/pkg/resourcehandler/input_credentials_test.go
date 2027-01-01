package resourcehandler

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A link on a host that Kubescape can't clone is reported without its
// credentials, alone and next to an input that loads.
func TestGetResourcesReportsUnsupportedLinkWithoutCredentials(t *testing.T) {
	const link = "https://dummyuser:dummypassword@example.com/a/b?token=dummytoken" //nolint:gosec // G101: made-up credentials
	manifest := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(manifest, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n"), 0o600))

	framework := *mockFramework("test-framework", []reporthandling.Control{
		mockControl("test-control", []reporthandling.PolicyRule{
			mockRule("test-rule", []reporthandling.RuleMatchObjects{{
				APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
			}}, ""),
		}),
	})
	scan := func(inputs ...string) (*cautils.OPASessionObj, map[string]workloadinterface.IMetadata, error) {
		scanInfo := &cautils.ScanInfo{InputPatterns: inputs}
		session := cautils.NewOPASessionObj(context.Background(), []reporthandling.Framework{framework}, nil, scanInfo, nil)
		_, resources, _, _, err := NewFileResourceHandler().GetResources(context.Background(), session, scanInfo)
		return session, resources, err
	}

	_, _, err := scan(link)
	require.Error(t, err)
	assert.Equal(t, `"https://example.com/a/b" is not a link to a repository on GitHub, GitLab, Bitbucket or Azure DevOps`, err.Error())

	session, resources, err := scan(manifest, link)
	require.NoError(t, err)
	assert.Len(t, resources, 1)
	require.Len(t, session.SkippedManifests, 1)
	assert.Equal(t, "https://example.com/a/b", session.SkippedManifests[0].Path)
	assert.NotContains(t, session.SkippedManifests[0].Reason, "dummy")
}
