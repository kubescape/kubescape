package core

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	"github.com/stretchr/testify/require"
)

func TestArtifactOutputDirectoryWritesBundle(t *testing.T) {
	withTenantConfig(t, &fakeTenantConfig{})
	withConfigInputsGetter(t, &fakeControlsInputsGetter{inputs: map[string][]string{"a": {"1"}}}, nil)
	withExceptionsGetter(t, &fakeExceptionsGetter{exceptions: []armotypes.PostureExceptionPolicy{{}}}, nil)
	withAttackTracksGetter(t, &fakeAttackTracksGetter{tracks: []v1alpha1.AttackTrack{{}}}, nil)
	withPolicyGetter(t, &fakePolicyGetter{
		frameworks: []reporthandling.Framework{{PortalBase: armotypes.PortalBase{Name: "nsa"}}},
		named:      fakeSecurityViewFrameworks(),
	}, nil)

	for _, name := range []string{"bundle.json", "bundle"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, name)
			ks := NewKubescape(context.Background())
			result, err := ks.Download(&metav1.DownloadInfo{Target: TargetArtifacts, Path: dir})
			require.NoError(t, err)
			require.NotEmpty(t, result.Files)
			for _, file := range result.Files {
				require.Equal(t, dir, filepath.Dir(file), "artifact %s was written outside the bundle", filepath.Base(file))
				require.FileExists(t, file)
				require.NoFileExists(t, filepath.Join(parent, filepath.Base(file)))
			}
		})
	}
}
