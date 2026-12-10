package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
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

	originalStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = t.TempDir()
	t.Cleanup(func() { getter.DefaultLocalStore = originalStore })
	defaultDir := getter.GetDefaultPath("")

	for _, tc := range []struct {
		name     string
		output   string
		wantDir  string
		existing bool
	}{
		{name: "existing_json_directory", output: "bundle.json", wantDir: "bundle.json", existing: true},
		{name: "nonexistent_bare_json", output: "out.json", wantDir: "."},
		{name: "ordinary_directory", output: "bundle", wantDir: "bundle"},
		{name: "default_directory", wantDir: defaultDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			t.Chdir(parent)
			if tc.existing {
				require.NoError(t, os.Mkdir(tc.output, 0o700))
			}
			wantDir, err := filepath.Abs(tc.wantDir)
			require.NoError(t, err)

			ks := NewKubescape(context.Background())
			result, err := ks.Download(&metav1.DownloadInfo{Target: TargetArtifacts, Path: tc.output})
			require.NoError(t, err)
			require.NotEmpty(t, result.Files)
			for _, file := range result.Files {
				actual, err := filepath.Abs(file)
				require.NoError(t, err)
				require.Equal(t, wantDir, filepath.Dir(actual), "artifact %s was written to the wrong directory", filepath.Base(file))
				require.FileExists(t, actual)
				if wantDir != parent {
					require.NoFileExists(t, filepath.Join(parent, filepath.Base(file)))
				}
			}
			if tc.name == "nonexistent_bare_json" {
				require.NoFileExists(t, tc.output)
				require.NoDirExists(t, tc.output)
			}
		})
	}
}
