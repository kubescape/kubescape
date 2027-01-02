package cautils

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	giturl "github.com/kubescape/go-git-url"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/internal/testutils"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/clientcmd"
)

func TestSetContextMetadata(t *testing.T) {
	t.Run("explicit kubeconfig context", func(t *testing.T) {
		defaultPath := writeScanInfoKubeconfig(t, "context-b")
		explicitPath := writeScanInfoKubeconfig(t, "context-a")
		defaultConfig, err := clientcmd.LoadFromFile(defaultPath)
		require.NoError(t, err)
		k8sinterface.SetClusterContextName("")
		k8sinterface.SetClientConfigAPI(defaultConfig)
		t.Cleanup(func() {
			k8sinterface.SetClientConfigAPI(nil)
			k8sinterface.SetClusterContextName("")
		})

		scanInfo := &ScanInfo{}
		scanInfo.SetKubeconfigSelection(explicitPath, "")
		require.NoError(t, scanInfo.Init(context.Background(), nil))
		require.NoError(t, scanInfo.ResolveClusterContextName())
		metadata := scanInfoToScanMetadata(context.Background(), scanInfo, nil)
		ctx := metadata.ContextMetadata

		require.NotNil(t, ctx.ClusterContextMetadata)
		assert.Equal(t, "context-a", ctx.ClusterContextMetadata.ContextName)
	})

	t.Run("empty input cluster context", func(t *testing.T) {
		ctx := reporthandlingv2.ContextMetadata{}
		scanInfo := &ScanInfo{}
		scanInfo.setContextMetadata(context.Background(), &ctx)

		assert.NotNil(t, ctx.ClusterContextMetadata)
		assert.Nil(t, ctx.DirectoryContextMetadata)
		assert.Nil(t, ctx.FileContextMetadata)
		assert.Nil(t, ctx.HelmContextMetadata)
		assert.Nil(t, ctx.RepoContextMetadata)
	})
	t.Run("in-memory manifest uses file scope", func(t *testing.T) {
		scanInfo := &ScanInfo{InMemoryManifest: true}
		metadata := scanInfoToScanMetadata(context.Background(), scanInfo, nil)

		assert.Equal(t, reporthandlingv2.File, metadata.ScanMetadata.ScanningTarget)
		assert.Nil(t, metadata.ContextMetadata.ClusterContextMetadata)
		assert.Nil(t, metadata.ContextMetadata.FileContextMetadata)
		assert.Nil(t, metadata.ContextMetadata.RepoContextMetadata)
	})
	t.Run("git local repository metadata", func(t *testing.T) {
		// metadataGitLocal only parses the local repo's configured remote URL,
		// so a local fixture reproduces the remote metadata without any HTTP calls.
		dir := newGitFixture(t, "https://github.com/kubescape/kubescape")
		ctx := reporthandlingv2.ContextMetadata{}
		scanInfo := &ScanInfo{InputPatterns: []string{dir}}
		scanInfo.setContextMetadata(context.Background(), &ctx)

		assert.Nil(t, ctx.ClusterContextMetadata)
		assert.Nil(t, ctx.DirectoryContextMetadata)
		assert.Nil(t, ctx.FileContextMetadata)
		assert.Nil(t, ctx.HelmContextMetadata)
		assertRepoContextMetadata(t, ctx.RepoContextMetadata, "https://github.com/kubescape/kubescape", dir)
	})
	t.Run("git remote repository metadata", func(t *testing.T) {
		// The ContextGitRemote arm parses the repo that CloneGitRepo cached in
		// tmpDirPaths via metadataGitLocal(GetClonedPath(input)), so
		// pre-registering the clone path avoids any HTTP calls.
		remoteURL := "https://github.com/kubescape/kubescape"
		dir := newGitFixture(t, remoteURL)
		gitURL, err := giturl.NewGitAPI(remoteURL)
		require.NoError(t, err)
		if tmpDirPaths == nil {
			tmpDirPaths = make(map[string]string)
		}
		key := hashRepoURL(gitURL.GetHttpCloneURL())
		tmpDirPaths[key] = dir
		t.Cleanup(func() { delete(tmpDirPaths, key) })

		ctx := reporthandlingv2.ContextMetadata{}
		scanInfo := &ScanInfo{InputPatterns: []string{remoteURL}}
		scanInfo.setContextMetadata(context.Background(), &ctx)

		assert.Nil(t, ctx.ClusterContextMetadata)
		assert.Nil(t, ctx.DirectoryContextMetadata)
		assert.Nil(t, ctx.FileContextMetadata)
		assert.Nil(t, ctx.HelmContextMetadata)
		assertRepoContextMetadata(t, ctx.RepoContextMetadata, remoteURL, dir)
	})
}

// A directory scan outside a committed repository is identified as
// "path@<directory>". A glob reads the files below its directory, so it must carry
// that directory's identity, not one built from the pattern itself.
func TestSetContextMetadataDirectoryRepoIdentity(t *testing.T) {
	// directoryRepoContext runs setContextMetadata for input, which must resolve
	// to a local directory scan.
	directoryRepoContext := func(t *testing.T, input string) *reporthandlingv2.RepoContextMetadata {
		t.Helper()
		ctx := reporthandlingv2.ContextMetadata{}
		scanInfo := &ScanInfo{InputPatterns: []string{input}}
		scanInfo.setContextMetadata(context.Background(), &ctx)
		require.Equal(t, ContextDir, scanInfo.GetScanningContext())
		require.NotNil(t, ctx.DirectoryContextMetadata)
		require.NotNil(t, ctx.RepoContextMetadata)
		return ctx.RepoContextMetadata
	}
	// manifestsOutsideGit creates <tmp>/k8s with one manifest in it, outside any
	// git checkout.
	manifestsOutsideGit := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		if _, err := GetGitRootDir(root); err == nil {
			t.Skip("the temporary directory is inside a git checkout")
		}
		manifests := filepath.Join(root, "k8s")
		require.NoError(t, os.MkdirAll(manifests, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(manifests, "pod.yaml"), []byte("kind: Pod\n"), 0o600))
		return manifests
	}

	t.Run("directory", func(t *testing.T) {
		manifests := manifestsOutsideGit(t)
		repo := directoryRepoContext(t, manifests)
		assert.Equal(t, "path@"+manifests, repo.Repo)
		assert.Equal(t, manifests, repo.LocalRootPath)
	})

	t.Run("absolute glob", func(t *testing.T) {
		manifests := manifestsOutsideGit(t)
		dir := directoryRepoContext(t, manifests)
		glob := directoryRepoContext(t, filepath.Join(manifests, "*.yaml"))
		assert.Equal(t, "path@"+manifests, glob.Repo)
		assert.Equal(t, manifests, glob.LocalRootPath)
		assert.Equal(t, dir, glob)
	})

	t.Run("relative glob", func(t *testing.T) {
		manifests := manifestsOutsideGit(t)
		dir := directoryRepoContext(t, manifests)
		t.Chdir(manifests)
		glob := directoryRepoContext(t, "*.yaml")
		assert.Equal(t, "path@"+manifests, glob.Repo)
		assert.Equal(t, manifests, glob.LocalRootPath)
		assert.Equal(t, dir, glob)
	})

	t.Run("directory inside a repository without commits", func(t *testing.T) {
		// Without a HEAD the scan is a directory scan. Its identity stays the
		// scanned directory while its root is the repository root, and a glob in
		// that directory gets the same identity and root. The root is go-git's
		// worktree root, which resolves symlinks, so the expectation is built from
		// the resolved temporary directory (on macOS /var is a link to /private/var).
		root, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		manifests := filepath.Join(root, "k8s")
		require.NoError(t, os.MkdirAll(manifests, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(manifests, "pod.yaml"), []byte("kind: Pod\n"), 0o600))
		_, err = git.PlainInit(root, false)
		require.NoError(t, err)

		dir := directoryRepoContext(t, manifests)
		assert.Equal(t, "path@"+manifests, dir.Repo)
		assert.Equal(t, root, dir.LocalRootPath)
		glob := directoryRepoContext(t, filepath.Join(manifests, "*.yaml"))
		assert.Equal(t, dir, glob)
	})
}

func TestScanContractProvenanceUsesFinalPolicySelection(t *testing.T) {
	scanInfo := &ScanInfo{
		ScanContract: &reporthandlingv2.ScanContractMetadata{
			APIVersion:      "config.kubescape.io/v1alpha1",
			Contract:        "ci",
			DigestSchema:    "kubescape-scan-contract:v1",
			ContractDigest:  "sha256:contract",
			AllowedSections: []string{"policy"},
			Effective: &reporthandlingv2.ScanContractEffectiveSettings{
				Policy: &reporthandlingv2.ScanContractPolicy{
					Frameworks: []string{"mitre"},
				},
			},
		},
	}

	metadata := scanInfoToScanMetadata(context.Background(), scanInfo, []PolicyIdentifier{
		{Identifier: "nsa", Kind: apisv1.KindFramework},
		{Identifier: "C-0001", Kind: apisv1.KindControl},
	})
	provenance := metadata.ScanMetadata.ScanContract
	require.NotNil(t, provenance)
	require.NotNil(t, provenance.Effective)
	require.NotNil(t, provenance.Effective.Policy)
	assert.Equal(t, []string{"nsa"}, provenance.Effective.Policy.Frameworks)
	assert.Equal(t, []string{"C-0001"}, provenance.Effective.Policy.Controls)
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, provenance.EffectiveRunDigest)
	assert.Equal(t, []string{"mitre"}, scanInfo.ScanContract.Effective.Policy.Frameworks, "report finalization must not mutate the reusable scan input")
}

func TestScanContractProvenanceRecordsConsumedRunnerInputs(t *testing.T) {
	controls := getter.NewLoadPolicy([]string{filepath.Join(testutils.CurrentDir(), "getter", "testdata", "controls-inputs.json")})
	_, err := controls.GetControlsInputs(context.Background(), "")
	require.NoError(t, err)

	exceptions := getter.NewLoadPolicy([]string{filepath.Join(testutils.CurrentDir(), "getter", "testdata", "exceptions.json")})
	_, err = exceptions.GetExceptions(context.Background(), "")
	require.NoError(t, err)

	scanInfo := &ScanInfo{ScanContract: &reporthandlingv2.ScanContractMetadata{
		APIVersion:     "config.kubescape.io/v1alpha1",
		Contract:       "ci",
		DigestSchema:   "kubescape-scan-contract:v1",
		ContractDigest: "sha256:contract",
	}}
	_, ok := RecordScanContractRunnerInput(scanInfo, "controlsConfig", controls)
	require.True(t, ok)
	_, ok = RecordScanContractRunnerInput(scanInfo, "exceptions", getter.NewMergedExceptionsGetter(exceptions, nil))
	require.True(t, ok)

	metadata := scanInfoToScanMetadata(context.Background(), scanInfo, nil)
	provenance := metadata.ScanMetadata.ScanContract
	require.NotNil(t, provenance)
	require.Len(t, provenance.RunnerInputs, 2)
	assert.Equal(t, "controlsConfig", provenance.RunnerInputs[0].Role)
	assert.Equal(t, "exceptions", provenance.RunnerInputs[1].Role)
	for _, input := range provenance.RunnerInputs {
		assert.NotEmpty(t, input.Source)
		assert.False(t, filepath.IsAbs(input.Source))
		assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, input.Digest)
	}
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, provenance.EffectiveRunDigest)
}

func TestResolveClusterContextNameRejectsInvalidSelection(t *testing.T) {
	t.Run("missing override", func(t *testing.T) {
		scanInfo := &ScanInfo{}
		scanInfo.SetKubeconfigSelection(writeScanInfoKubeconfig(t, "context-a"), "context-missing")

		err := scanInfo.ResolveClusterContextName()
		require.ErrorContains(t, err, `context "context-missing" does not exist`)
	})

	t.Run("missing override in default kubeconfig", func(t *testing.T) {
		defaultPath := writeScanInfoKubeconfig(t, "context-a")
		t.Setenv(clientcmd.RecommendedConfigPathEnvVar, defaultPath)
		scanInfo := &ScanInfo{}
		scanInfo.SetKubeconfigSelection("", "context-missing")

		err := scanInfo.ResolveClusterContextName()
		require.EqualError(t, err, `context "context-missing" does not exist in kubeconfig`)
	})

	t.Run("missing current context", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config")
		require.NoError(t, os.WriteFile(path, []byte(`apiVersion: v1
kind: Config
clusters:
- name: cluster
  cluster:
    server: https://example.invalid
contexts:
- name: context-a
  context:
    cluster: cluster
`), 0o600))
		scanInfo := &ScanInfo{}
		scanInfo.SetKubeconfigSelection(path, "")

		err := scanInfo.ResolveClusterContextName()
		require.ErrorContains(t, err, `context "" does not exist`)
	})
}

func TestCloneForContext(t *testing.T) {
	kubeconfig := writeScanInfoMultiContextKubeconfig(t)
	parent := &ScanInfo{
		ScanID:  "parent-scan-id",
		Output:  "report.json",
		Format:  "json",
		ScanAll: true,
	}
	parent.SetKubeconfigSelection(kubeconfig, "context-current")
	require.NoError(t, parent.ResolveClusterContextName())
	require.Equal(t, "context-current", parent.GetClusterContextName())
	parent.AddCleanup(func() { t.Fatal("parent's cleanup must not run from the clone") })

	clone := parent.CloneForContext("context-selected", "report.context-selected.json")

	assert.Empty(t, clone.ScanID, "ScanID must be cleared so Init generates a fresh one per context")
	assert.Equal(t, "report.context-selected.json", clone.Output)
	assert.Equal(t, "json", clone.Format, "unrelated fields must be copied verbatim")
	assert.True(t, clone.ScanAll)

	require.NoError(t, clone.ResolveClusterContextName())
	assert.Equal(t, "context-selected", clone.GetClusterContextName(), "clone must resolve its own context, not inherit the parent's")
	assert.Equal(t, "context-current", parent.GetClusterContextName(), "cloning must not mutate the parent's already-resolved context")

	clone.Cleanup() // must not panic or invoke the parent's registered cleanup
}

func TestCloneForContextIsolatesMutableConfiguration(t *testing.T) {
	t.Parallel()

	trueValue := true
	parent := &ScanInfo{
		UseFrom:                  []string{"framework.json"},
		NotifyURLs:               []string{"https://example.invalid/hook"},
		ExcludeControls:          []string{"C-0001"},
		ExcludePaths:             []string{"vendor/**"},
		InputPatterns:            []string{"manifests/**"},
		HelmValueFiles:           []string{"values.yaml"},
		HelmSetValues:            []string{"replicas=2"},
		HelmSetStringValues:      []string{"image.tag=latest"},
		HelmSetFileValues:        []string{"tls.crt=cert.pem"},
		HelmAPIVersions:          []string{"gateway.networking.k8s.io/v1"},
		LabelsToCopy:             []string{"team"},
		KubeContexts:             []string{"east", "west"},
		RegistryMapping:          map[string]string{"internal.invalid": "mirror.invalid"},
		HostSensorEnabledDefault: &trueValue,
	}
	parent.HonorInlineExceptions.SetBool(true)
	parent.Submit.SetBool(true)
	parent.HostSensorEnabled.SetBool(true)

	first := parent.CloneForContext("east", "east.json")
	second := parent.CloneForContext("west", "west.json")

	first.UseFrom[0] = "first-framework.json"
	first.NotifyURLs[0] = "https://first.invalid/hook"
	first.ExcludeControls[0] = "C-9999"
	first.ExcludePaths[0] = "generated/**"
	first.InputPatterns[0] = "first/**"
	first.HelmValueFiles[0] = "first-values.yaml"
	first.HelmSetValues[0] = "replicas=9"
	first.HelmSetStringValues[0] = "image.tag=first"
	first.HelmSetFileValues[0] = "tls.crt=first.pem"
	first.HelmAPIVersions[0] = "first.invalid/v1"
	first.LabelsToCopy[0] = "owner"
	first.KubeContexts[0] = "mutated"
	first.RegistryMapping["internal.invalid"] = "first.invalid"
	first.HonorInlineExceptions.SetBool(false)
	first.Submit.SetBool(false)
	first.HostSensorEnabled.SetBool(false)
	*first.HostSensorEnabledDefault = false

	assert.Equal(t, []string{"framework.json"}, parent.UseFrom)
	assert.Equal(t, []string{"framework.json"}, second.UseFrom)
	assert.Equal(t, []string{"https://example.invalid/hook"}, parent.NotifyURLs)
	assert.Equal(t, []string{"https://example.invalid/hook"}, second.NotifyURLs)
	assert.Equal(t, []string{"C-0001"}, parent.ExcludeControls)
	assert.Equal(t, []string{"C-0001"}, second.ExcludeControls)
	assert.Equal(t, []string{"vendor/**"}, parent.ExcludePaths)
	assert.Equal(t, []string{"vendor/**"}, second.ExcludePaths)
	assert.Equal(t, []string{"manifests/**"}, parent.InputPatterns)
	assert.Equal(t, []string{"manifests/**"}, second.InputPatterns)
	assert.Equal(t, []string{"values.yaml"}, parent.HelmValueFiles)
	assert.Equal(t, []string{"values.yaml"}, second.HelmValueFiles)
	assert.Equal(t, []string{"replicas=2"}, parent.HelmSetValues)
	assert.Equal(t, []string{"replicas=2"}, second.HelmSetValues)
	assert.Equal(t, []string{"image.tag=latest"}, parent.HelmSetStringValues)
	assert.Equal(t, []string{"image.tag=latest"}, second.HelmSetStringValues)
	assert.Equal(t, []string{"tls.crt=cert.pem"}, parent.HelmSetFileValues)
	assert.Equal(t, []string{"tls.crt=cert.pem"}, second.HelmSetFileValues)
	assert.Equal(t, []string{"gateway.networking.k8s.io/v1"}, parent.HelmAPIVersions)
	assert.Equal(t, []string{"gateway.networking.k8s.io/v1"}, second.HelmAPIVersions)
	assert.Equal(t, []string{"team"}, parent.LabelsToCopy)
	assert.Equal(t, []string{"team"}, second.LabelsToCopy)
	assert.Equal(t, []string{"east", "west"}, parent.KubeContexts)
	assert.Equal(t, []string{"east", "west"}, second.KubeContexts)
	assert.Equal(t, "mirror.invalid", parent.RegistryMapping["internal.invalid"])
	assert.Equal(t, "mirror.invalid", second.RegistryMapping["internal.invalid"])
	assert.True(t, parent.HonorInlineExceptions.GetBool())
	assert.True(t, second.HonorInlineExceptions.GetBool())
	assert.True(t, parent.Submit.GetBool())
	assert.True(t, second.Submit.GetBool())
	assert.True(t, parent.HostSensorEnabled.GetBool())
	assert.True(t, second.HostSensorEnabled.GetBool())
	assert.True(t, *parent.HostSensorEnabledDefault)
	assert.True(t, *second.HostSensorEnabledDefault)
}

func TestCloneForContextPreservesNilAndEmptyCollections(t *testing.T) {
	t.Parallel()

	parent := &ScanInfo{
		UseFrom:         []string{},
		NotifyURLs:      nil,
		RegistryMapping: map[string]string{},
		KubeContexts:    []string{},
	}
	clone := parent.CloneForContext("context", "report.json")

	assert.NotNil(t, clone.UseFrom)
	assert.Empty(t, clone.UseFrom)
	assert.Nil(t, clone.NotifyURLs)
	assert.NotNil(t, clone.RegistryMapping)
	assert.Empty(t, clone.RegistryMapping)
	assert.NotNil(t, clone.KubeContexts)
	assert.Empty(t, clone.KubeContexts)
	assert.Nil(t, clone.HonorInlineExceptions.Get())
	assert.Nil(t, clone.Submit.Get())
	assert.Nil(t, clone.HostSensorEnabled.Get())
	assert.Nil(t, clone.HostSensorEnabledDefault)
	assert.Nil(t, clone.ScanContract)
}

func TestCloneForContextIsolatesScanContractProvenance(t *testing.T) {
	t.Parallel()

	severity := "high"
	compliance := 80.0
	coverage := 90.0
	degraded := true
	omitRaw := true
	frameworksOverride := []string{"nsa"}
	controlsOverride := []string{"C-0001"}
	includeOverride := []string{"prod"}
	excludeOverride := []string{"dev"}
	formatsOverride := []string{"json"}
	controlsVersion := "v1"
	scanTimeout := "5m"
	controlTimeout := "30s"

	parent := &ScanInfo{ScanContract: &reporthandlingv2.ScanContractMetadata{
		AllowedSections: []string{"policy", "scope"},
		DeniedSections:  []string{"output"},
		RunnerInputs: []reporthandlingv2.ScanContractRunnerInput{
			{Role: "exceptions", Source: "exceptions.json", Digest: "sha256:one"},
		},
		Effective: &reporthandlingv2.ScanContractEffectiveSettings{
			Policy: &reporthandlingv2.ScanContractPolicy{
				Frameworks: []string{"mitre"},
				Controls:   []string{"C-0002"},
			},
			Scope: &reporthandlingv2.ScanContractScope{
				IncludeNamespaces: []string{"production"},
				ExcludeNamespaces: []string{"development"},
			},
			Evaluation: &reporthandlingv2.ScanContractEvaluation{
				ScanTimeout: "10m",
			},
			Failure: &reporthandlingv2.ScanContractFailure{
				SeverityAtLeast:     &severity,
				ComplianceBelow:     &compliance,
				CoverageBelow:       &coverage,
				DegradedPolicyInput: &degraded,
			},
			Output: &reporthandlingv2.ScanContractOutput{
				Formats:          []string{"json", "sarif"},
				OmitRawResources: &omitRaw,
			},
		},
		GateResolution: &reporthandlingv2.ScanContractGateResolution{
			SeverityAtLeast: reporthandlingv2.ScanContractStringGateResolution{
				Contract: &severity,
			},
			ComplianceBelow: reporthandlingv2.ScanContractNumberGateResolution{
				Contract: &compliance,
			},
			DegradedPolicyInput: reporthandlingv2.ScanContractBoolGateResolution{
				Contract: &degraded,
			},
		},
		OrdinaryCLIOverrides: &reporthandlingv2.ScanContractCLIOverrides{
			Policy: &reporthandlingv2.ScanContractPolicyOverrides{
				Frameworks:      &frameworksOverride,
				Controls:        &controlsOverride,
				ControlsVersion: &controlsVersion,
			},
			Scope: &reporthandlingv2.ScanContractScopeOverrides{
				IncludeNamespaces: &includeOverride,
				ExcludeNamespaces: &excludeOverride,
			},
			Evaluation: &reporthandlingv2.ScanContractEvaluationOverrides{
				ScanTimeout:    &scanTimeout,
				ControlTimeout: &controlTimeout,
			},
			Output: &reporthandlingv2.ScanContractOutputOverrides{
				Formats:          &formatsOverride,
				OmitRawResources: &omitRaw,
			},
		},
	}}

	clone := parent.CloneForContext("context-a", "a.json")
	contract := clone.ScanContract
	contract.AllowedSections[0] = "mutated"
	contract.DeniedSections[0] = "mutated"
	contract.RunnerInputs[0].Digest = "sha256:mutated"
	contract.Effective.Policy.Frameworks[0] = "mutated"
	contract.Effective.Policy.Controls[0] = "mutated"
	contract.Effective.Scope.IncludeNamespaces[0] = "mutated"
	contract.Effective.Scope.ExcludeNamespaces[0] = "mutated"
	contract.Effective.Evaluation.ScanTimeout = "1s"
	*contract.Effective.Failure.SeverityAtLeast = "low"
	*contract.Effective.Failure.ComplianceBelow = 1
	*contract.Effective.Failure.CoverageBelow = 2
	*contract.Effective.Failure.DegradedPolicyInput = false
	contract.Effective.Output.Formats[0] = "mutated"
	*contract.Effective.Output.OmitRawResources = false
	*contract.GateResolution.SeverityAtLeast.Contract = "critical"
	*contract.GateResolution.ComplianceBelow.Contract = 3
	*contract.GateResolution.DegradedPolicyInput.Contract = false
	(*contract.OrdinaryCLIOverrides.Policy.Frameworks)[0] = "mutated"
	(*contract.OrdinaryCLIOverrides.Policy.Controls)[0] = "mutated"
	*contract.OrdinaryCLIOverrides.Policy.ControlsVersion = "mutated"
	(*contract.OrdinaryCLIOverrides.Scope.IncludeNamespaces)[0] = "mutated"
	(*contract.OrdinaryCLIOverrides.Scope.ExcludeNamespaces)[0] = "mutated"
	*contract.OrdinaryCLIOverrides.Evaluation.ScanTimeout = "mutated"
	*contract.OrdinaryCLIOverrides.Evaluation.ControlTimeout = "mutated"
	(*contract.OrdinaryCLIOverrides.Output.Formats)[0] = "mutated"
	*contract.OrdinaryCLIOverrides.Output.OmitRawResources = false

	original := parent.ScanContract
	assert.Equal(t, "policy", original.AllowedSections[0])
	assert.Equal(t, "output", original.DeniedSections[0])
	assert.Equal(t, "sha256:one", original.RunnerInputs[0].Digest)
	assert.Equal(t, "mitre", original.Effective.Policy.Frameworks[0])
	assert.Equal(t, "C-0002", original.Effective.Policy.Controls[0])
	assert.Equal(t, "production", original.Effective.Scope.IncludeNamespaces[0])
	assert.Equal(t, "development", original.Effective.Scope.ExcludeNamespaces[0])
	assert.Equal(t, "10m", original.Effective.Evaluation.ScanTimeout)
	assert.Equal(t, "high", *original.Effective.Failure.SeverityAtLeast)
	assert.Equal(t, 80.0, *original.Effective.Failure.ComplianceBelow)
	assert.Equal(t, 90.0, *original.Effective.Failure.CoverageBelow)
	assert.True(t, *original.Effective.Failure.DegradedPolicyInput)
	assert.Equal(t, "json", original.Effective.Output.Formats[0])
	assert.True(t, *original.Effective.Output.OmitRawResources)
	assert.Equal(t, "high", *original.GateResolution.SeverityAtLeast.Contract)
	assert.Equal(t, 80.0, *original.GateResolution.ComplianceBelow.Contract)
	assert.True(t, *original.GateResolution.DegradedPolicyInput.Contract)
	assert.Equal(t, "nsa", (*original.OrdinaryCLIOverrides.Policy.Frameworks)[0])
	assert.Equal(t, "C-0001", (*original.OrdinaryCLIOverrides.Policy.Controls)[0])
	assert.Equal(t, "v1", *original.OrdinaryCLIOverrides.Policy.ControlsVersion)
	assert.Equal(t, "prod", (*original.OrdinaryCLIOverrides.Scope.IncludeNamespaces)[0])
	assert.Equal(t, "dev", (*original.OrdinaryCLIOverrides.Scope.ExcludeNamespaces)[0])
	assert.Equal(t, "5m", *original.OrdinaryCLIOverrides.Evaluation.ScanTimeout)
	assert.Equal(t, "30s", *original.OrdinaryCLIOverrides.Evaluation.ControlTimeout)
	assert.Equal(t, "json", (*original.OrdinaryCLIOverrides.Output.Formats)[0])
	assert.True(t, *original.OrdinaryCLIOverrides.Output.OmitRawResources)
}

func TestCloneForContextRunnerInputsDoNotLeakAcrossContexts(t *testing.T) {
	t.Parallel()

	parent := &ScanInfo{ScanContract: &reporthandlingv2.ScanContractMetadata{}}
	first := parent.CloneForContext("first", "first.json")
	second := parent.CloneForContext("second", "second.json")

	RecordCachedScanContractRunnerInput(first, reporthandlingv2.ScanContractRunnerInput{
		Role: "controlsConfig", Source: "first.json", Digest: "sha256:first",
	})

	require.Len(t, first.ScanContract.RunnerInputs, 1)
	assert.Empty(t, second.ScanContract.RunnerInputs)
	assert.Empty(t, parent.ScanContract.RunnerInputs)

	RecordCachedScanContractRunnerInput(second, reporthandlingv2.ScanContractRunnerInput{
		Role: "exceptions", Source: "second.json", Digest: "sha256:second",
	})

	require.Len(t, second.ScanContract.RunnerInputs, 1)
	assert.Equal(t, "exceptions", second.ScanContract.RunnerInputs[0].Role)
	require.Len(t, first.ScanContract.RunnerInputs, 1)
	assert.Equal(t, "controlsConfig", first.ScanContract.RunnerInputs[0].Role)
	assert.Empty(t, parent.ScanContract.RunnerInputs)
}

func TestCloneForContextInitializesPointerDefaultsIndependently(t *testing.T) {
	t.Parallel()

	parent := &ScanInfo{}
	first := parent.CloneForContext("first", "first.json")
	second := parent.CloneForContext("second", "second.json")

	require.NoError(t, first.Init(context.Background(), nil))
	require.NotNil(t, first.HostSensorEnabledDefault)
	assert.True(t, *first.HostSensorEnabledDefault)
	assert.Nil(t, parent.HostSensorEnabledDefault)
	assert.Nil(t, second.HostSensorEnabledDefault)

	*first.HostSensorEnabledDefault = false
	require.NoError(t, second.Init(context.Background(), nil))
	require.NotNil(t, second.HostSensorEnabledDefault)
	assert.True(t, *second.HostSensorEnabledDefault)
	assert.False(t, *first.HostSensorEnabledDefault)
	assert.Nil(t, parent.HostSensorEnabledDefault)
}

func TestResolveClusterContextNameUsesDefaultLoadingRulesForOverride(t *testing.T) {
	defaultPath := writeScanInfoMultiContextKubeconfig(t)
	t.Setenv(clientcmd.RecommendedConfigPathEnvVar, defaultPath)
	scanInfo := &ScanInfo{}
	scanInfo.SetKubeconfigSelection("", "context-selected")

	require.NoError(t, scanInfo.ResolveClusterContextName())
	assert.True(t, scanInfo.contextResolved)
	assert.Equal(t, "context-selected", scanInfo.GetClusterContextName())
}

func TestResolveClusterContextNameSkipsDefaultLoadingWithoutSelection(t *testing.T) {
	invalidPath := filepath.Join(t.TempDir(), "invalid-config")
	require.NoError(t, os.WriteFile(invalidPath, []byte("not: [valid"), 0o600))
	t.Setenv(clientcmd.RecommendedConfigPathEnvVar, invalidPath)
	scanInfo := &ScanInfo{}
	scanInfo.SetKubeconfigSelection("", "")

	require.NoError(t, scanInfo.ResolveClusterContextName())
	assert.False(t, scanInfo.contextResolved)
}

func writeScanInfoKubeconfig(t *testing.T, contextName string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	contents := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: %[1]s
clusters:
- name: cluster
  cluster:
    server: https://example.invalid
contexts:
- name: %[1]s
  context:
    cluster: cluster
    user: user
users:
- name: user
  user:
    token: test
`, contextName)
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

func writeScanInfoMultiContextKubeconfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	contents := `apiVersion: v1
kind: Config
current-context: context-current
clusters:
- name: cluster-current
  cluster:
    server: https://current.example
- name: cluster-selected
  cluster:
    server: https://selected.example
contexts:
- name: context-current
  context:
    cluster: cluster-current
    user: user
- name: context-selected
  context:
    cluster: cluster-selected
    user: user
users:
- name: user
  user:
    token: test
`
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

// assertRepoContextMetadata verifies every field metadataGitLocal is expected
// to populate, including LastCommit, so regressions like a zeroed committer
// are caught rather than silently shipped in scan reports. The provider,
// repo, owner and remote URL expectations are derived from remoteURL so the
// fixture can be pointed at any repository.
func assertRepoContextMetadata(t *testing.T, meta *reporthandlingv2.RepoContextMetadata, remoteURL, localRoot string) {
	t.Helper()
	require.NotNil(t, meta)
	gitURL, err := giturl.NewGitURL(remoteURL)
	require.NoError(t, err)
	assert.Equal(t, gitURL.GetProvider(), meta.Provider)
	assert.Equal(t, gitURL.GetRepoName(), meta.Repo)
	assert.Equal(t, gitURL.GetOwnerName(), meta.Owner)
	assert.Equal(t, "master", meta.Branch)
	assert.Equal(t, gitURL.GetURL().String(), meta.RemoteURL)
	// go-git resolves symlinks, so on macOS /var/... resolves to /private/var/...
	resolvedRoot, err := filepath.EvalSymlinks(localRoot)
	require.NoError(t, err)
	assert.Equal(t, resolvedRoot, meta.LocalRootPath)
	assert.NotEmpty(t, meta.LastCommit.Hash)
	assert.Equal(t, "kubescape", meta.LastCommit.CommitterName)
	assert.NotZero(t, meta.LastCommit.Date)
}

// newGitFixture creates a local git repository with a single commit, an
// "origin" remote pointing at remoteURL, and an explicit "master" default
// branch (rather than relying on go-git's implicit default), returning its
// working directory.
func newGitFixture(t *testing.T, remoteURL string) string {
	t.Helper()
	dir := t.TempDir()
	repo, err := git.PlainInitWithOptions(dir, &git.PlainInitOptions{
		InitOptions: git.InitOptions{DefaultBranch: plumbing.Master},
	})
	require.NoError(t, err)
	_, err = repo.CreateRemote(&config.RemoteConfig{
		Name: "origin",
		URLs: []string{remoteURL},
	})
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("# test\n"), 0600))
	worktree, err := repo.Worktree()
	require.NoError(t, err)
	_, err = worktree.Add("README.md")
	require.NoError(t, err)
	_, err = worktree.Commit("initial commit", &git.CommitOptions{
		Author: &object.Signature{Name: "kubescape", Email: "kubescape@example.com", When: time.Now()},
	})
	require.NoError(t, err)
	return dir
}

func TestGetHostname(t *testing.T) {
	// Test that the hostname is not empty
	assert.NotEqual(t, "", getHostname())
}

func TestGetScanningContext(t *testing.T) {
	repoRoot := newGitFixture(t, "https://github.com/kubescape/http-request")
	tmpFile, err := os.CreateTemp("", "single.*.txt")
	require.NoError(t, err)
	defer func(name string) {
		_ = os.Remove(name)
	}(tmpFile.Name())
	tests := []struct {
		name  string
		input string
		want  ScanningContext
	}{
		{
			name:  "empty input",
			input: "",
			want:  ContextCluster,
		},
		{
			name:  "git URL input",
			input: "https://github.com/kubescape/http-request",
			want:  ContextGitRemote,
		},
		{
			name:  "local git input",
			input: repoRoot,
			want:  ContextGitLocal,
		},
		{
			name:  "single file input",
			input: tmpFile.Name(),
			want:  ContextFile,
		},
		{
			name:  "directory input",
			input: os.TempDir(),
			want:  ContextDir,
		},
		{
			name:  "self-hosted GitLab URL",
			input: "https://gitlab.private-domain.com/my-org/my-repo.git",
			want:  ContextGitRemote,
		},
		{
			name:  "http URL git repo",
			input: "http://gitlab.example.com/org/repo",
			want:  ContextGitRemote,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanInfo := &ScanInfo{}
			assert.Equalf(t, tt.want, scanInfo.getScanningContext(tt.input), "GetScanningContext(%v)", tt.input)
		})
	}
}

// TestGetScanningContextLinkedWorktree covers the user-visible half of the linked
// worktree bug: the metadata loss is silent precisely because the scan still succeeds,
// having been classified as a plain directory rather than as a local git repository.
// It is kept out of the TestGetScanningContext table so it stays hermetic — that table
// clones over the network, and this case needs nothing but a temp directory.
func TestGetScanningContextLinkedWorktree(t *testing.T) {
	fixture := createLinkedWorktreeFixture(t, "feature", "https://github.com/kubescape/worktree-fixture.git")

	scanInfo := &ScanInfo{}
	assert.Equal(t, ContextGitLocal, scanInfo.getScanningContext(fixture.worktreeRoot))
}

func TestScanInfoFormats(t *testing.T) {
	testCases := []struct {
		name  string
		Input string
		Want  []string
	}{
		{"empty string", "", []string{}},
		{"single json", "json", []string{"json"}},
		{"single pdf", "pdf", []string{"pdf"}},
		{"single html", "html", []string{"html"}},
		{"single sarif", "sarif", []string{"sarif"}},
		{"multiple formats", "html,pdf,sarif", []string{"html", "pdf", "sarif"}},
		{"pretty-printer with others", "pretty-printer,pdf,sarif", []string{"pretty-printer", "pdf", "sarif"}},
		{"consecutive commas", "json,,pdf", []string{"json", "pdf"}},
		{"whitespace-only entry", "json, ,pdf", []string{"json", "pdf"}},
		{"trailing comma", "json,pdf,", []string{"json", "pdf"}},
		{"leading comma", ",json,pdf", []string{"json", "pdf"}},
		{"only commas", ",,,", []string{}},
		{"whitespace around formats", " json , pdf ", []string{"json", "pdf"}},
		{"duplicates preserved order", "json,pdf,json", []string{"json", "pdf"}},
		{"duplicates with whitespace", "json, json ,pdf", []string{"json", "pdf"}},
		{"uppercase formats", "JSON,PDF", []string{"json", "pdf"}},
		{"mixed-case with whitespace", " Json , YAML ", []string{"json", "yaml"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			scanInfo := &ScanInfo{Format: tc.Input}

			got := scanInfo.Formats()

			assert.Equal(t, tc.Want, got)
		})
	}
}

func TestScanInfoFormatsDeduplicatesInOrder(t *testing.T) {
	testCases := []struct {
		name   string
		format string
		want   []string
	}{
		{
			name:   "duplicate json",
			format: "json,json",
			want:   []string{"json"},
		},
		{
			name:   "keeps first occurrence order",
			format: "json,pdf,json,sarif,pdf",
			want:   []string{"json", "pdf", "sarif"},
		},
		{
			name:   "trims whitespace and deduplicates",
			format: "json, json,json",
			want:   []string{"json"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			scanInfo := &ScanInfo{Format: tc.format}

			assert.Equal(t, tc.want, scanInfo.Formats())
		})
	}
}

func TestScanInfoToScanMetadataFormats(t *testing.T) {
	testCases := []struct {
		name   string
		format string
		want   []string
	}{
		{
			name:   "multiple formats are separate metadata entries",
			format: "json,junit,html",
			want:   []string{"json", "junit", "html"},
		},
		{
			name:   "formats are trimmed and deduplicated",
			format: " json, ,pdf,json,pdf ",
			want:   []string{"json", "pdf"},
		},
		{
			name:   "single format is preserved",
			format: "sarif",
			want:   []string{"sarif"},
		},
		{
			name:   "empty format does not produce an empty metadata entry",
			format: "",
			want:   []string{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			scanInfo := &ScanInfo{Format: tc.format}

			metadata := scanInfoToScanMetadata(context.Background(), scanInfo, nil)

			assert.Equal(t, tc.want, metadata.ScanMetadata.Formats)
		})
	}
}

func TestAppendPolicyIdentifiers(t *testing.T) {
	tests := []struct {
		name     string
		existing []PolicyIdentifier
		policies []string
		want     []PolicyIdentifier
	}{
		{
			name:     "adds new policies",
			policies: []string{"nsa", "mitre"},
			want: []PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
				{Identifier: "mitre", Kind: apisv1.KindFramework},
			},
		},
		{
			name: "skips existing policy",
			existing: []PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
			},
			policies: []string{"nsa", "mitre"},
			want: []PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
				{Identifier: "mitre", Kind: apisv1.KindFramework},
			},
		},
		{
			name:     "empty policy list leaves existing values",
			existing: []PolicyIdentifier{{Identifier: "C-0001", Kind: apisv1.KindControl}},
			want:     []PolicyIdentifier{{Identifier: "C-0001", Kind: apisv1.KindControl}},
		},
		{
			name: "skips existing policy regardless of case",
			existing: []PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
			},
			policies: []string{"NSA", "MITRE"},
			want: []PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
				{Identifier: "MITRE", Kind: apisv1.KindFramework},
			},
		},
		{
			name:     "deduplicates differently cased policies within the same list",
			policies: []string{"nsa", "NSA"},
			want: []PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policyIdentifiers := AppendPolicyIdentifiers(tt.existing, tt.policies, apisv1.KindFramework)

			assert.Equal(t, tt.want, policyIdentifiers)
		})
	}
}

func TestSetUseFrom(t *testing.T) {
	cachePath := func(identifier string) string {
		path, err := getter.PolicyCachePath(identifier)
		require.NoError(t, err)
		return path
	}

	tests := []struct {
		name              string
		scanInfo          *ScanInfo
		policyIdentifiers []PolicyIdentifier
		want              []string
	}{
		{
			name:              "resolves a cache path per identifier",
			scanInfo:          &ScanInfo{UseDefault: true},
			policyIdentifiers: BuildPolicyIdentifiers([]string{"nsa", "mitre"}, apisv1.KindFramework),
			want:              []string{cachePath("nsa"), cachePath("mitre")},
		},
		{
			name:              "resolves every identifier a ScanAll expansion contributed",
			scanInfo:          &ScanInfo{UseDefault: true, ScanAll: true},
			policyIdentifiers: BuildPolicyIdentifiers([]string{"allcontrols", "nsa", "mitre"}, apisv1.KindFramework),
			want:              []string{cachePath("allcontrols"), cachePath("nsa"), cachePath("mitre")},
		},
		{
			name:              "skips identifiers that cannot be turned into a cache path",
			scanInfo:          &ScanInfo{UseDefault: true},
			policyIdentifiers: BuildPolicyIdentifiers([]string{"../etc/passwd", "nsa"}, apisv1.KindFramework),
			want:              []string{cachePath("nsa")},
		},
		{
			name:              "without UseDefault nothing is resolved",
			scanInfo:          &ScanInfo{},
			policyIdentifiers: BuildPolicyIdentifiers([]string{"nsa"}, apisv1.KindFramework),
			want:              nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.scanInfo.setUseFrom(tt.policyIdentifiers)

			assert.Equal(t, tt.want, tt.scanInfo.UseFrom)
		})
	}
}

func TestSetUseArtifactsFrom(t *testing.T) {
	t.Run("directory whose name contains .json is kept as-is", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "my.json-artifacts")
		require.NoError(t, os.MkdirAll(dir, 0755))

		scanInfo := &ScanInfo{UseArtifactsFrom: dir}
		require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

		assert.Equal(t, dir, scanInfo.UseArtifactsFrom)
	})

	t.Run("a file path falls back to its parent directory", func(t *testing.T) {
		parent := t.TempDir()
		file := filepath.Join(parent, "controls-inputs.json")
		require.NoError(t, os.WriteFile(file, []byte(`{}`), 0600))

		scanInfo := &ScanInfo{UseArtifactsFrom: file}
		require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

		assert.Equal(t, parent, scanInfo.UseArtifactsFrom)
	})

	t.Run("bare filename without separator is left untouched", func(t *testing.T) {
		t.Chdir(t.TempDir()) // hermetic: behavior must not depend on the package dir contents

		scanInfo := &ScanInfo{UseArtifactsFrom: "controls-inputs.json"}
		require.Error(t, scanInfo.setUseArtifactsFrom(context.Background()))
		assert.Equal(t, "controls-inputs.json", scanInfo.UseArtifactsFrom)
	})

	t.Run("explicit current-directory file path falls back to .", func(t *testing.T) {
		t.Chdir(t.TempDir()) // hermetic: behavior must not depend on the package dir contents
		require.NoError(t, os.WriteFile("./controls-inputs.json", []byte(`{}`), 0600))

		scanInfo := &ScanInfo{UseArtifactsFrom: "./controls-inputs.json"}
		require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

		assert.Equal(t, ".", scanInfo.UseArtifactsFrom)
	})

	t.Run("nonexistent path is left untouched", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing")
		scanInfo := &ScanInfo{UseArtifactsFrom: path}
		require.Error(t, scanInfo.setUseArtifactsFrom(context.Background()))
		assert.Equal(t, path, scanInfo.UseArtifactsFrom)
	})
}

// A control scan reads the control from its file, a framework scan has no use for it.
func TestSetUseArtifactsFrom_ControlFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
		return path
	}
	control := write("c-0057.json", `{"name":"Privileged container","controlID":"C-0057","rules":[]}`)
	custom := write("custom.json", `{"name":"custom","controlID":"C-0057","controls":[{"controlID":"C-0057"}]}`)
	empty := write("empty.json", `{"name":"empty","controls":[]}`)
	other := write("other.json", `{"name":"not a policy"}`)

	for _, tc := range []struct {
		name          string
		frameworkScan bool
		want          []string
	}{
		{name: "framework scan", frameworkScan: true, want: []string{custom, empty}},
		{name: "control scan", want: []string{control, custom, empty, other}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scanInfo := &ScanInfo{UseArtifactsFrom: dir, FrameworkScan: tc.frameworkScan}
			require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

			assert.Equal(t, tc.want, scanInfo.UseFrom)
		})
	}
}

// TestInitDeduplicatesUseFrom covers the offline HTTP handler configuration, where UseDefault
// and UseArtifactsFrom both point at the local store: setUseFrom resolves a cache path per
// identifier and setUseArtifactsFrom then discovers the very same file by reading the directory.
// The local store is redirected at the temporary directory so both sources genuinely collide.
func TestInitDeduplicatesUseFrom(t *testing.T) {
	artifactsDir := t.TempDir()
	framework := []byte(`{"name":"nsa","controls":[]}`)
	require.NoError(t, os.WriteFile(filepath.Join(artifactsDir, "nsa.json"), framework, 0600))

	prevStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = artifactsDir
	t.Cleanup(func() { getter.DefaultLocalStore = prevStore })

	scanInfo := &ScanInfo{
		UseDefault:       true,
		UseArtifactsFrom: artifactsDir,
	}
	require.NoError(t, scanInfo.Init(context.Background(), BuildPolicyIdentifiers([]string{"nsa"}, apisv1.KindFramework)))

	assert.Equal(t, []string{filepath.Join(artifactsDir, "nsa.json")}, scanInfo.UseFrom)
}

func TestSplitNamespaceList(t *testing.T) {
	testCases := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"single", "ns-a", []string{"ns-a"}},
		{"multiple", "ns-a,ns-b,ns-c", []string{"ns-a", "ns-b", "ns-c"}},
		{"whitespace", "ns-a, ns-b ,ns-c", []string{"ns-a", "ns-b", "ns-c"}},
		{"empty entries dropped", "ns-a,,ns-b,", []string{"ns-a", "ns-b"}},
		{"only commas", ",,,", nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, splitNamespaceList(tc.in))
		})
	}
}

func TestScanInfoToScanMetadataNamespaces(t *testing.T) {
	t.Run("populates excluded namespaces", func(t *testing.T) {
		scanInfo := &ScanInfo{ExcludedNamespaces: "kube-system,kube-public"}
		md := scanInfoToScanMetadata(context.Background(), scanInfo, nil)
		assert.Equal(t, []string{"kube-system", "kube-public"}, md.ScanMetadata.ExcludedNamespaces)
		assert.Empty(t, md.ScanMetadata.IncludeNamespaces)
	})

	t.Run("populates included namespaces", func(t *testing.T) {
		scanInfo := &ScanInfo{IncludeNamespaces: "default,prod"}
		md := scanInfoToScanMetadata(context.Background(), scanInfo, nil)
		assert.Equal(t, []string{"default", "prod"}, md.ScanMetadata.IncludeNamespaces)
		assert.Empty(t, md.ScanMetadata.ExcludedNamespaces)
	})

	t.Run("empty when not set", func(t *testing.T) {
		scanInfo := &ScanInfo{}
		md := scanInfoToScanMetadata(context.Background(), scanInfo, nil)
		assert.Empty(t, md.ScanMetadata.ExcludedNamespaces)
		assert.Empty(t, md.ScanMetadata.IncludeNamespaces)
	})
}

func TestEvidenceFlagWarnings(t *testing.T) {
	cases := []struct {
		name     string
		scanInfo ScanInfo
		want     []string
	}{
		{
			name:     "no evidence, nothing to warn about",
			scanInfo: ScanInfo{Hide: true, EncryptionEnabled: true, OmitRawResources: true},
			want:     nil,
		},
		{
			name:     "evidence alone",
			scanInfo: ScanInfo{ShowEvidence: true},
			want:     nil,
		},
		{
			name:     "hide anonymizes the source paths lines are resolved from",
			scanInfo: ScanInfo{ShowEvidence: true, Hide: true},
			want:     []string{"--show-evidence cannot resolve line numbers with --hide: source paths are anonymized, so the manifests cannot be read"},
		},
		{
			name:     "encrypt does the same",
			scanInfo: ScanInfo{ShowEvidence: true, EncryptionEnabled: true},
			want:     []string{"--show-evidence cannot resolve line numbers with --encrypt: source paths are anonymized, so the manifests cannot be read"},
		},
		{
			name:     "omit-raw-resources still leaves values in the terminal",
			scanInfo: ScanInfo{ShowEvidence: true, OmitRawResources: true},
			want:     []string{"--show-evidence still prints field values read from the scanned resources, which --omit-raw-resources keeps out of the report"},
		},
		{
			name:     "both combinations warn independently",
			scanInfo: ScanInfo{ShowEvidence: true, Hide: true, OmitRawResources: true},
			want: []string{
				"--show-evidence cannot resolve line numbers with --hide: source paths are anonymized, so the manifests cannot be read",
				"--show-evidence still prints field values read from the scanned resources, which --omit-raw-resources keeps out of the report",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.scanInfo.EvidenceFlagWarnings())
		})
	}
}

func TestReadArtifactFile_OversizedFileRejected(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "") // empty falls back to DefaultMaxFileSize

	dir := t.TempDir()
	filePath := filepath.Join(dir, "oversized.json")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(DefaultMaxFileSize+1))
	require.NoError(t, f.Close())

	_, err = readArtifactFile(filePath)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrArtifactFileTooLarge)
}

func TestReadArtifactFile_NonRegularFileRejected(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		_, err := readArtifactFile("/dev/null")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrArtifactFileNotRegular)
	}
}

func TestReadArtifactFile_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	_, err := readArtifactFile(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrArtifactFileNotRegular)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestReadArtifactFile_MaxFileSizeEnvVar(t *testing.T) {
	t.Run("lower override", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "100")

		dir := t.TempDir()
		overLimitFile := filepath.Join(dir, "over.json")
		require.NoError(t, os.WriteFile(overLimitFile, make([]byte, 200), 0o600))

		_, err := readArtifactFile(overLimitFile)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrArtifactFileTooLarge)

		underLimitFile := filepath.Join(dir, "under.json")
		require.NoError(t, os.WriteFile(underLimitFile, make([]byte, 50), 0o600))

		data, err := readArtifactFile(underLimitFile)
		require.NoError(t, err)
		assert.Len(t, data, 50)
	})

	t.Run("higher override", func(t *testing.T) {
		raisedLimit := DefaultMaxFileSize + 1024
		t.Setenv(MaxFileSizeEnvVar, fmt.Sprintf("%d", raisedLimit))

		dir := t.TempDir()
		overDefaultFile := filepath.Join(dir, "over_default.json")
		f, err := os.OpenFile(overDefaultFile, os.O_CREATE|os.O_WRONLY, 0o600)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(DefaultMaxFileSize+100))
		require.NoError(t, f.Close())

		data, err := readArtifactFile(overDefaultFile)
		require.NoError(t, err)
		assert.Len(t, data, int(DefaultMaxFileSize+100))
	})
}

func TestSetUseArtifactsFrom_SkipsOversizedAndNonRegularFiles(t *testing.T) {
	t.Setenv(MaxFileSizeEnvVar, "") // empty falls back to DefaultMaxFileSize

	dir := t.TempDir()

	validFramework := `{"name":"custom-fw","controls":[]}`
	validFile := filepath.Join(dir, "framework.json")
	require.NoError(t, os.WriteFile(validFile, []byte(validFramework), 0o600))

	oversizedFramework := `{"name":"oversized-fw","controls":[]}`
	oversizedFile := filepath.Join(dir, "oversized.json")
	f, err := os.OpenFile(oversizedFile, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString(oversizedFramework)
	require.NoError(t, err)

	// Write trailing whitespace padding so the file contains syntactically valid JSON
	// exceeding DefaultMaxFileSize. This ensures it is rejected exclusively by the size
	// check in readArtifactFile rather than by JSON unmarshaling.
	padding := DefaultMaxFileSize + 1 - int64(len(oversizedFramework))
	chunk := bytes.Repeat([]byte(" "), 64*1024)
	for padding > 0 {
		toWrite := int64(len(chunk))
		if toWrite > padding {
			toWrite = padding
		}
		_, err = f.Write(chunk[:toWrite])
		require.NoError(t, err)
		padding -= toWrite
	}
	require.NoError(t, f.Close())

	subDir := filepath.Join(dir, "nested")
	require.NoError(t, os.Mkdir(subDir, 0o755))

	var devNullLink string
	if _, err := os.Stat("/dev/null"); err == nil {
		devNullLink = filepath.Join(dir, "dev_null.json")
		require.NoError(t, os.Symlink("/dev/null", devNullLink))
	}

	scanInfo := &ScanInfo{UseArtifactsFrom: dir}
	require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

	assert.Contains(t, scanInfo.UseFrom, validFile)
	assert.NotContains(t, scanInfo.UseFrom, oversizedFile)
	assert.NotContains(t, scanInfo.UseFrom, subDir)
	if devNullLink != "" {
		assert.NotContains(t, scanInfo.UseFrom, devNullLink)
	}

	// Verify that the oversized file is syntactically valid JSON by verifying it is
	// loaded when the file size limit is elevated past DefaultMaxFileSize.
	t.Run("oversized file is valid JSON when size limit is elevated", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, fmt.Sprintf("%d", DefaultMaxFileSize+1024*1024))
		elevatedScanInfo := &ScanInfo{UseArtifactsFrom: dir}
		require.NoError(t, elevatedScanInfo.setUseArtifactsFrom(context.Background()))
		assert.Contains(t, elevatedScanInfo.UseFrom, oversizedFile)
	})
}

func TestScanInfo_NilReceiverMethods(t *testing.T) {
	var scanInfo *ScanInfo

	assert.NotPanics(t, func() {
		assert.Equal(t, ContextCluster, scanInfo.GetScanningContext())
		assert.Equal(t, "", scanInfo.GetInputFiles())
		assert.Equal(t, []string{}, scanInfo.Formats())
		assert.Nil(t, scanInfo.EvidenceFlagWarnings())
		assert.Equal(t, "", scanInfo.GetKubeconfigPath())
		assert.Equal(t, k8sinterface.GetContextName(), scanInfo.GetClusterContextName())
		assert.Equal(t, DefaultGitCloneDepth, scanInfo.EffectiveGitCloneDepth())
		policy := scanInfo.GetWholeClusterPolicy()
		assert.NotEmpty(t, policy)
		scanInfo.Cleanup()
		scanInfo.AddCleanup(func() {})
	})
}

func TestAppendPolicyIdentifiers_TrimmingAndDeduplication(t *testing.T) {
	t.Run("trims surrounding whitespace and deduplicates case-insensitively", func(t *testing.T) {
		got := BuildPolicyIdentifiers([]string{"  nsa  ", "NSA", "mitre", "  MITRE  ", "C-0001", " c-0001 "}, apisv1.KindFramework)
		want := []PolicyIdentifier{
			{Kind: apisv1.KindFramework, Identifier: "nsa"},
			{Kind: apisv1.KindFramework, Identifier: "mitre"},
			{Kind: apisv1.KindFramework, Identifier: "C-0001"},
		}
		assert.Equal(t, want, got)
	})

	t.Run("skips empty and whitespace-only identifiers", func(t *testing.T) {
		got := BuildPolicyIdentifiers([]string{"", "   ", "nsa", "  ", ""}, apisv1.KindFramework)
		want := []PolicyIdentifier{
			{Kind: apisv1.KindFramework, Identifier: "nsa"},
		}
		assert.Equal(t, want, got)
	})

	t.Run("appends to existing identifiers without duplicates", func(t *testing.T) {
		existing := []PolicyIdentifier{
			{Kind: apisv1.KindFramework, Identifier: "nsa"},
		}
		got := AppendPolicyIdentifiers(existing, []string{"  NSA  ", "mitre"}, apisv1.KindFramework)
		want := []PolicyIdentifier{
			{Kind: apisv1.KindFramework, Identifier: "nsa"},
			{Kind: apisv1.KindFramework, Identifier: "mitre"},
		}
		assert.Equal(t, want, got)
	})
}

func TestSetUseArtifactsFrom_IgnoresNonFrameworkArtifacts(t *testing.T) {
	t.Run("excludes controls-inputs, attack-tracks, exceptions, and unrelated JSON objects from UseFrom", func(t *testing.T) {
		dir := t.TempDir()
		nsaPath := filepath.Join(dir, "nsa.json")
		require.NoError(t, os.WriteFile(nsaPath, []byte(`{"name":"nsa","controls":[]}`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, LocalControlInputsFilename), []byte(`{"allowedRegistries":["docker.io"]}`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, LocalAttackTracksFilename), []byte(`{"apiVersion":"kubescape.io/v1alpha1","kind":"AttackTrack"}`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, LocalExceptionsFilename), []byte(`[]`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "unrelated.json"), []byte(`{"foo":"bar"}`), 0o600))

		scanInfo := &ScanInfo{UseArtifactsFrom: dir}
		require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

		assert.Equal(t, []string{nsaPath}, scanInfo.UseFrom)
		assert.Equal(t, filepath.Join(dir, LocalControlInputsFilename), scanInfo.ControlsInputs)
		assert.Equal(t, filepath.Join(dir, LocalExceptionsFilename), scanInfo.UseExceptions)
		assert.Equal(t, filepath.Join(dir, LocalAttackTracksFilename), scanInfo.AttackTracks)
	})

	t.Run("directory with only config/attack-track artifacts leaves UseFrom empty", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, LocalControlInputsFilename), []byte(`{"allowedRegistries":["docker.io"]}`), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, LocalAttackTracksFilename), []byte(`{"kind":"AttackTrack"}`), 0o600))

		scanInfo := &ScanInfo{UseArtifactsFrom: dir}
		require.NoError(t, scanInfo.setUseArtifactsFrom(context.Background()))

		assert.Empty(t, scanInfo.UseFrom)
	})
}
