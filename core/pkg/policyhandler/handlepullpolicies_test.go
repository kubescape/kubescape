package policyhandler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/armosec/armoapi-go/identifiers"
	v1 "github.com/kubescape/backend/pkg/client/v1"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/mocks"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	FrameworkName = "framework-0006-0013"
)

var (
	CachedControlInputs = map[string][]string{
		"control1": {"input1", "input2"},
		"control2": {"input3", "input4"},
	}
	CachedExceptions = []armotypes.PostureExceptionPolicy{*mocks.MockExceptionAllKinds(&armotypes.PosturePolicy{FrameworkName: "nsa"})}
)

type ExceptionsGetterMock struct{}
type ControlsInputsGetterMock struct{}
type PolicyGetterMock struct{}
type nonPersistentPolicyGetterMock struct{ PolicyGetterMock }

func (mock *nonPersistentPolicyGetterMock) ShouldPersistPolicyArtifacts() bool {
	return false
}

func (mock *nonPersistentPolicyGetterMock) GetControl(name string) (*reporthandling.Control, error) {
	return &reporthandling.Control{ControlID: name}, nil
}

func (mock *ExceptionsGetterMock) GetExceptions(ctx context.Context, clusterName string) ([]armotypes.PostureExceptionPolicy, error) {
	return CachedExceptions, nil
}
func (mock *ControlsInputsGetterMock) GetControlsInputs(ctx context.Context, clusterName string) (map[string][]string, error) {
	return CachedControlInputs, nil
}
func (mock *PolicyGetterMock) GetControl(name string) (*reporthandling.Control, error) {
	return &reporthandling.Control{}, nil
}
func (mock *PolicyGetterMock) GetFramework(name string) (*reporthandling.Framework, error) {
	return mocks.MockFramework_0006_0013(), nil
}
func (mock *PolicyGetterMock) GetFrameworks() ([]reporthandling.Framework, error) {
	return []reporthandling.Framework{}, nil
}
func (mock *PolicyGetterMock) ListControls() ([]string, error) {
	return []string{}, nil
}
func (mock *PolicyGetterMock) ListFrameworks() ([]string, error) {
	return []string{}, nil
}

// Returns a PolicyHandler instance with the given clusterName.
func TestNewPolicyHandler_ClusterNameNotEmpty(t *testing.T) {
	clusterName := "test-cluster"
	policyHandler := NewPolicyHandler(clusterName)
	assert.NotNil(t, policyHandler)
	assert.Equal(t, clusterName, policyHandler.clusterName)
}

// Returns the same PolicyHandler instance if called multiple times.
func TestNewPolicyHandler_MultiplePoliciesWithSameClusterName(t *testing.T) {
	clusterName := "test-cluster"
	policyHandler1 := NewPolicyHandler(clusterName)
	policyHandler2 := NewPolicyHandler(clusterName)
	assert.Equal(t, policyHandler1, policyHandler2)
}

// TestNewPolicyHandler_DifferentClusterNameGetsFreshInstance guards against a
// regression where the process-wide singleton was reused unconditionally,
// regardless of the requested clusterName. getExceptions/getControlInputs
// fetch data scoped by policyHandler.clusterName, so a long-running caller
// that serves requests for more than one cluster/account in the same process
// (the httphandler HTTP service, via core/core/scan.go) would silently keep
// using whichever cluster's exceptions/control-inputs the *first* request
// happened to warm the cache with, for every later request regardless of
// what clusterName it actually asked for.
func TestNewPolicyHandler_DifferentClusterNameGetsFreshInstance(t *testing.T) {
	first := NewPolicyHandler("cluster-a")
	require.Equal(t, "cluster-a", first.clusterName)

	second := NewPolicyHandler("cluster-b")
	assert.Equal(t, "cluster-b", second.clusterName,
		"a different clusterName must produce an instance scoped to that cluster, not reuse the previous cluster's instance")
	assert.NotSame(t, first, second, "a different clusterName must not reuse the previous cluster's PolicyHandler")

	// Same clusterName as the most recent call must still reuse the
	// instance (the caching behavior this singleton exists to provide).
	third := NewPolicyHandler("cluster-b")
	assert.Same(t, second, third)
}

func TestCollectPolicies(t *testing.T) {
	testCases := []struct {
		name          string
		policyHandler *PolicyHandler
		policyIdent   []cautils.PolicyIdentifier
		scanInfo      *cautils.ScanInfo
		expectedError error
	}{
		{
			name:          "Unknown policy",
			policyHandler: NewPolicyHandler("test-cluster"),
			policyIdent:   []cautils.PolicyIdentifier{{Identifier: "NotExistingPolicy"}},
			scanInfo:      &cautils.ScanInfo{},
			expectedError: fmt.Errorf("unknown policy kind"),
		},
		{
			name:          "Collect Framework policy",
			policyHandler: NewPolicyHandler("test-cluster"),
			policyIdent:   []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: "Framework"}},
			scanInfo:      &cautils.ScanInfo{},
			expectedError: nil,
		},
		{
			name:          "Collect Control policy",
			policyHandler: NewPolicyHandler("test-cluster"),
			policyIdent:   []cautils.PolicyIdentifier{{Identifier: "", Kind: "Control"}},
			scanInfo:      &cautils.ScanInfo{},
			expectedError: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			getters := &cautils.Getters{
				PolicyGetter:         &PolicyGetterMock{},
				ExceptionsGetter:     &ExceptionsGetterMock{},
				ControlsInputsGetter: &ControlsInputsGetterMock{},
			}

			opaSessionObj, err := tc.policyHandler.CollectPolicies(ctx, tc.policyIdent, tc.scanInfo, getters)

			assert.Equal(t, tc.expectedError, err)
			assert.NotNil(t, opaSessionObj)
		})
	}
}

// Should return a deep copy of the input slice of reporthandling.Framework structs
func TestDeepCopyPolicies_ShouldReturnDeepCopyOfInputSlice(t *testing.T) {
	src := []reporthandling.Framework{
		{
			Controls: []reporthandling.Control{
				{
					ControlID: "c-0001",
				},
			},
		},
		{
			Controls: []reporthandling.Control{},
		},
	}

	// Act
	dst, err := deepCopyPolicies(src)

	// Assert
	assert.NoError(t, err)
	assert.NotNil(t, dst)
}

func TestDownloadScanPolicies(t *testing.T) {
	testCases := []struct {
		name           string
		policyHandler  *PolicyHandler
		policyIdent    []cautils.PolicyIdentifier
		scanInfo       *cautils.ScanInfo
		expectedError  error
		expectedResult []reporthandling.Framework
	}{
		{
			name:           "Unknown kind",
			policyHandler:  NewPolicyHandler("test-cluster"),
			policyIdent:    []cautils.PolicyIdentifier{{Identifier: "framework-0006-0013", Kind: "NotExistingKind"}},
			scanInfo:       &cautils.ScanInfo{},
			expectedError:  fmt.Errorf("unknown policy kind"),
			expectedResult: []reporthandling.Framework{},
		},
		{
			name:          "Kind Framework",
			policyHandler: NewPolicyHandler("test-cluster"),
			policyIdent:   []cautils.PolicyIdentifier{{Identifier: "framework-0006-0013", Kind: "Framework"}},
			scanInfo:      &cautils.ScanInfo{},
			expectedError: nil,
			expectedResult: []reporthandling.Framework{
				*mocks.MockFramework_0006_0013(),
			},
		},
		{
			name:          "Kind Control",
			policyHandler: NewPolicyHandler("test-cluster"),
			policyIdent:   []cautils.PolicyIdentifier{{Identifier: "control1", Kind: "Control"}},
			scanInfo:      &cautils.ScanInfo{},
			expectedError: nil,
			expectedResult: []reporthandling.Framework{
				{
					Controls: []reporthandling.Control{
						{
							ControlID: "",
						},
					},
				},
			},
		},
		{
			// Regression test: a ScanAll request appends all frameworks followed by all
			// controls into the same []PolicyIdentifier (see core/core/scan.go). Before the
			// fix, downloadScanPolicies used the *first* identifier's Kind for the whole
			// batch, so with Framework first it tried to download every control identifier
			// via GetFramework and failed with "framework '<control-id>' not found".
			name:          "Mixed Framework and Control identifiers",
			policyHandler: NewPolicyHandler("test-cluster"),
			policyIdent: []cautils.PolicyIdentifier{
				{Identifier: "framework-0006-0013", Kind: "Framework"},
				{Identifier: "control1", Kind: "Control"},
			},
			scanInfo:      &cautils.ScanInfo{},
			expectedError: nil,
			expectedResult: []reporthandling.Framework{
				*mocks.MockFramework_0006_0013(),
				{
					Controls: []reporthandling.Control{
						{
							ControlID: "",
						},
					},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			getters := &cautils.Getters{
				PolicyGetter:         &PolicyGetterMock{},
				ExceptionsGetter:     &ExceptionsGetterMock{},
				ControlsInputsGetter: &ControlsInputsGetterMock{},
			}

			frameworks, err := tc.policyHandler.downloadScanPolicies(ctx, tc.policyIdent, getters)

			assert.Equal(t, tc.expectedError, err)
			assert.Equal(t, tc.expectedResult, frameworks)
		})
	}
}

func TestGetExceptions(t *testing.T) {
	cachedExceptions := CachedExceptions
	policyHandler := NewPolicyHandler("test-cluster")
	getters := &cautils.Getters{
		ExceptionsGetter: &ExceptionsGetterMock{},
	}
	exceptions, err := policyHandler.getExceptions(context.TODO(), nil, getters)

	assert.NoError(t, err)
	assert.Equal(t, cachedExceptions, exceptions)
}

// recordingExceptionsGetter serves fixed exceptions and records each read.
type recordingExceptionsGetter struct {
	exceptions   []armotypes.PostureExceptionPolicy
	clusterNames []string
}

func (g *recordingExceptionsGetter) GetExceptions(_ context.Context, clusterName string) ([]armotypes.PostureExceptionPolicy, error) {
	g.clusterNames = append(g.clusterNames, clusterName)
	return g.exceptions, nil
}

type retryingExceptionsGetter struct {
	exception armotypes.PostureExceptionPolicy
	reads     int
}

func (g *retryingExceptionsGetter) GetExceptions(context.Context, string) ([]armotypes.PostureExceptionPolicy, error) {
	g.reads++
	if g.reads == 1 {
		return nil, errors.New("synthetic secondary source unavailable")
	}
	return []armotypes.PostureExceptionPolicy{g.exception}, nil
}

func TestGetExceptions_RetriesIncompleteMergedLoad(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "5m")

	handler := NewRequestScopedPolicyHandler("test-cluster-exception-retry")
	defer handler.Close()
	primary := &recordingExceptionsGetter{
		exceptions: []armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "primary-fixture"}}},
	}
	secondary := &retryingExceptionsGetter{
		exception: armotypes.PostureExceptionPolicy{PortalBase: armotypes.PortalBase{Name: "secondary-fixture"}},
	}
	getters := &cautils.Getters{ExceptionsGetter: getter.NewMergedExceptionsGetter(primary, secondary)}
	ctx := context.Background()

	for i, want := range []int{1, 2, 2} {
		got, err := handler.getExceptions(ctx, nil, getters)
		require.NoError(t, err)
		t.Logf("load %d: policies=%d secondary_reads=%d", i+1, len(got), secondary.reads)
		assert.Len(t, got, want)
		if len(got) == 2 {
			assert.Equal(t, "secondary-fixture", got[1].Name)
		}
	}
	assert.Equal(t, 2, secondary.reads)
	assert.Len(t, primary.clusterNames, 2)
}

// TestGetExceptions_CacheKeepsClusterExceptionsApart pins that exceptions cached
// by a scan that leaves the cluster's SecurityException CRDs out are not served
// to a scan that merges them, nor the other way round. Both scans share one
// handler when they resolve the same cluster name.
func TestGetExceptions_CacheKeepsClusterExceptionsApart(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "5m")

	const clusterName = "test-cluster"
	primaryException := armotypes.PostureExceptionPolicy{PortalBase: armotypes.PortalBase{Name: "from-primary"}}
	clusterException := func() armotypes.PostureExceptionPolicy {
		return armotypes.PostureExceptionPolicy{PortalBase: armotypes.PortalBase{
			Name:       "from-cluster",
			Attributes: map[string]any{"owner": "cluster-team"},
		}}
	}
	withoutCluster := []armotypes.PostureExceptionPolicy{primaryException}
	// Cached merged policies retain their source for scan-time precedence.
	mergedClusterException := clusterException()
	mergedClusterException.Attributes["kubescape.io/secondary-exception-source"] = true
	withCluster := []armotypes.PostureExceptionPolicy{primaryException, mergedClusterException}

	type scan struct {
		clusterScan bool
		want        []armotypes.PostureExceptionPolicy
	}
	fileScan := scan{clusterScan: false, want: withoutCluster}
	clusterScan := scan{clusterScan: true, want: withCluster}

	for name, tc := range map[string]struct {
		scans            []scan
		wantPrimaryReads int
		wantClusterReads int
	}{
		"file scan then cluster scan": {scans: []scan{fileScan, clusterScan}, wantPrimaryReads: 2, wantClusterReads: 1},
		"cluster scan then file scan": {scans: []scan{clusterScan, fileScan}, wantPrimaryReads: 2, wantClusterReads: 1},
		"repeated file scan":          {scans: []scan{fileScan, fileScan}, wantPrimaryReads: 1, wantClusterReads: 0},
		"repeated cluster scan":       {scans: []scan{clusterScan, clusterScan}, wantPrimaryReads: 1, wantClusterReads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			handler := NewRequestScopedPolicyHandler(clusterName)
			defer handler.Close()

			primary := &recordingExceptionsGetter{exceptions: withoutCluster}
			cluster := &recordingExceptionsGetter{exceptions: []armotypes.PostureExceptionPolicy{clusterException()}}

			for i, scan := range tc.scans {
				// Each scan builds its own getter, as core does.
				var secondary getter.IExceptionsGetter
				if scan.clusterScan {
					secondary = cluster
				}
				getters := &cautils.Getters{ExceptionsGetter: getter.NewMergedExceptionsGetter(primary, secondary)}

				exceptions, err := handler.getExceptions(context.Background(), nil, getters)
				require.NoError(t, err)
				assert.Equalf(t, scan.want, exceptions, "scan %d", i+1)
			}

			assert.Len(t, primary.clusterNames, tc.wantPrimaryReads)
			assert.Len(t, cluster.clusterNames, tc.wantClusterReads)
			assert.Equal(t, withoutCluster, primary.exceptions)
			assert.Equal(t, []armotypes.PostureExceptionPolicy{clusterException()}, cluster.exceptions)
			for _, got := range append(primary.clusterNames, cluster.clusterNames...) {
				assert.Equal(t, clusterName, got)
			}
		})
	}
}

func TestGetControlInputs(t *testing.T) {
	cachedControlInputs := CachedControlInputs
	policyHandler := NewPolicyHandler("test-cluster")
	getters := &cautils.Getters{
		ControlsInputsGetter: &ControlsInputsGetterMock{},
	}

	controlInputs, err := policyHandler.getControlInputs(context.TODO(), nil, getters)

	assert.NoError(t, err)
	assert.Equal(t, cachedControlInputs, controlInputs)
}

func TestCollectPolicies_ReplaysRunnerInputProvenanceFromCache(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "1m")
	handler := NewRequestScopedPolicyHandler("test-cluster")
	defer handler.Close()

	newScanInfo := func() *cautils.ScanInfo {
		return &cautils.ScanInfo{ScanContract: &reporthandlingv2.ScanContractMetadata{
			APIVersion:     "config.kubescape.io/v1alpha1",
			Contract:       "ci",
			DigestSchema:   "kubescape-scan-contract:v1",
			ContractDigest: "sha256:contract",
		}}
	}
	newGetters := func() *cautils.Getters {
		testdata := filepath.Join("..", "..", "cautils", "getter", "testdata")
		return &cautils.Getters{
			PolicyGetter:         &nonPersistentPolicyGetterMock{},
			ExceptionsGetter:     getter.NewLoadPolicy([]string{filepath.Join(testdata, "exceptions.json")}),
			ControlsInputsGetter: getter.NewLoadPolicy([]string{filepath.Join(testdata, "controls-inputs.json")}),
		}
	}
	identifiers := []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: apisv1.KindFramework}}

	first, err := handler.CollectPolicies(context.Background(), identifiers, newScanInfo(), newGetters())
	require.NoError(t, err)
	firstContract := first.Metadata.ScanMetadata.ScanContract
	require.NotNil(t, firstContract)
	require.Len(t, firstContract.RunnerInputs, 2)

	secondGetters := newGetters()
	second, err := handler.CollectPolicies(context.Background(), identifiers, newScanInfo(), secondGetters)
	require.NoError(t, err)
	secondContract := second.Metadata.ScanMetadata.ScanContract
	require.NotNil(t, secondContract)

	assert.Equal(t, firstContract.RunnerInputs, secondContract.RunnerInputs,
		"a cache hit must replay the file digests captured when the cached values were first consumed")
	assert.Equal(t, firstContract.EffectiveRunDigest, secondContract.EffectiveRunDigest)
	_, _, consumed := secondGetters.ExceptionsGetter.(getter.ConsumedFileDigester).ConsumedFileDigest()
	assert.False(t, consumed, "the second scan should receive exceptions from PolicyHandler's cache")
	_, _, consumed = secondGetters.ControlsInputsGetter.(getter.ConsumedFileDigester).ConsumedFileDigest()
	assert.False(t, consumed, "the second scan should receive control inputs from PolicyHandler's cache")
}

func TestDownloadScanPolicies_LocalCacheBypass(t *testing.T) {
	// Create a dummy control file
	tempFile := filepath.Join(t.TempDir(), "control1.json")
	err := os.WriteFile(tempFile, []byte(`{"controlID": "control1", "name": "mock-control"}`), 0600)
	assert.NoError(t, err)

	lp := getter.NewLoadPolicy([]string{tempFile})

	policyHandler := NewPolicyHandler("test-cluster-bypass")
	getters := &cautils.Getters{
		PolicyGetter: lp,
	}
	policyIdent := []cautils.PolicyIdentifier{{Identifier: "control1", Kind: "Control"}}

	// Mock the local cache directory
	cacheDir := t.TempDir()
	originalLocalStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = cacheDir
	defer func() { getter.DefaultLocalStore = originalLocalStore }()

	_, err = policyHandler.downloadScanPolicies(context.Background(), policyIdent, getters)
	assert.NoError(t, err)

	// Verify that the cache dir is empty (cache bypassed)
	files, err := os.ReadDir(cacheDir)
	assert.NoError(t, err)
	assert.Empty(t, files)
}

func TestGetScanPolicies_LocalSourceBypassesSharedCache(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "1h")
	policyHandler := NewRequestScopedPolicyHandler("local-source-cluster")
	defer policyHandler.Close()

	policyIdent := []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: "Framework"}}
	remoteGetters := &cautils.Getters{PolicyGetter: &PolicyGetterMock{}}

	remotePolicies, err := policyHandler.getScanPolicies(context.Background(), policyIdent, remoteGetters)
	require.NoError(t, err)
	require.NotEmpty(t, remotePolicies)

	localFramework := reporthandling.Framework{
		PortalBase: armotypes.PortalBase{Name: FrameworkName},
		Controls: []reporthandling.Control{
			{
				PortalBase: armotypes.PortalBase{Name: "local override"},
				ControlID:  "local-control",
			},
		},
	}
	localBytes, err := json.Marshal(localFramework)
	require.NoError(t, err)
	localPath := filepath.Join(t.TempDir(), "framework.json")
	require.NoError(t, os.WriteFile(localPath, localBytes, 0o600))

	localGetters := &cautils.Getters{PolicyGetter: getter.NewLoadPolicy([]string{localPath})}
	localPolicies, err := policyHandler.getScanPolicies(context.Background(), policyIdent, localGetters)
	require.NoError(t, err)
	require.Len(t, localPolicies, 1)
	require.Len(t, localPolicies[0].Controls, 1)
	assert.Equal(t, "local-control", localPolicies[0].Controls[0].ControlID,
		"an explicit local source must not be shadowed by a warm shared cache entry")

	remotePoliciesAgain, err := policyHandler.getScanPolicies(context.Background(), policyIdent, remoteGetters)
	require.NoError(t, err)
	require.Len(t, remotePoliciesAgain, len(remotePolicies))
	require.NotEmpty(t, remotePoliciesAgain[0].Controls)
	assert.Equal(t, remotePolicies[0].Controls[0].ControlID, remotePoliciesAgain[0].Controls[0].ControlID,
		"a local request must not replace the shared remote-policy cache")
	assert.NotEqual(t, "local-control", remotePoliciesAgain[0].Controls[0].ControlID)
}

func TestDownloadScanPolicies_NonPersistentSourcePreservesSharedFallback(t *testing.T) {
	cacheDir := t.TempDir()
	originalLocalStore := getter.DefaultLocalStore
	getter.DefaultLocalStore = cacheDir
	t.Cleanup(func() { getter.DefaultLocalStore = originalLocalStore })

	cachePath, err := getter.PolicyCachePath(FrameworkName)
	require.NoError(t, err)
	rollingFallback := []byte(`{"name":"rolling-fallback","controls":[{"controlID":"rolling-control"}]}`)
	require.NoError(t, os.WriteFile(cachePath, rollingFallback, 0o600))

	policyHandler := NewRequestScopedPolicyHandler("non-persistent-policy-source")
	t.Cleanup(policyHandler.Close)
	getters := &cautils.Getters{PolicyGetter: &nonPersistentPolicyGetterMock{}}
	policyIdent := []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: "Framework"}}

	frameworks, err := policyHandler.downloadScanPolicies(context.Background(), policyIdent, getters)
	require.NoError(t, err)
	require.NotEmpty(t, frameworks, "the requested policy must still be returned to the current scan")

	after, err := os.ReadFile(cachePath)
	require.NoError(t, err)
	require.Equal(t, rollingFallback, after,
		"a source without cache provenance must not replace the shared rolling fallback")

	const controlID = "control-from-non-persistent-source"
	controlCachePath, err := getter.PolicyCachePath(controlID)
	require.NoError(t, err)
	rollingControlFallback := []byte(`{"controlID":"rolling-control"}`)
	require.NoError(t, os.WriteFile(controlCachePath, rollingControlFallback, 0o600))

	controlIdentifiers := []cautils.PolicyIdentifier{{Identifier: controlID, Kind: "Control"}}
	controlFrameworks, err := policyHandler.downloadScanPolicies(context.Background(), controlIdentifiers, getters)
	require.NoError(t, err)
	require.Len(t, controlFrameworks, 1)
	require.Len(t, controlFrameworks[0].Controls, 1)
	require.Equal(t, controlID, controlFrameworks[0].Controls[0].ControlID,
		"the requested control must still be returned to the current scan")

	controlAfter, err := os.ReadFile(controlCachePath)
	require.NoError(t, err)
	require.Equal(t, rollingControlFallback, controlAfter,
		"a non-persistent control source must not replace the shared rolling fallback")
}

type ControlsInputsGetterEmptyMock struct{}

func (mock *ControlsInputsGetterEmptyMock) GetControlsInputs(ctx context.Context, clusterName string) (map[string][]string, error) {
	return nil, nil
}

func TestGetControlInputs_EmptyReturnsErrorNotCached(t *testing.T) {
	t.Setenv("POLICIES_CACHE_TTL", "10")
	policyHandler := NewRequestScopedPolicyHandler("test-cluster")
	defer policyHandler.Close()
	getters := &cautils.Getters{
		ControlsInputsGetter: &ControlsInputsGetterEmptyMock{},
	}

	controlInputs, err := policyHandler.getControlInputs(context.TODO(), nil, getters)

	assert.Error(t, err)
	assert.Nil(t, controlInputs)

	_, cacheHit := policyHandler.cachedControlInputs.Get()
	assert.False(t, cacheHit, "empty control inputs should not be cached")
}

func TestGetControlInputs_NonNilResultIsCached(t *testing.T) {
	t.Setenv("POLICIES_CACHE_TTL", "10")
	policyHandler := NewRequestScopedPolicyHandler("test-cluster")
	defer policyHandler.Close()
	getters := &cautils.Getters{
		ControlsInputsGetter: &ControlsInputsGetterMock{},
	}

	controlInputs, err := policyHandler.getControlInputs(context.TODO(), nil, getters)

	assert.NoError(t, err)
	assert.Equal(t, CachedControlInputs, controlInputs)

	_, cacheHit := policyHandler.cachedControlInputs.Get()
	assert.True(t, cacheHit, "non-nil control inputs should be cached")
}

// TestPolicyCacheKeysBySource pins that the exceptions and control-input
// caches only serve an entry to the source that produced it, and that a
// source which fails to load is never cached.
func TestPolicyCacheKeysBySource(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "5m")
	dir := t.TempDir()
	writeFile := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	exceptionsFile := writeFile("exceptions.json", `[{"name":"from-file","posturePolicies":[{"controlID":"C-0001"}]}]`)
	inputsFile := writeFile("controls-inputs.json", `{"from-file":["value"]}`)
	missing := filepath.Join(dir, "missing.json")

	t.Run("exceptions from another getter type", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()

		fromFile, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: getter.NewLoadPolicy([]string{exceptionsFile})})
		require.NoError(t, err)
		require.Len(t, fromFile, 1)
		assert.Equal(t, "from-file", fromFile[0].Name)

		fromMock, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: &ExceptionsGetterMock{}})
		require.NoError(t, err)
		assert.Equal(t, CachedExceptions, fromMock)
	})

	t.Run("control inputs from another getter type", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()

		fromFile, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: getter.NewLoadPolicy([]string{inputsFile})})
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"from-file": {"value"}}, fromFile)

		fromMock, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: &ControlsInputsGetterMock{}})
		require.NoError(t, err)
		assert.Equal(t, CachedControlInputs, fromMock)
	})

	t.Run("same getter type with different sources", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		v1, v1Again, v2 := &versionedGetter{version: "v1"}, &versionedGetter{version: "v1"}, &versionedGetter{version: "v2"}
		scan := func(g *versionedGetter) ([]armotypes.PostureExceptionPolicy, map[string][]string) {
			exceptions, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: g})
			require.NoError(t, err)
			inputs, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: g})
			require.NoError(t, err)
			return exceptions, inputs
		}

		scan(v1)
		exceptions, inputs := scan(v2)
		assert.Equal(t, "v2", exceptions[0].Name)
		assert.Equal(t, map[string][]string{"version": {"v2"}}, inputs)
		assert.Equal(t, 2, v2.reads)

		exceptions, inputs = scan(v1Again)
		assert.Equal(t, "v1", exceptions[0].Name)
		assert.Equal(t, map[string][]string{"version": {"v1"}}, inputs)
		_, _ = scan(v1Again)
		assert.Equal(t, 2, v1Again.reads, "a repeated source should be served from the cache")
	})

	t.Run("file changed at the same path", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		path := writeFile("changing-inputs.json", `{"k":["before"]}`)

		before, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: getter.NewLoadPolicy([]string{path})})
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"k": {"before"}}, before)

		writeFile("changing-inputs.json", `{"k":["after"]}`)
		after, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: getter.NewLoadPolicy([]string{path})})
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"k": {"after"}}, after)
	})

	t.Run("same contents at different paths", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		first := getter.NewLoadPolicy([]string{writeFile("body-1.json", `[{"name":"same-body","posturePolicies":[{"controlID":"C-0001"}]}]`)})
		second := getter.NewLoadPolicy([]string{writeFile("body-2.json", `[{"name":"same-body","posturePolicies":[{"controlID":"C-0001"}]}]`)})
		different := getter.NewLoadPolicy([]string{writeFile("body-3.json", `[{"name":"other-body","posturePolicies":[{"controlID":"C-0001"}]}]`)})

		_, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: first})
		require.NoError(t, err)
		reused, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: second})
		require.NoError(t, err)
		require.Len(t, reused, 1)
		assert.Equal(t, "same-body", reused[0].Name)
		_, _, read := second.ConsumedFileDigest()
		assert.False(t, read, "identical contents should be served from the cache")

		other, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: different})
		require.NoError(t, err)
		require.Len(t, other, 1)
		assert.Equal(t, "other-body", other[0].Name)
	})

	t.Run("load that cannot say what it read is not cached", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		unidentified := &unidentifiedLoadGetter{}

		exceptions, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: unidentified})
		require.NoError(t, err)
		inputs, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: unidentified})
		require.NoError(t, err)

		require.Len(t, exceptions, 1)
		assert.Equal(t, "unidentified", exceptions[0].Name)
		assert.Equal(t, map[string][]string{"k": {"v"}}, inputs)
		_, cached := handler.cachedExceptions.Get()
		assert.False(t, cached)
		_, cached = handler.cachedControlInputs.Get()
		assert.False(t, cached)
	})

	t.Run("file changed between hashing and loading", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		path := writeFile("flipping.json", `[{"name":"a","posturePolicies":[{"controlID":"C-0001"}]}]`)
		other := writeFile("other.json", `[{"name":"other","posturePolicies":[{"controlID":"C-0001"}]}]`)
		getExceptions := func(g getter.IExceptionsGetter) []armotypes.PostureExceptionPolicy {
			exceptions, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: g})
			require.NoError(t, err)
			require.Len(t, exceptions, 1)
			return exceptions
		}

		// An entry for another file makes the next scan hash its own file (A).
		getExceptions(getter.NewLoadPolicy([]string{other}))
		// The file then holds B while it is loaded, and A again afterwards.
		flipping := &rewritingLoadPolicy{LoadPolicy: getter.NewLoadPolicy([]string{path}), path: path, during: `[{"name":"b","posturePolicies":[{"controlID":"C-0001"}]}]`, after: `[{"name":"a","posturePolicies":[{"controlID":"C-0001"}]}]`}
		assert.Equal(t, "b", getExceptions(flipping)[0].Name)

		// B was cached as B: a scan of B is served from the cache, and a scan
		// of A is not served B.
		withB := getter.NewLoadPolicy([]string{writeFile("holds-b.json", `[{"name":"b","posturePolicies":[{"controlID":"C-0001"}]}]`)})
		assert.Equal(t, "b", getExceptions(withB)[0].Name)
		_, _, read := withB.ConsumedFileDigest()
		assert.False(t, read, "a scan of B should be served what was cached for B")
		assert.Equal(t, "a", getExceptions(getter.NewLoadPolicy([]string{path}))[0].Name)
	})

	t.Run("caching disabled computes no source", func(t *testing.T) {
		t.Setenv(PoliciesCacheTtlEnvVar, "0")
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		counting := &countingSourceGetter{}

		for range 2 {
			exceptions, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: counting})
			require.NoError(t, err)
			require.Len(t, exceptions, 1)
			inputs, err := handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: counting})
			require.NoError(t, err)
			assert.Equal(t, map[string][]string{"k": {"v"}}, inputs)
		}
		assert.Zero(t, counting.sources)
		assert.Equal(t, 4, counting.reads)
	})

	t.Run("caching enabled reuses a counted source", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		counting := &countingSourceGetter{}

		for range 2 {
			_, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: counting})
			require.NoError(t, err)
			_, err = handler.getControlInputs(context.Background(), nil, &cautils.Getters{ControlsInputsGetter: counting})
			require.NoError(t, err)
		}
		assert.Positive(t, counting.sources)
		assert.Equal(t, 2, counting.reads, "the second scan should be served from the cache")
	})

	t.Run("KS Cloud accounts", func(t *testing.T) {
		requests := map[string]int{}
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			account := r.URL.Query().Get("customerGUID")
			mu.Lock()
			requests[account]++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "exception-of-" + account}}})
		}))
		defer server.Close()
		adapter := func(account string) *getter.KSCloudAPIAdapter {
			api, err := v1.NewKSCloudAPI(server.URL, "", account, "access-key")
			require.NoError(t, err)
			return &getter.KSCloudAPIAdapter{KSCloudAPI: api}
		}
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		scan := func(account string) string {
			exceptions, err := handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: adapter(account)})
			require.NoError(t, err)
			require.Len(t, exceptions, 1)
			return exceptions[0].Name
		}

		assert.Equal(t, "exception-of-account-a", scan("account-a"))
		assert.Equal(t, "exception-of-account-a", scan("account-a"))
		assert.Equal(t, "exception-of-account-b", scan("account-b"))
		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, map[string]int{"account-a": 1, "account-b": 1}, requests, "the same account reuses the cache, another account does not")
	})

	t.Run("missing file is not cached", func(t *testing.T) {
		handler := NewRequestScopedPolicyHandler("test-cluster")
		defer handler.Close()
		missingGetters := &cautils.Getters{
			ExceptionsGetter:     getter.NewLoadPolicy([]string{missing}),
			ControlsInputsGetter: getter.NewLoadPolicy([]string{missing}),
		}

		_, err := handler.getExceptions(context.Background(), nil, missingGetters)
		require.Error(t, err)
		_, err = handler.getControlInputs(context.Background(), nil, missingGetters)
		require.Error(t, err)
		_, cached := handler.cachedExceptions.Get()
		assert.False(t, cached)
		_, cached = handler.cachedControlInputs.Get()
		assert.False(t, cached)

		// The same missing source still fails rather than reusing another entry.
		_, err = handler.getExceptions(context.Background(), nil, &cautils.Getters{ExceptionsGetter: getter.NewLoadPolicy([]string{exceptionsFile})})
		require.NoError(t, err)
		_, err = handler.getExceptions(context.Background(), nil, missingGetters)
		assert.Error(t, err)
	})
}

// versionedGetter is one getter type that can read different sources, as a
// release getter pinned to different versions does.
type versionedGetter struct {
	version string
	reads   int
}

func (g *versionedGetter) CacheSource() string { return "versioned:" + g.version }

func (g *versionedGetter) GetExceptions(context.Context, string) ([]armotypes.PostureExceptionPolicy, error) {
	g.reads++
	return []armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: g.version}}}, nil
}

func (g *versionedGetter) GetControlsInputs(context.Context, string) (map[string][]string, error) {
	g.reads++
	return map[string][]string{"version": {g.version}}, nil
}

// TestPolicyCacheProvenanceNamesTheCurrentFile pins that when two files with
// the same contents share a cache entry, each scan's runner input names its
// own file, and replaying it does not change the cached entry.
func TestPolicyCacheProvenanceNamesTheCurrentFile(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "5m")
	// Provenance only records paths inside the working directory.
	dir, err := os.MkdirTemp(".", "cache-provenance-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	exceptionsA := write("exceptions-a.json", `[{"name":"shared","posturePolicies":[{"controlID":"C-0001"}]}]`)
	exceptionsB := write("exceptions-b.json", `[{"name":"shared","posturePolicies":[{"controlID":"C-0001"}]}]`)
	inputsA := write("controls-inputs-a.json", `{"k":["shared"]}`)
	inputsB := write("controls-inputs-b.json", `{"k":["shared"]}`)
	newScanInfo := func() *cautils.ScanInfo {
		return &cautils.ScanInfo{ScanContract: &reporthandlingv2.ScanContractMetadata{Contract: "ci"}}
	}
	inputsByRole := func(scanInfo *cautils.ScanInfo) map[string]reporthandlingv2.ScanContractRunnerInput {
		out := map[string]reporthandlingv2.ScanContractRunnerInput{}
		for _, input := range scanInfo.ScanContract.RunnerInputs {
			out[input.Role] = input
		}
		return out
	}
	handler := NewRequestScopedPolicyHandler("test-cluster")
	defer handler.Close()
	scan := func(exceptionsPath, inputsPath string) (*cautils.ScanInfo, *cautils.Getters) {
		scanInfo := newScanInfo()
		getters := &cautils.Getters{
			ExceptionsGetter:     getter.NewLoadPolicy([]string{exceptionsPath}),
			ControlsInputsGetter: getter.NewLoadPolicy([]string{inputsPath}),
		}
		exceptions, err := handler.getExceptions(context.Background(), scanInfo, getters)
		require.NoError(t, err)
		require.Len(t, exceptions, 1)
		assert.Equal(t, "shared", exceptions[0].Name)
		inputs, err := handler.getControlInputs(context.Background(), scanInfo, getters)
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"k": {"shared"}}, inputs)
		return scanInfo, getters
	}

	first, _ := scan(exceptionsA, inputsA)
	firstInputs := inputsByRole(first)
	second, secondGetters := scan(exceptionsB, inputsB)
	secondInputs := inputsByRole(second)

	for _, g := range []any{secondGetters.ExceptionsGetter, secondGetters.ControlsInputsGetter} {
		_, _, read := g.(getter.ConsumedFileDigester).ConsumedFileDigest()
		assert.False(t, read, "the second scan should be served from the cache")
	}
	for role, files := range map[string][2]string{
		"exceptions":     {exceptionsA, exceptionsB},
		"controlsConfig": {inputsA, inputsB},
	} {
		assert.Equal(t, filepath.ToSlash(filepath.Clean(files[0])), firstInputs[role].Source, role)
		assert.Equal(t, filepath.ToSlash(filepath.Clean(files[1])), secondInputs[role].Source, role)
		assert.Equal(t, firstInputs[role].Digest, secondInputs[role].Digest, role)
		assert.NotEmpty(t, secondInputs[role].Digest, role)
	}
	assert.Equal(t, firstInputs, inputsByRole(first), "the first scan's provenance is unchanged")
	cachedExceptions, ok := handler.cachedExceptions.Get()
	require.True(t, ok)
	assert.Equal(t, firstInputs["exceptions"], cachedExceptions.runnerInput, "the cached entry is unchanged")
	cachedInputs, ok := handler.cachedControlInputs.Get()
	require.True(t, ok)
	assert.Equal(t, firstInputs["controlsConfig"], cachedInputs.runnerInput, "the cached entry is unchanged")
}

// unidentifiedLoadGetter loads values but cannot say what it read.
type unidentifiedLoadGetter struct{}

func (g *unidentifiedLoadGetter) LoadedCacheSource() (string, bool) { return "", false }

func (g *unidentifiedLoadGetter) GetExceptions(context.Context, string) ([]armotypes.PostureExceptionPolicy, error) {
	return []armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "unidentified"}}}, nil
}

func (g *unidentifiedLoadGetter) GetControlsInputs(context.Context, string) (map[string][]string, error) {
	return map[string][]string{"k": {"v"}}, nil
}

// countingSourceGetter counts how often its source is computed and its
// values are read.
type countingSourceGetter struct{ sources, reads int }

func (g *countingSourceGetter) CacheSource() string {
	g.sources++
	return "counting"
}

func (g *countingSourceGetter) GetExceptions(context.Context, string) ([]armotypes.PostureExceptionPolicy, error) {
	g.reads++
	return []armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "counted"}}}, nil
}

func (g *countingSourceGetter) GetControlsInputs(context.Context, string) (map[string][]string, error) {
	g.reads++
	return map[string][]string{"k": {"v"}}, nil
}

// rewritingLoadPolicy writes during to its file just before loading it and
// after just after, like a file edited while a scan reads it.
type rewritingLoadPolicy struct {
	*getter.LoadPolicy
	path, during, after string
}

func (g *rewritingLoadPolicy) GetExceptions(ctx context.Context, clusterName string) ([]armotypes.PostureExceptionPolicy, error) {
	if err := os.WriteFile(g.path, []byte(g.during), 0o600); err != nil {
		return nil, err
	}
	defer func() { _ = os.WriteFile(g.path, []byte(g.after), 0o600) }()
	return g.LoadPolicy.GetExceptions(ctx, clusterName)
}

type DynamicPolicyGetterMock struct{}

func (mock *DynamicPolicyGetterMock) GetControl(name string) (*reporthandling.Control, error) {
	return &reporthandling.Control{}, nil
}

func (mock *DynamicPolicyGetterMock) GetFramework(name string) (*reporthandling.Framework, error) {
	return &reporthandling.Framework{
		PortalBase: armotypes.PortalBase{
			Name: name,
		},
		Controls: []reporthandling.Control{{
			PortalBase: armotypes.PortalBase{
				Name: "control-mock",
			},
		}},
	}, nil
}

func (mock *DynamicPolicyGetterMock) GetFrameworks() ([]reporthandling.Framework, error) {
	return nil, nil
}

func (mock *DynamicPolicyGetterMock) ListControls() ([]string, error) {
	return nil, nil
}

func (mock *DynamicPolicyGetterMock) ListFrameworks() ([]string, error) {
	return nil, nil
}

func TestGetScanPolicies_ConcurrentDifferentFrameworksAtomicCache(t *testing.T) {
	policyHandler := NewRequestScopedPolicyHandler("test-cluster-atomic")
	defer policyHandler.Close()

	getters := &cautils.Getters{
		PolicyGetter: &DynamicPolicyGetterMock{},
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	goroutines := 20

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			frameworkName := fmt.Sprintf("framework-%d", idx%3)
			policyIdent := []cautils.PolicyIdentifier{{Identifier: frameworkName, Kind: "Framework"}}
			res, err := policyHandler.getScanPolicies(ctx, policyIdent, getters)
			assert.NoError(t, err)
			require.NotEmpty(t, res)
			assert.Equal(t, frameworkName, res[0].Name)
		}(i)
	}

	wg.Wait()
}

func TestPolicyHandler_NilReceiverSafety(t *testing.T) {
	var ph *PolicyHandler
	assert.NotPanics(t, func() {
		ph.Close()
	})

	session, err := ph.CollectPolicies(context.Background(), nil, nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "policy handler is nil")
	assert.Nil(t, session)
}

func TestCollectPolicies_NilScanInfo(t *testing.T) {
	handler := NewRequestScopedPolicyHandler("test-cluster-nil-scaninfo")
	defer handler.Close()

	getters := &cautils.Getters{
		PolicyGetter:         &DynamicPolicyGetterMock{},
		ExceptionsGetter:     &countingSourceGetter{},
		ControlsInputsGetter: &countingSourceGetter{},
	}

	var session *cautils.OPASessionObj
	var err error
	require.NotPanics(t, func() {
		session, err = handler.CollectPolicies(
			context.Background(),
			[]cautils.PolicyIdentifier{{Identifier: "NSA", Kind: "Framework"}},
			nil,
			getters,
		)
	})
	require.NoError(t, err)
	require.NotNil(t, session)
	assert.Len(t, session.Policies, 1)
}

func TestPolicyCache_ClonesExceptionsAndControlInputs(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "5m")

	handler := NewRequestScopedPolicyHandler("test-cluster-clone")
	defer handler.Close()

	// Ensure the getter returns a slice with spare capacity, matching append/json.Unmarshal.
	reason := "initial-reason"
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	spareCap := make([]armotypes.PostureExceptionPolicy, 1, 4)
	spareCap[0] = armotypes.PostureExceptionPolicy{
		PortalBase: armotypes.PortalBase{
			Name: "cached-ex",
			Attributes: map[string]any{
				"origin": "cached",
				"nested": map[string]any{"owner": "original"},
				"tags":   []any{"alpha"},
			},
		},
		Reason:         &reason,
		ExpirationDate: &exp,
		Resources: []identifiers.PortalDesignator{{
			DesignatorType: identifiers.DesignatorAttributes,
			Attributes:     map[string]string{"namespace": "default"},
		}},
	}

	exFile := filepath.Join(t.TempDir(), "exceptions.json")
	rawEx, err := json.Marshal(spareCap)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(exFile, rawEx, 0o600))

	ctrlFile := filepath.Join(t.TempDir(), "controls-inputs.json")
	require.NoError(t, os.WriteFile(ctrlFile, []byte(`{"k":["v"]}`), 0o600))

	getters := &cautils.Getters{
		ExceptionsGetter:     getter.NewLoadPolicy([]string{exFile}),
		ControlsInputsGetter: getter.NewLoadPolicy([]string{ctrlFile}),
	}

	// Concurrent callers mutating returned slices/maps (e.g. OPAProcessor.updateResults
	// appending inline exceptions or tagging audit attributes) must neither race nor
	// contaminate subsequent scans.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ex, gErr := handler.getExceptions(context.Background(), nil, getters)
			require.NoError(t, gErr)
			require.Len(t, ex, 1)
			assert.Equal(t, "cached-ex", ex[0].Name)
			assert.Equal(t, "cached", ex[0].Attributes["origin"])
			assert.Equal(t, "default", ex[0].Resources[0].Attributes["namespace"])

			// Mutate returned slice backing array, nested attributes, and pointer fields.
			ex[0].Attributes["origin"] = fmt.Sprintf("mutated-%d", idx)
			ex[0].Attributes["nested"].(map[string]any)["owner"] = "mutated"
			ex[0].Attributes["tags"].([]any)[0] = "mutated"
			*ex[0].Reason = "mutated-reason"
			*ex[0].ExpirationDate = exp.Add(time.Hour)
			ex[0].Resources[0].Attributes["namespace"] = "mutated"
			_ = append(ex, armotypes.PostureExceptionPolicy{PortalBase: armotypes.PortalBase{Name: "inline-leak"}})

			inputs, iErr := handler.getControlInputs(context.Background(), nil, getters)
			require.NoError(t, iErr)
			assert.Equal(t, []string{"v"}, inputs["k"])
			inputs["k"][0] = "mutated"
			inputs["extra"] = []string{"leak"}
		}(i)
	}
	wg.Wait()

	finalEx, err := handler.getExceptions(context.Background(), nil, getters)
	require.NoError(t, err)
	require.Len(t, finalEx, 1)
	assert.Equal(t, "cached", finalEx[0].Attributes["origin"])
	assert.Equal(t, "original", finalEx[0].Attributes["nested"].(map[string]any)["owner"])
	assert.Equal(t, "alpha", finalEx[0].Attributes["tags"].([]any)[0])
	require.NotNil(t, finalEx[0].Reason)
	assert.Equal(t, reason, *finalEx[0].Reason)
	require.NotNil(t, finalEx[0].ExpirationDate)
	assert.True(t, exp.Equal(*finalEx[0].ExpirationDate))
	assert.Equal(t, "default", finalEx[0].Resources[0].Attributes["namespace"])

	finalInputs, err := handler.getControlInputs(context.Background(), nil, getters)
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{"k": {"v"}}, finalInputs)
}

type countingPolicyGetter struct {
	nonPersistentPolicyGetterMock
	mu        sync.Mutex
	downloads int
	build     func() *reporthandling.Framework
}

func (g *countingPolicyGetter) GetFramework(string) (*reporthandling.Framework, error) {
	g.mu.Lock()
	g.downloads++
	g.mu.Unlock()
	return g.build(), nil
}

func (g *countingPolicyGetter) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.downloads
}

func TestPolicyCache_ClonesCachedPolicies(t *testing.T) {
	policyIdent := []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: apisv1.KindFramework}}
	newGetters := func(pg getter.IPolicyGetter) *cautils.Getters {
		return &cautils.Getters{
			PolicyGetter:         pg,
			ExceptionsGetter:     &ExceptionsGetterMock{},
			ControlsInputsGetter: &ControlsInputsGetterMock{},
		}
	}
	newFramework := func() *reporthandling.Framework {
		return &reporthandling.Framework{
			PortalBase: armotypes.PortalBase{Name: FrameworkName},
			Controls: []reporthandling.Control{{
				PortalBase: armotypes.PortalBase{
					Name: "initial-control",
					Attributes: map[string]any{
						"origin": "cached",
						"nested": map[string]any{"owner": "original"},
					},
				},
				ControlID: "C-0001",
			}},
		}
	}

	t.Run("cache-miss mutation does not corrupt cached policy", func(t *testing.T) {
		t.Setenv(PoliciesCacheTtlEnvVar, "5m")
		handler := NewRequestScopedPolicyHandler("test-cluster-policy-clone")
		defer handler.Close()

		pg := &countingPolicyGetter{build: newFramework}
		getters := newGetters(pg)

		first, err := handler.CollectPolicies(context.Background(), policyIdent, nil, getters)
		require.NoError(t, err)
		require.Len(t, first.Policies, 1)
		require.Len(t, first.Policies[0].Controls, 1)

		// Mutate the cache-miss result in place across top-level, nested, and slice fields.
		first.Policies[0].Name = "mutated-framework"
		first.Policies[0].Controls[0].Name = "mutated-control"
		first.Policies[0].Controls[0].Attributes["origin"] = "mutated"
		first.Policies[0].Controls[0].Attributes["nested"].(map[string]any)["owner"] = "mutated"
		first.Policies[0].Controls = nil

		second, err := handler.CollectPolicies(context.Background(), policyIdent, nil, getters)
		require.NoError(t, err)
		require.Len(t, second.Policies, 1)

		fw := second.Policies[0]
		ctrlName := ""
		origin := any(nil)
		owner := any(nil)
		if len(fw.Controls) > 0 {
			ctrlName = fw.Controls[0].Name
			origin = fw.Controls[0].Attributes["origin"]
			if nested, ok := fw.Controls[0].Attributes["nested"].(map[string]any); ok {
				owner = nested["owner"]
			}
		}
		t.Logf("downloads=%d framework=%q controls=%d control_name=%q origin=%v owner=%v",
			pg.count(), fw.Name, len(fw.Controls), ctrlName, origin, owner)

		assert.Equal(t, 1, pg.count())
		assert.Equal(t, FrameworkName, fw.Name)
		require.Len(t, fw.Controls, 1)
		assert.Equal(t, "initial-control", fw.Controls[0].Name)
		assert.Equal(t, "cached", fw.Controls[0].Attributes["origin"])
		assert.Equal(t, "original", fw.Controls[0].Attributes["nested"].(map[string]any)["owner"])
	})

	t.Run("concurrent mutations do not contaminate cached policy", func(t *testing.T) {
		t.Setenv(PoliciesCacheTtlEnvVar, "5m")
		handler := NewRequestScopedPolicyHandler("test-cluster-policy-clone-concurrent")
		defer handler.Close()

		pg := &countingPolicyGetter{build: newFramework}
		getters := newGetters(pg)

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				session, err := handler.CollectPolicies(context.Background(), policyIdent, nil, getters)
				require.NoError(t, err)
				require.Len(t, session.Policies, 1)
				require.Len(t, session.Policies[0].Controls, 1)
				session.Policies[0].Name = fmt.Sprintf("mutated-%d", idx)
				session.Policies[0].Controls[0].Attributes["origin"] = "mutated"
				session.Policies[0].Controls[0].Attributes["nested"].(map[string]any)["owner"] = "mutated"
			}(i)
		}
		wg.Wait()

		final, err := handler.CollectPolicies(context.Background(), policyIdent, nil, getters)
		require.NoError(t, err)
		require.Len(t, final.Policies, 1)
		require.Len(t, final.Policies[0].Controls, 1)
		assert.Equal(t, FrameworkName, final.Policies[0].Name)
		assert.Equal(t, "cached", final.Policies[0].Controls[0].Attributes["origin"])
		assert.Equal(t, "original", final.Policies[0].Controls[0].Attributes["nested"].(map[string]any)["owner"])
	})

	t.Run("unmarshalable policy skips cache without failing scan", func(t *testing.T) {
		t.Setenv(PoliciesCacheTtlEnvVar, "5m")
		handler := NewRequestScopedPolicyHandler("test-cluster-policy-unmarshalable")
		defer handler.Close()

		pg := &countingPolicyGetter{build: func() *reporthandling.Framework {
			fw := newFramework()
			fw.Controls[0].Attributes["bad"] = func() {}
			return fw
		}}
		getters := newGetters(pg)

		first, err := handler.CollectPolicies(context.Background(), policyIdent, nil, getters)
		require.NoError(t, err)
		require.Len(t, first.Policies, 1)

		_, cached := handler.cachedPolicies.Get()
		assert.False(t, cached)

		second, err := handler.CollectPolicies(context.Background(), policyIdent, nil, getters)
		require.NoError(t, err)
		require.Len(t, second.Policies, 1)
		assert.Equal(t, 2, pg.count())
	})
}

func TestCollectPolicies_ExcludeCustomControlBeforePackageValidation(t *testing.T) {
	const denyBody = `deny[{"alertMessage": msg}] { msg := "finding" }`

	writeCustomCollection := func(t *testing.T) (dir string, wrongFile string, wrongDirRego string) {
		t.Helper()
		dir = t.TempDir()

		wrongFile = filepath.Join(dir, "wrong-pkg.rego")
		require.NoError(t, os.WriteFile(wrongFile, []byte("package mycompany.rules\n\n"+denyBody), 0o600))

		validFile := filepath.Join(dir, "valid-pkg.rego")
		require.NoError(t, os.WriteFile(validFile, []byte("package armo_builtins\n\n"+denyBody), 0o600))

		ruleDir := filepath.Join(dir, "wrong-dir")
		require.NoError(t, os.MkdirAll(ruleDir, 0o755))
		wrongDirRego = filepath.Join(ruleDir, "raw.rego")
		require.NoError(t, os.WriteFile(wrongDirRego, []byte("package other\n\n"+denyBody), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(ruleDir, "rule.metadata.json"), []byte(`{
			"name": "wrong-dir",
			"ruleLanguage": "Rego",
			"match": [{"apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"]}]
		}`), 0o600))

		return dir, wrongFile, wrongDirRego
	}

	newGetters := func() *cautils.Getters {
		return &cautils.Getters{
			PolicyGetter:         &PolicyGetterMock{},
			ExceptionsGetter:     &ExceptionsGetterMock{},
			ControlsInputsGetter: &ControlsInputsGetterMock{},
		}
	}
	policyIdent := []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: apisv1.KindFramework}}

	t.Run("excluded wrong-package custom controls do not block valid controls", func(t *testing.T) {
		dir, _, _ := writeCustomCollection(t)
		handler := NewRequestScopedPolicyHandler("test-cluster-exclude-custom")
		defer handler.Close()

		session, err := handler.CollectPolicies(
			context.Background(),
			policyIdent,
			&cautils.ScanInfo{
				CustomRules:     dir,
				ExcludeControls: []string{"custom-wrong-pkg", "CUSTOM-WRONG-DIR"},
			},
			newGetters(),
		)
		require.NoError(t, err)
		require.NotNil(t, session)

		var customFramework *reporthandling.Framework
		for i := range session.Policies {
			if session.Policies[i].Name == "custom-rules" {
				customFramework = &session.Policies[i]
				break
			}
		}
		require.NotNil(t, customFramework, "custom-rules framework should remain in collected policies")

		gotIDs := make([]string, 0, len(customFramework.Controls))
		for _, c := range customFramework.Controls {
			gotIDs = append(gotIDs, c.ControlID)
		}
		assert.Equal(t, []string{"custom-valid-pkg"}, gotIDs,
			"only the non-excluded valid custom control should remain for evaluation")
	})

	t.Run("excluding one wrong-package control still rejects remaining wrong-package control", func(t *testing.T) {
		dir, _, wrongDirRego := writeCustomCollection(t)
		handler := NewRequestScopedPolicyHandler("test-cluster-partial-exclude-custom")
		defer handler.Close()

		_, err := handler.CollectPolicies(
			context.Background(),
			policyIdent,
			&cautils.ScanInfo{
				CustomRules:     dir,
				ExcludeControls: []string{"custom-wrong-pkg"},
			},
			newGetters(),
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), fmt.Sprintf("%q", wrongDirRego))
		assert.Contains(t, err.Error(), `package "other" is never evaluated`)
	})

	t.Run("non-excluded wrong-package bare file is still rejected with file path", func(t *testing.T) {
		dir, wrongFile, _ := writeCustomCollection(t)
		handler := NewRequestScopedPolicyHandler("test-cluster-unexcluded-custom")
		defer handler.Close()

		_, err := handler.CollectPolicies(
			context.Background(),
			policyIdent,
			&cautils.ScanInfo{
				CustomRules:     dir,
				ExcludeControls: []string{"custom-wrong-dir"},
			},
			newGetters(),
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), fmt.Sprintf("%q", wrongFile))
		assert.Contains(t, err.Error(), `package "mycompany.rules" is never evaluated`)
	})

	t.Run("excluding every custom control works when built-in controls remain", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "wrong-only.rego"), []byte("package other\n\n"+denyBody), 0o600))
		handler := NewRequestScopedPolicyHandler("test-cluster-exclude-all-custom")
		defer handler.Close()

		session, err := handler.CollectPolicies(
			context.Background(),
			policyIdent,
			&cautils.ScanInfo{
				CustomRules:     dir,
				ExcludeControls: []string{"custom-wrong-only"},
			},
			newGetters(),
		)
		require.NoError(t, err)
		require.NotNil(t, session)

		for _, fw := range session.Policies {
			for _, c := range fw.Controls {
				assert.NotEqual(t, "custom-wrong-only", c.ControlID, "excluded control must never survive into session policies")
			}
		}
	})
}

func TestCollectPoliciesCosignPolicyProvenance(t *testing.T) {
	t.Setenv(PoliciesCacheTtlEnvVar, "1m")
	handler := NewRequestScopedPolicyHandler("test-cluster")
	defer handler.Close()
	path := filepath.Join(t.TempDir(), "private-operator.json")
	t.Setenv("KUBESCAPE_COSIGN_POLICY_FILE", path)
	ordinary := &versionedGetter{version: "shared"}
	scan := func(key string) *reporthandlingv2.ScanContractMetadata {
		t.Helper()
		raw := []byte(fmt.Sprintf(`{"trustedCosignPublicKeys":[%q]}`, key) + "\n")
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		info := &cautils.ScanInfo{ScanContract: &reporthandlingv2.ScanContractMetadata{Contract: "ci"}}
		getters := &cautils.Getters{
			PolicyGetter:         &nonPersistentPolicyGetterMock{},
			ControlsInputsGetter: ordinary,
			ExceptionsGetter:     &versionedGetter{version: "exceptions"},
		}
		session, err := handler.CollectPolicies(context.Background(), []cautils.PolicyIdentifier{{Identifier: FrameworkName, Kind: apisv1.KindFramework}}, info, getters)
		require.NoError(t, err)
		require.Equal(t, []string{key}, session.RegoInputData.PostureControlInputs["trustedCosignPublicKeys"])
		contract := session.Metadata.ScanMetadata.ScanContract
		t.Logf("key=%s run=%s", key, contract.EffectiveRunDigest)
		assert.Contains(t, contract.RunnerInputs, reporthandlingv2.ScanContractRunnerInput{
			Role:   "cosignPolicy",
			Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)),
		})
		return contract
	}
	first := scan("first")
	second := scan("second")
	require.Equal(t, 1, ordinary.reads)
	require.NotEqual(t, first.EffectiveRunDigest, second.EffectiveRunDigest)
	require.Equal(t, first.EffectiveRunDigest, scan("first").EffectiveRunDigest)
}
