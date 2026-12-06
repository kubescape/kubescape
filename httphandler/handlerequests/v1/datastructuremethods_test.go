package v1

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
	objectsenvelopes "github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToScanInfo_SubmitExplicitlySet(t *testing.T) {
	// no submit field in the request - not explicitly set
	s, _, err := ToScanInfo(&utilsmetav1.PostScanRequest{TargetType: apisv1.KindFramework})
	require.NoError(t, err)
	assert.Nil(t, s.Submit.Get())

	// submit:false explicitly requested
	falseVal := false
	s, _, err = ToScanInfo(&utilsmetav1.PostScanRequest{TargetType: apisv1.KindFramework, Submit: &falseVal})
	require.NoError(t, err)
	require.NotNil(t, s.Submit.Get())
	assert.False(t, s.Submit.GetBool())

	// submit:true explicitly requested
	trueVal := true
	s, _, err = ToScanInfo(&utilsmetav1.PostScanRequest{TargetType: apisv1.KindFramework, Submit: &trueVal})
	require.NoError(t, err)
	require.NotNil(t, s.Submit.Get())
	assert.True(t, s.Submit.GetBool())
}

func TestToScanInfo(t *testing.T) {
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:         apisv1.KindFramework,
			Account:            "abc", // must NOT reach s.AccountID - see TestToScanInfo_IgnoresClientSuppliedIdentity
			Logger:             "info",
			Format:             "pdf",
			FailThreshold:      50,
			ExcludedNamespaces: []string{"kube-system", "kube-public"},
			TargetNames:        []string{"nsa", "mitre"},
		}
		s, policyIdentifiers, err := ToScanInfo(req)
		require.NoError(t, err)
		assert.Equal(t, "v2", s.FormatVersion)
		assert.Equal(t, "pdf", s.Format)
		assert.Equal(t, 2, len(policyIdentifiers))
		assert.Equal(t, "kube-system,kube-public", s.ExcludedNamespaces)

		assert.False(t, s.HostSensorEnabled.GetBool())
		assert.False(t, s.Local)
		assert.False(t, s.Submit.GetBool())
		assert.False(t, s.ScanAll)
		assert.True(t, s.FrameworkScan)
		assert.Equal(t, "nsa", policyIdentifiers[0].Identifier)
		assert.Equal(t, apisv1.KindFramework, policyIdentifiers[0].Kind)
		assert.Equal(t, "mitre", policyIdentifiers[1].Identifier)
		assert.Equal(t, apisv1.KindFramework, policyIdentifiers[1].Kind)
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:        apisv1.KindControl,
			TargetNames:       []string{"c-0001"},
			IncludeNamespaces: []string{"kube-system", "kube-public"},
		}
		s, policyIdentifiers, err := ToScanInfo(req)
		require.NoError(t, err)
		assert.False(t, s.ScanAll)
		assert.False(t, s.FrameworkScan)
		assert.Equal(t, "kube-system,kube-public", s.IncludeNamespaces)
		assert.Equal(t, "", s.ExcludedNamespaces)
		assert.Equal(t, 1, len(policyIdentifiers))
		assert.Equal(t, "c-0001", policyIdentifiers[0].Identifier)
		assert.Equal(t, apisv1.KindControl, policyIdentifiers[0].Kind)
	}
	{
		req := &utilsmetav1.PostScanRequest{}
		s, _, err := ToScanInfo(req)
		require.NoError(t, err)
		assert.True(t, s.ScanAll)
		assert.True(t, s.FrameworkScan)
		assert.Nil(t, s.ScanObject)
	}
	{
		req := &utilsmetav1.PostScanRequest{
			ScanObject: &objectsenvelopes.ScanObject{
				ApiVersion: "apps/v1",
				Kind:       "Deployment",
				Metadata: objectsenvelopes.ScanObjectMetadata{
					Name:      "nginx",
					Namespace: "ns1",
				},
			},
		}
		s, _, err := ToScanInfo(req)
		require.NoError(t, err)
		assert.NotNil(t, s.ScanObject)
		assert.Equal(t, "apps/v1", s.ScanObject.GetApiVersion())
		assert.Equal(t, "Deployment", s.ScanObject.GetKind())
		assert.Equal(t, "nginx", s.ScanObject.GetName())
		assert.Equal(t, "ns1", s.ScanObject.GetNamespace())
	}
}

// TestToScanInfo_IgnoresClientSuppliedIdentity is a regression test for a
// critical vuln: an unauthenticated caller of POST /v1/scan could set
// account/accessKey in the request body and redirect the cluster scan report
// (RBAC, workload details, etc.) to an attacker-controlled Kubescape Cloud
// account. AccountID/AccessKey must always come from this server's own
// trusted config (env vars / credentials fetched at startup), never from the
// request body.
func TestToScanInfo_IgnoresClientSuppliedIdentity(t *testing.T) {
	t.Setenv("KS_ACCOUNT_ID", "trusted-account")
	t.Setenv("KS_ACCESS_KEY", "trusted-access-key")

	req := &utilsmetav1.PostScanRequest{
		TargetType: apisv1.KindFramework,
		Account:    "attacker-account",
		AccessKey:  "attacker-access-key",
	}
	s, _, err := ToScanInfo(req)
	require.NoError(t, err)

	assert.Equal(t, "trusted-account", s.AccountID, "client-supplied Account must not override the server's configured identity")
	assert.Equal(t, "trusted-access-key", s.AccessKey, "client-supplied AccessKey must not override the server's configured identity")
}

func TestToScanInfoExceptionsCleanup(t *testing.T) {
	withTempOutputDirs(t)
	req := &utilsmetav1.PostScanRequest{
		Exceptions: []armotypes.PostureExceptionPolicy{
			{PortalBase: armotypes.PortalBase{Name: "ex"}},
		},
	}
	s, _, err := ToScanInfo(req)
	require.NoError(t, err)
	require.NotEmpty(t, s.UseExceptions)
	_, err = os.Stat(s.UseExceptions)
	require.NoError(t, err)

	s.Cleanup()
	_, err = os.Stat(s.UseExceptions)
	assert.True(t, os.IsNotExist(err), "expected exceptions temp file to be removed by Cleanup, got err=%v", err)
}

// TestToScanInfo_ReturnsErrorWhenExceptionsCannotBeStaged checks that a request
// whose exceptions cannot be written fails, instead of scanning without them.
func TestToScanInfo_ReturnsErrorWhenExceptionsCannotBeStaged(t *testing.T) {
	breakExceptionsStaging(t)
	req := &utilsmetav1.PostScanRequest{
		Exceptions: []armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "ex"}}},
	}

	s, ids, err := ToScanInfo(req)

	require.Error(t, err)
	assert.True(t, errors.Is(err, errStageExceptions), "unexpected error: %v", err)
	assert.Nil(t, s)
	assert.Nil(t, ids)
}

// TestToScanInfo_StagesExceptionsUnderOutputDir checks that exceptions are
// staged under OutputDir, so the scan works without a writable temp dir.
func TestToScanInfo_StagesExceptionsUnderOutputDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	for _, env := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(env, missing)
	}
	withTempOutputDirs(t)
	exceptions := []armotypes.PostureExceptionPolicy{
		{PolicyType: "postureExceptionPolicy", PortalBase: armotypes.PortalBase{Name: "ex"}},
	}

	s, _, err := ToScanInfo(&utilsmetav1.PostScanRequest{Exceptions: exceptions})
	require.NoError(t, err)
	t.Cleanup(s.Cleanup)

	rel, err := filepath.Rel(OutputDir, s.UseExceptions)
	require.NoError(t, err)
	assert.Equal(t, exceptionsStagingDirName, filepath.Dir(rel), "exceptions must be staged under OutputDir")
	buf, err := os.ReadFile(s.UseExceptions)
	require.NoError(t, err)
	var got []armotypes.PostureExceptionPolicy
	require.NoError(t, json.Unmarshal(buf, &got))
	assert.Equal(t, exceptions, got)
	_, err = os.Stat(missing)
	assert.True(t, os.IsNotExist(err), "nothing may be written to the temp dir")
}

func TestSaveExceptions(t *testing.T) {
	dir := t.TempDir()
	{
		exceptions := []armotypes.PostureExceptionPolicy{
			{PolicyType: "postureExceptionPolicy", PortalBase: armotypes.PortalBase{Name: "ex-A"}},
		}
		path, err := saveExceptions(dir, exceptions)
		require.NoError(t, err)
		defer os.Remove(path)

		buf, err := os.ReadFile(path)
		require.NoError(t, err)
		var got []armotypes.PostureExceptionPolicy
		require.NoError(t, json.Unmarshal(buf, &got))
		assert.Equal(t, exceptions, got)
	}
	{
		exceptions := []armotypes.PostureExceptionPolicy{{PortalBase: armotypes.PortalBase{Name: "ex"}}}
		p1, err := saveExceptions(dir, exceptions)
		require.NoError(t, err)
		defer os.Remove(p1)

		p2, err := saveExceptions(dir, exceptions)
		require.NoError(t, err)
		defer os.Remove(p2)

		assert.NotEqual(t, p1, p2)
	}
}

func TestSaveExceptionsConcurrent(t *testing.T) {
	dir := t.TempDir()
	const goroutines = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	errs := make(chan error, goroutines*3)
	paths := make(map[string]struct{}, goroutines)
	wg.Add(goroutines)

	for i := range goroutines {
		go func(id int) {
			defer wg.Done()
			exceptions := []armotypes.PostureExceptionPolicy{
				{PortalBase: armotypes.PortalBase{Name: "ex-" + string(rune('A'+id))}},
			}
			path, err := saveExceptions(dir, exceptions)
			if err != nil {
				errs <- err
				return
			}
			defer os.Remove(path)

			buf, err := os.ReadFile(path)
			if err != nil {
				errs <- err
				return
			}
			var got []armotypes.PostureExceptionPolicy
			if err := json.Unmarshal(buf, &got); err != nil {
				errs <- err
				return
			}
			assert.Equal(t, exceptions, got)

			mu.Lock()
			paths[path] = struct{}{}
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, goroutines, len(paths))
}

func TestSetTargetInScanInfo(t *testing.T) {
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindFramework,
			TargetNames: []string{""},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.True(t, scanInfo.ScanAll)
		assert.Equal(t, 0, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindFramework,
			TargetNames: []string{"", "security"},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.True(t, scanInfo.ScanAll)
		assert.Equal(t, 1, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindFramework,
			TargetNames: []string{},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.True(t, scanInfo.ScanAll)
		assert.Equal(t, 0, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindFramework,
			TargetNames: []string{"nsa", "mitre"},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.False(t, scanInfo.ScanAll)
		assert.Equal(t, 2, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindFramework,
			TargetNames: []string{"all"},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.True(t, scanInfo.ScanAll)
		assert.Equal(t, 0, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindFramework,
			TargetNames: []string{"ALL", "security"},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.True(t, scanInfo.ScanAll)
		assert.Equal(t, 1, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.True(t, scanInfo.FrameworkScan)
		assert.True(t, scanInfo.ScanAll)
		assert.Equal(t, 0, len(policyIdentifiers))
	}
	{
		req := &utilsmetav1.PostScanRequest{
			TargetType:  apisv1.KindControl,
			TargetNames: []string{"c-0001"},
		}
		scanInfo := &cautils.ScanInfo{}
		policyIdentifiers := setTargetInScanInfo(req, scanInfo)
		assert.False(t, scanInfo.FrameworkScan)
		assert.False(t, scanInfo.ScanAll)
		assert.Equal(t, 1, len(policyIdentifiers))
	}
}
