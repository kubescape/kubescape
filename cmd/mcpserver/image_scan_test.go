package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeImageScanner struct {
	mu           sync.Mutex
	calls        int
	lastImage    string
	lastPlatform string
	lastCreds    imagescan.RegistryCredentials
	data         *cautils.ImageScanData
	err          error
	dbStatus     *vulnerability.ProviderStatus
	gate         chan struct{}
}

func (f *fakeImageScanner) ScanWithOptions(ctx context.Context, userInput string, creds imagescan.RegistryCredentials, _, _ []string, options imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	f.calls++
	f.lastImage = userInput
	f.lastPlatform = options.Platform
	f.lastCreds = creds
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.data, nil
}

func (f *fakeImageScanner) VulnDBStatus() *vulnerability.ProviderStatus {
	return f.dbStatus
}

func makeTestMatch(id, sev, pkgName, pkgVer string, fixState vulnerability.FixState, fixedVers []string, isKEV bool, epss float64) match.Match {
	var kevs []vulnerability.KnownExploited
	if isKEV {
		kevs = []vulnerability.KnownExploited{{CVE: id}}
	}
	var epssList []vulnerability.EPSS
	if epss > 0 {
		epssList = []vulnerability.EPSS{{CVE: id, EPSS: epss}}
	}
	return match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: id},
			Fix: vulnerability.Fix{
				State:    fixState,
				Versions: fixedVers,
			},
			Metadata: &vulnerability.Metadata{
				ID:             id,
				Severity:       sev,
				KnownExploited: kevs,
				EPSS:           epssList,
			},
		},
		Package: pkg.Package{
			Name:    pkgName,
			Version: pkgVer,
		},
	}
}

func decodeImageScanResponseNonFatal(res *mcp.CallToolResult, err error) (imageScanResponse, bool) {
	var resp imageScanResponse
	if err != nil || res == nil || res.IsError || len(res.Content) == 0 {
		return resp, false
	}
	tc, ok := res.Content[0].(mcp.TextContent)
	if !ok {
		return resp, false
	}
	if uErr := json.Unmarshal([]byte(tc.Text), &resp); uErr != nil {
		return resp, false
	}
	return resp, true
}

func TestScanImage_Validation(t *testing.T) {
	ksServer := &KubescapeMcpserver{s: server.NewMCPServer("kubescape-test", "test")}

	t.Run("missing or empty image", func(t *testing.T) {
		for _, args := range []map[string]any{
			{},
			{"image": ""},
			{"image": "   "},
			{"image": 123},
		} {
			res, err := ksServer.callScanImage(context.Background(), args)
			require.NoError(t, err)
			require.True(t, res.IsError)
			assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
		}
	})

	t.Run("accepts valid shorthand and .tar registry tags", func(t *testing.T) {
		require.NoError(t, validateRemoteImageReference("ghcr.io/acme/app:release.tar"))
		require.NoError(t, validateRemoteImageReference("pkg:v1"))
	})

	t.Run("rejects local filesystem paths and non-registry schemes", func(t *testing.T) {
		for _, badRef := range []string{
			"docker-archive:/tmp/img.tar",
			"oci-archive:/tmp/img.tar",
			"oci-dir:/tmp/oci",
			"local-file:/etc/passwd",
			"local-directory:/tmp",
			"file:///etc/passwd",
			"purl:pkg:golang/foo@1.0",
			"pkg:golang/foo@1.0",
			"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
			"sbom:/tmp/sbom.json",
			"/etc/passwd",
			"./image.tar",
			"../image.tar",
		} {
			res, err := ksServer.callScanImage(context.Background(), map[string]any{"image": badRef})
			require.NoError(t, err)
			require.True(t, res.IsError, "expected rejection for %q", badRef)
			assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
		}
	})

	t.Run("rejects invalid platform, min_severity, only_fixable, and limit", func(t *testing.T) {
		for _, args := range []map[string]any{
			{"image": "python:3.11-slim", "platform": "invalid"},
			{"image": "python:3.11-slim", "min_severity": "Extreme"},
			{"image": "python:3.11-slim", "only_fixable": "yes"},
			{"image": "python:3.11-slim", "limit": 0},
			{"image": "python:3.11-slim", "limit": 101},
			{"image": "python:3.11-slim", "limit": "10"},
		} {
			res, err := ksServer.callScanImage(context.Background(), args)
			require.NoError(t, err)
			require.True(t, res.IsError, "expected error for args=%v", args)
			assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
		}
	})

	t.Run("schema never exposes credential arguments", func(t *testing.T) {
		registerTools(ksServer)
		resp := ksServer.s.HandleMessage(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		raw, err := json.Marshal(resp)
		require.NoError(t, err)
		var list struct {
			Result struct {
				Tools []struct {
					Name        string         `json:"name"`
					InputSchema map[string]any `json:"inputSchema"`
				} `json:"tools"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal(raw, &list))
		var found bool
		for _, tl := range list.Result.Tools {
			if tl.Name == "scan_image" {
				found = true
				props := tl.InputSchema["properties"].(map[string]any)
				assert.NotContains(t, props, "password")
				assert.NotContains(t, props, "username")
				assert.NotContains(t, props, "token")
			}
		}
		assert.True(t, found, "scan_image tool must be registered")
	})
}

func TestScanImage_FilteringSortingAndEnvCreds(t *testing.T) {
	t.Setenv(shared.RegistryAuthorityEnvVar, " index.docker.io ")
	t.Setenv(shared.RegistryUsernameEnvVar, " alice ")
	t.Setenv(shared.RegistryPasswordEnvVar, " secret ")
	t.Setenv(shared.RegistryTokenEnvVar, " tok ")
	t.Setenv("KS_MAX_DB_AGE", "120h")

	matches := match.NewMatches(
		makeTestMatch("CVE-2026-0003", "Medium", "curl", "8.0.0", vulnerability.FixStateFixed, []string{"8.1.0"}, false, 0.2),
		makeTestMatch("CVE-2026-0002", "High", "zlib", "1.2.11", vulnerability.FixStateNotFixed, nil, false, 0.5),
		makeTestMatch("CVE-2026-0001", "Critical", "openssl", "3.0.11", vulnerability.FixStateFixed, []string{"3.0.14"}, true, 0.91),
		makeTestMatch("CVE-2026-0004", "Critical", "glibc", "2.36", vulnerability.FixStateFixed, []string{"2.37"}, false, 0.4),
	)

	staleTime := time.Now().Add(-10 * 24 * time.Hour)
	scanner := &fakeImageScanner{
		dbStatus: &vulnerability.ProviderStatus{Built: staleTime},
		data: &cautils.ImageScanData{
			Image:       "python:3.11-slim",
			Platform:    "linux/arm64",
			Matches:     matches,
			VulnDBBuilt: &staleTime,
			VexStatuses: map[string]cautils.VexStatus{
				"CVE-2026-0001": {Status: "affected", Justification: "vulnerable_code_in_execute_path"},
			},
		},
	}

	ksServer := &KubescapeMcpserver{imageScanSvc: scanner}

	res, err := ksServer.callScanImage(context.Background(), map[string]any{
		"image":        "python:3.11-slim",
		"platform":     "arm64",
		"min_severity": "High",
		"only_fixable": true,
		"limit":        1,
	})
	require.NoError(t, err)
	require.False(t, res.IsError, toolResultText(t, res))

	var got imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &got))

	assert.Equal(t, "python:3.11-slim", got.Image)
	assert.Equal(t, "linux/arm64", got.Platform)
	assert.Equal(t, "linux/arm64", scanner.lastPlatform)
	assert.Equal(t, "index.docker.io", scanner.lastCreds.Authority)
	assert.Equal(t, "alice", scanner.lastCreds.Username)
	assert.Equal(t, "secret", scanner.lastCreds.Password)
	assert.Equal(t, "tok", scanner.lastCreds.Token)

	// SeverityCounts and FixableCount/KEVCount reflect all matches in the image.
	assert.Equal(t, 2, got.SeverityCounts.Critical)
	assert.Equal(t, 1, got.SeverityCounts.High)
	assert.Equal(t, 1, got.SeverityCounts.Medium)
	assert.Equal(t, 3, got.FixableCount)
	assert.Equal(t, 1, got.KEVCount)

	// Filtered: 2 Critical fixable matches (High was not fixed, Medium < High).
	assert.Equal(t, 2, got.TotalVulnerabilities)
	assert.Equal(t, 1, got.ReturnedVulnerabilities)
	assert.True(t, got.Truncated)
	require.Len(t, got.Vulnerabilities, 1)
	assert.Equal(t, "CVE-2026-0001", got.Vulnerabilities[0].CVEID)
	assert.True(t, got.Vulnerabilities[0].IsKEV)
	assert.Equal(t, "affected", got.Vulnerabilities[0].VEXStatus)
	assert.Equal(t, "vulnerable_code_in_execute_path", got.Vulnerabilities[0].VEXJustification)

	// Stale DB triggers degraded warning.
	assert.True(t, got.Degraded)
	assert.NotEmpty(t, got.Warning)
}

func TestScanImage_DBInitTimeoutAndNotCached(t *testing.T) {
	var initCalls atomic.Int32
	gate := make(chan struct{})
	var closeGate sync.Once
	t.Cleanup(func() {
		closeGate.Do(func() { close(gate) })
	})
	started := make(chan struct{})
	ksServer := &KubescapeMcpserver{
		imageScanInit: func(ctx context.Context) (imageScanner, error) {
			if initCalls.Add(1) == 1 {
				close(started)
				<-gate
				return nil, errors.New("transient db error")
			}
			return nil, errors.New("db unavailable")
		},
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel1()

	res, err := ksServer.callScanImage(ctx1, map[string]any{"image": "python:3.11-slim"})
	require.NoError(t, err)
	require.True(t, res.IsError)
	assert.Contains(t, toolResultText(t, res), string(ErrCodeTimeout))

	// While server-owned init is still in flight, a second caller shares it rather than starting a duplicate DB load.
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("initializer did not start")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	resShared, err := ksServer.callScanImage(ctx2, map[string]any{"image": "python:3.11-slim"})
	require.NoError(t, err)
	require.True(t, resShared.IsError)
	assert.Equal(t, int32(1), initCalls.Load())

	// Once the in-flight init finishes with an error, a subsequent call retries initFn.
	closeGate.Do(func() { close(gate) })
	require.Eventually(t, func() bool {
		res2, err := ksServer.callScanImage(context.Background(), map[string]any{"image": "python:3.11-slim"})
		return err == nil && res2.IsError && initCalls.Load() == 2
	}, time.Second, 10*time.Millisecond)
}

func TestScanImage_InitRemoteImageScannerHonoursContextDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	svc, err := initRemoteImageScanner(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, svc)
}

func TestScanImage_StalledMirrorAbortsAndAllowsRetry(t *testing.T) {
	dbDir := t.TempDir()

	releaseMirror := make(chan struct{})
	var closeMirror sync.Once
	t.Cleanup(func() { closeMirror.Do(func() { close(releaseMirror) }) })

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			select {
			case <-releaseMirror:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	t.Setenv("KS_GRYPE_LISTING_URL", srv.URL)
	ksServer := &KubescapeMcpserver{
		imageScanInitTimeout: 60 * time.Millisecond,
		imageScanInit: func(ctx context.Context) (imageScanner, error) {
			return initRemoteImageScannerWithDBDir(ctx, dbDir)
		},
	}

	// First scan stalls on the mirror and aborts when imageScanInitTimeout expires.
	res1, err := ksServer.callScanImage(context.Background(), map[string]any{"image": "python:3.11-slim"})
	require.NoError(t, err)
	require.True(t, res1.IsError)
	assert.Equal(t, int32(1), requests.Load())

	// Shared state must be cleared once the stalled attempt exits, allowing the next scan to retry.
	closeMirror.Do(func() { close(releaseMirror) })
	res2, err := ksServer.callScanImage(context.Background(), map[string]any{"image": "python:3.11-slim"})
	require.NoError(t, err)
	require.True(t, res2.IsError)
	assert.Equal(t, int32(2), requests.Load(), "second scan must retry DB initialization rather than reusing failed state")
}

// stalledMirrorServer returns a server whose image scanner initialization waits,
// like for a mirror that does not answer, until release is called.
func stalledMirrorServer(scanner imageScanner) (ksServer *KubescapeMcpserver, inits *atomic.Int32, release func()) {
	answer := make(chan struct{})
	inits = &atomic.Int32{}
	ksServer = &KubescapeMcpserver{
		imageScanInit: func(ctx context.Context) (imageScanner, error) {
			inits.Add(1)
			select {
			case <-answer:
				return scanner, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	return ksServer, inits, sync.OnceFunc(func() { close(answer) })
}

// Image scans waiting for the vulnerability database must leave the scan slots
// to scans that do not need it.
func TestScanImage_StalledMirrorDoesNotBlockOtherScans(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scanner := &fakeImageScanner{data: &cautils.ImageScanData{Matches: match.NewMatches()}}
		ksServer, inits, release := stalledMirrorServer(scanner)
		defer release()

		images := []string{"python:3.11-slim", "nginx:1.27"}
		results := make(chan *mcp.CallToolResult, len(images))
		for _, image := range images {
			go func() {
				res, _ := ksServer.callScanImage(context.Background(), map[string]any{"image": image})
				results <- res
			}()
		}
		// Both scans have gone as far as they can without the scanner.
		synctest.Wait()
		require.Equal(t, int32(1), inits.Load(), "both scans must share one initialization")
		require.Len(t, ksServer.scanCtxs, len(images))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		got, err := ksServer.doScanChan(ctx, "manifest", func(context.Context) (interface{}, error) { return "scanned", nil })
		require.NoError(t, err, "a manifest scan must not wait for the mirror")
		assert.Equal(t, "scanned", got)
		require.True(t, ksServer.getScanSem().TryAcquire(2), "no scan may hold a slot while it waits for the mirror")
		ksServer.getScanSem().Release(2)

		release()
		for range images {
			res := <-results
			require.NotNil(t, res)
			assert.False(t, res.IsError, toolResultText(t, res))
		}
		assert.Equal(t, int32(1), inits.Load())
		assert.Equal(t, len(images), scanner.calls)
	})
}

// A caller that gives up while the mirror stalls ends its scan, but not the
// initialization other scans share.
func TestScanImage_CancelWhileMirrorStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scanner := &fakeImageScanner{data: &cautils.ImageScanData{Matches: match.NewMatches()}}
		ksServer, inits, release := stalledMirrorServer(scanner)
		defer release()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		canceled := make(chan *mcp.CallToolResult, 1)
		go func() {
			res, _ := ksServer.callScanImage(ctx, map[string]any{"image": "python:3.11-slim"})
			canceled <- res
		}()
		synctest.Wait()
		require.Equal(t, int32(1), inits.Load())
		cancel()
		res := <-canceled
		require.NotNil(t, res)
		assert.True(t, res.IsError)
		synctest.Wait()
		require.Empty(t, ksServer.scanCtxs)

		release()
		res, err := ksServer.callScanImage(context.Background(), map[string]any{"image": "nginx:1.27"})
		require.NoError(t, err)
		assert.False(t, res.IsError, toolResultText(t, res))
		assert.Equal(t, int32(1), inits.Load(), "the shared initialization must survive the canceled scan")
		assert.Equal(t, "nginx:1.27", scanner.lastImage)
		assert.Equal(t, 1, scanner.calls)
	})
}

// Once the scanner is ready, image scans still share the scan slots.
func TestScanImage_KeepsTheScanLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scanner := &fakeImageScanner{data: &cautils.ImageScanData{Matches: match.NewMatches()}}
		ksServer := &KubescapeMcpserver{imageScanSvc: scanner}
		require.True(t, ksServer.getScanSem().TryAcquire(2))

		done := make(chan *mcp.CallToolResult, 1)
		go func() {
			res, _ := ksServer.callScanImage(context.Background(), map[string]any{"image": "python:3.11-slim"})
			done <- res
		}()
		// The scanner is ready and answers at once, so only the slots can keep
		// the scan from finishing.
		synctest.Wait()
		require.Empty(t, done, "the image scan ran without a scan slot")
		require.Zero(t, scanner.calls)

		ksServer.getScanSem().Release(2)
		res := <-done
		require.NotNil(t, res)
		assert.False(t, res.IsError, toolResultText(t, res))
		assert.Equal(t, 1, scanner.calls)
	})
}

func TestScanImage_SingleflightCoalescing(t *testing.T) {
	gate := make(chan struct{})
	var closeGate sync.Once
	releaseGate := func() { closeGate.Do(func() { close(gate) }) }
	t.Cleanup(releaseGate)
	scanner := &fakeImageScanner{
		gate: gate,
		data: &cautils.ImageScanData{
			Image: "python:3.11-slim",
			Matches: match.NewMatches(
				makeTestMatch("CVE-2026-0001", "Critical", "pkg1", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, false, 0),
				makeTestMatch("CVE-2026-0002", "Critical", "pkg2", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, false, 0),
			),
		},
	}
	ksServer := &KubescapeMcpserver{imageScanSvc: scanner}

	var wg sync.WaitGroup
	limits := []int{1, 2}
	type workerResult struct {
		res *mcp.CallToolResult
		err error
	}
	rawResults := make([]workerResult, len(limits))
	for i, lim := range limits {
		wg.Add(1)
		go func(idx, limit int) {
			defer wg.Done()
			res, err := ksServer.callScanImage(context.Background(), map[string]any{
				"image": "python:3.11-slim",
				"limit": limit,
			})
			rawResults[idx] = workerResult{res: res, err: err}
		}(i, lim)
	}

	require.Eventually(t, func() bool {
		ksServer.scanCtxMu.Lock()
		defer ksServer.scanCtxMu.Unlock()
		for _, st := range ksServer.scanCtxs {
			if st.count >= len(limits) {
				return true
			}
		}
		return false
	}, 2*time.Second, 5*time.Millisecond)

	releaseGate()
	wg.Wait()

	results := make([]imageScanResponse, len(limits))
	for i, wr := range rawResults {
		require.NoError(t, wr.err)
		require.NotNil(t, wr.res)
		require.False(t, wr.res.IsError, toolResultText(t, wr.res))
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, wr.res)), &results[i]))
	}

	assert.Equal(t, 1, scanner.calls, "concurrent identical image scans must share one execution")
	assert.Equal(t, 1, results[0].ReturnedVulnerabilities)
	assert.True(t, results[0].Truncated)
	assert.Equal(t, 2, results[1].ReturnedVulnerabilities)
	assert.False(t, results[1].Truncated)
}

func TestScanImage_UnknownSeverityAndNonStaleDBWarning(t *testing.T) {
	scanner := &fakeImageScanner{
		data: &cautils.ImageScanData{
			Image: "python:3.11-slim",
			Matches: match.NewMatches(
				makeTestMatch("CVE-2026-0001", "High", "openssl", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, false, 0.2),
				makeTestMatch("CVE-2026-0002", "Unknown", "mystery-pkg", "1.0", vulnerability.FixStateNotFixed, nil, false, 0),
				makeTestMatch("CVE-2026-0003", "Low", "zlib", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, false, 0.01),
			),
		},
		dbStatus: &vulnerability.ProviderStatus{
			Built: time.Time{},
		},
	}

	ksServer := &KubescapeMcpserver{imageScanSvc: scanner}
	res, err := ksServer.callScanImage(context.Background(), map[string]any{
		"image":        "python:3.11-slim",
		"min_severity": "High",
	})
	require.NoError(t, err)
	require.False(t, res.IsError)

	var got imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &got))

	assert.False(t, got.Degraded)
	assert.NotEmpty(t, got.Warning)
	assert.Equal(t, 1, got.SeverityCounts.High)
	assert.Equal(t, 1, got.SeverityCounts.Unknown)
	assert.Equal(t, 1, got.TotalVulnerabilities)
	require.Len(t, got.Vulnerabilities, 1)
	assert.Equal(t, "CVE-2026-0001", got.Vulnerabilities[0].CVEID)
}

func TestScanImage_AsyncAndGetScanResultsPagination(t *testing.T) {
	gate := make(chan struct{})
	var closeGate sync.Once
	releaseGate := func() { closeGate.Do(func() { close(gate) }) }
	t.Cleanup(releaseGate)
	scanner := &fakeImageScanner{
		gate: gate,
		data: &cautils.ImageScanData{
			Image: "python:3.11-slim",
			Matches: match.NewMatches(
				makeTestMatch("CVE-2026-0001", "Critical", "pkg1", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, true, 0.9),
				makeTestMatch("CVE-2026-0002", "Critical", "pkg2", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, false, 0.5),
				makeTestMatch("CVE-2026-0003", "Critical", "pkg3", "1.0", vulnerability.FixStateFixed, []string{"1.1"}, false, 0.1),
			),
		},
	}
	ksServer := &KubescapeMcpserver{imageScanSvc: scanner}
	ctx := resultTestContext("alice")

	res, err := ksServer.callScanImage(ctx, map[string]any{
		"image": "python:3.11-slim",
		"async": true,
		"limit": 2,
	})
	require.NoError(t, err)
	require.False(t, res.IsError)

	var pending imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &pending))
	assert.Equal(t, "running", pending.Status)
	assert.NotEmpty(t, pending.ScanID)
	assert.NotNil(t, pending.ExpiresAt)

	// Polling get_scan_results while still running reports running status.
	pollRes, err := ksServer.getScanResults(ctx, map[string]any{
		"scan_id": pending.ScanID,
		"offset":  0,
		"limit":   2,
	})
	require.NoError(t, err)
	require.False(t, pollRes.IsError)
	var stillRunning imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, pollRes)), &stillRunning))
	assert.Equal(t, "running", stillRunning.Status)
	assert.Equal(t, pending.ScanID, stillRunning.ScanID)

	// Let the background scan finish and page through results via get_scan_results.
	releaseGate()
	var page1 imageScanResponse
	var lastPollRes *mcp.CallToolResult
	var lastPollErr error
	require.Eventually(t, func() bool {
		pRes, pErr := ksServer.getScanResults(ctx, map[string]any{
			"scan_id": pending.ScanID,
			"offset":  0,
			"limit":   2,
		})
		lastPollRes, lastPollErr = pRes, pErr
		decoded, ok := decodeImageScanResponseNonFatal(pRes, pErr)
		if !ok {
			return false
		}
		page1 = decoded
		return page1.Status == "completed"
	}, time.Second, 10*time.Millisecond)
	require.NoError(t, lastPollErr)
	require.NotNil(t, lastPollRes)
	require.False(t, lastPollRes.IsError)

	assert.Equal(t, 3, page1.TotalVulnerabilities)
	assert.Equal(t, 2, page1.ReturnedVulnerabilities)
	assert.True(t, page1.Truncated)
	require.NotNil(t, page1.NextOffset)
	assert.Equal(t, 2, *page1.NextOffset)

	p2Res, err := ksServer.getScanResults(ctx, map[string]any{
		"scan_id": pending.ScanID,
		"offset":  *page1.NextOffset,
		"limit":   2,
	})
	require.NoError(t, err)
	require.False(t, p2Res.IsError)
	var page2 imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, p2Res)), &page2))
	assert.Equal(t, "completed", page2.Status)
	assert.Equal(t, 1, page2.ReturnedVulnerabilities)
	assert.True(t, page2.Truncated)
	assert.Nil(t, page2.NextOffset)
}

func TestScanImage_EnvCredsRequireAuthority(t *testing.T) {
	t.Setenv(shared.RegistryAuthorityEnvVar, "")
	t.Setenv(shared.RegistryUsernameEnvVar, "alice")
	t.Setenv(shared.RegistryPasswordEnvVar, "secret")
	t.Setenv(shared.RegistryTokenEnvVar, "tok")

	creds := resolveEnvRegistryCredentials()
	assert.Equal(t, imagescan.RegistryCredentials{}, creds)
}

func TestScanImage_FastAsyncAlwaysReturnsScanID(t *testing.T) {
	scanner := &fakeImageScanner{
		data: &cautils.ImageScanData{
			Image:   "python:3.11-slim",
			Matches: match.NewMatches(),
		},
	}
	ksServer := &KubescapeMcpserver{imageScanSvc: scanner}
	ctx := resultTestContext("alice")

	res, err := ksServer.callScanImage(ctx, map[string]any{
		"image": "python:3.11-slim",
		"async": true,
	})
	require.NoError(t, err)
	require.False(t, res.IsError)

	var pending imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &pending))
	assert.Equal(t, "running", pending.Status)
	assert.NotEmpty(t, pending.ScanID)
	assert.NotNil(t, pending.ExpiresAt)

	var completed imageScanResponse
	var lastRes *mcp.CallToolResult
	var lastErr error
	require.Eventually(t, func() bool {
		pRes, pErr := ksServer.getScanResults(ctx, map[string]any{
			"scan_id": pending.ScanID,
		})
		lastRes, lastErr = pRes, pErr
		decoded, ok := decodeImageScanResponseNonFatal(pRes, pErr)
		if !ok {
			return false
		}
		completed = decoded
		return completed.Status == "completed"
	}, time.Second, 10*time.Millisecond)
	require.NoError(t, lastErr)
	require.NotNil(t, lastRes)
	require.False(t, lastRes.IsError)
	assert.Equal(t, 0, completed.TotalVulnerabilities)
	assert.False(t, completed.Truncated)
	assert.Nil(t, completed.NextOffset)
}

func TestScanImage_ToolsCallDispatch(t *testing.T) {
	scanner := &fakeImageScanner{
		data: &cautils.ImageScanData{
			Image: "python:3.11-slim",
			Matches: match.NewMatches(
				makeTestMatch("CVE-2026-0001", "Critical", "openssl", "3.0.11", vulnerability.FixStateFixed, []string{"3.0.14"}, true, 0.91),
			),
		},
	}
	ksServer := &KubescapeMcpserver{
		s:            server.NewMCPServer("kubescape-test", "test"),
		imageScanSvc: scanner,
	}
	createImageScanningTools(ksServer)

	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_image","arguments":{"image":"python:3.11-slim"}}}`
	rawResp := ksServer.s.HandleMessage(context.Background(), []byte(req))
	require.NotNil(t, rawResp)

	respBytes, err := json.Marshal(rawResp)
	require.NoError(t, err)

	var rpcResp struct {
		Result mcp.CallToolResult `json:"result"`
		Error  any                `json:"error"`
	}
	require.NoError(t, json.Unmarshal(respBytes, &rpcResp))
	assert.Nil(t, rpcResp.Error)
	require.False(t, rpcResp.Result.IsError)

	var got imageScanResponse
	require.NoError(t, json.Unmarshal([]byte(toolResultText(t, &rpcResp.Result)), &got))
	assert.Equal(t, "completed", got.Status)
	assert.Equal(t, 1, got.TotalVulnerabilities)
	assert.Equal(t, "CVE-2026-0001", got.Vulnerabilities[0].CVEID)
}

func TestImageScanStore_RunningJobsNotEvictedAndCapacityEnforced(t *testing.T) {
	var store imageScanStore
	now := time.Now()
	ids := make([]string, 0, scanResultsMaxSnapshots)
	for i := 0; i < scanResultsMaxSnapshots; i++ {
		id, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
		require.NoError(t, err)
		require.NotEmpty(t, id)
		require.NotNil(t, store.promoteToPollable(id, now))
		ids = append(ids, id)
	}

	// All slots are running; a new submission must be rejected without evicting any running job.
	_, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
	require.ErrorIs(t, err, errTooManyRunningImageScans)
	for _, id := range ids {
		_, ok := store.entries[id]
		assert.True(t, ok, "running job %s must not be evicted", id)
	}

	// Completing one job frees a running slot and allows a subsequent promoted job to evict the completed entry.
	store.completeJob(ids[0], &imageScanResponse{
		Status:          "completed",
		Image:           "python:3.11-slim",
		Vulnerabilities: []imageVulnerabilityEntry{},
	}, nil, now)
	newID, _, err := store.admitJob("alice", "python:3.11-slim", "", now.Add(time.Second))
	require.NoError(t, err)
	require.NotEmpty(t, newID)
	require.NotNil(t, store.promoteToPollable(newID, now.Add(time.Second)))
	_, ok := store.entries[ids[0]]
	assert.False(t, ok, "completed job should be evicted when capacity is needed")
	for _, id := range ids[1:] {
		_, stillRunning := store.entries[id]
		assert.True(t, stillRunning, "running job %s must remain protected", id)
	}
}

func TestImageScanStore_OnePageSyncDoesNotEvictCompleted(t *testing.T) {
	var store imageScanStore
	now := time.Now()
	completedID, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
	require.NoError(t, err)
	require.NotNil(t, store.promoteToPollable(completedID, now))
	store.completeJob(completedID, &imageScanResponse{
		Status:                  "completed",
		Image:                   "python:3.11-slim",
		TotalVulnerabilities:    2,
		ReturnedVulnerabilities: 2,
		Vulnerabilities:         []imageVulnerabilityEntry{{CVEID: "CVE-1"}, {CVEID: "CVE-2"}},
	}, nil, now)

	// Fill remaining entry slots with running jobs.
	for i := 1; i < scanResultsMaxSnapshots; i++ {
		id, _, aErr := store.admitJob("alice", "python:3.11-slim", "", now)
		require.NoError(t, aErr)
		require.NotNil(t, store.promoteToPollable(id, now))
	}

	// Admit and discard a synchronous 1-page scan (running=15 < 16); completedID must remain in entries.
	syncID, _, err := store.admitJob("alice", "alpine:3.20", "", now)
	require.NoError(t, err)
	store.completeJob(syncID, &imageScanResponse{Status: "completed", Image: "alpine:3.20", Vulnerabilities: []imageVulnerabilityEntry{}}, nil, now)
	store.discardInflight(syncID)

	_, stillRetained := store.entries[completedID]
	assert.True(t, stillRetained, "synchronous 1-page scan must not evict pollable completed results")
}

func TestScanImage_AsyncRequiresSession(t *testing.T) {
	ksServer := &KubescapeMcpserver{imageScanSvc: &fakeImageScanner{data: &cautils.ImageScanData{Image: "python:3.11-slim", Matches: match.NewMatches()}}}
	res, err := ksServer.callScanImage(context.Background(), map[string]any{
		"image": "python:3.11-slim",
		"async": true,
	})
	require.NoError(t, err)
	require.True(t, res.IsError)
	assert.Contains(t, toolResultText(t, res), string(ErrCodeInvalidArgument))
}

func TestScanImage_CancelledOwnerlessPreservesActiveJobCount(t *testing.T) {
	gate := make(chan struct{})
	var closeGate sync.Once
	t.Cleanup(func() { closeGate.Do(func() { close(gate) }) })
	scanner := &fakeImageScanner{
		gate: gate,
		data: &cautils.ImageScanData{Image: "python:3.11-slim", Matches: match.NewMatches()},
	}
	ksServer := &KubescapeMcpserver{
		imageScanSvc:       scanner,
		imageScanSyncGrace: time.Second,
	}

	// Start an unrelated active job first.
	activeID, _, err := ksServer.imageScans.admitJob("alice", "alpine:3.20", "", time.Now())
	require.NoError(t, err)
	require.NotEmpty(t, activeID)

	// Cancel an ownerless synchronous scan.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	res, err := ksServer.callScanImage(ctx, map[string]any{"image": "python:3.11-slim"})
	require.NoError(t, err)
	require.True(t, res.IsError)

	// Let any background worker settle, then verify running == 1 (only activeID remains).
	closeGate.Do(func() { close(gate) })
	require.Eventually(t, func() bool {
		ksServer.imageScans.mu.Lock()
		defer ksServer.imageScans.mu.Unlock()
		return ksServer.imageScans.running == 1
	}, time.Second, 10*time.Millisecond)
}

func TestImageScanStore_FailedPromotionCleansInflightAndReleasesSlot(t *testing.T) {
	var store imageScanStore
	now := time.Now()
	// Fill all entry slots with running jobs from another store/entries set?
	// We fill entries via store.entries directly to simulate 16 promoted jobs while leaving room in s.running.
	store.entries = make(map[string]*imageScanSnapshot)
	for i := 0; i < scanResultsMaxSnapshots; i++ {
		store.entries[string(rune('a'+i))] = &imageScanSnapshot{status: "running", expires: now.Add(scanResultsTTL)}
	}

	// Case 1: completed before failed promotion.
	id1, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
	require.NoError(t, err)
	store.completeJob(id1, &imageScanResponse{Status: "completed", Image: "python:3.11-slim", Vulnerabilities: []imageVulnerabilityEntry{{CVEID: "CVE-1"}}}, nil, now)
	assert.Nil(t, store.promoteToPollable(id1, now))
	_, inInflight := store.inflight[id1]
	assert.False(t, inInflight, "completed job rejected by promotion must not stay in inflight")
	assert.Equal(t, 0, store.running)

	// Case 2: promotion fails while still running, then completes later.
	id2, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
	require.NoError(t, err)
	assert.Nil(t, store.promoteToPollable(id2, now))
	assert.Equal(t, 1, store.running)
	store.completeJob(id2, &imageScanResponse{Status: "completed", Image: "python:3.11-slim", Vulnerabilities: []imageVulnerabilityEntry{{CVEID: "CVE-2"}}}, nil, now)
	_, stillInInflight := store.inflight[id2]
	assert.False(t, stillInInflight, "rejected running job must be removed from inflight on completion")
	assert.Equal(t, 0, store.running)
}

func TestImageScanStore_OversizedResultBounded(t *testing.T) {
	var store imageScanStore
	now := time.Now()
	id, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
	require.NoError(t, err)
	require.NotNil(t, store.promoteToPollable(id, now))

	// Build a response whose marshaled JSON exceeds scanResultsMaxBytes.
	const vulnCount = 300000
	vulns := make([]imageVulnerabilityEntry, vulnCount)
	for i := range vulns {
		vulns[i] = imageVulnerabilityEntry{
			CVEID:    "CVE-2026-000000",
			Severity: "High",
			Package:  "example-package-with-a-fairly-long-name-for-size",
			Version:  "1.2.3-ubuntu1",
			FixedIn:  []string{"1.2.4-ubuntu1"},
		}
	}
	resp := &imageScanResponse{
		Status:                  "completed",
		Image:                   "python:3.11-slim",
		TotalVulnerabilities:    vulnCount,
		ReturnedVulnerabilities: vulnCount,
		Vulnerabilities:         vulns,
	}

	store.completeJob(id, resp, nil, now)

	snap := store.entries[id]
	require.NotNil(t, snap)
	assert.Equal(t, "completed", snap.status)
	assert.Greater(t, snap.size, 0)
	assert.LessOrEqual(t, snap.size, scanResultsMaxBytes)
	assert.Equal(t, snap.size, store.bytes)
	require.NotNil(t, snap.response)
	assert.Empty(t, snap.response.Vulnerabilities)
	assert.NotEmpty(t, snap.response.PaginationWarning)
	assert.True(t, snap.response.Truncated)
	assert.Nil(t, snap.response.NextOffset)

	raw, found, toolErr := store.page("alice", id, 0, 10, now)
	require.True(t, found)
	require.Nil(t, toolErr)
	var paged imageScanResponse
	require.NoError(t, json.Unmarshal(raw, &paged))
	assert.True(t, paged.Truncated)
	assert.Nil(t, paged.NextOffset)
	assert.NotEmpty(t, paged.PaginationWarning)
}

func TestScanImage_SyncEvictedAndOversizedOmitContinuation(t *testing.T) {
	t.Run("evicted entry omits scan_id and next_offset", func(t *testing.T) {
		var store imageScanStore
		now := time.Now()
		id, _, err := store.admitJob("alice", "python:3.11-slim", "", now)
		require.NoError(t, err)
		require.NotNil(t, store.promoteToPollable(id, now))
		store.completeJob(id, &imageScanResponse{
			Status:                  "completed",
			Image:                   "python:3.11-slim",
			TotalVulnerabilities:    2,
			ReturnedVulnerabilities: 2,
			Vulnerabilities: []imageVulnerabilityEntry{
				{CVEID: "CVE-2026-0001"},
				{CVEID: "CVE-2026-0002"},
			},
		}, nil, now)
		store.mu.Lock()
		store.removeLocked(id)
		store.mu.Unlock()

		retained, exp := store.retainedState(id)
		assert.False(t, retained)
		assert.Nil(t, exp)
	})

	t.Run("synchronous oversized callScanImage returns first page with warning and no continuation", func(t *testing.T) {
		// A few long names pass the cache limit as well as many short ones, and a scan
		// of many matches can outlast the grace period on a busy runner.
		const vulnCount = 3000
		packageName := strings.Repeat("a", 2*scanResultsMaxBytes/vulnCount)
		testMatches := make([]match.Match, vulnCount)
		for i := range testMatches {
			testMatches[i] = makeTestMatch(fmt.Sprintf("CVE-2026-%06d", i), "High", packageName, "1.2.3-ubuntu1", vulnerability.FixStateFixed, []string{"1.2.4-ubuntu1"}, false, 0)
		}
		scanner := &fakeImageScanner{
			data: &cautils.ImageScanData{
				Image:   "python:3.11-slim",
				Matches: match.NewMatches(testMatches...),
			},
		}
		ksServer := &KubescapeMcpserver{
			imageScanSvc:       scanner,
			imageScanSyncGrace: 30 * time.Second,
		}
		ctx := resultTestContext("alice")
		res, err := ksServer.callScanImage(ctx, map[string]any{
			"image": "python:3.11-slim",
			"limit": 2,
		})
		require.NoError(t, err)
		require.False(t, res.IsError)

		var got imageScanResponse
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &got))
		assert.Equal(t, "completed", got.Status)
		assert.Equal(t, vulnCount, got.TotalVulnerabilities)
		assert.Equal(t, 2, got.ReturnedVulnerabilities)
		assert.Len(t, got.Vulnerabilities, 2)
		assert.True(t, got.Truncated)
		assert.Empty(t, got.ScanID)
		assert.Nil(t, got.NextOffset)
		assert.NotEmpty(t, got.PaginationWarning)
	})
}

func TestImageScanStore_FailedJobRefreshesTTLOnCompletion(t *testing.T) {
	t.Run("promoted job keeps failure outcome for full TTL after completion", func(t *testing.T) {
		var store imageScanStore
		admittedAt := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		id, _, err := store.admitJob("alice", "python:3.11-slim", "", admittedAt)
		require.NoError(t, err)
		require.NotNil(t, store.promoteToPollable(id, admittedAt))

		failedAt := admittedAt.Add(scanResultsTTL + time.Minute)
		store.completeJob(id, nil, context.DeadlineExceeded, failedAt)

		_, found, toolErr := store.page("alice", id, 0, 100, failedAt)
		require.True(t, found, "failed promoted scan must remain pollable immediately after failure")
		require.NotNil(t, toolErr)
		assert.True(t, toolErr.IsError)

		var got ToolError
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, toolErr)), &got))
		assert.Equal(t, ErrCodeTimeout, got.Code)

		_, foundBeforeExpiry, toolErrBeforeExpiry := store.page("alice", id, 0, 100, failedAt.Add(scanResultsTTL-time.Nanosecond))
		require.True(t, foundBeforeExpiry, "failed promoted scan must remain pollable for the full TTL after completion")
		require.NotNil(t, toolErrBeforeExpiry)
		assert.True(t, toolErrBeforeExpiry.IsError)
		var gotBeforeExpiry ToolError
		require.NoError(t, json.Unmarshal([]byte(toolResultText(t, toolErrBeforeExpiry)), &gotBeforeExpiry))
		assert.Equal(t, ErrCodeTimeout, gotBeforeExpiry.Code)

		_, stillFound, _ := store.page("alice", id, 0, 100, failedAt.Add(scanResultsTTL))
		assert.False(t, stillFound, "failed scan entry must expire once TTL elapses after completion")
	})

	t.Run("inflight failed job keeps failure outcome when promoted at completion time", func(t *testing.T) {
		var store imageScanStore
		admittedAt := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
		id, _, err := store.admitJob("alice", "python:3.11-slim", "", admittedAt)
		require.NoError(t, err)

		failedAt := admittedAt.Add(scanResultsTTL + time.Minute)
		store.completeJob(id, nil, context.DeadlineExceeded, failedAt)
		exp := store.promoteToPollable(id, failedAt)
		require.NotNil(t, exp)
		assert.Equal(t, failedAt.Add(scanResultsTTL), *exp)

		_, found, toolErr := store.page("alice", id, 0, 100, failedAt)
		require.True(t, found)
		require.NotNil(t, toolErr)
		assert.True(t, toolErr.IsError)
	})
}

type vexBlockingImageScanner struct {
	matchesReady chan string
	releaseVEX   chan struct{}
}

func (s *vexBlockingImageScanner) ScanWithOptions(ctx context.Context, userInput string, _ imagescan.RegistryCredentials, _, _ []string, options imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	if options.OnMatchesReady != nil {
		options.OnMatchesReady()
	}
	if userInput != "fast:v1" {
		s.matchesReady <- userInput
		select {
		case <-s.releaseVEX:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &cautils.ImageScanData{Image: userInput}, nil
}

func (s *vexBlockingImageScanner) VulnDBStatus() *vulnerability.ProviderStatus {
	return nil
}

func TestRunImageScan_ReleasesScanSlotBeforeVEXEnrichment(t *testing.T) {
	scanner := &vexBlockingImageScanner{
		matchesReady: make(chan string, 2),
		releaseVEX:   make(chan struct{}),
	}
	ks := &KubescapeMcpserver{imageScanSvc: scanner}

	// Fill both shared scan slots with scans that complete matching and then
	// block in optional VEX enrichment.
	doneSlow := make(chan error, 2)
	for _, img := range []string{"slow-1:v1", "slow-2:v1"} {
		go func(imageRef string) {
			_, err := ks.runImageScan(context.Background(), scanImageArgs{image: imageRef})
			doneSlow <- err
		}(img)
	}
	for range 2 {
		select {
		case <-scanner.matchesReady:
		case <-time.After(2 * time.Second):
			t.Fatal("slow scans did not reach post-match VEX enrichment")
		}
	}

	// A third concurrent scan must acquire a scan slot immediately instead of
	// blocking behind the two in-flight VEX lookups.
	fastCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := ks.runImageScan(fastCtx, scanImageArgs{image: "fast:v1"})
	require.NoError(t, err, "VEX enrichment must not hold shared scan semaphore slots")
	require.NotNil(t, resp)
	assert.Equal(t, "fast:v1", resp.Image)

	close(scanner.releaseVEX)
	for range 2 {
		require.NoError(t, <-doneSlow)
	}
}

type delayedSlotVEXImageScanner struct {
	matchingUntil time.Time
	sawDeadline   chan time.Time
}

func (s *delayedSlotVEXImageScanner) ScanWithOptions(ctx context.Context, userInput string, _ imagescan.RegistryCredentials, _, _ []string, options imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	if wait := time.Until(s.matchingUntil); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	if options.OnMatchesReady != nil {
		options.OnMatchesReady()
	}
	select {
	case s.sawDeadline <- options.VEXDeadline:
	default:
	}
	// Honor the aligned VEXDeadline budget the real imagescan service uses to
	// bound optional VEX lookups: if remaining headroom before VEXDeadline is
	// exhausted, skip VEX immediately and preserve the completed findings;
	// otherwise wait until VEXDeadline headroom expires rather than outliving
	// the caller's outer waitCtx.
	if !options.VEXDeadline.IsZero() {
		const headroom = 50 * time.Millisecond
		budget := time.Until(options.VEXDeadline) - headroom
		if budget > 0 {
			timer := time.NewTimer(budget)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return &cautils.ImageScanData{Image: userInput}, nil
}

func (s *delayedSlotVEXImageScanner) VulnDBStatus() *vulnerability.ProviderStatus {
	return nil
}

func TestScanImage_AlignsVEXBudgetWithOuterWaitAfterDelayedSemaphore(t *testing.T) {
	const outerWait = 450 * time.Millisecond
	start := time.Now()
	scanner := &delayedSlotVEXImageScanner{
		// Matching completes 30ms before the outer wait deadline, after a
		// 250ms semaphore acquisition delay.
		matchingUntil: start.Add(outerWait - 30*time.Millisecond),
		sawDeadline:   make(chan time.Time, 1),
	}
	ks := &KubescapeMcpserver{
		imageScanSvc:       scanner,
		imageScanTimeout:   outerWait,
		imageScanSyncGrace: time.Second,
	}

	// Occupy both shared scan slots for 250ms before releasing one so
	// runImageScan experiences a real queueing delay after waitCtx starts.
	sem := ks.getScanSem()
	require.NoError(t, sem.Acquire(context.Background(), 2))
	go func() {
		time.Sleep(250 * time.Millisecond)
		sem.Release(2)
	}()

	res, err := ks.callScanImage(context.Background(), map[string]any{"image": "docker.io/library/nginx:1.27"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.False(t, res.IsError, "completed findings must not be lost to outer wait deadline: %+v", res.Content)

	var body imageScanResponse
	text, ok := res.Content[0].(mcp.TextContent)
	require.True(t, ok)
	require.NoError(t, json.Unmarshal([]byte(text.Text), &body))
	assert.Equal(t, "completed", body.Status)
	assert.Equal(t, "docker.io/library/nginx:1.27", body.Image)

	select {
	case vexDeadline := <-scanner.sawDeadline:
		require.False(t, vexDeadline.IsZero())
		// VEXDeadline must align with the outer wait started at admission, not a
		// fresh outerWait timer started 250ms later after semaphore acquisition.
		assert.WithinDuration(t, start.Add(outerWait), vexDeadline, 120*time.Millisecond)
	default:
		t.Fatal("expected ScanWithOptions to receive aligned VEXDeadline")
	}
}
