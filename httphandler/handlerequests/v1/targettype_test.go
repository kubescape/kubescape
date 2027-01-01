package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The API documents "framework" as the default targetType, so a scan request
// with targetNames and no targetType scans the named frameworks.
func TestScanRequestTargetNamesWithoutTargetType(t *testing.T) {
	cases := []struct {
		name            string
		body            string
		wantScanAll     bool
		wantIdentifiers []cautils.PolicyIdentifier
	}{
		{
			name: "framework names",
			body: `{"targetNames":["nsa","mitre"]}`,
			wantIdentifiers: []cautils.PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
				{Identifier: "mitre", Kind: apisv1.KindFramework},
			},
		},
		{
			name: "same as with targetType framework",
			body: `{"targetType":"framework","targetNames":["nsa","mitre"]}`,
			wantIdentifiers: []cautils.PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
				{Identifier: "mitre", Kind: apisv1.KindFramework},
			},
		},
		{
			name:        "all keyword",
			body:        `{"targetNames":["all"]}`,
			wantScanAll: true,
		},
		{
			name:        "all keyword with spaces",
			body:        `{"targetNames":[" all "]}`,
			wantScanAll: true,
		},
		{
			name:        "all keyword with spaces and targetType framework",
			body:        `{"targetType":"framework","targetNames":[" all "]}`,
			wantScanAll: true,
		},
		{
			name:        "all keyword and other names",
			body:        `{"targetNames":["all","not-a-framework"]}`,
			wantScanAll: true,
		},
		{
			name:        "empty name and other names",
			body:        `{"targetNames":["","not-a-framework"]}`,
			wantScanAll: true,
		},
		{
			name: "blank name and a framework name",
			body: `{"targetNames":[" ","nsa"]}`,
			wantIdentifiers: []cautils.PolicyIdentifier{
				{Identifier: "nsa", Kind: apisv1.KindFramework},
			},
		},
		{
			name:        "only blank names",
			body:        `{"targetNames":[" "]}`,
			wantScanAll: true,
		},
		{
			name:        "no targetNames",
			body:        `{}`,
			wantScanAll: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scanAll, ids := targetsOfScan(t, c.body)
			t.Logf("body=%s -> scanAll=%v frameworks=%v", c.body, scanAll, ids)
			assert.Equal(t, c.wantScanAll, scanAll)
			assert.Equal(t, c.wantIdentifiers, ids)
		})
	}
}

// targetsOfScan posts body to /v1/scan and returns what the scan was asked to
// evaluate: all frameworks, or the policies it was given.
func targetsOfScan(t *testing.T, body string) (bool, []cautils.PolicyIdentifier) {
	t.Helper()
	withTempOutputDirs(t)
	originalScan := scanImpl
	t.Cleanup(func() { scanImpl = originalScan })
	var scanAll bool
	var ids []cautils.PolicyIdentifier
	scanImpl = func(_ context.Context, scanInfo *cautils.ScanInfo, policyIdentifiers []cautils.PolicyIdentifier, _ string, _ bool) (*reporthandlingv2.PostureReport, error) {
		scanAll = scanInfo.ScanAll
		ids = policyIdentifiers
		resolved, _ := printer.ResolveOutputFile(scanInfo.Format, scanInfo.Output, "")
		return nil, os.WriteFile(resolved, []byte("{}"), 0o600)
	}

	h := NewHTTPHandler(false)
	w := httptest.NewRecorder()
	h.Scan(w, httptest.NewRequest(http.MethodPost, "/v1/scan?wait=true", strings.NewReader(body)))
	// Shutdown waits for the scan worker, so scanAll and ids are safe to read after it.
	require.NoError(t, h.Shutdown(context.Background(), 5*time.Second))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return scanAll, ids
}
