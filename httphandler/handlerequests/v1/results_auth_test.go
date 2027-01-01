package v1_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	v1 "github.com/kubescape/kubescape/v4/httphandler/handlerequests/v1"
	"github.com/kubescape/kubescape/v4/httphandler/listener"
	"github.com/kubescape/storage/pkg/apiauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	testAuthNamespace = "kubescape"
	testAuthAudience  = "kubescape.io"
	testAPIGroup      = "kubescape.io"
	testScanResults   = "scanresults"
)

func newListenerAuthForTest(t *testing.T, grants map[string][]string) (func(http.Handler) http.Handler, func() []authorizationv1.ResourceAttributes) {
	t.Helper()
	var mu sync.Mutex
	var seen []authorizationv1.ResourceAttributes
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		var ssar authorizationv1.SelfSubjectAccessReview
		_ = json.NewDecoder(r.Body).Decode(&ssar)
		ssar.TypeMeta = metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SelfSubjectAccessReview"}
		ssar.Status.Allowed = true
		writeJSON(w, &ssar)
	})
	mux.HandleFunc("/apis/authentication.k8s.io/v1/tokenreviews", func(w http.ResponseWriter, r *http.Request) {
		var tr authenticationv1.TokenReview
		_ = json.NewDecoder(r.Body).Decode(&tr)
		tr.TypeMeta = metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "TokenReview"}
		_, known := grants[tr.Spec.Token]
		tr.Status = authenticationv1.TokenReviewStatus{
			Authenticated: known,
			Audiences:     []string{testAuthAudience},
			User:          authenticationv1.UserInfo{Username: tr.Spec.Token},
		}
		writeJSON(w, &tr)
	})
	mux.HandleFunc("/apis/authorization.k8s.io/v1/subjectaccessreviews", func(w http.ResponseWriter, r *http.Request) {
		var sar authorizationv1.SubjectAccessReview
		_ = json.NewDecoder(r.Body).Decode(&sar)
		sar.TypeMeta = metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"}
		ra := sar.Spec.ResourceAttributes
		allowed := false
		if ra != nil {
			mu.Lock()
			seen = append(seen, *ra)
			mu.Unlock()
			if ra.Group == testAPIGroup && ra.Resource == testScanResults && ra.Namespace == testAuthNamespace {
				allowed = slices.Contains(grants[sar.Spec.User], ra.Verb)
			}
		}
		sar.Status = authorizationv1.SubjectAccessReviewStatus{Allowed: allowed}
		writeJSON(w, &sar)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	testContext := "auth-test-" + uuid.NewString()
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: %s
  name: test-cluster
contexts:
- context:
    cluster: test-cluster
    user: test-user
  name: %s
current-context: %s
users:
- name: test-user
  user:
    token: test-token
`, srv.URL, testContext, testContext)
	kubeconfigPath := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfigPath, []byte(kubeconfig), 0o600))
	t.Setenv("KUBECONFIG", kubeconfigPath)
	t.Setenv("POD_NAMESPACE", testAuthNamespace)
	t.Setenv("KS_API_AUDIENCE", testAuthAudience)
	t.Setenv(apiauth.DisabledEnv, "")

	prevCtx := k8sinterface.GetContextName()
	k8sinterface.SetClusterContextName(testContext)
	t.Cleanup(func() { k8sinterface.SetClusterContextName(prevCtx) })

	auth, err := listener.NewAPIAuth(t.Context())
	require.NoError(t, err)
	return auth, func() []authorizationv1.ResourceAttributes {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(seen)
		seen = nil
		return out
	}
}

func TestSuppressedCancelledResult_AuthBoundary(t *testing.T) {
	out := v1.WithTempOutputDirsForTest(t)
	h := v1.NewResultsHandlerForTest(false)
	auth, seenSARs := newListenerAuthForTest(t, map[string][]string{
		"get-only":    {"get"},
		"delete-only": {"delete"},
		"both":        {"get", "delete"},
	})

	mux := http.NewServeMux()
	mux.Handle("GET /v1/results", auth(http.HandlerFunc(h.GetResults)))
	mux.Handle("DELETE /v1/results", auth(http.HandlerFunc(h.DeleteResults)))

	serve := func(user, method, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("Authorization", "Bearer "+user)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	seedSuppressed := func(t *testing.T) (string, string, string) {
		t.Helper()
		id := uuid.NewString()
		reportPath := filepath.Join(out, id+printer.JsonOutputExt)
		sidecarPath := filepath.Join(out, id+printer.YamlOutputExt)
		require.NoError(t, os.WriteFile(reportPath, []byte(`{"secret":"cancelled"}`), 0o600))
		require.NoError(t, os.WriteFile(sidecarPath, []byte("secret: cancelled\n"), 0o600))
		v1.SuppressCancelledScanForTest(h, id)
		require.True(t, v1.BlocksResultsForTest(h, id))
		return id, reportPath, sidecarPath
	}

	t.Run("get-only principal cannot delete suppressed artifacts via keep=true or removing GET", func(t *testing.T) {
		id, reportPath, sidecarPath := seedSuppressed(t)

		// keep=true is read-only: resultsDeleteGuard checks only get, and the
		// handler must return 204 without deleting the retained files.
		seenSARs()
		rec := serve("get-only", http.MethodGet, "/v1/results?id="+id+"&keep=true")
		require.Equal(t, http.StatusNoContent, rec.Code)
		assert.NotContains(t, rec.Body.String(), "secret")
		require.FileExists(t, reportPath, "get-only keep=true GET must not delete suppressed report")
		require.FileExists(t, sidecarPath, "get-only keep=true GET must not delete suppressed sidecar")
		assert.True(t, v1.BlocksResultsForTest(h, id), "get-only keep=true GET must keep suppression active")
		sars := seenSARs()
		require.Len(t, sars, 1)
		assert.Equal(t, "get", sars[0].Verb)

		// HEAD with keep=true must likewise stay read-only.
		recHead := serve("get-only", http.MethodHead, "/v1/results?id="+id+"&keep=true")
		require.Equal(t, http.StatusNoContent, recHead.Code)
		require.FileExists(t, reportPath)
		require.FileExists(t, sidecarPath)
		assert.True(t, v1.BlocksResultsForTest(h, id))

		// Removing GET without delete permission is rejected by resultsDeleteGuard.
		recRemoving := serve("get-only", http.MethodGet, "/v1/results?id="+id)
		require.Equal(t, http.StatusForbidden, recRemoving.Code)
		require.FileExists(t, reportPath)
		require.FileExists(t, sidecarPath)
		assert.True(t, v1.BlocksResultsForTest(h, id))

		// DELETE without delete permission is rejected by apiauth.
		recDel := serve("get-only", http.MethodDelete, "/v1/results?id="+id)
		require.Equal(t, http.StatusForbidden, recDel.Code)
		require.FileExists(t, reportPath)
		require.FileExists(t, sidecarPath)
		assert.True(t, v1.BlocksResultsForTest(h, id))

		// delete-only principal cannot read via GET (with or without keep=true).
		recDelOnlyGet := serve("delete-only", http.MethodGet, "/v1/results?id="+id)
		require.Equal(t, http.StatusForbidden, recDelOnlyGet.Code)
		recDelOnlyKeep := serve("delete-only", http.MethodGet, "/v1/results?id="+id+"&keep=true")
		require.Equal(t, http.StatusForbidden, recDelOnlyKeep.Code)
		require.FileExists(t, reportPath)
		require.FileExists(t, sidecarPath)
		assert.True(t, v1.BlocksResultsForTest(h, id))

		// Principal with both get and delete can trigger cleanup retry via
		// removing GET; report and sidecar are deleted and suppression retires.
		recBoth := serve("both", http.MethodGet, "/v1/results?id="+id)
		require.Equal(t, http.StatusNoContent, recBoth.Code)
		assert.NotContains(t, recBoth.Body.String(), "secret")
		require.NoFileExists(t, reportPath, "authorized removing GET must delete suppressed report")
		require.NoFileExists(t, sidecarPath, "authorized removing GET must delete suppressed sidecar")
		assert.False(t, v1.BlocksResultsForTest(h, id), "confirmed cleanup must retire suppression")

		// Simulated restart sees 204 because the files were removed.
		restarted := v1.NewResultsHandlerForTest(false)
		wRestart := httptest.NewRecorder()
		restarted.GetResults(wRestart, httptest.NewRequest(http.MethodGet, "/v1/results?id="+id, nil))
		require.Equal(t, http.StatusNoContent, wRestart.Code)
		assert.NotContains(t, wRestart.Body.String(), "secret")
	})

	t.Run("delete-only principal can clean up suppressed artifacts via DELETE", func(t *testing.T) {
		id, reportPath, sidecarPath := seedSuppressed(t)

		rec := serve("delete-only", http.MethodDelete, "/v1/results?id="+id)
		require.Equal(t, http.StatusOK, rec.Code)
		require.NoFileExists(t, reportPath)
		require.NoFileExists(t, sidecarPath)
		assert.False(t, v1.BlocksResultsForTest(h, id))
	})
}
