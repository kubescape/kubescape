package reporter

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	v1 "github.com/kubescape/backend/pkg/client/v1"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/require"
)

func TestSendReportCancelsInFlightUpload(t *testing.T) {
	started := make(chan struct{}, 1)
	disconnected := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := &testServer{Server: httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		started <- struct{}{}
		select {
		case <-r.Context().Done():
			disconnected <- struct{}{}
			// Wait for test cleanup instead of returning normally, which would let
			// net/http flush an implicit 200 OK onto the half-closed TLS connection
			// after close_notify before the client's TCP fd closes.
			<-release
		case <-release:
			_, _ = w.Write([]byte("{}"))
		}
	}))}
	srv.StartTLS()
	defer srv.Close()
	defer close(release)

	const account = "00000000-0000-0000-0000-000000000001"
	const key = "00000000-0000-0000-0000-000000000002"
	client, err := v1.NewKSCloudAPI(srv.Root(), srv.Root(), account, key, v1.WithHTTPClient(hijackedClient(t, srv)))
	require.NoError(t, err)
	reporter := NewReportEventReceiver(&TenantConfigMock{accountID: account, accessKey: key}, "cancel-test", SubmitContextScan, client)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- reporter.sendReport(ctx, &reporthandlingv2.PostureReport{}, 0, true) }()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("upload did not reach the server")
	}
	cancel()
	select {
	case err := <-returned:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("report upload did not return after scan cancellation")
	}
	select {
	case <-disconnected:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe upload cancellation")
	}
}
