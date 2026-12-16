package getter

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/kubescape/backend/pkg/client/v1"
	utils "github.com/kubescape/backend/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type blockingRoundTripper struct {
	started chan context.Context
	release chan struct{}
}

func (b *blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	b.started <- req.Context()
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-b.release:
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("{}")),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}
}

const (
	// extra mock API routes

	pathTestPost   = "/test-post"
	pathTestDelete = "/test-delete"
	pathTestGet    = "/test-get"
)

var (
	globalMx sync.Mutex // a mutex to avoid data races on package globals while testing
)

func TestGlobalKSCloudAPIConnector(t *testing.T) {
	t.Parallel()

	globalMx.Lock()
	defer globalMx.Unlock()

	globalKSCloudAPIConnectorMutex.Lock()
	globalKSCloudAPIConnector = nil
	globalKSCloudAPIConnectorMutex.Unlock()

	t.Run("uninitialized global connector should yield an empty KS client", func(t *testing.T) {
		empty := v1.NewEmptyKSCloudAPI()
		require.EqualValues(t, empty, GetKSCloudAPIConnector())
	})

	t.Run("initialized global connector should yield the same pointer", func(t *testing.T) {
		ksCloud, _ := v1.NewKSCloudAPI("test-123", "test-456", "account", "token")
		SetKSCloudAPIConnector(ksCloud)

		client := GetKSCloudAPIConnector()
		require.Equal(t, ksCloud, client)
		require.Equal(t, client, GetKSCloudAPIConnector())
	})
}

func TestKSCloudAPIAdapterPropagatesCancellationToRequests(t *testing.T) {
	type contextKey struct{}

	tests := []struct {
		name string
		call func(context.Context, *KSCloudAPIAdapter) error
	}{
		{
			name: "exceptions",
			call: func(ctx context.Context, adapter *KSCloudAPIAdapter) error {
				_, err := adapter.GetExceptions(ctx, "cluster")
				return err
			},
		},
		{
			name: "control inputs",
			call: func(ctx context.Context, adapter *KSCloudAPIAdapter) error {
				_, err := adapter.GetControlsInputs(ctx, "cluster")
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			transport := &blockingRoundTripper{
				started: make(chan context.Context, 1),
				release: make(chan struct{}),
			}
			t.Cleanup(func() { close(transport.release) })

			cloudAPI, err := v1.NewKSCloudAPI(
				"https://api.example.com",
				"https://report.example.com",
				"account",
				"token",
				v1.WithHTTPClient(&http.Client{Transport: transport}),
			)
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), contextKey{}, tt.name))
			result := make(chan error, 1)
			go func() {
				result <- tt.call(ctx, &KSCloudAPIAdapter{KSCloudAPI: cloudAPI})
			}()

			select {
			case requestCtx := <-transport.started:
				require.Equal(t, tt.name, requestCtx.Value(contextKey{}))
			case <-time.After(time.Second):
				t.Fatal("request did not reach the HTTP transport")
			}
			cancel()

			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("request did not stop after context cancellation")
			}
		})
	}
}

func TestHttpPost(t *testing.T) {
	client := http.DefaultClient
	hdrs := map[string]string{"key": "value"}

	srv := mockAPIServer(t)
	t.Cleanup(srv.Close)

	t.Run("HttpPost should POST", func(t *testing.T) {
		type VersionCheckResponse struct {
			Client          string  `json:"client"`          // kubescape
			ClientUpdate    string  `json:"clientUpdate"`    // kubescape latest version
			Framework       float32 `json:"framework"`       // framework name
			FrameworkUpdate int64   `json:"frameworkUpdate"` // framework latest version
			Message         string  `json:"message"`         // alert message
		}
		body := &VersionCheckResponse{
			Client:          "kubescape",
			ClientUpdate:    "v3.0.0",
			Framework:       45.3,
			FrameworkUpdate: 29,
			Message:         "",
		}

		reqBody, err := json.Marshal(*body)
		require.NoError(t, err)

		resp, _, err := HTTPPost(client, srv.URL(pathTestPost), reqBody, hdrs)
		require.NoError(t, err)

		respString, err := utils.Decode[*VersionCheckResponse](resp)
		require.NoError(t, err)
		require.Equal(t, body, respString)
	})
}

type testServer struct {
	*httptest.Server
}

func (s *testServer) URL(pth string) string {
	pth = strings.TrimLeft(pth, "/")

	return fmt.Sprintf("%s/%s", s.Server.URL, pth)
}

func mockAPIServer(t testing.TB) *testServer {
	h := http.NewServeMux()

	// test options: regular mock (default), error or garbled JSON output
	server := &testServer{
		Server: httptest.NewServer(h),
	}

	h.HandleFunc(pathTestPost, func(w http.ResponseWriter, r *http.Request) {
		require.Truef(t, strings.EqualFold(http.MethodPost, r.Method), "expected a POST method called, but got %q", r.Method)
		// write a json response here
		defer func() { _ = r.Body.Close() }()
		_, _ = io.Copy(w, r.Body)

	})

	return server
}

func TestHTTPPost_ReusesConnectionOnError(t *testing.T) {
	var activeConns int32

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		// Return a body larger than 1024 bytes (ErrAPI reads max 1024)
		io.WriteString(w, strings.Repeat("A", 2048))
	}))
	ts.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&activeConns, 1)
		}
	}
	ts.Start()
	defer ts.Close()

	client := ts.Client()

	// Make 5 requests. If connections are reused, activeConns should be 1.
	for i := 0; i < 5; i++ {
		_, _, err := HTTPPost(client, ts.URL, []byte("test"), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "500 Internal Server Error")
		assert.Contains(t, err.Error(), strings.Repeat("A", 1024))
	}

	assert.Equal(t, int32(1), atomic.LoadInt32(&activeConns), "Bug: HTTPPost leaks connections on error by not draining the response body")
}

type countingReadCloser struct {
	io.ReadCloser
	readBytes *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.readBytes.Add(int64(n))
	return n, err
}

type countingRoundTripper struct {
	base      http.RoundTripper
	readBytes *atomic.Int64
}

func (rt *countingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		resp.Body = &countingReadCloser{
			ReadCloser: resp.Body,
			readBytes:  rt.readBytes,
		}
	}
	return resp, err
}

func TestHTTPPost_BoundsErrorResponseDrain(t *testing.T) {
	const oversizedErrorBytes = 4 << 20 // 4 MiB
	const maxExpectedReadBytes = int64(1024 + (64 << 10))

	cases := []struct {
		name         string
		setLength    bool
		expectReason bool
	}{
		{
			name:         "oversized fixed-length error body",
			setLength:    true,
			expectReason: true,
		},
		{
			name:         "chunked oversized error stream",
			setLength:    false,
			expectReason: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.setLength {
					w.Header().Set("Content-Length", strconv.Itoa(oversizedErrorBytes))
				}
				w.WriteHeader(http.StatusInternalServerError)
				chunk := []byte(strings.Repeat("E", 32<<10))
				for remaining := oversizedErrorBytes; remaining > 0; remaining -= len(chunk) {
					toWrite := chunk
					if remaining < len(toWrite) {
						toWrite = chunk[:remaining]
					}
					if _, err := w.Write(toWrite); err != nil {
						return
					}
					if f, ok := w.(http.Flusher); ok && !tc.setLength {
						f.Flush()
					}
				}
			}))
			defer ts.Close()

			var readBytes atomic.Int64
			client := ts.Client()
			client.Transport = &countingRoundTripper{
				base:      client.Transport,
				readBytes: &readBytes,
			}

			_, _, err := HTTPPost(client, ts.URL, []byte("test"), nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "500 Internal Server Error")
			if tc.expectReason {
				assert.Contains(t, err.Error(), strings.Repeat("E", 1024))
			}
			assert.LessOrEqual(t, readBytes.Load(), maxExpectedReadBytes)
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestKSCloudAPIConnector_NilGuards(t *testing.T) {
	t.Run("GetKSCloudAPIConnector handles nil KsCloudOptions", func(t *testing.T) {
		globalMx.Lock()
		defer globalMx.Unlock()

		globalKSCloudAPIConnectorMutex.Lock()
		prev := globalKSCloudAPIConnector
		globalKSCloudAPIConnector = &v1.KSCloudAPI{}
		globalKSCloudAPIConnectorMutex.Unlock()
		t.Cleanup(func() {
			globalKSCloudAPIConnectorMutex.Lock()
			globalKSCloudAPIConnector = prev
			globalKSCloudAPIConnectorMutex.Unlock()
		})

		got := GetKSCloudAPIConnector()
		require.NotNil(t, got)
		assert.Nil(t, got.KsCloudOptions)
	})

	t.Run("HTTPPost handles nil client", func(t *testing.T) {
		_, _, err := HTTPPost(nil, "https://example.com/api", []byte("{}"), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "client is nil")
	})

	t.Run("HTTPPost handles error response with nil body", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusBadGateway,
					Status:     "502 Bad Gateway",
					Header:     make(http.Header),
					Request:    req,
				}, nil
			}),
		}

		_, _, err := HTTPPost(client, "https://example.com/api", []byte("{}"), nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "502 Bad Gateway")
	})

	t.Run("HTTPPost handles nil response without error", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, nil
			}),
		}

		_, _, err := HTTPPost(client, "https://example.com/api", []byte("{}"), nil)
		require.Error(t, err)
	})
}
