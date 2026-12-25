package imagescan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// serveRawHTTP2 answers every request with an HTTP/2 response whose header
// has the given name. A real server would not send it, so the frames are
// written by hand. It returns the address and a client that trusts the server.
func serveRawHTTP2(t *testing.T, headerName string) (string, *x509.CertPool) {
	t.Helper()
	// Only used for its certificate.
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(cert.Close)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: cert.TLS.Certificates,
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				preface := make([]byte, len(http2.ClientPreface))
				if _, err := io.ReadFull(conn, preface); err != nil {
					return
				}
				framer := http2.NewFramer(conn, conn)
				if framer.WriteSettings() != nil {
					return
				}
				for {
					frame, err := framer.ReadFrame()
					if err != nil {
						return
					}
					switch f := frame.(type) {
					case *http2.SettingsFrame:
						if !f.IsAck() && framer.WriteSettingsAck() != nil {
							return
						}
					case *http2.HeadersFrame:
						var block bytes.Buffer
						encoder := hpack.NewEncoder(&block)
						_ = encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
						_ = encoder.WriteField(hpack.HeaderField{Name: headerName, Value: "x"})
						_ = framer.WriteHeaders(http2.HeadersFrameParam{
							StreamID: f.StreamID, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true,
						})
					}
				}
			}()
		}
	}()
	return listener.Addr().String(), pool
}

// serveRawProxy answers the CONNECT request of an HTTPS request with response.
func serveRawProxy(t *testing.T, response string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				request := make([]byte, 4096)
				if _, err := conn.Read(request); err != nil {
					return
				}
				_, _ = conn.Write([]byte(response))
			}()
		}
	}()
	return listener.Addr().String()
}

func getThroughDBTransport(t *testing.T, transport *http.Transport, target string) error {
	t.Helper()
	client := &http.Client{Transport: redirectCheckTransport{transport}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		return nil
	}
	return redactDBError(err)
}

func TestRedirectCheckTransport_MalformedHTTP2HeaderIsNotShown(t *testing.T) {
	for name, headerName := range map[string]string{
		"nul in the name":         "query-token\x00",
		"space in the name":       "query token",
		"upper case name":         "Query-Token",
		"unknown pseudo-header":   ":query-token",
		"duplicate pseudo-header": ":status",
	} {
		t.Run(name, func(t *testing.T) {
			addr, pool := serveRawHTTP2(t, headerName)
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}

			err := getThroughDBTransport(t, transport, "https://"+addr+"/latest.json")

			require.Error(t, err)
			assert.NotContains(t, err.Error(), "oken")
			assert.NotContains(t, err.Error(), "pseudo-header")
			assert.ErrorContains(t, err, "malformed HTTP response")
		})
	}
}

func TestRedactDBError_HTTP2PseudoHeaders(t *testing.T) {
	for name, msg := range map[string]string{
		"invalid pseudo-header":   `stream error: stream ID 1; PROTOCOL_ERROR; invalid pseudo-header ":query-token"`,
		"duplicate pseudo-header": `stream error: stream ID 1; PROTOCOL_ERROR; duplicate pseudo-header ":query-token"`,
	} {
		t.Run(name, func(t *testing.T) {
			err := redactDBError(errors.New(msg))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "query-token")
			assert.Equal(t, errMalformedDBResponse, err)
		})
	}
}

func TestRedirectCheckTransport_MalformedProxyAnswerIsNotShown(t *testing.T) {
	tests := []struct {
		name     string
		response string
		reason   string
	}{
		{"length is not valid", "HTTP/1.1 200 Connection established\r\nContent-Length: query-token\r\n\r\n", "malformed HTTP response"},
		{"transfer encoding is not valid", "HTTP/1.1 200 Connection established\r\nTransfer-Encoding: query-token\r\n\r\n", "malformed HTTP response"},
		{"status line is not valid", "query-token\r\n\r\n", "malformed HTTP response"},
		{"proxy refuses", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "Forbidden"},
		{"proxy closes the connection", "", "EOF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy := serveRawProxy(t, tt.response)
			proxyURL, err := url.Parse("http://" + proxy)
			require.NoError(t, err)
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.Proxy = http.ProxyURL(proxyURL)

			err = getThroughDBTransport(t, transport, "https://mirror.example.test/latest.json")

			require.Error(t, err)
			assert.NotContains(t, err.Error(), "-token")
			assert.ErrorContains(t, err, tt.reason)
		})
	}
}

func TestRedactDBError_DecodedURLTextIsNotAMalformedResponse(t *testing.T) {
	for name, tt := range map[string]struct{ in, want string }{
		"invalid pseudo-header":   {"no checksum found in: http://host/sums?key=invalid pseudo-header", "no checksum found in: <url>"},
		"duplicate pseudo-header": {"no checksum found in: http://host/sums?key=duplicate pseudo-header", "no checksum found in: <url>"},
		"invalid header field":    {"invalid source string: http://host/db?key=invalid header field", "invalid source string: <url>"},
		"malformed HTTP":          {"invalid source string: http://host/db?key=malformed HTTP", "invalid source string: <url>"},
	} {
		t.Run(name, func(t *testing.T) {
			err := redactDBError(errors.New(tt.in))
			require.EqualError(t, err, tt.want)
			assert.NotEqual(t, errMalformedDBResponse, err)
			assert.NotContains(t, err.Error(), "host")
		})
	}
}
