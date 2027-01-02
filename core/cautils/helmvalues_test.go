package cautils

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHelmValueOptions_MergeValues_BoundsAndNonRegularInputs(t *testing.T) {
	t.Run("oversized -f values file rejected", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "128")
		valFile := filepath.Join(t.TempDir(), "values.yaml")
		require.NoError(t, os.WriteFile(valFile, []byte("note: "+strings.Repeat("a", 256)+"\n"), 0o600))

		_, err := (HelmValueOptions{ValueFiles: []string{valFile}}).MergeValues()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateTooLarge)
	})

	t.Run("oversized --set-file rejected", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "128")
		dataFile := filepath.Join(t.TempDir(), "config.txt")
		require.NoError(t, os.WriteFile(dataFile, []byte(strings.Repeat("b", 256)), 0o600))

		_, err := (HelmValueOptions{FileValues: []string{"cfg=" + dataFile}}).MergeValues()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateTooLarge)
	})

	t.Run("oversized stdin values rejected", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "128")
		stdin := strings.NewReader("note: " + strings.Repeat("c", 256) + "\n")

		_, err := mergeBoundedHelmValues(HelmValueOptions{ValueFiles: []string{"-"}}, stdin)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateTooLarge)
	})

	t.Run("oversized HTTP values URL rejected", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "128")
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("note: " + strings.Repeat("d", 512) + "\n"))
		}))
		defer ts.Close()

		_, err := (HelmValueOptions{ValueFiles: []string{ts.URL}}).MergeValues()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateTooLarge)
	})

	t.Run("HTTP client timeout prevents hung values server", func(t *testing.T) {
		done := make(chan struct{})
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-done:
			}
		}))
		defer func() {
			close(done)
			ts.Close()
		}()

		client := &http.Client{Timeout: 50 * time.Millisecond}
		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{ts.URL}}, nil, client)
		require.Error(t, err)
	})

	t.Run("non-regular values path rejected", func(t *testing.T) {
		if _, err := os.Stat("/dev/null"); err != nil {
			t.Skip("/dev/null unavailable")
		}
		_, err := (HelmValueOptions{ValueFiles: []string{"/dev/null"}}).MergeValues()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateNotRegular)
	})

	t.Run("valid -f, --set-file, --set, and HTTP URL merge in precedence order", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "4096")
		dir := t.TempDir()
		f1 := filepath.Join(dir, "base.yaml")
		f2 := filepath.Join(dir, "extra.txt")
		require.NoError(t, os.WriteFile(f1, []byte("replicas: 2\napp:\n  env: staging\n"), 0o600))
		require.NoError(t, os.WriteFile(f2, []byte("secret-value"), 0o600))

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("app:\n  env: prod\n"))
		}))
		defer ts.Close()

		merged, err := (HelmValueOptions{
			ValueFiles:   []string{f1, ts.URL},
			Values:       []string{"replicas=3"},
			StringValues: []string{"app.tag=v1"},
			FileValues:   []string{"app.config=" + f2},
		}).MergeValues()
		require.NoError(t, err)
		assert.EqualValues(t, 3, merged["replicas"])
		app := merged["app"].(map[string]any)
		assert.Equal(t, "prod", app["env"])
		assert.Equal(t, "v1", app["tag"])
		assert.Equal(t, "secret-value", app["config"])
	})
}

func injectURLCredentials(rawURL, user, password string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if password == "" {
		u.User = url.User(user)
	} else {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}

func TestHelmValueOptions_MergeValues_RedactsURLCredentialsAndBlocksUnsafeRedirects(t *testing.T) {
	const (
		secretUser    = "ci-fixture-user"
		secretPass    = "ci-fixture-pass-123"
		fixtureBareID = "bare-identity-value-456"
	)

	assertRedacted := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secretUser)
		assert.NotContains(t, err.Error(), secretPass)
		assert.NotContains(t, err.Error(), fixtureBareID)
	}

	t.Run("redacts credentials from HTTP error status", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "forbidden", http.StatusForbidden)
		}))
		defer ts.Close()

		credURL := injectURLCredentials(ts.URL+"/values.yaml", secretUser, secretPass)
		_, err := (HelmValueOptions{ValueFiles: []string{credURL}}).MergeValues()
		assertRedacted(t, err)
		assert.Contains(t, err.Error(), "/values.yaml")
	})

	t.Run("redacts credentials from oversized HTTP response error", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "32")
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("note: " + strings.Repeat("x", 128) + "\n"))
		}))
		defer ts.Close()

		credURL := injectURLCredentials(ts.URL+"/large.yaml", secretUser, secretPass)
		_, err := (HelmValueOptions{ValueFiles: []string{credURL}}).MergeValues()
		assertRedacted(t, err)
		assert.ErrorIs(t, err, ErrHelmTemplateTooLarge)
	})

	t.Run("redacts credentials from invalid YAML parse error", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(":\n\t[invalid"))
		}))
		defer ts.Close()

		credURL := injectURLCredentials(ts.URL+"/bad.yaml", secretUser, secretPass)
		_, err := (HelmValueOptions{ValueFiles: []string{credURL}}).MergeValues()
		assertRedacted(t, err)
		assert.Contains(t, err.Error(), "failed to parse")
	})

	t.Run("redacts credentials and bare username tokens from transport errors in -f and --set-file", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			url  string
		}{
			{name: "user and password", url: "http://" + secretUser + ":" + secretPass + "@127.0.0.1:0/values.yaml"},
			{name: "bare token as username", url: "http://" + fixtureBareID + "@127.0.0.1:0/values.yaml"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := (HelmValueOptions{ValueFiles: []string{tc.url}}).MergeValues()
				assertRedacted(t, err)

				_, err = (HelmValueOptions{FileValues: []string{"cfg=" + tc.url}}).MergeValues()
				assertRedacted(t, err)
			})
		}
	})

	t.Run("redacts credentials from unsupported scheme errors", func(t *testing.T) {
		_, err := (HelmValueOptions{ValueFiles: []string{"ftp://" + secretUser + ":" + secretPass + "@charts.example.com/values.yaml"}}).MergeValues()
		assertRedacted(t, err)
		assert.Contains(t, err.Error(), "unsupported Helm values source scheme")
	})

	t.Run("blocks https to http scheme downgrade redirect", func(t *testing.T) {
		var targetHits atomic.Int32
		httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte("downgraded: true\n"))
		}))
		defer httpTarget.Close()

		httpsSource := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpTarget.URL+"/values.yaml", http.StatusFound)
		}))
		defer httpsSource.Close()

		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{httpsSource.URL + "/values.yaml"}}, nil, httpsSource.Client())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "scheme downgrade from https")
		assert.Zero(t, targetHits.Load())
	})

	t.Run("blocks cross-origin redirect when URL carries credentials", func(t *testing.T) {
		var targetHits atomic.Int32
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte("leaked: true\n"))
		}))
		defer target.Close()

		source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/values.yaml", http.StatusTemporaryRedirect)
		}))
		defer source.Close()

		credURL := injectURLCredentials(source.URL+"/values.yaml", secretUser, secretPass)
		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{credURL}}, nil, source.Client())
		assertRedacted(t, err)
		assert.Contains(t, err.Error(), "credentials cannot leave origin")
		assert.Zero(t, targetHits.Load())
	})

	t.Run("allows same-origin https redirect and unauthenticated cross-origin http redirect", func(t *testing.T) {
		t.Setenv(MaxFileSizeEnvVar, "4096")
		source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/same" {
				http.Redirect(w, r, "/final", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("app:\n  tier: core\n"))
		}))
		defer source.Close()

		credSameOrigin := injectURLCredentials(source.URL+"/same", secretUser, secretPass)
		merged, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{credSameOrigin}}, nil, source.Client())
		require.NoError(t, err)
		assert.Equal(t, "core", merged["app"].(map[string]any)["tier"])

		publicTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("app:\n  tier: edge\n"))
		}))
		defer publicTarget.Close()

		publicSource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, publicTarget.URL+"/values.yaml", http.StatusFound)
		}))
		defer publicSource.Close()

		merged, err = (HelmValueOptions{ValueFiles: []string{publicSource.URL}}).MergeValues()
		require.NoError(t, err)
		assert.Equal(t, "edge", merged["app"].(map[string]any)["tier"])
	})

	t.Run("redacts malformed URLs and blocks non-HTTP redirect schemes", func(t *testing.T) {
		assert.Equal(t, "https://bad host/values.yaml", sanitizeHelmValueSource("https://"+secretUser+":"+secretPass+"@bad host/values.yaml"))
		assert.Equal(t, `C:\charts\values.yaml`, sanitizeHelmValueSource(`C:\charts\values.yaml`))

		for _, tc := range []struct {
			name string
			url  string
		}{
			{name: "invalid escape", url: "https://" + secretUser + ":" + secretPass + "@host.example/%zz/values.yaml"},
			{name: "space in host", url: "https://" + secretUser + ":" + secretPass + "@ho st.example/values.yaml"},
			{name: "scheme-relative", url: "//" + secretUser + ":" + secretPass + "@host.example/values.yaml"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := (HelmValueOptions{ValueFiles: []string{tc.url}}).MergeValues()
				assertRedacted(t, err)

				_, err = (HelmValueOptions{FileValues: []string{"k=" + tc.url}}).MergeValues()
				assertRedacted(t, err)
			})
		}

		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		}))
		defer source.Close()

		_, err := (HelmValueOptions{ValueFiles: []string{source.URL}}).MergeValues()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported scheme")
	})

	t.Run("redacts passwords that contain a raw '#', '?' or '/'", func(t *testing.T) {
		const host = "charts.example.com"
		// Fails like a DNS lookup, which names the host it was given, without
		// using the network.
		offline := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: lookup " + req.URL.Hostname() + ": no such host")
		})}
		for _, sep := range []string{"#", "?", "/"} {
			// "ci-fixture" makes url.Parse fail; "123", "" and no password at
			// all parse, with the user name as the host.
			for _, userinfo := range []string{
				secretUser + ":ci-fixture" + sep + "pass-123",
				secretUser + ":123" + sep + "pass-123",
				secretUser + ":" + sep + "pass-123",
				secretUser + sep + "pass-123",
			} {
				for _, prefix := range []string{"https://", "//"} {
					source := prefix + userinfo + "@" + host + "/values.yaml"
					t.Run(prefix+userinfo, func(t *testing.T) {
						assert.Equal(t, prefix+host+"/values.yaml", sanitizeHelmValueSource(source))
						for _, opts := range []HelmValueOptions{
							{ValueFiles: []string{source}},
							{FileValues: []string{"k=" + source}},
						} {
							_, err := mergeBoundedHelmValuesWithClient(opts, nil, offline)
							require.Error(t, err)
							assert.NotContains(t, err.Error(), secretUser)
							assert.NotContains(t, err.Error(), "ci-fixture")
							assert.NotContains(t, err.Error(), "pass-123")
						}
					})
				}
			}
		}
	})

	t.Run("redacts passwords with a raw '@' before a raw '#', '?' or '/'", func(t *testing.T) {
		const host = "charts.example.com"
		offline := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: lookup " + req.URL.Hostname() + ": no such host")
		})}
		for _, sep := range []string{"#", "?", "/"} {
			for _, prefix := range []string{"https://", "//", "ftp://"} {
				// url.Parse takes "ci" as the password and "fixture" as the
				// host, and the rest of the password lands in the path, query
				// or fragment.
				source := prefix + secretUser + ":ci@fixture" + sep + "pass-123@" + host + "/values.yaml"
				t.Run(source, func(t *testing.T) {
					assert.Equal(t, prefix+host+"/values.yaml", sanitizeHelmValueSource(source))
					for _, opts := range []HelmValueOptions{
						{ValueFiles: []string{source}},
						{FileValues: []string{"k=" + source}},
					} {
						_, err := mergeBoundedHelmValuesWithClient(opts, nil, offline)
						require.Error(t, err)
						assert.NotContains(t, err.Error(), secretUser)
						assert.NotContains(t, err.Error(), "fixture")
						assert.NotContains(t, err.Error(), "pass-123")
					}
				})
			}
		}
	})

	t.Run("redacts scheme-relative URL userinfo in url.Error.URL and sanitizeHelmValueSource", func(t *testing.T) {
		assert.Equal(t, "//other.example/values.yaml", sanitizeHelmValueSource("//"+secretUser+":"+secretPass+"@other.example/values.yaml"))
		assert.Equal(t, "/tmp/user@org/values.yaml", sanitizeHelmValueSource("/tmp/user@org/values.yaml"))

		source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "//"+secretUser+":"+secretPass+"@other.example/values.yaml")
			w.WriteHeader(http.StatusFound)
		}))
		defer source.Close()

		credURL := injectURLCredentials(source.URL+"/start", secretUser, secretPass)
		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{credURL}}, nil, source.Client())
		assertRedacted(t, err)
		assert.Contains(t, err.Error(), "//other.example/values.yaml")

		var urlErr *url.Error
		require.ErrorAs(t, err, &urlErr)
		assert.Equal(t, "//other.example/values.yaml", urlErr.URL)
		assertRedacted(t, urlErr)
	})

	t.Run("redacts credentials embedded in redirect parse errors with invalid escapes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			user string
			pass string
		}{
			{name: "standard userinfo", user: secretUser, pass: secretPass},
			{name: "userinfo with apostrophes", user: "ci-user'1", pass: "ci-val'123"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Location", "https://"+tc.user+":"+tc.pass+"@example.com/%zz")
					w.WriteHeader(http.StatusFound)
				}))
				defer source.Close()

				_, err := (HelmValueOptions{ValueFiles: []string{source.URL}}).MergeValues()
				require.Error(t, err)
				assert.NotContains(t, err.Error(), tc.user)
				assert.NotContains(t, err.Error(), tc.pass)
				assert.Contains(t, err.Error(), "https://example.com/%zz")

				var urlErr *url.Error
				require.ErrorAs(t, err, &urlErr)
				assert.NotContains(t, urlErr.Error(), tc.user)
				assert.NotContains(t, urlErr.Error(), tc.pass)
				require.NotNil(t, urlErr.Err)
				assert.NotContains(t, urlErr.Err.Error(), tc.user)
				assert.NotContains(t, urlErr.Err.Error(), tc.pass)
				if unwrapped := errors.Unwrap(err); unwrapped != nil {
					assert.NotContains(t, unwrapped.Error(), tc.user)
					assert.NotContains(t, unwrapped.Error(), tc.pass)
				}
			})
		}
	})

	t.Run("redacts a redirect destination whose password holds a raw '#', '?' or '/'", func(t *testing.T) {
		const host = "charts.example.com"
		for _, sep := range []string{"#", "?", "/"} {
			// "123" parses with the user name as the host; "ci-secret" doesn't
			// parse at all, so the client fails on the Location header itself;
			// "ci@ci-secret" parses with part of the password as userinfo and
			// the rest as the host.
			for _, password := range []string{"123", "ci-secret", "ci@ci-secret"} {
				location := "https://" + secretUser + ":" + password + sep + "pass-123@other.example/values.yaml"
				t.Run(location, func(t *testing.T) {
					// The source itself has no credentials, and any other host fails
					// like a DNS lookup without using the network.
					offline := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Hostname() == host {
							return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {location}},
								Body: http.NoBody, Request: req}, nil
						}
						return nil, errors.New("dial tcp: lookup " + req.URL.Hostname() + ": no such host")
					})}
					_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{"https://" + host + "/values.yaml"}}, nil, offline)
					require.Error(t, err)
					assert.NotContains(t, err.Error(), secretUser)
					assert.NotContains(t, err.Error(), "ci-secret")
					assert.NotContains(t, err.Error(), "pass-123")
				})
			}
		}
	})

	t.Run("preserves transport errors for credentialed URLs with an @ in the path", func(t *testing.T) {
		const sourceURL = "https://source.example/values.yaml"
		credURL := "https://" + secretUser + ":" + secretPass + "@charts.example/a@b/values.yaml"
		marker := errors.New("custom transport failure")
		client := &http.Client{Transport: helmValuesRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == sourceURL {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": {credURL}},
					Body:       http.NoBody,
					Request:    req,
				}, nil
			}
			return nil, marker
		})}

		for _, tc := range []struct {
			name   string
			source string
		}{
			{name: "direct source", source: credURL},
			{name: "redirect destination", source: sourceURL},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{tc.source}}, nil, client)
				assertRedacted(t, err)
				assert.Contains(t, err.Error(), marker.Error())
				assert.NotContains(t, err.Error(), "its user info ends early")
				assert.ErrorIs(t, err, marker)

				var urlErr *url.Error
				require.ErrorAs(t, err, &urlErr)
				assertRedacted(t, urlErr)
			})
		}
	})

	t.Run("matches a transport error whose own message needs redaction", func(t *testing.T) {
		source := "https://" + secretUser + ":" + secretPass + "@charts.example/a@b/values.yaml"
		marker := errors.New("transport failed for https://" + secretUser + ":" + secretPass + "@inner.example/values.yaml")
		client := &http.Client{Transport: helmValuesRoundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, marker
		})}

		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{source}}, nil, client)
		assertRedacted(t, err)
		assert.ErrorIs(t, err, marker)

		var urlErr *url.Error
		require.ErrorAs(t, err, &urlErr)
		assert.Contains(t, urlErr.Err.Error(), "transport failed for https://inner.example/values.yaml")
		for cause := error(urlErr); cause != nil; cause = errors.Unwrap(cause) {
			assertRedacted(t, cause)
		}
	})

	t.Run("keeps password fragments out of the error chain", func(t *testing.T) {
		for _, sep := range []string{"/", "?", "#"} {
			source := "https://" + secretUser + ":ci@fixture" + sep + "pass-123@charts.example/values.yaml"
			for _, tc := range []struct {
				name   string
				cause  error
				reason string
			}{
				{
					name:   "hostname in a DNS error",
					cause:  &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "fixture", IsNotFound: true}},
					reason: "no such host",
				},
				{
					name:   "full URL in the message",
					cause:  errors.New("transport failed for " + source),
					reason: "transport failed",
				},
			} {
				t.Run(tc.name+" with "+sep, func(t *testing.T) {
					client := &http.Client{Transport: helmValuesRoundTripperFunc(func(*http.Request) (*http.Response, error) {
						return nil, tc.cause
					})}
					_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{source}}, nil, client)
					require.ErrorIs(t, err, tc.cause)
					assert.Contains(t, err.Error(), tc.reason)
					var urlErr *url.Error
					require.ErrorAs(t, err, &urlErr)
					for cause := err; cause != nil; cause = errors.Unwrap(cause) {
						assert.NotContains(t, cause.Error(), "fixture")
						assert.NotContains(t, cause.Error(), "pass-123")
					}
				})
			}
		}
	})

	t.Run("redacts a short hostname without touching other words", func(t *testing.T) {
		// The path repeats the host, so the hidden part has to be redacted as a whole.
		source := "https://" + secretUser + ":" + secretPass + "@a/a/pass-123@y/values.yaml"
		for _, tc := range []struct {
			name  string
			cause error
			want  string
		}{
			{name: "no hostname", cause: context.DeadlineExceeded, want: "context deadline exceeded"},
			{name: "DNS error", cause: &net.DNSError{Err: "no such host", Name: "a", IsNotFound: true}, want: "lookup [redacted]: no such host"},
			{name: "hostname with a port", cause: errors.New("dial tcp: lookup a:443 failed"), want: "lookup [redacted]:443 failed"},
			{name: "full URL", cause: errors.New("transport failed for " + source), want: "transport failed for https://[redacted][redacted]@y/values.yaml"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				client := &http.Client{Transport: helmValuesRoundTripperFunc(func(*http.Request) (*http.Response, error) {
					return nil, tc.cause
				})}
				_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{source}}, nil, client)
				assertRedacted(t, err)
				assert.ErrorIs(t, err, tc.cause)
				var urlErr *url.Error
				require.ErrorAs(t, err, &urlErr)
				assert.Contains(t, urlErr.Err.Error(), tc.want)
				assert.NotContains(t, err.Error(), "pass-123")
			})
		}
	})

	t.Run("redacts a hostname that overlaps a longer word", func(t *testing.T) {
		assert.Equal(t, "lookup xa-[redacted]: no such host", redactHelmHost("lookup xa-a-a: no such host", "a-a"))
	})

	t.Run("redacts the ASCII hostname from DNS errors", func(t *testing.T) {
		const unicodeHost = "bücher.invalid"
		const asciiHost = "xn--bcher-kva.invalid"
		dnsErr := &net.DNSError{Err: "no such host", Name: asciiHost, IsNotFound: true}
		transport := &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				assert.Equal(t, net.JoinHostPort(asciiHost, "443"), addr)
				return nil, dnsErr
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		source := "https://" + secretUser + ":" + secretPass + "@" + unicodeHost + "/rest@charts.example/values.yaml"
		client := &http.Client{Transport: transport}
		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{source}}, nil, client)
		assertRedacted(t, err)
		assert.Contains(t, err.Error(), "no such host")
		assert.NotContains(t, err.Error(), unicodeHost)
		assert.NotContains(t, err.Error(), asciiHost)
		assert.ErrorIs(t, err, dnsErr)
	})

	t.Run("redacts the IP address a dial error prints", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			host   string
			dialed string
			want   string
		}{
			{name: "expanded IPv6", host: "[0:0:0:0:0:0:0:1]", dialed: "::1", want: "[[redacted]]:443"},
			{name: "IPv6 with upper case letters", host: "[2001:DB8::A]", dialed: "2001:db8::a", want: "[[redacted]]:443"},
			{name: "IPv4 mapped to IPv6", host: "[::ffff:192.0.2.1]", dialed: "192.0.2.1", want: "[redacted]:443"},
			{name: "IPv6 with a zone", host: "[fe80:0:0:0:0:0:0:1%25eth0]", dialed: "fe80::1%eth0", want: "[[redacted]]:443"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				refused := errors.New("connection refused")
				var dialed *net.TCPAddr
				transport := &http.Transport{
					DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
						var err error
						dialed, err = net.ResolveTCPAddr(network, addr)
						if err != nil {
							return nil, err
						}
						return nil, &net.OpError{Op: "dial", Net: network, Addr: dialed, Err: refused}
					},
				}
				t.Cleanup(transport.CloseIdleConnections)
				source := "https://" + secretUser + ":" + secretPass + "@" + tc.host + "#c@charts.example/values.yaml"
				client := &http.Client{Transport: transport}
				_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{source}}, nil, client)
				assertRedacted(t, err)
				require.NotNil(t, dialed)
				require.Equal(t, net.JoinHostPort(tc.dialed, "443"), dialed.String())
				assert.Contains(t, err.Error(), "dial tcp "+tc.want+": connection refused")
				assert.ErrorIs(t, err, refused)
			})
		}
	})

	t.Run("redacts ambiguous URL parts in redirect refusals", func(t *testing.T) {
		const sourceURL = "https://source.example/values.yaml"
		credentials := secretUser + ":" + secretPass + "@"
		for _, tc := range []struct {
			name        string
			source      string
			destination string
			reason      string
			hidden      string
		}{
			{
				name:        "cross-origin redirect",
				source:      "https://" + credentials + "source.example/a@b/values.yaml",
				destination: "https://charts.example/values.yaml",
				reason:      "credentials cannot leave origin",
				hidden:      "source.example",
			},
			{
				name:        "scheme downgrade",
				source:      sourceURL,
				destination: "http://" + credentials + "charts.example/private@b/values.yaml",
				reason:      "scheme downgrade from https",
				hidden:      "private",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				client := &http.Client{Transport: helmValuesRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
					require.Equal(t, tc.source, req.URL.String())
					return &http.Response{
						StatusCode: http.StatusFound,
						Header:     http.Header{"Location": {tc.destination}},
						Body:       http.NoBody,
						Request:    req,
					}, nil
				})}
				_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{tc.source}}, nil, client)
				assertRedacted(t, err)
				assert.Contains(t, err.Error(), tc.reason)
				assert.NotContains(t, err.Error(), tc.hidden)
			})
		}
	})

	t.Run("preserves outer error wrappers and errors.Is markers during sanitization", func(t *testing.T) {
		marker := errors.New("custom transport marker")
		client := &http.Client{
			Transport: helmValuesRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return nil, errors.Join(marker, &url.Error{
					Op:  "Get",
					URL: "https://" + secretUser + ":" + secretPass + "@inner.example.com/values.yaml",
					Err: errors.New("inner transport failure"),
				})
			}),
		}

		credURL := "https://" + secretUser + ":" + secretPass + "@charts.example.com/values.yaml"
		_, err := mergeBoundedHelmValuesWithClient(HelmValueOptions{ValueFiles: []string{credURL}}, nil, client)
		assertRedacted(t, err)
		assert.ErrorIs(t, err, marker)

		var outerURLErr *url.Error
		require.ErrorAs(t, err, &outerURLErr)
		assert.Equal(t, "https://charts.example.com/values.yaml", outerURLErr.URL)
		assertRedacted(t, outerURLErr)
		assertRedacted(t, outerURLErr.Err)

		joined := errors.Join(marker, &url.Error{Op: "Get", URL: credURL, Err: errors.New("boom")})
		sanitized := sanitizeHelmURLError(joined)
		assertRedacted(t, sanitized)
		assert.ErrorIs(t, sanitized, marker)

		var joinedURLErr *url.Error
		require.ErrorAs(t, sanitized, &joinedURLErr)
		assert.Equal(t, "https://charts.example.com/values.yaml", joinedURLErr.URL)
		assertRedacted(t, joinedURLErr)
	})
}

type helmValuesRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f helmValuesRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestHelmStdinCache(t *testing.T) {
	cache := &HelmStdinCache{}
	opts := HelmValueOptions{Stdin: cache, ValueFiles: []string{"-"}, FileValues: []string{"second=-"}}
	for _, input := range []string{"color: blue", ""} {
		got, err := mergeBoundedHelmValues(opts, strings.NewReader(input))
		require.NoError(t, err)
		require.Equal(t, map[string]any{"color": "blue", "second": ""}, got)
	}
	data := cache.data
	require.NotEmpty(t, data)
	cache.Clear()
	require.Nil(t, cache.data)
	require.Equal(t, make([]byte, len(data)), data)
}
