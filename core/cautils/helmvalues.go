package cautils

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"helm.sh/helm/v3/pkg/strvals"
	sigsyaml "sigs.k8s.io/yaml"
)

const helmValuesHTTPTimeout = 15 * time.Second

// helmURLUserInfoPattern strips embedded userinfo from URLs and scheme-relative URLs
// appearing in URL strings or formatted error messages without disturbing path segments.
var helmURLUserInfoPattern = regexp.MustCompile(`(^|[\s"'(\[]|[a-zA-Z][a-zA-Z0-9+.-]*:)//[^\s/?#"<>\\]*@`)

var helmURLSchemePrefixPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

// helmLocationParseErrorPattern matches the error net/http returns when a
// redirect Location header doesn't parse. It quotes the header in full, and
// the parser detail after it repeats parts of it.
var helmLocationParseErrorPattern = regexp.MustCompile(`failed to parse Location header ("(?:[^"\\]|\\.)*").*`)

// HelmStdinCache retains only the bounded stdin input for one watch.
// Read lazily so a watch that never renders a chart never waits on stdin.
type HelmStdinCache struct {
	once sync.Once
	data []byte
	err  error
}

// Clear wipes the potentially sensitive input after the last scan has stopped.
func (c *HelmStdinCache) Clear() {
	clear(c.data)
	c.data = nil
}

func mergeBoundedHelmValues(o HelmValueOptions, stdin io.Reader) (map[string]any, error) {
	return mergeBoundedHelmValuesWithClient(o, stdin, helmValuesHTTPClient(nil))
}

func mergeBoundedHelmValuesWithClient(o HelmValueOptions, stdin io.Reader, client *http.Client) (map[string]any, error) {
	base := map[string]any{}
	cache := o.Stdin
	readSource := func(source string) ([]byte, error) {
		if c := cache; c != nil && strings.TrimSpace(source) == "-" {
			c.once.Do(func() {
				c.data, c.err = readBoundedHelmValueSource(source, stdin, client)
			})
			// Preserve one-shot stdin semantics within each individual merge.
			cache, stdin = nil, strings.NewReader("")
			return c.data, c.err
		}
		return readBoundedHelmValueSource(source, stdin, client)
	}

	for _, filePath := range o.ValueFiles {
		raw, err := readSource(filePath)
		if err != nil {
			return nil, err
		}
		var currentMap map[string]any
		if err := sigsyaml.Unmarshal(raw, &currentMap); err != nil {
			return nil, fmt.Errorf("failed to parse %s: %w", sanitizeHelmValueSource(filePath), err)
		}
		base = mergeMaps(base, currentMap)
	}

	for _, value := range o.Values {
		if err := strvals.ParseInto(value, base); err != nil {
			return nil, fmt.Errorf("failed parsing --set data: %w", err)
		}
	}

	for _, value := range o.StringValues {
		if err := strvals.ParseIntoString(value, base); err != nil {
			return nil, fmt.Errorf("failed parsing --set-string data: %w", err)
		}
	}

	for _, value := range protectHelmFileValues(o.FileValues) {
		reader := func(rs []rune) (any, error) {
			raw, err := readSource(string(rs))
			if err != nil {
				return nil, err
			}
			return string(raw), nil
		}
		if err := strvals.ParseIntoFile(value, base, reader); err != nil {
			return nil, fmt.Errorf("failed parsing --set-file data: %w", err)
		}
	}

	return base, nil
}

func readBoundedHelmValueSource(source string, stdin io.Reader, client *http.Client) ([]byte, error) {
	limit := getMaxFileSize()
	if strings.TrimSpace(source) == "-" {
		return readBoundedHelmReader(stdin, "<stdin>", limit)
	}

	if isLocalHelmValuePath(source) {
		return readHelmTemplateFile(source)
	}

	u, err := url.Parse(source)
	if err != nil {
		// The parser's message can quote part of the password (for example
		// `invalid port ":s3cr" after host` when the password holds a raw
		// '#', '?' or '/'), so report the redacted source on its own.
		return nil, fmt.Errorf("invalid Helm values URL %q", redactUnparsableHelmURL(source))
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return fetchBoundedHelmValueURL(source, client, limit)
	default:
		return nil, fmt.Errorf("unsupported Helm values source scheme %q in %q", u.Scheme, sanitizeHelmValueSource(source))
	}
}

func isWindowsDriveScheme(scheme string) bool {
	return len(scheme) == 1 && ((scheme[0] >= 'a' && scheme[0] <= 'z') || (scheme[0] >= 'A' && scheme[0] <= 'Z'))
}

func isLocalHelmValuePath(source string) bool {
	if strings.HasPrefix(source, "//") {
		return false
	}
	u, err := url.Parse(source)
	if err != nil {
		return !helmURLSchemePrefixPattern.MatchString(source)
	}
	if u.Scheme == "" {
		return true
	}
	// Treat single-letter Windows drive prefixes (e.g. C:\...) as local file paths.
	return isWindowsDriveScheme(u.Scheme)
}

func readBoundedHelmReader(r io.Reader, name string, limit int64) ([]byte, error) {
	safeName := sanitizeHelmValueSource(name)
	if r == nil {
		return nil, fmt.Errorf("nil reader for %s", safeName)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrHelmTemplateTooLarge, safeName, limit)
	}
	return data, nil
}

func fetchBoundedHelmValueURL(rawURL string, client *http.Client, limit int64) ([]byte, error) {
	safeURL := sanitizeHelmValueSource(rawURL)
	resp, err := helmValuesHTTPClient(client).Get(rawURL)
	if err != nil {
		if u, parseErr := url.Parse(rawURL); parseErr == nil && u.User == nil && hasHiddenHelmUserinfo(rawURL, u) {
			// The user name became the host, so the dial error names it.
			return nil, fmt.Errorf("failed to fetch %s: its user info ends early at a raw '#', '?' or '/'; percent-encode them in the password", safeURL)
		}
		return nil, sanitizeHelmURLError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("failed to fetch %s: HTTP %d %s", safeURL, resp.StatusCode, resp.Status)
	}
	return readBoundedHelmReader(resp.Body, safeURL, limit)
}

func helmValuesHTTPClient(base *http.Client) *http.Client {
	client := http.Client{Timeout: helmValuesHTTPTimeout}
	if base != nil {
		client = *base
	}
	callerPolicy := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		history := make([]*http.Request, len(via))
		for i, previous := range via {
			history[i] = previous.Clone(previous.Context())
		}
		validate := func() error {
			if req.URL == nil {
				return errors.New("refusing redirect: destination URL is missing")
			}
			if !strings.EqualFold(req.URL.Scheme, "http") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing redirect to unsupported scheme %q", req.URL.Scheme)
			}
			for _, previous := range history {
				if previous == nil || previous.URL == nil {
					continue
				}
				if strings.EqualFold(previous.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("refusing redirect to %s: scheme downgrade from https", sanitizeHelmURLString(req.URL.String()))
				}
				if (previous.Header.Get("Authorization") != "" || previous.URL.User != nil) &&
					!sameHelmHTTPOrigin(previous.URL, req.URL) {
					if hasHiddenHelmUserinfo(previous.URL.String(), previous.URL) || hasHiddenHelmUserinfo(req.URL.String(), req.URL) {
						return errors.New("refusing redirect: credentials cannot leave origin")
					}
					return fmt.Errorf("refusing redirect: credentials cannot leave origin %s for %s", previous.URL.Host, req.URL.Host)
				}
			}
			return nil
		}
		if err := validate(); err != nil {
			return err
		}
		if callerPolicy != nil {
			if err := callerPolicy(req, via); err != nil {
				return err
			}
			return validate()
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &client
}

func sameHelmHTTPOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func sanitizeHelmValueURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	cloned := *u
	cloned.User = nil
	return cloned.String()
}

func sanitizeHelmURLString(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	if u, err := url.Parse(rawURL); err == nil {
		if hasHiddenHelmUserinfo(rawURL, u) {
			return redactUnparsableHelmURL(rawURL)
		}
		return sanitizeHelmValueURL(u)
	}
	return sanitizeHelmErrorMessage(rawURL)
}

func sanitizeHelmValueSource(source string) string {
	if source == "" || strings.TrimSpace(source) == "-" {
		return source
	}
	if u, err := url.Parse(source); err == nil {
		if (u.Scheme == "" && !strings.HasPrefix(source, "//")) || isWindowsDriveScheme(u.Scheme) {
			return source
		}
		if hasHiddenHelmUserinfo(source, u) {
			return redactUnparsableHelmURL(source)
		}
		return sanitizeHelmValueURL(u)
	}
	return redactUnparsableHelmURL(source)
}

// hasHiddenHelmUserinfo reports whether part of the userinfo may have been
// parsed outside the authority. A raw '#', '?' or '/' in a password ends it
// early, and when the text before it still parses as a host (a numeric
// password start such as alice:123, an empty password, or no password) the
// user name becomes the host and the rest of the password moves into the
// path, query or fragment. When the password also holds a raw '@' before that
// character, the parser does find userinfo, but only its first part, and the
// rest of the password still lands after the host. Such a source is redacted
// like an unparsable one; this also hides an '@' that is really part of the
// path, which only shortens the URL shown in a message.
func hasHiddenHelmUserinfo(source string, u *url.URL) bool {
	if u == nil {
		return false
	}
	prefix := helmURLSchemePrefixPattern.FindString(source)
	if prefix == "" {
		if !strings.HasPrefix(source, "//") {
			return false
		}
		prefix = "//"
	}
	rest := source[len(prefix):]
	if u.User == nil {
		return strings.Contains(rest, "@")
	}
	end := strings.IndexAny(rest, "/?#")
	return end >= 0 && strings.Contains(rest[end:], "@")
}

// redactUnparsableHelmURL removes the userinfo from a URL that url.Parse
// rejects. A password with a raw '#', '?' or '/' ends the authority early for
// the parser, so everything up to the last '@' after "//" is treated as
// userinfo rather than stopping at the first of those characters.
func redactUnparsableHelmURL(source string) string {
	prefix := helmURLSchemePrefixPattern.FindString(source)
	if prefix == "" {
		if !strings.HasPrefix(source, "//") {
			return sanitizeHelmErrorMessage(source)
		}
		prefix = "//"
	}
	rest := source[len(prefix):]
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		return prefix + rest[at+1:]
	}
	return source
}

func sanitizeHelmErrorMessage(msg string) string {
	msg = sanitizeHelmLocationParseError(msg)
	return helmURLUserInfoPattern.ReplaceAllString(msg, "${1}//")
}

// sanitizeHelmLocationParseError redacts a redirect Location that failed to
// parse because its password holds a raw '#', '?' or '/'. The pattern in
// sanitizeHelmErrorMessage stops at those characters, so the header is cut at
// its last '@' like an unparsable source, and the parser detail, which only
// repeats the header, is left out.
func sanitizeHelmLocationParseError(msg string) string {
	m := helmLocationParseErrorPattern.FindStringSubmatchIndex(msg)
	if m == nil {
		return msg
	}
	location, err := strconv.Unquote(msg[m[2]:m[3]])
	if err != nil || !hasRawSeparatorInHelmUserinfo(location) {
		return msg
	}
	return msg[:m[0]] + fmt.Sprintf("failed to parse Location header %q: its user info ends early at a raw '#', '?' or '/'",
		redactUnparsableHelmURL(location))
}

// hasRawSeparatorInHelmUserinfo reports whether the text between "//" and the
// last '@' of source holds a raw '#', '?' or '/'.
func hasRawSeparatorInHelmUserinfo(source string) bool {
	prefix := helmURLSchemePrefixPattern.FindString(source)
	if prefix == "" {
		if !strings.HasPrefix(source, "//") {
			return false
		}
		prefix = "//"
	}
	rest := source[len(prefix):]
	at := strings.LastIndex(rest, "@")
	return at >= 0 && strings.ContainsAny(rest[:at], "#?/")
}

type sanitizedHelmURLError struct {
	cause error
	msg   string
}

func (e *sanitizedHelmURLError) Error() string {
	return e.msg
}

func (e *sanitizedHelmURLError) Unwrap() error {
	return e.cause
}

// redactedHelmError supports matching without exposing the original message through Unwrap.
type redactedHelmError struct {
	msg     string
	matches func(error) bool
}

func (e *redactedHelmError) Error() string {
	return e.msg
}

func (e *redactedHelmError) Is(target error) bool {
	return e.matches(target)
}

// redactHelmHost replaces host in msg unless it is part of a longer word, so a
// host such as "a" doesn't change "deadline".
func redactHelmHost(msg, host string) string {
	isWordRune := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	var b strings.Builder
	for start := 0; ; {
		i := strings.Index(msg[start:], host)
		if host == "" || i < 0 {
			b.WriteString(msg[start:])
			return b.String()
		}
		i += start
		end := i + len(host)
		before, _ := utf8.DecodeLastRuneInString(msg[:i])
		after, _ := utf8.DecodeRuneInString(msg[end:])
		b.WriteString(msg[start:i])
		if isWordRune(before) || isWordRune(after) {
			// Move on by one rune, the next match may overlap this one.
			_, size := utf8.DecodeRuneInString(host)
			end = i + size
			b.WriteString(msg[i:end])
		} else {
			b.WriteString("[redacted]")
		}
		start = end
	}
}

func sanitizeHelmURLError(err error) error {
	sanitized, _ := sanitizeHelmURLErrorState(err)
	return sanitized
}

func sanitizeHelmURLErrorState(err error) (error, bool) {
	if err == nil {
		return nil, false
	}
	if urlErr, ok := err.(*url.Error); ok {
		u, parseErr := url.Parse(urlErr.URL)
		hiddenUserinfo := parseErr == nil && hasHiddenHelmUserinfo(urlErr.URL, u)
		if hiddenUserinfo && u.User == nil {
			// The user name became the host, so the inner dial error names it.
			// This also covers a redirect destination, which the source check
			// in fetchBoundedHelmValueURL never sees.
			sanitized := *urlErr
			sanitized.URL = redactUnparsableHelmURL(urlErr.URL)
			sanitized.Err = &sanitizedHelmURLError{cause: urlErr.Err, msg: "its user info ends early at a raw '#', '?' or '/'"}
			return &sanitized, true
		}
		safeURL := sanitizeHelmURLString(urlErr.URL)
		safeInner, innerChanged := sanitizeHelmURLErrorState(urlErr.Err)
		if hiddenUserinfo && u.Hostname() != "" && safeInner != nil {
			// The parsed host can contain part of the password even when userinfo is present.
			hostname := u.Hostname()
			_, rest, _ := strings.Cut(urlErr.URL, "//")
			// The rest of the password may sit between the parsed host and the last '@'.
			hidden := rest[strings.IndexAny(rest, "/?#") : strings.LastIndex(rest, "@")+1]
			hosts := []string{u.Host, hostname}
			if strings.IndexFunc(hostname, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
				// net/http converts Unicode hostnames to ASCII before dialing.
				if asciiHost, err := idna.Lookup.ToASCII(hostname); err == nil && asciiHost != "" {
					hosts = append(hosts, asciiHost)
				}
			}
			if ipText, zone, _ := strings.Cut(hostname, "%"); net.ParseIP(ipText) != nil {
				// Dial errors print an IP in its canonical form.
				ip := net.ParseIP(ipText).String()
				if zone != "" {
					hosts = append(hosts, ip+"%"+zone)
				}
				hosts = append(hosts, ip)
			}
			msg := safeInner.Error()
			redacted := strings.ReplaceAll(msg, hidden, "[redacted]@")
			for _, host := range hosts {
				redacted = redactHelmHost(redacted, host)
			}
			if redacted != msg {
				cause := safeInner
				safeInner = &redactedHelmError{
					msg:     redacted,
					matches: func(target error) bool { return errors.Is(cause, target) },
				}
				innerChanged = true
			}
		}
		if safeURL == urlErr.URL && !innerChanged {
			return err, false
		}
		sanitized := *urlErr
		sanitized.URL = safeURL
		sanitized.Err = safeInner
		return &sanitized, true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		orig := joined.Unwrap()
		children := make([]error, len(orig))
		anyChanged := false
		for i, child := range orig {
			sc, changed := sanitizeHelmURLErrorState(child)
			children[i] = sc
			if changed {
				anyChanged = true
			}
		}
		msg := sanitizeHelmErrorMessage(err.Error())
		if !anyChanged {
			if msg == err.Error() {
				return err, false
			}
			return &sanitizedHelmURLError{cause: errors.Join(children...), msg: msg}, true
		}
		return errors.Join(children...), true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		safeInner, innerChanged := sanitizeHelmURLErrorState(wrapped.Unwrap())
		msg := sanitizeHelmErrorMessage(err.Error())
		if !innerChanged && msg == err.Error() {
			return err, false
		}
		return &sanitizedHelmURLError{cause: safeInner, msg: msg}, true
	}
	msg := sanitizeHelmErrorMessage(err.Error())
	if msg == err.Error() {
		return err, false
	}
	return &redactedHelmError{
		msg:     msg,
		matches: func(target error) bool { return errors.Is(err, target) },
	}, true
}
