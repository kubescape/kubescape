package opaprocessor

import (
	"encoding/json"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/pathparse"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	redactedValue = "XXXXXX"

	// Redaction is recursive over workload-controlled command lines, so cap
	// the nesting depth, input size, and substitution count. Inputs over a
	// limit are masked whole instead of being returned unredacted.
	maxRedactionDepth         = 128
	maxRedactionInputBytes    = 64 << 10
	maxRedactionSubstitutions = 256
	maxRedactionCommandBytes  = 256 << 10
)

var (
	// Short names like pass, pwd, auth, bearer and dsn count only as the last
	// part of a name, so --db-pass is a secret but --bypass, --auth-mode and
	// --readSnapshot are not. Flags that run them into a word, like redis
	// --requirepass and keytool -storepass, are named on their own.
	secretNamePattern = regexp.MustCompile(`password|passwd|passphrase|secret|token|api[-_.]?key|access[-_.]?key|private[-_.]?key|credential|connection[-_.]?string|requirepass|masterauth|storepass|keypass|(^|[-_.])(pass|pwd|auth|bearer|dsn)$`)

	// Names like --token-auth-file or --tls-secret-name carry a path, a
	// setting or a reference, not the secret itself.
	nonSecretNameSuffix = regexp.MustCompile(`[-_.](file|path|dir|name|ttl|expiration|lifetime|duration)$`)

	// A data source name, as in --data-source-name, is a DSN with its password
	// despite the -name ending.
	dataSourceNamePattern = regexp.MustCompile(`(^|[-_.])data[-_.]source[-_.]name$`)

	// The password in scheme://user:password@host. The user and the password
	// may contain '@', so it runs to the last '@' before the path, query or
	// fragment. A double quote ends the URL, as in a JSON value.
	urlPasswordPattern = regexp.MustCompile(`(://[^/?#\s:"]*:)[^/?#\s"]*@`)

	// A lone user info in an http(s) URL, as in https://TOKEN@github.com, is
	// almost always a token.
	urlTokenPattern = regexp.MustCompile(`(?i)(https?://)[^/?#\s:@"]+@`)

	// Names that hold a password itself. Their value is the password even when
	// it reads true or false, unlike a switch such as --enable-token-auth.
	passwordNamePattern = regexp.MustCompile(`(^|[-_.])(password|passwd|passphrase|pass|pwd)$`)

	// Words that make a password-named flag an on/off switch, as in
	// --allow-empty-password=true or --skip-password false.
	passwordSwitchPattern = regexp.MustCompile(`(^|[-_.])(no|skip|allow|empty|require|required|use|ask|prompt|enable|disable|force|show|hide|with|without)[-_.]`)

	assignmentNamePattern = regexp.MustCompile(`^-{0,2}[A-Za-z_][A-Za-z0-9_.-]*$`)
	headerPattern         = regexp.MustCompile(`^([A-Za-z0-9_-]+):\s*\S`)

	// What a flag looks like: --debug, --port=80, -v, - or --.
	flagPattern = regexp.MustCompile(`^(--?|-[A-Za-z]|--[A-Za-z][A-Za-z0-9._-]*(=.*)?)$`)

	// modifierFlagPattern is a flag with an :env or :file modifier. It holds
	// no secret itself, and headerPattern would read it as a header.
	modifierFlagPattern = regexp.MustCompile(`^-{1,2}[A-Za-z0-9_.-]+:(env|file)$`)
	// keytoolReferencePattern is a keytool or jarsigner password option that
	// takes a variable name (:env) or a file name (:file) instead of the
	// password, as in -storepass:env STOREPASS.
	keytoolReferencePattern = regexp.MustCompile(`^-(storepass|keypass|new|srcstorepass|deststorepass|srckeypass|destkeypass):(env|file)$`)
	envNamePattern          = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	secretHeaders = map[string]struct{}{
		"authorization":       {},
		"proxy-authorization": {},
		"cookie":              {},
		"set-cookie":          {},
	}
)

// isReferenceValue reports whether word is a plain variable name after an
// :env option or a plain file name after a :file option. Any other word is
// masked as the password.
func isReferenceValue(kind, word string) bool {
	switch kind {
	case "env":
		return envNamePattern.MatchString(word)
	case "file":
		// With $, `, <( or >( the word may run a command.
		return isFlagValue(word) && !strings.ContainsAny(word, "$`") &&
			!strings.Contains(word, "<(") && !strings.Contains(word, ">(")
	}
	return false
}

func isBool(value string) bool {
	return value == "true" || value == "false"
}

func escapedAt(s string, i int) bool {
	escaped := false
	for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
		escaped = !escaped
	}
	return escaped
}

// redactionWithinLimits reports whether s can be redacted within the depth,
// size, and substitution bounds, starting at nesting depth. It scans with an
// explicit stack so a deep input cannot exhaust the call stack before the
// redactor itself runs.
//
// The <( of a comparison in arithmetic, as in ((i<(n+1))), runs no command, so
// it doesn't count as a substitution. The redactor still reads it like one, so
// it counts towards the depth, and one inside another counts as a substitution
// to keep the work bounded.
func redactionWithinLimits(s string, depth int) bool {
	if depth > maxRedactionDepth || len(s) > maxRedactionInputBytes {
		return false
	}
	type frame struct {
		kind   byte
		quote  byte
		parens int
		// arithmeticEnd is the index of the last ) of the (( )) being read.
		arithmeticEnd int
		comparison    bool
		// conditional is set in a [[ ]], where (( opens two groups.
		conditional bool
	}
	stack := []frame{{}}
	substitutions := 0
	arithmetic := arithmeticEnds(s)
	push := func(f frame) bool {
		stack = append(stack, f)
		substitutions++
		return depth+len(stack)-1 <= maxRedactionDepth && substitutions <= maxRedactionSubstitutions
	}
	// pushParens enters the $(, <( or >( at i.
	pushParens := func(i int) bool {
		f := frame{kind: '(', parens: 1}
		if s[i] == '$' {
			f.arithmeticEnd = arithmetic[i+1]
		} else if i < stack[len(stack)-1].arithmeticEnd {
			f.comparison = true
			substitutions--
		}
		return push(f)
	}
	for i := 0; i < len(s); i++ {
		f := &stack[len(stack)-1]
		c := s[i]
		if f.quote == 0 && i >= f.arithmeticEnd {
			switch {
			case !f.conditional:
				f.conditional = startsConditional(s, i)
			case hidesConditionalEnd(s, i):
				arithmetic = nil
			case endsConditional(s, i):
				f.conditional = false
			}
		}
		if c == '(' && f.quote == 0 && !f.comparison && !f.conditional {
			f.arithmeticEnd = max(f.arithmeticEnd, arithmetic[i])
		}
		if f.kind == '`' {
			if c == '\\' {
				i++
				continue
			}
			if c == '`' {
				stack = stack[:len(stack)-1]
				continue
			}
			if c == '"' && f.quote != '\'' {
				f.quote ^= '"'
				continue
			}
			if f.quote == '\'' {
				if c == '\'' {
					f.quote = 0
				}
				continue
			}
			if c == '\'' && f.quote == 0 {
				f.quote = c
				continue
			}
			if c == '$' && i+1 < len(s) && s[i+1] == '(' || f.quote == 0 && isProcessSubstitutionStart(s, i) {
				if !pushParens(i) {
					return false
				}
				i++
			}
			continue
		}
		if c == '`' && !escapedAt(s, i) {
			for _, ancestor := range stack {
				if ancestor.kind == '`' {
					return false
				}
			}
		}
		if f.quote == '\'' {
			if c == '\'' {
				f.quote = 0
			}
			continue
		}
		if c == '\\' {
			i++
			continue
		}
		if f.quote == '"' {
			switch {
			case c == '"':
				f.quote = 0
			case c == '`':
				if !push(frame{kind: '`'}) {
					return false
				}
			case c == '$' && i+1 < len(s) && s[i+1] == '(':
				if !pushParens(i) {
					return false
				}
				i++
			}
			continue
		}
		switch {
		case c == '\'' || c == '"':
			f.quote = c
		case c == '`':
			if !push(frame{kind: '`'}) {
				return false
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '(', isProcessSubstitutionStart(s, i):
			if !pushParens(i) {
				return false
			}
			i++
		case f.kind == '(' && c == '(':
			f.parens++
		case f.kind == '(' && c == ')':
			f.parens--
			if f.parens == 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return true
}

// isPasswordName reports whether name, such as --password or DB_PASS, holds a
// password rather than an on/off setting.
func isPasswordName(name string) bool {
	name = strings.ToLower(strings.TrimLeft(name, "-"))
	return isSecretName(name) && passwordNamePattern.MatchString(name) && !passwordSwitchPattern.MatchString(name)
}

// Options whose program always reads the next word as the password, even
// when it is true or false or starts with '-': redis-server --requirepass and
// --masterauth, and the keytool password options.
var valueRequiredFlags = map[string]struct{}{
	"--requirepass":  {},
	"--masterauth":   {},
	"-storepass":     {},
	"-keypass":       {},
	"-srcstorepass":  {},
	"-deststorepass": {},
	"-srckeypass":    {},
	"-destkeypass":   {},
}

func isValueRequiredFlag(word string) bool {
	_, ok := valueRequiredFlags[strings.ToLower(word)]
	return ok && isSecretFlag(word)
}

func isSecretName(name string) bool {
	name = strings.ToLower(strings.TrimLeft(name, "-"))
	return dataSourceNamePattern.MatchString(name) || secretNamePattern.MatchString(name) && !nonSecretNameSuffix.MatchString(name)
}

// isSecretFlag reports whether word is a flag such as --password whose value
// is the next word.
func isSecretFlag(word string) bool {
	return strings.HasPrefix(word, "-") && !strings.Contains(word, "=") && isSecretName(word)
}

func isSecretHeader(name string) bool {
	_, ok := secretHeaders[strings.ToLower(name)]
	return ok || isSecretName(name)
}

// isFlagValue reports whether word, coming after a secret flag, is its value.
// A value may start with '-', as -s3cret does, so only words that look like a
// flag are kept. A secret shaped like a long flag (--abc) is still kept.
func isFlagValue(word string) bool {
	return !flagPattern.MatchString(word) && !isBool(word)
}

func redactWordAt(word string, depth int) string {
	if !redactionWithinLimits(word, depth) {
		return redactedValue
	}
	if modifierFlagPattern.MatchString(word) {
		return word
	}
	if m := headerPattern.FindStringSubmatch(word); m != nil && isSecretHeader(m[1]) {
		return m[1] + ": " + redactedValue
	}
	if name, value, ok := strings.Cut(word, "="); ok && assignmentNamePattern.MatchString(name) {
		if value != "" && (!isBool(value) || isPasswordName(name)) && isSecretName(name) {
			return name + "=" + redactedValue
		}
		if value != "" {
			return name + "=" + redactArgAtMode(value, depth+1, false)
		}
	}
	if strings.Contains(word, "$(") || strings.ContainsRune(word, '`') ||
		strings.Contains(word, "<(") || strings.Contains(word, ">(") {
		return redactSubstitutionsAt(redactURLPasswords(word), depth)
	}
	return redactSubstitutionsAt(redactURLPasswordsRaw(word), depth)
}

func startsURLScheme(s string) bool {
	i := 0
	if i < len(s) && ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) {
		i++
	} else {
		return false
	}
	for i < len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-' {
			i++
			continue
		}
		break
	}
	return strings.HasPrefix(s[i:], "://")
}

// redactURLPasswords masks URL passwords before any shell splitting, since a
// password may contain ;, & or | that would otherwise break the URL apart.
func redactURLPasswords(s string) string {
	return redactURLPasswordsMode(s, false, 0)
}

func redactURLPasswordsRaw(s string) string {
	return redactURLPasswordsMode(s, true, 0)
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// quoteFrame is one quoting scope: the top level, a command substitution, or a
// backtick substitution. Inside "$(...)" quotes and parentheses belong to the
// substitution, not to the enclosing double quote.
type quoteFrame struct {
	quote      byte
	parenDepth int
	backtick   bool
}

// shellQuoteContexts returns the active quote at each byte of s using POSIX
// shell quoting rules, including nested command substitutions. Computing it
// once keeps URL redaction linear in the input size.
func shellQuoteContexts(s string) []byte {
	ctx := make([]byte, len(s)+1)
	stack := []quoteFrame{{}}
	escaped := false
	for i := 0; i < len(s); i++ {
		top := &stack[len(stack)-1]
		ctx[i] = top.quote
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if top.backtick {
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '`' {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top.quote == '\'' {
			if c == '\'' {
				top.quote = 0
			}
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if top.quote == '"' {
			if c == '"' {
				top.quote = 0
				continue
			}
			if c == '$' && i+1 < len(s) && s[i+1] == '(' {
				stack = append(stack, quoteFrame{parenDepth: 1})
				i++
				continue
			}
			if c == '`' {
				stack = append(stack, quoteFrame{backtick: true})
			}
			continue
		}
		switch {
		case c == '\'' || c == '"':
			top.quote = c
		case c == '`':
			stack = append(stack, quoteFrame{backtick: true})
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			stack = append(stack, quoteFrame{parenDepth: 1})
			i++
		case top.parenDepth > 0 && c == '(':
			top.parenDepth++
		case top.parenDepth > 0 && c == ')':
			top.parenDepth--
			if top.parenDepth == 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	ctx[len(s)] = stack[len(stack)-1].quote
	return ctx
}

// rawQuoteContexts returns the quote that encloses each byte of a raw value,
// such as an annotation, a direct argument or a reference. An apostrophe
// inside a word, as in "don't", is plain text, not an opening quote.
func rawQuoteContexts(s string) []byte {
	ctx := make([]byte, len(s)+1)
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		ctx[i] = quote
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		switch quote {
		case '"':
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				quote = 0
			}
		case '\'':
			if c == '\'' {
				quote = 0
			}
		default:
			switch {
			case c == '"':
				quote = '"'
			case c == '\'' && (i == 0 || !isWordByte(s[i-1])):
				quote = '\''
			}
		}
	}
	ctx[len(s)] = quote
	return ctx
}

// urlSpanEnd returns the end of the URL that starts at start, given the quote
// state at that position. It preserves shell boundaries: quoted URLs may
// contain metacharacters, while unquoted URLs end at them. A quote that opens
// inside an unquoted URL word extends the span to its closing quote.
func urlSpanEnd(s string, start int, quote byte, raw bool) int {
	if quote != 0 {
		for k := start; k < len(s); k++ {
			if quote == '"' && s[k] == '\\' && k+1 < len(s) {
				k++
				continue
			}
			if s[k] == quote {
				return k
			}
		}
		return len(s)
	}
	if raw {
		for k := start; k < len(s); k++ {
			if s[k] == '\\' && k+1 < len(s) {
				k++
				continue
			}
			c := s[k]
			if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' {
				return k
			}
		}
		return len(s)
	}
	var local byte
	for k := start; k < len(s); k++ {
		c := s[k]
		if local == '\'' {
			if c == '\'' {
				local = 0
			}
			continue
		}
		if local == '"' {
			if c == '\\' && k+1 < len(s) {
				k++
				continue
			}
			if c == '"' {
				local = 0
			}
			continue
		}
		if c == '\\' && k+1 < len(s) {
			k++
			continue
		}
		if c == '\'' || c == '"' {
			local = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '<' || c == '>' || c == '`' {
			return k
		}
	}
	return len(s)
}

func redactURLPasswordsMode(s string, raw bool, depth int) string {
	if !strings.Contains(s, "://") {
		return s
	}
	s = urlPasswordPattern.ReplaceAllString(s, "${1}"+redactedValue+"@")
	s = urlTokenPattern.ReplaceAllString(s, "${1}"+redactedValue+"@")

	// Mask the values of query parameters whose names look like secrets. Only
	// the query component of each URL is touched, so path and fragment text
	// (including an "&" that is part of a path) is preserved.
	var quoteAt []byte
	if raw {
		quoteAt = rawQuoteContexts(s)
	} else {
		quoteAt = shellQuoteContexts(s)
	}
	var b strings.Builder
	i := 0
	schemeRe := regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	for {
		loc := schemeRe.FindStringIndex(s[i:])
		if loc == nil {
			b.WriteString(s[i:])
			break
		}
		startIdx := i + loc[0]
		b.WriteString(s[i:startIdx])
		endIdx := urlSpanEnd(s, startIdx, quoteAt[startIdx], raw)
		b.WriteString(maskURLQueryMode(s[startIdx:endIdx], raw, depth))
		i = endIdx
	}
	return b.String()
}

func maskURLQueryMode(rawURL string, raw bool, depth int) string {
	fragStart := len(rawURL)
	if i := strings.Index(rawURL, "#"); i >= 0 {
		fragStart = i
	}
	q := strings.Index(rawURL[:fragStart], "?")
	if q < 0 {
		return rawURL
	}
	rest := rawURL[q+1 : fragStart]
	frag := ""
	if fragStart < len(rawURL) {
		frag = rawURL[fragStart:]
	}
	return rawURL[:q+1] + maskURLQueryParams(rest, raw, depth) + frag
}

// maskURLQueryParams masks secret-named query parameter values in one query
// string. A shell-escaped separator such as \& keeps its backslash so the
// surrounding command still reads the ampersand as literal text.
func maskURLQueryParams(query string, raw bool, depth int) string {
	var b strings.Builder
	start := 0
	for i := 0; i < len(query); i++ {
		if query[i] != '&' {
			continue
		}
		backslashes := 0
		for j := i - 1; j >= start && query[j] == '\\'; j-- {
			backslashes++
		}
		sepStart := i
		if backslashes%2 == 1 {
			sepStart = i - 1
		}
		b.WriteString(maskURLQueryParam(query[start:sepStart], raw, depth))
		b.WriteString(query[sepStart : i+1])
		start = i + 1
	}
	b.WriteString(maskURLQueryParam(query[start:], raw, depth))
	return b.String()
}

func maskURLQueryParam(param string, raw bool, depth int) string {
	eq := strings.IndexByte(param, '=')
	if eq <= 0 {
		return param
	}
	name := param[:eq]
	value := param[eq+1:]
	decoded := name
	if d, err := url.QueryUnescape(name); err == nil {
		decoded = d
	}
	if isSecretName(decoded) {
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
			return name + "=" + value[:1] + redactedValue + value[len(value)-1:]
		}
		return name + "=" + redactedValue
	}
	if depth+1 > maxRedactionDepth {
		return name + "=" + redactedValue
	}
	return name + "=" + redactURLPasswordsMode(value, raw, depth+1)
}

// redactJSONSecrets masks the string value of each inline JSON pair whose key
// names a secret, keeping the rest of the JSON readable. It reads the strings
// in order, so a closing quote is never taken for an opening one, as in
// {"items":[":"],"password":"x"}. A quoted "true" is a string and may be a
// password; an unquoted JSON true is not a string and stays.
func redactJSONSecrets(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if s[i] != '"' {
			i++
			continue
		}
		keyEnd := jsonStringEnd(s, i)
		if keyEnd < 0 {
			break
		}
		v := jsonValueStart(s, keyEnd+1)
		if v < 0 {
			i = keyEnd + 1
			continue
		}
		valueEnd := jsonStringEnd(s, v)
		if valueEnd < 0 {
			break
		}
		// The key is judged by its decoded name, so "pass\u0077ord" counts.
		name := s[i+1 : keyEnd]
		_ = json.Unmarshal([]byte(s[i:keyEnd+1]), &name)
		if valueEnd > v+1 && isSecretName(name) {
			b.WriteString(s[last : v+1])
			b.WriteString(redactedValue)
			last = valueEnd
		}
		i = valueEnd + 1
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// jsonStringEnd returns the index of the quote that closes the JSON string
// opened at s[start], or -1 if it is never closed.
func jsonStringEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// jsonValueStart returns the index of the quote that opens a string value
// after a key that ends just before s[i], or -1 if no ':' and string follow.
func jsonValueStart(s string, i int) int {
	i = skipJSONSpace(s, i)
	if i >= len(s) || s[i] != ':' {
		return -1
	}
	i = skipJSONSpace(s, i+1)
	if i >= len(s) || s[i] != '"' {
		return -1
	}
	return i
}

// jsonKeyPattern matches a JSON key at the end of a shell word, with or
// without its ':', as in {"password": or "password".
var jsonKeyPattern = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"(:?)$`)

// jsonKeyState reads one shell word of a script for a secret JSON key whose
// value is in a later word, as in a heredoc body {"password": "x"}. It
// returns 2 when the next word is that value, after "password": or after a
// lone ':' that follows "password", 1 after "password" alone, and 0 otherwise.
func jsonKeyState(raw string, prev int) int {
	if raw == ":" {
		if prev == 1 {
			return 2
		}
		return 0
	}
	m := jsonKeyPattern.FindStringSubmatch(raw)
	if m == nil {
		return 0
	}
	name := m[1]
	_ = json.Unmarshal([]byte(`"`+m[1]+`"`), &name)
	if !isSecretName(name) {
		return 0
	}
	if m[2] == "" {
		return 1
	}
	return 2
}

func skipJSONSpace(s string, i int) int {
	for i < len(s) && strings.IndexByte(" \t\n\r", s[i]) >= 0 {
		i++
	}
	return i
}

// Clients that take the password in an attached short flag, as in
// mysql -uroot -pSECRET.
var attachedPasswordTools = map[string]struct{}{
	"mysql":      {},
	"mariadb":    {},
	"mysqldump":  {},
	"mysqladmin": {},
}

// passwordFlag is a client's password flag. Each one always takes the
// password as its value. attached is true when the client also reads a
// password attached to the flag, as in ldapsearch -wSECRET. options is the
// client's getopt option string when it reads short options in groups, as
// in ldapsearch -xw SECRET or -xwSECRET.
type passwordFlag struct {
	flag     string
	attached bool
	options  string
}

// ldapOptions are the getopt options every OpenLDAP client tool reads, after
// its own. -h and -p are those of OpenLDAP before 2.6.
const ldapOptions = "Cd:D:e:f:h:H:IMnNO:o:p:P:QR:U:vVw:WxX:y:Y:Z"

// Clients whose password flag does not look like a password, so isSecretFlag
// can't find it. redis-cli reads -a only as a separate word.
var clientPasswordFlags = map[string]passwordFlag{
	"redis-cli":   {"-a", false, ""},
	"ldapsearch":  {"-w", true, "a:Ab:cE:F:l:Ls:S:tT:uz:" + ldapOptions},
	"ldapmodify":  {"-w", true, "aE:rS:" + ldapOptions},
	"ldapadd":     {"-w", true, "aE:rS:" + ldapOptions},
	"ldapdelete":  {"-w", true, "r" + ldapOptions},
	"ldapmodrdn":  {"-w", true, "rs:" + ldapOptions},
	"ldappasswd":  {"-w", true, "Ea:As:St:T:" + ldapOptions},
	"ldapwhoami":  {"-w", true, ldapOptions},
	"ldapcompare": {"-w", true, "z" + ldapOptions},
	"ldapexop":    {"-w", true, ldapOptions},
	"sqlcmd":      {"-P", true, ""},
	"bcp":         {"-P", true, ""},
	// The MongoDB shells and tools take -p as the password, -p=SECRET too;
	// their port is --port.
	"mongosh":      {"-p", true, ""},
	"mongo":        {"-p", true, ""},
	"mongodump":    {"-p", true, ""},
	"mongorestore": {"-p", true, ""},
	"mongoexport":  {"-p", true, ""},
	"mongoimport":  {"-p", true, ""},
	"mongostat":    {"-p", true, ""},
	"mongotop":     {"-p", true, ""},
	"mongofiles":   {"-p", true, ""},
}

// getoptValue reads word as a group of short options of a getopt option
// string, such as -xw or -xwSECRET, and reports whether the group ends in
// option, with the value attached to it. A group in which another option
// takes the rest as its value, as -bw for ldapsearch -b w, does not.
func getoptValue(word, options string, option byte) (attached string, ok bool) {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return "", false
	}
	for i := 1; i < len(word); i++ {
		c := word[i]
		j := strings.IndexByte(options, c)
		if c == ':' || j < 0 {
			return "", false
		}
		if j+1 < len(options) && options[j+1] == ':' {
			return word[i+1:], c == option
		}
	}
	return "", false
}

// sshpassOption reads a group of sshpass short options, such as -v, -vp or
// -vpSECRET, the way sshpass's getopt does. It returns the first option that
// takes a value, and the value when it is attached. sshpass runs the command
// that follows its options, so its -p is the password only before that
// command starts: in sshpass -p SECRET ssh -p 2222 host, the second -p is a
// port.
func sshpassOption(word string) (option byte, attached string, ok bool) {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return 0, "", false
	}
	for i := 1; i < len(word); i++ {
		if strings.IndexByte("fdpP", word[i]) >= 0 {
			return word[i], word[i+1:], true
		}
	}
	return 0, "", false
}

// userPasswordFlags are the flags of a client that take a user and its
// password in one value, and the character that separates them.
type userPasswordFlags struct {
	flags []string
	sep   string
}

// Clients that take the password together with the user, as in
// curl -u user:SECRET, smbclient -U user%SECRET or lftp -u user,SECRET.
// curl takes a client certificate and its passphrase the same way, as in
// -E cert.pem:SECRET.
// sep lists the characters that may end the user.
var userPasswordClients = map[string]userPasswordFlags{
	"curl": {[]string{"-u", "--user", "-U", "--proxy-user", "-E", "--cert", "--proxy-cert"}, ":"},
	// The Samba clients take [DOMAIN\]user[%password].
	"smbclient":  {[]string{"-U", "--user"}, "%"},
	"smbget":     {[]string{"-U", "--user"}, "%"},
	"smbcacls":   {[]string{"-U", "--user"}, "%"},
	"smbcquotas": {[]string{"-U", "--user"}, "%"},
	"smbtree":    {[]string{"-U", "--user"}, "%"},
	"rpcclient":  {[]string{"-U", "--user"}, "%"},
	"net":        {[]string{"-U", "--user"}, "%"},
	"etcdctl":    {[]string{"--user"}, ":"},
	// skopeo copy and sync also take --screds and --dcreds as short names.
	"skopeo":  {[]string{"--creds", "--src-creds", "--screds", "--dest-creds", "--dcreds"}, ":"},
	"podman":  {[]string{"--creds"}, ":"},
	"buildah": {[]string{"--creds"}, ":"},
	// lftp splits user and password at the first ',', or failing that the
	// first space, or failing that the first ':'. Masking from the first of
	// any of them still hides the whole password.
	"lftp": {[]string{"-u"}, ", :"},
}

// argState is what the words of a command line seen so far say about the
// next one: the clients it may be running, and whether the next word is a
// secret flag value, a script for sh -c or lftp -c, or a user and password
// such as curl's user:password. A client flag that always takes a value
// (redis-cli -a, ldapsearch -w, curl -u) sets pendingClientValue, so the next
// word is its value even when it starts with '-'.
//
// Behind a wrapper such as sudo or env, a client name can be the client or the
// value of one of the wrapper's options. Every client named in the command
// counts, so an option value can't hide the client that really runs. A client
// right after the wrapper name, as in sudo mysql, is the command itself.
type argState struct {
	mysql, curl, lftp                   bool
	sshpassOptions, sshpassValue        bool
	started, mysqlFirst, afterWrapper   bool
	pendingSecret, pendingScript        bool
	pendingClientValue, pendingPassword bool
	pendingCookie                       bool
	// pendingProxy is set when the next word is the value of a curl proxy
	// flag.
	pendingProxy bool
	// curlFirst is set when curl is the command itself, not a word that only
	// names it, so its flags are read as curl reads them.
	curlFirst bool
	// uncertain is set once a word of the command may stand for other words, as
	// $OPTS or {x,-d} do, or belongs to a redirection. declared is set once the
	// script may have declared a function or an alias, which can give curl
	// another meaning, also in code it evaluates or sources and in the scripts
	// inside it. otherClient is set once the command names a client besides curl.
	// After any of them curl's flags are not told apart, which masks more.
	uncertain, declared, otherClient bool
	// evaluates is set when the command starts with a word such as ! or then,
	// so a later expansion can be the command that is run.
	evaluates bool
	// atFlag is set when the next word can be a flag of curl: it is not the
	// value of the flag before it.
	atFlag bool
	// pendingFile is set when the next word names the file curl writes its
	// output to, and pendingCurlUser when it is curl's user.
	pendingFile, pendingCurlUser bool
	// kubectl is how much of kubectl exec POD -- has been read, and
	// kubectlValue is set when the next word is the value of an option there.
	kubectl      kubectlStage
	kubectlValue bool
	// keytool is set only when keytool or jarsigner is the command being
	// run. Elsewhere the name is just an argument.
	keytool bool
	// noCommand marks args with no command: the image's entrypoint runs
	// them, so no word of theirs is known to be the program.
	noCommand bool
	// pendingRef is "env" or "file" after a keytool option like -storepass:env.
	pendingRef string
	// passwordFlags maps the password flags of the clients seen so far to
	// whether a password attached to the flag is read too.
	passwordFlags map[string]bool
	// groupedFlags are those password flags of the clients seen so far
	// that their getopt also reads within a group of options.
	groupedFlags []passwordFlag
	// git is set when the command names git outside a known wrapper's opaque
	// option or positional operand, and stays set conservatively through
	// ambiguous/unknown wrappers and shell-named Git aliases so Git -c headers
	// are never left unmasked. named is set when a command name was seen rather
	// than args starting with an option (an image entrypoint).
	git, named bool
	// Wrapper option/positional-operand tracking so required operands of known
	// wrappers (e.g. "env -u git", "sudo -u git", "timeout 30 ...",
	// "chroot /git ...") stay opaque and preserve wrapper provenance into the
	// wrapped command, while env -S / --split-string expands its command string.
	activeWrapper  string
	wrapperValue   bool
	wrapperOptsEnd bool
	wrapperPosArgs int
	envSplitNext   bool
	// lftpScript is set while reading the commands given to lftp -c or -e,
	// where open -u takes user,password like lftp -u does. It lasts across
	// the commands of the script.
	lftpScript, pendingLftpScript bool
	// lftpUser is set when the next word is the user of lftp's user
	// command, whose next word is then its password.
	lftpUser bool
	// registry is set when the command names a registry client, whose login
	// takes -p as the password. registryOther is set once another subcommand
	// comes first, as run in docker run --name login, and registryValue when
	// the word before was a global option that takes a value, as --context.
	registry, registryOther, registryValue bool
	// runValue is set when the word before was an option of a container
	// run that takes a value, as -e, and valueClient when the registry
	// client was named by such a value.
	runValue, valueClient bool
	// entrypointValue is set before the value of --entrypoint, and
	// entrypoint when that value names a registry client.
	entrypointValue, entrypoint bool
	// configureSet is how much of aws configure set NAME VALUE has been read,
	// and awsOptionValue is set when the next word is the value of an option
	// such as --profile, which can come anywhere between those words.
	configureSet   configureSetWord
	awsOptionValue bool
	// awsNoOptions is set after a -- between those words, when no later word
	// is an option.
	awsNoOptions bool
	// pendingConfigureSet is set when only aws configure set asks to mask the
	// next word, so an AWS option there is not the value.
	pendingConfigureSet bool
	// userSeps maps each user flag of the clients seen so far, such as
	// curl's -u, to the characters that may end the user in its value.
	userSeps map[string]string
	// runOptions is set between docker run or create and the image.
	// valueClients are the clients named by an option value there, as in
	// --name etcdctl. They wait for the image, since a -u or --user before it
	// is the run's own.
	runOptions   bool
	valueClients []string
	// outerSeps is userSeps without those clients. A run after the image starts
	// a runtime of its own, where they do not apply.
	outerSeps map[string]string
	// pendingUser holds those characters when the next word is the value
	// of a user flag.
	pendingUser string
	// groupDepth counts the ( groups opened by the words so far and not yet
	// closed, so a ) ending a masked value is kept.
	groupDepth int
	// groupOpeners counts the ( opening shell groups at the start of the
	// word. A quoted or escaped (, or one in an argument of no shell, is text.
	groupOpeners int
	// depth is the current shell/substitution nesting depth.
	depth int
}

// registryClients log in to a registry with -p as the password, but only in
// their login command: docker run -p is a port.
var registryClients = map[string]struct{}{
	"docker":  {},
	"podman":  {},
	"buildah": {},
	"helm":    {},
	"oras":    {},
	"crane":   {},
}

// registryValueOptions are the global options of those clients, and a few run
// options, that take the next word as their value, as in docker --context
// login run, so that word is not their subcommand. Any other option, such as
// --debug, takes none.
var registryValueOptions = map[string]struct{}{
	// docker
	"-c": {}, "--context": {}, "-H": {}, "--host": {}, "--config": {},
	"-l": {}, "--log-level": {}, "--tlscacert": {}, "--tlscert": {}, "--tlskey": {},
	// podman and buildah
	"--connection": {}, "--url": {}, "--identity": {}, "--root": {}, "--runroot": {},
	"--storage-driver": {}, "--storage-opt": {}, "--registries-conf": {},
	"--registries-conf-dir": {}, "--cgroup-manager": {}, "--events-backend": {},
	"--runtime": {}, "--runtime-flag": {}, "--tmpdir": {}, "--conmon": {},
	"--hooks-dir": {}, "--module": {}, "--network-config-dir": {}, "--imagestore": {},
	"--volumepath": {}, "--cdi-spec-dir": {}, "--out": {}, "--ssh": {},
	"--tls-ca": {}, "--tls-cert": {}, "--tls-key": {}, "--tls-details": {},
	"--userns-uid-map": {}, "--userns-gid-map": {}, "--short-name-alias-conf": {},
	"--max-workers": {}, "--db-backend": {}, "--network-cmd-path": {},
	"--network-backend": {}, "--default-mounts-file": {}, "--cpu-profile": {},
	"--memory-profile": {},
	// helm
	"-n": {}, "--namespace": {}, "--kube-context": {}, "--kubeconfig": {},
	"--kube-apiserver": {}, "--kube-as-user": {}, "--kube-as-group": {},
	"--kube-token": {}, "--kube-ca-file": {}, "--kube-tls-server-name": {},
	"--burst-limit": {}, "--qps": {}, "--registry-config": {},
	"--repository-config": {}, "--repository-cache": {}, "--content-cache": {},
	"--color": {}, "--colour": {},
	// crane
	"--platform": {},
	// docker run and podman run, whose name or label may be login or docker
	"--name": {}, "--label": {},
}

// runValueOptions are options of a container run that take the next word as
// their value. They are kept apart from registryValueOptions because the same
// letters are boolean flags of other programs, as in xargs -p.
var runValueOptions = map[string]struct{}{
	"-e": {}, "--env": {}, "-v": {}, "--volume": {}, "-p": {}, "--publish": {},
	"-u": {}, "--user": {}, "-w": {}, "--workdir": {}, "-h": {}, "--hostname": {},
	"--env-file": {}, "--entrypoint": {}, "--network": {}, "--net": {},
	"--mount": {}, "--add-host": {}, "--dns": {}, "--device": {}, "--expose": {},
	"--cap-add": {}, "--cap-drop": {}, "--label-file": {}, "--annotation": {},
	"--tmpfs": {}, "--restart": {}, "--pull": {}, "--memory": {}, "-m": {}, "--cpus": {},
	// The other value options of docker run and podman run.
	"-a": {}, "--arch": {}, "--attach": {}, "--authfile": {}, "--blkio-weight": {},
	"--blkio-weight-device": {}, "--cert-dir": {}, "--cgroup-conf": {}, "--cgroup-parent": {},
	"--cgroupns": {}, "--cgroups": {}, "--chrootdirs": {}, "--cidfile": {},
	"--conmon-pidfile": {}, "--cpu-count": {}, "--cpu-percent": {}, "--cpu-period": {},
	"--cpu-quota": {}, "--cpu-rt-period": {}, "--cpu-rt-runtime": {}, "--cpu-shares": {},
	"--cpuset-cpus": {}, "--cpuset-mems": {}, "--creds": {}, "--decryption-key": {},
	"--detach-keys": {}, "--device-cgroup-rule": {}, "--device-read-bps": {},
	"--device-read-iops": {}, "--device-write-bps": {}, "--device-write-iops": {},
	"--dns-opt": {}, "--dns-option": {}, "--dns-search": {}, "--domainname": {},
	"--env-merge": {}, "--gidmap": {}, "--gpus": {}, "--group-add": {}, "--health-cmd": {},
	"--health-interval": {}, "--health-log-destination": {}, "--health-max-log-count": {},
	"--health-max-log-size": {}, "--health-on-failure": {}, "--health-retries": {},
	"--health-start-interval": {}, "--health-start-period": {}, "--health-startup-cmd": {},
	"--health-startup-interval": {}, "--health-startup-retries": {},
	"--health-startup-success": {}, "--health-startup-timeout": {}, "--health-timeout": {},
	"--hosts-file": {}, "--hostuser": {}, "--image-volume": {}, "--init-ctr": {},
	"--init-path": {}, "--io-maxbandwidth": {}, "--io-maxiops": {}, "--ip": {}, "--ip6": {},
	"--ipc": {}, "--isolation": {}, "--kernel-memory": {}, "--link": {}, "--link-local-ip": {},
	"--log-driver": {}, "--log-opt": {}, "--mac-address": {}, "--memory-reservation": {},
	"--memory-swap": {}, "--memory-swappiness": {}, "--net-alias": {}, "--network-alias": {},
	"--oom-score-adj": {}, "--os": {}, "--personality": {}, "--pid": {}, "--pidfile": {},
	"--pids-limit": {}, "--passwd-entry": {}, "--group-entry": {},
	"--retry": {}, "--uidmap": {}, "--pod": {}, "--pod-id-file": {}, "--preserve-fd": {},
	"--preserve-fds": {}, "--rdt-class": {}, "--requires": {}, "--retry-delay": {},
	"--sched-policy": {}, "--sdnotify": {}, "--seccomp-policy": {}, "--secret": {},
	"--security-opt": {}, "--shm-size": {}, "--shm-size-systemd": {}, "--stop-signal": {},
	"--stop-timeout": {}, "--subgidname": {}, "--subuidname": {}, "--sysctl": {},
	"--systemd": {}, "--timeout": {}, "--tz": {}, "--ulimit": {}, "--umask": {},
	"--unsetenv": {}, "--userns": {}, "--uts": {}, "--variant": {}, "--volume-driver": {},
	"--volumes-from": {},
}

// takesRunValue reports whether word is a run option that takes the next
// word as its value, alone or ending a group of short options, such as -ite.
func takesRunValue(word string) bool {
	if _, ok := runValueOptions[word]; ok {
		return true
	}
	if len(word) < 3 || word[0] != '-' || word[1] == '-' || strings.Contains(word, "=") {
		return false
	}
	for i := 1; i < len(word); i++ {
		if _, ok := runValueOptions["-"+word[i:i+1]]; ok {
			return i == len(word)-1
		}
		// Only a boolean run option can come before it: in -cstage the rest
		// is the value of -c.
		if !strings.Contains("ditPq", word[i:i+1]) {
			break
		}
	}
	return false
}

// takesNextValue reports whether a group of short options, such as -Dc,
// takes the next word as a value. It reads the group left to right and stops
// at the first option that takes a value: in -cproduction the rest is -c's
// value, so the next word is not.
func takesNextValue(word string) bool {
	if len(word) < 3 || word[0] != '-' || word[1] == '-' {
		return false
	}
	for i := 1; i < len(word); i++ {
		if _, ok := registryValueOptions["-"+word[i:i+1]]; ok {
			return i == len(word)-1
		}
	}
	return false
}

// awsValueOptions are the options of the AWS CLI, and of its configure set
// command, that take the next word as their value.
var awsValueOptions = map[string]struct{}{
	"--endpoint-url": {}, "--output": {}, "--query": {}, "--profile": {},
	"--region": {}, "--color": {}, "--ca-bundle": {}, "--cli-read-timeout": {},
	"--cli-connect-timeout": {}, "--cli-binary-format": {}, "--cli-error-format": {},
	"--sso-session": {}, "--services": {},
}

// awsSwitches are the options of the AWS CLI that take no value.
var awsSwitches = []string{
	"--debug", "--no-verify-ssl", "--no-paginate", "--version", "--no-sign-request",
	"--no-cli-pager", "--cli-auto-prompt", "--no-cli-auto-prompt", "--help",
}

type configureSetWord int

const (
	configureSetNone configureSetWord = iota
	configureSetCommand
	configureSetName
	configureSetSecret
	configureSetValue
)

// isAWSValueOption reports whether word is one of awsValueOptions or short for
// one, as --prof is for --profile. The AWS CLI refuses a short form that could
// be more than one option.
func isAWSValueOption(word string) bool {
	if len(word) < 3 {
		return false
	}
	for option := range awsValueOptions {
		if strings.HasPrefix(option, word) {
			return true
		}
	}
	return false
}

// isAWSOption reports whether word is an option of the AWS CLI, and not a value
// that starts with '-'.
func isAWSOption(word string) bool {
	option, _, _ := strings.Cut(word, "=")
	return word == "--" || isAWSValueOption(option) || len(word) > 2 && slices.ContainsFunc(awsSwitches, func(name string) bool {
		return strings.HasPrefix(name, word)
	})
}

// isConfigureSetValue reports whether word is the value aws configure set
// takes for a secret, and not an option before it. The AWS CLI refuses a value
// that looks like a long flag unless a -- comes first.
func (s *argState) isConfigureSetValue(word string, quoted bool) bool {
	return s.pendingConfigureSet && (s.pendingClientValue || !isAWSOption(word) && (quoted || !flagPattern.MatchString(word)))
}

// nextConfigureSet reads word as part of aws configure set NAME VALUE and
// reports whether the next word is the value of a secret NAME, such as
// aws_secret_access_key. aws itself may be the image's entrypoint, so it need
// not be named.
func (s *argState) nextConfigureSet(word string) bool {
	switch {
	case s.awsOptionValue:
		s.awsOptionValue = false
	case s.configureSet == configureSetValue:
		s.configureSet = configureSetNone
	case s.configureSet == configureSetSecret && word == "--":
		// The word after -- is the value, even when it looks like an option.
		s.configureSet = configureSetValue
	case word == "--":
		s.awsNoOptions = true
	case strings.HasPrefix(word, "-") && !s.awsNoOptions:
		s.awsOptionValue = isAWSValueOption(word)
	case word == "configure" && s.configureSet != configureSetSecret:
		s.configureSet, s.awsNoOptions = configureSetCommand, false
	case word == "set" && s.configureSet == configureSetCommand:
		s.configureSet = configureSetName
	case s.configureSet == configureSetName && isSecretName(word):
		s.configureSet = configureSetSecret
		if s.awsNoOptions {
			s.configureSet = configureSetValue
		}
	default:
		s.configureSet = configureSetNone
	}
	return s.configureSet == configureSetValue || s.configureSet == configureSetSecret && !s.awsOptionValue
}

// Commands that run the command given after them.
var wrapperCommands = map[string]struct{}{
	"sudo":  {},
	"env":   {},
	"exec":  {},
	"nice":  {},
	"nohup": {},
	"xargs": {},
}

// wrapperOptionSpec describes the short/long options and required positional
// operands of a known command wrapper. shortValueOpts and longValueOpts list
// options that always consume the next separate word as an opaque operand.
// shortOptValueOpts lists short options whose optional operand is attached to
// the same flag token (such as xargs -e[eof], -i[replace], -l[lines]), so
// scanning must stop once one is seen rather than misreading the attached
// operand characters as further flags. positionalArgs is the number of
// required positional operands consumed before the wrapped command (such as
// timeout's DURATION or chroot's NEWROOT). Optional attached-only long flags
// (env --ignore-signal, xargs --replace) and env -S/--split-string are omitted
// from longValueOpts/shortValueOpts.
type wrapperOptionSpec struct {
	shortValueOpts     string
	shortOptValueOpts  string
	longValueOpts      map[string]struct{}
	acceptsAssignments bool
	positionalArgs     int
}

var knownWrapperValueOpts = map[string]wrapperOptionSpec{
	"env": {
		shortValueOpts: "uCa",
		longValueOpts: map[string]struct{}{
			"--unset": {}, "--chdir": {}, "--argv0": {},
		},
		acceptsAssignments: true,
	},
	"sudo": {
		shortValueOpts: "CDRTUacghprtu",
		longValueOpts: map[string]struct{}{
			"--user": {}, "--group": {}, "--host": {}, "--prompt": {},
			"--chdir": {}, "--chroot": {}, "--close-from": {}, "--command-timeout": {},
			"--login-class": {}, "--other-user": {}, "--role": {}, "--type": {},
		},
		acceptsAssignments: true,
	},
	"exec": {
		shortValueOpts: "a",
	},
	"nice": {
		shortValueOpts: "n",
		longValueOpts:  map[string]struct{}{"--adjustment": {}},
	},
	"nohup": {},
	"xargs": {
		shortValueOpts:    "EILPRSadns",
		shortOptValueOpts: "eil",
		longValueOpts: map[string]struct{}{
			"--arg-file": {}, "--delimiter": {}, "--max-args": {},
			"--max-procs": {}, "--max-chars": {}, "--process-slot-var": {},
		},
	},
	"sshpass": {
		shortValueOpts: "fdpP",
	},
	"timeout": {
		shortValueOpts: "ks",
		longValueOpts:  map[string]struct{}{"--kill-after": {}, "--signal": {}},
		positionalArgs: 1,
	},
	"time": {
		shortValueOpts: "of",
		longValueOpts:  map[string]struct{}{"--output": {}, "--format": {}},
	},
	"stdbuf": {
		shortValueOpts: "ioe",
		longValueOpts:  map[string]struct{}{"--input": {}, "--output": {}, "--error": {}},
	},
	"chroot": {
		longValueOpts:  map[string]struct{}{"--userspec": {}, "--groups": {}},
		positionalArgs: 1,
	},
}

func wrapperTakesNextValue(spec wrapperOptionSpec, word string) bool {
	if !strings.HasPrefix(word, "-") || word == "-" || word == "--" {
		return false
	}
	if strings.HasPrefix(word, "--") {
		if strings.Contains(word, "=") {
			return false
		}
		_, ok := spec.longValueOpts[word]
		return ok
	}
	for i := 1; i < len(word); i++ {
		if strings.IndexByte(spec.shortOptValueOpts, word[i]) >= 0 {
			return false
		}
		if strings.IndexByte(spec.shortValueOpts, word[i]) >= 0 {
			return i == len(word)-1
		}
	}
	return false
}

// envSplitWords splits an env -S / --split-string payload on unquoted
// whitespace and unquoted GNU env \_ argument separators (GNU env -S does not
// treat ;, & or | as command separators). It also honors GNU env's unquoted \c
// terminator and unquoted word-start # comments, treats \' and \\ as escape
// pairs inside single quotes, and keeps double-quoted \_ within the same word.
func envSplitWords(payload string) [][2]int {
	var spans [][2]int
	start := -1
	var quote byte
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		switch {
		case quote == '\'':
			if c == '\\' && i+1 < len(payload) && (payload[i+1] == '\'' || payload[i+1] == '\\') {
				i++
				continue
			}
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if quote == 0 && i+1 < len(payload) {
				switch payload[i+1] {
				case '_':
					if start >= 0 {
						spans = append(spans, [2]int{start, i})
						start = -1
					}
					i++
					continue
				case 'c':
					if start >= 0 {
						spans = append(spans, [2]int{start, i})
					}
					return spans
				}
			}
			if start < 0 {
				start = i
			}
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '#' && start < 0:
			return spans
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if start >= 0 {
				spans = append(spans, [2]int{start, i})
				start = -1
			}
		default:
			if start < 0 {
				start = i
			}
			if c == '"' || c == '\'' {
				quote = c
			}
		}
	}
	if start >= 0 {
		spans = append(spans, [2]int{start, len(payload)})
	}
	return spans
}

// envSplitUnquote unquotes a single word from an env -S / --split-string
// payload, matching GNU env's single-quoted \' / \\ escapes, double-quoted \_
// space escape, and control-character escapes (\f, \n, \r, \t, \v) outside
// single quotes.
func envSplitUnquote(word string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case quote == '\'':
			if c == '\\' && i+1 < len(word) && (word[i+1] == '\'' || word[i+1] == '\\') {
				i++
				b.WriteByte(word[i])
				continue
			}
			if c == '\'' {
				quote = 0
				continue
			}
		case c == '\\' && i+1 < len(word):
			i++
			c = word[i]
			switch c {
			case '_':
				if quote == '"' {
					c = ' '
				}
			case 'f':
				c = '\f'
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'v':
				c = '\v'
			}
		case c == '"' || c == '\'':
			switch quote {
			case c:
				quote = 0
				continue
			case 0:
				quote = c
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// redactEnvSplitPayload redacts the words of an env -S / --split-string payload
// using env's whitespace-only splitting rules so characters such as ';' inside
// an escaped header value stay part of one argument and are masked completely.
// declared is set when a script around it may have given curl another meaning.
func redactEnvSplitPayload(payload string, depth int, declared bool) string {
	if !redactionWithinLimits(payload, depth) {
		return redactedValue
	}
	payload = redactURLPasswords(payload)
	var b strings.Builder
	last := 0
	// The outer env word already named the command, so the payload starts
	// inside env's wrapper state.
	state := argState{activeWrapper: "env", named: true, started: true, declared: declared, depth: depth}
	for _, span := range envSplitWords(payload) {
		original := envSplitUnquote(payload[span[0]:span[1]])
		raw := redactJSONSecrets(payload[span[0]:span[1]])
		word := envSplitUnquote(raw)
		redacted := raw
		var masked string
		switch {
		case state.pendingSecret && (state.pendingClientValue || isFlagValue(word) || state.pendingPassword && isBool(word) || isQuoted(raw) && !isBool(word)):
			masked = redactedValue
		case state.pendingScript:
			masked = state.redactScriptArg(word)
		case state.pendingUser != "":
			masked = state.redactUserValue(word)
		case state.pendingCookie:
			masked = state.redactCookie(word)
		case state.pendingProxy:
			masked = redactProxy(state.redactToolArg(word))
		default:
			if split, ok := state.redactEnvSplitArg(word); ok {
				masked = split
			} else {
				masked = state.redactToolArg(word)
			}
		}
		if masked != word {
			redacted = masked
			if masked != redactedValue && isQuoted(raw) {
				redacted = raw[:1] + masked + raw[:1]
			}
		}
		state.next(original)
		b.WriteString(payload[last:span[0]])
		b.WriteString(redacted)
		last = span[1]
	}
	b.WriteString(payload[last:])
	return b.String()
}

// redactEnvSplitArg redacts word when it carries an env -S / --split-string
// payload (either as the separate next word or attached to -S / --split-string=).
func (s *argState) redactEnvSplitArg(word string) (string, bool) {
	if s.envSplitNext {
		return redactEnvSplitPayload(word, s.depth+1, s.declared || s.uncertain), true
	}
	if s.activeWrapper == "env" && !s.wrapperValue && !s.wrapperOptsEnd {
		if attached, nextWord, ok := envSplitArg(word); ok && !nextWord {
			prefix := word[:len(word)-len(attached)]
			return prefix + redactEnvSplitPayload(attached, s.depth+1, s.declared || s.uncertain), true
		}
	}
	return "", false
}

// envSplitArg reports whether word is env's -S / --split-string option,
// returning any attached payload or nextWord=true when the payload is in the
// next argv element.
func envSplitArg(word string) (attached string, nextWord bool, ok bool) {
	switch {
	case word == "-S" || word == "--split-string":
		return "", true, true
	case strings.HasPrefix(word, "--split-string="):
		return word[len("--split-string="):], false, true
	case len(word) >= 2 && word[0] == '-' && word[1] != '-':
		for i := 1; i < len(word); i++ {
			c := word[i]
			if c == 'S' {
				if i == len(word)-1 {
					return "", true, true
				}
				return word[i+1:], false, true
			}
			if strings.IndexByte(knownWrapperValueOpts["env"].shortValueOpts, c) >= 0 {
				return "", false, false
			}
		}
	}
	return "", false, false
}

func (s *argState) advanceCommand(word, name string, assignment bool) {
	if s.wrapperValue {
		s.wrapperValue = false
		return
	}
	fromWrapper := false
	if s.activeWrapper != "" {
		spec := knownWrapperValueOpts[s.activeWrapper]
		if !s.wrapperOptsEnd {
			if word == "--" {
				s.wrapperOptsEnd = true
				return
			}
			if strings.HasPrefix(word, "-") {
				if wrapperTakesNextValue(spec, word) {
					s.wrapperValue = true
				}
				return
			}
		}
		if assignment && spec.acceptsAssignments {
			s.wrapperOptsEnd = true
			return
		}
		if s.wrapperPosArgs > 0 {
			s.wrapperPosArgs--
			s.wrapperOptsEnd = true
			return
		}
		fromWrapper = true
		s.activeWrapper = ""
		s.wrapperOptsEnd = false
	}

	if assignment {
		return
	}
	if !s.started {
		s.named = !strings.HasPrefix(word, "-")
	}
	if strings.HasPrefix(word, "-") {
		return
	}

	cmdName := name
	if !s.started {
		cmdName = strings.TrimLeft(name, "({")
	}
	switch {
	case cmdName == "git":
		s.git = true
	case !s.git && (!s.started || fromWrapper):
		if spec, ok := knownWrapperValueOpts[cmdName]; ok {
			s.activeWrapper = cmdName
			s.wrapperPosArgs = spec.positionalArgs
		}
	}
}

func (s *argState) next(word string) {
	s.nextWithSplit(word, s.depth)
}

func (s *argState) nextWithSplit(word string, splitDepth int) {
	if s.envSplitNext {
		s.envSplitNext = false
		if splitDepth < maxRedactionDepth {
			for _, span := range envSplitWords(word) {
				s.nextWithSplit(envSplitUnquote(word[span[0]:span[1]]), splitDepth+1)
			}
			return
		}
	}
	if splitDepth < maxRedactionDepth && s.activeWrapper == "env" && !s.wrapperValue && !s.wrapperOptsEnd {
		if attached, nextWord, ok := envSplitArg(word); ok {
			if nextWord {
				s.envSplitNext = true
				return
			}
			for _, span := range envSplitWords(attached) {
				s.nextWithSplit(envSplitUnquote(attached[span[0]:span[1]]), splitDepth+1)
			}
			return
		}
	}

	s.uncertain = s.uncertain || strings.ContainsAny(word, "$`(){}<>*?[")
	s.declared = s.declared || s.mayDeclare(word)
	// What follows the -- of kubectl exec is a command of its own, so nothing
	// named before it, as the container in kubectl exec -c curl, applies there.
	// Behind a wrapper the command is not known yet, so everything still does.
	// A git named before it stays too, so a header after -c is masked whole.
	_, wrapped := wrapperCommands[word[strings.LastIndex(word, "/")+1:]]
	if s.kubectl == kubectlCommand && !strings.HasPrefix(word, "-") && !wrapped && !s.uncertain && !s.declared {
		git := s.git
		s.newCommand()
		s.git = git
	} else if s.kubectl != kubectlNone {
		s.nextKubectl(word)
	}
	assignment := isAssignment(word)
	afterWrapper := s.afterWrapper
	s.afterWrapper = false
	// This word is the user of lftp's user command, so the next is its password.
	userOfLftpLogin := s.lftpUser
	s.lftpUser = false
	// This word is the value of a registry client's global option, also
	// when it holds '=' as in --storage-opt a=b, so it is not an option or
	// a subcommand itself.
	registryValue := s.registryValue
	_, valueOption := registryValueOptions[word]
	valueOption = valueOption || takesNextValue(word)
	s.registryValue = valueOption && !registryValue
	runValue := s.runValue
	s.runValue = s.registry && !runValue && takesRunValue(word)
	entrypointValue := s.entrypointValue
	s.entrypointValue = s.runValue && word == "--entrypoint"
	// A lone ( or { opens a shell or lftp command group, as in ( git -c ... )
	// or { git -c ...; }, so the word after it still names the command.
	shellGroup := !s.started && (word == "(" || word == "{" || (s.lftpScript && word != "" && strings.Trim(word, "(") == ""))
	if !shellGroup {
		s.advanceCommand(word, word[strings.LastIndex(word, "/")+1:], assignment)
	}
	// The value of an sshpass option, as the password in sshpass -p mysql,
	// names no client.
	fileName := s.pendingFile
	atFlag := s.atFlag
	if !assignment && !s.sshpassValue {
		// A command that opens a group, as (docker login ...), is still named.
		// The openers go first, so a quoted ( after a path stays in the name.
		name := trimOpeners(word, s.groupOpeners)
		name = name[strings.LastIndex(name, "/")+1:]
		lftpCommandName := false
		if s.lftpScript && !s.started {
			// An lftp script groups commands in (), as in (open -u ...),
			// and names a command in any case or by a unique prefix. Only
			// the first word of a command names it: in echo open -u a,b,
			// open is text.
			name, lftpCommandName = lftpCommand(strings.TrimLeft(name, "("))
		}
		optionValue := registryValue || runValue
		if s.runOptions && !optionValue && !strings.HasPrefix(word, "-") {
			// This word is the image.
			var outer map[string]string
			if len(s.valueClients) > 0 {
				outer = map[string]string{}
				maps.Copy(outer, s.userSeps)
			}
			for _, client := range s.valueClients {
				s.addUserClient(client)
			}
			s.outerSeps = outer
			s.runOptions, s.valueClients = false, nil
		} else if (name == "run" || name == "create" || name == "exec") && s.registry && !s.registryOther && !optionValue {
			// exec enters a running container, so no image follows it.
			s.runOptions = name != "exec"
			if s.outerSeps != nil {
				s.userSeps, s.outerSeps = s.outerSeps, nil
			}
		}

		switch name {
		case "open", "connect":
			// open in an lftp script, or its alias connect, is lftp's: it
			// takes -u user,password, and its -e runs lftp commands.
			if lftpCommandName {
				s.lftp = true
				s.addUserFlags(userPasswordClients["lftp"])
			}
		case "user", "login":
			// lftp's user command, or its alias login, takes the user and
			// then the password: user deploy SECRET.
			s.lftpUser = lftpCommandName
		default:
			s.curl = s.curl || name == "curl"
			first := !s.started || afterWrapper
			s.curlFirst = s.curlFirst || name == "curl" && first
			if name == "kubectl" && first {
				s.kubectl = kubectlSubcommand
			}
			s.lftp = s.lftp || name == "lftp"
			if _, ok := userPasswordClients[name]; ok && s.runOptions && optionValue {
				s.valueClients = append(s.valueClients, name)
			} else if ok {
				s.addUserClient(name)
			}
			if pf, ok := clientPasswordFlags[name]; ok {
				if s.passwordFlags == nil {
					s.passwordFlags = map[string]bool{}
				}
				s.passwordFlags[pf.flag] = s.passwordFlags[pf.flag] || pf.attached
				if pf.options != "" {
					s.groupedFlags = append(s.groupedFlags, pf)
				}
			}
			if _, ok := attachedPasswordTools[name]; ok {
				s.mysql = true
				s.mysqlFirst = s.mysqlFirst || !s.started || afterWrapper
			}
		}
		s.otherClient = s.otherClient || isOtherClient(name)
		// Another run option value, as in -e podman, does not replace a
		// client chosen as the entrypoint.
		otherValue := runValue && s.entrypoint && !entrypointValue
		switch _, client := registryClients[name]; {
		case client && !registryValue && !otherValue:
			s.registry, s.registryOther = true, false
			// A client chosen as the entrypoint takes the words after the
			// image, so it stays armed past them.
			s.valueClient, s.entrypoint = runValue, entrypointValue
		case !s.registry || s.registryOther || registryValue || strings.HasPrefix(word, "-"):
		case name == "login" && runValue && s.valueClient:
		case name == "login":
			if s.passwordFlags == nil {
				s.passwordFlags = map[string]bool{}
			}
			s.passwordFlags["-p"] = true
		case name == "registry" || name == "auth" || name == "container":
			// The group of helm registry login, crane auth login and docker
			// container run.
		default:
			s.registryOther = !s.entrypoint
		}
		if (name == "keytool" || name == "jarsigner") && !s.noCommand && (!s.started || afterWrapper) {
			s.keytool = true
		}
		// Only a wrapper at the command position runs the next word.
		_, wrapper := wrapperCommands[name]
		s.afterWrapper = wrapper && (!s.started || afterWrapper)
	}
	// --entrypoint=docker is an assignment, so it is read apart from names.
	if value, ok := strings.CutPrefix(word, "--entrypoint="); ok && s.registry {
		name := value[strings.LastIndex(value, "/")+1:]
		if _, ok := userPasswordClients[name]; ok && s.runOptions {
			s.valueClients = append(s.valueClients, name)
		} else if ok {
			s.addUserClient(name)
		}
		if _, client := registryClients[name]; client {
			s.registryOther, s.valueClient, s.entrypoint = false, true, true
		}
	}
	// A word that is the value of an sshpass option, as the prompt in
	// sshpass -P -vf, is only that value: it is not read as options too.
	// Otherwise the first word after sshpass's options, or after --, is the
	// command it runs.
	wasSSHPassValue := s.sshpassValue
	if s.sshpassOptions && !wasSSHPassValue && (!strings.HasPrefix(word, "-") || word == "--") {
		s.sshpassOptions = false
	}
	sshpassOpt, sshpassAttached, sshpassValue := sshpassOption(word)
	s.sshpassValue = s.sshpassOptions && !wasSSHPassValue && sshpassValue && sshpassAttached == ""
	base := trimOpeners(word, s.groupOpeners)
	base = base[strings.LastIndex(base, "/")+1:]
	if !assignment && base == "sshpass" {
		s.sshpassOptions = true
	}
	s.started = !shellGroup && (s.started || strings.HasPrefix(word, "-") || !assignment)
	_, clientPassword := s.passwordFlags[word]
	for _, pf := range s.groupedFlags {
		if attached, ok := getoptValue(word, pf.options, pf.flag[1]); ok && attached == "" {
			clientPassword = true
		}
	}
	clientPassword = clientPassword || s.sshpassValue && sshpassOpt == 'p'
	valueRequired := isValueRequiredFlag(word)
	// -password is an attached password only when the command itself is mysql.
	// Behind a wrapper it may be the flag of another program.
	s.pendingSecret = isSecretFlag(word) && (!s.mysqlFirst || !s.isAttachedPassword(word)) || clientPassword
	// After --, a word is an argument, not a keytool option.
	s.keytool = s.keytool && word != "--"
	s.pendingRef = ""
	if m := keytoolReferencePattern.FindStringSubmatch(word); m != nil && s.keytool && !s.pendingScript {
		s.pendingRef = m[2]
		// A value that is not a plain name is masked as the password.
		s.pendingSecret = true
	}
	configureSecret := s.nextConfigureSet(word)
	s.pendingConfigureSet = configureSecret && !s.pendingSecret
	s.pendingSecret = s.pendingSecret || configureSecret
	// An lftp option group ending in c, e or u, such as -du, takes the next
	// word as its value.
	var lftpOpt byte
	if option, attached, ok := lftpOption(word); s.lftp && ok && attached == "" {
		lftpOpt = option
	}
	s.pendingLftpScript = lftpOpt == 'c' || lftpOpt == 'e' || s.lftp && word == "--execute"
	s.pendingScript = isScriptFlag(word) || s.pendingLftpScript
	s.pendingUser = s.userSeps[word]
	if lftpOpt == 'u' {
		s.pendingUser = userPasswordClients["lftp"].sep
	}
	s.pendingCookie = s.curl && word == "--cookie"
	_, proxyFlag := curlProxyFlags[word]
	s.pendingProxy = s.curl && proxyFlag
	// A curl option group ending in b, E, u, U or x, such as -su, takes the
	// next word as its value.
	if option, attached, ok := curlOption(word); s.curl && ok && attached == "" {
		s.pendingCookie = option == 'b'
		s.pendingProxy = option == 'x'
		if seps := s.userSeps["-"+string(option)]; seps != "" {
			s.pendingUser = seps
		}
	}
	s.pendingClientValue = clientPassword || s.pendingUser != "" || valueRequired || s.configureSet == configureSetValue
	// After --password, true or false is the password. A word starting with
	// '-' may still be the next flag, as in --password --port 80.
	// The value of aws configure set is never a switch either.
	s.pendingPassword = s.pendingSecret && isPasswordName(word) || configureSecret
	if userOfLftpLogin {
		s.pendingSecret = true
		s.pendingClientValue = true
	}
	// The value of an sshpass option is not a flag of its own, so it gives the
	// next word no meaning: in sshpass -P -c -pSECRET, -c is the prompt.
	if wasSSHPassValue {
		s.pendingSecret, s.pendingScript, s.pendingLftpScript, s.pendingClientValue, s.pendingPassword, s.pendingCookie, s.pendingProxy = false, false, false, false, false, false, false
		s.pendingUser, s.pendingRef = "", ""
	}
	// A file name is not read as flags, as -sEreport:v2 in curl -o
	// -sEreport:v2, so it gives the next word no meaning either.
	if fileName {
		s.pendingSecret, s.pendingScript, s.pendingLftpScript, s.pendingClientValue, s.pendingPassword, s.pendingCookie, s.pendingProxy = false, false, false, false, false, false, false
		s.pendingUser = ""
	}
	// When another client is named too, as in curl -h mysql -E -pSECRET with
	// curl a function that runs mysql, that client's password still counts.
	curlOnly := s.curlFirst && !s.uncertain && !s.declared && !s.otherClient
	s.pendingFile = curlOnly && atFlag && isCurlFileFlag(word)
	s.pendingCurlUser = curlOnly && atFlag && s.pendingUser != ""
	// Only a word that is no flag, a group of flags without a value or an
	// output file name is surely not followed by its own value.
	s.atFlag = fileName || !strings.HasPrefix(word, "-") || isCurlFlagGroup(word)
}

// declaringCommands can change what a later curl runs, themselves or through
// the code they load. That includes the bash options naming a startup file.
var declaringCommands = map[string]struct{}{
	"function": {}, "alias": {}, "eval": {}, "source": {}, ".": {},
	"trap": {}, "enable": {}, "hash": {}, "--rcfile": {}, "--init-file": {},
}

// commandPrefixes are the shell words that can have a command after them.
var commandPrefixes = map[string]struct{}{
	"if": {}, "then": {}, "elif": {}, "else": {}, "while": {}, "until": {},
	"do": {}, "case": {}, "time": {}, "command": {}, "builtin": {},
}

// plainCommandPattern matches the first word of a command that is surely its
// name, or the [ of a test.
var plainCommandPattern = regexp.MustCompile(`^(?:[A-Za-z0-9_./-]+|\[\[?)$`)

// mayDeclare reports whether word can declare a function or an alias in the
// script, so that curl may not be curl after it.
func (s *argState) mayDeclare(word string) bool {
	if !s.started && !isAssignment(word) {
		_, prefix := commandPrefixes[word]
		s.evaluates = prefix || !plainCommandPattern.MatchString(word)
	}
	// The file name in curl -o source is no command.
	if s.pendingFile || s.pendingCurlUser {
		return false
	}
	// The command can follow the ( of a group or the ) of a case pattern.
	name := word[strings.LastIndexAny(word, "()")+1:]
	name, _, _ = strings.Cut(name, "=")
	if _, ok := declaringCommands[name]; ok {
		return true
	}
	// Bash and sh read these files before the script.
	if isAssignment(word) && (name == "BASH_ENV" || name == "ENV") {
		return true
	}
	// A command such as $INIT can be a declaring one too.
	if s.evaluates && strings.ContainsAny(word, "$`") {
		return true
	}
	return s.started && strings.Contains(word, "(") || strings.Contains(strings.TrimLeft(word, "("), "(")
}

// isOtherClient reports whether name is a command besides curl whose passwords
// or scripts are masked by its own flags.
func isOtherClient(name string) bool {
	if name == "git" || name == "sshpass" {
		return true
	}
	_, user := userPasswordClients[name]
	_, password := clientPasswordFlags[name]
	_, attached := attachedPasswordTools[name]
	_, registry := registryClients[name]
	return user && name != "curl" || password || attached || registry
}

// kubectlStage is the part of kubectl exec POD -- COMMAND that comes next.
type kubectlStage int

const (
	// kubectlNone means the command is not kubectl exec, or that its words
	// don't show for sure where the command run in the container starts.
	kubectlNone kubectlStage = iota
	kubectlSubcommand
	kubectlPod
	kubectlSeparator
	kubectlCommand
)

// kubectlValueOptions are options of kubectl exec that take the next word as
// their value, and kubectlFlags are those that take none.
var (
	kubectlValueOptions = map[string]struct{}{
		"-n": {}, "--namespace": {}, "-c": {}, "--container": {},
		"--context": {}, "--cluster": {}, "--user": {}, "--kubeconfig": {},
		"-s": {}, "--server": {}, "--token": {}, "--as": {}, "--as-group": {},
		"--request-timeout": {}, "--pod-running-timeout": {},
	}
	kubectlFlags = map[string]struct{}{
		"-i": {}, "-t": {}, "-it": {}, "-ti": {}, "--stdin": {}, "--tty": {},
		"-q": {}, "--quiet": {},
	}
)

// nextKubectl reads word as the next one of kubectl exec POD --. Any word that
// does not fit, such as an option it does not know, ends the reading, and then
// every client named in the command still counts.
func (s *argState) nextKubectl(word string) {
	if s.kubectlValue {
		s.kubectlValue = false
		return
	}
	if s.kubectl != kubectlCommand && strings.HasPrefix(word, "-") && word != "--" {
		name, _, attached := strings.Cut(word, "=")
		_, takesValue := kubectlValueOptions[name]
		if _, flag := kubectlFlags[name]; !flag && !takesValue {
			s.kubectl = kubectlNone
			return
		}
		s.kubectlValue = takesValue && !attached
		return
	}
	switch {
	case s.kubectl == kubectlSubcommand && word == "exec":
		s.kubectl = kubectlPod
	case s.kubectl == kubectlPod && word != "--":
		s.kubectl = kubectlSeparator
	case s.kubectl == kubectlSeparator && word == "--":
		s.kubectl = kubectlCommand
	default:
		s.kubectl = kubectlNone
	}
}

// curlLongFlags are common long options of curl that take no value.
var curlLongFlags = map[string]struct{}{
	"--compressed": {}, "--create-dirs": {}, "--fail": {},
	"--fail-with-body": {}, "--globoff": {}, "--head": {}, "--http1.1": {},
	"--http2": {}, "--include": {}, "--insecure": {}, "--location": {},
	"--no-progress-meter": {}, "--progress-bar": {}, "--remote-time": {},
	"--show-error": {}, "--silent": {}, "--verbose": {},
}

// isCurlFlagGroup reports whether word is a curl option that takes no value,
// such as --silent, or a group of short ones, such as -s or -sSL.
func isCurlFlagGroup(word string) bool {
	if _, ok := curlLongFlags[word]; ok {
		return true
	}
	return len(word) > 1 && word[0] == '-' && strings.Trim(word[1:], curlFlags) == ""
}

// isCurlFileFlag reports whether the word after word is the name of the file
// that curl writes its output to, as after -o, -so or --output.
func isCurlFileFlag(word string) bool {
	option, attached, ok := curlOption(word)
	return word == "--output" || ok && attached == "" && option == 'o'
}

// curlProxyFlags are the long options of curl that name a proxy as
// [protocol://][user:password@]host[:port]. The short one is -x.
var curlProxyFlags = map[string]struct{}{
	"--proxy": {}, "--proxy1.0": {}, "--preproxy": {},
	"--socks4": {}, "--socks4a": {}, "--socks5": {}, "--socks5-hostname": {},
}

// lftpCommands are the commands of lftp 4.8, in the order of its command table.
var lftpCommands = []string{
	"!", "(", "?", "alias", "anon", "at", "bookmark", "bye", "cache", "cat",
	"cd", "chmod", "close", "cls", "connect", "command", "debug", "du",
	"echo", "edit", "eval", "exit", "fg", "find", "get", "get1", "glob",
	"help", "jobs", "kill", "lcd", "lftp", "ln", "lpwd", "local", "login",
	"ls", "mget", "mirror", "mkdir", "module", "more", "mput", "mrm", "mv",
	"mmv", "nlist", "open", "pget", "put", "pwd", "queue", "quit", "quote",
	"recls", "reget", "rels", "renlist", "repeat", "reput", "rm", "rmdir",
	"scache", "set", "shell", "site", "sleep", "slot", "source", "suspend",
	"torrent", "user", "version", "wait", "zcat", "zmore", "bzcat",
	"bzmore", ".tasks", ".empty", ".notempty", ".true", ".false", ".mplist",
}

// lftpCommand returns the lftp command that name runs in an lftp script, as
// lftp finds it: the command of that name in any case, or else the only one
// that name, in any case, is a prefix of, as OP or connec. ok is false, and
// name is returned as it is, when name runs no command or several.
func lftpCommand(name string) (command string, ok bool) {
	matches := 0
	for _, c := range lftpCommands {
		if strings.EqualFold(c, name) {
			return c, true
		}
		if len(name) <= len(c) && strings.EqualFold(c[:len(name)], name) {
			matches++
			command = c
		}
	}
	if matches != 1 {
		return name, false
	}
	return command, true
}

// addUserClient reads the options of the named client from here on.
func (s *argState) addUserClient(name string) {
	s.curl = s.curl || name == "curl"
	s.lftp = s.lftp || name == "lftp"
	s.addUserFlags(userPasswordClients[name])
}

// addUserFlags records the user flags of a client named in the command.
func (s *argState) addUserFlags(client userPasswordFlags) {
	if s.userSeps == nil {
		s.userSeps = map[string]string{}
	}
	for _, flag := range client.flags {
		if !strings.Contains(s.userSeps[flag], client.sep) {
			s.userSeps[flag] += client.sep
		}
		// A client named after the image stays known in a nested run.
		if s.outerSeps != nil && !strings.Contains(s.outerSeps[flag], client.sep) {
			s.outerSeps[flag] += client.sep
		}
	}
}

// lftpOptions are the short options of lftp and of open in an lftp script
// that take a value; lftpFlags are those that take none.
const (
	lftpOptions = "fcupes"
	lftpFlags   = "vhdB"
)

// lftpOption reads word as a group of lftp short options, as getopt does,
// such as -du or -eCMDS. It returns the option that takes a value and the
// value attached to it, if any.
func lftpOption(word string) (option byte, attached string, ok bool) {
	return groupedOption(word, lftpFlags, lftpOptions)
}

// curlOptions are the short options of curl that take a value; curlFlags are
// those that take none.
const (
	curlOptions = "AbcCdDeEFhHKmoPQrtTuUwxXyYz"
	curlFlags   = "012346#:aBfgGiIjJklLMnNOpqRsSvVZ"
)

// curlOption reads word as a group of curl short options, such as -su or
// -sbNAME=SECRET, the way lftpOption does for lftp.
func curlOption(word string) (option byte, attached string, ok bool) {
	return groupedOption(word, curlFlags, curlOptions)
}

// groupedOption reads word as a group of short options, left to right, and
// stops at the first one in options, whose value is the rest of the word. A
// word with a letter in neither flags nor options is not such a group.
func groupedOption(word, flags, options string) (option byte, attached string, ok bool) {
	if len(word) < 2 || word[0] != '-' || word[1] == '-' {
		return 0, "", false
	}
	for i := 1; i < len(word); i++ {
		switch c := word[i]; {
		case strings.IndexByte(flags, c) >= 0:
		case strings.IndexByte(options, c) >= 0:
			return c, word[i+1:], true
		default:
			return 0, "", false
		}
	}
	return 0, "", false
}

// newCommand forgets everything about a command that has ended. A flag at
// its end has no value, so it must not mask the first word of the next one.
// The next command of an lftp script is still an lftp command.
func (s *argState) newCommand() {
	*s = argState{lftpScript: s.lftpScript, groupDepth: s.groupDepth, declared: s.declared, depth: s.depth}
}

// isAttachedPassword reports whether word is a password attached to its flag,
// as in mysql -pSECRET.
func (s *argState) isAttachedPassword(word string) bool {
	return s.mysql && len(word) > 2 && strings.HasPrefix(word, "-p")
}

// gitConfigKeyPattern matches a git config key, section.key or
// section.subsection.key, as in http.https://host/a b/.extraheader. The
// section and key are letters, digits and '-'; the subsection, often a URL,
// may hold spaces and ';' as git's own subsections may.
var gitConfigKeyPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*\.([^\n]*\.)?[A-Za-z][A-Za-z0-9-]*$`)

// redactScriptArg redacts the word after a -c flag. For lftp -c and -e that is
// a list of lftp commands. Otherwise it is a script for sh -c, but a client's
// own -c, as in ldapsearch -c or mysql -c, takes no script, so a client
// password flag such as -wSECRET after it is masked first.
func (s *argState) redactScriptArg(word string) string {
	if !redactionWithinLimits(word, s.depth+1) {
		return redactedValue
	}
	if s.pendingLftpScript {
		return redactShellStateAt(word, argState{lftpScript: true, depth: s.depth + 1}, s.depth+1)
	}
	if masked, ok := s.redactClientFlag(word); ok {
		return masked
	}
	// git -c takes section.key=value, not a script, and a header in the value
	// is one value even with spaces: http.extraheader=Authorization: Bearer
	// SECRET. That holds after git, and with no command named, as when the
	// image's entrypoint is git; after any other command, such as sh, the
	// word is a script. URL passwords are masked first, so an '=' inside one
	// is not read as the end of a key. The key is still masked as a script,
	// so a script that only looks like a key, as x. --token SECRET a.b, keeps
	// its secrets masked; a real key has nothing to mask.
	if name, value, ok := strings.Cut(redactURLPasswords(word), "="); ok && (s.git || !s.named) && gitConfigKeyPattern.MatchString(name) {
		if m := headerPattern.FindStringSubmatch(value); m != nil && isSecretHeader(m[1]) {
			return redactShellAt(name, s.depth+1) + "=" + redactWordAt(value, s.depth+1)
		}
	}
	// A child shell can inherit the functions of the script around it.
	return redactShellStateAt(word, argState{declared: s.declared || s.uncertain}, s.depth+1)
}

// redactToolArg masks the password and cookie flags of a few common clients,
// mysql or sshpass -pSECRET, ldapsearch -wSECRET, sqlcmd -PSECRET, curl -b or
// --cookie=name=SECRET, and the password in a user flag such as curl
// -uuser:SECRET, --user=user:SECRET or smbclient -Uuser%SECRET, and otherwise
// redacts word like any other argument.
func (s *argState) redactToolArg(word string) string {
	if masked, ok := s.redactClientFlag(word); ok {
		return masked
	}
	// Direct URL values use raw mode, but script-like arguments keep shell
	// mode so command names and separators survive.
	raw := startsURLScheme(word) && !strings.ContainsAny(word, " \t\n")
	return redactArgAtMode(word, s.depth, raw)
}

func (s *argState) redactClientFlag(word string) (string, bool) {
	if s.isAttachedPassword(word) {
		return "-p" + redactedValue, true
	}
	if s.sshpassOptions && !s.sshpassValue {
		if option, attached, ok := sshpassOption(word); ok && option == 'p' && attached != "" {
			return word[:len(word)-len(attached)] + redactedValue, true
		}
	}
	for flag, attached := range s.passwordFlags {
		if attached && len(word) > len(flag) && strings.HasPrefix(word, flag) {
			return flag + redactedValue, true
		}
	}
	for _, pf := range s.groupedFlags {
		if attached, ok := getoptValue(word, pf.options, pf.flag[1]); ok && attached != "" {
			return word[:len(word)-len(attached)] + redactedValue, true
		}
	}
	if s.lftp {
		if value, ok := strings.CutPrefix(word, "--execute="); ok {
			return "--execute=" + redactShellStateAt(value, argState{lftpScript: true, depth: s.depth + 1}, s.depth+1), true
		}
		if option, value, ok := lftpOption(word); ok && value != "" {
			prefix := word[:len(word)-len(value)]
			switch option {
			case 'u':
				return prefix + redactUserPasswordAt(value, userPasswordClients["lftp"].sep, s.depth), true
			case 'c', 'e':
				return prefix + redactShellStateAt(value, argState{lftpScript: true, depth: s.depth + 1}, s.depth+1), true
			}
		}
	}
	if s.curl {
		if option, value, ok := curlOption(word); ok && value != "" {
			prefix := word[:len(word)-len(value)]
			switch option {
			case 'b':
				return prefix + redactCookieValueAt(value, s.depth), true
			case 'H':
				return prefix + redactArgAt(value, s.depth), true
			case 'x':
				return prefix + redactProxy(redactArgAt(value, s.depth)), true
			}
			if seps := s.userSeps["-"+string(option)]; seps != "" {
				return prefix + redactUserPasswordAt(value, seps, s.depth), true
			}
		}
	}
	for flag, seps := range s.userSeps {
		if strings.HasPrefix(flag, "--") {
			if value, ok := strings.CutPrefix(word, flag+"="); ok {
				return flag + "=" + redactUserPasswordAt(value, seps, s.depth), true
			}
		} else if len(word) > len(flag) && strings.HasPrefix(word, flag) {
			return flag + redactUserPasswordAt(word[len(flag):], seps, s.depth), true
		}
	}
	if s.curl {
		if value, ok := strings.CutPrefix(word, "--cookie="); ok {
			return "--cookie=" + redactCookieValueAt(value, s.depth), true
		}
		if flag, value, ok := strings.Cut(word, "="); ok {
			if _, proxy := curlProxyFlags[flag]; proxy {
				return flag + "=" + redactProxy(redactArgAt(value, s.depth)), true
			}
		}
	}
	return "", false
}

// redactCookie masks a curl -b or --cookie value when it sets a cookie
// (name=value). Client-specific flags such as sqlcmd -PSECRET are checked
// first when another client was also seen, then passed through
// redactCookieValue so nonempty cookie assignments are masked in full while
// values without '=' keep the client-masked text or fall back to redactArg.
func (s *argState) redactCookie(value string) string {
	if masked, ok := s.redactClientFlag(value); ok && masked != value {
		return redactCookieValueAt(masked, s.depth)
	}
	return redactCookieValueAt(value, s.depth)
}

func redactCookieValueAt(value string, depth int) string {
	if _, cookieVal, ok := strings.Cut(value, "="); ok && cookieVal != "" {
		return redactedValue
	}
	return redactArgAtMode(value, depth, false)
}

// redactProxy masks the password of a proxy given without a scheme, as in
// user:password@host, which has no "://" for redactURLPasswords to find.
func redactProxy(value string) string {
	at := strings.LastIndexByte(value, '@')
	if at < 0 || strings.Contains(value, "://") {
		return value
	}
	user, password, ok := strings.Cut(value[:at], ":")
	if !ok || password == "" {
		return value
	}
	return user + ":" + redactedValue + value[at:]
}

// redactUserValue masks the word after a user flag. That flag can be another
// program's, as mysql -E in a command that also names curl, so a client
// password flag such as -pSECRET after it is still masked as one.
func (s *argState) redactUserValue(value string) string {
	if !redactionWithinLimits(value, s.depth) {
		return redactedValue
	}
	// curl's user is the user even if it looks like another flag, as in
	// curl -u -busername=team.
	if strings.HasPrefix(value, "-") && !s.pendingCurlUser {
		if masked, ok := s.redactClientFlag(value); ok {
			value = masked
		}
	}
	return redactUserPasswordAt(value, s.pendingUser, s.depth)
}

// redactUserPassword masks the password of a user and password pair, such as
// user:password, that the first of seps splits. The value of another
// program's -u can hold other secrets, such as TOKEN=SECRET, so the rest is
// redacted like any other argument.
func redactUserPasswordAt(value, seps string, depth int) string {
	if !redactionWithinLimits(value, depth) {
		return redactedValue
	}
	i := strings.IndexAny(value, seps)
	if i < 0 || i == len(value)-1 {
		return redactArgAtMode(value, depth, false)
	}
	masked := redactArgAtMode(value[:i], depth, false) + value[i:i+1] + redactedValue
	// The ) of a process substitution, as in <(printf user:password), stays.
	if isProcessSubstitutionStart(value, 0) && i > 1 && scanCommandSubstitution(value, 0) == len(value)-1 {
		masked += ")"
	}
	return masked
}

// isQuoted reports whether a raw shell word starts with a quote, which makes
// a leading '-' part of a value rather than a flag.
func isQuoted(raw string) bool {
	return raw != "" && (raw[0] == '"' || raw[0] == '\'')
}

// redactArg masks secrets in one argv element. A flag, a header or a
// NAME=value assignment is a single value even when it contains spaces;
// any other element with whitespace is treated as a shell script.
func redactArg(arg string) string {
	return redactArgAt(arg, 0)
}

func redactArgAt(arg string, depth int) string {
	return redactArgAtMode(arg, depth, false)
}

func redactArgAtMode(arg string, depth int, raw bool) string {
	if !redactionWithinLimits(arg, depth) {
		return redactedValue
	}
	if raw {
		arg = redactURLPasswordsRaw(arg)
	} else if strings.ContainsAny(arg, shellSeparators) {
		arg = redactURLPasswords(arg)
	} else {
		arg = redactURLPasswordsRaw(arg)
	}
	// A JSON arg, as in {"api_key": "x"}, is data, not a script, even with spaces.
	if trimmed := strings.TrimLeft(arg, " \t\n"); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		arg = redactJSONSecrets(arg)
	}
	closedGroupHereString := hasClosedGroupHereString(arg)
	if strings.HasPrefix(arg, "-") || headerPattern.MatchString(arg) || isAssignment(arg) || !strings.ContainsAny(arg, shellSeparators) && !closedGroupHereString {
		return redactWordAt(redactJSONSecrets(arg), depth)
	}
	if !closedGroupHereString {
		if spans := shellWords(arg); len(spans) == 1 && spans[0][0] == 0 && spans[0][1] == len(arg) && shellUnquote(arg) == arg {
			return redactWordAt(arg, depth)
		}
	}
	return redactShellAt(arg, depth+1)
}

func isAssignment(arg string) bool {
	name, _, ok := strings.Cut(arg, "=")
	return ok && assignmentNamePattern.MatchString(name)
}

// redactShell masks secrets in a shell script, word by word, so that quoted
// values with spaces or escaped quotes are masked whole. The script passed to
// a -c flag, as in sh -c 'TOKEN=x && ./run', is redacted as a script itself.
//
// A script inside another, as in $(...), runs with what the outer one declared.
func redactShellAt(script string, depth int) string {
	return redactShellStateAt(script, argState{declared: depth > 0}, depth)
}

func redactShellStateAt(script string, state argState, depth int) string {
	if !redactionWithinLimits(script, depth) {
		return redactedValue
	}
	state.depth = depth
	if !state.lftpScript {
		script = mapLftpInput(script, func(input string) []lftpEdit {
			return lftpScriptEdits(input, depth)
		})
	}
	script = redactURLPasswords(script)
	return applyLftpEdits(script, redactShellWords(script, state))
}

// redactShellWords records changes against the original token positions.
func redactShellWords(script string, state argState) []lftpEdit {
	var edits []lftpEdit
	last := 0
	jsonKey := 0
	pendingHereString := false
	// In a heredoc body a ) is text, so none is split off there.
	bodies := heredocBodies(script)
	redirectTarget, hereTarget := false, false
	// maskedWord is set while the words joined to a masked one are read.
	maskedWord := false
	// groupEnded is set while the redirections joined to the ) of a group are read.
	groupEnded := false
	for _, piece := range shellPieces(script, bodies, state.lftpScript) {
		span := piece.span
		// A new command in a list or pipeline runs another client.
		if shellCommandBoundary(script[last:span[0]]) {
			state.newCommand()
			redirectTarget, hereTarget = false, false
		}
		maskedWord = maskedWord && span[0] == last
		groupEnded = groupEnded && span[0] == last
		source := script[span[0]:span[1]]
		if pendingHereString {
			pendingHereString = false
			content, groupClosing, rest := source, "", ""
			if state.groupDepth > 0 && !inSpans(bodies, span[0]) {
				content, groupClosing, rest = splitGroupHereStringClosers(source)
				state.groupDepth -= min(strings.Count(groupClosing, ")"), state.groupDepth)
			}
			closing := groupClosing
			if rest != "" {
				redactedRest, restClosers := redactAfterGroupHereString(rest, hereStringTailState(state), state.depth+1)
				closing += redactedRest
				state.groupDepth -= min(restClosers, state.groupDepth)
			}
			replacement := redactHereStringAt(content, state.depth+1) + closing
			if replacement != source {
				edits = append(edits, lftpEdit{span[0], span[1], replacement})
			}
			last = span[1]
			redirectTarget, hereTarget = piece.next == redirectFile, piece.next == redirectText
			if groupClosing != "" {
				state.newCommand()
			}
			continue
		}
		// In (cmd)>log<<<text the text belongs to no command, so it is masked on
		// its own, as in (cmd)<<<text.
		if at := pieceHereString(source, piece); groupEnded && at >= 0 {
			tail := hereStringTailState(state)
			text, closers := redactAfterGroupHereString(source[at:], tail, state.depth+1)
			state.groupDepth -= min(closers, state.groupDepth)
			if replacement := redactShellStateAt(source[:at], tail, state.depth+1) + text; replacement != source {
				edits = append(edits, lftpEdit{span[0], span[1], replacement})
			}
			pendingHereString = piece.next == redirectText
			redirectTarget, hereTarget = piece.next == redirectFile, false
			last = span[1]
			continue
		}
		// The ( and ) of a group are shell syntax, not part of the word, so
		// they are read from the source word, where quotes still show.
		opens, end := groupParens(source)
		state.groupDepth += opens
		closedGroup := -1
		if state.groupDepth == 0 && !inSpans(bodies, span[0]) {
			if close, ok := leadingGroupClose(source); ok {
				closedGroup = close
			}
		}
		// The ) closing a group, and a redirection after it, stay as written,
		// whatever the rest of the word becomes.
		closing := ""
		hereString := ""
		afterHereString := ""
		if state.groupDepth > 0 && !inSpans(bodies, span[0]) {
			if tail, rawHereString, ok := splitGroupHereString(source[end:]); ok {
				content, groupClosing, rest := splitGroupHereStringClosers(rawHereString)
				state.groupDepth -= min(strings.Count(tail, ")")+strings.Count(groupClosing, ")"), state.groupDepth)
				source = source[:end]
				closing = tail
				hereString = content
				afterHereString = groupClosing
				pendingHereString = rawHereString == "" && strings.HasSuffix(tail, "<<<")
				if rest != "" {
					redactedRest, restClosers := redactAfterGroupHereString(rest, hereStringTailState(state), state.depth+1)
					afterHereString += redactedRest
					state.groupDepth -= min(restClosers, state.groupDepth)
				}
			} else if groupEndPattern.MatchString(source[end:]) {
				state.groupDepth -= min(strings.Count(source[end:], ")"), state.groupDepth)
				source, closing = source[:end], source[end:]
			}
		} else if closedGroup >= 0 {
			if tail, rawHereString, ok := splitGroupHereString(source[closedGroup:]); ok {
				content, groupClosing, rest := splitGroupHereStringClosers(rawHereString)
				source = source[:closedGroup]
				closing = tail
				hereString = content
				afterHereString = groupClosing
				pendingHereString = rawHereString == "" && strings.HasSuffix(tail, "<<<")
				if rest != "" {
					redactedRest, restClosers := redactAfterGroupHereString(rest, hereStringTailState(state), state.depth+1)
					afterHereString += redactedRest
					state.groupDepth -= min(restClosers, state.groupDepth)
				}
			}
		}
		redactedHereString := ""
		if hereString != "" {
			redactedHereString = redactHereStringAt(hereString, state.depth+1)
		}
		// A ) on its own, as in (docker login -p ), is no flag's value.
		if source == "" {
			state.newCommand()
			jsonKey = jsonKeyState(closing+afterHereString, jsonKey)
			replacement := closing + redactedHereString + afterHereString
			if replacement != script[span[0]:span[1]] {
				edits = append(edits, lftpEdit{span[0], span[1], replacement})
			}
			last = span[1]
			groupEnded = true
			continue
		}
		// JSON in one word, as in '{"token":"x y"}', is masked as written,
		// before unquoting drops the quotes that mark it. The client tracking
		// below still sees the word as written.
		original := shellUnquote(source)
		raw := redactJSONSecrets(source)
		word := shellUnquote(raw)
		// A redirection and its target are no argument of the command, so the
		// client tracking goes on as if they were not there. In a heredoc body
		// they are text. The text of a here-string can be a secret, so it is still
		// masked like an argument.
		redirection := redirectTarget || piece.kind == redirectFile
		here := hereTarget || piece.kind == redirectText
		redirectTarget, hereTarget = piece.next == redirectFile, piece.next == redirectText
		if piece.arg < len(source) {
			// The shell reads -u<<EOF as -u and <<EOF.
			original = shellUnquote(source[:piece.arg])
		}
		state.groupOpeners = opens
		redacted := raw
		var masked string
		switch {
		case redirection:
			masked = redactArgAt(word, state.depth)
		case piece.kind == redirectText && piece.next == redirectText:
			// The <<< or << on its own. Its text is the next word.
			masked = word
		case here && maskedWord:
			// Joined to a password, as in -pX>log<<<text, so it is masked with it.
			masked = redactedValue
		case isReferenceValue(state.pendingRef, word):
			// A file name may look like NAME=value, so only URL passwords go.
			masked = redactURLPasswords(word)
		// A value such as --abc is told from a flag with the ) after it.
		// Quotes don't make an AWS option a value, as in '--profile' ci.
		case state.isConfigureSetValue(word+closing, isQuoted(raw)):
			masked = redactedValue
		case state.pendingSecret && !state.pendingConfigureSet && (state.pendingClientValue || isFlagValue(word+closing) || state.pendingPassword && isBool(word) || isQuoted(raw) && !isBool(word)):
			masked = redactedValue
		case state.pendingFile:
			masked = redactArgAtMode(word, state.depth, false)
		case state.pendingScript:
			masked = state.redactScriptArg(word)
		case state.pendingUser != "":
			masked = state.redactUserValue(word)
		case state.pendingCookie:
			masked = state.redactCookie(word)
		case state.pendingProxy:
			masked = redactProxy(state.redactToolArg(word))
		default:
			if split, ok := state.redactEnvSplitArg(word); ok {
				masked = split
			} else {
				masked = state.redactToolArg(word)
			}
		}
		if masked != word {
			redacted = masked
			if masked != redactedValue && isQuoted(raw) {
				redacted = raw[:1] + masked + raw[:1]
			}
		}
		// A JSON key and its string value can be separate words, as in a
		// heredoc body {"password": "x"} or {"password" :"x"}. Only the
		// output changes, so the client tracking never depends on where a
		// heredoc starts or ends.
		written := script[span[0]:span[1]]
		value := -1
		switch {
		case jsonKey == 2:
			value = 0
		case jsonKey == 1 && strings.HasPrefix(written, ":"):
			value = 1
		}
		// The value is masked in redacted, so masking done above, as a later
		// pair in the same word, is kept.
		if value >= 0 && len(redacted) > value && strings.HasPrefix(redacted[value:], `"`) {
			if end := jsonStringEnd(redacted, value); end > value+1 {
				redacted = redacted[:value+1] + redactedValue + redacted[end:]
			}
		}
		jsonKey = jsonKeyState(written, jsonKey)
		if !redirection && !here {
			state.next(original)
			// A masked word was a secret, not a keytool option.
			if masked != word {
				state.pendingRef = ""
			}
		}
		if masked != word {
			redacted = markHiddenInput(source, redacted, piece, inSpans(bodies, span[0]))
		}
		replacement := redacted + closing + redactedHereString + afterHereString
		if replacement != written {
			edits = append(edits, lftpEdit{span[0], span[1], replacement})
		}
		if source != redacted {
			maskedWord = true
		}
		last = span[1]
		groupEnded = groupEnded || closing != "" || closedGroup >= 0
		// The group's command has ended, so nothing is pending after it.
		if closing != "" {
			state.newCommand()
		}
	}
	return edits
}

// The kinds of redirection: to or from a file or descriptor, as in >log and
// 2>&1, and a heredoc or here-string, as in <<EOF and <<<text.
const (
	redirectFile = '>'
	redirectText = '<'
)

const hereStringOperator = "<<<"

// shellPiece is a shell word, or a redirection and the target joined to it.
type shellPiece struct {
	span [2]int
	// kind is the redirection the piece starts with, or 0 for a word.
	kind byte
	// next is the redirection whose target is the next word, as in >& log, or 0.
	next byte
	// arg is the length of the word without a heredoc or here-string joined to
	// it, as in -u<<EOF.
	arg int
}

// pieceHereString returns where the <<< of a here-string starts in source, the
// text of a piece that is a redirection, or -1.
func pieceHereString(source string, piece shellPiece) int {
	at := piece.arg
	switch piece.kind {
	case redirectFile:
	case redirectText:
		at = 0
	default:
		return -1
	}
	if at < len(source) && groupHereStringOperatorPattern.MatchString(source[at:]) {
		return at
	}
	return -1
}

// shellPieces splits script into words, and splits a word before each file
// redirection joined to it, as the shell does: -u>a>&2 is -u, >a and >&2. A
// heredoc or here-string stays in the word before it, as its text can be a
// secret. Heredoc bodies and lftp commands have no shell redirections.
func shellPieces(script string, bodies [][2]int, lftp bool) []shellPiece {
	var pieces []shellPiece
	for _, span := range shellWordsIn(script, lftp) {
		if lftp || inSpans(bodies, span[0]) {
			pieces = append(pieces, shellPiece{span: span, arg: span[1] - span[0]})
		} else {
			pieces = appendRedirectionPieces(pieces, script, span)
		}
	}
	return pieces
}

// markHiddenInput adds the operator of a here-string to redacted when masking
// source took it away, as in -pXXXXXX<<<XXXXXX. The text stays masked, but the
// report shows that there is input that can change unseen. In a heredoc body,
// where the text after a < or > can be part of a password, it does the same for
// a redirection.
func markHiddenInput(source, redacted string, piece shellPiece, inBody bool) string {
	plain := strings.ReplaceAll(source, "\\\n", "")
	hidden := func(operator string) bool {
		return strings.Count(plain, operator) > strings.Count(redacted, operator) && hasShellOperator(plain, operator)
	}
	switch {
	case hidden(hereStringOperator) && piece.kind == redirectText && strings.HasPrefix(plain, hereStringOperator):
		return hereStringOperator + redacted
	case hidden(hereStringOperator) && piece.next == redirectText:
		return redacted + hereStringOperator
	case hidden(hereStringOperator):
		return redacted + hereStringOperator + redactedValue
	case inBody && hidden(">"):
		return redacted + ">" + redactedValue
	case inBody && hidden("<"):
		return redacted + "<" + redactedValue
	}
	return redacted
}

// hasShellOperator reports whether word has operator as shell syntax, so not in
// quotes or escaped, as the <<< in -p'a<<<b' is. A substitution is run, so one
// inside it counts. A quote that is not closed, as in a heredoc body, is text,
// and then it counts too.
func hasShellOperator(word, operator string) bool {
	var quote byte
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		// In $'...', which has quote $, a \' does not close it.
		case quote == '$':
			if c == '\'' {
				quote = 0
			}
		case isSubstitutionStart(word, i):
			end, _ := scanSubstitution(word, i)
			start := i + 1
			if c == '$' {
				start++
			}
			if hasShellOperator(word[start:max(start, min(end, len(word)))], operator) {
				return true
			}
			i = end
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '$' && i+1 < len(word) && word[i+1] == '\'':
			quote = '$'
			i++
		case c == '\'' || c == '"':
			quote = c
		case strings.HasPrefix(word[i:], operator):
			return true
		}
	}
	return quote != 0 && strings.Contains(word, operator)
}

// redirectionPrefix matches what may come before the < or > of a redirection:
// a descriptor, as in 2> or {fd}>, or the & of &>.
var redirectionPrefix = regexp.MustCompile(`^(?:(?:[0-9]|\\\n)*|(?:\\\n)*\{(?:\w|\\\n)+\}(?:\\\n)*|&(?:\\\n)*)$`)

// appendRedirectionPieces splits the word at span. A process substitution, as
// in <(cmd), is part of a word and no redirection.
func appendRedirectionPieces(pieces []shellPiece, script string, span [2]int) []shellPiece {
	raw := script[:span[1]]
	cur := shellPiece{span: span, arg: -1}
	emit := func(end int) {
		cur.span[1] = end
		if cur.arg < 0 {
			cur.arg = end - cur.span[0]
		}
		pieces = append(pieces, cur)
	}
	// prefix is where the descriptor of a redirection can start: at the start
	// of the word or after the ) of a group.
	prefix := span[0]
	var quote byte
	// ansi is set in $'...', where a \' does not end the quotes.
	ansi := false
scan:
	for i := span[0]; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quote == '\'' && (!ansi || c != '\\'):
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case isSubstitutionStart(raw, i):
			i, _ = scanSubstitution(raw, i)
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
			ansi = c == '\'' && i > span[0] && raw[i-1] == '$' && !escapedAt(raw, i-1)
		case isProcessSubstitutionStart(raw, i):
			i = scanCommandSubstitution(raw, i)
		case c == ')':
			prefix = i + 1
		case c == '<' || c == '>':
			end, kind := redirectionOperator(raw, i)
			begin := i
			if prefix >= cur.span[0] && redirectionPrefix.MatchString(raw[prefix:i]) {
				begin = prefix
			}
			// A later descriptor needs a new operator or group before it.
			prefix = -1
			switch {
			case begin == cur.span[0]:
				cur.kind = kind
			case kind == redirectFile || cur.kind == redirectFile:
				emit(begin)
				cur = shellPiece{span: [2]int{begin, span[1]}, kind: kind, arg: -1}
			case kind == redirectText && cur.arg < 0:
				cur.arg = i - cur.span[0]
			}
			if kind == 0 {
				break scan
			}
			if skipContinuations(raw, end) == len(raw) {
				cur.next = kind
			}
			i = end - 1
		}
	}
	emit(span[1])
	return pieces
}

// redirectionOperator returns the end and the kind of the redirection operator
// at s[i], a < or >. A line continuation can split it. The kind is 0 for a
// process substitution.
func redirectionOperator(s string, i int) (int, byte) {
	j := skipContinuations(s, i+1)
	if j == len(s) {
		return i + 1, redirectFile
	}
	switch next := s[j]; {
	case next == '(':
		return i + 1, 0
	case s[i] == '<' && next == '<':
		if k := skipContinuations(s, j+1); k < len(s) && (s[k] == '<' || s[k] == '-') {
			return k + 1, redirectText
		}
		return j + 1, redirectText
	case next == '&', next == '>', next == '|' && s[i] == '>':
		return j + 1, redirectFile
	}
	return i + 1, redirectFile
}

// skipContinuations returns the index of the first byte of s from i on that is
// not in a line continuation, or len(s).
func skipContinuations(s string, i int) int {
	for i < len(s) && isShellContinuation(s, i) {
		i += 2
	}
	return i
}

// groupEndPattern matches what may follow the last word of a group: its
// closing ) and plain redirections, as in )>/dev/null or )2> of )2>&1. A
// here-string is split from its content instead, so the content is redacted.
var groupEndPattern = regexp.MustCompile(`^\)+(?:[0-9]*(?:>>|>|<)[A-Za-z0-9_./-]+)*(?:[0-9]*>)?$`)

// groupHereStringPattern matches a group's closing ), any plain redirections
// before it, an optional file-descriptor prefix, and the <<< operator. The
// here-string word that follows is then redacted independently.
var groupHereStringPattern = regexp.MustCompile(`^\)+(?:[0-9]*(?:>>|>|<)[A-Za-z0-9_./-]+)*(?:[0-9]*>)?[0-9]*<<<`)

// groupHereStringClosingPattern matches unquoted group-closing syntax that can
// follow the here-string word: closing parentheses and plain redirections.
var groupHereStringClosingPattern = regexp.MustCompile(`^\)+(?:(?:[0-9]*(?:>>|>|<)[A-Za-z0-9_./-]+)|\)+)*`)

// splitGroupHereString splits the closing syntax of a group followed by a
// here-string from the here-string content.
func splitGroupHereString(raw string) (tail, content string, ok bool) {
	tail = groupHereStringPattern.FindString(raw)
	if tail == "" {
		return "", "", false
	}
	return tail, raw[len(tail):], true
}

// splitGroupHereStringClosers separates a here-string word from unquoted,
// unescaped group-closing syntax that follows it in the same shell word, as in
// the outer ) of ((cat <<<'x')). The returned content is the here-string word;
// groupClosing is the preserved closing syntax and rest is anything after it,
// which the caller redacts separately instead of appending it unredacted.
func splitGroupHereStringClosers(raw string) (content, groupClosing, rest string) {
	var quote byte
	ansiC := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case ansiC:
			switch c {
			case '\\':
				i++
			case '\'':
				ansiC = false
			}
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case isSubstitutionStart(raw, i):
			i, _ = scanSubstitution(raw, i)
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case quote == 0 && c == '$' && i+1 < len(raw) && raw[i+1] == '\'':
			ansiC = true
			i++
		case c == '"' || c == '\'':
			quote = c
		case c == ')':
			content = raw[:i]
			suffix := raw[i:]
			groupClosing = groupHereStringClosingPattern.FindString(suffix)
			rest = suffix[len(groupClosing):]
			return content, groupClosing, rest
		}
	}
	return raw, "", ""
}

// splitHereStringRedirection separates a here-string word from an unquoted
// redirection that follows it in the same shell word, as in 'secret'>/dev/null.
func splitHereStringRedirection(word string) (content, syntax string) {
	var quote byte
	ansiC := false
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case ansiC:
			if c == '\\' && i+1 < len(word) {
				i++
			} else if c == '\'' {
				ansiC = false
			}
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			if c == '\\' && i+1 < len(word) {
				i++
			} else if isSubstitutionStart(word, i) {
				i, _ = scanSubstitution(word, i)
			} else if c == '"' {
				quote = 0
			}
		case c == '\\' && i+1 < len(word):
			i++
		case isProcessSubstitutionStart(word, i):
			i = scanCommandSubstitution(word, i)
		case isSubstitutionStart(word, i):
			i, _ = scanSubstitution(word, i)
		case c == '$' && i+1 < len(word) && word[i+1] == '\'':
			ansiC = true
			i++
		case c == '"' || c == '\'':
			quote = c
		case c == '<' || c == '>':
			return word[:i], word[i:]
		}
	}
	return word, ""
}

// redactHereStringAt masks secrets in the value of a here-string. The shell
// passes a quoted here-string word as one literal string, so decoding quoted
// fragments first lets the scanner see space-separated flags and their values
// as separate words without treating literal separators as shell syntax.
func redactHereStringAt(word string, depth int) string {
	if !redactionWithinLimits(word, depth) {
		return redactedValue
	}
	var b strings.Builder
	for word != "" {
		content, syntax := splitHereStringRedirection(word)
		if content != "" {
			b.WriteString(redactHereStringWord(content, depth))
		}
		// Another here-string can follow, as in x<<<y and x>log<<<y.
		word = ""
		if at := strings.Index(syntax, hereStringOperator); at >= 0 && !strings.ContainsAny(syntax[:at], "\\\"'`$(") {
			at += len(hereStringOperator)
			syntax, word = syntax[:at], syntax[at:]
		}
		b.WriteString(redactSubstitutionsAt(syntax, depth))
	}
	return b.String()
}

func redactHereStringWord(word string, depth int) string {
	parsed, ok := parseQuotedShellWord(word)
	if !ok {
		if strings.ContainsAny(word, " \t\n\r") {
			return redactedValue
		}
		return redactShellAt(word, depth)
	}
	edits := redactQuotedHereStringTokens(parsed.decoded, depth+1)
	if len(edits) == 0 {
		return word
	}
	if parsed.wrapped {
		return applyHereStringEdits(word, parsed, edits, parsed.firstQuote)
	}
	if result, ok := applyHereStringRawEdits(word, parsed, edits); ok {
		return result
	}
	if result, ok := applyHereStringMixedRawEdits(word, parsed, edits); ok {
		return result
	}
	var b strings.Builder
	last := 0
	for _, edit := range edits {
		b.WriteString(parsed.decoded[last:edit.start])
		b.WriteString(edit.replacement)
		last = edit.end
	}
	b.WriteString(parsed.decoded[last:])
	redacted := b.String()
	if parsed.firstQuote == '\'' {
		return "'" + quoteSingleQuotedContent(redacted) + "'"
	}
	return quoteDoubleQuoted(redacted)
}

type quotedShellWord struct {
	decoded    string
	rawStart   []int
	rawEnd     []int
	contexts   []byte
	segments   int
	firstQuote byte
	ansiC      bool
	outside    bool
	wrapped    bool
}

// parseQuotedShellWord decodes a shell word, keeping the raw byte span and
// quoting context of each decoded byte. Escapes change the decoded text but
// remain mapped to their raw bytes, so unchanged text keeps its escapes.
func parseQuotedShellWord(word string) (quotedShellWord, bool) {
	var parsed quotedShellWord
	var b strings.Builder
	var quote byte
	ansiC := false
	appendBytes := func(s string, start, end int, context byte) {
		b.WriteString(s)
		for i := 0; i < len(s); i++ {
			parsed.rawStart = append(parsed.rawStart, start)
			parsed.rawEnd = append(parsed.rawEnd, end)
			parsed.contexts = append(parsed.contexts, context)
		}
	}
	for i := 0; i < len(word); {
		c := word[i]
		switch {
		case ansiC:
			if c == '\\' && i+1 < len(word) {
				if value, next, ok := decodeANSICByte(word[i:]); ok {
					for k := 0; k < len(value); k++ {
						appendBytes(value[k:k+1], i, i+next, 'a')
					}
					i += next
					continue
				}
			}
			if c == '\'' {
				ansiC = false
				i++
				continue
			}
			appendBytes(word[i:i+1], i, i+1, 'a')
			i++
		case quote == '\'':
			if c == '\'' {
				quote = 0
				i++
				continue
			}
			appendBytes(word[i:i+1], i, i+1, quote)
			i++
		case isShellContinuation(word, i):
			i += 2
		case c == '\\' && i+1 < len(word):
			if quote == 0 {
				parsed.outside = true
			}
			appendBytes(word[i+1:i+2], i, i+2, quote)
			i += 2
		case isSubstitutionStart(word, i):
			end, _ := scanSubstitution(word, i)
			if end < len(word) {
				end++
			} else {
				end = len(word)
			}
			if quote == 0 {
				parsed.outside = true
			}
			appendBytes(word[i:end], i, end, quote)
			i = end
		case quote == 0 && c == '$' && i+1 < len(word) && word[i+1] == '\'':
			ansiC = true
			parsed.ansiC = true
			parsed.segments++
			if parsed.segments == 1 {
				parsed.firstQuote = '\''
			}
			i += 2
		case c == '"' || c == '\'':
			if quote == c {
				quote = 0
				i++
				continue
			}
			if quote == 0 {
				quote = c
				parsed.segments++
				if parsed.segments == 1 {
					parsed.firstQuote = c
				}
				i++
				continue
			}
			appendBytes(word[i:i+1], i, i+1, quote)
			i++
		default:
			if quote == 0 {
				parsed.outside = true
			}
			appendBytes(word[i:i+1], i, i+1, quote)
			i++
		}
	}
	if quote != 0 || ansiC || parsed.segments == 0 && !parsed.outside {
		return quotedShellWord{}, false
	}
	parsed.decoded = b.String()
	parsed.wrapped = parsed.segments == 1 && !parsed.outside && !parsed.ansiC && parsed.firstQuote != 0
	return parsed, true
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func decodeANSICByte(s string) (string, int, bool) {
	if len(s) < 2 || s[0] != '\\' {
		return "", 0, false
	}
	if value, ok := map[byte]byte{
		'a': '\a', 'b': '\b', 'e': 0x1b, 'E': 0x1b, 'f': '\f',
		'n': '\n', 'r': '\r', 't': '\t', 'v': '\v', '\\': '\\', '\'': '\'', '"': '"', '?': '?',
	}[s[1]]; ok {
		return string([]byte{value}), 2, true
	}
	hexDigits := func(max int) (uint32, int) {
		var value uint32
		n := 0
		for n < max && 2+n < len(s) {
			digit, ok := hexDigit(s[2+n])
			if !ok {
				break
			}
			value = value<<4 | uint32(digit)
			n++
		}
		return value, n
	}
	switch s[1] {
	case 'x':
		var value byte
		n := 0
		for n < 2 && 2+n < len(s) {
			digit, ok := hexDigit(s[2+n])
			if !ok {
				break
			}
			value = value<<4 | digit
			n++
		}
		if n == 0 {
			return "", 0, false
		}
		return string([]byte{value}), 2 + n, true
	case 'u', 'U':
		max := 4
		if s[1] == 'U' {
			max = 8
		}
		value, n := hexDigits(max)
		if n == 0 || value > 0x10ffff || value >= 0xd800 && value <= 0xdfff {
			return "", 0, false
		}
		return string(rune(value)), 2 + n, true
	case 'c':
		if len(s) < 3 {
			return "", 0, false
		}
		return string([]byte{s[2] & 0x1f}), 3, true
	default:
		if s[1] < '0' || s[1] > '7' {
			return "", 0, false
		}
		var value byte
		n := 0
		for n < 3 && 1+n < len(s) && s[1+n] >= '0' && s[1+n] <= '7' {
			value = value*8 + s[1+n] - '0'
			n++
		}
		return string([]byte{value}), 1 + n, true
	}
}

type hereStringTokenEdit struct {
	start, end  int
	replacement string
}

// hereStringWordTokens splits decoded here-string text on unquoted whitespace
// only. Quotes, escapes and substitutions group words, and literal ;, & and |
// characters belong to the value rather than to shell separators.
func hereStringWordTokens(s string) [][2]int {
	var spans [][2]int
	start := -1
	var quote byte
	ansiC := false
	addStart := func(i int) {
		if start < 0 {
			start = i
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case ansiC:
			addStart(i)
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '\'' {
				ansiC = false
			}
		case quote == '\'':
			addStart(i)
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			addStart(i)
			if c == '\\' && i+1 < len(s) {
				i++
			} else if isSubstitutionStart(s, i) {
				i, _ = scanSubstitution(s, i)
			} else if c == '"' {
				quote = 0
			}
		default:
			switch {
			case c == ' ' || c == '\t' || c == '\n' || c == '\r':
				if start >= 0 {
					spans = append(spans, [2]int{start, i})
					start = -1
				}
			case c == '\\' && i+1 < len(s):
				addStart(i)
				i++
			case isProcessSubstitutionStart(s, i):
				addStart(i)
				i = scanCommandSubstitution(s, i)
			case isSubstitutionStart(s, i):
				addStart(i)
				i, _ = scanSubstitution(s, i)
			case c == '$' && i+1 < len(s) && s[i+1] == '\'':
				addStart(i)
				ansiC = true
				i++
			case c == '"' || c == '\'':
				addStart(i)
				quote = c
			default:
				addStart(i)
			}
		}
	}
	if start >= 0 {
		spans = append(spans, [2]int{start, len(s)})
	}
	return spans
}

// hereStringCommandSegments returns the nonempty command segments of a decoded
// here-string token and whether it contains an unquoted ;, & or | separator.
// Quotes and escapes keep separators inside literal values.
func hereStringCommandSegments(s string) ([][2]int, bool) {
	var segments [][2]int
	separator := false
	start := -1
	var quote byte
	ansiC := false
	flush := func(end int) {
		if start >= 0 && end > start {
			segments = append(segments, [2]int{start, end})
		}
		start = -1
	}
	addStart := func(i int) {
		if start < 0 {
			start = i
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case ansiC:
			addStart(i)
			if c == '\\' && i+1 < len(s) {
				i++
			} else if c == '\'' {
				ansiC = false
			}
		case quote == '\'':
			addStart(i)
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			addStart(i)
			if c == '\\' && i+1 < len(s) {
				i++
			} else if isSubstitutionStart(s, i) {
				i, _ = scanSubstitution(s, i)
			} else if c == '"' {
				quote = 0
			}
		default:
			switch {
			case c == ';' || c == '&' || c == '|':
				separator = true
				flush(i)
			case c == '\\' && i+1 < len(s):
				addStart(i)
				i++
			case isProcessSubstitutionStart(s, i):
				addStart(i)
				i = scanCommandSubstitution(s, i)
			case isSubstitutionStart(s, i):
				addStart(i)
				i, _ = scanSubstitution(s, i)
			case c == '$' && i+1 < len(s) && s[i+1] == '\'':
				addStart(i)
				ansiC = true
				i++
			case c == '"' || c == '\'':
				addStart(i)
				quote = c
			default:
				addStart(i)
			}
		}
	}
	flush(len(s))
	return segments, separator
}

func leadingGroupOpeners(word string) int {
	opens := 0
	for i := 0; i < len(word); {
		if isShellContinuation(word, i) {
			i += 2
			continue
		}
		if word[i] == '(' {
			opens++
			i++
			continue
		}
		break
	}
	return opens
}

// redactQuotedHereStringTokens scans the decoded words of a quoted here-string
// with the same client and flag tracking as a normal shell command line, but
// without interpreting separators inside the quoted value as shell syntax.
func redactQuotedHereStringTokens(decoded string, depth int) []hereStringTokenEdit {
	trimmed := strings.TrimLeft(decoded, " \t\r\n")
	offset := len(decoded) - len(trimmed)
	if m := headerPattern.FindStringSubmatch(trimmed); m != nil && isSecretHeader(m[1]) {
		redacted := redactWordAt(trimmed, depth)
		if redacted != trimmed {
			return []hereStringTokenEdit{{start: offset, end: len(decoded), replacement: redacted}}
		}
		return nil
	}
	spans := hereStringWordTokens(decoded)
	if len(spans) == 0 {
		return nil
	}
	state := argState{declared: depth > 0, depth: depth}
	jsonKey := 0
	var edits []hereStringTokenEdit
	for _, span := range spans {
		token := decoded[span[0]:span[1]]
		opens, end := groupParens(token)
		closing := ""
		source := token
		if state.groupDepth > 0 && end < len(token) && token[end] == ')' {
			source, closing = token[:end], token[end:]
		}
		state.groupDepth += opens
		if source == "" {
			state.groupDepth -= min(strings.Count(closing, ")"), state.groupDepth)
			if closing != "" {
				state.newCommand()
			}
			jsonKey = jsonKeyState(token, jsonKey)
			continue
		}
		var redacted string
		segments, hasSeparator := hereStringCommandSegments(source)
		if hasSeparator && len(segments) > 0 {
			wholeRedacted, _, _, _ := redactHereStringValue(source, state, jsonKey, depth, closing)
			var joined strings.Builder
			last := 0
			segmentJSON := jsonKey
			for i, segmentSpan := range segments {
				joined.WriteString(source[last:segmentSpan[0]])
				segment := source[segmentSpan[0]:segmentSpan[1]]
				segmentRedacted, segmentOriginal, _, maskedSegment := redactHereStringValue(segment, state, segmentJSON, depth, "")
				joined.WriteString(segmentRedacted)
				state.groupOpeners = leadingGroupOpeners(segment)
				state.next(segmentOriginal)
				if maskedSegment {
					state.pendingRef = ""
				}
				segmentJSON = jsonKeyState(segment, segmentJSON)
				if i < len(segments)-1 {
					state.newCommand()
				}
				last = segmentSpan[1]
			}
			joined.WriteString(source[last:])
			if wholeRedacted != source {
				redacted = wholeRedacted
			} else {
				redacted = joined.String()
			}
			jsonKey = segmentJSON
		} else {
			original := ""
			var masked bool
			redacted, original, _, masked = redactHereStringValue(source, state, jsonKey, depth, closing)
			state.groupOpeners = opens
			state.next(original)
			if masked {
				state.pendingRef = ""
			}
			jsonKey = jsonKeyState(source, jsonKey)
		}
		redacted += closing
		if closing != "" {
			state.groupDepth -= min(strings.Count(closing, ")"), state.groupDepth)
			state.newCommand()
		}
		if redacted != token {
			edits = append(edits, hereStringTokenEdit{start: span[0], end: span[1], replacement: redacted})
		}
	}
	return edits
}

func redactHereStringValue(token string, state argState, jsonKey, depth int, closing string) (redacted, original, word string, masked bool) {
	original = shellUnquote(token)
	raw := redactJSONSecrets(token)
	word = shellUnquote(raw)
	redacted = raw
	var maskedWord string
	switch {
	case isReferenceValue(state.pendingRef, word):
		maskedWord = redactURLPasswords(word)
	case state.isConfigureSetValue(word+closing, isQuoted(raw)):
		maskedWord = redactedValue
	case state.pendingSecret && !state.pendingConfigureSet && (state.pendingClientValue || isFlagValue(word+closing) || state.pendingPassword && isBool(word) || isQuoted(raw) && !isBool(word)):
		maskedWord = redactedValue
	case state.pendingFile:
		maskedWord = redactArgAt(word, state.depth)
	case state.pendingScript:
		maskedWord = state.redactScriptArg(word)
	case state.pendingUser != "":
		maskedWord = state.redactUserValue(word)
	case state.pendingCookie:
		maskedWord = state.redactCookie(word)
	case state.pendingProxy:
		maskedWord = redactProxy(state.redactToolArg(word))
	default:
		if split, ok := state.redactEnvSplitArg(word); ok {
			maskedWord = split
		} else {
			maskedWord = state.redactToolArg(word)
		}
	}
	masked = maskedWord != word
	if masked {
		redacted = maskedWord
		if maskedWord != redactedValue && isQuoted(raw) {
			redacted = raw[:1] + maskedWord + raw[:1]
		}
	}
	value := -1
	switch {
	case jsonKey == 2:
		value = 0
	case jsonKey == 1 && strings.HasPrefix(token, ":"):
		value = 1
	}
	if value >= 0 && len(redacted) > value && strings.HasPrefix(redacted[value:], `"`) {
		if end := jsonStringEnd(redacted, value); end > value+1 {
			redacted = redacted[:value+1] + redactedValue + redacted[end:]
		}
	}
	return redacted, original, word, masked
}

func applyHereStringRawEdits(word string, parsed quotedShellWord, edits []hereStringTokenEdit) (string, bool) {
	var b strings.Builder
	cursor := 0
	for _, edit := range edits {
		if edit.start < 0 || edit.end > len(parsed.decoded) || edit.start >= edit.end {
			return "", false
		}
		context := parsed.contexts[edit.start]
		for i := edit.start; i < edit.end; i++ {
			if parsed.contexts[i] != context {
				return "", false
			}
		}
		rawStart := parsed.rawStart[edit.start]
		rawEnd := parsed.rawEnd[edit.end-1]
		if rawStart < cursor || rawEnd > len(word) || rawStart >= rawEnd {
			return "", false
		}
		replacement, ok := encodeHereStringRawReplacement(context, edit.replacement)
		if !ok {
			return "", false
		}
		b.WriteString(word[cursor:rawStart])
		b.WriteString(replacement)
		cursor = rawEnd
	}
	b.WriteString(word[cursor:])
	return b.String(), true
}

// applyHereStringMixedRawEdits preserves raw unedited spans when an edit
// crosses quote contexts, so escapes and expansion context remain unchanged.
func applyHereStringMixedRawEdits(word string, parsed quotedShellWord, edits []hereStringTokenEdit) (string, bool) {
	if len(parsed.contexts) != len(parsed.decoded) || len(parsed.rawStart) != len(parsed.decoded) || len(parsed.rawEnd) != len(parsed.decoded) {
		return "", false
	}
	type rawPiece struct {
		context byte
		content string
	}
	var pieces []rawPiece
	addPiece := func(context byte, content string) {
		if content == "" {
			return
		}
		if n := len(pieces); n > 0 && pieces[n-1].context == context {
			pieces[n-1].content += content
			return
		}
		pieces = append(pieces, rawPiece{context: context, content: content})
	}
	for _, edit := range edits {
		if edit.start < 0 || edit.end > len(parsed.decoded) || edit.start >= edit.end {
			return "", false
		}
	}
	editIdx := 0
	rawCursor := 0
	addRawRange := func(context byte, start, end int) bool {
		rawStart := parsed.rawStart[start]
		rawEnd := parsed.rawEnd[end-1]
		if rawStart < rawCursor || rawEnd > len(word) || rawStart >= rawEnd {
			return false
		}
		rawCursor = rawEnd
		addPiece(context, word[rawStart:rawEnd])
		return true
	}
	for start := 0; start < len(parsed.decoded); {
		context := parsed.contexts[start]
		end := start + 1
		for end < len(parsed.decoded) && parsed.contexts[end] == context {
			end++
		}
		for pos := start; pos < end; {
			for editIdx < len(edits) && edits[editIdx].end <= pos {
				editIdx++
			}
			if editIdx < len(edits) && edits[editIdx].start < end && edits[editIdx].end > pos {
				edit := edits[editIdx]
				if edit.start > pos {
					if !addRawRange(context, pos, edit.start) {
						return "", false
					}
					pos = edit.start
					continue
				}
				if edit.start >= start && edit.start < end {
					replacement, ok := encodeHereStringRawReplacement(context, edit.replacement)
					if !ok {
						return "", false
					}
					addPiece(context, replacement)
				}
				if edit.end < end {
					pos = edit.end
				} else {
					pos = end
				}
				continue
			}
			if !addRawRange(context, pos, end) {
				return "", false
			}
			pos = end
		}
		start = end
	}
	var b strings.Builder
	for _, piece := range pieces {
		switch piece.context {
		case 0:
			b.WriteString(piece.content)
		case '\'':
			b.WriteByte('\'')
			b.WriteString(piece.content)
			b.WriteByte('\'')
		case '"':
			b.WriteByte('"')
			b.WriteString(piece.content)
			b.WriteByte('"')
		case 'a':
			b.WriteString("$'")
			b.WriteString(piece.content)
			b.WriteByte('\'')
		default:
			return "", false
		}
	}
	return b.String(), true
}

func encodeHereStringRawReplacement(context byte, replacement string) (string, bool) {
	switch context {
	case 'a':
		return escapeANSICContent(replacement), true
	case 0:
		return escapeUnquotedShellContent(replacement)
	case '"':
		return quoteDoubleQuotedContent(replacement), true
	case '\'':
		return quoteSingleQuotedContent(replacement), true
	default:
		return "", false
	}
}

func escapeUnquotedShellContent(content string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(content); i++ {
		c := content[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_@%+=:,./-", c) >= 0:
			b.WriteByte(c)
		case c < 0x20 || c == 0x7f:
			return "", false
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

func escapeANSICContent(content string) string {
	var b strings.Builder
	for i := 0; i < len(content); i++ {
		c := content[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if c < 0x20 || c == 0x7f {
				b.WriteByte('\\')
				b.WriteByte('0' + (c>>6)&7)
				b.WriteByte('0' + (c>>3)&7)
				b.WriteByte('0' + c&7)
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

func applyHereStringEdits(word string, parsed quotedShellWord, edits []hereStringTokenEdit, quote byte) string {
	var b strings.Builder
	b.WriteByte(quote)
	cursor := 1
	for _, edit := range edits {
		rawStart := parsed.rawStart[edit.start]
		rawEnd := parsed.rawEnd[edit.end-1]
		b.WriteString(word[cursor:rawStart])
		if quote == '\'' {
			b.WriteString(quoteSingleQuotedContent(edit.replacement))
		} else {
			b.WriteString(quoteDoubleQuotedContent(edit.replacement))
		}
		cursor = rawEnd
	}
	b.WriteString(word[cursor : len(word)-1])
	b.WriteByte(quote)
	return b.String()
}

func quoteSingleQuotedContent(content string) string {
	return strings.ReplaceAll(content, "'", `'\''`)
}

// hereStringTailState keeps the command context needed by trailing lftp script
// arguments without carrying over a secret decision for the here-string word.
func hereStringTailState(state argState) argState {
	return argState{
		lftpScript:  state.lftpScript,
		lftp:        state.lftp,
		userSeps:    state.userSeps,
		pendingUser: state.pendingUser,
		declared:    state.declared,
		depth:       state.depth,
	}
}

// redactAfterGroupHereString redacts subsequent here-strings and redirections
// that follow a grouped here-string word. It returns the preserved syntax and
// redacted values together with how many unescaped group closers it consumed.
func redactAfterGroupHereString(rest string, state argState, depth int) (string, int) {
	var b strings.Builder
	closers := 0
	for rest != "" {
		if op := groupHereStringOperatorPattern.FindString(rest); op != "" {
			content, groupClosing, remainder := splitGroupHereStringClosers(rest[len(op):])
			b.WriteString(op)
			b.WriteString(redactHereStringAt(content, depth+1))
			b.WriteString(groupClosing)
			closers += strings.Count(groupClosing, ")")
			rest = remainder
			continue
		}
		if closing := groupHereStringClosingPattern.FindString(rest); closing != "" {
			b.WriteString(closing)
			closers += strings.Count(closing, ")")
			rest = rest[len(closing):]
			continue
		}
		b.WriteString(redactShellStateAt(rest, state, depth+1))
		break
	}
	return b.String(), closers
}

var groupHereStringOperatorPattern = regexp.MustCompile(`^[0-9]*<<<`)

// quoteDoubleQuoted wraps content in double quotes, escaping literal quotes and
// backslashes while leaving substitutions intact.
func quoteDoubleQuoted(content string) string {
	return `"` + quoteDoubleQuotedContent(content) + `"`
}

func quoteDoubleQuotedContent(content string) string {
	var b strings.Builder
	for i := 0; i < len(content); i++ {
		if isSubstitutionStart(content, i) {
			end, _ := scanSubstitution(content, i)
			if end < len(content) {
				b.WriteString(content[i : end+1])
				i = end
				continue
			}
		}
		c := content[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

// heredocBodies returns the byte span of each heredoc body in script. A <<
// that is quoted, escaped, commented out, in a substitution or in ((
// arithmetic )) starts none, and neither does the <<< of a here-string.
func heredocBodies(script string) [][2]int {
	var bodies [][2]int
	var pending []heredoc
	var quote byte
	wordStart := true
	for i := 0; i < len(script); i++ {
		c := script[i]
		atStart := wordStart
		wordStart = false
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case isShellContinuation(script, i):
			i++
			wordStart = atStart
		case c == '\\':
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			} else if end, ok := scanSubstitution(script, i); ok {
				i = end
			}
		case isProcessSubstitutionStart(script, i):
			i = scanCommandSubstitution(script, i)
		case isSubstitutionStart(script, i):
			i, _ = scanSubstitution(script, i)
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && atStart:
			for i+1 < len(script) && script[i+1] != '\n' {
				i++
			}
		case atStart && strings.HasPrefix(script[i:], "(("):
			if end, ok := arithmeticEnd(script, i); ok {
				i = end
			} else {
				wordStart = true
			}
		case strings.HasPrefix(script[i:], "<<<"):
			i += 2
			wordStart = true
		case c == '<':
			if doc, end, ok := heredocStart(script, i); ok {
				pending = append(pending, doc)
				i = end - 1
			} else {
				wordStart = true
			}
		case c == '\n':
			// The bodies follow the line, in the order they were opened.
			bodyStart := i + 1
			for _, doc := range pending {
				end := doc.bodyEnd(script, bodyStart)
				bodies = append(bodies, [2]int{bodyStart, end})
				if end >= len(script) {
					i = len(script) - 1
					break
				}
				next := strings.IndexByte(script[end:], '\n')
				if next < 0 {
					i = len(script) - 1
					break
				}
				i = end + next
				bodyStart = i + 1
			}
			pending = nil
			wordStart = true
		default:
			wordStart = strings.IndexByte(" \t;&|()>", c) >= 0
		}
	}
	return bodies
}

type heredoc struct {
	delimiter string
	// stripTabs is set by <<-, which allows tabs before the delimiter line.
	stripTabs bool
}

// heredocStart reads a << and its delimiter at i, and returns the index after
// the delimiter.
func heredocStart(s string, i int) (heredoc, int, bool) {
	var doc heredoc
	i++
	for i < len(s) && isShellContinuation(s, i) {
		i += 2
	}
	if i >= len(s) || s[i] != '<' {
		return doc, 0, false
	}
	i++
	if i < len(s) && s[i] == '-' {
		doc.stripTabs = true
		i++
	}
	for i < len(s) {
		if isShellContinuation(s, i) {
			i += 2
		} else if s[i] == ' ' || s[i] == '\t' {
			i++
		} else {
			break
		}
	}
	start := i
	var quote byte
	for ; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
		} else if c == '"' || c == '\'' {
			quote = c
		} else if c == '\\' {
			i++
		} else if strings.IndexByte(shellSeparators+"()<>", c) >= 0 {
			break
		}
	}
	i = min(i, len(s))
	doc.delimiter = shellUnquote(s[start:i])
	return doc, i, i > start
}

// bodyEnd returns where the body starting at i ends: the start of the
// delimiter line, or the end of s.
func (h heredoc) bodyEnd(s string, i int) int {
	for i < len(s) {
		line, _, _ := strings.Cut(s[i:], "\n")
		if h.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == h.delimiter {
			return i
		}
		next := strings.IndexByte(s[i:], '\n')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return len(s)
}

// arithmeticEnd returns the index of the last ) of the (( )) starting at i. It
// reports false for two groups, as in ((a) ).
func arithmeticEnd(s string, i int) (int, bool) {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 1 {
				if j+1 < len(s) && s[j+1] == ')' {
					return j + 1, true
				}
				return 0, false
			}
		case '\n', '"', '\'':
			return 0, false
		}
	}
	return 0, false
}

// startsShellComment reports whether s[i] starts a shell comment, given
// whether the scanner is at the start of an unquoted shell word.
func startsShellComment(s string, i int, wordStart bool) bool {
	return s[i] == '#' && wordStart
}

// arithmeticEnds is arithmeticEnd for every (( in s, in one pass. It maps the
// index of the (( to the index of its last ). A (( with a backslash or a
// backtick in it is left out, since counting its parentheses could then take
// commands after it for arithmetic. A ${ } with a quote, a backtick or a
// parenthesis in it can hold a } that does not end it, so no (( is read from
// there on. The same goes for =~ and for a pattern such as @( that is not in
// arithmetic, where (( groups a regex or a pattern and <( in it still runs.
func arithmeticEnds(s string) map[int]int {
	if !strings.Contains(s, "((") || !strings.Contains(s, "<(") && !strings.Contains(s, ">(") {
		return nil
	}
	ends := map[int]int{}
	var open []int
	// The last ( that was closed, and where.
	lastOpen, lastClose := -1, -1
	// The number of ${ being read, and of $( in open.
	braces, commands := 0, 0
	// The end of the arithmetic last found around a *( or the like.
	arithmeticTo := -1
	doubleQuoted := false
	wordStart := true
	// Quote state and plain parentheses are local to each command substitution.
	type quoteScope struct {
		outerDouble bool
		parens      int
		backtick    bool
	}
	var scopes []quoteScope
	for i := 0; i < len(s); i++ {
		if braces > 0 && strings.IndexByte("()\"'`", s[i]) >= 0 {
			return ends
		}
		if !doubleQuoted && braces == 0 && startsShellComment(s, i, wordStart) {
			open, commands = open[:0], 0
			inBacktick := len(scopes) > 0 && scopes[len(scopes)-1].backtick
			for i < len(s) && s[i] != '\n' && (!inBacktick || s[i] != '`' || escapedAt(s, i)) {
				i++
			}
			if i < len(s) && s[i] == '`' {
				// Process the closing backtick that ends the substitution.
				i--
			} else {
				wordStart = true
			}
			continue
		}
		if s[i] == '\'' && !doubleQuoted {
			open, commands = open[:0], 0
			next := strings.IndexByte(s[i+1:], '\'')
			if next < 0 {
				break
			}
			i += next + 1
			wordStart = false
			continue
		}
		if strings.HasPrefix(s[i:], "=~") {
			return ends
		}
		// The parentheses up to arithmeticTo were counted without regard to a
		// backslash or a backtick, so the arithmetic may end before it.
		if i < arithmeticTo && (s[i] == '\\' || s[i] == '`') {
			return ends
		}
		// In arithmetic *( multiplies a group. Anywhere else it starts a pattern.
		if strings.IndexByte("@?*+!", s[i]) >= 0 && strings.HasPrefix(s[i+1:], "(") {
			if commands > 0 {
				return ends
			}
			if i > arithmeticTo {
				end, ok := outerArithmeticEnd(s, open)
				if !ok {
					return ends
				}
				arithmeticTo = end
			}
		}
		switch s[i] {
		case '{':
			if i > 0 && s[i-1] == '$' {
				braces++
			}
			wordStart = false
		case '}':
			braces = max(braces-1, 0)
			wordStart = false
		case '\\':
			open, commands = open[:0], 0
			if len(scopes) > 0 && scopes[len(scopes)-1].backtick && scopes[len(scopes)-1].outerDouble &&
				i+1 < len(s) && s[i+1] == '"' {
				doubleQuoted = !doubleQuoted
				wordStart = false
			} else if i+1 >= len(s) || s[i+1] != '\n' {
				wordStart = false
			}
			i++
		case '(':
			command := startsCommand(s, i)
			if command {
				scopes = append(scopes, quoteScope{outerDouble: doubleQuoted})
				doubleQuoted = false
			} else if !doubleQuoted && len(scopes) > 0 && !scopes[len(scopes)-1].backtick {
				scopes[len(scopes)-1].parens++
			}
			open = append(open, i)
			if command {
				commands++
			}
			wordStart = true
		case ')':
			closedCommand := false
			if len(scopes) > 0 && !doubleQuoted && !scopes[len(scopes)-1].backtick {
				if scopes[len(scopes)-1].parens == 0 {
					doubleQuoted = scopes[len(scopes)-1].outerDouble
					scopes = scopes[:len(scopes)-1]
					closedCommand = true
				} else {
					scopes[len(scopes)-1].parens--
				}
			}
			wordStart = !closedCommand
			if len(open) == 0 {
				continue
			}
			start := open[len(open)-1]
			open = open[:len(open)-1]
			if startsCommand(s, start) {
				commands--
			}
			if lastOpen == start+1 && lastClose == i-1 {
				ends[start] = i
			}
			lastOpen, lastClose = start, i
		case '\n':
			open, commands = open[:0], 0
			wordStart = true
		case '`':
			open, commands = open[:0], 0
			if len(scopes) > 0 && scopes[len(scopes)-1].backtick {
				doubleQuoted = scopes[len(scopes)-1].outerDouble
				scopes = scopes[:len(scopes)-1]
				wordStart = false
			} else {
				scopes = append(scopes, quoteScope{outerDouble: doubleQuoted, backtick: true})
				doubleQuoted = false
				wordStart = true
			}
		case '"':
			doubleQuoted = !doubleQuoted
			open, commands = open[:0], 0
			wordStart = false
		case ' ', '\t', ';', '&', '|', '<', '>':
			wordStart = true
		default:
			wordStart = false
		}
	}
	return ends
}

// startsConditional reports whether the [ at i starts a [[ command, unlike the
// one of [[:alpha:]].
func startsConditional(s string, i int) bool {
	if s[i] != '[' {
		return false
	}
	i++
	for i < len(s) && isShellContinuation(s, i) {
		i += 2
	}
	return i < len(s) && s[i] == '[' && (i+1 == len(s) || strings.IndexByte(" \t\n(\\", s[i+1]) >= 0)
}

// endsConditional reports whether the ] at i starts the ]] of a [[ ]].
func endsConditional(s string, i int) bool {
	return strings.HasPrefix(s[i:], "]]") && strings.IndexByte(" \t\n", s[i-1]) >= 0 && !escapedAt(s, i-1) &&
		(i+2 == len(s) || strings.IndexByte(" \t\n;&|)`", s[i+2]) >= 0)
}

// hidesConditionalEnd reports whether a comment, a $[ ] or a ${ } starts at i
// that can hold a ]] which doesn't end the [[ ]] around it.
func hidesConditionalEnd(s string, i int) bool {
	switch {
	case s[i] == '#':
		return strings.IndexByte(" \t\n", s[i-1]) >= 0
	case strings.HasPrefix(s[i:], "$["):
		return true
	case strings.HasPrefix(s[i:], "${"):
		end := strings.IndexAny(s[i+2:], "} \t\n\\\"'`$")
		return end < 0 || s[i+2+end] != '}'
	}
	return false
}

// startsCommand reports whether the ( at i is that of a $( ) command.
func startsCommand(s string, i int) bool {
	return i > 0 && s[i-1] == '$' && !strings.HasPrefix(s[i+1:], "(") && !escapedAt(s, i-1)
}

// outerArithmeticEnd is arithmeticEnd for the outermost (( among the ( in open.
// A single ( around it, as of a subshell, is not arithmetic.
func outerArithmeticEnd(s string, open []int) (int, bool) {
	for k := 1; k < len(open); k++ {
		if open[k] == open[k-1]+1 {
			return arithmeticEnd(s, open[k-1])
		}
	}
	return 0, false
}

func inSpans(spans [][2]int, i int) bool {
	for _, span := range spans {
		if i >= span[0] && i < span[1] {
			return true
		}
	}
	return false
}

func hasClosedGroupHereString(raw string) bool {
	close, ok := leadingGroupClose(raw)
	if !ok {
		return false
	}
	_, _, ok = splitGroupHereString(raw[close:])
	return ok
}

// leadingGroupClose returns the index of the ) closing a shell group opened at
// the start of raw, if the group both opens and closes within raw.
func leadingGroupClose(raw string) (int, bool) {
	i := 0
	for i < len(raw) && isShellContinuation(raw, i) {
		i += 2
	}
	if i >= len(raw) || raw[i] != '(' {
		return 0, false
	}
	var quote byte
	depth := 0
	for ; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case quote == 0 && isProcessSubstitutionStart(raw, i):
			i = scanCommandSubstitution(raw, i)
		case isSubstitutionStart(raw, i):
			i, _ = scanSubstitution(raw, i)
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i, true
			}
			if depth < 0 {
				return 0, false
			}
		}
	}
	return 0, false
}

// groupParens reads a raw shell word for the parentheses of groups. opens
// counts the ( opening a group at its start, and end is the index of the
// first ) that closes a group opened before it, or len(raw). A quoted or
// escaped one is text, and so is one in a substitution, as in $(date).
func groupParens(raw string) (opens, end int) {
	leading := 0
	for leading < len(raw) {
		if isShellContinuation(raw, leading) {
			leading += 2
		} else if raw[leading] == '(' {
			leading++
		} else {
			break
		}
	}
	var open []int
	var quote byte
	end = len(raw)
scan:
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case quote == 0 && isProcessSubstitutionStart(raw, i):
			i = scanCommandSubstitution(raw, i)
		case isSubstitutionStart(raw, i):
			i, _ = scanSubstitution(raw, i)
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			open = append(open, i)
		case c == ')':
			if len(open) == 0 {
				end = i
				break scan
			}
			open = open[:len(open)-1]
		}
	}
	for _, i := range open {
		if i < leading {
			opens++
		}
	}
	return opens, end
}

// trimOpeners drops at most n group openers from the start of a word, so a
// quoted ( after them stays part of the name.
func trimOpeners(name string, n int) string {
	for ; n > 0 && strings.HasPrefix(name, "("); n-- {
		name = name[1:]
	}
	return name
}

// shellSeparators end an unquoted shell word: whitespace and the ;, & and |
// of command lists and pipelines.
const shellSeparators = " \t\n;&|"

func isShellContinuation(s string, i int) bool {
	return s[i] == '\\' && i+1 < len(s) && s[i+1] == '\n'
}

// shellCommandBoundary checks the gap between words for a real separator.
func shellCommandBoundary(gap string) bool {
	for i := 0; i < len(gap); i++ {
		if isShellContinuation(gap, i) {
			i++
			continue
		}
		switch gap[i] {
		case ';', '&', '|', '\n':
			return true
		}
	}
	return false
}

// shellWords splits script on unquoted separators and returns the byte span
// of each word. Quotes, backslash escapes, and command substitutions are kept
// inside the word, and so is the & or | of a redirection, as in 2>&1, &>log
// and >|log, which does not end the command.
func shellWords(script string) [][2]int {
	return shellWordsIn(script, false)
}

// shellWordsIn is shellWords for a shell script or, with lftp set, for lftp
// commands, which have no process substitutions and where an & or | always
// ends the command.
func shellWordsIn(script string, lftp bool) [][2]int {
	var spans [][2]int
	start := -1
	var quote byte
	// redirect is the unquoted < or > just before i, or 0.
	var redirect byte
	ansiC := false
	for i := 0; i < len(script); i++ {
		c := script[i]
		prev := redirect
		redirect = 0
		switch {
		case ansiC:
			if c == '\\' && i+1 < len(script) {
				i++
			} else if c == '\'' {
				ansiC = false
			}
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case isShellContinuation(script, i):
			// A continuation alone does not start a shell word.
			i++
			redirect = prev
		case c == '\\':
			if start < 0 {
				start = i
			}
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			} else if end, ok := scanSubstitution(script, i); ok {
				i = end
			}
		case !lftp && isProcessSubstitutionStart(script, i):
			// Kept inside the word like $(cmd).
			if start < 0 {
				start = i
			}
			i = scanCommandSubstitution(script, i)
		case isSubstitutionStart(script, i):
			if start < 0 {
				start = i
			}
			i, _ = scanSubstitution(script, i)
		case !lftp && (c == '&' && prev != 0 || c == '|' && prev == '>'):
			// The rest of >&, <& or >|, so the word goes on.
		case !lftp && c == '&' && strings.HasPrefix(script[skipContinuations(script, i+1):], ">"):
			// &> starts a redirection, also right after a word.
			if start >= 0 {
				spans = append(spans, [2]int{start, i})
			}
			start = i
		case quote == 0 && c == '$' && i+1 < len(script) && script[i+1] == '\'':
			if start < 0 {
				start = i
			}
			ansiC = true
			i++
		case strings.IndexByte(shellSeparators, c) >= 0:
			if start >= 0 {
				spans = append(spans, [2]int{start, i})
				start = -1
			}
		default:
			if start < 0 {
				start = i
			}
			switch c {
			case '"', '\'':
				quote = c
			case '<', '>':
				redirect = c
			}
		}
	}
	if start >= 0 {
		spans = append(spans, [2]int{start, len(script)})
	}
	return spans
}

func isSubstitutionStart(s string, i int) bool {
	return s[i] == '`' || (s[i] == '$' && i+1 < len(s) && s[i+1] == '(')
}

// isProcessSubstitutionStart reports whether s[i] starts a <( or >(. The shell
// reads neither in double quotes, so callers check that i is not quoted.
func isProcessSubstitutionStart(s string, i int) bool {
	return (s[i] == '<' || s[i] == '>') && i+1 < len(s) && s[i+1] == '('
}

func scanSubstitution(s string, i int) (int, bool) {
	if s[i] == '$' && i+1 < len(s) && s[i+1] == '(' {
		return scanCommandSubstitution(s, i), true
	}
	if s[i] == '`' {
		return scanBacktickSubstitution(s, i), true
	}
	return i, false
}

// scanCommandSubstitution starts at the first byte of "$(", "<(" or ">(" and
// returns the index of the matching ')' (or len(s) if unclosed). Quotes and
// nested substitutions inside it have their own quoting scope, matching POSIX
// sh rules.
func scanCommandSubstitution(s string, i int) int {
	depth := 1
	braces := 0
	var quote byte
	wordStart := true
	for i += 2; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if i+1 >= len(s) || s[i+1] != '\n' {
				wordStart = false
			}
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			} else if end, ok := scanSubstitution(s, i); ok {
				i = end
			}
		case braces == 0 && startsShellComment(s, i, wordStart):
			wordStart = true
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case c == '{' && i > 0 && s[i-1] == '$' && !escapedAt(s, i-1):
			braces++
			wordStart = false
		case c == '}' && braces > 0:
			braces--
			wordStart = false
		case c == '\'' || c == '"':
			quote = c
			wordStart = false
		case isProcessSubstitutionStart(s, i):
			i = scanCommandSubstitution(s, i)
			wordStart = false
		case isSubstitutionStart(s, i):
			i, _ = scanSubstitution(s, i)
			wordStart = false
		case c == '(':
			depth++
			wordStart = true
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
			wordStart = true
		case strings.IndexByte(" \t\n;&|<>", c) >= 0:
			wordStart = true
		default:
			wordStart = false
		}
	}
	return len(s)
}

// scanBacktickSubstitution starts at the opening '`' and returns the index of
// the matching unescaped '`' (or len(s) if unclosed).
func scanBacktickSubstitution(s string, i int) int {
	for i++; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '`' {
			return i
		}
	}
	return len(s)
}

// redactSubstitutions masks secrets inside any $(...), `...`, <(...) or >(...)
// substitutions embedded in a single word.
func redactSubstitutionsAt(word string, depth int) string {
	if !strings.Contains(word, "$(") && !strings.ContainsRune(word, '`') &&
		!strings.Contains(word, "<(") && !strings.Contains(word, ">(") {
		return word
	}
	if !redactionWithinLimits(word, depth) {
		return redactedValue
	}
	var b strings.Builder
	var quote byte
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
			b.WriteByte(c)
		case c == '\\' && i+1 < len(word):
			b.WriteString(word[i : i+2])
			i++
		case quote == 0 && isProcessSubstitutionStart(word, i):
			end := scanCommandSubstitution(word, i)
			b.WriteString(word[i : i+2])
			b.WriteString(redactShellAt(word[i+2:end], depth+1))
			if end < len(word) {
				b.WriteByte(')')
			}
			i = end
		case isSubstitutionStart(word, i):
			end, _ := scanSubstitution(word, i)
			if word[i] == '$' {
				b.WriteString("$(")
				b.WriteString(redactShellAt(word[i+2:end], depth+1))
				if end < len(word) {
					b.WriteByte(')')
				}
			} else {
				b.WriteByte('`')
				b.WriteString(redactShellAt(word[i+1:end], depth+1))
				if end < len(word) {
					b.WriteByte('`')
				}
			}
			i = end
		case c == '"' || c == '\'':
			switch quote {
			case c:
				quote = 0
			case 0:
				quote = c
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// shellUnquote removes the quoting from a shell word while keeping command
// substitutions intact so inner quotes remain part of the nested command.
func shellUnquote(word string) string {
	var b strings.Builder
	var quote byte
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
				continue
			}
		case isShellContinuation(word, i):
			i++
			continue
		case c == '\\' && i+1 < len(word):
			i++
			c = word[i]
		case isSubstitutionStart(word, i), quote == 0 && isProcessSubstitutionStart(word, i):
			var end int
			if word[i] == '`' {
				end = scanBacktickSubstitution(word, i)
			} else {
				end = scanCommandSubstitution(word, i)
			}
			if end < len(word) {
				b.WriteString(word[i : end+1])
			} else {
				b.WriteString(word[i:])
			}
			i = end
			continue
		case c == '"' || c == '\'':
			if quote == c {
				quote = 0
				continue
			}
			if quote == 0 {
				quote = c
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// redactCommandLine masks secrets across parts as one argv, so a flag at the
// end of command still applies to the value that starts args.
func redactCommandLine(parts ...[]string) {
	var state argState
	totalBytes := 0
	overBudget := false
	state.noCommand = len(parts) > 1 && len(parts[0]) == 0
	for _, argv := range parts {
		for i, arg := range argv {
			if overBudget || len(arg) > maxRedactionCommandBytes-totalBytes {
				overBudget = true
				argv[i] = redactedValue
				continue
			}
			totalBytes += len(arg)
			if !redactionWithinLimits(arg, state.depth) {
				argv[i] = redactedValue
				state.next(arg)
				continue
			}
			switch {
			case isReferenceValue(state.pendingRef, arg):
				argv[i] = redactURLPasswordsRaw(arg)
			case state.isConfigureSetValue(arg, false):
				argv[i] = redactedValue
			case state.pendingSecret && !state.pendingConfigureSet && (state.pendingClientValue || isFlagValue(arg) || state.pendingPassword && isBool(arg)):
				argv[i] = redactedValue
			case state.pendingFile:
				argv[i] = redactArgAtMode(arg, state.depth, true)
			case state.pendingScript:
				argv[i] = state.redactScriptArg(arg)
			case state.pendingUser != "":
				argv[i] = state.redactUserValue(arg)
			case state.pendingCookie:
				argv[i] = state.redactCookie(arg)
			case state.pendingProxy:
				argv[i] = redactProxy(state.redactToolArg(arg))
			default:
				if split, ok := state.redactEnvSplitArg(arg); ok {
					argv[i] = split
				} else {
					argv[i] = state.redactToolArg(arg)
				}
			}
			state.next(arg)
			// A masked word was a secret, not a keytool option.
			if argv[i] != arg {
				state.pendingRef = ""
			}
		}
	}
}

// isScriptFlag reports whether word is a short flag group ending in c, such
// as the -c, -ec or -lc that hand a script to sh, bash or su.
func isScriptFlag(word string) bool {
	if len(word) < 2 || word[0] != '-' || !strings.HasSuffix(word, "c") {
		return false
	}
	for _, c := range word[1:] {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

func redactHTTPHeaders(action *corev1.HTTPGetAction) {
	if action == nil {
		return
	}
	for i := range action.HTTPHeaders {
		if isSecretHeader(action.HTTPHeaders[i].Name) {
			action.HTTPHeaders[i].Value = redactedValue
		}
	}
}

func redactExec(action *corev1.ExecAction) {
	if action != nil {
		redactCommandLine(action.Command)
	}
}

func redactLifecycleHandler(handler *corev1.LifecycleHandler) {
	if handler != nil {
		redactExec(handler.Exec)
		redactHTTPHeaders(handler.HTTPGet)
	}
}

func redactContainerSecrets(command, args []string, lifecycle *corev1.Lifecycle, probes ...*corev1.Probe) {
	redactCommandLine(command, args)
	if lifecycle != nil {
		redactLifecycleHandler(lifecycle.PostStart)
		redactLifecycleHandler(lifecycle.PreStop)
	}
	for _, probe := range probes {
		if probe != nil {
			redactExec(probe.Exec)
			redactHTTPHeaders(probe.HTTPGet)
		}
	}
}

// redactAnnotations masks annotation values whose key looks like it names a
// secret, and the password of a URL in any other value, on the object itself
// and on its pod template.
func redactAnnotations(workload workloadinterface.IWorkload) {
	obj := workload.GetObject()
	paths := [][]string{{"metadata", "annotations"}}
	if podMetadata := podMetadataPath(workload.GetKind()); len(podMetadata) > 1 {
		paths = append(paths, append(podMetadata, "annotations"))
	}
	for _, path := range paths {
		raw, ok := workloadinterface.InspectMap(obj, path...)
		if !ok {
			continue
		}
		annotations, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for key, value := range annotations {
			name := key[strings.LastIndex(key, "/")+1:]
			if v, ok := value.(string); ok && !isBool(v) && isSecretName(name) {
				annotations[key] = redactedValue
			} else if ok {
				annotations[key] = redactURLPasswordsRaw(v)
			}
		}
	}
}

// RedactTerraformValues masks the fields of the scanned resources whose value
// comes from a Terraform variable declared sensitive = true, also in the copies
// that rules attach to a finding. It must run after everything that reads the
// resources, such as exceptions, scores and the image scan, and before the
// results are written or anonymized.
//
// The names of resources, containers and environment variables are kept: results
// and the anonymizer refer to them by name.
func RedactTerraformValues(session *cautils.OPASessionObj) {
	if session == nil || len(session.TerraformSourceLocations) == 0 {
		return
	}
	redactRulesInFindings(session)
	session.GetCatalog().ForEach(func(_ string, res workloadinterface.IMetadata) bool {
		redactTerraformResource(res, session.TerraformSourceLocations, session.ShowSecrets)
		return true
	})
}

// redactRulesInFindings masks the sensitive values in the rules that findings
// on aggregated ClusterRoles have copies of. The ClusterRoles that declare the
// rules must still be in the catalog, with their values.
func redactRulesInFindings(session *cautils.OPASessionObj) {
	if session == nil || len(session.TerraformSourceLocations) == 0 {
		return
	}
	collected := sensitiveClusterRoleRules(session)
	if len(collected) == 0 {
		return
	}
	session.GetCatalog().ForEach(func(_ string, res workloadinterface.IMetadata) bool {
		if res == nil || !objectsenvelopes.IsTypeRegoResponseVector(res.GetObject()) {
			return true
		}
		_ = cautils.ForEachRelatedObject(res.GetObject(), func(_ string, related map[string]any) error {
			redactCollectedRules(related, collected)
			return nil
		})
		return true
	})
}

// sensitiveClusterRoleRules returns the sensitive fields in the rules of the
// scanned ClusterRoles, by the JSON of the rule. A finding on an aggregated
// ClusterRole has a copy of the rules it collects, and the source location of
// that role does not know their fields.
func sensitiveClusterRoleRules(session *cautils.OPASessionObj) map[string][][]any {
	collected := map[string][][]any{}
	session.GetCatalog().ForEach(func(_ string, res workloadinterface.IMetadata) bool {
		if res == nil || rbacKind(res.GetObject()) != "ClusterRole" {
			return true
		}
		rules, _ := res.GetObject()["rules"].([]any)
		for _, sensitive := range session.TerraformSourceLocations[res.GetID()].SensitiveFields() {
			field := sensitive.Path
			if sensitive.NullOnly || len(field) == 0 || field[0] != "rules" {
				continue
			}
			for i, rule := range rules {
				if len(field) > 1 && field[1] != i {
					continue
				}
				if key, err := json.Marshal(rule); err == nil {
					collected[string(key)] = append(collected[string(key)], field[min(2, len(field)):])
				}
			}
		}
		return true
	})
	return collected
}

// redactCollectedRules masks the rules that an aggregated ClusterRole has from
// the ones in collected.
func redactCollectedRules(object map[string]any, collected map[string][][]any) {
	if rbacKind(object) != "ClusterRole" || object["aggregationRule"] == nil {
		return
	}
	rules, _ := object["rules"].([]any)
	for i, rule := range rules {
		key, err := json.Marshal(rule)
		if err != nil {
			continue
		}
		for _, field := range collected[string(key)] {
			rules[i] = redactField(rules[i], field, false)
		}
	}
}

// redactTerraformResource masks the sensitive fields of res. With showSecrets, evidence
// has the values, so a null isn't hidden.
func redactTerraformResource(res workloadinterface.IMetadata, locations map[string]cautils.SourceLocation, showSecrets bool) {
	if res == nil {
		return
	}
	object := res.GetObject()
	if objectsenvelopes.IsTypeRegoResponseVector(object) {
		_ = cautils.ForEachRelatedObject(object, func(_ string, related map[string]any) error {
			redactTerraformResource(objectsenvelopes.NewObject(related), locations, showSecrets)
			return nil
		})
		return
	}
	fields := locations[res.GetID()].SensitiveFields()
	if len(fields) == 0 {
		return
	}
	// The containers are Kubernetes types here, see removePodData.
	normalized := pathparse.NormalizeForPathExtraction(object)
	for _, field := range fields {
		switch {
		case isNameField(field.Path):
		case field.Null && !showSecrets:
			redactTerraformField(normalized, field)
		case !field.NullOnly:
			redactField(normalized, field.Path, slices.Contains(field.Path, "resources"))
		}
	}
	maps.Copy(object, normalized)
}

// isNameField reports whether field is part of what identifies a resource, or
// is the name of a container or of an environment variable.
func isNameField(field []any) bool {
	switch n := len(field); {
	case n == 1:
		return field[0] == "apiVersion" || field[0] == "kind"
	case n == 2:
		return field[0] == "metadata" && (field[1] == "name" || field[1] == "namespace")
	case field[n-1] == "name":
		return slices.Contains([]any{"containers", "initContainers", "ephemeralContainers", "env"}, field[n-3])
	}
	return false
}

// redactTerraformField masks field, which is hidden also if it is null, in object.
func redactTerraformField(object map[string]any, field cautils.SensitiveField) {
	t := cel.FieldType(object, field.Path)
	if t == nil {
		if cel.FieldType(object, []any{"kind"}) != nil {
			// Kubernetes doesn't know this field of a built-in kind, or writes it in another
			// case, so it isn't known either what can be read there.
			if !field.NullOnly {
				redactField(object, field.Path, slices.Contains(field.Path, "resources"))
			}
			return
		}
		t = customResourceFieldType(object, field.Path)
	}
	mask, scalar := terraformMask(t, field)
	// The Kubernetes types leave out a field of a container that is null, false, 0 or empty,
	// but also one that they don't know.
	inContainer := slices.ContainsFunc(field.Path, func(key any) bool {
		return key == "containers" || key == "initContainers" || key == "ephemeralContainers"
	})
	setField(object, field.Path, func(value any) any {
		if scalar {
			return mask
		}
		return redactField(value, nil, slices.Contains(field.Path, "resources"))
	}, scalar && (field.Unset || inContainer && t != nil))
}

// redactField masks the field at path in value, if it has one. Only text can hold the
// mask. A number, a boolean or a resource quantity becomes null, as printers can't
// decode containers with a value of the wrong type.
func redactField(value any, path []any, quantity bool) any {
	if len(path) == 0 {
		if _, ok := value.(string); ok && !quantity {
			return redactedValue
		}
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		if key, ok := path[0].(string); ok && v[key] != nil {
			v[key] = redactField(v[key], path[1:], quantity)
		}
	case []any:
		if i, ok := path[0].(int); ok && i < len(v) {
			v[i] = redactField(v[i], path[1:], quantity)
		}
	}
	return value
}

// terraformMask returns what a report shows for field, whose type is t or not known: XXXXXX
// if the field can hold text and null if not, as printers can't decode containers with a
// value of the wrong type. It must not depend on the value, or it tells whether that is
// null. Only if the type isn't known, the type of the value has to do. scalar isn't set if
// the field holds an object or a list.
func terraformMask(t reflect.Type, field cautils.SensitiveField) (mask any, scalar bool) {
	switch {
	case t == nil:
		if field.Text && !slices.Contains(field.Path, "resources") {
			return redactedValue, true
		}
		return nil, true
	case t == reflect.TypeFor[resource.Quantity](), t == reflect.TypeFor[metav1.Time](), t == reflect.TypeFor[metav1.MicroTime]():
		return nil, true
	case t == reflect.TypeFor[intstr.IntOrString](), t == reflect.TypeFor[[]byte]():
		return redactedValue, true
	}
	switch t.Kind() {
	case reflect.String:
		return redactedValue, true
	case reflect.Struct, reflect.Map, reflect.Slice:
		return nil, false
	}
	return nil, true
}

// customResourceFieldType returns the type of the field at path in object, whose kind
// isn't built in, or nil if it isn't known. The metadata of all objects is the same, and
// printers read the pod template of any kind like the one of the built-in kind that has
// it in the same place.
func customResourceFieldType(object map[string]any, path []any) reflect.Type {
	kind, _ := object["kind"].(string)
	like := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment"}
	switch kind {
	case "Pod":
		like = map[string]any{"apiVersion": "v1", "kind": "Pod"}
	case "CronJob":
		like = map[string]any{"apiVersion": "batch/v1", "kind": "CronJob"}
	}
	podSpec := workloadinterface.PodSpec(kind)
	inTemplate := kind != "Namespace" // has no pod template, but PodSpec takes it for a pod
	for i, key := range podSpec[:len(podSpec)-1] {
		inTemplate = inTemplate && len(path) > i && path[i] == key
	}
	if !inTemplate && (len(path) == 0 || path[0] != "metadata") {
		return nil
	}
	return cel.FieldType(like, path)
}

// setField replaces the single value at path in value by what mask returns for it, and
// returns value. An object or a list at path stays, as its sensitive fields have paths of
// their own. If addMissing is set, the object at the end of path gets a missing field.
func setField(value any, path []any, mask func(any) any, addMissing bool) any {
	switch v := value.(type) {
	case map[string]any:
		if len(path) == 0 {
			return v
		}
		key, isKey := path[0].(string)
		if old, ok := v[key]; isKey && (ok || addMissing && len(path) == 1) {
			v[key] = setField(old, path[1:], mask, addMissing)
		}
	case []any:
		if len(path) == 0 {
			return v
		}
		if i, ok := path[0].(int); ok && i < len(v) {
			v[i] = setField(v[i], path[1:], mask, addMissing)
		}
	default:
		if len(path) == 0 {
			return mask(v)
		}
	}
	return value
}

// redactVolumes masks the inline credentials a pod volume can carry: the
// password in a gitRepo volume's URL and the secret-named options of a
// flexVolume, such as a CIFS driver's password. The options are strings, so
// a "true" or "false" password is masked too.
func redactVolumes(workload workloadinterface.IWorkload) {
	raw, ok := workloadinterface.InspectMap(workload.GetObject(), append(podSpecPath(workload.GetKind()), "volumes")...)
	if !ok {
		return
	}
	volumes, _ := raw.([]any)
	for _, v := range volumes {
		volume, _ := v.(map[string]any)
		if gitRepo, ok := volume["gitRepo"].(map[string]any); ok {
			if repository, ok := gitRepo["repository"].(string); ok {
				gitRepo["repository"] = redactURLPasswordsRaw(repository)
			}
		}
		if flexVolume, ok := volume["flexVolume"].(map[string]any); ok {
			options, _ := flexVolume["options"].(map[string]any)
			for key, value := range options {
				if s, ok := value.(string); ok && s != "" && isSecretName(key) {
					options[key] = redactedValue
				}
			}
		}
	}
}
