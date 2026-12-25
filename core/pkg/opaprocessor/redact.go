package opaprocessor

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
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

	// The scheme of a SQL Server JDBC URL, at the end of the text before ://.
	sqlServerSchemePattern = regexp.MustCompile(`(?i)(^|[^a-z0-9+.:-])jdbc:sqlserver$`)

	// A SQL Server JDBC URL anywhere, as in the query of another URL.
	sqlServerURLPattern = regexp.MustCompile(`(?i)jdbc:sqlserver://`)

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

	secretHeaders = map[string]struct{}{
		"authorization":       {},
		"proxy-authorization": {},
		"cookie":              {},
		"set-cookie":          {},
	}
)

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
func redactionWithinLimits(s string, depth int) bool {
	if depth > maxRedactionDepth || len(s) > maxRedactionInputBytes {
		return false
	}
	type frame struct {
		kind   byte
		quote  byte
		parens int
	}
	stack := []frame{{}}
	substitutions := 0
	push := func(f frame) bool {
		stack = append(stack, f)
		substitutions++
		return depth+len(stack)-1 <= maxRedactionDepth && substitutions <= maxRedactionSubstitutions
	}
	for i := 0; i < len(s); i++ {
		f := &stack[len(stack)-1]
		c := s[i]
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
			if c == '$' && i+1 < len(s) && s[i+1] == '(' {
				if !push(frame{kind: '(', parens: 1}) {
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
				if !push(frame{kind: '(', parens: 1}) {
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
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			if !push(frame{kind: '(', parens: 1}) {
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

// redactWord masks the secret part of a single argument: the value of a
// secret NAME=value or --name=value, the value of an "Authorization: ..."
// style header, and the password of a URL.
func redactWord(word string) string {
	return redactWordAt(word, 0)
}

func redactWordAt(word string, depth int) string {
	if !redactionWithinLimits(word, depth) {
		return redactedValue
	}
	if isJSONContainer(word) {
		return redactJSONStringsAt(word, depth)
	}
	if m := headerPattern.FindStringSubmatch(word); m != nil && isSecretHeader(m[1]) {
		return m[1] + ": " + redactedValue
	}
	if name, value, ok := strings.Cut(word, "="); ok && assignmentNamePattern.MatchString(name) {
		if value != "" && (!isBool(value) || isPasswordName(name)) && isSecretName(name) {
			return name + "=" + redactedValue
		}
		if value != "" {
			return name + "=" + redactArgAt(value, depth+1)
		}
	}
	return redactSubstitutionsAt(redactURLParams(redactURLPasswords(word)), depth)
}

// redactURLPasswords masks URL passwords before any shell splitting, since a
// password may contain ;, & or | that would otherwise break the URL apart.
func redactURLPasswords(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	s = urlPasswordPattern.ReplaceAllString(s, "${1}"+redactedValue+"@")
	return urlTokenPattern.ReplaceAllString(s, "${1}"+redactedValue+"@")
}

// redactURLParams masks the secret parameters of a URL, as in
// jdbc:mysql://db/app?user=u&password=X or https://api/x?access_token=X.
// word is a single argument or shell word, so quotes are part of a value.
//
// A command substitution counts as one unit when looking for where a value
// ends. A secret value is masked whole, with any substitution in it, and the
// other substitutions are left for redactSubstitutionsAt.
func redactURLParams(word string) string {
	if !strings.Contains(word, "://") {
		return word
	}
	units, ok := substitutionEnds(word)
	if !ok {
		return redactedValue
	}
	// next returns the index after the byte or the substitution at i.
	next := func(i int) int {
		if end, ok := units[i]; ok {
			return end
		}
		return i + 1
	}
	// until returns the index of the first of chars at or after i.
	until := func(i int, chars string) int {
		for i < len(word) {
			if _, ok := units[i]; !ok && strings.IndexByte(chars, word[i]) >= 0 {
				break
			}
			i = next(i)
		}
		return min(i, len(word))
	}

	start := 0
	for start < len(word) && !strings.HasPrefix(word[start:], "://") {
		start = next(start)
	}
	if start >= len(word) {
		return word
	}
	// Only the URL's own scheme selects the SQL Server rules, where ; is the
	// only separator, not a jdbc:sqlserver: in the query of another URL.
	sqlServer := sqlServerSchemePattern.MatchString(word[:start])
	starts, ends := "?&;#", "&;#"
	// Braced values may appear from here on. Once one is found that never
	// closes, no later one closes either.
	bracesFrom, unclosed := len(word), false
	if m := sqlServerURLPattern.FindStringIndex(word); m != nil {
		bracesFrom = m[0]
	}
	if sqlServer {
		starts, ends = ";", ";"
	}

	var b strings.Builder
	last := 0
	for i := until(start, starts); i < len(word); i = until(i, starts) {
		name := i + 1
		eq := until(name, "="+ends)
		if eq == len(word) || word[eq] != '=' {
			i = eq
			continue
		}
		value := eq + 1
		end := until(value, ends)
		braced := false
		// A SQL Server value in braces may hold a ;, with }} for a literal }.
		if i > bracesFrom && strings.HasPrefix(strings.TrimLeft(word[value:end], " "), "{") {
			closed := -1
			if !unclosed {
				closed = bracedValueEnd(word, value, until)
				unclosed = closed < 0
			}
			if closed >= 0 {
				braced = true
				end = until(closed, ends)
			} else if sqlServer && isSecretParam(word[name:eq]) {
				end = len(word)
			}
		}
		if v := word[value:end]; v != "" && isSecretParam(word[name:eq]) && (!isBool(v) || isPasswordParam(word[name:eq])) {
			b.WriteString(word[last:value])
			b.WriteString(redactedValue)
			last = end
			i = end
			continue
		}
		// A value that is kept may be a URL with parameters of its own, but
		// the text in the braces of a SQL Server value is only text.
		i = value
		if sqlServer && braced {
			i = end
		}
	}
	b.WriteString(word[last:])
	return b.String()
}

// substitutionEnds maps the start of each closed $(...) or `...` in word to
// the index after it. One that is never closed is plain text. It reports
// false when there are too many to scan.
func substitutionEnds(word string) (map[int]int, bool) {
	var ends map[int]int
	scans := 0
	for i := 0; i < len(word); i++ {
		if word[i] == '\\' {
			i++
			continue
		}
		if !isSubstitutionStart(word, i) {
			continue
		}
		if scans++; scans > maxRedactionSubstitutions {
			return nil, false
		}
		if end, _ := scanSubstitution(word, i); end < len(word) {
			if ends == nil {
				ends = map[int]int{}
			}
			ends[i] = end + 1
			i = end
		}
	}
	return ends, true
}

// bracedValueEnd returns the index after the } that closes the braced value
// at i, or -1 when there is no braced value or it is never closed.
func bracedValueEnd(word string, i int, until func(int, string) int) int {
	for i < len(word) && word[i] == ' ' {
		i++
	}
	if i == len(word) || word[i] != '{' {
		return -1
	}
	for i = until(i+1, "}"); i < len(word); i = until(i+2, "}") {
		if i+1 == len(word) || word[i+1] != '}' {
			return i + 1
		}
	}
	return -1
}

// urlParamNames returns the names a URL parameter can be read as. The name is
// decoded as the server does, so %74oken is token. A ? in it may be part of
// the name or start the query, as in /a;b?token=X.
func urlParamNames(name string) []string {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	name = strings.TrimSpace(name)
	if i := strings.LastIndexByte(name, '?'); i >= 0 {
		return []string{name, name[i+1:]}
	}
	return []string{name}
}

func isSecretParam(name string) bool {
	return slices.ContainsFunc(urlParamNames(name), isSecretName)
}

func isPasswordParam(name string) bool {
	return slices.ContainsFunc(urlParamNames(name), isPasswordName)
}

// isJSONContainer reports whether s is a JSON object or array.
func isJSONContainer(s string) bool {
	trimmed := strings.TrimLeft(s, " \t\r\n")
	return (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(s))
}

// redactJSONStringsAt masks each string of a JSON object or array as an
// argument of its own, so a value can't run past the quote that ends it.
func redactJSONStringsAt(s string, depth int) string {
	s = redactJSONSecrets(s)
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			continue
		}
		end := jsonStringEnd(s, i)
		if end < 0 {
			break
		}
		var text string
		if json.Unmarshal([]byte(s[i:end+1]), &text) == nil {
			if masked := redactArgAt(text, depth+1); masked != text {
				b.WriteString(s[last:i])
				b.WriteString(jsonQuote(masked))
				last = end + 1
			}
		}
		i = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// jsonQuote returns s as a JSON string, keeping & < and > as they are.
func jsonQuote(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return `"` + redactedValue + `"`
	}
	return strings.TrimSuffix(b.String(), "\n")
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
	// passwordFlags maps the password flags of the clients seen so far to
	// whether a password attached to the flag is read too.
	passwordFlags map[string]bool
	// groupedFlags are those password flags of the clients seen so far
	// that their getopt also reads within a group of options.
	groupedFlags []passwordFlag
	// git is set once the command names git, and named when its first word
	// is not an option, so a -c value is read as git's or as a script. Args
	// that start with an option are run by the image's entrypoint.
	git, named bool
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
	// userSeps maps each user flag of the clients seen so far, such as
	// curl's -u, to the characters that may end the user in its value.
	userSeps map[string]string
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

// Commands that run the command given after them.
var wrapperCommands = map[string]struct{}{
	"sudo":  {},
	"env":   {},
	"exec":  {},
	"nice":  {},
	"nohup": {},
	"xargs": {},
}

func (s *argState) next(word string) {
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
	// The value of an sshpass option, as the password in sshpass -p mysql,
	// names no client.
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
		s.git = s.git || name == "git"
		if !s.started {
			s.named = !strings.HasPrefix(word, "-")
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
			s.lftp = s.lftp || name == "lftp"
			if client, ok := userPasswordClients[name]; ok {
				s.addUserFlags(client)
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
		case name == "registry" || name == "auth":
			// The group of helm registry login and crane auth login.
		default:
			s.registryOther = !s.entrypoint
		}
		// Only a wrapper at the command position runs the next word.
		_, wrapper := wrapperCommands[name]
		s.afterWrapper = wrapper && (!s.started || afterWrapper)
	}
	// --entrypoint=docker is an assignment, so it is read apart from names.
	if value, ok := strings.CutPrefix(word, "--entrypoint="); ok && s.registry {
		if _, client := registryClients[value[strings.LastIndex(value, "/")+1:]]; client {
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
	// A lone ( opens a group of lftp commands, as in ( open -u ... ), so
	// the word after it still names the command.
	lftpGroup := s.lftpScript && !s.started && word != "" && strings.Trim(word, "(") == ""
	s.started = !lftpGroup && (s.started || strings.HasPrefix(word, "-") || !assignment)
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
	s.pendingClientValue = clientPassword || s.pendingUser != "" || valueRequired
	// After --password, true or false is the password. A word starting with
	// '-' may still be the next flag, as in --password --port 80.
	s.pendingPassword = s.pendingSecret && isPasswordName(word)
	if userOfLftpLogin {
		s.pendingSecret = true
		s.pendingClientValue = true
	}
	// The value of an sshpass option is not a flag of its own, so it gives the
	// next word no meaning: in sshpass -P -c -pSECRET, -c is the prompt.
	if wasSSHPassValue {
		s.pendingSecret, s.pendingScript, s.pendingLftpScript, s.pendingClientValue, s.pendingPassword, s.pendingCookie, s.pendingProxy = false, false, false, false, false, false, false
		s.pendingUser = ""
	}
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

// addUserFlags records the user flags of a client named in the command.
func (s *argState) addUserFlags(client userPasswordFlags) {
	if s.userSeps == nil {
		s.userSeps = map[string]string{}
	}
	for _, flag := range client.flags {
		if !strings.Contains(s.userSeps[flag], client.sep) {
			s.userSeps[flag] += client.sep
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
	*s = argState{lftpScript: s.lftpScript, groupDepth: s.groupDepth, depth: s.depth}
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
	return redactShellAt(word, s.depth+1)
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
	return redactArgAt(word, s.depth)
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
	return redactArgAt(value, depth)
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
	if strings.HasPrefix(value, "-") {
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
		return redactArgAt(value, depth)
	}
	return redactArgAt(value[:i], depth) + value[i:i+1] + redactedValue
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
	if !redactionWithinLimits(arg, depth) {
		return redactedValue
	}
	arg = redactURLPasswords(arg)
	// A JSON arg, as in {"api_key": "x"}, is data, not a script, even with spaces.
	if trimmed := strings.TrimLeft(arg, " \t\n"); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if json.Valid([]byte(arg)) {
			return redactWordAt(arg, depth)
		}
		arg = redactJSONSecrets(arg)
	}
	if strings.HasPrefix(arg, "-") || headerPattern.MatchString(arg) || isAssignment(arg) || !strings.ContainsAny(arg, shellSeparators) {
		return redactWordAt(redactJSONSecrets(arg), depth)
	}
	if spans := shellWords(arg); len(spans) == 1 && spans[0][0] == 0 && spans[0][1] == len(arg) && shellUnquote(arg) == arg {
		return redactWordAt(arg, depth)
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
func redactShellAt(script string, depth int) string {
	return redactShellStateAt(script, argState{depth: depth}, depth)
}

func redactShellStateAt(script string, state argState, depth int) string {
	if !redactionWithinLimits(script, depth) {
		return redactedValue
	}
	state.depth = depth
	script = redactURLPasswords(script)
	var b strings.Builder
	last := 0
	jsonKey := 0
	// In a heredoc body a ) is text, so none is split off there.
	bodies := heredocBodies(script)
	for _, span := range shellWords(script) {
		// A new command in a list or pipeline runs another client.
		if shellCommandBoundary(script[last:span[0]]) {
			state.newCommand()
		}
		source := script[span[0]:span[1]]
		// The ( and ) of a group are shell syntax, not part of the word, so
		// they are read from the source word, where quotes still show.
		opens, end := groupParens(source)
		state.groupDepth += opens
		// The ) closing a group, and a redirection after it, stay as written,
		// whatever the rest of the word becomes.
		closing := ""
		if state.groupDepth > 0 && !inSpans(bodies, span[0]) && groupEndPattern.MatchString(source[end:]) {
			state.groupDepth -= min(strings.Count(source[end:], ")"), state.groupDepth)
			source, closing = source[:end], source[end:]
		}
		// A ) on its own, as in (docker login -p ), is no flag's value.
		if source == "" {
			state.newCommand()
			jsonKey = jsonKeyState(closing, jsonKey)
			b.WriteString(script[last:span[0]])
			b.WriteString(closing)
			last = span[1]
			continue
		}
		// JSON in one word, as in '{"token":"x y"}', is masked as written,
		// before unquoting drops the quotes that mark it. The client tracking
		// below still sees the word as written.
		original := shellUnquote(source)
		raw := redactJSONSecrets(source)
		word := shellUnquote(raw)
		state.groupOpeners = opens
		redacted := raw
		var masked string
		switch {
		// A value such as --abc is told from a flag with the ) after it.
		case state.pendingSecret && (state.pendingClientValue || isFlagValue(word+closing) || state.pendingPassword && isBool(word) || isQuoted(raw) && !isBool(word)):
			masked = redactedValue
		case state.pendingScript:
			masked = state.redactScriptArg(word)
		case state.pendingUser != "":
			masked = state.redactUserValue(word)
		case state.pendingCookie:
			masked = state.redactCookie(word)
		case state.pendingProxy:
			masked = redactProxy(state.redactToolArg(word))
		case isJSONContainer(raw):
			// Unquoted JSON, as in a heredoc body, keeps its own quotes.
			redacted, masked = redactWordAt(raw, depth), word
		default:
			masked = state.redactToolArg(word)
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
		state.next(original)
		b.WriteString(script[last:span[0]])
		b.WriteString(redacted)
		b.WriteString(closing)
		last = span[1]
		// The group's command has ended, so nothing is pending after it.
		if closing != "" {
			state.newCommand()
		}
	}
	b.WriteString(script[last:])
	return b.String()
}

// groupEndPattern matches what may follow the last word of a group: its
// closing ) and plain redirections, as in )>/dev/null or )2> of )2>&1. A
// here-string is not one, as its text can be a secret.
var groupEndPattern = regexp.MustCompile(`^\)+(?:[0-9]*(?:>>|>|<)[A-Za-z0-9_./-]+)*(?:[0-9]*>)?$`)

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
			for _, doc := range pending {
				end := doc.bodyEnd(script, i+1)
				bodies = append(bodies, [2]int{i + 1, end})
				i = end - 1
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

func inSpans(spans [][2]int, i int) bool {
	for _, span := range spans {
		if i >= span[0] && i < span[1] {
			return true
		}
	}
	return false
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
// inside the word.
func shellWords(script string) [][2]int {
	var spans [][2]int
	start := -1
	var quote byte
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case isShellContinuation(script, i):
			// A continuation alone does not start a shell word.
			i++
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
		case isSubstitutionStart(script, i):
			if start < 0 {
				start = i
			}
			i, _ = scanSubstitution(script, i)
		case strings.IndexByte(shellSeparators, c) >= 0:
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
		spans = append(spans, [2]int{start, len(script)})
	}
	return spans
}

func isSubstitutionStart(s string, i int) bool {
	return s[i] == '`' || (s[i] == '$' && i+1 < len(s) && s[i+1] == '(')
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

// scanCommandSubstitution starts at the '$' of "$(" and returns the index of
// the matching ')' (or len(s) if unclosed). Quotes and nested substitutions
// inside "$(...)" have their own quoting scope, matching POSIX sh rules.
func scanCommandSubstitution(s string, i int) int {
	depth := 1
	var quote byte
	for i += 2; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			} else if end, ok := scanSubstitution(s, i); ok {
				i = end
			}
		case c == '\'' || c == '"':
			quote = c
		case isSubstitutionStart(s, i):
			i, _ = scanSubstitution(s, i)
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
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

// redactSubstitutions masks secrets inside any $(...) or `...` command
// substitutions embedded in a single word.
func redactSubstitutionsAt(word string, depth int) string {
	if !strings.Contains(word, "$(") && !strings.ContainsRune(word, '`') {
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
		case isSubstitutionStart(word, i):
			end, _ := scanSubstitution(word, i)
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
			case state.pendingSecret && (state.pendingClientValue || isFlagValue(arg) || state.pendingPassword && isBool(arg)):
				argv[i] = redactedValue
			case state.pendingScript:
				argv[i] = state.redactScriptArg(arg)
			case state.pendingUser != "":
				argv[i] = state.redactUserValue(arg)
			case state.pendingCookie:
				argv[i] = state.redactCookie(arg)
			case state.pendingProxy:
				argv[i] = redactProxy(state.redactToolArg(arg))
			default:
				argv[i] = state.redactToolArg(arg)
			}
			state.next(arg)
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
				annotations[key] = redactURLPasswords(v)
			}
		}
	}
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
				gitRepo["repository"] = redactURLPasswords(repository)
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
