package opaprocessor

import (
	"regexp"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
)

const redactedValue = "XXXXXX"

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
	if m := headerPattern.FindStringSubmatch(word); m != nil && isSecretHeader(m[1]) {
		return m[1] + ": " + redactedValue
	}
	if name, value, ok := strings.Cut(word, "="); ok && assignmentNamePattern.MatchString(name) {
		if value != "" && !isBool(value) && isSecretName(name) {
			return name + "=" + redactedValue
		}
		if value != "" {
			return name + "=" + redactArg(value)
		}
	}
	return redactSubstitutions(redactURLPasswords(word))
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

// argState is what the words of a command line seen so far say about the
// next one: the clients it may be running, and whether the next word is a
// secret flag value, a script for sh -c, or a curl user:password. A client
// flag that always takes a value (redis-cli -a, ldapsearch -w, curl -u) sets
// pendingClientValue, so the next word is its value even when it starts with
// '-'.
//
// Behind a wrapper such as sudo or env, a client name can be the client or the
// value of one of the wrapper's options. Every client named in the command
// counts, so an option value can't hide the client that really runs. A client
// right after the wrapper name, as in sudo mysql, is the command itself.
type argState struct {
	mysql, curl                               bool
	sshpassOptions, sshpassValue              bool
	started, mysqlFirst, afterWrapper         bool
	pendingSecret, pendingScript, pendingUser bool
	pendingClientValue                        bool
	// passwordFlags maps the password flags of the clients seen so far to
	// whether a password attached to the flag is read too.
	passwordFlags map[string]bool
	// groupedFlags are those password flags of the clients seen so far
	// that their getopt also reads within a group of options.
	groupedFlags []passwordFlag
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
	// The value of an sshpass option, as the password in sshpass -p mysql,
	// names no client.
	if !assignment && !s.sshpassValue {
		name := word[strings.LastIndex(word, "/")+1:]
		switch name {
		case "curl":
			s.curl = true
		default:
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
		// Only a wrapper at the command position runs the next word.
		_, wrapper := wrapperCommands[name]
		s.afterWrapper = wrapper && (!s.started || afterWrapper)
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
	if !assignment && word[strings.LastIndex(word, "/")+1:] == "sshpass" {
		s.sshpassOptions = true
	}
	s.started = s.started || strings.HasPrefix(word, "-") || !assignment
	_, clientPassword := s.passwordFlags[word]
	for _, pf := range s.groupedFlags {
		if attached, ok := getoptValue(word, pf.options, pf.flag[1]); ok && attached == "" {
			clientPassword = true
		}
	}
	clientPassword = clientPassword || s.sshpassValue && sshpassOpt == 'p'
	// -password is an attached password only when the command itself is mysql.
	// Behind a wrapper it may be the flag of another program.
	s.pendingSecret = isSecretFlag(word) && (!s.mysqlFirst || !s.isAttachedPassword(word)) || clientPassword
	s.pendingScript = isScriptFlag(word)
	s.pendingUser = s.curl && (word == "-u" || word == "--user")
	s.pendingClientValue = clientPassword || s.pendingUser
	// The value of an sshpass option is not a flag of its own, so it gives the
	// next word no meaning: in sshpass -P -c -pSECRET, -c is the prompt.
	if wasSSHPassValue {
		s.pendingSecret, s.pendingScript, s.pendingUser, s.pendingClientValue = false, false, false, false
	}
}

// newCommand forgets everything about a command that has ended. A flag at
// its end has no value, so it must not mask the first word of the next one.
func (s *argState) newCommand() {
	*s = argState{}
}

// isAttachedPassword reports whether word is a password attached to its flag,
// as in mysql -pSECRET.
func (s *argState) isAttachedPassword(word string) bool {
	return s.mysql && len(word) > 2 && strings.HasPrefix(word, "-p")
}

// redactToolArg masks the password flags of a few common clients, mysql or
// sshpass -pSECRET, ldapsearch -wSECRET, sqlcmd -PSECRET and curl
// -uuser:SECRET or --user=user:SECRET, and
// otherwise redacts word like any other argument.
// redactScriptArg redacts the word after a -c flag. That is a script for sh -c,
// but a client's own -c, as in ldapsearch -c or mysql -c, takes no script,
// so a client password flag such as -wSECRET after it is masked first.
func (s *argState) redactScriptArg(word string) string {
	if masked, ok := s.redactClientFlag(word); ok {
		return masked
	}
	return redactShell(word)
}

func (s *argState) redactToolArg(word string) string {
	if masked, ok := s.redactClientFlag(word); ok {
		return masked
	}
	return redactArg(word)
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
	if s.curl {
		if value, ok := strings.CutPrefix(word, "--user="); ok {
			return "--user=" + redactUserPassword(value), true
		}
		if len(word) > 2 && strings.HasPrefix(word, "-u") {
			return "-u" + redactUserPassword(word[2:]), true
		}
	}
	return "", false
}

// redactUserPassword masks the password of a user:password pair. The value of
// another program's -u can hold other secrets, such as TOKEN=SECRET, so the
// rest is redacted like any other argument.
func redactUserPassword(value string) string {
	user, password, ok := strings.Cut(value, ":")
	if !ok || password == "" {
		return redactArg(value)
	}
	return redactArg(user) + ":" + redactedValue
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
	arg = redactURLPasswords(arg)
	if strings.HasPrefix(arg, "-") || headerPattern.MatchString(arg) || isAssignment(arg) || !strings.ContainsAny(arg, shellSeparators) {
		return redactWord(arg)
	}
	if spans := shellWords(arg); len(spans) == 1 && spans[0][0] == 0 && spans[0][1] == len(arg) && shellUnquote(arg) == arg {
		return redactWord(arg)
	}
	return redactShell(arg)
}

func isAssignment(arg string) bool {
	name, _, ok := strings.Cut(arg, "=")
	return ok && assignmentNamePattern.MatchString(name)
}

// redactShell masks secrets in a shell script, word by word, so that quoted
// values with spaces or escaped quotes are masked whole. The script passed to
// a -c flag, as in sh -c 'TOKEN=x && ./run', is redacted as a script itself.
func redactShell(script string) string {
	script = redactURLPasswords(script)
	var b strings.Builder
	last := 0
	var state argState
	for _, span := range shellWords(script) {
		// A new command in a list or pipeline runs another client.
		if shellCommandBoundary(script[last:span[0]]) {
			state.newCommand()
		}
		raw := script[span[0]:span[1]]
		word := shellUnquote(raw)
		redacted := raw
		var masked string
		switch {
		case state.pendingSecret && (state.pendingClientValue || isFlagValue(word) || isQuoted(raw) && !isBool(word)):
			masked = redactedValue
		case state.pendingScript:
			masked = state.redactScriptArg(word)
		case state.pendingUser:
			masked = redactUserPassword(word)
		default:
			masked = state.redactToolArg(word)
		}
		if masked != word {
			redacted = masked
			if masked != redactedValue && isQuoted(raw) {
				redacted = raw[:1] + masked + raw[:1]
			}
		}
		state.next(word)
		b.WriteString(script[last:span[0]])
		b.WriteString(redacted)
		last = span[1]
	}
	b.WriteString(script[last:])
	return b.String()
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
func redactSubstitutions(word string) string {
	if !strings.Contains(word, "$(") && !strings.ContainsRune(word, '`') {
		return word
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
				b.WriteString(redactShell(word[i+2 : end]))
				if end < len(word) {
					b.WriteByte(')')
				}
			} else {
				b.WriteByte('`')
				b.WriteString(redactShell(word[i+1 : end]))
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
	for _, argv := range parts {
		for i, arg := range argv {
			switch {
			case state.pendingSecret && (state.pendingClientValue || isFlagValue(arg)):
				argv[i] = redactedValue
			case state.pendingScript:
				argv[i] = state.redactScriptArg(arg)
			case state.pendingUser:
				argv[i] = redactUserPassword(arg)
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
