package opaprocessor

import (
	"regexp"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	corev1 "k8s.io/api/core/v1"
)

const redactedValue = "XXXXXX"

var (
	// Short names like pass, pwd, auth and bearer count only as the last part
	// of a name, so --db-pass is a secret but --bypass and --auth-mode are not.
	secretNamePattern = regexp.MustCompile(`password|passwd|passphrase|secret|token|api[-_.]?key|access[-_.]?key|private[-_.]?key|credential|connection[-_.]?string|(^|[-_.])(pass|pwd|auth|bearer)$`)

	// Names like --token-auth-file or --tls-secret-name carry a path, a
	// setting or a reference, not the secret itself.
	nonSecretNameSuffix = regexp.MustCompile(`[-_.](file|path|dir|name|ttl|expiration|lifetime|duration)$`)

	// The password in scheme://user:password@host. The password may itself
	// contain '@', so it runs to the last '@' before the path, query or fragment.
	urlPasswordPattern = regexp.MustCompile(`(://[^/?#\s:@]*:)[^/?#\s]*@`)

	// A lone user info in an http(s) URL, as in https://TOKEN@github.com, is
	// almost always a token.
	urlTokenPattern = regexp.MustCompile(`(?i)(https?://)[^/?#\s:@]+@`)

	assignmentNamePattern = regexp.MustCompile(`^-{0,2}[A-Za-z_][A-Za-z0-9_.-]*$`)
	headerPattern         = regexp.MustCompile(`^([A-Za-z0-9_-]+):\s*\S`)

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
	return secretNamePattern.MatchString(name) && !nonSecretNameSuffix.MatchString(name)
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

func isFlagValue(word string) bool {
	return !strings.HasPrefix(word, "-") && !isBool(word)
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
	return redactURLPasswords(word)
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

// Command prefixes that run the following non-assignment word as the command,
// keeping it at command position.
var commandPrefixes = map[string]struct{}{
	"chroot":    {},
	"command":   {},
	"doas":      {},
	"dumb-init": {},
	"env":       {},
	"exec":      {},
	"gosu":      {},
	"ionice":    {},
	"nice":      {},
	"nohup":     {},
	"setsid":    {},
	"stdbuf":    {},
	"su-exec":   {},
	"sudo":      {},
	"time":      {},
	"timeout":   {},
	"tini":      {},
	"xargs":     {},
}

// Commands that forward arguments after `--` as another command.
var forwardingCommands = map[string]struct{}{
	"crictl":  {},
	"docker":  {},
	"kubectl": {},
	"nerdctl": {},
	"oc":      {},
	"podman":  {},
	"ssh":     {},
}

// Commands whose -c (or -ec/-lc) option introduces a shell script.
var scriptCommands = map[string]struct{}{
	"ash":  {},
	"bash": {},
	"dash": {},
	"ksh":  {},
	"sh":   {},
	"su":   {},
	"zsh":  {},
}

// argState is what the words of a command line seen so far say about the
// next one: the client being run, whether command position has passed, and
// whether the next word is a secret flag value, a script for sh -c, or a curl
// user:password.
type argState struct {
	tool, wrapper, cmdName                                           string
	forwardPosLeft                                                   int
	cmdSeen, pendingWrapperArg, pendingWrapperValue, pendingEnvSplit bool
	pendingForwardArg                                                bool
	pendingSecret, pendingRequired, pendingScript, pendingUser       bool
}

func (s *argState) clearPending() {
	s.pendingSecret = false
	s.pendingRequired = false
	s.pendingScript = false
	s.pendingUser = false
}

func isCommandPrefix(word string) bool {
	_, ok := commandPrefixes[word[strings.LastIndex(word, "/")+1:]]
	return ok
}

func wrapperFlagTakesArg(wrapper, word string) bool {
	if strings.Contains(word, "=") {
		return false
	}
	switch wrapper {
	case "env":
		return word == "-u" || word == "-C" || word == "-S" || word == "--unset" || word == "--chdir" || word == "--split-string"
	case "exec":
		return word == "-a"
	case "timeout":
		return word == "-k" || word == "-s" || word == "--kill-after" || word == "--signal"
	case "nice":
		return word == "-n" || word == "--adjustment"
	case "ionice":
		return word == "-c" || word == "-n" || word == "-p" || word == "-P" || word == "-u" || word == "--class" || word == "--classdata"
	case "stdbuf":
		return word == "-i" || word == "-o" || word == "-e" || word == "--input" || word == "--output" || word == "--error"
	case "sudo":
		return word == "-u" || word == "-g" || word == "-h" || word == "-p" || word == "-r" || word == "-t" || word == "-U" || word == "-C" ||
			word == "--user" || word == "--group" || word == "--host" || word == "--prompt"
	case "doas":
		return word == "-u" || word == "-C"
	case "xargs":
		return word == "-I" || word == "-L" || word == "-n" || word == "-P" || word == "-s" || word == "-E" || word == "-d" || word == "-a" ||
			word == "--max-args" || word == "--max-procs" || word == "--replace" || word == "--delimiter" || word == "--arg-file"
	case "chroot":
		return word == "--userspec" || word == "--groups"
	case "time":
		return word == "-f" || word == "-o"
	}
	return false
}

func forwardingFlagTakesArg(cmd, word string) bool {
	if strings.Contains(word, "=") {
		return false
	}
	switch cmd {
	case "ssh":
		switch word {
		case "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w":
			return true
		}
	case "docker", "podman", "nerdctl", "crictl":
		switch word {
		case "-e", "-u", "-w", "--env", "--env-file", "--user", "--workdir":
			return true
		}
	case "kubectl", "oc":
		switch word {
		case "-n", "-c", "--namespace", "--container", "--context", "--kubeconfig", "--server", "--token":
			return true
		}
	}
	return false
}

// step masks word under the current state and advances state for the next word.
func (s *argState) step(word string, quoted bool) string {
	var masked string
	consumed := false
	switch {
	case s.pendingSecret && (s.pendingRequired || isFlagValue(word) || quoted && !isBool(word)):
		masked = redactedValue
		consumed = true
	case s.pendingScript:
		masked = redactShell(word)
		consumed = true
	case s.pendingEnvSplit:
		splitState := argState{wrapper: "env"}
		masked = redactEnvSplit(word, &splitState)
		*s = splitState
		return masked
	case s.wrapper == "env" && strings.HasPrefix(word, "--split-string="):
		splitState := argState{wrapper: "env"}
		masked = "--split-string=" + redactEnvSplit(strings.TrimPrefix(word, "--split-string="), &splitState)
		*s = splitState
		return masked
	case s.pendingUser:
		masked = redactUserPassword(word)
		consumed = true
	default:
		masked = redactToolArg(s.tool, word)
	}
	s.next(word, consumed)
	return masked
}

func (s *argState) next(word string, consumed bool) {
	if consumed {
		s.pendingForwardArg = false
		s.clearPending()
		return
	}
	if !s.cmdSeen {
		switch {
		case s.pendingWrapperArg:
			s.pendingWrapperArg = false
		case s.wrapper != "" && strings.HasPrefix(word, "-"):
			if word == "--" {
				s.wrapper = ""
			} else if s.wrapper == "env" && (word == "-S" || word == "--split-string") {
				s.pendingEnvSplit = true
			} else if s.wrapper == "env" && strings.HasPrefix(word, "--split-string=") {
				// Already handled in default/redactArg; nothing pending.
			} else {
				s.pendingWrapperArg = wrapperFlagTakesArg(s.wrapper, word)
			}
		case s.pendingWrapperValue:
			s.pendingWrapperValue = false
		case word == "--":
			// End-of-options marker before the command (e.g. `kubectl exec pod -- mysql`).
		case !strings.HasPrefix(word, "-") && isAssignment(word):
			// Leading NAME=value assignments stay at command position.
		case isCommandPrefix(word):
			name := word[strings.LastIndex(word, "/")+1:]
			s.wrapper = name
			switch name {
			case "timeout", "chroot", "gosu", "su-exec":
				s.pendingWrapperValue = true
			}
		default:
			s.cmdSeen = true
			s.wrapper = ""
			name := word[strings.LastIndex(word, "/")+1:]
			s.cmdName = name
			switch name {
			case "redis-cli", "curl":
				s.tool = name
			case "ssh":
				s.forwardPosLeft = 1
			default:
				if _, ok := attachedPasswordTools[name]; ok {
					s.tool = name
				} else if _, ok := forwardingCommands[name]; ok {
					s.forwardPosLeft = 2
				}
			}
		}
		if !s.cmdSeen {
			s.clearPending()
			return
		}
	} else if s.tool == "" && word == "--" {
		if _, ok := forwardingCommands[s.cmdName]; ok {
			s.cmdSeen = false
			s.cmdName = ""
			s.forwardPosLeft = 0
			s.clearPending()
			return
		}
	} else if s.forwardPosLeft > 0 {
		switch {
		case s.pendingForwardArg:
			s.pendingForwardArg = false
			s.clearPending()
		case word == "--":
			s.forwardPosLeft = 0
			s.cmdSeen = false
			s.cmdName = ""
			s.clearPending()
		case strings.HasPrefix(word, "-"):
			s.pendingForwardArg = forwardingFlagTakesArg(s.cmdName, word)
			s.pendingSecret = isSecretFlag(word)
			s.pendingRequired = false
			s.pendingScript = false
			s.pendingUser = false
		case s.forwardPosLeft == 2 && word == "container":
			// `docker container exec <target> <cmd>` has an extra noun before `exec`.
			s.clearPending()
		default:
			s.forwardPosLeft--
			if s.forwardPosLeft == 0 {
				s.cmdSeen = false
				s.cmdName = ""
			}
			s.clearPending()
		}
		return
	}
	// Attached client credentials (e.g. mysql -pdb-pass) already hold their
	// value in word and must not arm pendingSecret for the next argument.
	if _, ok := redactAttachedToolCredential(s.tool, word); ok {
		s.clearPending()
		return
	}
	s.pendingRequired = s.tool == "redis-cli" && word == "-a"
	s.pendingSecret = isSecretFlag(word) || s.pendingRequired
	_, isScriptCmd := scriptCommands[s.cmdName]
	s.pendingScript = isScriptCmd && isScriptFlag(word)
	s.pendingUser = s.tool == "curl" && (word == "-u" || word == "--user")
}

// redactAttachedToolCredential masks inline client credential flags such as
// mysql -pSECRET and curl -uuser:SECRET or --user=user:SECRET, reporting whether
// word matched an attached credential flag.
func redactAttachedToolCredential(tool, word string) (string, bool) {
	if _, ok := attachedPasswordTools[tool]; ok && len(word) > 2 && strings.HasPrefix(word, "-p") {
		return "-p" + redactedValue, true
	}
	if tool == "curl" {
		if value, ok := strings.CutPrefix(word, "--user="); ok {
			return "--user=" + redactUserPassword(value), true
		}
		if len(word) > 2 && strings.HasPrefix(word, "-u") {
			return "-u" + redactUserPassword(word[2:]), true
		}
	}
	if tool == "env" {
		if value, ok := strings.CutPrefix(word, "--split-string="); ok {
			var splitState argState
			masked := redactShellState(value, &splitState)
			return "--split-string=" + masked, true
		}
	}
	return "", false
}

// redactToolArg masks the password flags of a few common clients, mysql
// -pSECRET and curl -uuser:SECRET or --user=user:SECRET, and otherwise
// redacts word like any other argument.
func redactToolArg(tool, word string) string {
	if masked, ok := redactAttachedToolCredential(tool, word); ok {
		return masked
	}
	return redactArg(word)
}

// redactUserPassword masks the password of a user:password pair.
func redactUserPassword(value string) string {
	if user, password, ok := strings.Cut(value, ":"); ok && password != "" {
		return user + ":" + redactedValue
	}
	return value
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
	if strings.HasPrefix(arg, "-") || headerPattern.MatchString(arg) || !strings.ContainsAny(arg, shellSeparators) {
		return redactWord(arg)
	}
	if name, value, ok := strings.Cut(arg, "="); ok && assignmentNamePattern.MatchString(name) {
		if isSecretName(name) || startsWithCommandToken(value) {
			return redactWord(arg)
		}
	}
	return redactShell(arg)
}

func startsWithCommandToken(s string) bool {
	s = strings.TrimLeft(s, shellSeparators)
	if s == "" {
		return false
	}
	first, rest := s, ""
	if i := strings.IndexAny(s, shellSeparators); i >= 0 {
		first, rest = s[:i], strings.TrimLeft(s[i:], shellSeparators)
	}
	if !isCommandWord(first) {
		return false
	}
	if rest != "" {
		second := rest
		if i := strings.IndexAny(rest, shellSeparators); i >= 0 {
			second = rest[:i]
		}
		// e.g. `DB_HOST=curl mysql -pfake app`: `curl` is the env value and
		// `mysql` is the command, so let redactShell handle the whole string.
		if isCommandWord(second) {
			return false
		}
	}
	return true
}

func isCommandWord(s string) bool {
	base := s[strings.LastIndex(s, "/")+1:]
	switch base {
	case "redis-cli", "curl":
		return true
	}
	if _, ok := attachedPasswordTools[base]; ok {
		return true
	}
	return isCommandPrefix(base)
}

func isAssignment(arg string) bool {
	name, _, ok := strings.Cut(arg, "=")
	return ok && assignmentNamePattern.MatchString(name)
}

// Shell keywords and tokens that introduce a simple command in a compound
// statement without consuming command position.
var shellControlKeywords = map[string]struct{}{
	"if":    {},
	"then":  {},
	"elif":  {},
	"else":  {},
	"while": {},
	"until": {},
	"do":    {},
	"!":     {},
	"{":     {},
	"(":     {},
}

// redactShell masks secrets in a shell script, word by word, so that quoted
// values with spaces or escaped quotes are masked whole. The script passed to
// a -c flag, as in sh -c 'TOKEN=x && ./run', is redacted as a script itself.
func redactShell(script string) string {
	var state argState
	return redactShellState(script, &state)
}

// envSeparators are whitespace characters; GNU env -S does not split on ;, & or |.
const envSeparators = " \t\n"

func redactEnvSplit(s string, state *argState) string {
	return redactWords(s, envSeparators, state, false)
}

func redactShellState(script string, state *argState) string {
	return redactWords(script, shellSeparators, state, true)
}

func redactWords(script, seps string, state *argState, resetOnShellSep bool) string {
	script = redactURLPasswords(script)
	var b strings.Builder
	last := 0
	for _, span := range splitWords(script, seps) {
		// A new command in a list or pipeline starts fresh at command position.
		if resetOnShellSep && strings.ContainsAny(script[last:span[0]], ";&|\n") {
			*state = argState{}
		}
		raw := script[span[0]:span[1]]
		word := shellUnquote(raw)
		redacted := raw
		// An unspaced subshell opener such as "(mysql" keeps its "(" in the output
		// and passes the command name to command-position detection.
		opener := ""
		if !isQuoted(raw) && len(word) > 1 && word[0] == '(' {
			opener, word = word[:1], word[1:]
		}
		if !state.cmdSeen && state.wrapper == "" && !state.pendingWrapperArg {
			if _, ok := shellControlKeywords[word]; ok {
				b.WriteString(script[last:span[0]])
				b.WriteString(redacted)
				last = span[1]
				continue
			}
		}
		masked := state.step(word, isQuoted(raw))
		if masked != word {
			redacted = opener + masked
			if masked != redactedValue && isQuoted(raw) {
				redacted = raw[:1] + masked + raw[:1]
			}
		}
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

// shellWords splits script on unquoted separators and returns the byte span
// of each word. Quotes and backslash escapes are kept inside the word.
func shellWords(script string) [][2]int {
	return splitWords(script, shellSeparators)
}

func splitWords(script, seps string) [][2]int {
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
		case c == '\\':
			if start < 0 {
				start = i
			}
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case strings.IndexByte(seps, c) >= 0:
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

// shellUnquote removes the quoting from a shell word.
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
		case c == '\\' && i+1 < len(word):
			i++
			c = word[i]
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
			argv[i] = state.step(arg, false)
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
// secret, on the object itself and on its pod template.
func redactAnnotations(workload workloadinterface.IWorkload) {
	obj := workload.GetObject()
	paths := [][]string{{"metadata", "annotations"}}
	if podMetadata := workloadinterface.PodMetadata(workload.GetKind()); len(podMetadata) > 1 {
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
			}
		}
	}
}
