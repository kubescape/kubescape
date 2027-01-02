package opaprocessor

import (
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// fake is concatenated into fixtures so the test source holds no
// credential-shaped literals for secret scanners to flag.
const fake = "fake"

func TestRedactArg(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"--db-password=" + fake, "--db-password=XXXXXX"},
		{"--password=" + fake + " beta", "--password=XXXXXX"},
		{"--api-key=" + fake, "--api-key=XXXXXX"},
		{"export AWS_SECRET_ACCESS_KEY=" + fake + " && ./run", "export AWS_SECRET_ACCESS_KEY=XXXXXX && ./run"},
		{`export TOKEN="` + fake + ` b" && ./run`, "export TOKEN=XXXXXX && ./run"},
		{`export TOKEN="` + fake + `\" b" && ./run`, "export TOKEN=XXXXXX && ./run"},
		{"exec server --password " + fake + " --port 80", "exec server --password XXXXXX --port 80"},
		{`exec server --password "` + fake + ` 2"`, "exec server --password XXXXXX"},
		{"_API_TOKEN=" + fake, "_API_TOKEN=XXXXXX"},
		{"export _API_TOKEN=" + fake + " && ./run", "export _API_TOKEN=XXXXXX && ./run"},
		{"echo ok;API_TOKEN=" + fake, "echo ok;API_TOKEN=XXXXXX"},
		{"ok;API_TOKEN=" + fake, "ok;API_TOKEN=XXXXXX"},
		{"true&&API_TOKEN=" + fake + "|cat", "true&&API_TOKEN=XXXXXX|cat"},
		{`echo "a;b" 'c|d' && TOKEN=` + fake, `echo "a;b" 'c|d' && TOKEN=XXXXXX`},
		{"--redis-url=redis://:" + fake + "@redis:6379/0", "--redis-url=redis://:XXXXXX@redis:6379/0"},
		{"redis://:" + fake + "@redis:6379/0", "redis://:XXXXXX@redis:6379/0"},
		{"https://example.com/a?x=1&y=2", "https://example.com/a?x=1&y=2"},
		{"API_TOKEN=" + fake + " beta", "API_TOKEN=XXXXXX"},
		{"DB_HOST=db PASSWORD=" + fake, "DB_HOST=db PASSWORD=XXXXXX"},
		{"sh -c 'export TOKEN=" + fake + " && ./run'", "sh -c 'export TOKEN=XXXXXX && ./run'"},
		{`bash -c "curl -H 'Authorization: Bearer ` + fake + `' https://api"`, `bash -c "curl -H 'Authorization: XXXXXX' https://api"`},
		{"sh -c 'TOKEN=" + fake + " && /usr/bin/server --port 80'", "sh -c 'TOKEN=XXXXXX && /usr/bin/server --port 80'"},
		{"curl -H 'X_API_KEY: " + fake + "' https://api", "curl -H 'X_API_KEY: XXXXXX' https://api"},
		{"X_API_KEY: " + fake, "X_API_KEY: XXXXXX"},
		{"mongodb+srv://user:p&" + fake + "@host/db", "mongodb+srv://user:XXXXXX@host/db"},
		{"--mongo-uri=mongodb+srv://user:p&" + fake + "@host/db", "--mongo-uri=mongodb+srv://user:XXXXXX@host/db"},
		{"./run --db mongodb://user:p;" + fake + "|x@host/db && echo ok", "./run --db mongodb://user:XXXXXX@host/db && echo ok"},
		{`sh -c "server --password '-` + fake + `'"`, `sh -c "server --password XXXXXX"`},
		{`server --password "-` + fake + `" --port 80`, "server --password XXXXXX --port 80"},
		{"server --password --port 80", "server --password --port 80"},
		{"server --password -" + fake + " --port 80", "server --password XXXXXX --port 80"},
		{"server --password -1" + fake, "server --password XXXXXX"},
		{"app --connection-string -user:" + fake + "@tcp(db)/app", "app --connection-string XXXXXX"},
		{"server --password -v", "server --password -v"},
		{"server --password --port=80", "server --password --port=80"},
		{"server --password --token " + fake, "server --password --token XXXXXX"},
		{`server --token 'true'`, `server --token 'true'`},
		{"Authorization: Bearer " + fake, "Authorization: XXXXXX"},
		{"X-Api-Key: " + fake, "X-Api-Key: XXXXXX"},
		{"--header=Authorization: Basic " + fake, "--header=Authorization: XXXXXX"},
		{`curl -H "Authorization: Bearer ` + fake + `" https://api`, `curl -H "Authorization: XXXXXX" https://api`},
		{"--db-url=postgres://app:" + fake + "@db:5432/app", "--db-url=postgres://app:XXXXXX@db:5432/app"},
		{"postgres://app:" + fake + "@" + fake + "@db/app", "postgres://app:XXXXXX@db/app"},
		{"https://example.com:8443/path?a=b@c", "https://example.com:8443/path?a=b@c"},
		{"--token-auth-file=/etc/tokens.csv", "--token-auth-file=/etc/tokens.csv"},
		{"--service-account-private-key-file=/k.pem", "--service-account-private-key-file=/k.pem"},
		{"--tls-secret-name=ingress-tls", "--tls-secret-name=ingress-tls"},
		{"--enable-bootstrap-token-auth=true", "--enable-bootstrap-token-auth=true"},
		{"--anonymous-auth=false", "--anonymous-auth=false"},
		{"--port=8080", "--port=8080"},
		{"--password=", "--password="},
		{"Accept: application/json", "Accept: application/json"},
		{"echo hello world", "echo hello world"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactCommandLine(t *testing.T) {
	argv := []string{"server", "--password", fake, "--secret", "--verbose", "--port", "80", "--token=" + fake, "--enable-token-auth", "true"}
	redactCommandLine(argv)
	assert.Equal(t, []string{"server", "--password", "XXXXXX", "--secret", "--verbose", "--port", "80", "--token=XXXXXX", "--enable-token-auth", "true"}, argv)
}

func TestRedactCommandLine_DashPrefixedValue(t *testing.T) {
	argv := []string{"server", "--password", "-" + fake, "--secret", "--debug", "--token", "-v"}
	redactCommandLine(argv)
	assert.Equal(t, []string{"server", "--password", "XXXXXX", "--secret", "--debug", "--token", "-v"}, argv)
}

func TestRedactCommandLine_FlagValueSpansCommandAndArgs(t *testing.T) {
	command := []string{"server", "--password"}
	args := []string{fake, "--port", "80"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"server", "--password"}, command)
	assert.Equal(t, []string{"XXXXXX", "--port", "80"}, args)
}

func TestRedactCommandLine_RequiredValueSpansCommandAndArgs(t *testing.T) {
	command := []string{"redis-server", "--requirepass"}
	args := []string{"--" + fake, "--port", "6380"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"redis-server", "--requirepass"}, command)
	assert.Equal(t, []string{"XXXXXX", "--port", "6380"}, args)
}

// keytool reads the word after each password option as the password, even
// when it looks like an option. Option names are joined at run time so secret
// scanners don't read the fixtures as keystore passwords.
func TestRedact_KeytoolRequiredValues(t *testing.T) {
	for _, name := range []string{"storepass", "keypass", "srcstorepass", "deststorepass", "srckeypass", "destkeypass"} {
		flag := "-" + name
		argv := []string{"keytool", "-list", flag, "--" + fake + "123", "-keystore", "/ks"}
		redactCommandLine(argv)
		assert.Equal(t, []string{"keytool", "-list", flag, redactedValue, "-keystore", "/ks"}, argv, name)
		assert.Equal(t, "keytool -list "+flag+" "+redactedValue+" -keystore /ks", redactArg("keytool -list "+flag+" --"+fake+"123 -keystore /ks"), name)
		// With no value before the end of the command, the next command stays.
		assert.Equal(t, "keytool -list "+flag+"; echo ready", redactArg("keytool -list "+flag+"; echo ready"), name)
	}
}

func TestRedactArg_EscapedSeparatorDoesNotLeak(t *testing.T) {
	got := redactArg(`echo e\;TOKEN=` + fake)
	assert.NotContains(t, got, fake)
}

func TestRedactCommandLine_ScriptStartingWithAssignment(t *testing.T) {
	command := []string{"/bin/sh", "-ec"}
	args := []string{"TOKEN=" + fake + " && /usr/bin/server --port 80"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"TOKEN=XXXXXX && /usr/bin/server --port 80"}, args)

	direct := []string{"/usr/bin/server", "API_TOKEN=" + fake + " beta"}
	redactCommandLine(direct)
	assert.Equal(t, []string{"/usr/bin/server", "API_TOKEN=XXXXXX"}, direct)
}

func TestIsScriptFlag(t *testing.T) {
	for _, word := range []string{"-c", "-ec", "-lc", "-xec"} {
		assert.True(t, isScriptFlag(word), word)
	}
	for _, word := range []string{"c", "-", "--c", "--exec", "-Dfoo=abc", "-C", "-cx"} {
		assert.False(t, isScriptFlag(word), word)
	}
}

func TestRedactCommandLine_NestedScript(t *testing.T) {
	argv := []string{"sh", "-c", "su app -c 'export TOKEN=" + fake + " && ./run'"}
	redactCommandLine(argv)
	assert.Equal(t, []string{"sh", "-c", "su app -c 'export TOKEN=XXXXXX && ./run'"}, argv)
}

func TestRedactCommandLine_GitConfigHeader(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{
			[]string{"sh", "-c", "git -c http.extraheader='Authorization: Bearer " + fake + "' clone https://git.example.com/app.git"},
			[]string{"sh", "-c", "git -c http.extraheader=Authorization: XXXXXX clone https://git.example.com/app.git"},
		},
		// The image's entrypoint is git, and the key is scoped to a URL.
		{
			[]string{"-c", "http.https://git.example.com/.extraheader=AUTHORIZATION: basic " + fake, "fetch", "origin"},
			[]string{"-c", "http.https://git.example.com/.extraheader=AUTHORIZATION: XXXXXX", "fetch", "origin"},
		},
		{
			[]string{"git", "-c", "user.name=ci", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"git", "-c", "user.name=ci", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		// A ; in the URL is part of the key, and so is a space after git.
		{
			[]string{"git", "-c", "http.https://git.example.com/a;b/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"git", "-c", "http.https://git.example.com/a;b/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"git", "-c", "http.https://git.example.com/a b/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"git", "-c", "http.https://git.example.com/a b/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		// The image's entrypoint is git, also with an option value such as
		// -C's directory before -c, and with a space or %20 in the URL.
		{
			[]string{"-c", "user.name=ci", "-C", "/workspace", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"-c", "user.name=ci", "-C", "/workspace", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"-c", "http.https://git.example.com/a b/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"-c", "http.https://git.example.com/a b/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"-c", "http.https://git.example.com/a%20b/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"-c", "http.https://git.example.com/a%20b/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"sh", "-c", "sudo git -c 'http.https://git.example.com/a b/.extraheader=Authorization: Bearer " + fake + "' fetch"},
			[]string{"sh", "-c", "sudo git -c 'http.https://git.example.com/a b/.extraheader=Authorization: XXXXXX' fetch"},
		},
		// Other git -c values, and scripts that start with an assignment, are
		// read as before.
		{
			[]string{"git", "-c", "http.extraheader=Accept: text/plain", "fetch"},
			[]string{"git", "-c", "http.extraheader=Accept: text/plain", "fetch"},
		},
		{
			[]string{"sh", "-c", "MODE=prod ./run --token " + fake},
			[]string{"sh", "-c", "MODE=prod ./run --token XXXXXX"},
		},
		{
			[]string{"sh", "-c", "MODE=Authorization: ./run --token " + fake},
			[]string{"sh", "-c", "MODE=Authorization: ./run --token XXXXXX"},
		},
		{
			[]string{"sh", "-c", "./run=Authorization: --token " + fake},
			[]string{"sh", "-c", "./run=Authorization: --token XXXXXX"},
		},
		{
			[]string{"sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		// When git is only a wrapper option operand or non-command argument,
		// the later shell command keeps its script evidence while still masking
		// secrets; an args-only entrypoint without a command name still masks
		// both forms.
		{
			[]string{"sudo", "-u", "git", "sh", "-c", "x. --token " + fake + " a.b=Authorization: x"},
			[]string{"sudo", "-u", "git", "sh", "-c", "x. --token XXXXXX a.b=Authorization: x"},
		},
		{
			[]string{"-c", "x. --token " + fake + " a.b=Authorization: x"},
			[]string{"-c", "x. --token XXXXXX a.b=Authorization: XXXXXX"},
		},
		{
			[]string{"env", "-u", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"env", "-u", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"env", "--unset", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"env", "--unset", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"env", "-iu", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"env", "-iu", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"sudo", "-u", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"sudo", "-u", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"sudo", "-u", "root", "env", "-u", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"sudo", "-u", "root", "env", "-u", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"exec", "-a", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"exec", "-a", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"xargs", "-I", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"xargs", "-I", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"sshpass", "-p", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"sshpass", "-p", "XXXXXX", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"timeout", "30", "env", "-u", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"timeout", "30", "env", "-u", "git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"chroot", "/git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"chroot", "/git", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"chroot", "--userspec", "git", "/mnt/sys", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"chroot", "--userspec", "git", "/mnt/sys", "sh", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"env", "-u", "git", "mytool", "-c", "a.b=Authorization: --token " + fake},
			[]string{"env", "-u", "git", "mytool", "-c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"env", "-S", "env -u git sh -c", "a.b=Authorization: --token " + fake},
			[]string{"env", "-S", "env -u git sh -c", "a.b=Authorization: --token XXXXXX"},
		},
		{
			[]string{"sh", "-c", "env -u git sh -c 'a.b=Authorization: --token " + fake + "'"},
			[]string{"sh", "-c", "env -u git sh -c 'a.b=Authorization: --token XXXXXX'"},
		},
		// Wrapped Git invocations (known, unknown, optional-arg flags, env -S,
		// shell groups) and args-only Git entrypoints still redact secret
		// headers in -c config values.
		{
			[]string{"env", "-u", "VAR", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-u", "VAR", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-i", "-u", "VAR", "FOO=bar", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-i", "-u", "VAR", "FOO=bar", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-u", "VAR", "--", "/usr/bin/git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-u", "VAR", "--", "/usr/bin/git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "--ignore-signal", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "--ignore-signal", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "--block-signal", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "--block-signal", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "--default-signal", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "--default-signal", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-S", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", "git -c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-S", "git -c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "--split-string=git -c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "--split-string=git -c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", `git -c "http.extraheader=Authorization:\_Bearer\_abc;` + fake + `" fetch`},
			[]string{"env", "-S", `git -c "http.extraheader=Authorization: XXXXXX" fetch`},
		},
		{
			[]string{"env", `-Sgit -c "http.extraheader=Authorization:\_Bearer\_abc;` + fake + `" fetch`},
			[]string{"env", `-Sgit -c "http.extraheader=Authorization: XXXXXX" fetch`},
		},
		{
			[]string{"env", `--split-string=git -c "http.extraheader=Authorization:\_Bearer\_abc;` + fake + `" fetch`},
			[]string{"env", `--split-string=git -c "http.extraheader=Authorization: XXXXXX" fetch`},
		},
		// Unquoted \_ separates arguments in GNU env -S, while double-quoted \_
		// inserts a literal space inside the same argument.
		{
			[]string{"env", "-S", `git\_-c\_"http.extraheader=Authorization: Bearer ` + fake + `"`},
			[]string{"env", "-S", `git\_-c\_"http.extraheader=Authorization: XXXXXX"`},
		},
		{
			[]string{"env", `-Sgit\_-c\_"http.extraheader=Authorization: Bearer ` + fake + `"`},
			[]string{"env", `-Sgit\_-c\_"http.extraheader=Authorization: XXXXXX"`},
		},
		{
			[]string{"env", `--split-string=git\_-c\_"http.extraheader=Authorization: Bearer ` + fake + `"`},
			[]string{"env", `--split-string=git\_-c\_"http.extraheader=Authorization: XXXXXX"`},
		},
		{
			[]string{"env", "-S", `git\_-c\_"http.extraheader=Authorization:\_Bearer\_abc;` + fake + `"\_fetch`},
			[]string{"env", "-S", `git\_-c\_"http.extraheader=Authorization: XXXXXX"\_fetch`},
		},
		// Git expanded via env -S / -Sgit / --split-string=git confirms Git
		// ownership so a later shell-named Git alias does not clear Git state.
		{
			[]string{"env", "-S", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-S", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-Sgit", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-Sgit", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "--split-string=git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "--split-string=git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", "git -c alias.sh=!git sh -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch"},
			[]string{"env", "-S", "git -c alias.sh=!git sh -c 'http.extraheader=Authorization: XXXXXX' fetch"},
		},
		// env -S payloads starting with env options still track wrapper
		// ownership and keep ordinary wrapper operands opaque.
		{
			[]string{"env", "-S", "-i sh -c 'a.b=Authorization: --token " + fake + "'"},
			[]string{"env", "-S", "-i sh -c 'a.b=Authorization: --token XXXXXX'"},
		},
		{
			[]string{"env", "-S", "-u git sh -c 'a.b=Authorization: --token " + fake + "'"},
			[]string{"env", "-S", "-u git sh -c 'a.b=Authorization: --token XXXXXX'"},
		},
		{
			[]string{"env", "-S", "git -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch"},
			[]string{"env", "-S", "git -c 'http.extraheader=Authorization: XXXXXX' fetch"},
		},
		{
			[]string{"env", "-S", "env -u git sh -c 'a.b=Authorization: --token " + fake + "'"},
			[]string{"env", "-S", "env -u git sh -c 'a.b=Authorization: --token XXXXXX'"},
		},
		// GNU env -S treats \' and \\ as escape pairs inside single quotes;
		// an escaped quote stays in the header span while an escaped backslash
		// right before the closing quote still closes it.
		{
			[]string{"env", "-S", `git -c 'http.extraheader=Authorization: Bearer a\' ` + fake + `' fetch`},
			[]string{"env", "-S", `git -c 'http.extraheader=Authorization: XXXXXX' fetch`},
		},
		{
			[]string{"env", `--split-string=git -c 'http.extraheader=Authorization: Bearer a\' ` + fake + `' fetch`},
			[]string{"env", `--split-string=git -c 'http.extraheader=Authorization: XXXXXX' fetch`},
		},
		{
			[]string{"env", `-Sgit -c 'http.extraheader=Authorization: Bearer a\' ` + fake + `' fetch`},
			[]string{"env", `-Sgit -c 'http.extraheader=Authorization: XXXXXX' fetch`},
		},
		{
			[]string{"env", "-S", `git -c 'http.extraheader=Authorization: Bearer a\\' fetch`},
			[]string{"env", "-S", `git -c 'http.extraheader=Authorization: XXXXXX' fetch`},
		},
		{
			[]string{"env", `--split-string=git -c 'http.extraheader=Authorization: Bearer a\\' fetch`},
			[]string{"env", `--split-string=git -c 'http.extraheader=Authorization: XXXXXX' fetch`},
		},
		// env -S payloads must handle pendingUser via redactUserValue (so an
		// attached MySQL -p password after -E is masked even when curl appeared
		// earlier) and pendingProxy for scheme-less curl -x / --proxy operands.
		{
			[]string{"env", "-S", "kubectl exec -c curl pod -- mysql -E -p" + fake},
			[]string{"env", "-S", "kubectl exec -c curl pod -- mysql -E -pXXXXXX"},
		},
		{
			[]string{"env", "--split-string=kubectl exec -c curl pod -- mysql -E -p" + fake},
			[]string{"env", "--split-string=kubectl exec -c curl pod -- mysql -E -pXXXXXX"},
		},
		{
			[]string{"env", "-S", "curl -x alice:" + fake + "@proxy.example https://example.com"},
			[]string{"env", "-S", "curl -x alice:XXXXXX@proxy.example https://example.com"},
		},
		{
			[]string{"env", "-S", "curl --proxy alice:" + fake + "@proxy.example https://example.com"},
			[]string{"env", "-S", "curl --proxy alice:XXXXXX@proxy.example https://example.com"},
		},
		{
			[]string{"env", "-Scurl -x alice:" + fake + "@proxy.example https://example.com"},
			[]string{"env", "-Scurl -x alice:XXXXXX@proxy.example https://example.com"},
		},
		{
			[]string{"env", "--split-string=curl --proxy alice:" + fake + "@proxy.example https://example.com"},
			[]string{"env", "--split-string=curl --proxy alice:XXXXXX@proxy.example https://example.com"},
		},
		{
			[]string{"env", "-S", "curl -x 'alice:" + fake + ";extra@proxy.example' https://example.com"},
			[]string{"env", "-S", "curl -x 'alice:XXXXXX@proxy.example' https://example.com"},
		},
		// GNU env's unquoted \c terminator and word-start # comments stop
		// split-string parsing so trailing ignored options cannot consume the
		// following git command as an operand.
		{
			[]string{"env", "-S", `-u FOO\c -u`, "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"env", "-S", `-u FOO\c -u`, "git", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		{
			[]string{"env", `-S-u FOO\c -u`, "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"env", `-S-u FOO\c -u`, "git", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		{
			[]string{"env", `--split-string=-u FOO\c -u`, "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"env", `--split-string=-u FOO\c -u`, "git", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		{
			[]string{"sh", "-c", `env -S '-u FOO\c -u' git -c 'http.extraheader=Authorization: Bearer ` + fake + `' --version`},
			[]string{"sh", "-c", `env -S '-u FOO\c -u' git -c 'http.extraheader=Authorization: XXXXXX' --version`},
		},
		{
			[]string{"sh", "-c", `env --split-string='-u FOO\c -u' git -c 'http.extraheader=Authorization: Bearer ` + fake + `' --version`},
			[]string{"sh", "-c", `env --split-string='-u FOO\c -u' git -c 'http.extraheader=Authorization: XXXXXX' --version`},
		},
		{
			[]string{"env", "-S", "-u FOO # -u", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"env", "-S", "-u FOO # -u", "git", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		// GNU env decodes control-character escapes (\t, \n, \f, \r, \v)
		// outside single quotes while keeping them literal inside single quotes.
		{
			[]string{"env", "-S", `/bin/sh -c tool\t--password\t` + fake},
			[]string{"env", "-S", "/bin/sh -c tool\t--password\tXXXXXX"},
		},
		{
			[]string{"env", "-S", `/bin/sh -c "tool\t--password\t` + fake + `"`},
			[]string{"env", "-S", "/bin/sh -c \"tool\t--password\tXXXXXX\""},
		},
		{
			[]string{"env", "-S", `/bin/sh -c 'tool\t--password\t` + fake + `'`},
			[]string{"env", "-S", `/bin/sh -c 'tool\t--password\t` + fake + `'`},
		},
		{
			[]string{"env", "-S", `/bin/sh -c echo\nhi\t--password\t` + fake},
			[]string{"env", "-S", "/bin/sh -c echo\nhi\t--password\tXXXXXX"},
		},
		{
			[]string{"sh", "-c", `env -S '/bin/sh -c tool\t--password\t` + fake + `'`},
			[]string{"sh", "-c", "env -S '/bin/sh -c tool\t--password\tXXXXXX'"},
		},
		// Nested env -S payloads must expand in both outer command state and
		// inner payload redaction state.
		{
			[]string{"env", "-S", "git -c", "http.https://git.example.com/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-S", "git -c", "http.https://git.example.com/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", "env -S 'git -c'", "http.https://git.example.com/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-S", "env -S 'git -c'", "http.https://git.example.com/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", "env --split-string='git -c'", "http.https://git.example.com/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-S", "env --split-string='git -c'", "http.https://git.example.com/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-S", `env -S "git -c 'http.extraheader=Authorization: Bearer ` + fake + `' fetch"`},
			[]string{"env", "-S", `env -S "git -c 'http.extraheader=Authorization: XXXXXX' fetch"`},
		},
		{
			[]string{"env", "-S", `env -S 'git -c' 'http.https://git.example.com/.extraheader=Authorization: Bearer ` + fake + `' fetch`},
			[]string{"env", "-S", `env -S 'git -c' 'http.https://git.example.com/.extraheader=Authorization: XXXXXX' fetch`},
		},
		{
			[]string{"sudo", "-u", "git", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"sudo", "-u", "git", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"sudo", "-u", "root", "env", "-u", "VAR", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"sudo", "-u", "root", "env", "-u", "VAR", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"nice", "-n", "10", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"nice", "-n", "10", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"timeout", "-k", "5", "30", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"timeout", "-k", "5", "30", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		// timeout's required duration and chroot's required NEWROOT must not
		// consume wrapper provenance, and shell-named Git aliases remain masked.
		{
			[]string{"timeout", "30", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"timeout", "30", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		{
			[]string{"timeout", "-k", "5", "--signal=TERM", "30s", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"timeout", "-k", "5", "--signal=TERM", "30s", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		{
			[]string{"timeout", "--", "30", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"timeout", "--", "30", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		{
			[]string{"chroot", "/mnt/sys", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "--version"},
			[]string{"chroot", "/mnt/sys", "git", "-c", "alias.sh=!git", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "--version"},
		},
		// Wrapper names appearing as non-wrapper arguments must not activate
		// positional-operand skipping and swallow a following git command.
		{
			[]string{"docker", "run", "--name", "timeout", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"docker", "run", "--name", "timeout", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"docker", "run", "--name", "chroot", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"docker", "run", "--name", "chroot", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"/usr/bin/time", "-o", "/tmp/stats", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"/usr/bin/time", "-o", "/tmp/stats", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"xargs", "--replace", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"xargs", "--replace", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"xargs", "-eS", "/usr/bin/git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"xargs", "-eS", "/usr/bin/git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"xargs", "-iI", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"xargs", "-iI", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"xargs", "-0eS", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"xargs", "-0eS", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"xargs", "-l1", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"xargs", "-l1", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"xargs", "--process-slot-var", "SLOT", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"xargs", "--process-slot-var", "SLOT", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"unbuffer", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"unbuffer", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"unbuffer", "-p", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"unbuffer", "-p", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"setsid", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"setsid", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"ionice", "-c", "3", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"ionice", "-c", "3", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"kubectl", "exec", "pod", "-c", "app", "--", "git", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"kubectl", "exec", "pod", "-c", "app", "--", "git", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"git", "-C", "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"git", "-C", "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"env", "-u", "VAR", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"env", "-u", "VAR", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		// Unknown/ambiguous wrappers fail closed and preserve Git header
		// masking across shell-named Git aliases.
		{
			[]string{"unbuffer", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"unbuffer", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"unbuffer", "-p", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"unbuffer", "-p", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"setsid", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"setsid", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"kubectl", "exec", "pod", "-c", "app", "--", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"kubectl", "exec", "pod", "-c", "app", "--", "git", "-c", `alias.sh=!git "$@"`, "sh", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"unbuffer", "-u", "git", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"unbuffer", "-u", "git", "sh", "-c", "a.b=Authorization: XXXXXX"},
		},
		{
			[]string{"kubectl", "exec", "pod", "-c", "git", "--", "sh", "-c", "a.b=Authorization: --token " + fake},
			[]string{"kubectl", "exec", "pod", "-c", "git", "--", "sh", "-c", "a.b=Authorization: XXXXXX"},
		},
		{
			[]string{"sh", "-c", "env -u VAR git -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch"},
			[]string{"sh", "-c", "env -u VAR git -c 'http.extraheader=Authorization: XXXXXX' fetch"},
		},
		{
			[]string{"sh", "-c", "if env -u VAR git -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch; then echo ok; fi"},
			[]string{"sh", "-c", "if env -u VAR git -c 'http.extraheader=Authorization: XXXXXX' fetch; then echo ok; fi"},
		},
		{
			[]string{"sh", "-c", "( git -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch )"},
			[]string{"sh", "-c", "( git -c 'http.extraheader=Authorization: XXXXXX' fetch )"},
		},
		{
			[]string{"sh", "-c", "(git -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch)"},
			[]string{"sh", "-c", "(git -c 'http.extraheader=Authorization: XXXXXX' fetch)"},
		},
		{
			[]string{"sh", "-c", "{ git -c 'http.extraheader=Authorization: Bearer " + fake + "' fetch; }"},
			[]string{"sh", "-c", "{ git -c 'http.extraheader=Authorization: XXXXXX' fetch; }"},
		},
		{
			[]string{"FOO=bar", "-c", "http.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"FOO=bar", "-c", "http.extraheader=Authorization: XXXXXX", "fetch"},
		},
		// An = inside a URL password does not end a key.
		{
			[]string{"wget", "-c", "https://user:" + fake + ".part=Authorization:x@example.com/file"},
			[]string{"wget", "-c", "https://user:XXXXXX@example.com/file"},
		},
		// A URL password in the key, and a client's own password flag after
		// its -c, are still masked.
		{
			[]string{"git", "-c", "http.https://user:" + fake + "@git.example.com/.extraheader=Authorization: Bearer " + fake, "fetch"},
			[]string{"git", "-c", "http.https://user:XXXXXX@git.example.com/.extraheader=Authorization: XXXXXX", "fetch"},
		},
		{
			[]string{"mysql", "-c", "-p" + fake + "=Authorization: x", "db"},
			[]string{"mysql", "-c", "-pXXXXXX", "db"},
		},
	} {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}
}

// Words that only look like curl's flags, or only name curl, stay as written,
// while a real curl command in the same place is still masked.
func TestRedactCommandLine_CurlLookalikes(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"kubectl", "exec", "-c", "curl", "pod", "--", "rsync", "-sU", "a:b", "host"}, []string{"kubectl", "exec", "-c", "curl", "pod", "--", "rsync", "-sU", "a:b", "host"}},
		{[]string{"kubectl", "-n", "curl", "exec", "pod", "--", "rsync", "-sU", "a:b"}, []string{"kubectl", "-n", "curl", "exec", "pod", "--", "rsync", "-sU", "a:b"}},
		{[]string{"kubectl", "exec", "curl", "--", "rsync", "-sU", "a:b"}, []string{"kubectl", "exec", "curl", "--", "rsync", "-sU", "a:b"}},
		{[]string{"curl", "-o", "-sEreport:v2", "http://x"}, []string{"curl", "-o", "-sEreport:v2", "http://x"}},
		{[]string{"curl", "-so", "-uout:v2", "http://x"}, []string{"curl", "-so", "-uout:v2", "http://x"}},
		{[]string{"kubectl", "exec", "pod", "--", "curl", "-o", "-sEreport:v2", "http://x"}, []string{"kubectl", "exec", "pod", "--", "curl", "-o", "-sEreport:v2", "http://x"}},
		{[]string{"curl", "-u", "-busername=team", "http://x"}, []string{"curl", "-u", "-busername=team", "http://x"}},
		{[]string{"curl", "--silent", "--location", "-o", "-sEreport:v2", "http://x"}, []string{"curl", "--silent", "--location", "-o", "-sEreport:v2", "http://x"}},
		{[]string{"curl", "--header", "-o", "-ua:" + fake}, []string{"curl", "--header", "-o", "-ua:XXXXXX"}},
		{[]string{"kubectl", "exec", "-c", "curl", "pod", "--", "curl", "-u", "a:" + fake}, []string{"kubectl", "exec", "-c", "curl", "pod", "--", "curl", "-u", "a:XXXXXX"}},
		{[]string{"kubectl", "exec", "-c", "curl", "pod", "curl", "-u", "a:" + fake}, []string{"kubectl", "exec", "-c", "curl", "pod", "curl", "-u", "a:XXXXXX"}},
		{[]string{"kubectl", "exec", "pod", "sudo", "-n", "curl", "-u", "a:" + fake}, []string{"kubectl", "exec", "pod", "sudo", "-n", "curl", "-u", "a:XXXXXX"}},
		{[]string{"curl", "-o", "out", "-u", "a:" + fake}, []string{"curl", "-o", "out", "-u", "a:XXXXXX"}},
		{[]string{"curl", "--output", "-o", "-u", "a:" + fake}, []string{"curl", "--output", "-o", "-u", "a:XXXXXX"}},
		// Here -o or -u is the value of the flag before it.
		{[]string{"curl", "-d", "-o", "-u", "a:" + fake}, []string{"curl", "-d", "-o", "-u", "a:XXXXXX"}},
		{[]string{"curl", "-H", "-o", "-ua:" + fake}, []string{"curl", "-H", "-o", "-ua:XXXXXX"}},
		{[]string{"curl", "-d", "-u", "-bsid=" + fake}, []string{"curl", "-d", "-u", "-bXXXXXX"}},
		// Behind a wrapper option the -o may belong to another program.
		{[]string{"sudo", "-u", "curl", "tool", "-o", "-ua:" + fake}, []string{"sudo", "-u", "curl", "tool", "-o", "-ua:XXXXXX"}},
		{[]string{"kubectl", "--context=x", "exec", "-it", "curl", "-c", "curl", "--", "rsync", "-sU", "a:b"}, []string{"kubectl", "--context=x", "exec", "-it", "curl", "-c", "curl", "--", "rsync", "-sU", "a:b"}},
		// Here the first -- is the value of --context, and curl is the pod.
		{[]string{"kubectl", "--context", "--", "exec", "curl", "--", "mysql", "-E", "-p" + fake}, []string{"kubectl", "--context", "--", "exec", "curl", "--", "mysql", "-E", "-pXXXXXX"}},
		{[]string{"kubectl", "exec", "--context", "--", "curl", "--", "mysql", "-E", "-p" + fake}, []string{"kubectl", "exec", "--context", "--", "curl", "--", "mysql", "-E", "-pXXXXXX"}},
		// The command run in the container is not certain, so mysql counts.
		{[]string{"kubectl", "--unknown", "--", "exec", "curl", "--", "mysql", "-E", "-p" + fake}, []string{"kubectl", "--unknown", "--", "exec", "curl", "--", "mysql", "-E", "-pXXXXXX"}},
		{[]string{"kubectl", "exec", "pod", "mysql", "--", "-p" + fake}, []string{"kubectl", "exec", "pod", "mysql", "--", "-pXXXXXX"}},
		{[]string{"kubectl", "run", "mysql", "--image=mysql", "--", "-p" + fake}, []string{"kubectl", "run", "mysql", "--image=mysql", "--", "-pXXXXXX"}},
		{[]string{"kubectl", "exec", "mysql", "--", "-p" + fake}, []string{"kubectl", "exec", "mysql", "--", "-pXXXXXX"}},
	} {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			script := strings.Join(tc.in, " ")
			assert.Equal(t, strings.Join(tc.want, " "), redactShellAt(script, 0), "as a shell script")
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}
}

// Shell syntax can make curl a name that is not run, or a word that looks like
// its flag something else. The masking for curl's own values must not relax then.
func TestRedactShell_CurlNotTheCommand(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"curl () { mysql -E -p" + fake + "; }; curl", "curl () { mysql -E -pXXXXXX; }; curl"},
		{"curl ( ) { mysql -E -p" + fake + "; }", "curl ( ) { mysql -E -pXXXXXX; }"},
		{"curl () ( mysql -E -p" + fake + " )", "curl () ( mysql -E -pXXXXXX )"},
		{"curl() { mysql -E -p" + fake + "; }", "curl() { mysql -E -pXXXXXX; }"},
		{"curl () if mysql -E -p" + fake + "; then :; fi", "curl () if mysql -E -pXXXXXX; then :; fi"},
		{"function curl { mysql -E -p" + fake + "; }", "function curl { mysql -E -pXXXXXX; }"},
		{"kubectl () { exec curl -- mysql -E -p" + fake + "; }", "kubectl () { exec curl -- mysql -E -pXXXXXX; }"},
		{"case $1 in\ncurl ) mysql -E -p" + fake + " ;;\nesac", "case $1 in\ncurl ) mysql -E -pXXXXXX ;;\nesac"},
		{"curl > -o -ua:" + fake + " http://x", "curl > -o -ua:XXXXXX http://x"},
		{"curl $OPTS -o -ua:" + fake + " http://x", "curl $OPTS -o -ua:XXXXXX http://x"},
		{`curl() { mysql "$@"; }; curl -h mysql -E -p` + fake, `curl() { mysql "$@"; }; curl -h mysql -E -pXXXXXX`},
		{`RUN="mysql -h"; $RUN/curl -h mysql -E -p` + fake, `RUN="mysql -h"; $RUN/curl -h mysql -E -pXXXXXX`},
		{"$RUN/curl -o -ua:" + fake, "$RUN/curl -o -ua:XXXXXX"},
		{"kubectl exec -c curl --tty=true pod -- curl -o -sEreport:v2 http://x", "kubectl exec -c curl --tty=true pod -- curl -o -sEreport:v2 http://x"},
		// Once curl may be a function or an alias, its flags may be another
		// client's, also when that client is not named.
		{`curl() { smbclient "$@"; }; curl //server/share -W smbclient -E -Ubob%` + fake, `curl() { smbclient "$@"; }; curl //server/share -W smbclient -E -Ubob%XXXXXX`},
		{`curl() { mysql "$@"; }; curl -o mysql -p` + fake, `curl() { mysql "$@"; }; curl -o mysql -pXXXXXX`},
		{`curl () { "$@"; }; curl -o -ua:` + fake, `curl () { "$@"; }; curl -o -ua:XXXXXX`},
		{"function curl\n{ :; }\ncurl -o -ua:" + fake, "function curl\n{ :; }\ncurl -o -ua:XXXXXX"},
		{"alias curl=tool\ncurl -o -ua:" + fake, "alias curl=tool\ncurl -o -ua:XXXXXX"},
		// The declaration can be in evaluated or sourced code.
		{`eval "alias curl='curl -d'"` + "\ncurl -o -ua:" + fake, `eval "alias curl='curl -d'"` + "\ncurl -o -ua:XXXXXX"},
		{". ./lib.sh; curl -o -ua:" + fake, ". ./lib.sh; curl -o -ua:XXXXXX"},
		{"$INIT; curl -o -ua:" + fake, "$INIT; curl -o -ua:XXXXXX"},
		// So can code loaded in a group, after a shell word or at startup.
		{"(source ./lib.sh; curl -o -ua:" + fake + ")", "(source ./lib.sh; curl -o -ua:XXXXXX)"},
		{"(. ./lib.sh; curl -o -ua:" + fake + ")", "(. ./lib.sh; curl -o -ua:XXXXXX)"},
		{"(eval \"$X\"); curl -o -ua:" + fake, "(eval \"$X\"); curl -o -ua:XXXXXX"},
		{"case $1 in\na)source ./lib.sh;;\nesac\ncurl -o -ua:" + fake, "case $1 in\na)source ./lib.sh;;\nesac\ncurl -o -ua:XXXXXX"},
		{"INIT=.; ! \"$INIT\" ./lib.sh; curl -o -ua:" + fake, "INIT=.; ! \"$INIT\" ./lib.sh; curl -o -ua:XXXXXX"},
		{"if true; then $INIT ./lib.sh; fi; curl -o -ua:" + fake, "if true; then $INIT ./lib.sh; fi; curl -o -ua:XXXXXX"},
		{"builtin $INIT ./lib.sh; curl -o -ua:" + fake, "builtin $INIT ./lib.sh; curl -o -ua:XXXXXX"},
		{"case $1 in\na) $INIT ./lib.sh ;;\nesac\ncurl -o -ua:" + fake, "case $1 in\na) $INIT ./lib.sh ;;\nesac\ncurl -o -ua:XXXXXX"},
		{">/dev/null $INIT ./lib.sh; curl -o -ua:" + fake, ">/dev/null $INIT ./lib.sh; curl -o -ua:XXXXXX"},
		{"BASH_ENV=./lib.sh bash -c 'curl -o -ua:" + fake + "'", "BASH_ENV=./lib.sh bash -c 'curl -o -ua:XXXXXX'"},
		{"export BASH_ENV=./lib.sh; bash -c 'curl -o -ua:" + fake + "'", "export BASH_ENV=./lib.sh; bash -c 'curl -o -ua:XXXXXX'"},
		{"bash --rcfile ./lib.sh -ic 'curl -o -ua:" + fake + "'", "bash --rcfile ./lib.sh -ic 'curl -o -ua:XXXXXX'"},
		{"bash --init-file=./lib.sh -ic 'curl -o -ua:" + fake + "'", "bash --init-file=./lib.sh -ic 'curl -o -ua:XXXXXX'"},
		// Scripts inside the script run with what it declared.
		{`curl () { command curl -d "$@"; }; echo $(curl -o -ua:` + fake + ")", `curl () { command curl -d "$@"; }; echo $(curl -o -ua:XXXXXX)`},
		{`curl () { command curl -d "$@"; }; echo ` + "`curl -o -ua:" + fake + "`", `curl () { command curl -d "$@"; }; echo ` + "`curl -o -ua:XXXXXX`"},
		{`curl () { command curl -d "$@"; }; export -f curl; bash -c 'curl -o -ua:` + fake + "'", `curl () { command curl -d "$@"; }; export -f curl; bash -c 'curl -o -ua:XXXXXX'`},
		// env -S runs its words as a command, so they inherit the same.
		{`curl () { command curl -d "$@"; }; export -f curl; env -S "bash -c 'curl -o -ua:` + fake + `'"`, `curl () { command curl -d "$@"; }; export -f curl; env -S "bash -c 'curl -o -ua:XXXXXX'"`},
		{`BASH_ENV=./lib.sh env -S "bash -c 'curl -o -ua:` + fake + `'"`, `BASH_ENV=./lib.sh env -S "bash -c 'curl -o -ua:XXXXXX'"`},
		// Another client is named without a declaration in the script.
		{"curl //server/share -W smbclient -E -Ubob%" + fake, "curl //server/share -W smbclient -E -Ubob%XXXXXX"},
		{"curl -o mysql -p" + fake, "curl -o mysql -pXXXXXX"},
		// An earlier word can expand to a flag that takes the next one.
		{`OPTS="out -H"; curl -o $OPTS -o -ua:` + fake, `OPTS="out -H"; curl -o $OPTS -o -ua:XXXXXX`},
		{"curl {x,-d} -o -ua:" + fake, "curl {x,-d} -o -ua:XXXXXX"},
		{"curl {x,-d} -u -bsid=" + fake, "curl {x,-d} -u -bXXXXXX"},
		{"curl * -o -ua:" + fake, "curl * -o -ua:XXXXXX"},
		// The curl after the redirection is a file, and -o is the data.
		{"curl -d &> curl -o -ua:" + fake, "curl -d &> curl -o -ua:XXXXXX"},
		{"curl -d >& curl -o -ua:" + fake, "curl -d >& curl -o -ua:XXXXXX"},
		{"curl -d >| curl -u -bsid=" + fake, "curl -d >| curl -u -bXXXXXX"},
		// The command run in the container may be the curl named before it.
		{"kubectl exec -c curl pod -- $CMD -u a:" + fake, "kubectl exec -c curl pod -- $CMD -u a:XXXXXX"},
		{"kubectl exec -c curl pod -- env $CMD -u a:" + fake, "kubectl exec -c curl pod -- env $CMD -u a:XXXXXX"},
		// Expansions after the flags, and in another command, change nothing.
		{"echo $HOME; curl -o -sEreport:v2 -u -busername=team $URL", "echo $HOME; curl -o -sEreport:v2 -u -busername=team $URL"},
		// The file name of curl is no command.
		{"curl -o source http://a -o -sEreport:v2 http://x", "curl -o source http://a -o -sEreport:v2 http://x"},
		{"(cd /tmp); curl -o -sEreport:v2 http://x", "(cd /tmp); curl -o -sEreport:v2 http://x"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactShellAt(tc.in, 0))
			argv := []string{"sh", "-c", tc.in}
			redactCommandLine(argv)
			assert.Equal(t, []string{"sh", "-c", tc.want}, argv)
		})
	}
}

func TestRedactCommandLine_CurlHeader(t *testing.T) {
	argv := []string{"curl", "-H", "Authorization: Bearer " + fake, "-H", "X_API_KEY: " + fake, "--header", "Accept: text/plain", "https://api"}
	redactCommandLine(argv)
	assert.Equal(t, []string{"curl", "-H", "Authorization: XXXXXX", "-H", "X_API_KEY: XXXXXX", "--header", "Accept: text/plain", "https://api"}, argv)
}

func TestRemoveData_RedactsSecretsOutsideEnv(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name": "app",
			"annotations": map[string]any{
				"vault.example.com/token":              fake,
				"example.com/owner":                    "team-a",
				"vault.example.com/agent-inject-token": "true",
			},
		},
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{"db-password": fake},
				},
				"spec": map[string]any{
					"containers": []any{map[string]any{
						"name":    "app",
						"image":   "app:1",
						"command": []any{"server", "--password"},
						"args":    []any{fake, "--db-password=" + fake, "--anonymous-auth=false"},
						"livenessProbe": map[string]any{
							"httpGet": map[string]any{
								"path": "/healthz",
								"port": 8080,
								"httpHeaders": []any{
									map[string]any{"name": "Authorization", "value": "Bearer " + fake},
									map[string]any{"name": "Accept", "value": "application/json"},
								},
							},
						},
						"lifecycle": map[string]any{
							"preStop": map[string]any{
								"exec": map[string]any{"command": []any{"curl", "--token", fake}},
							},
							"postStart": map[string]any{
								"exec": map[string]any{"command": []any{"sh", "-c", "export API_TOKEN=" + fake + " && ./run"}},
							},
						},
					}},
				},
			},
		},
	}
	w := workloadinterface.NewWorkloadObj(obj)
	removeData(w)

	assert.Equal(t, "XXXXXX", w.GetAnnotations()["vault.example.com/token"])
	assert.Equal(t, "team-a", w.GetAnnotations()["example.com/owner"])
	assert.Equal(t, "true", w.GetAnnotations()["vault.example.com/agent-inject-token"])
	templateAnnotations, ok := workloadinterface.InspectMap(w.GetObject(), "spec", "template", "metadata", "annotations")
	require.True(t, ok)
	assert.Equal(t, "XXXXXX", templateAnnotations.(map[string]any)["db-password"])

	containers, err := w.GetContainers()
	require.NoError(t, err)
	require.Len(t, containers, 1)
	c := containers[0]
	assert.Equal(t, []string{"server", "--password"}, c.Command)
	assert.Equal(t, []string{"XXXXXX", "--db-password=XXXXXX", "--anonymous-auth=false"}, c.Args)
	assert.Equal(t, []string{"sh", "-c", "export API_TOKEN=XXXXXX && ./run"}, c.Lifecycle.PostStart.Exec.Command)
	assert.Equal(t, []corev1.HTTPHeader{
		{Name: "Authorization", Value: "XXXXXX"},
		{Name: "Accept", Value: "application/json"},
	}, c.LivenessProbe.HTTPGet.HTTPHeaders)
	assert.Equal(t, []string{"curl", "--token", "XXXXXX"}, c.Lifecycle.PreStop.Exec.Command)
}

func TestRemoveEphemeralContainersData_RedactsArgs(t *testing.T) {
	containers := []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
		Name: "debug",
		Args: []string{"--password=" + fake},
	}}}
	removeEphemeralContainersData(containers)
	assert.Equal(t, []string{"--password=XXXXXX"}, containers[0].Args)
}

// keytool flags are joined at run time, so secret scanners don't read the
// fixture as a real keystore password. changeit is keytool's default.
func TestRedactArg_KeytoolPasswords(t *testing.T) {
	for _, name := range []string{"storepass", "keypass"} {
		cmd := "keytool -importcert -keystore /ks -" + name + " "
		assert.Equal(t, cmd+redactedValue+" -file /c.pem", redactArg(cmd+"changeit -file /c.pem"), name)
	}
}

func TestRedactArg_CommonCredentialForms(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"git clone https://ghp_" + fake + "@github.com/org/repo.git", "git clone https://XXXXXX@github.com/org/repo.git"},
		{"https://" + fake + "@github.com/org/repo.git", "https://XXXXXX@github.com/org/repo.git"},
		{"mysql -uroot -p" + fake + " app", "mysql -uroot -pXXXXXX app"},
		{"sh -c 'mysql -uroot -p" + fake + " app'", "sh -c 'mysql -uroot -pXXXXXX app'"},
		{"mysqldump -p" + fake + " app > /backup/app.sql", "mysqldump -pXXXXXX app > /backup/app.sql"},
		{"redis-cli -a " + fake + " ping", "redis-cli -a XXXXXX ping"},
		{"curl -u admin:" + fake + " http://x", "curl -u admin:XXXXXX http://x"},
		{"curl --user=admin:" + fake + " http://x", "curl --user=admin:XXXXXX http://x"},
		{"curl -H'Authorization: Bearer " + fake + "' http://x", "curl -HAuthorization: XXXXXX http://x"},
		{"curl -sH'Authorization: Bearer " + fake + "' http://x", "curl -sHAuthorization: XXXXXX http://x"},
		{"curl -H'Cookie: a=" + fake + "' http://x", "curl -HCookie: XXXXXX http://x"},
		{"curl -x admin:" + fake + "@host:8080 http://x", "curl -x admin:XXXXXX@host:8080 http://x"},
		{"curl -xadmin:" + fake + "@host:8080 http://x", "curl -xadmin:XXXXXX@host:8080 http://x"},
		{"curl -sx admin:" + fake + "@host:8080 http://x", "curl -sx admin:XXXXXX@host:8080 http://x"},
		{"curl --proxy admin:" + fake + "@host:8080 http://x", "curl --proxy admin:XXXXXX@host:8080 http://x"},
		{"curl --proxy=admin:" + fake + "@host:8080 http://x", "curl --proxy=admin:XXXXXX@host:8080 http://x"},
		{"curl --preproxy admin:" + fake + "@host:8080 http://x", "curl --preproxy admin:XXXXXX@host:8080 http://x"},
		{"curl --proxy1.0 admin:" + fake + "@host:8080 http://x", "curl --proxy1.0 admin:XXXXXX@host:8080 http://x"},
		{"curl --socks4 admin:" + fake + "@host:8080 http://x", "curl --socks4 admin:XXXXXX@host:8080 http://x"},
		{"curl --socks4a admin:" + fake + "@host:8080 http://x", "curl --socks4a admin:XXXXXX@host:8080 http://x"},
		{"curl --socks5 admin:" + fake + "@host:8080 http://x", "curl --socks5 admin:XXXXXX@host:8080 http://x"},
		{"curl --socks5-hostname admin:" + fake + "@host:8080 http://x", "curl --socks5-hostname admin:XXXXXX@host:8080 http://x"},
		{"curl -x admin:p@" + fake + "@host http://x", "curl -x admin:XXXXXX@host http://x"},
		{"curl -x admin@host:8080 http://x", "curl -x admin@host:8080 http://x"},
		{"curl -x host:8080 http://x", "curl -x host:8080 http://x"},
		{"curl -sH 'Accept: text/plain' http://x", "curl -sH 'Accept: text/plain' http://x"},
		{"curl -H'Accept: text/plain' http://x", "curl -H'Accept: text/plain' http://x"},
		{"kubectl exec -c curl pod -- mysql -x -p" + fake, "kubectl exec -c curl pod -- mysql -x -pXXXXXX"},
		{"curl -su admin:" + fake + " http://x", "curl -su admin:XXXXXX http://x"},
		{"curl -sSu admin:" + fake + " http://x", "curl -sSu admin:XXXXXX http://x"},
		{"curl -fsSLu admin:" + fake + " http://x", "curl -fsSLu admin:XXXXXX http://x"},
		{"curl -ku admin:" + fake + " http://x", "curl -ku admin:XXXXXX http://x"},
		{"curl -suadmin:" + fake + " http://x", "curl -suadmin:XXXXXX http://x"},
		{"curl -U admin:" + fake + " http://x", "curl -U admin:XXXXXX http://x"},
		{"curl -sU admin:" + fake + " http://x", "curl -sU admin:XXXXXX http://x"},
		{"curl -Uadmin:" + fake + " http://x", "curl -Uadmin:XXXXXX http://x"},
		{"curl --proxy-user admin:" + fake + " http://x", "curl --proxy-user admin:XXXXXX http://x"},
		{"curl --proxy-user=admin:" + fake + " http://x", "curl --proxy-user=admin:XXXXXX http://x"},
		{"curl -E cert.pem:" + fake + " http://x", "curl -E cert.pem:XXXXXX http://x"},
		{"curl -sE cert.pem:" + fake + " http://x", "curl -sE cert.pem:XXXXXX http://x"},
		{"curl -Ecert.pem:" + fake + " http://x", "curl -Ecert.pem:XXXXXX http://x"},
		{"curl -sEcert.pem:" + fake + " http://x", "curl -sEcert.pem:XXXXXX http://x"},
		{"curl --cert cert.pem:" + fake + " http://x", "curl --cert cert.pem:XXXXXX http://x"},
		{"curl --cert=cert.pem:" + fake + " http://x", "curl --cert=cert.pem:XXXXXX http://x"},
		{"curl --proxy-cert cert.pem:" + fake + " http://x", "curl --proxy-cert cert.pem:XXXXXX http://x"},
		{"curl -sb session=" + fake + " http://x", "curl -sb XXXXXX http://x"},
		{"curl -sbsession=" + fake + " http://x", "curl -sbXXXXXX http://x"},
		{"curl -bsession=" + fake + " http://x", "curl -bXXXXXX http://x"},
		{"curl -kfsb session=" + fake + " http://x", "curl -kfsb XXXXXX http://x"},
		{"curl -so out.txt http://x", "curl -so out.txt http://x"},
		{"curl -sb cookies.txt http://x", "curl -sb cookies.txt http://x"},
		{"curl -sE cert.pem http://x", "curl -sE cert.pem http://x"},
		{"curl -oUreport:v2 http://x", "curl -oUreport:v2 http://x"},
		{"curl -s -X POST http://x", "curl -s -X POST http://x"},
		{"rsync -sU a:b host", "rsync -sU a:b host"},
		{"curl -su -alice:" + fake + " http://x", "curl -su -alice:XXXXXX http://x"},
		{"--pass=" + fake, "--pass=XXXXXX"},
		{"--pwd=" + fake, "--pwd=XXXXXX"},
		{"--passphrase=" + fake, "--passphrase=XXXXXX"},
		{"--auth=" + fake, "--auth=XXXXXX"},
		{"--bearer=" + fake, "--bearer=XXXXXX"},
		{"server --db-pass " + fake, "server --db-pass XXXXXX"},
		{"--header=X-Vault-Token: " + fake, "--header=X-Vault-Token: XXXXXX"},
		{"app --dsn root:" + fake + "@tcp(db:3306)/app", "app --dsn XXXXXX"},
		{"app --dsn=root:" + fake + "@tcp(db:3306)/app", "app --dsn=XXXXXX"},
		{"app -dsn root:" + fake + "@tcp(db:3306)/app", "app -dsn XXXXXX"},
		{"app --db-dsn root:" + fake + "@tcp(db)/app", "app --db-dsn XXXXXX"},
		{"sh -c 'app --dsn root:" + fake + "@tcp(db:3306)/app'", "sh -c 'app --dsn XXXXXX'"},
		{"app --data-source-name root:" + fake + "@tcp(db:3306)/app", "app --data-source-name XXXXXX"},
		{"app --data-source-name=root:" + fake + "@tcp(db:3306)/app", "app --data-source-name=XXXXXX"},
		{"app --data_source_name root:" + fake + "@tcp(db:3306)/app", "app --data_source_name XXXXXX"},
		{"sh -c 'app --data-source-name root:" + fake + "@tcp(db:3306)/app'", "sh -c 'app --data-source-name XXXXXX'"},
		{"redis-server --requirepass " + fake + " --masterauth " + fake, "redis-server --requirepass " + redactedValue + " --masterauth " + redactedValue},
		// Look-alikes that are not secrets stay as they are.
		{"--bypass=on", "--bypass=on"},
		{"--passthrough=yes", "--passthrough=yes"},
		{"--author=me", "--author=me"},
		{"--authorization-mode=Node,RBAC", "--authorization-mode=Node,RBAC"},
		{"--dsn-file=/etc/app/dsn", "--dsn-file=/etc/app/dsn"},
		{"--readSnapshot=latest", "--readSnapshot=latest"},
		{"--secret-name=db-creds", "--secret-name=db-creds"},
		{"--datasource-name=prometheus", "--datasource-name=prometheus"},
		{"--data-source-name-file=/etc/app/dsn", "--data-source-name-file=/etc/app/dsn"},
		{"https://github.com/org/repo.git", "https://github.com/org/repo.git"},
		{"ssh://git@github.com/org/repo.git", "ssh://git@github.com/org/repo.git"},
		{"ssh -p 2222 host", "ssh -p 2222 host"},
		{"mysql -uroot -p -P3306 app", "mysql -uroot -p -P3306 app"},
		{"grep -a pattern file", "grep -a pattern file"},
		{"curl -u admin http://x", "curl -u admin http://x"},
		{"echo ok; ls -pfoo", "echo ok; ls -pfoo"},
		{"mysql -uroot app; ls -pfoo", "mysql -uroot app; ls -pfoo"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactArg_ShellCommentWordBoundaries(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"hash after an escaped space", "mysql $(echo a\\ #) -p" + fake + " app", "mysql $(echo a\\ #) -pXXXXXX app"},
		{"hash after a backtick substitution", "mysql $(echo `:`#) -p" + fake + " app", "mysql $(echo `:`#) -pXXXXXX app"},
		{"hash after a word character", "mysql $(echo :#) -p" + fake + " app", "mysql $(echo :#) -pXXXXXX app"},
		{"hash after a parameter expansion space", "mysql -h $(echo ${h%% #*}) -p" + fake + " app", "mysql -h $(echo ${h%% #*}) -pXXXXXX app"},
		{"hash after a parameter expansion default", "mysql $(echo ${v:- #}) -p" + fake + " app", "mysql $(echo ${v:- #}) -pXXXXXX app"},
		{"hash in a nested substitution comment", "mysql $(echo ${v:-$(echo # don't\n:)}) -p" + fake + " app", "mysql $(echo ${v:-$(echo # don't\n:)}) -pXXXXXX app"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))

			argv := []string{"sh", "-c", tc.in}
			redactCommandLine(argv)
			assert.Equal(t, []string{"sh", "-c", tc.want}, argv)
		})
	}
}

func TestRedactArg_InlineJSON(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{`--config={"user":"app","password":"` + fake + `"}`, `--config={"user":"app","password":"XXXXXX"}`},
		{`{"api_key": "` + fake + `"}`, `{"api_key": "XXXXXX"}`},
		{`app --config '{"token":"` + fake + `"}'`, `app --config '{"token":"XXXXXX"}'`},
		// An escaped key is judged by its decoded name and kept as written.
		{`--config={"pass\u0077ord1":"` + fake + `"}`, `--config={"pass\u0077ord1":"XXXXXX"}`},
		// A value with spaces is masked whole, with its quotes kept.
		{`{"password":"hello TOKEN=` + fake + ` world"}`, `{"password":"XXXXXX"}`},
		// A closing quote is never read as an opening one.
		{`--config={"items":[":"],"password":"` + fake + `"}`, `--config={"items":[":"],"password":"XXXXXX"}`},
		{`--config={"":":","password":"` + fake + `"}`, `--config={"":":","password":"XXXXXX"}`},
		// A quoted boolean is a string, and may be the password itself.
		{`--config={"password":"true","token":"false"}`, `--config={"password":"XXXXXX","token":"XXXXXX"}`},
		// Keys that are not secrets, empty values and unquoted booleans stay.
		{`--config={"user":"app","password_file":"/etc/pw","enabled":"true"}`, `--config={"user":"app","password_file":"/etc/pw","enabled":"true"}`},
		{`--config={"password":"","token":false,"secret":true}`, `--config={"password":"","token":false,"secret":true}`},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}

	scripts := []struct {
		in, want string
	}{
		{`app --config '{"token":"hello TOKEN=` + fake + ` world"}'`, `app --config '{"token":"XXXXXX"}'`},
		// Compact JSON in a heredoc is one shell word.
		{"cat <<'EOF' > /etc/app.json\n{\"password\":\"" + fake + "\"}\nEOF\n./run", "cat <<'EOF' > /etc/app.json\n{\"password\":\"XXXXXX\"}\nEOF\n./run"},
		// Formatted JSON in a heredoc, where a key and its value are
		// separate words.
		{"cat <<'EOF' > /etc/app.json\n{\"password\": \"" + fake + "\"}\nEOF\n./run", "cat <<'EOF' > /etc/app.json\n{\"password\": \"XXXXXX\"}\nEOF\n./run"},
		{"cat <<EOF > /etc/app.json\n{\n  \"user\": \"app\",\n  \"api_key\" : \"" + fake + "\",\n  \"token\": \"hello " + fake + " world\"\n}\nEOF", "cat <<EOF > /etc/app.json\n{\n  \"user\": \"app\",\n  \"api_key\" : \"XXXXXX\",\n  \"token\": \"XXXXXX\"\n}\nEOF"},
		{"cat <<'EOF'\n{\"password\": \"" + fake + "1\",\"token\":\"" + fake + "2\"}\nEOF", "cat <<'EOF'\n{\"password\": \"XXXXXX\",\"token\":\"XXXXXX\"}\nEOF"},
		{"cat <<'123'\n{\"api.key\" :\"" + fake + "\"}\n123", "cat <<'123'\n{\"api.key\" :\"XXXXXX\"}\n123"},
		{"cat <<EOF > /etc/app.json\n{\"password_file\": \"/etc/pw\", \"password\": true}\nEOF", "cat <<EOF > /etc/app.json\n{\"password_file\": \"/etc/pw\", \"password\": true}\nEOF"},
		// Quotes in other shell text are never paired with JSON quotes.
		{"echo '\"'; cat <<'EOF' > /c.json\n{\"password\":\"" + fake + "\"}\nEOF", "echo '\"'; cat <<'EOF' > /c.json\n{\"password\":\"XXXXXX\"}\nEOF"},
		{`echo '"password":"'; ls /data; echo "done"`, `echo '"password":"'; ls /data; echo "done"`},
		// Text that only looks like JSON, or like a heredoc, must not hide a
		// client from the word pass.
		{`echo '{"token":"' && mysql -u root -p"` + fake + `" db`, `echo '{"token":"' && mysql -u root -pXXXXXX db`},
		{"cat <<'EOF-JSON'\n{}\nEOF-JSON\necho '\"api.key\":\"' && mysql -u root -p\"" + fake + "\" db", "cat <<'EOF-JSON'\n{}\nEOF-JSON\necho '\"api.key\":\"' && mysql -u root -pXXXXXX db"},
		{"echo '<<EOF'\necho '\"api.key\":\"' && mysql -u root -p\"" + fake + "\" db", "echo '<<EOF'\necho '\"api.key\":\"' && mysql -u root -pXXXXXX db"},
	}
	for _, tc := range scripts {
		t.Run(tc.in, func(t *testing.T) {
			cmd := []string{"sh", "-c", tc.in}
			redactCommandLine(cmd)
			assert.Equal(t, tc.want, cmd[2])
		})
	}
}

func TestRedactCommandLine_CommonCredentialForms(t *testing.T) {
	mysql := []string{"mysql", "-uroot", "-p" + fake, "app"}
	redis := []string{"/usr/local/bin/redis-cli", "-a", fake, "ping"}
	curl := []string{"curl", "-u", "admin:" + fake, "http://x"}
	dsn := []string{"app", "--dsn", "root:" + fake + "@tcp(db:3306)/app"}
	dataSourceName := []string{"app", "--data-source-name", "root:" + fake + "@tcp(db:3306)/app"}
	redisServer := []string{"redis-server", "--requirepass", fake, "--masterauth", fake}
	redactCommandLine(mysql)
	redactCommandLine(redis)
	redactCommandLine(curl)
	redactCommandLine(dsn)
	redactCommandLine(dataSourceName)
	redactCommandLine(redisServer)
	assert.Equal(t, []string{"mysql", "-uroot", "-pXXXXXX", "app"}, mysql)
	assert.Equal(t, []string{"/usr/local/bin/redis-cli", "-a", "XXXXXX", "ping"}, redis)
	assert.Equal(t, []string{"curl", "-u", "admin:XXXXXX", "http://x"}, curl)
	assert.Equal(t, []string{"app", "--dsn", "XXXXXX"}, dsn)
	assert.Equal(t, []string{"app", "--data-source-name", "XXXXXX"}, dataSourceName)
	assert.Equal(t, []string{"redis-server", "--requirepass", redactedValue, "--masterauth", redactedValue}, redisServer)
}

func TestRedactArg_ClientEdgeCases(t *testing.T) {
	// Joined at run time so secret scanners don't read the fixtures below as
	// redis passwords.
	requirepass := "redis-server --require" + "pass"
	masterauth := "redis-server --master" + "auth"
	tests := []struct {
		in, want string
	}{
		// A client name given as an option value does not switch the client.
		{"mysql -h curl -p" + fake + " app", "mysql -h curl -pXXXXXX app"},
		// An attached password ending in "pass" is not a flag that takes the next word.
		{"mysql -pdb-pass app", "mysql -pXXXXXX app"},
		{"sudo mysql -pdb-pass app", "sudo mysql -pXXXXXX app"},
		{"env mysql -pdb-pass app", "env mysql -pXXXXXX app"},
		// Values that start with '-' are still the value of -u and -a.
		{"curl -u -alice:" + fake + " http://x", "curl -u -alice:XXXXXX http://x"},
		{"redis-cli -a -" + fake + " ping", "redis-cli -a XXXXXX ping"},
		// The client is still found behind wrappers and shell keywords.
		{"sudo -u root mysql -p" + fake + " app", "sudo -u root mysql -pXXXXXX app"},
		{"env -i mysql -p" + fake + " app", "env -i mysql -pXXXXXX app"},
		{"kubectl exec pod -- mysql -p" + fake + " app", "kubectl exec pod -- mysql -pXXXXXX app"},
		{"if mysql -p" + fake + " app; then echo ok; fi", "if mysql -pXXXXXX app; then echo ok; fi"},
		{"exec -c mysql -p" + fake + " app", "exec -c mysql -pXXXXXX app"},
		{"nice -n 10 mysql -p" + fake + " app", "nice -n 10 mysql -pXXXXXX app"},
		{"xargs mysql -p" + fake, "xargs mysql -pXXXXXX"},
		// A client name given as a wrapper's option value does not hide the
		// client that runs after it.
		{"sudo -u mysql curl -u admin:" + fake + " http://x", "sudo -u mysql curl -u admin:XXXXXX http://x"},
		{"sudo -u curl mysql -p" + fake + " app", "sudo -u curl mysql -pXXXXXX app"},
		{"sudo -u curl -E mysql -p" + fake + " app", "sudo -u curl -E mysql -pXXXXXX app"},
		{"sudo -u curl -H mysql -p" + fake + " app", "sudo -u curl -H mysql -pXXXXXX app"},
		{"kubectl exec pod -c curl -- mysql -p" + fake + " app", "kubectl exec pod -c curl -- mysql -pXXXXXX app"},
		{"env -u curl -i mysql -p" + fake + " app", "env -u curl -i mysql -pXXXXXX app"},
		{"sudo -g curl -E mysql -p" + fake + " app", "sudo -g curl -E mysql -pXXXXXX app"},
		{"sudo -g mysql -E curl -u admin:" + fake + " http://x", "sudo -g mysql -E curl -u admin:XXXXXX http://x"},
		{"sudo -g mysql -E redis-cli -a " + fake + " ping", "sudo -g mysql -E redis-cli -a XXXXXX ping"},
		{"env -i mysql -h curl -p" + fake + " app", "env -i mysql -h curl -pXXXXXX app"},
		{"sudo -g mysql app -password " + fake, "sudo -g mysql app -pXXXXXX XXXXXX"},
		// A wrapper name that is only an argument doesn't make mysql the command.
		{"app sudo mysql -password " + fake, "app sudo mysql -pXXXXXX XXXXXX"},
		// A -u value without a password is still redacted like any argument.
		{"sudo -u curl app -u 'run --password " + fake + "'", "sudo -u curl app -u 'run --password XXXXXX'"},
		{"curl -u 'run --password " + fake + ":x' http://x", "curl -u 'run --password XXXXXX:XXXXXX' http://x"},
		{"mysql -u root curl -p" + fake, "mysql -u root curl -pXXXXXX"},
		{"kubectl exec -c curl pod -- mysql -NsE -p" + fake, "kubectl exec -c curl pod -- mysql -NsE -pXXXXXX"},
		{"kubectl exec -c curl pod -- mysql -E -p" + fake, "kubectl exec -c curl pod -- mysql -E -pXXXXXX"},
		{"kubectl exec -c curl pod -- mysql -U -p" + fake, "kubectl exec -c curl pod -- mysql -U -pXXXXXX"},
		{"sudo -u curl app -u --password=" + fake, "sudo -u curl app -u --password=XXXXXX"},
		{"sudo -u curl app -upstream-password=" + fake, "sudo -u curl app -upstream-password=XXXXXX"},
		{"curl -u foo=bar:" + fake + " http://x", "curl -u foo=bar:XXXXXX http://x"},
		{"sh -c 'MYSQL_HOST=h mysql -pdb-pass app'", "sh -c 'MYSQL_HOST=h mysql -pXXXXXX app'"},
		{"sh -c 'MYSQL_CLIENT=/usr/bin/mysql app -password " + fake + "'", "sh -c 'MYSQL_CLIENT=/usr/bin/mysql app -password XXXXXX'"},
		{"mysql app; sudo -g mysql app -password " + fake, "mysql app; sudo -g mysql app -pXXXXXX XXXXXX"},
		{"curl http://x; ls -ualice:b", "curl http://x; ls -ualice:b"},
		// A flag that ends its command has no value, so the next command stays.
		{"echo redis-cli -a; echo ready", "echo redis-cli -a; echo ready"},
		{"redis-cli -a; echo ready", "redis-cli -a; echo ready"},
		{"mysql -u root --password && ./migrate", "mysql -u root --password && ./migrate"},
		{"./run --token | tee out.log", "./run --token | tee out.log"},
		{"./run --password\necho ready", "./run --password\necho ready"},
		{"./run --password " + fake + "; echo ready", "./run --password XXXXXX; echo ready"},
		{"curl -d $( sudo mysql -p" + fake + " app ) http://x", "curl -d $( sudo mysql -pXXXXXX app ) http://x"},
		// An option that always takes a value masks the next word whatever it
		// looks like, since the program reads it as the password.
		{requirepass + " --" + fake + " --port 6380", requirepass + " XXXXXX --port 6380"},
		{requirepass + " true", requirepass + " XXXXXX"},
		{masterauth + " false --port 6380", masterauth + " XXXXXX --port 6380"},
		// Such an option with no value before the end of its command still
		// leaves the next command alone.
		{requirepass + "; echo ready", requirepass + "; echo ready"},
		{requirepass + " && ./run", requirepass + " && ./run"},
		// After a password-named flag, true or false is the password.
		{"server --password true --port 80", "server --password XXXXXX --port 80"},
		{"server --db-pass 'false'", "server --db-pass XXXXXX"},
		{"server --password=true", "server --password=XXXXXX"},
		{"export DB_PASSWORD=false && ./run", "export DB_PASSWORD=XXXXXX && ./run"},
		// A dash-prefixed word after --password may be the next flag.
		{"server --password -v", "server --password -v"},
		// Switches whose names contain a secret word keep their setting.
		{"server --enable-token-auth true", "server --enable-token-auth true"},
		{"server --anonymous-auth=false --token=true", "server --anonymous-auth=false --token=true"},
		{"mysqld --allow-empty-password=true --require-password=false", "mysqld --allow-empty-password=true --require-password=false"},
		{"server --no-password=true --skip-password false", "server --no-password=true --skip-password false"},
		// redis-server reads the word after --requirepass as its value even when
		// it is another option, so that word is masked too.
		{requirepass + " --port 6379", requirepass + " XXXXXX 6379"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactCommandLine_ClientEdgeCases(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{[]string{"mysql", "-h", "curl", "-p" + fake, "app"}, []string{"mysql", "-h", "curl", "-pXXXXXX", "app"}},
		{[]string{"mysql", "-pdb-pass", "app"}, []string{"mysql", "-pXXXXXX", "app"}},
		{[]string{"sudo", "mysql", "-pdb-pass", "app"}, []string{"sudo", "mysql", "-pXXXXXX", "app"}},
		{[]string{"curl", "-u", "-alice:" + fake, "http://x"}, []string{"curl", "-u", "-alice:XXXXXX", "http://x"}},
		{[]string{"curl", "-u", "-bob:" + fake + "https://u:pw@host"}, []string{"curl", "-u", "-bob:XXXXXX"}},
		{[]string{"redis-cli", "-a", "-" + fake, "ping"}, []string{"redis-cli", "-a", "XXXXXX", "ping"}},
		{[]string{"sudo", "-u", "mysql", "curl", "-u", "admin:" + fake, "http://x"}, []string{"sudo", "-u", "mysql", "curl", "-u", "admin:XXXXXX", "http://x"}},
		{[]string{"sudo", "-u", "curl", "mysql", "-p" + fake, "app"}, []string{"sudo", "-u", "curl", "mysql", "-pXXXXXX", "app"}},
		{[]string{"sudo", "-u", "curl", "-E", "mysql", "-p" + fake, "app"}, []string{"sudo", "-u", "curl", "-E", "mysql", "-pXXXXXX", "app"}},
		{[]string{"sudo", "-u", "curl", "-H", "mysql", "-p" + fake, "app"}, []string{"sudo", "-u", "curl", "-H", "mysql", "-pXXXXXX", "app"}},
		{[]string{"env", "-u", "curl", "-i", "mysql", "-p" + fake, "app"}, []string{"env", "-u", "curl", "-i", "mysql", "-pXXXXXX", "app"}},
		{[]string{"sudo", "-g", "curl", "-E", "mysql", "-p" + fake, "app"}, []string{"sudo", "-g", "curl", "-E", "mysql", "-pXXXXXX", "app"}},
		{[]string{"sudo", "-g", "mysql", "-E", "curl", "-u", "admin:" + fake, "http://x"}, []string{"sudo", "-g", "mysql", "-E", "curl", "-u", "admin:XXXXXX", "http://x"}},
		{[]string{"sudo", "-g", "mysql", "-E", "redis-cli", "-a", fake, "ping"}, []string{"sudo", "-g", "mysql", "-E", "redis-cli", "-a", "XXXXXX", "ping"}},
		{[]string{"env", "-i", "mysql", "-h", "curl", "-p" + fake, "app"}, []string{"env", "-i", "mysql", "-h", "curl", "-pXXXXXX", "app"}},
		{[]string{"sudo", "-g", "mysql", "app", "-password", fake}, []string{"sudo", "-g", "mysql", "app", "-pXXXXXX", "XXXXXX"}},
		{[]string{"app", "sudo", "mysql", "-password", fake}, []string{"app", "sudo", "mysql", "-pXXXXXX", "XXXXXX"}},
		{[]string{"sudo", "-u", "curl", "app", "-u", "run --password " + fake}, []string{"sudo", "-u", "curl", "app", "-u", "run --password XXXXXX"}},
		{[]string{"sudo", "-u", "curl", "app", "-u", "--password=" + fake}, []string{"sudo", "-u", "curl", "app", "-u", "--password=XXXXXX"}},
		{[]string{"sudo", "-u", "curl", "app", "-upstream-password=" + fake}, []string{"sudo", "-u", "curl", "app", "-upstream-password=XXXXXX"}},
		{[]string{"MYSQL_CLIENT=/usr/bin/mysql", "app", "-password", fake}, []string{"MYSQL_CLIENT=/usr/bin/mysql", "app", "-password", "XXXXXX"}},
		{[]string{"curl", "-u", "endpoint=http://user:" + fake + "@host:outer", "http://x"}, []string{"curl", "-u", "endpoint=http:XXXXXX", "http://x"}},
		// The password is split off before the user part is read as an assignment.
		{[]string{"curl", "-u", "user=mysql -pignored: " + fake, "http://x"}, []string{"curl", "-u", "user=mysql -pXXXXXX:XXXXXX", "http://x"}},
		{[]string{"curl", "--user=user=mysql -pignored: " + fake, "http://x"}, []string{"curl", "--user=user=mysql -pXXXXXX:XXXXXX", "http://x"}},
		{[]string{"curl", "-uuser=mysql -pignored: " + fake, "http://x"}, []string{"curl", "-uuser=mysql -pXXXXXX:XXXXXX", "http://x"}},
		{[]string{"redis-server", "--requirepass", "--" + fake, "--port", "6380"}, []string{"redis-server", "--requirepass", "XXXXXX", "--port", "6380"}},
		{[]string{"redis-server", "--requirepass", "true"}, []string{"redis-server", "--requirepass", "XXXXXX"}},
		{[]string{"redis-server", "--masterauth", "false"}, []string{"redis-server", "--masterauth", "XXXXXX"}},
		{[]string{"redis-server", "--requirepass"}, []string{"redis-server", "--requirepass"}},
		{[]string{"server", "--password", "true"}, []string{"server", "--password", "XXXXXX"}},
		{[]string{"server", "--db-pass", "false", "--port", "80"}, []string{"server", "--db-pass", "XXXXXX", "--port", "80"}},
		{[]string{"server", "--password=true"}, []string{"server", "--password=XXXXXX"}},
		{[]string{"server", "--password", "-v"}, []string{"server", "--password", "-v"}},
		{[]string{"server", "--token", "true"}, []string{"server", "--token", "true"}},
		{[]string{"server", "--use-password", "true", "--allow-empty-password=true"}, []string{"server", "--use-password", "true", "--allow-empty-password=true"}},
		{[]string{"redis-server", "--requirepass", "--port", "6379"}, []string{"redis-server", "--requirepass", "XXXXXX", "6379"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}
}

func TestRedactAnnotations_URLPasswords(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name": "app",
			"annotations": map[string]any{
				"example.com/git-repo":                 "https://bot:" + fake + "@git.example.com/org/app.git",
				"nginx.ingress.kubernetes.io/auth-url": "https://user:" + fake + "@auth.example.com/check",
				"example.com/docs":                     "https://example.com/docs",
				"example.com/owner":                    "team-a",
				"example.com/at-user":                  "https://alice@example.com:" + fake + "@git.example.com/org/app.git",
				"example.com/config":                   `{"url":"https://user:` + fake + `@host","email":"admin@example.com"}`,
				"example.com/quote":                    "https://user:pa'" + fake + "@host/repo",
				"example.com/list":                     `["https://example.com","admin@example.com"]`,
			},
		},
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{"example.com/mirror": "https://" + fake + "@git.example.com/org/app.git"},
				},
			},
		},
	}
	w := workloadinterface.NewWorkloadObj(obj)
	redactAnnotations(w)

	annotations := w.GetAnnotations()
	assert.Equal(t, "https://bot:XXXXXX@git.example.com/org/app.git", annotations["example.com/git-repo"])
	assert.Equal(t, "https://user:XXXXXX@auth.example.com/check", annotations["nginx.ingress.kubernetes.io/auth-url"])
	assert.Equal(t, "https://example.com/docs", annotations["example.com/docs"])
	assert.Equal(t, "team-a", annotations["example.com/owner"])
	assert.Equal(t, "https://XXXXXX@example.com:XXXXXX@git.example.com/org/app.git", annotations["example.com/at-user"])
	assert.Equal(t, `{"url":"https://user:XXXXXX@host","email":"admin@example.com"}`, annotations["example.com/config"])
	assert.Equal(t, "https://user:XXXXXX@host/repo", annotations["example.com/quote"])
	assert.Equal(t, `["https://example.com","admin@example.com"]`, annotations["example.com/list"])
	templateAnnotations, ok := workloadinterface.InspectMap(w.GetObject(), "spec", "template", "metadata", "annotations")
	require.True(t, ok)
	assert.Equal(t, "https://XXXXXX@git.example.com/org/app.git", templateAnnotations.(map[string]any)["example.com/mirror"])
}

func TestRedactArg_ShellCommandSubstitutions(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		// Unquoted command substitutions (with spaces, assignments, and client flags)
		{"app --password $(printf " + fake + ")", "app --password XXXXXX"},
		{"app --password $(printf " + fake + ") --port 80", "app --password XXXXXX --port 80"},
		{"app --password=$(printf " + fake + ") --port 80", "app --password=XXXXXX --port 80"},
		{"export TOKEN=$(printf " + fake + ") && ./run", "export TOKEN=XXXXXX && ./run"},
		{"app --password prefix-$(printf " + fake + ")-suffix --port 80", "app --password XXXXXX --port 80"},
		{"app --password `printf " + fake + "` --port 80", "app --password XXXXXX --port 80"},
		{"redis-cli -a $(printf " + fake + ") ping", "redis-cli -a XXXXXX ping"},
		{"mysql -uroot -p$(printf " + fake + ") app", "mysql -uroot -pXXXXXX app"},
		{"curl -u admin:$(printf " + fake + ") http://x", "curl -u admin:XXXXXX http://x"},
		{"app --password $(printf " + fake, "app --password XXXXXX"},

		// Quoted command substitutions, including inner quotes and nested parentheses
		{`app --password "$(printf ` + fake + `)"`, "app --password XXXXXX"},
		{"app --password '$(printf " + fake + ")'", "app --password XXXXXX"},
		{`app --password "$(printf "` + fake + ` part2")" --port 80`, "app --password XXXXXX --port 80"},
		{`app --password "$(printf '` + fake + ` ) part2')" --port 80`, "app --password XXXXXX --port 80"},
		{"app --password \"`printf " + fake + "`\" --port 80", "app --password XXXXXX --port 80"},
		{"sh -c 'app --password $(printf " + fake + ")'", "sh -c 'app --password XXXXXX'"},
		{`bash -c "app --password $(printf '` + fake + ` b')"`, `bash -c "app --password XXXXXX"`},

		// Nested command substitutions, subshells, and escaped parentheses
		{"app --password $(printf %s $(echo " + fake + "))", "app --password XXXXXX"},
		{`app --password $(printf "$(echo "` + fake + ` ) inner")") --port 80`, "app --password XXXXXX --port 80"},
		{"app --password $( (printf " + fake + ") ) --port 80", "app --password XXXXXX --port 80"},
		{`app --password $(printf ` + fake + `\)tail) --port 80`, "app --password XXXXXX --port 80"},
		{"app --password `printf \\`echo " + fake + "\\`` --port 80", "app --password XXXXXX --port 80"},

		// Secrets inside substitutions passed to non-secret commands/flags
		{"echo $(app --password $(printf " + fake + "))", "echo $(app --password XXXXXX)"},
		{`echo "$(app --password "` + fake + ` 2")"`, `echo "$(app --password XXXXXX)"`},
		{"curl -d $(sudo mysql -p" + fake + " app) http://x", "curl -d $(sudo mysql -pXXXXXX app) http://x"},
		{"curl -d `sudo mysql -p" + fake + " app` http://x", "curl -d `sudo mysql -pXXXXXX app` http://x"},
		{"app --note=$(app --password " + fake + ")", "app --note=$(app --password XXXXXX)"},

		// Ordinary shell command separators inside and outside command substitutions
		{"app --password $(printf " + fake + "); echo ready", "app --password XXXXXX; echo ready"},
		{"app --password $(printf " + fake + ") && echo ready", "app --password XXXXXX && echo ready"},
		{"app --password $(printf " + fake + ")|cat", "app --password XXXXXX|cat"},
		{"app --password $(printf " + fake + ")\necho ready", "app --password XXXXXX\necho ready"},
		{"app --password $(echo a; printf " + fake + ") && echo ready", "app --password XXXXXX && echo ready"},
		{"app --password $(echo a | tr a b && printf " + fake + "); ls -la", "app --password XXXXXX; ls -la"},
		{"app --password; echo $(printf ok)", "app --password; echo $(printf ok)"},
		{"echo $(echo hello world); echo done", "echo $(echo hello world); echo done"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got := redactArg(tc.in)
			assert.Equal(t, tc.want, got)
			if strings.Contains(tc.in, fake) {
				assert.NotContains(t, got, fake)
			}
		})
	}
}

func TestRedactCommandLine_ShellCommandSubstitutions(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{
			[]string{"sh", "-c", "app --password $(printf " + fake + "); echo ready"},
			[]string{"sh", "-c", "app --password XXXXXX; echo ready"},
		},
		{
			[]string{"sh", "-c", `app --password "$(printf "$(echo "` + fake + ` ) inner")")" && ./run`},
			[]string{"sh", "-c", "app --password XXXXXX && ./run"},
		},
		{
			[]string{"echo", "$(app --password $(printf " + fake + "))"},
			[]string{"echo", "$(app --password XXXXXX)"},
		},
		{
			[]string{"ldapsearch", "-c", "-w$(printf " + fake + ")", "-b", "dc=x"},
			[]string{"ldapsearch", "-c", "-wXXXXXX", "-b", "dc=x"},
		},
		{
			[]string{"mysql", "-c", "-p$(printf " + fake + ")", "db"},
			[]string{"mysql", "-c", "-pXXXXXX", "db"},
		},
		{
			[]string{"curl", "-c", "-uadmin:$(printf " + fake + ")", "http://x"},
			[]string{"curl", "-c", "-uadmin:XXXXXX", "http://x"},
		},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}
}

func TestRedactArg_ProcessSubstitutions(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// The command inside is masked like any other, and the ) stays.
		{"bash <(curl -s -u me:" + fake + " https://x)", "bash <(curl -s -u me:XXXXXX https://x)"},
		{"bash <(PASSWORD=" + fake + " tool)", "bash <(PASSWORD=XXXXXX tool)"},
		{"bash <(tool --password " + fake + ") arg", "bash <(tool --password XXXXXX) arg"},
		{"while read l; do echo $l; done < <(mysql -p" + fake + " app)", "while read l; do echo $l; done < <(mysql -pXXXXXX app)"},
		{"tool > >(mysql -p" + fake + ")", "tool > >(mysql -pXXXXXX)"},
		{"tool | tee >(sshpass -p " + fake + " ssh host) >/dev/null", "tool | tee >(sshpass -p XXXXXX ssh host) >/dev/null"},
		{"diff <(ls | wc -l; ls) <(redis-cli -a " + fake + " ping)", "diff <(ls | wc -l; ls) <(redis-cli -a XXXXXX ping)"},
		{"(cat <((docker login -p " + fake + " reg)))", "(cat <((docker login -p XXXXXX reg)))"},
		{"cat <(sshpass -p " + fake + " ssh host | grep ')')", "cat <(sshpass -p XXXXXX ssh host | grep ')')"},
		{"cat <(sshpass -p " + fake + " ssh host", "cat <(sshpass -p XXXXXX ssh host"},
		{"cat <(mysql -p" + fake + " app) <<EOF\nhi\nEOF", "cat <(mysql -pXXXXXX app) <<EOF\nhi\nEOF"},
		// It can be nested in, or hold, other substitutions.
		{"cat <(cat <(mysql -p" + fake + "))", "cat <(cat <(mysql -pXXXXXX))"},
		{"echo \"$(cat <(mysql -p" + fake + "))\"", "echo \"$(cat <(mysql -pXXXXXX))\""},
		{"echo `cat <(mysql -p" + fake + ")`", "echo `cat <(mysql -pXXXXXX)`"},
		{"cat <(echo \"$(mysql -p" + fake + ")\")", "cat <(echo \"$(mysql -pXXXXXX)\")"},
		{"bash -c 'cat <(mysql -p" + fake + ")'", "bash -c 'cat <(mysql -pXXXXXX)'"},
		// As the value of a secret option it can print the secret.
		{"app --password <(echo " + fake + ") --port 80", "app --password XXXXXX --port 80"},
		{"keytool -list -storepass:file <(echo " + fake + ") -v", "keytool -list -storepass:file XXXXXX -v"},
		{"keytool -list -storepass:file >(mysql --password=" + fake + ") -v", "keytool -list -storepass:file XXXXXX -v"},
		{"curl -u <(printf user:" + fake + ") https://x", "curl -u <(printf user:XXXXXX) https://x"},
		// lftp has no process substitution, so its commands still end at a ;.
		{"lftp -c 'echo <( ; open -u me," + fake + " host'", "lftp -c 'echo <( ; open -u me,XXXXXX host'"},
		{"echo 'echo <( ; open -u me," + fake + " host' | lftp", "echo 'echo <( ; open -u me,XXXXXX host' | lftp"},
		// Nothing here is a secret.
		{"keytool -list -storepass:file /run/pw -v", "keytool -list -storepass:file /run/pw -v"},
		{"diff <(mkdir -p a) <(ssh -p2222 host)", "diff <(mkdir -p a) <(ssh -p2222 host)"},
		{"exec > >(tee -a log) 2>&1; mkdir -p /data", "exec > >(tee -a log) 2>&1; mkdir -p /data"},
		{"((i<(n+1))) && mkdir -p /data", "((i<(n+1))) && mkdir -p /data"},
		// A quoted or escaped <( is text.
		{"echo '<(' ; sshpass -p " + fake + " ssh host", "echo '<(' ; sshpass -p XXXXXX ssh host"},
		{"echo \"a <(b\" ; sshpass -p " + fake + " ssh host", "echo \"a <(b\" ; sshpass -p XXXXXX ssh host"},
		{"echo \\<\\( ; sshpass -p " + fake + " ssh host", "echo \\<\\( ; sshpass -p XXXXXX ssh host"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}

	t.Run("too deep", func(t *testing.T) {
		script := strings.Repeat("cat <(", maxRedactionDepth+1) + "mysql -p" + fake + strings.Repeat(")", maxRedactionDepth+1)
		assert.Equal(t, redactedValue, redactArg(script))
	})
}

func TestRedactCommandLine_NestedScriptSubstitutionsBoundedWork(t *testing.T) {
	wrap := func(inner string, depth int) string {
		s := inner
		for range depth {
			s = "echo -c $(" + s + ")"
		}
		return s
	}

	const depth = 25

	t.Run("nested echo -c without secrets stays bounded", func(t *testing.T) {
		script := wrap("echo ok", depth)
		argv := []string{"sh", "-c", script}
		start := time.Now()
		redactCommandLine(argv)
		elapsed := time.Since(start)
		assert.Equal(t, script, argv[2])
		assert.Less(t, elapsed, 2*time.Second)
	})

	t.Run("nested echo -c with innermost secret redacts in bounded time", func(t *testing.T) {
		inScript := wrap("app --password $(printf "+fake+")", depth)
		wantScript := wrap("app --password XXXXXX", depth)
		argv := []string{"sh", "-c", inScript}
		start := time.Now()
		redactCommandLine(argv)
		elapsed := time.Since(start)
		assert.Equal(t, wantScript, argv[2])
		assert.NotContains(t, argv[2], fake)
		assert.Less(t, elapsed, 2*time.Second)
	})
}

// The <( in ((i<(n+1))) is a comparison. It runs no command, so any number of
// them is fine, while the substitutions around and inside them still count.
func TestRedactionLimits_ArithmeticComparisons(t *testing.T) {
	const over = maxRedactionSubstitutions + 1
	secret := "sshpass -p " + fake + " ssh host"
	for _, tc := range []struct {
		name, script string
		masked       bool
	}{
		{"less than", strings.Repeat("((i<(n+1))); ", over), false},
		{"greater than", strings.Repeat("((i>(n+1))); ", over), false},
		{"for loop", strings.Repeat("for ((i=0;i<(n);i++)); do :; done; ", over), false},
		// The $(( itself counts, as before.
		{"arithmetic expansion", strings.Repeat("echo $((i<(n+1))); ", maxRedactionSubstitutions), false},
		{"quoted arithmetic expansion", strings.Repeat(`echo "$((i<(n+1)))"; `, maxRedactionSubstitutions), false},
		{"one arithmetic", "((0" + strings.Repeat("+(i<(n))", over) + ")); ", false},
		{"with a variable in braces", strings.Repeat("((i<(${n}+1))); ", over), false},
		{"in a substitution", "echo $(" + strings.Repeat("((i<(n+1))); ", over) + "); ", false},
		{"in backticks", "echo `" + strings.Repeat("((i<(n+1))); ", over) + "`; ", false},
		{"with substitutions at the limit", strings.Repeat("((i<(n+1))); cat <(ls); ", maxRedactionSubstitutions), false},

		{"with substitutions over the limit", strings.Repeat("((i<(n+1))); cat <(ls); ", over), true},
		{"command substitutions in arithmetic", "((0" + strings.Repeat("+$(ls)", over) + ")); ", true},
		{"command substitutions in a comparison", "((i<(0" + strings.Repeat("+$(ls)", over) + "))); ", true},
		{"process substitutions in a command in arithmetic", "((0+$(" + strings.Repeat("cat <(ls); ", over) + "))); ", true},
		{"process substitutions in a group", strings.Repeat("((cat <(ls)) ); ", over), true},
		// Bash ends the arithmetic at the first )) in these.
		{"process substitutions after an escaped parenthesis", `((1\(\()); ` + strings.Repeat("cat <(ls); ", over) + ")); ", true},
		{"process substitutions after a parenthesis in backticks", "((1+`#((`)); " + strings.Repeat("cat <(ls); ", over) + ")); ", true},
		{"process substitutions after a parenthesis in braces", "((1+${x#((})); " + strings.Repeat("cat <(ls); ", over) + ")); ", true},
		// The quoted or substituted } does not end the ${.
		{"process substitutions after a single quoted brace", "echo ${x#'}'((}; " + strings.Repeat("cat <(ls); ", over) + "# )); ", true},
		{"process substitutions after a double quoted brace", `echo ${x#"}"((}; ` + strings.Repeat("cat <(ls); ", over) + "# )); ", true},
		{"arithmetic after a single quoted literal", "echo '${x(}'; " + strings.Repeat("((i<(n+1))); ", over), false},
		{"arithmetic after a single quote in double quotes", `echo "it's"; ` + strings.Repeat("((i<(n+1))); ", over), false},
		{"arithmetic after an apostrophe in a substitution", `echo "$(echo "it's")"; ` + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after an apostrophe in a substitution", `echo "$(echo "it's")"; echo @('a'"'"` + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"arithmetic after an escaped dollar", `echo "\$(it's)"; ` + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after an escaped dollar", `echo "\$(it's)"; echo @('a'"'"` + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"arithmetic after an apostrophe in backticks", "echo \"`echo \"it's\"`\"; " + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after an apostrophe in backticks", "echo \"`echo \"it's\"`\"; echo @('a'\"'\"`" + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"arithmetic after an apostrophe in decoded backtick quotes", "echo \"a `echo \\\"it's\\\"` b\"; " + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after an apostrophe in decoded backtick quotes", "echo \"a `echo \\\"it's\\\"` b\"; echo @('a'\"'\"`" + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"arithmetic after a backtick comment on the same line", "echo \"`# comment`\"; " + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after a backtick comment on the same line", "echo \"`# comment`\"; echo @('a'\"'\"`" + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"arithmetic after an apostrophe in a backtick comment", "echo \"`# don't\n:`\"; " + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after an apostrophe in a backtick comment", "echo \"`# don't\n:`\"; echo @('a'\"'\"`" + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"arithmetic after an apostrophe in a substitution comment", "echo $(# don't\n:); " + strings.Repeat("((i<(n+1))); ", over), false},
		{"process substitutions after an apostrophe in a substitution comment", "echo $(# don't\n:); echo @('a'\"'\"`" + strings.Repeat("((<(printf ok)))", over) + "); ", true},
		{"process substitutions after a brace in a substitution", "echo ${x#$(echo })((}; " + strings.Repeat("cat <(ls); ", over) + "# )); ", true},
		{"process substitutions after a brace in backticks", "echo ${x#`echo }`((}; " + strings.Repeat("cat <(ls); ", over) + "# )); ", true},
		// The (( groups a regex or a pattern here.
		{"process substitutions in a regex", strings.Repeat("[[ x =~ ((<(printf ok))) ]]; ", over), true},
		{"process substitutions in a pattern", strings.Repeat("[[ x == @((<(printf ok))) ]]; ", over), true},
		{"process substitutions in a pattern in a subshell", "( " + strings.Repeat("[[ x == @((<(printf ok))) ]]; ", over) + "); ", true},
		{"process substitutions in a pattern after a group in a subshell", "((echo a); " + strings.Repeat("[[ x == @((<(printf ok))) ]]; ", over) + "); ", true},
		{"process substitutions in a pattern in a command in arithmetic", "((1+$(" + strings.Repeat("[[ x == @((<(printf ok))) ]]; ", over) + "))); ", true},
		// The (( )) read before these ends at the \ or the backtick.
		{"process substitutions in a pattern after an escaped parenthesis", `((0*(1)+1\(\()); ` + strings.Repeat("[[ x == @((<(printf ok))) ]]; ", over) + "# )); ", true},
		{"process substitutions in a pattern after a parenthesis in backticks", "((0*(1)+`#((`)); " + strings.Repeat("[[ x == @((<(printf ok))) ]]; ", over) + "# )); ", true},
		// The (( opens two groups of a condition here.
		{"process substitutions in a condition", strings.Repeat("[[ ((-e <(ls))) ]]; ", over), true},
		{"process substitutions in a condition at the limit", strings.Repeat("[[ ((-e <(ls))) ]]; ", maxRedactionSubstitutions), false},
		{"process substitutions in a condition without a space", strings.Repeat("[[((-e <(ls))) ]]; ", over), true},
		{"process substitutions in a condition on two lines", strings.Repeat("[\\\n[ ((-e <(ls))) ]]; ", over), true},
		{"process substitutions in a condition in a substitution", "echo $(" + strings.Repeat("[[ ((-e <(ls))) ]]; ", over) + "); ", true},
		{"process substitutions in a condition in backticks", "echo `" + strings.Repeat("[[ ((-e <(ls))) ]]; ", over) + "`; ", true},
		{"process substitutions in a condition after a quoted end", strings.Repeat(`[[ x != " ]] " && ((-e <(ls))) ]]; `, over), true},
		{"process substitutions in a condition after an escaped end", strings.Repeat(`[[ x != \ ]] && ((-e <(ls))) ]]; `, over), true},
		{"process substitutions in a condition after an end in braces", strings.Repeat("[[ ${x# ]] } && ((-e <(ls))) ]]; ", over), true},
		{"process substitutions in a condition after an end in brackets", strings.Repeat("[[ $[ x[0 ]] && ((-e <(ls))) ]]; ", over), true},
		{"process substitutions in a condition after an end in a comment", strings.Repeat("[[ x && # ]] \n((-e <(ls))) ]]; ", over), true},
		{"arithmetic after a condition", strings.Repeat("[[ -n ${x} && ( a || b ) ]] && ((i<(n+1))); ", over), false},
		{"arithmetic expansion in a condition", strings.Repeat("[[ $((i<(n+1))) == 1 ]]; ", maxRedactionSubstitutions), false},
		{"arithmetic after a character class", "tr [[:lower:]] x; " + strings.Repeat("((i<(n+1))); ", over), false},
		{"multiplied group in arithmetic in a subshell", "( " + strings.Repeat("((i<2*((n)+(1)))); ", 2) + "cat <(ls) ); " + strings.Repeat("((i<(n+1))); ", over), false},
		{"multiplied group in arithmetic", strings.Repeat("((i<2*((n)+(1)))); cat <(ls); ", 2) + strings.Repeat("((i<(n+1))); ", over), false},
		{"unclosed arithmetic", "((" + strings.Repeat("i<(n)+", over), true},
		{"comparisons in a comparison", "((1<(0" + strings.Repeat("+(i<(n))", over) + "))); ", true},
		{"arithmetic in a comparison", strings.Repeat("((1<(((1<(n)))))); ", over), true},
		{"nested too deep", "((" + strings.Repeat("i<(", maxRedactionDepth+1) + "n" + strings.Repeat(")", maxRedactionDepth+1) + ")); ", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.script + "sshpass -p XXXXXX ssh host"
			if tc.masked {
				want = redactedValue
			}
			got := redactArg(tc.script + secret)
			assert.True(t, got == want, "got %d bytes, want %d, ending in %q", len(got), len(want), got[max(0, len(got)-60):])

			argv := []string{"bash", "-c", tc.script + secret}
			redactCommandLine(argv)
			assert.True(t, argv[2] == want, "as a command line: got %d bytes, want %d", len(argv[2]), len(want))
		})
	}

	t.Run("a command in arithmetic is still masked", func(t *testing.T) {
		assert.Equal(t, "((i<($(mysql -pXXXXXX))))", redactArg("((i<($(mysql -p"+fake+"))))"))
		assert.Equal(t, "echo $((i<($(mysql -pXXXXXX))))", redactArg("echo $((i<($(mysql -p"+fake+"))))"))
		assert.Equal(t, `echo "$((1+$(mysql -pXXXXXX)))"`, redactArg(`echo "$((1+$(mysql -p`+fake+`)))"`))
		assert.Equal(t, "((cat <(mysql -pXXXXXX)))", redactArg("((cat <(mysql -p"+fake+")))"))
	})

	t.Run("bounded work", func(t *testing.T) {
		nested := strings.Repeat("$(", 20) + strings.Repeat("((i<(1)));", 6000) + strings.Repeat(")", 20)
		for _, unit := range []string{nested, "((i<(1)));", "$((i<(1)));", "((", "((i<(", "((0*(1)<(1)));", "((*(<(", "[[ ((", "[[ ((i<(1))) ]];", "[[ ${x", "((" + strings.Repeat("1<(", 120) + "1" + strings.Repeat(")", 120) + "));"} {
			script := strings.Repeat(unit, maxRedactionInputBytes/len(unit))
			start := time.Now()
			redactArg(script)
			assert.Less(t, time.Since(start), 2*time.Second, "%.20s", unit)
		}
		// The end of each (( is at the end of the script.
		for _, unit := range []string{"((0*(1)`", `((0*(1)\\`} {
			n := maxRedactionInputBytes / (len(unit) + 2)
			script := "cat <(ls); " + strings.Repeat(unit, n-1) + strings.Repeat("))", n-1)
			start := time.Now()
			redactArg(script)
			assert.Less(t, time.Since(start), 2*time.Second, "%s", unit)
		}
	})
}

func TestRedactionLimitsFailClosed(t *testing.T) {
	wrap := func(inner string, depth int) string {
		s := inner
		for range depth {
			s = "echo -c $(" + s + ")"
		}
		return s
	}

	t.Run("deeply nested script is masked", func(t *testing.T) {
		script := wrap("app --password $(printf "+fake+")", maxRedactionDepth+20)
		argv := []string{"sh", "-c", script}
		start := time.Now()
		redactCommandLine(argv)
		elapsed := time.Since(start)
		assert.Equal(t, redactedValue, argv[2])
		assert.NotContains(t, argv[2], fake)
		assert.Less(t, elapsed, 2*time.Second)

		assert.Equal(t, redactedValue, redactArg(script))
		assert.Equal(t, redactedValue, redactArg(wrap("echo ok", maxRedactionDepth+20)))
	})

	t.Run("oversized argument is masked", func(t *testing.T) {
		huge := "app --password " + fake + " " + strings.Repeat("x", maxRedactionInputBytes)
		assert.Equal(t, redactedValue, redactArg(huge))

		argv := []string{"sh", "-c", huge}
		redactCommandLine(argv)
		assert.Equal(t, []string{"sh", "-c", redactedValue}, argv)
	})

	t.Run("command line total size is bounded", func(t *testing.T) {
		argv := make([]string, 0, 6)
		for i := 0; i < 5; i++ {
			argv = append(argv, strings.Repeat("a", 60<<10))
		}
		argv = append(argv, "app --password "+fake)
		redactCommandLine(argv)
		for i := 4; i < len(argv); i++ {
			assert.Equal(t, redactedValue, argv[i])
		}
		assert.NotContains(t, strings.Join(argv, " "), fake)
	})

	t.Run("too many substitutions are masked", func(t *testing.T) {
		many := strings.Repeat("$(echo ok) ", maxRedactionSubstitutions+1)
		start := time.Now()
		got := redactArg(many)
		elapsed := time.Since(start)
		assert.Equal(t, redactedValue, got)
		assert.Less(t, elapsed, 2*time.Second)
	})

	t.Run("substitutions after a quoted apostrophe in backticks are counted", func(t *testing.T) {
		many := "`echo \"don't\"` " + strings.Repeat("$(echo ok) ", maxRedactionSubstitutions+1)
		assert.Equal(t, redactedValue, redactArg(many))
	})

	t.Run("quoted substitution literal inside backticks is not over-masked", func(t *testing.T) {
		seq := strings.Repeat("`echo '$(foo'` ", maxRedactionDepth+10)
		assert.Equal(t, seq, redactArg(seq))
	})

	t.Run("double-quoted substitutions inside backticks are counted", func(t *testing.T) {
		accepted := strings.TrimSpace(strings.Repeat("`echo \"don't $(echo ok)\"` ", maxRedactionSubstitutions/2))
		assert.Equal(t, accepted, redactArg(accepted))

		overLimit := strings.TrimSpace(strings.Repeat("`echo \"don't $(echo ok)\"` ", maxRedactionSubstitutions/2+1))
		assert.Equal(t, redactedValue, redactArg(overLimit))
	})

	t.Run("cross-frame backtick closures are masked", func(t *testing.T) {
		prefix := "`$( '`" + strings.Repeat("$(", maxRedactionDepth+1) + "echo ok" + strings.Repeat(")", maxRedactionDepth+1)
		for _, tail := range []string{"[REDACTED]=SECRET", " [REDACTED]=SECRET"} {
			assert.Equal(t, redactedValue, redactArg(prefix+tail))
		}
	})

	t.Run("ordinary nested substitutions inside backticks are preserved", func(t *testing.T) {
		script := "`echo $(echo $(echo ok))`"
		assert.Equal(t, script, redactArg(script))

		escaped := "`echo $(printf '%s' '\\`')`"
		assert.Equal(t, escaped, redactArg(escaped))
	})

	t.Run("recursive password masking is preserved", func(t *testing.T) {
		prefix := "echo \"\\$(it's)\"; echo \"`echo \"it's\"`\"; "
		script := wrap(prefix+"mysql -p"+fake+" app", 3)
		got := redactArg(script)
		assert.NotContains(t, got, fake)
		assert.Contains(t, got, "mysql -pXXXXXX app")

		argv := []string{"bash", "-c", script}
		redactCommandLine(argv)
		assert.NotContains(t, argv[2], fake)
		assert.Contains(t, argv[2], "mysql -pXXXXXX app")
	})

	t.Run("long assignment chain is bounded", func(t *testing.T) {
		chain := strings.Repeat("a=", 16000) + "password=" + fake
		start := time.Now()
		got := redactArg(chain)
		elapsed := time.Since(start)
		assert.Equal(t, strings.Repeat("a=", maxRedactionDepth+1)+redactedValue, got)
		assert.NotContains(t, got, fake)
		assert.Less(t, elapsed, 2*time.Second)
	})

	t.Run("oversized secret flag keeps next value masked", func(t *testing.T) {
		oversized := "--token" + strings.Repeat("x", maxRedactionInputBytes)
		argv := []string{"app", oversized, fake}
		redactCommandLine(argv)
		assert.Equal(t, redactedValue, argv[1])
		assert.Equal(t, redactedValue, argv[2])

		command := []string{"app", oversized}
		args := []string{fake}
		redactCommandLine(command, args)
		assert.Equal(t, redactedValue, command[1])
		assert.Equal(t, redactedValue, args[0])
	})
}

func TestIsSecretName_AnnotationNames(t *testing.T) {
	for _, name := range []string{"db-pass", "pwd", "auth", "connection-string", "passphrase"} {
		assert.True(t, isSecretName(name), name)
	}
	for _, name := range []string{"bypass", "author", "passthrough", "auth-mode", "owner"} {
		assert.False(t, isSecretName(name), name)
	}
}

func TestRedactArg_ClientPasswordFlags(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"sshpass -p " + fake + " ssh host", "sshpass -p XXXXXX ssh host"},
		{"sshpass -p" + fake + " ssh host", "sshpass -pXXXXXX ssh host"},
		{"sshpass -v -p " + fake + " rsync -a /src host:/dst", "sshpass -v -p XXXXXX rsync -a /src host:/dst"},
		{"sh -c 'sshpass -p " + fake + " scp f host:/tmp'", "sh -c 'sshpass -p XXXXXX scp f host:/tmp'"},
		{"/usr/bin/sshpass -p -" + fake + " ssh host", "/usr/bin/sshpass -p XXXXXX ssh host"},
		{"ldapsearch -x -D cn=admin,dc=example,dc=org -w " + fake + " -b dc=example,dc=org", "ldapsearch -x -D cn=admin,dc=example,dc=org -w XXXXXX -b dc=example,dc=org"},
		{"ldapmodify -D cn=admin -w " + fake + " -f change.ldif", "ldapmodify -D cn=admin -w XXXXXX -f change.ldif"},
		{"ldapwhoami -x -w " + fake, "ldapwhoami -x -w XXXXXX"},
		{"/opt/mssql-tools18/bin/sqlcmd -S db -U sa -P " + fake + " -Q 'SELECT 1'", "/opt/mssql-tools18/bin/sqlcmd -S db -U sa -P XXXXXX -Q 'SELECT 1'"},
		{"bcp dbo.t out t.dat -S db -U sa -P " + fake, "bcp dbo.t out t.dat -S db -U sa -P XXXXXX"},
		{"until sqlcmd -U sa -P -" + fake + " -Q 'SELECT 1'; do sleep 1; done", "until sqlcmd -U sa -P XXXXXX -Q 'SELECT 1'; do sleep 1; done"},
		{"mongodump --host db -u admin -p " + fake + " --authenticationDatabase admin --out /backup", "mongodump --host db -u admin -p XXXXXX --authenticationDatabase admin --out /backup"},
		{"mongosh --host db --port 27017 -u admin -p " + fake + " --eval 'db.stats()'", "mongosh --host db --port 27017 -u admin -p XXXXXX --eval 'db.stats()'"},
		{"/usr/bin/mongorestore -u admin -p " + fake + " /backup", "/usr/bin/mongorestore -u admin -p XXXXXX /backup"},
		// Attached and grouped forms, as the clients' option parsers read them.
		{"sshpass -vp " + fake + " ssh host", "sshpass -vp XXXXXX ssh host"},
		{"sshpass -vp" + fake + " ssh host", "sshpass -vpXXXXXX ssh host"},
		{"sh -c 'sshpass -vep " + fake + " scp f host:/tmp'", "sh -c 'sshpass -vep XXXXXX scp f host:/tmp'"},
		{"ldapsearch -x -w" + fake + " -b dc=example,dc=org", "ldapsearch -x -wXXXXXX -b dc=example,dc=org"},
		{"sh -c 'ldapwhoami -x -w" + fake + "'", "sh -c 'ldapwhoami -x -wXXXXXX'"},
		{"sqlcmd -S db -U sa -P" + fake + " -Q 'SELECT 1'", "sqlcmd -S db -U sa -PXXXXXX -Q 'SELECT 1'"},
		{"bcp dbo.t out t.dat -U sa -P" + fake, "bcp dbo.t out t.dat -U sa -PXXXXXX"},
		{"mongoexport -u admin -p=" + fake + " -d db -c c", "mongoexport -u admin -pXXXXXX -d db -c c"},
		{"mongo -u admin -p" + fake + " db", "mongo -u admin -pXXXXXX db"},
		// The command sshpass runs keeps its own flags: -p is ssh's port.
		{"sshpass -p " + fake + " ssh -p 2222 host", "sshpass -p XXXXXX ssh -p 2222 host"},
		{"sshpass -vp " + fake + " ssh -p2222 host", "sshpass -vp XXXXXX ssh -p2222 host"},
		{"sshpass -vf /etc/pw ssh -p 2222 host", "sshpass -vf /etc/pw ssh -p 2222 host"},
		// An option's value is only that value, even when it looks like options.
		{"sshpass -P -vf -p" + fake + " ssh host", "sshpass -P -vf -pXXXXXX ssh host"},
		{"sh -c 'sshpass -P -vf -p " + fake + " ssh host'", "sh -c 'sshpass -P -vf -p XXXXXX ssh host'"},
		{"sshpass -p -p ssh host", "sshpass -p XXXXXX ssh host"},
		{"sshpass -p -ab1P ssh -p 2222 host", "sshpass -p XXXXXX ssh -p 2222 host"},
		{"sshpass -f -p ssh -p 2222 host", "sshpass -f -p ssh -p 2222 host"},
		{"sshpass -P -c -p" + fake + " ssh host", "sshpass -P -c -pXXXXXX ssh host"},
		{"sshpass -P --password -p" + fake + " ssh host", "sshpass -P --password -pXXXXXX ssh host"},
		// A client's own -c takes no script.
		{"ldapsearch -x -c -w" + fake + " -b dc=x", "ldapsearch -x -c -wXXXXXX -b dc=x"},
		{"ldapsearch -c -w " + fake + " -b dc=x", "ldapsearch -c -w XXXXXX -b dc=x"},
		{"mysql -c -p" + fake + " db", "mysql -c -pXXXXXX db"},
		{"sh -c 'ldapsearch -c -w" + fake + "'", "sh -c 'ldapsearch -c -wXXXXXX'"},
		{"sh -c 'TOKEN=abc ./run'", "sh -c 'TOKEN=XXXXXX ./run'"},
		// A password that is a client name runs no client.
		{"sshpass -p mysql ssh -p2222 host", "sshpass -p XXXXXX ssh -p2222 host"},
		{"sshpass -p redis-cli ssh -a host", "sshpass -p XXXXXX ssh -a host"},
		{"sshpass -vp -p ssh -p 2222 host", "sshpass -vp XXXXXX ssh -p 2222 host"},
		// -- ends sshpass's options.
		{"sshpass -e -- ssh -p 2222 host", "sshpass -e -- ssh -p 2222 host"},
		{"sshpass -f /etc/pw ssh -p 2222 host", "sshpass -f /etc/pw ssh -p 2222 host"},
		{"sshpass -e ssh -p2222 host", "sshpass -e ssh -p2222 host"},
		// The same short flags of other programs stay as they are.
		{"ssh -p 2222 host", "ssh -p 2222 host"},
		{"grep -w word file", "grep -w word file"},
		{"psql -P pager=off", "psql -P pager=off"},
		{"ldapsearch -W -b dc=example,dc=org", "ldapsearch -W -b dc=example,dc=org"},
		{"ldapsearch -x -b dc=x; grep -wfoo file", "ldapsearch -x -b dc=x; grep -wfoo file"},
		{"grep -wfoo file", "grep -wfoo file"},
		// OpenLDAP reads its options in getopt groups.
		{"ldapsearch -xw " + fake + " -b dc=x", "ldapsearch -xw XXXXXX -b dc=x"},
		{"ldapsearch -xw" + fake + " -b dc=x", "ldapsearch -xwXXXXXX -b dc=x"},
		{"ldapsearch -LLLxw " + fake + " uid=a", "ldapsearch -LLLxw XXXXXX uid=a"},
		{"ldapmodify -axw " + fake + " -f a.ldif", "ldapmodify -axw XXXXXX -f a.ldif"},
		{"sh -c 'ldapwhoami -xZw" + fake + "'", "sh -c 'ldapwhoami -xZwXXXXXX'"},
		// Look-alikes: another option takes the rest, or -W prompts.
		{"ldapsearch -bw -x", "ldapsearch -bw -x"},
		{"ldapsearch -xbw -s base", "ldapsearch -xbw -s base"},
		{"ldapsearch -xW -b dc=x", "ldapsearch -xW -b dc=x"},
		{"ldapsearch -x -b dc=x; grep -xw foo file", "ldapsearch -x -b dc=x; grep -xw foo file"},
		{"grep -xw foo file", "grep -xw foo file"},
		// redis-cli reads -a only as a separate word.
		{"redis-cli -askpass ping", "redis-cli -askpass ping"},
		{"ldapsearch -w; echo ready", "ldapsearch -w; echo ready"},
		{"sqlcmd -Q 'SELECT 1'; grep -P x file", "sqlcmd -Q 'SELECT 1'; grep -P x file"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactCommandLine_ClientPasswordFlags(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{[]string{"sshpass", "-p", fake, "ssh", "-p", "2222", "host"}, []string{"sshpass", "-p", "XXXXXX", "ssh", "-p", "2222", "host"}},
		{[]string{"sshpass", "-p" + fake, "ssh", "host"}, []string{"sshpass", "-pXXXXXX", "ssh", "host"}},
		{[]string{"sshpass", "-vp", fake, "ssh", "-p", "2222", "host"}, []string{"sshpass", "-vp", "XXXXXX", "ssh", "-p", "2222", "host"}},
		{[]string{"sshpass", "-vp" + fake, "ssh", "-p2222", "host"}, []string{"sshpass", "-vpXXXXXX", "ssh", "-p2222", "host"}},
		{[]string{"sshpass", "-P", "-vf", "-p" + fake, "ssh", "host"}, []string{"sshpass", "-P", "-vf", "-pXXXXXX", "ssh", "host"}},
		{[]string{"sshpass", "-p", "-ab1P", "ssh", "-p", "2222", "host"}, []string{"sshpass", "-p", "XXXXXX", "ssh", "-p", "2222", "host"}},
		{[]string{"sshpass", "-p", "-p", "ssh", "host"}, []string{"sshpass", "-p", "XXXXXX", "ssh", "host"}},
		{[]string{"sshpass", "-P", "-c", "-p" + fake, "ssh", "host"}, []string{"sshpass", "-P", "-c", "-pXXXXXX", "ssh", "host"}},
		{[]string{"sshpass", "-p", "-c", "ssh", "host"}, []string{"sshpass", "-p", "XXXXXX", "ssh", "host"}},
		{[]string{"ldapsearch", "-xw", fake, "-b", "dc=x"}, []string{"ldapsearch", "-xw", "XXXXXX", "-b", "dc=x"}},
		{[]string{"ldapsearch", "-xw" + fake, "-b", "dc=x"}, []string{"ldapsearch", "-xwXXXXXX", "-b", "dc=x"}},
		{[]string{"ldapsearch", "-xbw", "-s", "base"}, []string{"ldapsearch", "-xbw", "-s", "base"}},
		{[]string{"grep", "-xw", "foo", "file"}, []string{"grep", "-xw", "foo", "file"}},
		{[]string{"ldapsearch", "-c", "-w" + fake, "-b", "dc=x"}, []string{"ldapsearch", "-c", "-wXXXXXX", "-b", "dc=x"}},
		{[]string{"mysql", "-c", "-p" + fake, "db"}, []string{"mysql", "-c", "-pXXXXXX", "db"}},
		{[]string{"sshpass", "-p", "mysql", "ssh", "-p2222", "host"}, []string{"sshpass", "-p", "XXXXXX", "ssh", "-p2222", "host"}},
		{[]string{"sshpass", "-vp", "-p", "ssh", "-p", "2222", "host"}, []string{"sshpass", "-vp", "XXXXXX", "ssh", "-p", "2222", "host"}},
		{[]string{"sshpass", "-e", "--", "ssh", "-p", "2222", "host"}, []string{"sshpass", "-e", "--", "ssh", "-p", "2222", "host"}},
		{[]string{"ldapsearch", "-x", "-w" + fake, "-b", "dc=example,dc=org"}, []string{"ldapsearch", "-x", "-wXXXXXX", "-b", "dc=example,dc=org"}},
		{[]string{"ldapsearch", "-x", "-W", "-b", "dc=example,dc=org"}, []string{"ldapsearch", "-x", "-W", "-b", "dc=example,dc=org"}},
		{[]string{"/opt/mssql-tools18/bin/sqlcmd", "-U", "sa", "-P" + fake}, []string{"/opt/mssql-tools18/bin/sqlcmd", "-U", "sa", "-PXXXXXX"}},
		{[]string{"ldapsearch", "-x", "-w", fake, "-b", "dc=example,dc=org"}, []string{"ldapsearch", "-x", "-w", "XXXXXX", "-b", "dc=example,dc=org"}},
		{[]string{"sqlcmd", "-S", "db", "-U", "sa", "-P", "-" + fake}, []string{"sqlcmd", "-S", "db", "-U", "sa", "-P", "XXXXXX"}},
		{[]string{"mongosh", "--host", "db", "-u", "admin", "-p", fake}, []string{"mongosh", "--host", "db", "-u", "admin", "-p", "XXXXXX"}},
		// A -p after another command is not mongo's: docker run -p is a port.
		{[]string{"sh", "-c", "mongosh --eval 'db.stats()' && docker run -p 8080:80 nginx"}, []string{"sh", "-c", "mongosh --eval 'db.stats()' && docker run -p 8080:80 nginx"}},
		// A -P with nothing after it has no value to mask.
		{[]string{"/opt/mssql-tools18/bin/sqlcmd", "-P"}, []string{"/opt/mssql-tools18/bin/sqlcmd", "-P"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}

	command := []string{"/opt/mssql-tools18/bin/sqlcmd", "-S", "db", "-P"}
	args := []string{fake, "-Q", "SELECT 1"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"XXXXXX", "-Q", "SELECT 1"}, args)
}

func TestRedactArg_ShellGroupEnd(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`(docker login -p "$(printf "(")")`, `(docker login -p XXXXXX)`},
		{"(docker login -p " + fake + ")>/dev/null", "(docker login -p XXXXXX)>/dev/null"},
		{"(docker login -p " + fake + ")2>&1", "(docker login -p XXXXXX)2>&1"},
		{"(docker login -p " + fake + ")<<<x", "(docker login -p XXXXXX)<<<x"},
		{"(docker login -p " + fake + ")>log<<<'--password=" + fake + "'", "(docker login -p XXXXXX)>log<<<'--password=XXXXXX'"},
		{"(docker login -p " + fake + ")2>log<<< '--password " + fake + "'>out", "(docker login -p XXXXXX)2>log<<< '--password XXXXXX'>out"},
		{"(docker login -p " + fake + " )>&2<<<--password=" + fake, "(docker login -p XXXXXX )>&2<<<--password=XXXXXX"},
		{"(docker login -p " + fake + ")<<<x<<<--password=" + fake, "(docker login -p XXXXXX)<<<x<<<--password=XXXXXX"},
		{"(docker login -p " + fake + ")<>f<<<x>log<<<'--password=" + fake + "'", "(docker login -p XXXXXX)<>f<<<x>log<<<'--password=XXXXXX'"},
		{"(cat)<<<'a<<<b'<<<\"--password " + fake + "\"", "(cat)<<<'a<<<b'<<<\"--password XXXXXX\""},
		{"(cat)&>log<<<'Authorization: Bearer " + fake + "'", "(cat)&>log<<<'Authorization: XXXXXX'"},
		{"(docker login -p " + fake + ")<<<x y", "(docker login -p XXXXXX)<<<x y"},
		{"(docker login -p " + fake + ")<<<'--password=" + fake + "'", "(docker login -p XXXXXX)<<<'--password=XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'--password second'", "(docker login -p XXXXXX)<<<'--password XXXXXX'"},
		{"(docker login -p " + fake + ")<<<\"--password second\"", "(docker login -p XXXXXX)<<<\"--password XXXXXX\""},
		{"(docker login -p " + fake + ")<<<'--password '\"second\"", "(docker login -p XXXXXX)<<<'--password '\"XXXXXX\""},
		{"(docker login -p " + fake + ")<<<\"--password \"'second'", "(docker login -p XXXXXX)<<<\"--password \"'XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'--password second'\"\"", "(docker login -p XXXXXX)<<<'--password XXXXXX'\"\""},
		{"(docker login -p " + fake + ")<<<'--password=alpha;beta'", "(docker login -p XXXXXX)<<<'--password=XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'--password alpha;beta'", "(docker login -p XXXXXX)<<<'--password XXXXXX'"},
		{"(docker login -p " + fake + ")<<<\"--password=alpha;beta\"", "(docker login -p XXXXXX)<<<\"--password=XXXXXX\""},
		{"(docker login -p " + fake + ")<<<'--password=alpha&beta'", "(docker login -p XXXXXX)<<<'--password=XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'--password alpha|beta'", "(docker login -p XXXXXX)<<<'--password XXXXXX'"},
		{"(docker login -p " + fake + ")<<< '--password second'", "(docker login -p XXXXXX)<<< '--password XXXXXX'"},
		{"( (docker login -p " + fake + ")<<< '--password second')", "( (docker login -p XXXXXX)<<< '--password XXXXXX')"},
		{"(docker login -p " + fake + ")<<< '--password second'>/dev/null", "(docker login -p XXXXXX)<<< '--password XXXXXX'>/dev/null"},
		{"(docker login -p " + fake + ")<<<--password\\ second", "(docker login -p XXXXXX)<<<--password\\ XXXXXX"},
		{"(docker login -p " + fake + ")<<<$'--password second'", "(docker login -p XXXXXX)<<<$'--password XXXXXX'"},
		{"(docker login -p " + fake + ")<<<$'--password=a\\'b " + fake + "'", "(docker login -p XXXXXX)<<<$'--password=XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'--password=second'>/dev/null", "(docker login -p XXXXXX)<<<'--password=XXXXXX'>/dev/null"},
		{"(docker login -p first)<<<safe>$(docker login -p second)", "(docker login -p XXXXXX)<<<safe>$(docker login -p XXXXXX)"},
		{"(docker login -p " + fake + ")<<<'--password \"two words\"'", "(docker login -p XXXXXX)<<<'--password XXXXXX'"},
		{"(docker login -p " + fake + ")<<<\"--password 'two words'\"", "(docker login -p XXXXXX)<<<\"--password XXXXXX\""},
		{"(docker login -p " + fake + ")<<<'Authorization: Bearer second'", "(docker login -p XXXXXX)<<<'Authorization: XXXXXX'"},
		{"(docker login -p " + fake + ")<<<\"Authorization: Bearer second\"", "(docker login -p XXXXXX)<<<\"Authorization: XXXXXX\""},
		{"(docker login -p " + fake + ")<<<' Authorization: Bearer second'", "(docker login -p XXXXXX)<<<' Authorization: XXXXXX'"},
		{"(docker login -p " + fake + ")<<<\" Authorization: Bearer second\"", "(docker login -p XXXXXX)<<<\" Authorization: XXXXXX\""},
		{"(docker login -p " + fake + ")<<<'Authorization: Bearer two words'", "(docker login -p XXXXXX)<<<'Authorization: XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'{\"password\": \"two words\"}'", "(docker login -p XXXXXX)<<<'{\"password\": \"XXXXXX\"}'"},
		{"(docker login -p " + fake + ")<<<\"{\\\"password\\\": \\\"two words\\\"}\"", "(docker login -p XXXXXX)<<<\"{\\\"password\\\": \\\"XXXXXX\\\"}\""},
		{"(docker login -p " + fake + ")<<<'x;docker login -p second'", "(docker login -p XXXXXX)<<<'x;docker login -p XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'true;mysql -psecond'", "(docker login -p XXXXXX)<<<'true;mysql -pXXXXXX'"},
		{"(docker login -p " + fake + ")<<<'(docker login -p second)'", "(docker login -p XXXXXX)<<<'(docker login -p XXXXXX)'"},
		{"(docker login -p " + fake + ")<<<'bash -c \"docker login -p second\"'", "(docker login -p XXXXXX)<<<'bash -c \"docker login -p XXXXXX\"'"},
		{"(docker login -p " + fake + ")<<<'--password=a&b'", "(docker login -p XXXXXX)<<<'--password=XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'--password a|b'", "(docker login -p XXXXXX)<<<'--password XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'true&&mysql -psecond'", "(docker login -p XXXXXX)<<<'true&&mysql -pXXXXXX'"},
		{"(docker login -p " + fake + ")<<<'true||docker login -p second'", "(docker login -p XXXXXX)<<<'true||docker login -p XXXXXX'"},
		{"(docker login -p " + fake + ")<<<'x;docker login -p second)')", "(docker login -p XXXXXX)<<<'x;docker login -p XXXXXX')"},
		{"lftp -c '(open -u deploy,y)<<<z)-ua,SECRET'", "lftp -c '(open -u deploy,XXXXXX)<<<z)-ua,XXXXXX'"},
		{"lftp -c '(open -u deploy,y)<<<z),SECRET'", "lftp -c '(open -u deploy,XXXXXX)<<<z),XXXXXX'"},
		{"lftp -c '(open -u deploy,y)<<<z)-u'", "lftp -c '(open -u deploy,XXXXXX)<<<z)-u'"},
		{"(docker login -p " + fake + ")<<<\"--password second \\$HOME\"", "(docker login -p XXXXXX)<<<\"--password XXXXXX \\$HOME\""},
		{"(docker login -p " + fake + ")<<<\"--password second $HOME\"", "(docker login -p XXXXXX)<<<\"--password XXXXXX $HOME\""},
		{"(docker login -p " + fake + ")<<<\"--password second $(whoami)\"", "(docker login -p XXXXXX)<<<\"--password XXXXXX $(whoami)\""},
		{"(docker login -p " + fake + ")<<<\"--password second \\$(whoami)\"' tail'", "(docker login -p XXXXXX)<<<\"--password XXXXXX \\$(whoami)\"' tail'"},
		{"(cat)<<<\"--password sec\"'ret'\" \\$(whoami)\"", "(cat)<<<\"--password XXXXXX \\$(whoami)\""},
		{"(docker login -p " + fake + ")<<<\"--password second $'unchanged'\"", "(docker login -p XXXXXX)<<<\"--password XXXXXX $'unchanged'\""},
		{"(docker login -p " + fake + ")0<<<--password=" + fake, "(docker login -p XXXXXX)0<<<--password=XXXXXX"},
		{"( (docker login -p " + fake + ")<<<'--password=second')", "( (docker login -p XXXXXX)<<<'--password=XXXXXX')"},
		{"( (docker login -p " + fake + ")<<<'--password=second)')", "( (docker login -p XXXXXX)<<<'--password=XXXXXX')"},
		{"( (docker login -p " + fake + ")<<<--password=second\\))", "( (docker login -p XXXXXX)<<<--password=XXXXXX)"},
		{"( (docker login -p " + fake + ")<<<safe)<<<--password=second", "( (docker login -p XXXXXX)<<<safe)<<<--password=XXXXXX"},
		{"( (docker login -p " + fake + " )<<<safe)<<<--password=second", "( (docker login -p XXXXXX )<<<safe)<<<--password=XXXXXX"},
		{"( (docker login -p " + fake + ")<<<safe)<<<'--password second'", "( (docker login -p XXXXXX)<<<safe)<<<'--password XXXXXX'"},
		{"(docker login -p )", "(docker login -p )"},
		{"(docker login -p ) && echo ok", "(docker login -p ) && echo ok"},
		{"(\\\n(docker login -p " + fake + "))", "(\\\n(docker login -p XXXXXX))"},
		{"('('docker login -p 8080:80)", "('('docker login -p 8080:80)"},
		{"(tool --password --" + fake + ")", "(tool --password XXXXXX)"},
		{"(docker login -p " + fake + ")<<<'(tool --password --second)'", "(docker login -p XXXXXX)<<<'(tool --password XXXXXX)'"},
		{"(cat)<<<'--password=" + fake + "'", "(cat)<<<'--password=XXXXXX'"},
		{"(cat)<<<--password=" + fake, "(cat)<<<--password=XXXXXX"},
		{"(cat)<<<'Authorization: Bearer " + fake + "'", "(cat)<<<'Authorization: XXXXXX'"},
		{"(cat)<<< 'Authorization: Bearer " + fake + "'", "(cat)<<< 'Authorization: XXXXXX'"},
		{"(docker login -p) ; echo ok", "(docker login -p) ; echo ok"},
		// In a heredoc body a ) is text, so it stays part of the password.
		{"(cat <<EOF\n--password )>" + fake + "\nEOF\n)", "(cat <<EOF\n--password XXXXXX>XXXXXX\nEOF\n)"},
		{"(cat <<-EOF\n--password )" + fake + "\nEOF\n)", "(cat <<-EOF\n--password XXXXXX\nEOF\n)"},
		{"(cat <<EOF <<EOF\nfoo\nEOF\n--password )>" + fake + "\nEOF\n)", "(cat <<EOF <<EOF\nfoo\nEOF\n--password XXXXXX>XXXXXX\nEOF\n)"},
		{"(docker login -p " + fake + "); cat <<EOF\nx\nEOF", "(docker login -p XXXXXX); cat <<EOF\nx\nEOF"},
		// Only a real heredoc keeps the ) on a word, and only in its body.
		{"echo '<<'; (docker login -p " + fake + ")", "echo '<<'; (docker login -p XXXXXX)"},
		{"echo \"<<EOF\"; (docker login -p " + fake + ")", "echo \"<<EOF\"; (docker login -p XXXXXX)"},
		{"echo \\<<EOF; (docker login -p " + fake + ")", "echo \\<<EOF; (docker login -p XXXXXX)"},
		{"# <<EOF\n(docker login -p " + fake + ")", "# <<EOF\n(docker login -p XXXXXX)"},
		{"cat <<< EOF; (docker login -p " + fake + ")", "cat <<< EOF; (docker login -p XXXXXX)"},
		{"((x = 1<<2)); (docker login -p " + fake + ")", "((x = 1<<2)); (docker login -p XXXXXX)"},
		{"for ((i=0; i<1<<2; i++)); do :; done\n(docker login -p " + fake + ")", "for ((i=0; i<1<<2; i++)); do :; done\n(docker login -p XXXXXX)"},
		{"cat <<EOF\nx\nEOF\n(docker login -p " + fake + ")", "cat <<EOF\nx\nEOF\n(docker login -p XXXXXX)"},
		{"cat <<'A' <<-B\n)\nA\n\t)\n\tB\n(docker login -p " + fake + ")", "cat <<'A' <<-B\n)\nA\n\t)\n\tB\n(docker login -p XXXXXX)"},
		// A quoted ( after a path is part of the name, so this is not docker.
		{"(./'('docker login -p 8080:80)", "(./'('docker login -p 8080:80)"},
		{"(/usr/bin/docker login -p " + fake + ")", "(/usr/bin/docker login -p XXXXXX)"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactArg_ShellRedirections(t *testing.T) {
	const fake = "fake-pass"
	for _, tc := range []struct{ in, want string }{
		// The & or | of a redirection does not end the command.
		{"curl -s https://x >/dev/null 2>&1 -u me:" + fake, "curl -s https://x >/dev/null 2>&1 -u me:XXXXXX"},
		{"curl -s https://x &>/dev/null -u me:" + fake, "curl -s https://x &>/dev/null -u me:XXXXXX"},
		{"curl -s https://x &>>log -u me:" + fake, "curl -s https://x &>>log -u me:XXXXXX"},
		{"curl -s https://x >& log -u me:" + fake, "curl -s https://x >& log -u me:XXXXXX"},
		{"curl -s https://x >| log -u me:" + fake, "curl -s https://x >| log -u me:XXXXXX"},
		{"mysql 2>&1 -p" + fake + " app", "mysql 2>&1 -pXXXXXX app"},
		{"mysql 0<&3 -p" + fake + " app", "mysql 0<&3 -pXXXXXX app"},
		{"mysql 2>&- -p" + fake + " app", "mysql 2>&- -pXXXXXX app"},
		{"mysql 2>\\\n&1 -p" + fake + " app", "mysql 2>\\\n&1 -pXXXXXX app"},
		{"redis-cli 2>&1 -a " + fake + " ping", "redis-cli 2>&1 -a XXXXXX ping"},
		{"sshpass 2>&1 -p " + fake + " ssh host", "sshpass 2>&1 -p XXXXXX ssh host"},
		{"2>&1 mysql -p" + fake + " app", "2>&1 mysql -pXXXXXX app"},
		// A redirection and its target are not arguments of the command.
		{"sshpass 2>/dev/null -p " + fake + " ssh host", "sshpass 2>/dev/null -p XXXXXX ssh host"},
		{"sshpass > log -p " + fake + " ssh host", "sshpass > log -p XXXXXX ssh host"},
		{"docker 2>&1 login -p " + fake + " reg", "docker 2>&1 login -p XXXXXX reg"},
		{"redis-cli -a 2>&1 " + fake + " ping", "redis-cli -a 2>&1 XXXXXX ping"},
		{"redis-cli -a > log " + fake + " ping", "redis-cli -a > log XXXXXX ping"},
		{"curl -u 2>/dev/null me:" + fake + " https://x", "curl -u 2>/dev/null me:XXXXXX https://x"},
		{"bash -c 2>&1 'mysql -p" + fake + "'", "bash -c 2>&1 'mysql -pXXXXXX'"},
		{"mysql > $(mysql -p" + fake + ")", "mysql > $(mysql -pXXXXXX)"},
		{"tool >; mysql -p" + fake, "tool >; mysql -pXXXXXX"},
		// A redirection attached to a word is not part of it.
		{"curl -u>&2 me:" + fake, "curl -u>&2 me:XXXXXX"},
		{"curl -u >&2 me:" + fake, "curl -u >&2 me:XXXXXX"},
		{"curl -u>log me:" + fake, "curl -u>log me:XXXXXX"},
		{"curl -u >log me:" + fake, "curl -u >log me:XXXXXX"},
		{"curl -u> log me:" + fake, "curl -u> log me:XXXXXX"},
		{"mysql>log -p" + fake, "mysql>log -pXXXXXX"},
		// Only the last of several joined redirections can take the next word.
		{"curl -u>a> b me:" + fake, "curl -u>a> b me:XXXXXX"},
		{"curl -u >a> b me:" + fake, "curl -u >a> b me:XXXXXX"},
		{"curl -u > a> b me:" + fake, "curl -u > a> b me:XXXXXX"},
		{"curl -u>a>b me:" + fake, "curl -u>a>b me:XXXXXX"},
		{"curl -u >\\\n log me:" + fake, "curl -u >\\\n log me:XXXXXX"},
		{"curl -u {fd}>log me:" + fake, "curl -u {fd}>log me:XXXXXX"},
		// Neither is a heredoc or here-string, but its text can be a secret.
		{"sshpass <<<x -p " + fake + " ssh host", "sshpass <<<x -p XXXXXX ssh host"},
		{"sshpass <<< x -p " + fake + " ssh host", "sshpass <<< x -p XXXXXX ssh host"},
		{"sshpass <<EOF -p " + fake + " ssh host\nx\nEOF", "sshpass <<EOF -p XXXXXX ssh host\nx\nEOF"},
		{"mysql<<EOF -p" + fake + " app\nx\nEOF", "mysql<<EOF -pXXXXXX app\nx\nEOF"},
		{"mysql<<<x -p" + fake + " app", "mysql<<<x -pXXXXXX app"},
		// Text in a heredoc body and a here-string is not a redirection.
		{"cat <<EOF\n--password >" + fake + "\nEOF", "cat <<EOF\n--password XXXXXX>XXXXXX\nEOF"},
		{"tool --password <<<" + fake, "tool --password <<<XXXXXX"},
		{"curl -u me:" + fake + "&>log", "curl -u me:XXXXXX&>log"},
		{"(docker login -p " + fake + ")>&2", "(docker login -p XXXXXX)>&2"},
		{"(docker login -p " + fake + ")&>log", "(docker login -p XXXXXX)&>log"},
		{"(docker login -p " + fake + ")>| log", "(docker login -p XXXXXX)>| log"},
		{"(docker login -p " + fake + ")>log 2>&1", "(docker login -p XXXXXX)>log 2>&1"},
		{"(docker login -p " + fake + ")<>log", "(docker login -p XXXXXX)<>log"},
		{"(docker login -p " + fake + ")>> log", "(docker login -p XXXXXX)>> log"},
		// A real separator still does, so mkdir -p and ssh -p keep their value.
		{"mysql 2>&1 & mkdir -pv /data", "mysql 2>&1 & mkdir -pv /data"},
		{"mysql 2>&1 && mkdir -pv /data", "mysql 2>&1 && mkdir -pv /data"},
		{"mysql 2>&1&&mkdir -pv /data", "mysql 2>&1&&mkdir -pv /data"},
		{"mysql 2>&1 | ssh -p2222 host", "mysql 2>&1 | ssh -p2222 host"},
		{"mysql 2>&1|ssh -p2222 host", "mysql 2>&1|ssh -p2222 host"},
		{"mysql |& ssh -p2222 host", "mysql |& ssh -p2222 host"},
		{"mysql 2>&1; ssh -p2222 host", "mysql 2>&1; ssh -p2222 host"},
		// A quoted or escaped > is text, so the & after it is a separator.
		{"mysql '>'& ssh -p2222 host", "mysql '>'& ssh -p2222 host"},
		{"mysql \\>& ssh -p2222 host", "mysql \\>& ssh -p2222 host"},
		{"echo x\\>&sshpass -p " + fake + " ssh host", "echo x\\>&sshpass -p XXXXXX ssh host"},
		// A redirection attached to a password stays, as it is not part of it.
		{"mysql -p" + fake + ">&1", "mysql -pXXXXXX>&1"},
		{"mysql -p" + fake + ">&2", "mysql -pXXXXXX>&2"},
		{"mysql -p" + fake + "2>&1 app", "mysql -pXXXXXX>&1 app"},
		{"mysql -p" + fake + ">log>&2 app", "mysql -pXXXXXX>log>&2 app"},
		{"mysql -p'" + fake + "'>\"$LOG\" app", "mysql -pXXXXXX>\"$LOG\" app"},
		{"mysql -p\"a>&2" + fake + "\" app", "mysql -pXXXXXX app"},
		{"mysql -pa\\>\\&2" + fake + " app", "mysql -pXXXXXX app"},
		{"curl -u me:" + fake + ">&2 https://x", "curl -u me:XXXXXX>&2 https://x"},
		{"(docker login -p " + fake + ")2>&1", "(docker login -p XXXXXX)2>&1"},
		{"(docker login -p " + fake + ">&2)", "(docker login -p XXXXXX>&2)"},
		// Heredoc and here-string text is still masked with it, and the report
		// shows that there was a here-string.
		{"cat <<EOF\nmysql -pa>&2" + fake + "\nEOF", "cat <<EOF\nmysql -pXXXXXX>XXXXXX\nEOF"},
		{"cat <<EOF\nmysql -pXXXXXX>XXXXXX\nEOF", "cat <<EOF\nmysql -pXXXXXX>XXXXXX\nEOF"},
		{"cat <<EOF\nmysql -pa>&2<<<" + fake + "\nEOF", "cat <<EOF\nmysql -pXXXXXX<<<XXXXXX\nEOF"},
		{"cat <<EOF\nmysql -pa<" + fake + "\nEOF", "cat <<EOF\nmysql -pXXXXXX<XXXXXX\nEOF"},
		{"mysql -pa<<<" + fake, "mysql -pXXXXXX<<<XXXXXX"},
		{"mysql -pa>log<<<" + fake, "mysql -pXXXXXX>log<<<XXXXXX"},
		{"mysql -pa>&2<<<" + fake + " app", "mysql -pXXXXXX>&2<<<XXXXXX app"},
		{"mysql -pa<<<'" + fake + " x'>log app", "mysql -pXXXXXX<<<XXXXXX>log app"},
		{"mysql -pa<<\\\n<" + fake, "mysql -pXXXXXX<<<XXXXXX"},
		{"mysql -pXXXXXX>&2<<<XXXXXX", "mysql -pXXXXXX>&2<<<XXXXXX"},
		{"mysql -pXXXXXX<<<XXXXXX", "mysql -pXXXXXX<<<XXXXXX"},
		{"tool --password a<<<" + fake, "tool --password XXXXXX<<<XXXXXX"},
		{"curl -u<<<me:" + fake, "curl -u<<<me:XXXXXX"},
		{"mysql -pa<<< one app", "mysql -pXXXXXX<<< one app"},
		{"mysql -pa>&2<<< one app", "mysql -pXXXXXX>&2<<< one app"},
		{"tool --password <<< " + fake, "tool --password <<< XXXXXX"},
		{"curl -u\"$(cat<<<me):pw\"<<<" + fake, "curl -u$(cat<<<me):XXXXXX<<<XXXXXX"},
		// A quoted or escaped < or > is part of the password, not an operator.
		{"mysql -p'a<<<" + fake + "' app", "mysql -pXXXXXX app"},
		{`mysql -p"a<<<` + fake + `" app`, "mysql -pXXXXXX app"},
		{`mysql -pa\<\<\<` + fake + " app", "mysql -pXXXXXX app"},
		{"mysql -p$'a\\'<<<" + fake + "' app", "mysql -pXXXXXX app"},
		{"cat <<EOF\nmysql -p'a>" + fake + "' app\nEOF", "cat <<EOF\nmysql -pXXXXXX app\nEOF"},
		// A substitution in quotes is still run.
		{`mysql -p"$(cat<<<` + fake + `)" app`, "mysql -pXXXXXX<<<XXXXXX app"},
		// \' does not end $'...'.
		{"mysql -p$'a\\'>" + fake + "' app", "mysql -pXXXXXX app"},
		{"mysql -pa<<EOF\nx\nEOF", "mysql -pXXXXXX\nx\nEOF"},
		{"(mysql -pa<<<" + fake + ")", "(mysql -pXXXXXX<<<XXXXXX)"},
		// A line continuation can split an operator.
		{"curl -u>\\\n& 2 me:" + fake, "curl -u>\\\n& 2 me:XXXXXX"},
		{"curl -u <\\\n> log me:" + fake, "curl -u <\\\n> log me:XXXXXX"},
		{"curl -u &\\\n>log me:" + fake, "curl -u &\\\n>log me:XXXXXX"},
		{"curl -u 2\\\n>&1 me:" + fake, "curl -u 2\\\n>&1 me:XXXXXX"},
		// A process substitution is part of a word or a target, not a redirection.
		{"curl -u > >(tee log) me:" + fake, "curl -u > >(tee log) me:XXXXXX"},
		{"curl -u 2> >(mysql -p" + fake + ") me:" + fake, "curl -u 2> >(mysql -pXXXXXX) me:XXXXXX"},
		{"curl -K <(echo x)>log -u me:" + fake, "curl -K <(echo x)>log -u me:XXXXXX"},
		{"curl -K <(echo x)> log -u me:" + fake, "curl -K <(echo x)> log -u me:XXXXXX"},
		{"mysql <(cat x 2>&1)>&2 -p" + fake, "mysql <(cat x 2>&1)>&2 -pXXXXXX"},
		// In lftp commands & always ends the command.
		{"lftp -c 'ls >& open -u me," + fake + " host'", "lftp -c 'ls >& open -u me,XXXXXX host'"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}

	t.Run("many joined redirections", func(t *testing.T) {
		script := "true " + strings.Repeat(">x\\\n", (maxRedactionInputBytes-64)/4) + " ; mysql -p" + fake
		assert.Equal(t, strings.Replace(script, fake, "XXXXXX", 1), redactArg(script))
		// Copying the rest of the word for each one takes over 250 MB. TotalAlloc
		// is that of the whole process, so the lowest of a few runs counts, and
		// only the splitting is measured.
		bodies := heredocBodies(script)
		lowest := uint64(math.MaxUint64)
		for range 5 {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			shellPieces(script, bodies, false)
			runtime.ReadMemStats(&after)
			lowest = min(lowest, after.TotalAlloc-before.TotalAlloc)
		}
		assert.Less(t, lowest, uint64(20<<20))
	})

	t.Run("many digits before joined heredocs", func(t *testing.T) {
		word := strings.Repeat("1", maxRedactionInputBytes/2)
		word += strings.Repeat("<<a", (maxRedactionInputBytes-len(word)-64)/3)
		start := time.Now()
		redactArg("true " + word)
		assert.Less(t, time.Since(start), 5*time.Second)
	})
}

func TestRedactCommandLine_RegistryLoginPassword(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{
			[]string{"sh", "-c", "docker login -u ci -p " + fake + " registry.example.com && docker push registry.example.com/app"},
			[]string{"sh", "-c", "docker login -u ci -p XXXXXX registry.example.com && docker push registry.example.com/app"},
		},
		{
			[]string{"podman", "login", "-u", "ci", "-p", fake, "quay.io"},
			[]string{"podman", "login", "-u", "ci", "-p", "XXXXXX", "quay.io"},
		},
		{
			[]string{"helm", "registry", "login", "registry.example.com", "-u", "ci", "-p", fake},
			[]string{"helm", "registry", "login", "registry.example.com", "-u", "ci", "-p", "XXXXXX"},
		},
		{
			[]string{"sudo", "buildah", "login", "-u", "ci", "-p" + fake, "quay.io"},
			[]string{"sudo", "buildah", "login", "-u", "ci", "-pXXXXXX", "quay.io"},
		},
		{
			[]string{"sh", "-c", "oras login r.example.com -u ci -p " + fake + "; crane auth login r.example.com -u ci -p " + fake},
			[]string{"sh", "-c", "oras login r.example.com -u ci -p XXXXXX; crane auth login r.example.com -u ci -p XXXXXX"},
		},
		// Global options before login, with a value or without one.
		{
			[]string{"docker", "-H", "tcp://build:2375", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "-H", "tcp://build:2375", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		{
			[]string{"docker", "--debug", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "--debug", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		{
			[]string{"podman", "--root", "/var/lib/ci", "login", "-u", "ci", "-p", fake, "quay.io"},
			[]string{"podman", "--root", "/var/lib/ci", "login", "-u", "ci", "-p", "XXXXXX", "quay.io"},
		},
		// An option's value is only that value, also with an '=' in it or
		// when it looks like another option.
		{
			[]string{"podman", "--storage-opt", "overlay.mount_program=/usr/bin/fuse-overlayfs", "login", "-u", "ci", "-p", fake, "quay.io"},
			[]string{"podman", "--storage-opt", "overlay.mount_program=/usr/bin/fuse-overlayfs", "login", "-u", "ci", "-p", "XXXXXX", "quay.io"},
		},
		{
			[]string{"docker", "--config", "--context", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "--config", "--context", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		// A value option at the end of a group, as -c in -Dc, and podman's
		// --max-workers.
		{
			[]string{"docker", "-Dc", "default", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "-Dc", "default", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		// An attached value is the option's own, so the next word is read.
		{
			[]string{"docker", "-cproduction", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "-cproduction", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		{
			[]string{"docker", "-Dcproduction", "login", "-u", "ci", "-p" + fake, "r.example.com"},
			[]string{"docker", "-Dcproduction", "login", "-u", "ci", "-pXXXXXX", "r.example.com"},
		},
		{
			[]string{"docker", "-D", "-c", "default", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "-D", "-c", "default", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		{
			[]string{"podman", "--max-workers", "4", "login", "-u", "ci", "-p" + fake, "quay.io"},
			[]string{"podman", "--max-workers", "4", "login", "-u", "ci", "-pXXXXXX", "quay.io"},
		},
		// A client named right after a ( group opener still logs in, and the
		// ) that closes the group stays.
		{
			[]string{"sh", "-c", "(docker login -p " + fake + " r)"},
			[]string{"sh", "-c", "(docker login -p XXXXXX r)"},
		},
		{
			[]string{"sh", "-c", "(docker login -u ci -p " + fake + ")"},
			[]string{"sh", "-c", "(docker login -u ci -p XXXXXX)"},
		},
		{
			[]string{"sh", "-c", "true && (sudo docker login -p " + fake + " r) && echo done"},
			[]string{"sh", "-c", "true && (sudo docker login -p XXXXXX r) && echo done"},
		},
		{
			[]string{"sh", "-c", "(true && docker login -p " + fake + ")"},
			[]string{"sh", "-c", "(true && docker login -p XXXXXX)"},
		},
		// The ) stays for every way the password is written.
		{
			[]string{"sh", "-c", `(docker login -p "` + fake + `")`},
			[]string{"sh", "-c", "(docker login -p XXXXXX)"},
		},
		{
			[]string{"sh", "-c", "(docker login -p" + fake + ")"},
			[]string{"sh", "-c", "(docker login -pXXXXXX)"},
		},
		{
			[]string{"sh", "-c", "(docker login --password=" + fake + ")"},
			[]string{"sh", "-c", "(docker login --password=XXXXXX)"},
		},
		// A quoted ) does not close the group.
		{
			[]string{"sh", "-c", "(echo ')'; docker login -p " + fake + ")"},
			[]string{"sh", "-c", "(echo ')'; docker login -p XXXXXX)"},
		},
		// sshpass is named right after a group opener too.
		{
			[]string{"sh", "-c", "(sshpass -p " + fake + " ssh host)"},
			[]string{"sh", "-c", "(sshpass -p XXXXXX ssh host)"},
		},
		{
			[]string{"sh", "-c", "(sshpass -p" + fake + " ssh host)"},
			[]string{"sh", "-c", "(sshpass -pXXXXXX ssh host)"},
		},
		// A quoted ( is text, so it names no client.
		{
			[]string{"sh", "-c", `echo "(docker" login -p 8080:80`},
			[]string{"sh", "-c", `echo "(docker" login -p 8080:80`},
		},
		{
			[]string{"sh", "-c", `echo '(docker' login -p 8080:80`},
			[]string{"sh", "-c", `echo '(docker' login -p 8080:80`},
		},
		{
			[]string{"sh", "-c", `echo \(docker login -p 8080:80`},
			[]string{"sh", "-c", `echo \(docker login -p 8080:80`},
		},
		// A literal (sshpass reads no sshpass options, so curl -u stays masked.
		{
			[]string{"curl", "(sshpass", "-P", "-u", "user:" + fake},
			[]string{"curl", "(sshpass", "-P", "-u", "user:XXXXXX"},
		},
		{
			[]string{"sh", "-c", "curl '(sshpass' -P -u user:" + fake},
			[]string{"sh", "-c", "curl '(sshpass' -P -u user:XXXXXX"},
		},
		// Text that is not a group is left as written.
		{
			[]string{"sh", "-c", "echo (docker) login -p 8080:80"},
			[]string{"sh", "-c", "echo (docker) login -p 8080:80"},
		},
		// A registry client run inside a container still logs in.
		{
			[]string{"docker", "run", "alpine", "docker", "login", "-u", "ci", "-p", fake, "r.example.com"},
			[]string{"docker", "run", "alpine", "docker", "login", "-u", "ci", "-p", "XXXXXX", "r.example.com"},
		},
		{
			[]string{"helm", "--kube-context", "prod", "registry", "login", "r.example.com", "-u", "ci", "-p", fake},
			[]string{"helm", "--kube-context", "prod", "registry", "login", "r.example.com", "-u", "ci", "-p", "XXXXXX"},
		},
		// -p outside login is a port, also in the command after a login, and
		// when login is only a value, as a container's name.
		{
			[]string{"docker", "run", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "-p", "8080:80", "nginx"},
		},
		{
			[]string{"docker", "run", "--name", "login", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "--name", "login", "-p", "8080:80", "nginx"},
		},
		{
			[]string{"sh", "-c", "sudo podman run --name login -p8080:80 nginx"},
			[]string{"sh", "-c", "sudo podman run --name login -p8080:80 nginx"},
		},
		{
			[]string{"docker", "--context", "login", "run", "-p", "8080:80", "nginx"},
			[]string{"docker", "--context", "login", "run", "-p", "8080:80", "nginx"},
		},
		{
			[]string{"docker", "run", "--name", "docker", "--label", "login", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "--name", "docker", "--label", "login", "-p", "8080:80", "nginx"},
		},
		{
			[]string{"sh", "-c", "docker --context login run -p8080:80 nginx"},
			[]string{"sh", "-c", "docker --context login run -p8080:80 nginx"},
		},
		{
			[]string{"docker", "--debug", "run", "-it", "--rm", "alpine", "login", "-p", "8080:80"},
			[]string{"docker", "--debug", "run", "-it", "--rm", "alpine", "login", "-p", "8080:80"},
		},
		// The value of a run option can be named docker or login: it is not a
		// registry client, so the port stays, and a real nested login is masked.
		{
			[]string{"docker", "run", "-e", "docker", "-e", "login", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "-e", "docker", "-e", "login", "-p", "8080:80", "nginx"},
		},
		{
			[]string{"sh", "-c", "docker run -e docker -e login -p 8080:80 nginx"},
			[]string{"sh", "-c", "docker run -e docker -e login -p 8080:80 nginx"},
		},
		{
			[]string{"podman", "run", "--env", "docker", "-p", "8080:80", "nginx"},
			[]string{"podman", "run", "--env", "docker", "-p", "8080:80", "nginx"},
		},
		{
			[]string{"docker", "run", "-e", "A=1", "alpine", "docker", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "-e", "A=1", "alpine", "docker", "login", "-p", "XXXXXX", "registry"},
		},
		// A run option can end a group of short options.
		{
			[]string{"docker", "run", "-ite", "docker", "-e", "login", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "-ite", "docker", "-e", "login", "-p", "8080:80", "nginx"},
		},
		// A registry client chosen as the entrypoint still logs in.
		{
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"sh", "-c", "docker run --rm --entrypoint docker docker:cli login -p " + fake + " registry"},
			[]string{"sh", "-c", "docker run --rm --entrypoint docker docker:cli login -p XXXXXX registry"},
		},
		{
			[]string{"docker", "run", "--entrypoint=/usr/bin/docker", "docker:cli", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "--entrypoint=/usr/bin/docker", "docker:cli", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "run", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "run", "-p", "8080:80", "nginx"},
		},
		// A registry client chosen as the entrypoint still logs in.
		{
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"sh", "-c", "docker run --rm --entrypoint docker docker:cli login -p " + fake + " registry"},
			[]string{"sh", "-c", "docker run --rm --entrypoint docker docker:cli login -p XXXXXX registry"},
		},
		{
			[]string{"docker", "run", "--entrypoint=/usr/bin/docker", "docker:cli", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "--entrypoint=/usr/bin/docker", "docker:cli", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"docker", "run", "--entrypoint=docker", "docker:cli", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "--entrypoint=docker", "docker:cli", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "run", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "--entrypoint", "docker", "docker:cli", "run", "-p", "8080:80", "nginx"},
		},
		// Attached and unknown option values do not hide a nested login.
		{
			[]string{"docker", "run", "--entrypoint=xargs", "-i=false", "alpine", "-p", "docker", "login", "-p", fake},
			[]string{"docker", "run", "--entrypoint=xargs", "-i=false", "alpine", "-p", "docker", "login", "-p", "XXXXXX"},
		},
		{
			[]string{"docker", "run", "--entrypoint=xargs", "-v/tmp:/c", "alpine", "-p", "docker", "login", "-p", fake},
			[]string{"docker", "run", "--entrypoint=xargs", "-v/tmp:/c", "alpine", "-p", "docker", "login", "-p", "XXXXXX"},
		},
		{
			[]string{"docker", "run", "alpine", "echo", "run", "-p", "docker", "login", "-p", fake},
			[]string{"docker", "run", "alpine", "echo", "run", "-p", "docker", "login", "-p", "XXXXXX"},
		},
		{
			[]string{"docker", "run", "--log-driver", "json-file", "-e", "docker", "-e", "login", "-p", "8080:80", "nginx"},
			[]string{"docker", "run", "--log-driver", "json-file", "-e", "docker", "-e", "login", "-p", "8080:80", "nginx"},
		},
		// Words after the image are not run options.
		{
			[]string{"docker", "run", "alpine", "xargs", "-p", "docker", "login", "-p", fake, "registry"},
			[]string{"docker", "run", "alpine", "xargs", "-p", "docker", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"sh", "-c", "docker run --rm alpine xargs -p docker login -p " + fake + " registry"},
			[]string{"sh", "-c", "docker run --rm alpine xargs -p docker login -p XXXXXX registry"},
		},
		{
			[]string{"sudo", "-u", "root", "docker", "login", "-p", fake, "registry"},
			[]string{"sudo", "-u", "root", "docker", "login", "-p", "XXXXXX", "registry"},
		},
		{
			[]string{"sh", "-c", "docker login -u ci -p " + fake + " r.example.com && docker run -p 8080:80 nginx"},
			[]string{"sh", "-c", "docker login -u ci -p XXXXXX r.example.com && docker run -p 8080:80 nginx"},
		},
	} {
		redactCommandLine(tc.in)
		assert.Equal(t, tc.want, tc.in)
	}
}

func TestRedactArg_AWSConfigureSet(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"aws configure set aws_secret_access_key " + fake + " && aws s3 ls", "aws configure set aws_secret_access_key XXXXXX && aws s3 ls"},
		{"aws configure set aws_session_token '" + fake + "'", "aws configure set aws_session_token XXXXXX"},
		{"aws configure set profile.ci.aws_secret_access_key " + fake, "aws configure set profile.ci.aws_secret_access_key XXXXXX"},
		// Options can come between the words.
		{"aws configure set aws_secret_access_key " + fake + " --profile ci", "aws configure set aws_secret_access_key XXXXXX --profile ci"},
		{"aws configure set --profile ci aws_secret_access_key " + fake, "aws configure set --profile ci aws_secret_access_key XXXXXX"},
		{"aws configure set aws_secret_access_key --profile ci " + fake, "aws configure set aws_secret_access_key --profile ci XXXXXX"},
		{"aws configure set aws_secret_access_key --profile=ci --debug " + fake, "aws configure set aws_secret_access_key --profile=ci --debug XXXXXX"},
		{"aws --region us-east-1 configure --profile ci set aws_secret_access_key " + fake, "aws --region us-east-1 configure --profile ci set aws_secret_access_key XXXXXX"},
		{"aws --profile configure configure set aws_secret_access_key " + fake, "aws --profile configure configure set aws_secret_access_key XXXXXX"},
		{"aws configure set --profile token aws_secret_access_key " + fake, "aws configure set --profile token aws_secret_access_key XXXXXX"},
		// The CLI also takes a short form of an option, and quotes change nothing.
		{"aws configure set --prof ci aws_secret_access_key " + fake, "aws configure set --prof ci aws_secret_access_key XXXXXX"},
		{"aws configure set aws_secret_access_key --reg us-east-1 " + fake, "aws configure set aws_secret_access_key --reg us-east-1 XXXXXX"},
		{"aws configure set aws_secret_access_key '--profile' ci " + fake, "aws configure set aws_secret_access_key '--profile' ci XXXXXX"},
		{"aws configure set aws_secret_access_key '--profile=ci' '" + fake + "'", "aws configure set aws_secret_access_key '--profile=ci' XXXXXX"},
		// After -- the value can look like an option.
		{"aws configure set aws_secret_access_key -- --" + fake + " --profile ci", "aws configure set aws_secret_access_key -- XXXXXX --profile ci"},
		{"aws configure set aws_secret_access_key --profile ci -- --profile", "aws configure set aws_secret_access_key --profile ci -- XXXXXX"},
		{"aws configure set -- aws_secret_access_key --" + fake, "aws configure set -- aws_secret_access_key XXXXXX"},
		{"aws configure set -- aws_secret_access_key --profile", "aws configure set -- aws_secret_access_key XXXXXX"},
		// Quoted options of the CLI are kept too.
		{"aws configure set aws_secret_access_key '--no-verify-ssl' --no-pag " + fake, "aws configure set aws_secret_access_key '--no-verify-ssl' --no-pag XXXXXX"},
		// A redirection is not the value.
		{"aws configure set aws_secret_access_key 2>/dev/null " + fake, "aws configure set aws_secret_access_key 2>/dev/null XXXXXX"},
		{"aws configure set 2> /dev/null aws_secret_access_key >>log " + fake + " <in", "aws configure set 2> /dev/null aws_secret_access_key >>log XXXXXX <in"},
		{"aws configure set aws_secret_access_key >/dev/null 2>&1 " + fake + "; ./run now", "aws configure set aws_secret_access_key >/dev/null 2>&1 XXXXXX; ./run now"},
		{"aws configure set aws_secret_access_key &>/dev/null " + fake, "aws configure set aws_secret_access_key &>/dev/null XXXXXX"},
		{"aws configure set aws_secret_access_key >|/dev/null " + fake, "aws configure set aws_secret_access_key >|/dev/null XXXXXX"},
		{"aws configure set aws_secret_access_key >| file " + fake, "aws configure set aws_secret_access_key >| file XXXXXX"},
		{"aws configure set aws_secret_access_key 2>|file " + fake, "aws configure set aws_secret_access_key 2>|file XXXXXX"},
		// A redirection joined to the value is not part of it.
		{"aws configure set aws_secret_access_key " + fake + ">log", "aws configure set aws_secret_access_key XXXXXX>log"},
		{"aws configure set aws_secret_access_key '2>/dev/null'", "aws configure set aws_secret_access_key XXXXXX"},
		{"aws configure set aws_secret_access_key & ./run now", "aws configure set aws_secret_access_key & ./run now"},
		// The value can read true or false.
		{"aws configure set aws_session_token true", "aws configure set aws_session_token XXXXXX"},
		{"aws configure set aws_session_token --debug 'false' --profile ci", "aws configure set aws_session_token --debug XXXXXX --profile ci"},
		// A password another flag asks to mask is masked even if it looks like an AWS option.
		{"redis-server --logfile configure --rename-command set token --require" + "pass '--profile=ci'", "redis-server --logfile configure --rename-command set token --require" + "pass XXXXXX"},
		// Settings that are not secrets, and other commands, stay.
		{"aws configure set cli_follow_urlparam false", "aws configure set cli_follow_urlparam false"},
		{"aws configure set region us-east-1", "aws configure set region us-east-1"},
		{"aws configure set region us-east-1 && echo token next", "aws configure set region us-east-1 && echo token next"},
		{"aws configure set web_identity_token_file /var/run/token", "aws configure set web_identity_token_file /var/run/token"},
		{"aws configure get aws_secret_access_key --profile ci", "aws configure get aws_secret_access_key --profile ci"},
		{"aws configure set aws_secret_access_key; ./run now", "aws configure set aws_secret_access_key; ./run now"},
		{"./configure --prefix=/usr && set token next", "./configure --prefix=/usr && set token next"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}

	// aws is the image's entrypoint.
	argv := []string{"configure", "set", "aws_session_token", fake, "--profile", "ci"}
	redactCommandLine(argv)
	assert.Equal(t, []string{"configure", "set", "aws_session_token", "XXXXXX", "--profile", "ci"}, argv)

	for _, value := range []string{"true", "false"} {
		argv = []string{"aws", "configure", "set", "aws_session_token", value}
		redactCommandLine(argv)
		assert.Equal(t, []string{"aws", "configure", "set", "aws_session_token", "XXXXXX"}, argv)
	}

	argv = []string{"configure", "set", "--", "aws_session_token", "--" + fake}
	redactCommandLine(argv)
	assert.Equal(t, []string{"configure", "set", "--", "aws_session_token", "XXXXXX"}, argv)

	argv = []string{"configure", "set", "aws_session_token", "--password=" + fake, fake}
	redactCommandLine(argv)
	assert.Equal(t, []string{"configure", "set", "aws_session_token", "--password=XXXXXX", "XXXXXX"}, argv)

	argv = []string{"configure", "set", "--prof", "ci", "aws_session_token", "--", "--" + fake}
	redactCommandLine(argv)
	assert.Equal(t, []string{"configure", "set", "--prof", "ci", "aws_session_token", "--", "XXXXXX"}, argv)
}

func TestRemoveData_RedactsVolumeSecrets(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]any{"name": "app"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []any{map[string]any{"name": "app", "image": "app:1"}},
					"volumes": []any{
						map[string]any{"name": "src", "gitRepo": map[string]any{"repository": "https://bot:" + fake + "@git.example.com/org/app.git"}},
						map[string]any{"name": "share", "flexVolume": map[string]any{
							"driver":  "example.com/cifs",
							"options": map[string]any{"username": "svc", "password": fake, "readonly": "true"},
						}},
						map[string]any{"name": "data", "emptyDir": map[string]any{}},
					},
				},
			},
		},
	}
	w := workloadinterface.NewWorkloadObj(obj)
	removeData(w)

	raw, ok := workloadinterface.InspectMap(w.GetObject(), "spec", "template", "spec", "volumes")
	require.True(t, ok)
	volumes := raw.([]any)
	require.Len(t, volumes, 3)
	assert.Equal(t, "https://bot:XXXXXX@git.example.com/org/app.git", volumes[0].(map[string]any)["gitRepo"].(map[string]any)["repository"])
	assert.Equal(t, map[string]any{"username": "svc", "password": "XXXXXX", "readonly": "true"}, volumes[1].(map[string]any)["flexVolume"].(map[string]any)["options"])
	assert.Equal(t, map[string]any{"name": "data", "emptyDir": map[string]any{}}, volumes[2])
}

// A PodTemplate keeps its pod spec at template.spec, and a password option
// spelled like a boolean is still a password.
func TestRemoveData_RedactsPodTemplateVolumeSecrets(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "v1",
		"kind":       "PodTemplate",
		"metadata":   map[string]any{"name": "app"},
		"template": map[string]any{
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": "app", "image": "app:1"}},
				"volumes": []any{
					map[string]any{"name": "src", "gitRepo": map[string]any{"repository": "https://bot:" + fake + "@git.example.com/org/app.git"}},
					map[string]any{"name": "share", "flexVolume": map[string]any{
						"driver":  "example.com/cifs",
						"options": map[string]any{"username": "svc", "password": "true", "token": "false", "readonly": "false"},
					}},
				},
			},
		},
	}
	w := workloadinterface.NewWorkloadObj(obj)
	removeData(w)

	raw, ok := workloadinterface.InspectMap(w.GetObject(), "template", "spec", "volumes")
	require.True(t, ok)
	volumes := raw.([]any)
	require.Len(t, volumes, 2)
	assert.Equal(t, "https://bot:XXXXXX@git.example.com/org/app.git", volumes[0].(map[string]any)["gitRepo"].(map[string]any)["repository"])
	assert.Equal(t, map[string]any{"username": "svc", "password": "XXXXXX", "token": "XXXXXX", "readonly": "false"}, volumes[1].(map[string]any)["flexVolume"].(map[string]any)["options"])
}

func TestRedactShellContinuations(t *testing.T) {
	const continuation = "\\\n"
	tests := []struct {
		name, input, want string
	}{
		{"pending curl user", "curl -u " + continuation + "  user:" + fake + " https://example.com/", "curl -u " + continuation + "  user:XXXXXX https://example.com/"},
		{"pending quoted password", "app --password " + continuation + "  '-" + fake + "' --port 80", "app --password " + continuation + "  XXXXXX --port 80"},
		{"split client and flag", "cu" + continuation + "rl --us" + continuation + "er user:" + fake, "cu" + continuation + "rl --us" + continuation + "er user:XXXXXX"},
		{"split double quoted value", "curl -u \"user:fa" + continuation + "ke\" --verbose", "curl -u \"user:XXXXXX\" --verbose"},
		{"literal single quoted continuation", "app --password 'true" + continuation + "' --verbose", "app --password XXXXXX --verbose"},
		{"preserve ordinary words", "echo a" + continuation + "b \"c" + continuation + "d\" 'e" + continuation + "f'", "echo a" + continuation + "b \"c" + continuation + "d\" 'e" + continuation + "f'"},
		{"real newline after continuation", "curl -u " + continuation + "\necho ready", "curl -u " + continuation + "\necho ready"},
		{"semicolon after continuation", "curl -u " + continuation + "; echo ready", "curl -u " + continuation + "; echo ready"},
		{"pipe after continuation", "curl -u " + continuation + "| echo ready", "curl -u " + continuation + "| echo ready"},
		{"ampersand after continuation", "curl -u " + continuation + "&& echo ready", "curl -u " + continuation + "&& echo ready"},
		{"escaped backslash then newline", "echo path\\\\\napp --password " + fake, "echo path\\\\\napp --password XXXXXX"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			argv := []string{"sh", "-c", tc.input}
			redactCommandLine(argv)
			t.Logf("sanitized synthetic command: %q", argv[2])
			assert.Equal(t, tc.want, argv[2])
		})
	}
}

func TestRedactArg_UserPasswordPairs(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"smbclient //fs/share -U admin%" + fake + " -c ls", "smbclient //fs/share -U admin%XXXXXX -c ls"},
		{"smbclient //fs/share -Uadmin%" + fake, "smbclient //fs/share -Uadmin%XXXXXX"},
		{"smbclient //fs/share --user=admin%" + fake, "smbclient //fs/share --user=admin%XXXXXX"},
		{"smbclient //fs/share --user 'CORP\\admin%" + fake + "'", "smbclient //fs/share --user 'CORP\\admin%XXXXXX'"},
		{"rpcclient -U admin%" + fake + " dc", "rpcclient -U admin%XXXXXX dc"},
		{"net ads join -U Administrator%" + fake, "net ads join -U Administrator%XXXXXX"},
		{"sh -c 'smbget -U admin%" + fake + " smb://fs/share/f'", "sh -c 'smbget -U admin%XXXXXX smb://fs/share/f'"},
		{"lftp -u deploy," + fake + " sftp://host", "lftp -u deploy,XXXXXX sftp://host"},
		{"lftp -udeploy," + fake + " sftp://host", "lftp -udeploy,XXXXXX sftp://host"},
		{"lftp -u deploy,-" + fake + " sftp://host", "lftp -u deploy,XXXXXX sftp://host"},
		// lftp scripts log in with open -u, in every command of the script.
		{"lftp -c 'open -u deploy," + fake + " sftp://h; mirror a b'", "lftp -c 'open -u deploy,XXXXXX sftp://h; mirror a b'"},
		{"lftp -e 'set net:timeout 5; open -u deploy," + fake + " sftp://h; bye'", "lftp -e 'set net:timeout 5; open -u deploy,XXXXXX sftp://h; bye'"},
		{"sh -c \"lftp -c 'open -u deploy," + fake + " sftp://h && mirror a b'\"", "sh -c \"lftp -c 'open -u deploy,XXXXXX sftp://h && mirror a b'\""},
		{"lftp -c 'open -u deploy sftp://h; mirror a b'", "lftp -c 'open -u deploy sftp://h; mirror a b'"},
		// lftp also splits at a space, then at ':'.
		{"lftp -u deploy:" + fake + " sftp://host", "lftp -u deploy:XXXXXX sftp://host"},
		{"lftp -udeploy:" + fake + " sftp://host", "lftp -udeploy:XXXXXX sftp://host"},
		{"lftp -u 'deploy " + fake + "' sftp://host", "lftp -u 'deploy XXXXXX' sftp://host"},
		{"lftp -c 'open -u deploy:" + fake + " sftp://h'", "lftp -c 'open -u deploy:XXXXXX sftp://h'"},
		{"lftp -u deploy," + fake + ":x sftp://host", "lftp -u deploy,XXXXXX sftp://host"},
		// open -e in an lftp script runs lftp commands too.
		{"lftp -c 'open -e \"open -u deploy," + fake + " sftp://h\" sftp://outer'", "lftp -c 'open -e \"open -u deploy,XXXXXX sftp://h\" sftp://outer'"},
		{"lftp -e 'open -e \"open -u deploy:" + fake + " sftp://h\" sftp://outer'", "lftp -e 'open -e \"open -u deploy:XXXXXX sftp://h\" sftp://outer'"},
		// lftp option groups and attached values, as getopt reads them.
		{"lftp -du deploy," + fake + " sftp://host", "lftp -du deploy,XXXXXX sftp://host"},
		{"lftp -dudeploy," + fake + " sftp://host", "lftp -dudeploy,XXXXXX sftp://host"},
		{"lftp '-eopen -u deploy," + fake + " sftp://h'", "lftp '-eopen -u deploy,XXXXXX sftp://h'"},
		{"lftp -dc 'open -u deploy," + fake + " sftp://h'", "lftp -dc 'open -u deploy,XXXXXX sftp://h'"},
		{"lftp -c 'open -du deploy," + fake + " sftp://h'", "lftp -c 'open -du deploy,XXXXXX sftp://h'"},
		{"lftp -p 2222 -u deploy sftp://host", "lftp -p 2222 -u deploy sftp://host"},
		{"sort -du a,b", "sort -du a,b"},
		// connect is lftp's alias of open; --execute is the long -e; () groups.
		{"lftp -c 'connect -u deploy," + fake + " sftp://h; ls'", "lftp -c 'connect -u deploy,XXXXXX sftp://h; ls'"},
		{"lftp --execute 'open -u deploy," + fake + " sftp://h'", "lftp --execute 'open -u deploy,XXXXXX sftp://h'"},
		{"lftp '--execute=open -u deploy," + fake + " sftp://h'", "lftp '--execute=open -u deploy,XXXXXX sftp://h'"},
		{"lftp -c '(open -u deploy," + fake + " sftp://h; ls) & wait'", "lftp -c '(open -u deploy,XXXXXX sftp://h; ls) & wait'"},
		{"connect -u a,b", "connect -u a,b"},
		{"(open -u a,b)", "(open -u a,b)"},
		// lftp reads a command name in any case, or a unique prefix of it.
		{"lftp -c 'OPEN -u deploy," + fake + " sftp://h'", "lftp -c 'OPEN -u deploy,XXXXXX sftp://h'"},
		{"lftp -c 'connec -u deploy," + fake + " sftp://h'", "lftp -c 'connec -u deploy,XXXXXX sftp://h'"},
		{"lftp -c 'o -u deploy," + fake + " sftp://h; ls'", "lftp -c 'o -u deploy,XXXXXX sftp://h; ls'"},
		{"lftp -e 'set net:timeout 5; Op -u deploy:" + fake + " sftp://h'", "lftp -e 'set net:timeout 5; Op -u deploy:XXXXXX sftp://h'"},
		{"sh -c \"lftp -c '(CONNECT -u deploy," + fake + " sftp://h)'\"", "sh -c \"lftp -c '(CONNECT -u deploy,XXXXXX sftp://h)'\""},
		// co is both command and connect, so it runs neither.
		{"lftp -c 'co -u a,b'", "lftp -c 'co -u a,b'"},
		{"OPEN -u a,b", "OPEN -u a,b"},
		{"o -u a,b", "o -u a,b"},
		// lftp's user command, or login, takes the password after the user.
		{"lftp -c 'user deploy " + fake + "; open sftp://h'", "lftp -c 'user deploy XXXXXX; open sftp://h'"},
		{"lftp -e 'USER deploy " + fake + "' sftp://h", "lftp -e 'USER deploy XXXXXX' sftp://h"},
		{"lftp -c 'login deploy " + fake + "; logi deploy " + fake + "'", "lftp -c 'login deploy XXXXXX; logi deploy XXXXXX'"},
		{"lftp -c 'user deploy; open sftp://h'", "lftp -c 'user deploy; open sftp://h'"},
		{"lftp -c 'echo user deploy x'", "lftp -c 'echo user deploy x'"},
		{"user deploy x", "user deploy x"},
		{"sh -c 'login deploy x'", "sh -c 'login deploy x'"},
		// curl keeps splitting at ':'.
		{"curl -u admin:" + fake + " http://x", "curl -u admin:XXXXXX http://x"},
		{"curl -u admin%40corp:" + fake + " http://x", "curl -u admin%40corp:XXXXXX http://x"},
		// A user without a password stays as it is.
		{"smbclient //fs/share -U admin -N", "smbclient //fs/share -U admin -N"},
		{"lftp -u deploy sftp://host", "lftp -u deploy sftp://host"},
		{"smbclient //fs/share -U admin%", "smbclient //fs/share -U admin%"},
		// Other programs' -U and -u stay as they are.
		{"psql -U admin%x db", "psql -U admin%x db"},
		{"sort -u a,b", "sort -u a,b"},
		{"smbclient -L fs -N; psql -U admin%x db", "smbclient -L fs -N; psql -U admin%x db"},
		{"lftp -e mirror sftp://h; sort -u a,b", "lftp -e mirror sftp://h; sort -u a,b"},
		// open -u is lftp's only inside an lftp script, and only as the
		// command: quoted or not, a word that echo prints is text.
		{"open -u a,b", "open -u a,b"},
		{"lftp -c 'echo \"(open\" -u a,b'", "lftp -c 'echo \"(open\" -u a,b'"},
		{"lftp -c 'echo open -u a,b; echo (connect -u a,b'", "lftp -c 'echo open -u a,b; echo (connect -u a,b'"},
		{"lftp -c '( open -u deploy," + fake + " sftp://h )'", "lftp -c '( open -u deploy,XXXXXX sftp://h )'"},
		{"sh -c 'open -u a,b; ls'", "sh -c 'open -u a,b; ls'"},
		{"lftp -f job.lftp; sed -e 's/open -u a,b//' f", "lftp -f job.lftp; sed -e 's/open -u a,b//' f"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactArg_RegistryAndEtcdUserPassword(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"etcdctl --endpoints=http://etcd:2379 --user root:" + fake + " get / --prefix", "etcdctl --endpoints=http://etcd:2379 --user root:XXXXXX get / --prefix"},
		{"ETCDCTL_API=3 /usr/local/bin/etcdctl --user=root:" + fake + " get /", "ETCDCTL_API=3 /usr/local/bin/etcdctl --user=root:XXXXXX get /"},
		{"etcdctl --user 'root:a b:" + fake + "' get /", "etcdctl --user 'root:XXXXXX' get /"},
		{"skopeo inspect --creds ci:" + fake + " docker://a.example.com/app", "skopeo inspect --creds ci:XXXXXX docker://a.example.com/app"},
		{"skopeo copy --src-creds ci:" + fake + " --dest-creds=ci:" + fake + " docker://a/app docker://b/app", "skopeo copy --src-creds ci:XXXXXX --dest-creds=ci:XXXXXX docker://a/app docker://b/app"},
		{"skopeo sync --screds=ci:" + fake + " --dcreds ci:" + fake + " a b", "skopeo sync --screds=ci:XXXXXX --dcreds ci:XXXXXX a b"},
		{"sudo podman pull --creds ci:" + fake + " a.example.com/app", "sudo podman pull --creds ci:XXXXXX a.example.com/app"},
		{"buildah push --creds=ci:" + fake + " app a.example.com/app", "buildah push --creds=ci:XXXXXX app a.example.com/app"},
		// No password in the value, or another command's flag.
		{"etcdctl --user root get /", "etcdctl --user root get /"},
		{"skopeo inspect --creds ci docker://a.example.com/app", "skopeo inspect --creds ci docker://a.example.com/app"},
		{"skopeo copy --src-no-creds docker://a/app docker://b/app", "skopeo copy --src-no-creds docker://a/app docker://b/app"},
		{"etcdctl get / && docker run --user 1000:1000 nginx", "etcdctl get / && docker run --user 1000:1000 nginx"},
		{"podman run --user 1000:1000 nginx", "podman run --user 1000:1000 nginx"},
		// etcdctl names the container, so --user before the image is podman's.
		{"podman run --name etcdctl --user 1000:1000 nginx", "podman run --name etcdctl --user 1000:1000 nginx"},
		{"podman run --name etcdctl --user 1000:1000 etcd:v3 --user root:" + fake + " get /", "podman run --name etcdctl --user 1000:1000 etcd:v3 --user root:XXXXXX get /"},
		{"podman run --entrypoint etcdctl etcd:v3 --user root:" + fake + " get /", "podman run --entrypoint etcdctl etcd:v3 --user root:XXXXXX get /"},
		{"docker run --name etcdctl --log-driver json-file --user 1000:1000 nginx", "docker run --name etcdctl --log-driver json-file --user 1000:1000 nginx"},
		{"docker run --name etcdctl --log-driver json-file etcd:v3 --user root:" + fake + " get /", "docker run --name etcdctl --log-driver json-file etcd:v3 --user root:XXXXXX get /"},
		{"podman run --name etcdctl --uidmap 0:100000:65536 --retry 3 --user 1000:1000 etcd:v3 --user root:" + fake, "podman run --name etcdctl --uidmap 0:100000:65536 --retry 3 --user 1000:1000 etcd:v3 --user root:XXXXXX"},
		{"docker run --entrypoint=curl img:1 -sSu ci:" + fake, "docker run --entrypoint=curl img:1 -sSu ci:XXXXXX"},
		{"docker run --entrypoint=lftp -e A=b img:1 -e 'open -u ci," + fake + " host'", "docker run --entrypoint=lftp -e A=b img:1 -e 'open -u ci,XXXXXX host'"},
		{"docker run --entrypoint=docker docker:cli run --entrypoint=curl -u 1000:1000 curl:8 -u ci:" + fake, "docker run --entrypoint=docker docker:cli run --entrypoint=curl -u 1000:1000 curl:8 -u ci:XXXXXX"},
		{"docker run --entrypoint docker docker:cli run --entrypoint curl -u 1000:1000 curl:8 -u ci:" + fake, "docker run --entrypoint docker docker:cli run --entrypoint curl -u 1000:1000 curl:8 -u ci:XXXXXX"},
		{"podman run --name etcdctl --passwd-entry a:b --group-entry a:b --user 1000:1000 etcd:v3", "podman run --name etcdctl --passwd-entry XXXXXX --group-entry a:b --user 1000:1000 etcd:v3"},
		{"docker container create --name etcdctl --user 1000:1000 etcd:v3 --user root:" + fake, "docker container create --name etcdctl --user 1000:1000 etcd:v3 --user root:XXXXXX"},
		{"docker run --name etcdctl --entrypoint docker docker:cli run --user 1000:1000 alpine", "docker run --name etcdctl --entrypoint docker docker:cli run --user 1000:1000 alpine"},
		{"podman run --name etcdctl img docker run --user 1000:1000 etcd:v3 etcdctl --user root:" + fake, "podman run --name etcdctl img docker run --user 1000:1000 etcd:v3 etcdctl --user root:XXXXXX"},
		// A client named after the image keeps its flags past its own run.
		{"docker run --name etcdctl alpine podman run --creds bob:" + fake + " img", "docker run --name etcdctl alpine podman run --creds bob:XXXXXX img"},
		{"podman run --entrypoint etcdctl --user 1000:1000 etcd:v3 --user root:" + fake, "podman run --entrypoint etcdctl --user 1000:1000 etcd:v3 --user root:XXXXXX"},
		{"docker run --name etcdctl --entrypoint docker docker:cli exec --user 1000:1000 c sh", "docker run --name etcdctl --entrypoint docker docker:cli exec --user 1000:1000 c sh"},
		{"docker run --name etcdctl --entrypoint docker docker:cli exec c etcdctl --user root:" + fake, "docker run --name etcdctl --entrypoint docker docker:cli exec c etcdctl --user root:XXXXXX"},
		{"podman run --entrypoint=etcdctl --user 1000:1000 etcd:v3 --user root:" + fake, "podman run --entrypoint=etcdctl --user 1000:1000 etcd:v3 --user root:XXXXXX"},
		{"docker run --entrypoint=/usr/bin/curl -u 1000:1000 img:8 -u ci:" + fake, "docker run --entrypoint=/usr/bin/curl -u 1000:1000 img:8 -u ci:XXXXXX"},
		{"docker compose run --entrypoint=curl web -u ci:" + fake, "docker compose run --entrypoint=curl web -u ci:XXXXXX"},
		{"docker exec web sudo -n curl -u ci:" + fake + " https://a.example.com", "docker exec web sudo -n curl -u ci:XXXXXX https://a.example.com"},
		{"docker run web sudo -n curl -u ci:" + fake + " https://a.example.com", "docker run web sudo -n curl -u ci:XXXXXX https://a.example.com"},
		{"docker run --name curl a.example.com/login -u ci:" + fake, "docker run --name curl a.example.com/login -u ci:XXXXXX"},
		{"docker run --name curl curl:8 -u ci:" + fake + " https://a.example.com", "docker run --name curl curl:8 -u ci:XXXXXX https://a.example.com"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}

	argv := []string{"skopeo", "copy", "--src-creds", "ci:" + fake, "--dest-creds=ci:" + fake, "docker://a/app", "docker://b/app"}
	redactCommandLine(argv)
	assert.Equal(t, []string{"skopeo", "copy", "--src-creds", "ci:XXXXXX", "--dest-creds=ci:XXXXXX", "docker://a/app", "docker://b/app"}, argv)
}

func TestRedactArg_CurlCookie(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"curl -fsS -b session=" + fake + " https://app.example.com/health", "curl -fsS -b XXXXXX https://app.example.com/health"},
		{"curl --cookie sid=" + fake + " https://app.example.com/sync", "curl --cookie XXXXXX https://app.example.com/sync"},
		{"curl --cookie=sid=" + fake + " https://x", "curl --cookie=XXXXXX https://x"},
		{"curl -bsid=" + fake + " https://x", "curl -bXXXXXX https://x"},
		{`curl -b "sid=` + fake + `; theme=dark" https://x`, "curl -b XXXXXX https://x"},
		{"curl -b -sid=" + fake + " https://x", "curl -b XXXXXX https://x"},
		{"curl -b '-usid=" + fake + ":tail' https://x", "curl -b XXXXXX https://x"},
		{"curl --cookie --user=sid=" + fake + ":tail https://x", "curl --cookie XXXXXX https://x"},
		{"sh -c 'curl -fsS -b session=" + fake + " https://app.example.com/health'", "sh -c 'curl -fsS -b XXXXXX https://app.example.com/health'"},
		{"sudo curl -b sid=" + fake + " https://x", "sudo curl -b XXXXXX https://x"},
		// Cookie jar paths (no '=') and empty cookie values stay intact.
		{"curl -b cookies.txt https://x", "curl -b cookies.txt https://x"},
		{"curl --cookie /tmp/cookies.txt https://x", "curl --cookie /tmp/cookies.txt https://x"},
		{"curl --cookie=cookies.txt https://x", "curl --cookie=cookies.txt https://x"},
		{"curl -bcookies.txt https://x", "curl -bcookies.txt https://x"},
		{"curl -b - https://x", "curl -b - https://x"},
		{"curl -b sid= https://x", "curl -b sid= https://x"},
		{"curl --cookie= https://x", "curl --cookie= https://x"},
		// Non-curl tools, client-specific flags, and subsequent commands.
		{"grep -b foo=bar file", "grep -b foo=bar file"},
		{"sqlcmd -S curl -U sa -b -P" + fake, "sqlcmd -S curl -U sa -b -PXXXXXX"},
		{"sqlcmd -S curl -U sa -b -P" + fake + "=1", "sqlcmd -S curl -U sa -b -PXXXXXX"},
		{"curl -b \\\n  sid=" + fake + " https://x", "curl -b \\\n  XXXXXX https://x"},
		{"curl -b; echo sid=" + fake, "curl -b; echo sid=" + fake},
		{"curl http://x; ls -bsid=" + fake, "curl http://x; ls -bsid=" + fake},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestLftpCommand(t *testing.T) {
	tests := []struct {
		name, want string
		ok         bool
	}{
		{"open", "open", true},
		{"OPEN", "open", true},
		{"o", "open", true},
		{"connec", "connect", true},
		{"u", "user", true},
		{"logi", "login", true},
		{"co", "co", false},
		{"lo", "lo", false},
		{"opened", "opened", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := lftpCommand(tc.name)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.ok, ok, tc.name)
	}
}

func TestRedactCommandLine_UserPasswordPairs(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{[]string{"smbclient", "//fs/share", "-U", `CORP\admin%` + fake}, []string{"smbclient", "//fs/share", "-U", `CORP\admin%XXXXXX`}},
		{[]string{"/usr/bin/smbclient", "//fs/share", "--user=admin%" + fake}, []string{"/usr/bin/smbclient", "//fs/share", "--user=admin%XXXXXX"}},
		{[]string{"lftp", "-u", "deploy," + fake, "sftp://host"}, []string{"lftp", "-u", "deploy,XXXXXX", "sftp://host"}},
		{[]string{"lftp", "-c", "open -u deploy," + fake + " sftp://h; mirror a b"}, []string{"lftp", "-c", "open -u deploy,XXXXXX sftp://h; mirror a b"}},
		{[]string{"/usr/bin/lftp", "-e", "open -u deploy," + fake + " sftp://h"}, []string{"/usr/bin/lftp", "-e", "open -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "-u", "deploy:" + fake, "sftp://host"}, []string{"lftp", "-u", "deploy:XXXXXX", "sftp://host"}},
		{[]string{"lftp", "-u", "deploy " + fake, "sftp://host"}, []string{"lftp", "-u", "deploy XXXXXX", "sftp://host"}},
		{[]string{"lftp", "-c", "open -e 'open -u deploy," + fake + " sftp://h' sftp://outer"}, []string{"lftp", "-c", "open -e 'open -u deploy,XXXXXX sftp://h' sftp://outer"}},
		{[]string{"lftp", "-du", "deploy," + fake, "sftp://host"}, []string{"lftp", "-du", "deploy,XXXXXX", "sftp://host"}},
		{[]string{"lftp", "-eopen -u deploy," + fake + " sftp://h"}, []string{"lftp", "-eopen -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "-dcopen -u deploy:" + fake + " sftp://h"}, []string{"lftp", "-dcopen -u deploy:XXXXXX sftp://h"}},
		{[]string{"sort", "-du", "a,b"}, []string{"sort", "-du", "a,b"}},
		{[]string{"lftp", "-econnect -u deploy," + fake + " sftp://h"}, []string{"lftp", "-econnect -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "--execute", "open -u deploy," + fake + " sftp://h"}, []string{"lftp", "--execute", "open -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "--execute=open -u deploy," + fake + " sftp://h"}, []string{"lftp", "--execute=open -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "-e(open -u deploy," + fake + " sftp://h)"}, []string{"lftp", "-e(open -u deploy,XXXXXX sftp://h)"}},
		{[]string{"lftp", "-c", "OPEN -u deploy," + fake + " sftp://h"}, []string{"lftp", "-c", "OPEN -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "--execute", "connec -u deploy," + fake + " sftp://h"}, []string{"lftp", "--execute", "connec -u deploy,XXXXXX sftp://h"}},
		{[]string{"lftp", "-c", "user deploy " + fake + "; mirror a b"}, []string{"lftp", "-c", "user deploy XXXXXX; mirror a b"}},
		{[]string{"user", "deploy", "x"}, []string{"user", "deploy", "x"}},
		{[]string{"lftp", "-c", "echo \"(open\" -u a,b"}, []string{"lftp", "-c", "echo \"(open\" -u a,b"}},
		{[]string{"lftp", "-c", "echo open -u a,b"}, []string{"lftp", "-c", "echo open -u a,b"}},
		{[]string{"lftp", "-c", "( OPEN -u deploy," + fake + " sftp://h )"}, []string{"lftp", "-c", "( OPEN -u deploy,XXXXXX sftp://h )"}},
		{[]string{"curl", "-u", "admin:" + fake, "http://x"}, []string{"curl", "-u", "admin:XXXXXX", "http://x"}},
		{[]string{"psql", "-U", "admin%x"}, []string{"psql", "-U", "admin%x"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}

	command := []string{"smbclient", "//fs/share", "-U"}
	args := []string{"admin%" + fake, "-c", "ls"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"admin%XXXXXX", "-c", "ls"}, args)
}

func TestRedactCommandLine_CurlCookie(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{[]string{"curl", "--cookie", "sid=" + fake, "https://app.example.com/sync"}, []string{"curl", "--cookie", "XXXXXX", "https://app.example.com/sync"}},
		{[]string{"curl", "-b", "sid=" + fake, "https://x"}, []string{"curl", "-b", "XXXXXX", "https://x"}},
		{[]string{"curl", "--cookie=sid=" + fake, "https://x"}, []string{"curl", "--cookie=XXXXXX", "https://x"}},
		{[]string{"curl", "-bsid=" + fake, "https://x"}, []string{"curl", "-bXXXXXX", "https://x"}},
		{[]string{"curl", "-b", "-sid=" + fake, "https://x"}, []string{"curl", "-b", "XXXXXX", "https://x"}},
		{[]string{"curl", "-b", "-usid=" + fake + ":tail", "https://x"}, []string{"curl", "-b", "XXXXXX", "https://x"}},
		{[]string{"curl", "--cookie", "--user=sid=" + fake + ":tail", "https://x"}, []string{"curl", "--cookie", "XXXXXX", "https://x"}},
		{[]string{"curl", "-b", "cookies.txt", "https://x"}, []string{"curl", "-b", "cookies.txt", "https://x"}},
		{[]string{"curl", "--cookie", "/tmp/cookies.txt", "https://x"}, []string{"curl", "--cookie", "/tmp/cookies.txt", "https://x"}},
		{[]string{"curl", "--cookie=cookies.txt", "https://x"}, []string{"curl", "--cookie=cookies.txt", "https://x"}},
		{[]string{"curl", "-b", "sid=", "https://x"}, []string{"curl", "-b", "sid=", "https://x"}},
		{[]string{"sqlcmd", "-S", "curl", "-U", "sa", "-b", "-P" + fake}, []string{"sqlcmd", "-S", "curl", "-U", "sa", "-b", "-PXXXXXX"}},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			redactCommandLine(tc.in)
			assert.Equal(t, tc.want, tc.in)
		})
	}

	command := []string{"curl", "-b"}
	args := []string{"sid=" + fake, "https://x"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"curl", "-b"}, command)
	assert.Equal(t, []string{"XXXXXX", "https://x"}, args)
}

func TestRedactArg_EntrypointWithOtherRunValues(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"docker run --entrypoint docker -e podman docker:cli login -p " + fake + " r.example.com", "docker run --entrypoint docker -e podman docker:cli login -p XXXXXX r.example.com"},
		{"docker run --entrypoint=docker -e podman docker:cli login -p " + fake + " r.example.com", "docker run --entrypoint=docker -e podman docker:cli login -p XXXXXX r.example.com"},
		{"docker run --entrypoint=docker -e login -p 8080:80 docker:cli version", "docker run --entrypoint=docker -e login -p 8080:80 docker:cli version"},
		{"docker run --entrypoint=xargs -i=false alpine -p docker login -p " + fake, "docker run --entrypoint=xargs -i=false alpine -p docker login -p XXXXXX"},
		{"docker run --entrypoint=xargs -v/tmp:/c alpine -p docker login -p " + fake, "docker run --entrypoint=xargs -v/tmp:/c alpine -p docker login -p XXXXXX"},
		{"docker run alpine xargs -p docker login -p " + fake, "docker run alpine xargs -p docker login -p XXXXXX"},
		{"docker run alpine echo run -p docker login -p " + fake, "docker run alpine echo run -p docker login -p XXXXXX"},
		{"docker run --log-driver json-file -e docker -e login -p 8080:80 nginx", "docker run --log-driver json-file -e docker -e login -p 8080:80 nginx"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactArg_AttachedValueBeforeLogin(t *testing.T) {
	// The rest of -cstage is the value of -c, so login is not a run value.
	for _, client := range []string{"xargs -p docker", "--entrypoint=docker docker:cli"} {
		in := "docker run alpine " + client + " -cstage login -p " + fake + " registry"
		want := "docker run alpine " + client + " -cstage login -p XXXXXX registry"
		assert.Equal(t, want, redactArg(in))

		argv := strings.Fields(in)
		redactCommandLine(argv)
		assert.Equal(t, strings.Fields(want), argv)
	}
}

func TestRedact_KeytoolReferenceOptions(t *testing.T) {
	sub := `$(TOKEN=` + fake + `;get)`
	tests := []struct {
		in, want []string
	}{
		// Plain variable and file names are kept, later secrets are masked.
		{[]string{"keytool", "-storepass:env", "STOREPASS", "-keypass:file", "/k"}, nil},
		{[]string{"jarsigner", "-keypass:file", "token=store", "TOKEN=" + fake}, []string{"jarsigner", "-keypass:file", "token=store", "TOKEN=XXXXXX"}},
		// Anything else is the password.
		{[]string{"keytool", "-keypass:file", sub}, []string{"keytool", "-keypass:file", "XXXXXX"}},
		{[]string{"keytool", "-storepass:env", sub}, []string{"keytool", "-storepass:env", "XXXXXX"}},
		{[]string{"keytool", "-storepass:env", fake + "!"}, []string{"keytool", "-storepass:env", "XXXXXX"}},
		// Only keytool options, and not after --.
		{[]string{"app", "-x:file", "TOKEN=" + fake}, []string{"app", "-x:file", "TOKEN=XXXXXX"}},
		{[]string{"keytool", "--", "-keypass:file", "TOKEN=" + fake}, []string{"keytool", "--", "-keypass:file", "XXXXXX"}},
		// keytool counts only when it is the command being run.
		{[]string{"app", "--", "keytool", "-keypass:file", "TOKEN=" + fake}, []string{"app", "--", "keytool", "-keypass:file", "XXXXXX"}},
		{[]string{"app", "keytool", "-keypass:file", "TOKEN=" + fake}, []string{"app", "keytool", "-keypass:file", "XXXXXX"}},
		{[]string{"echo", "keytool", "-storepass:file", "pass" + "word=" + fake}, []string{"echo", "keytool", "-storepass:file", "XXXXXX"}},
		{[]string{"sudo", "/usr/bin/keytool", "-keypass:file", "token=store"}, nil},
		// A masked word is not an option.
		{[]string{"redis-cli", "-a", "-keypass:file", "TOKEN=" + fake}, []string{"redis-cli", "-a", "XXXXXX", "XXXXXX"}},
		// Other :env flags stay readable but their value is masked.
		{[]string{"app", "--pass" + "word:env", "APP_PW"}, []string{"app", "--pass" + "word:env", "XXXXXX"}},
	}
	for _, tc := range tests {
		want := tc.want
		if want == nil {
			want = tc.in
		}
		t.Run(strings.Join(tc.in, " "), func(t *testing.T) {
			quoted := make([]string, len(tc.in))
			for i, w := range tc.in {
				quoted[i] = "'" + w + "'"
			}
			wantQuoted := make([]string, len(want))
			for i, w := range want {
				wantQuoted[i] = "'" + w + "'"
				if w == "XXXXXX" {
					wantQuoted[i] = w
				}
			}
			assert.Equal(t, strings.Join(wantQuoted, " "), redactShellAt(strings.Join(quoted, " "), 0))
			argv := slices.Clone(tc.in)
			redactCommandLine(argv)
			assert.Equal(t, want, argv)
		})
	}
}

func TestRedactCommandLine_KeytoolNeedsACommand(t *testing.T) {
	// With no command, the image's entrypoint runs the args.
	var command []string
	args := []string{"keytool", "-keypass:file", "TOKEN=" + fake}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"keytool", "-keypass:file", "XXXXXX"}, args)

	command, args = []string{"keytool"}, []string{"-keypass:file", "token=store"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"-keypass:file", "token=store"}, args)
}

// Secret-named URL query parameters are masked in the query component only;
// paths, fragments and shell boundaries stay intact.
func TestRedactURLQuerySecrets(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://api.example.com/data?token=" + fake + "&page=2", "https://api.example.com/data?token=XXXXXX&page=2"},
		{"curl https://api.example.com/data?api_key=" + fake + "&page=2", "curl https://api.example.com/data?api_key=XXXXXX&page=2"},
		{"https://api.example.com/data?token=" + fake + "#section", "https://api.example.com/data?token=XXXXXX#section"},
		{"https://api.example.com/data?api%5Fkey=" + fake, "https://api.example.com/data?api%5Fkey=XXXXXX"},
		{`curl "https://api.example.com/a&b?token=` + fake + `"`, `curl "https://api.example.com/a&b?token=XXXXXX"`},
		{"https://api.example.com/data?x=1&y=2", "https://api.example.com/data?x=1&y=2"},
		{"https://api.example.com/data#frag?token=" + fake, "https://api.example.com/data#frag?token=" + fake},
		{`curl "https://api.example.com/data?token=` + fake + `&page=2"`, `curl "https://api.example.com/data?token=XXXXXX&page=2"`},
		{"curl https://api.example.com/data?token=" + fake + " && echo done", "curl https://api.example.com/data?token=XXXXXX && echo done"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactURLQuerySecrets_Regressions(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{
			name: "script with quoted header and secret URL",
			in:   `echo "hi" https://h/[REDACTED]?token=` + fake + `; rm -rf /`,
			want: `echo "hi" https://h/[REDACTED]?token=XXXXXX; rm -rf /`,
		},
		{
			name: "second URL after fragment URL is still masked",
			in:   `curl -H "Accept: [REDACTED]" https://h/r#f; curl https://h/r2?token=` + fake,
			want: `curl -H "Accept: [REDACTED]" https://h/r#f; curl https://h/r2?token=XXXXXX`,
		},
		{
			name: "URL after leading space inside quotes keeps quoted boundary",
			in:   `echo " https://h/[REDACTED]?token=a b"`,
			want: `echo " https://h/[REDACTED]?token=XXXXXX"`,
		},
		{
			name: "URL inside command substitution does not consume closing paren",
			in:   `echo "$(curl https://h/?token=` + fake + `)"; mysql -p` + fake,
			want: `echo "$(curl https://h/?token=XXXXXX)"; mysql -pXXXXXX`,
		},
		{
			name: "quoted query value inside URL word keeps quote and masks whole value",
			in:   `curl https://h/?token='ONE;TWO' -uuser:` + fake,
			want: `curl https://h/?token='XXXXXX' -uuser:XXXXXX`,
		},
		{
			name: "shell-escaped query separator is preserved",
			in:   `curl https://h/?token=ONE\&ref=main -uuser:` + fake,
			want: `curl https://h/?token=XXXXXX\&ref=main -uuser:XXXXXX`,
		},
		{
			name: "quoted URL with shell-escaped query separator is preserved",
			in:   `curl "https://h/?token=ONE\&ref=main" -uuser:` + fake,
			want: `curl "https://h/?token=XXXXXX\&ref=main" -uuser:XXXXXX`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}
}

func TestRedactCommandLine_URLQuerySecrets(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "direct URL argument keeps non-secret query parameters",
			in:   []string{"curl", "https://h/r?ref=main&token=" + fake},
			want: []string{"curl", "https://h/r?ref=main&token=XXXXXX"},
		},
		{
			name: "direct URL argument masks semicolon inside token",
			in:   []string{"curl", "https://h/r?token=ab;c"},
			want: []string{"curl", "https://h/r?token=XXXXXX"},
		},
		{
			name: "script argument is parsed as shell and masks both secrets",
			in:   []string{"ssh", "host", "curl https://h/?token=ONE;mysql -p" + fake},
			want: []string{"ssh", "host", "curl https://h/?token=XXXXXX;mysql -pXXXXXX"},
		},
		{
			name: "postgres URL query password in command argument",
			in:   []string{"curl", "postgres://h/db?user=u&password=" + fake},
			want: []string{"curl", "postgres://h/db?user=u&password=XXXXXX"},
		},
		{
			name: "jdbc postgres URL query password in command argument",
			in:   []string{"curl", "jdbc:postgresql://h/db?user=u&password=" + fake},
			want: []string{"curl", "jdbc:postgresql://h/db?user=u&password=XXXXXX"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := append([]string(nil), tc.in...)
			redactCommandLine(got)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRedactRawURLQuerySecrets(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{
			name: "apostrophe in prose is not an opening quote",
			in:   `don't use https://h/?token=` + fake + ` and keep this text`,
			want: `don't use https://h/?token=XXXXXX and keep this text`,
		},
		{
			name: "apostrophe in prose does not hide later URL",
			in:   `don't use https://a/#f or https://b/?token=` + fake,
			want: `don't use https://a/#f or https://b/?token=XXXXXX`,
		},
		{
			name: "single-quoted raw URL keeps both quotes",
			in:   `'https://h/?token=` + fake + `'`,
			want: `'https://h/?token=XXXXXX'`,
		},
		{
			name: "apostrophe inside raw query value is masked",
			in:   `https://h/repo?token=pa'ssword`,
			want: `https://h/repo?token=XXXXXX`,
		},
		{
			name: "escaped JSON quote does not open a URL boundary",
			in:   `{"note":"say \"hi\"","url":"https://h/?token=` + fake + `"}`,
			want: `{"note":"say \"hi\"","url":"https://h/?token=XXXXXX"}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, redactURLPasswordsRaw(tc.in))
		})
	}
}

func TestRedactURLQuerySecrets_ManyURLs(t *testing.T) {
	input := strings.Repeat("http://a ", 28000)
	start := time.Now()
	assert.Equal(t, input, redactURLPasswordsRaw(input))
	assert.Less(t, time.Since(start), 2*time.Second)

	start = time.Now()
	assert.Equal(t, input, redactURLPasswords(input))
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestRedactAnnotations_NonHTTPURLQuerySecrets(t *testing.T) {
	obj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name": "app",
			"annotations": map[string]any{
				"example.com/postgres": "postgres://h/db?user=u&password=" + fake,
				"example.com/jdbc":     "jdbc:postgresql://h/db?user=u&password=" + fake,
				"example.com/note":     "don't use https://h/?token=" + fake + " and keep this text",
			},
		},
	}
	w := workloadinterface.NewWorkloadObj(obj)
	redactAnnotations(w)
	annotations := w.GetAnnotations()
	assert.Equal(t, "postgres://h/db?user=u&password=XXXXXX", annotations["example.com/postgres"])
	assert.Equal(t, "jdbc:postgresql://h/db?user=u&password=XXXXXX", annotations["example.com/jdbc"])
	assert.Equal(t, "don't use https://h/?token=XXXXXX and keep this text", annotations["example.com/note"])
}
