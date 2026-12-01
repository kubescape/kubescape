package opaprocessor

import (
	"testing"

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

func TestRedactCommandLine_FlagValueSpansCommandAndArgs(t *testing.T) {
	command := []string{"server", "--password"}
	args := []string{fake, "--port", "80"}
	redactCommandLine(command, args)
	assert.Equal(t, []string{"server", "--password"}, command)
	assert.Equal(t, []string{"XXXXXX", "--port", "80"}, args)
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
		{"--pass=" + fake, "--pass=XXXXXX"},
		{"--pwd=" + fake, "--pwd=XXXXXX"},
		{"--passphrase=" + fake, "--passphrase=XXXXXX"},
		{"--auth=" + fake, "--auth=XXXXXX"},
		{"--bearer=" + fake, "--bearer=XXXXXX"},
		{"server --db-pass " + fake, "server --db-pass XXXXXX"},
		{"--header=X-Vault-Token: " + fake, "--header=X-Vault-Token: XXXXXX"},
		// Look-alikes that are not secrets stay as they are.
		{"--bypass=on", "--bypass=on"},
		{"--passthrough=yes", "--passthrough=yes"},
		{"--author=me", "--author=me"},
		{"--authorization-mode=Node,RBAC", "--authorization-mode=Node,RBAC"},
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

func TestRedactCommandLine_CommonCredentialForms(t *testing.T) {
	mysql := []string{"mysql", "-uroot", "-p" + fake, "app"}
	redis := []string{"/usr/local/bin/redis-cli", "-a", fake, "ping"}
	curl := []string{"curl", "-u", "admin:" + fake, "http://x"}
	redactCommandLine(mysql)
	redactCommandLine(redis)
	redactCommandLine(curl)
	assert.Equal(t, []string{"mysql", "-uroot", "-pXXXXXX", "app"}, mysql)
	assert.Equal(t, []string{"/usr/local/bin/redis-cli", "-a", "XXXXXX", "ping"}, redis)
	assert.Equal(t, []string{"curl", "-u", "admin:XXXXXX", "http://x"}, curl)
}

func TestIsSecretName_AnnotationNames(t *testing.T) {
	for _, name := range []string{"db-pass", "pwd", "auth", "connection-string", "passphrase"} {
		assert.True(t, isSecretName(name), name)
	}
	for _, name := range []string{"bypass", "author", "passthrough", "auth-mode", "owner"} {
		assert.False(t, isSecretName(name), name)
	}
}

func TestRedact_ClientEdgeCases(t *testing.T) {
	shellCases := []struct {
		in, want string
	}{
		// Client is chosen only at the command position, not from option values or arguments.
		{"mysql -h curl -p" + fake + " app", "mysql -h curl -pXXXXXX app"},
		{"exec mysql -h curl -p" + fake + " app", "exec mysql -h curl -pXXXXXX app"},
		{"sh -c 'DB_HOST=curl mysql -p" + fake + " app'", "sh -c 'DB_HOST=curl mysql -pXXXXXX app'"},
		{"env DB_HOST=curl mysql -p" + fake + " app", "env DB_HOST=curl mysql -pXXXXXX app"},
		{"env -i mysql -p" + fake + " app", "env -i mysql -pXXXXXX app"},
		{"env -u FOO mysql -p" + fake + " app", "env -u FOO mysql -pXXXXXX app"},
		{"exec -a mysql-client mysql -h curl -p" + fake + " app", "exec -a mysql-client mysql -h curl -pXXXXXX app"},
		{"exec -c mysql -p" + fake + " app", "exec -c mysql -pXXXXXX app"},
		{"timeout 5 mysql -p" + fake + " app", "timeout 5 mysql -pXXXXXX app"},
		{"timeout -s KILL 5 mysql -p" + fake + " app", "timeout -s KILL 5 mysql -pXXXXXX app"},
		{"sudo mysql -p" + fake + " app", "sudo mysql -pXXXXXX app"},
		{"doas mysql -p" + fake + " app", "doas mysql -pXXXXXX app"},
		{"nice -n 10 mysql -p" + fake + " app", "nice -n 10 mysql -pXXXXXX app"},
		{"ionice -c 3 mysql -p" + fake + " app", "ionice -c 3 mysql -pXXXXXX app"},
		{"xargs mysql -p" + fake, "xargs mysql -pXXXXXX"},
		{"stdbuf -oL mysql -p" + fake, "stdbuf -oL mysql -pXXXXXX"},
		{"setsid mysql -p" + fake, "setsid mysql -pXXXXXX"},
		{"chroot /newroot mysql -p" + fake, "chroot /newroot mysql -pXXXXXX"},
		{"kubectl exec pod -- mysql -p" + fake, "kubectl exec pod -- mysql -pXXXXXX"},
		{"sh -c 'kubectl exec pod -- mysql -p" + fake + "'", "sh -c 'kubectl exec pod -- mysql -pXXXXXX'"},
		{"if mysql -p" + fake + " app; then echo ok; fi", "if mysql -pXXXXXX app; then echo ok; fi"},
		{"while ! mysql -p" + fake + " app; do sleep 1; done", "while ! mysql -pXXXXXX app; do sleep 1; done"},
		{"DB_HOST=db mysql -p" + fake + " app", "DB_HOST=db mysql -pXXXXXX app"},
		{"DB_HOST=curl mysql -p" + fake + " app", "DB_HOST=curl mysql -pXXXXXX app"},
		{"( mysql -p" + fake + " app )", "( mysql -pXXXXXX app )"},
		{"sh -c '( mysql -p" + fake + " app )'", "sh -c '( mysql -pXXXXXX app )'"},
		{"(mysql -p" + fake + " app)", "(mysql -pXXXXXX app)"},
		{"sh -c '(mysql -p" + fake + " app)'", "sh -c '(mysql -pXXXXXX app)'"},
		{"env -S mysql -p" + fake, "env -S mysql -pXXXXXX"},
		{`env -S "-i mysql -p` + fake + ` app"`, `env -S "-i mysql -pXXXXXX app"`},
		{"env --split-string=mysql -p" + fake, "env --split-string=mysql -pXXXXXX"},
		{"docker exec db mysql -p" + fake + " app", "docker exec db mysql -pXXXXXX app"},
		{"docker exec curl mysql -p" + fake + " app", "docker exec curl mysql -pXXXXXX app"},
		{"ssh host mysql -p" + fake, "ssh host mysql -pXXXXXX"},
		{"chroot /srv/env mysql -p" + fake, "chroot /srv/env mysql -pXXXXXX"},
		{"tini -- mysql -p" + fake + " app", "tini -- mysql -pXXXXXX app"},
		{"gosu app mysql -p" + fake + " app", "gosu app mysql -pXXXXXX app"},
		{"dumb-init redis-cli -a " + fake + " ping", "dumb-init redis-cli -a XXXXXX ping"},
		{"echo -- mysql -pfoo", "echo -- mysql -pfoo"},
		{"echo mysql -pfoo", "echo mysql -pfoo"},
		{"echo ok; mysql -h curl -p" + fake + " app", "echo ok; mysql -h curl -pXXXXXX app"},
		// Attached tool credentials that end in a secret-like word do not consume the following argument.
		{"mysql -pdb-pass app", "mysql -pXXXXXX app"},
		{"mysql -psecret app", "mysql -pXXXXXX app"},
		{"curl -uadmin:db-pass http://x", "curl -uadmin:XXXXXX http://x"},
		// Operands starting with '-' are still redacted for curl -u and redis-cli -a.
		{"curl -u -alice:" + fake + " http://x", "curl -u -alice:XXXXXX http://x"},
		{`curl -u "-alice:` + fake + `" http://x`, `curl -u "-alice:XXXXXX" http://x`},
		{"curl -u -alice:db-pass http://x", "curl -u -alice:XXXXXX http://x"},
		{"curl -u -u http://x", "curl -u -u http://x"},
		{"redis-cli -a -" + fake + " ping", "redis-cli -a XXXXXX ping"},
		{"redis-cli -a -a ping", "redis-cli -a XXXXXX ping"},
		{"redis-cli -a --password ping", "redis-cli -a XXXXXX ping"},
		{"redis-cli -c -a " + fake + " ping", "redis-cli -c -a XXXXXX ping"},
		{"env -S 'curl -u admin:foo;bar http://x'", "env -S 'curl -u admin:XXXXXX http://x'"},
		{"docker exec -e FOO=x db mysql -p" + fake + " app", "docker exec -e FOO=x db mysql -pXXXXXX app"},
		{"docker exec -u root db mysql -p" + fake + " app", "docker exec -u root db mysql -pXXXXXX app"},
		{"docker container exec db mysql -p" + fake + " app", "docker container exec db mysql -pXXXXXX app"},
		{"docker container exec curl mysql -p" + fake + " app", "docker container exec curl mysql -pXXXXXX app"},
		{"ssh -p 22 host mysql -p" + fake, "ssh -p 22 host mysql -pXXXXXX"},
		{"kubectl exec -n ns pod -- mysql -p" + fake, "kubectl exec -n ns pod -- mysql -pXXXXXX"},
		{"kubectl --" + "token " + fake + " get pods", "kubectl --" + "token XXXXXX get pods"},
	}
	for _, tc := range shellCases {
		t.Run("shell/"+tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, redactArg(tc.in))
		})
	}

	argvCases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "mysql option value named curl",
			in:   []string{"mysql", "-h", "curl", "-p" + fake, "app"},
			want: []string{"mysql", "-h", "curl", "-pXXXXXX", "app"},
		},
		{
			name: "env with options before mysql",
			in:   []string{"env", "-i", "-u", "FOO", "mysql", "-p" + fake, "app"},
			want: []string{"env", "-i", "-u", "FOO", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "timeout with duration before mysql",
			in:   []string{"timeout", "5", "mysql", "-p" + fake, "app"},
			want: []string{"timeout", "5", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "exec -c before mysql",
			in:   []string{"exec", "-c", "mysql", "-p" + fake, "app"},
			want: []string{"exec", "-c", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "sudo before mysql",
			in:   []string{"sudo", "mysql", "-p" + fake, "app"},
			want: []string{"sudo", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "nice -n 10 before mysql",
			in:   []string{"nice", "-n", "10", "mysql", "-p" + fake, "app"},
			want: []string{"nice", "-n", "10", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "stdbuf -oL before mysql",
			in:   []string{"stdbuf", "-oL", "mysql", "-p" + fake},
			want: []string{"stdbuf", "-oL", "mysql", "-pXXXXXX"},
		},
		{
			name: "gosu before redis-cli",
			in:   []string{"gosu", "app", "redis-cli", "-a", fake, "ping"},
			want: []string{"gosu", "app", "redis-cli", "-a", "XXXXXX", "ping"},
		},
		{
			name: "env -S before mysql",
			in:   []string{"env", "-S", "mysql", "-p" + fake},
			want: []string{"env", "-S", "mysql", "-pXXXXXX"},
		},
		{
			name: "chroot /srv/env before mysql",
			in:   []string{"chroot", "/srv/env", "mysql", "-p" + fake},
			want: []string{"chroot", "/srv/env", "mysql", "-pXXXXXX"},
		},
		{
			name: "env with MYSQL_CMD assignment",
			in:   []string{"env", "MYSQL_CMD=mysql -p" + fake + " app", "sh", "-c", "$MYSQL_CMD"},
			want: []string{"env", "MYSQL_CMD=mysql -pXXXXXX app", "sh", "-c", "$MYSQL_CMD"},
		},
		{
			name: "kubectl exec -- before mysql",
			in:   []string{"kubectl", "exec", "pod", "--", "mysql", "-p" + fake},
			want: []string{"kubectl", "exec", "pod", "--", "mysql", "-pXXXXXX"},
		},
		{
			name: "docker exec without -- before mysql",
			in:   []string{"docker", "exec", "db", "mysql", "-p" + fake, "app"},
			want: []string{"docker", "exec", "db", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "docker exec container named curl before mysql",
			in:   []string{"docker", "exec", "curl", "mysql", "-p" + fake, "app"},
			want: []string{"docker", "exec", "curl", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "ssh without -- before mysql",
			in:   []string{"ssh", "host", "mysql", "-p" + fake},
			want: []string{"ssh", "host", "mysql", "-pXXXXXX"},
		},
		{
			name: "mysql attached password ending in pass",
			in:   []string{"mysql", "-pdb-pass", "app"},
			want: []string{"mysql", "-pXXXXXX", "app"},
		},
		{
			name: "curl user starting with dash",
			in:   []string{"curl", "-u", "-alice:" + fake, "http://x"},
			want: []string{"curl", "-u", "-alice:XXXXXX", "http://x"},
		},
		{
			name: "redis-cli -c -a before password",
			in:   []string{"redis-cli", "-c", "-a", fake, "ping"},
			want: []string{"redis-cli", "-c", "-a", "XXXXXX", "ping"},
		},
		{
			name: "docker exec -e FOO=x db before mysql",
			in:   []string{"docker", "exec", "-e", "FOO=x", "db", "mysql", "-p" + fake, "app"},
			want: []string{"docker", "exec", "-e", "FOO=x", "db", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "docker exec -u root db before mysql",
			in:   []string{"docker", "exec", "-u", "root", "db", "mysql", "-p" + fake, "app"},
			want: []string{"docker", "exec", "-u", "root", "db", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "docker container exec db before mysql",
			in:   []string{"docker", "container", "exec", "db", "mysql", "-p" + fake, "app"},
			want: []string{"docker", "container", "exec", "db", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "docker container exec curl before mysql",
			in:   []string{"docker", "container", "exec", "curl", "mysql", "-p" + fake, "app"},
			want: []string{"docker", "container", "exec", "curl", "mysql", "-pXXXXXX", "app"},
		},
		{
			name: "kubectl token flag before get pods",
			in:   []string{"kubectl", "--" + "token", fake, "get", "pods"},
			want: []string{"kubectl", "--" + "token", "XXXXXX", "get", "pods"},
		},
		{
			name: "ssh -p 22 host before mysql",
			in:   []string{"ssh", "-p", "22", "host", "mysql", "-p" + fake},
			want: []string{"ssh", "-p", "22", "host", "mysql", "-pXXXXXX"},
		},
		{
			name: "kubectl exec -n ns pod -- before mysql",
			in:   []string{"kubectl", "exec", "-n", "ns", "pod", "--", "mysql", "-p" + fake},
			want: []string{"kubectl", "exec", "-n", "ns", "pod", "--", "mysql", "-pXXXXXX"},
		},
		{
			name: "redis-cli password starting with dash",
			in:   []string{"redis-cli", "-a", "-" + fake, "ping"},
			want: []string{"redis-cli", "-a", "XXXXXX", "ping"},
		},
	}
	for _, tc := range argvCases {
		t.Run("argv/"+tc.name, func(t *testing.T) {
			got := append([]string(nil), tc.in...)
			redactCommandLine(got)
			assert.Equal(t, tc.want, got)
		})
	}
}
