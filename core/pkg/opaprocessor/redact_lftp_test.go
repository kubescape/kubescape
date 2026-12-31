package opaprocessor

import (
	"strings"
	"testing"
)

func TestLftpStdinBoundaries(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"echo 'dir' | lftp", "echo 'seen' | lftp"},
		{"echo dir | /usr/bin/lftp | cat; echo dir", "echo seen | /usr/bin/lftp | cat; echo dir"},
		{"printf '%s\\n' 'dir' | lftp", "printf '%s\\n' 'seen' | lftp"},
		{"lftp <<'END'\ndir\nEND\necho dir", "lftp <<'END'\nseen\nEND\necho dir"},
		{"cat <<-END | lftp\n\tdir\n\tEND\n", "cat <<-END | lftp\n\tseen\n\tEND\n"},
		{"echo 'ls' 'dir' | lftp; echo dir", "echo 'ls' 'seen' | lftp; echo dir"},
		{"printf '%s %s %s\n' ls dir quit | lftp", "printf '%s %s %s\n' ls seen quit | lftp"},
		{"echo -e 'ls\\ndir' | lftp", "echo -e 'XXXXXX' | lftp"},
		{"printf '%s\n' ls dir quit | lftp", "printf '%s\n' ls seen quit | lftp"},
		{"printf 'cwd: %s %%\n' dir | cat", ""},
		{"echo dir | cat; lftp", ""},
		{"echo dir || lftp", ""},
		{"echo 'dir | lftp'", ""},
		{"echo dir | lftp < file", ""},
		{"echo dir > file | lftp", ""},
		{"echo dir | cat lftp", ""},
		{"cat <<END\ndir\nEND\nlftp", ""},
		{"lftp 2<<END\ndir\nEND\n", ""},
		{"echo dir | lftp; echo dir | lftp", "echo seen | lftp; echo seen | lftp"},
	} {
		want := tc.want
		if want == "" {
			want = tc.in
		}
		got := mapLftpInput(tc.in, replaceLiteralEdits("dir", "seen"))
		if got != want {
			t.Errorf("input %q: got %q, want %q", tc.in, got, want)
		}
	}
}

func TestLftpStdinCommandAndArgs(t *testing.T) {
	for _, script := range []string{
		"echo dir | lftp",
		"printf '%s\\n' dir | lftp",
		"lftp <<'END'\ndir\nquit\nEND\n",
		"cat <<END | lftp\ndir\nEND\n",
	} {
		for _, split := range []int{1, 2, 3} {
			argv := []string{"sh", "-c", script}
			redactContainerSecrets(argv[:split], argv[split:], nil)
			if argv[2] != script {
				t.Errorf("harmless stdin changed at command/args split %d", split)
			}
		}
	}
}

func replaceLiteralEdits(old, updated string) func(string) []lftpEdit {
	return func(input string) []lftpEdit {
		var edits []lftpEdit
		for start := 0; start < len(input); {
			i := strings.Index(input[start:], old)
			if i < 0 {
				break
			}
			edit := lftpEdit{start + i, start + i + len(old), updated}
			edits = append(edits, edit)
			start = edit.end
		}
		return edits
	}
}

// The transform only matches the complete emitted input. Testing with harmless
// words isolates the source mapping from the credential classifier.
func TestLftpStdinLiteralContext(t *testing.T) {
	for _, tc := range []struct{ source, emitted, want string }{
		{"echo 'ls' 'dir' | lftp", "ls dir", "echo 'ls' 'seen' | lftp"},
		{"printf '%s %s %s\\n' ls dir quit | lftp", "ls dir quit\n", "printf '%s %s %s\\n' ls seen quit | lftp"},
		{"printf -- '%d %i %u %o %x %X %% %s\\n' -2 012 +3 8 0xB 15 dir | lftp", "-2 10 3 10 b F % dir\n", "printf -- '%d %i %u %o %x %X %% %s\\n' -2 012 +3 8 0xB 15 seen | lftp"},
		{"printf '%s %d' dir | lftp", "dir 0", "printf '%s %d' seen | lftp"},
		{"echo -e 'ls\\ndir' | lftp", "ls\ndir", "echo -e 'XXXXXX' | lftp"},
	} {
		got := mapLftpInput(tc.source, func(input string) []lftpEdit {
			if input == tc.emitted {
				return replaceLiteralEdits("dir", "seen")(input)
			}
			return nil
		})
		if got != tc.want {
			t.Errorf("source %q: got %q, want %q", tc.source, got, tc.want)
		}
	}
}

// These fixtures exercise generic edit projection; no credential classifier,
// shell interpreter, or FTP client is involved.
func TestLftpStdinProjectsExactEdits(t *testing.T) {
	for _, tc := range []struct{ in, old, updated, want string }{
		{"echo 'ls x' | lftp", "x", "xx", "echo 'ls xx' | lftp"},
		{"printf '%s\\n' x dir x | lftp", "x", "xx", "printf '%s\\n' xx dir xx | lftp"},
		{"echo -ne 'ls\\ndir' | lftp", "dir", "seen", "echo -ne 'XXXXXX' | lftp"},
		{"cat - <<END | lftp\ndir\nEND\n", "dir", "seen", "cat - <<END | lftp\nseen\nEND\n"},
	} {
		if got := mapLftpInput(tc.in, replaceLiteralEdits(tc.old, tc.updated)); got != tc.want {
			t.Errorf("literal mapping: got %q, want %q", got, tc.want)
		}
	}
}

// The formatter must not allocate or scan an unbounded repeated output.
func TestLftpStdinBoundsFormattedOutput(t *testing.T) {
	args := strings.Repeat(" dir", 100)
	source := "printf '" + strings.Repeat("a", 1024) + "%s'" + args + " | lftp; echo done"
	got := mapLftpInput(source, func(string) []lftpEdit {
		t.Error("oversized rendered input was passed to the mask callback")
		return nil
	})
	if !strings.HasSuffix(got, " | lftp; echo done") || strings.Contains(got, "dir") {
		t.Error("oversized producer was not isolated from the rest of the command")
	}
}

func TestLftpStdinHeredocSource(t *testing.T) {
	const login = "user demo " + fake
	const continued = "us\\\\\ner demo " + fake
	for _, tc := range []struct{ in, want string }{
		{"(docker login -p " + fake + ")>/dev/null; lftp <<EOF\n" + login + "\nEOF\n", "(docker login -p XXXXXX)>/dev/null; lftp <<EOF\nuser demo XXXXXX\nEOF\n"},
		{"lftp <\\\n<EOF\n" + login + "\nEOF\n", "lftp <\\\n<EOF\nuser demo XXXXXX\nEOF\n"},
		{"lftp 0<\\\n\\\n<-EOF\n\t" + login + "\n\tEOF\n", "lftp 0<\\\n\\\n<-EOF\n\tuser demo XXXXXX\n\tEOF\n"},
		{"lftp 3<\\\n<EOF\n" + login + "\nEOF\n", ""},
		{"cat <\\\n<EOF\n" + login + "\nEOF\n", ""},
		{"lftp <<EO\\\nF\n" + continued + "\nEOF\n", "lftp <<EO\\\nF\nus\\\\\ner demo XXXXXX\nEOF\n"},
		{"cat <<EO\\\nF | lftp\n" + continued + "\nEOF\n", "cat <<EO\\\nF | lftp\nus\\\\\ner demo XXXXXX\nEOF\n"},
		{"lftp <<E'O'\\\nF\n" + continued + "\nEOF\n", ""},
		// The second backslash survives when any part of the delimiter
		// is quoted. It prevents the lftp command word from continuing.
		{"lftp <<'EOF'\n" + continued + "\nEOF\n", ""},
		{"cat <<\"EOF\" | lftp\n" + continued + "\nEOF\n", ""},
		{"lftp <<E\\OF\n" + continued + "\nEOF\n", ""},
		{"lftp <<E'O'F\n" + login + "\nEOF\n", "lftp <<E'O'F\nuser demo XXXXXX\nEOF\n"},
		{"cat <<-EOF | lftp\n\tus\\\\\n\ter demo " + fake + "\n\tEOF\n", "cat <<-EOF | lftp\n\tus\\\\\n\ter demo XXXXXX\n\tEOF\n"},
		{"lftp <<EOF\nuser demo " + fake[:2] + "\\\n" + fake[2:] + "\n" + login + "\nEOF\necho done", "lftp <<EOF\nuser demo XXXXXX\nuser demo XXXXXX\nEOF\necho done"},
		{"cat <<EOF | sort\n" + continued + "\nEOF\n", ""},
	} {
		argv := []string{"sh", "-c", tc.in}
		redactContainerSecrets(argv[:2], argv[2:], nil)
		want := tc.want
		if want == "" {
			want = tc.in
		}
		if argv[2] != want {
			t.Errorf("input %q: got %q, want %q", tc.in, argv[2], want)
		}
	}
}

func TestLftpStdinEchoEscapes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"echo -e '\\0165ser demo " + fake + "' | lftp", "echo -e 'XXXXXX' | lftp"},
		{"echo -e '\\0165ser' demo " + fake + " | lftp", "echo -e '\\0165ser' demo XXXXXX | lftp"},
		{"printf '\\165ser demo %s' " + fake + " | lftp", "printf '\\165ser demo %s' XXXXXX | lftp"},
		{"echo -e '\\165ser demo harmless' | lftp", ""},
		{"echo -e '\\\\0165ser demo harmless' | lftp", ""},
		{"echo -eE '\\0165ser demo harmless' | lftp", ""},
		{"echo -e 'ls\\c\\nuser demo harmless' '\\nuser demo harmless' | lftp", ""},
		{"echo -e 'user demo " + fake + "\\c' ignored | lftp", "echo -e 'XXXXXX' ignored | lftp"},
		{"echo 'user demo " + fake + "' | lf'tp'", "echo 'user demo XXXXXX' | lf'tp'"},
		{"printf '%b' 'user demo " + fake + "' | lftp; echo done", "printf XXXXXX XXXXXX | lftp; echo done"},
	} {
		argv := []string{"sh", "-c", tc.in}
		redactContainerSecrets(argv[:2], argv[2:], nil)
		want := tc.want
		if want == "" {
			want = tc.in
		}
		if argv[2] != want {
			t.Errorf("input %q: got %q, want %q", tc.in, argv[2], want)
		}
	}
}

func TestLftpStdinPrintf(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"printf -- 'user demo %s\\n' " + fake + " | lftp", "printf -- 'user demo %s\\n' XXXXXX | lftp"},
		{"printf -- | lftp", ""},
		{"printf -- '' | lftp", ""},
		{"printf '\\565ser demo %s\\n' " + fake + " | lftp", "printf '\\565ser demo %s\\n' XXXXXX | lftp"},
		{"printf '\\\\565ser demo %s\\n' harmless | lftp", ""},
		{"printf 'ls %d\\n' 1 | lftp; echo done", ""},
		{"printf -- 'ls %d\\nuser demo %s\\n' 1 " + fake + " | lftp; echo done", "printf -- 'ls %d\\nuser demo %s\\n' 1 XXXXXX | lftp; echo done"},
		{"printf 'user demo %d\\n' 012 34 | lftp", "printf 'user demo %d\\n' XXXXXX XXXXXX | lftp"},
		{"printf -- 'ls %d\\n' invalid | lftp; echo done", "printf -- XXXXXX XXXXXX | lftp; echo done"},
		{"printf 'ls %d' 0o12 | lftp", "printf XXXXXX XXXXXX | lftp"},
		{"printf 'ls %u' 18446744073709551616 | lftp", "printf XXXXXX XXXXXX | lftp"},
		{"printf -- '%b' 'user demo " + fake + "' | lftp", "printf -- XXXXXX XXXXXX | lftp"},
	} {
		argv := []string{"sh", "-c", tc.in}
		redactContainerSecrets(argv[:2], argv[2:], nil)
		want := tc.want
		if want == "" {
			want = tc.in
		}
		if argv[2] != want {
			t.Errorf("input %q: got %q, want %q", tc.in, argv[2], want)
		}
	}
}
