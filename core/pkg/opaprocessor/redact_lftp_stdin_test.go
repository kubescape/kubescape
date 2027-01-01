package opaprocessor

import (
	"strings"
	"testing"
)

func TestLftpStdinCredentials(t *testing.T) {
	// Two source backslashes become one in an unquoted heredoc. The
	// resulting backslash-newline continues the lftp command word.
	const continued = "us\\\\\ner demo " + fake
	for _, tc := range []struct{ name, script string }{
		{"pipe", "echo 'open -u deploy," + fake + " sftp://h' | lftp"},
		{"heredoc", "lftp <<EOF\nuser demo " + fake + "\nEOF\n"},
		{"direct continuation", "lftp <<EOF\n" + continued + "\nEOF\n"},
		{"cat continuation", "cat <<EOF | lftp\n" + continued + "\nEOF\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := strings.Replace(tc.script, fake, redactedValue, 1)
			for _, split := range []int{1, 2, 3} {
				argv := []string{"sh", "-c", tc.script}
				redactContainerSecrets(argv[:split], argv[split:], nil)
				if split == 1 {
					t.Logf("input %q, output %q", tc.script, argv[2])
				}
				if argv[2] != want {
					t.Fatalf("split %d: got %q, want %q", split, argv[2], want)
				}
			}
		})
	}
}
