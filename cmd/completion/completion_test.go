package completion

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestCompletionUsesCommandWriter(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			var output bytes.Buffer
			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetCompletionCmd())
			root.SetOut(&output)
			root.SetErr(io.Discard)
			root.SetArgs([]string{"completion", shell})

			if err := root.Execute(); err != nil {
				t.Fatalf("generate %s completion: %v", shell, err)
			}
			if !strings.Contains(output.String(), "kubescape") {
				t.Fatalf("expected a completion script in the configured writer, got %q", output.String())
			}
		})
	}
}

func TestCompletionAcceptsMixedCaseArguments(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want string
	}{
		{"BASH", "bash"},
		{"Zsh", "zsh"},
		{"FiSh", "fish"},
		{"PowerShell", "powershell"},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			var got, want bytes.Buffer

			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetCompletionCmd())
			root.SetOut(&got)
			root.SetErr(io.Discard)
			root.SetArgs([]string{"completion", tc.arg})
			if err := root.Execute(); err != nil {
				t.Fatalf("generate %s completion: %v", tc.arg, err)
			}

			ref := &cobra.Command{Use: "kubescape"}
			ref.AddCommand(GetCompletionCmd())
			ref.SetOut(&want)
			ref.SetErr(io.Discard)
			ref.SetArgs([]string{"completion", tc.want})
			if err := ref.Execute(); err != nil {
				t.Fatalf("generate %s completion: %v", tc.want, err)
			}

			if got.String() != want.String() {
				t.Fatalf("%s completion output did not match %s output", tc.arg, tc.want)
			}
		})
	}
}

type failingCompletionWriter struct {
	err error
}

func (w failingCompletionWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestCompletionReturnsWriteError(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(shell, func(t *testing.T) {
			writeErr := errors.New("completion output unavailable")
			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetCompletionCmd())
			root.SetOut(failingCompletionWriter{err: writeErr})
			root.SetErr(io.Discard)
			root.SetArgs([]string{"completion", shell})

			if err := root.Execute(); !errors.Is(err, writeErr) {
				t.Fatalf("expected writer error %v, got %v", writeErr, err)
			}
		})
	}
}

func TestCompletionRejectsInvalidArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"UNKNOWN"}, {"ba\u017fh"}, {"bash", "zsh"}} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var output bytes.Buffer
			root := &cobra.Command{Use: "kubescape", SilenceUsage: true}
			root.AddCommand(GetCompletionCmd())
			root.SetOut(&output)
			root.SetErr(io.Discard)
			root.SetArgs(append([]string{"completion"}, args...))
			err := root.Execute()
			if err == nil {
				t.Fatal("expected argument validation error")
			}
			if len(args) == 1 && !strings.Contains(err.Error(), `invalid argument "`+args[0]+`"`) {
				t.Fatalf("expected error to preserve original argument %q, got %v", args[0], err)
			}
			if output.Len() != 0 {
				t.Fatalf("invalid arguments generated output: %q", output.String())
			}
		})
	}
}

func TestCompletionHelpExamples(t *testing.T) {
	originalArgs := os.Args
	t.Cleanup(func() { os.Args = originalArgs })
	for _, invocation := range []struct{ executable, command string }{
		{"kubescape", "kubescape"},
		{"kubectl-kubescape", "kubectl kubescape"},
	} {
		t.Run(invocation.executable, func(t *testing.T) {
			os.Args = []string{invocation.executable}
			var output bytes.Buffer

			root := &cobra.Command{Use: "kubescape"}
			root.AddCommand(GetCompletionCmd())
			root.SetOut(&output)
			root.SetErr(io.Discard)
			root.SetArgs([]string{"completion", "--help"})

			if err := root.Execute(); err != nil {
				t.Fatalf("show completion help: %v", err)
			}

			help := output.String()

			expectedExamples := []string{
				"Generate completion scripts for Bash, Zsh, Fish, and PowerShell.",
				"echo 'source <(" + invocation.command + " completion bash)' >> ~/.bashrc",
				invocation.command + ` completion zsh > "${fpath[1]}/_kubescape"`,
				`mkdir -p "$__fish_config_dir/completions"`,
				invocation.command + ` completion fish > "$__fish_config_dir/completions/kubescape.fish"`,
				`if (!(Test-Path -Path $PROFILE)) { New-Item -ItemType File -Path $PROFILE -Force | Out-Null }`,
				"completion powershell >> $PROFILE",
			}

			for _, example := range expectedExamples {
				if !strings.Contains(help, example) {
					t.Errorf("completion help is missing expected example %q", example)
				}
			}

			brokenZshExample := `completion zsh)' >> "${fpath[1]}/_`

			if strings.Contains(help, brokenZshExample) {
				t.Error("completion help still contains the incorrect persistent Zsh instruction")
			}
		})
	}
}
