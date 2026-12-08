// Package lsp is the `kubescape lsp` command: a language server that publishes
// the findings of a local scan as editor diagnostics.
package lsp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	lspserver "github.com/kubescape/kubescape/v4/core/pkg/lsp"
	v1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/spf13/cobra"
)

// localScannerFactory is the part of the scan engine the server uses.
type localScannerFactory interface {
	NewLocalScanner(base *cautils.ScanInfo, ids []cautils.PolicyIdentifier) (*core.LocalScanner, error)
}

// GetLSPCmd returns the `kubescape lsp` command. The server speaks LSP over
// standard input and output, and never reaches a cluster.
func GetLSPCmd(ks any) *cobra.Command {
	var (
		debounce        time.Duration
		scanOnChange    bool
		frameworks      []string
		controls        []string
		excludeControls []string
	)

	cmd := &cobra.Command{
		Use:   "lsp",
		Short: "Start the Kubescape language server (LSP over stdio)",
		Long: `Start a Language Server Protocol server on standard input and output.

Publishes scan findings as diagnostics and provides hover documentation and
quick-fix code actions (via Kubescape's remediation engine) directly in the editor.
No cluster is contacted.

Standard output carries only the protocol; logs go to standard error.`,
		Annotations:   map[string]string{stdoutAnnotation: "true"},
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if debounce < 0 {
				return fmt.Errorf("invalid --debounce %s: must be non-negative", debounce)
			}
			factory, ok := ks.(localScannerFactory)
			if !ok {
				return errors.New("the language server is not supported by this build")
			}
			scanInfo := &cautils.ScanInfo{
				ExcludeControls: normalizeCSVList(excludeControls),
			}
			scanInfo.SetScanType(cautils.ScanTypeRepo)
			ids := buildLSPPolicies(frameworks, controls)
			scanner, err := factory.NewLocalScanner(scanInfo, ids)
			if err != nil {
				return err
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			logger.L().Info("Starting the Kubescape language server on standard input and output")
			code, err := lspserver.Serve(ctx, cmd.InOrStdin(), protocolOut, scanner, lspserver.Options{
				Debounce:     debounce,
				ScanOnChange: scanOnChange,
			})
			if err != nil {
				logger.L().Warning("the language server ended with an error: " + err.Error())
			}
			if code != 0 {
				return &shared.ExitError{Code: code, Err: fmt.Errorf("the language server ended without a shutdown request (exit code %d)", code)}
			}
			return nil
		},
	}

	cmd.Flags().DurationVar(&debounce, "debounce", 0, "Debounce duration before scanning after a save or change (e.g. 500ms)")
	cmd.Flags().BoolVar(&scanOnChange, "scan-on-change", false, "Trigger debounced scans on unsaved document edits in addition to saves")
	cmd.Flags().StringSliceVar(&frameworks, "frameworks", nil, "Comma-separated frameworks to evaluate (defaults to workloadscan,allcontrols)")
	cmd.Flags().StringSliceVar(&controls, "controls", nil, "Comma-separated controls to evaluate")
	cmd.Flags().StringSliceVar(&excludeControls, "exclude-controls", nil, "Comma-separated control IDs to exclude")
	return cmd
}

func buildLSPPolicies(frameworks, controls []string) []cautils.PolicyIdentifier {
	fw := normalizeCSVList(frameworks)
	ctrl := normalizeCSVList(controls)
	if len(ctrl) > 0 && len(fw) == 0 {
		return cautils.BuildPolicyIdentifiers(ctrl, v1.KindControl)
	}
	if len(fw) == 0 {
		fw = []string{"workloadscan", "allcontrols"}
	}
	ids := cautils.BuildPolicyIdentifiers(fw, v1.KindFramework)
	if len(ctrl) > 0 {
		ids = append(ids, cautils.BuildPolicyIdentifiers(ctrl, v1.KindControl)...)
	}
	return ids
}

func normalizeCSVList(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

// protocolOut is the process's real standard output, kept for the protocol.
var protocolOut = os.Stdout

// stdoutAnnotation marks the command whose standard output is a protocol channel.
const stdoutAnnotation = "kubescape.io/stdout-is-protocol"

// ClaimStdout keeps everything but the protocol off standard output, when cmd is
// the language server. The root command calls it before it does anything that
// can write: initialising the logger and the rest of its setup.
//
// Standard output is the protocol's channel, so a stray line on it corrupts the
// session: a log written there by the structured logger (--logger-name slog, or
// KS_LOGGER_NAME), a print from a library, a warning. It points os.Stdout at
// standard error, so that anything that writes to it lands there, and keeps the
// real standard output for the protocol, which is given that and nothing else.
// A logger keeps the stream it was made with, which is why this is done before
// the logger is made.
func ClaimStdout(cmd *cobra.Command) {
	if cmd == nil || cmd.Annotations[stdoutAnnotation] != "true" {
		return
	}
	protocolOut = os.Stdout
	os.Stdout = os.Stderr
}
