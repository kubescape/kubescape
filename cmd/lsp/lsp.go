// Package lsp is the `kubescape lsp` command: a language server that publishes
// the findings of a local scan as editor diagnostics.
package lsp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		exceptionsPath  string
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
			trimmedExceptions := strings.TrimSpace(exceptionsPath)
			if cmd.Flags().Changed("exceptions") && trimmedExceptions == "" {
				return errors.New("--exceptions needs a file path")
			}
			if trimmedExceptions != "" {
				absExceptions, err := filepath.Abs(trimmedExceptions)
				if err != nil {
					return fmt.Errorf("invalid --exceptions path %q: %w", trimmedExceptions, err)
				}
				if info, statErr := os.Stat(absExceptions); statErr == nil && info.IsDir() {
					return fmt.Errorf("invalid --exceptions path %q: must be a file, not a directory", trimmedExceptions)
				}
				trimmedExceptions = absExceptions
			}
			factory, ok := ks.(localScannerFactory)
			if !ok {
				return errors.New("the language server is not supported by this build")
			}
			scanInfo := &cautils.ScanInfo{
				ExcludeControls: normalizeCSVList(excludeControls),
				UseExceptions:   trimmedExceptions,
			}
			scanInfo.SetScanType(cautils.ScanTypeRepo)
			ids := buildLSPPolicies(frameworks, controls)
			primaryScanner, err := factory.NewLocalScanner(scanInfo, ids)
			if err != nil {
				return err
			}

			var scanner lspserver.Scanner = primaryScanner
			if trimmedExceptions != "" {
				fallback := newExceptionsFallbackScanner(trimmedExceptions, primaryScanner, factory, scanInfo, ids)
				defer fallback.close()
				scanner = fallback
			}

			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			logger.L().Info("Starting the Kubescape language server on standard input and output")
			code, err := lspserver.Serve(ctx, cmd.InOrStdin(), protocolOut, scanner, lspserver.Options{
				Debounce:       debounce,
				ScanOnChange:   scanOnChange,
				ExceptionsPath: trimmedExceptions,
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
	cmd.Flags().StringVar(&exceptionsPath, "exceptions", "", "Path to a Kubescape exceptions JSON file (enables exception loading and quick-fix exclusion actions)")
	return cmd
}

// exceptionsFallbackScanner delegates to primary when exceptionsPath exists on
// disk (or fails with a non-NotExist error so real permission/parse errors
// still surface), and falls back to a local empty exceptions file only while
// exceptionsPath has not been created yet. This allows users to configure
// --exceptions <path> before creating their first exception via Quick Fix
// without degrading diagnostics or contacting GitHub for default exceptions.
type exceptionsFallbackScanner struct {
	exceptionsPath string
	primary        lspserver.Scanner
	factory        localScannerFactory
	baseInfo       *cautils.ScanInfo
	ids            []cautils.PolicyIdentifier

	mu            sync.Mutex
	emptyScanner  lspserver.Scanner
	emptyFilePath string
}

func newExceptionsFallbackScanner(
	exceptionsPath string,
	primary lspserver.Scanner,
	factory localScannerFactory,
	baseInfo *cautils.ScanInfo,
	ids []cautils.PolicyIdentifier,
) *exceptionsFallbackScanner {
	return &exceptionsFallbackScanner{
		exceptionsPath: exceptionsPath,
		primary:        primary,
		factory:        factory,
		baseInfo:       baseInfo.CloneForContext("", ""),
		ids:            append([]cautils.PolicyIdentifier(nil), ids...),
	}
}

func (s *exceptionsFallbackScanner) Scan(ctx context.Context, in core.LocalInput) (*core.ScanResult, error) {
	if _, err := os.Lstat(s.exceptionsPath); errors.Is(err, os.ErrNotExist) {
		fallback, ferr := s.getOrCreateEmptyScanner()
		if ferr != nil {
			return nil, ferr
		}
		return fallback.Scan(ctx, in)
	}
	return s.primary.Scan(ctx, in)
}

func (s *exceptionsFallbackScanner) getOrCreateEmptyScanner() (lspserver.Scanner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emptyScanner != nil {
		return s.emptyScanner, nil
	}
	f, err := os.CreateTemp("", "kubescape-lsp-empty-exceptions-*.json")
	if err != nil {
		return nil, fmt.Errorf("create empty exceptions file: %w", err)
	}
	tmpPath := f.Name()
	if _, err := f.WriteString("[]\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("write empty exceptions file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("close empty exceptions file: %w", err)
	}

	emptyInfo := s.baseInfo.CloneForContext("", "")
	emptyInfo.UseExceptions = tmpPath
	scanner, err := s.factory.NewLocalScanner(emptyInfo, s.ids)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	s.emptyFilePath = tmpPath
	s.emptyScanner = scanner
	return scanner, nil
}

func (s *exceptionsFallbackScanner) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emptyFilePath != "" {
		_ = os.Remove(s.emptyFilePath)
		s.emptyFilePath = ""
	}
	s.emptyScanner = nil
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

// StdoutAnnotation marks a command whose standard output is a protocol channel.
const StdoutAnnotation = "kubescape.io/stdout-is-protocol"

const stdoutAnnotation = StdoutAnnotation

// ProtocolOut returns the process's original standard output saved by ClaimStdout.
func ProtocolOut() *os.File {
	return protocolOut
}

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
