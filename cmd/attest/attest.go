package attest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/kubescape/kubescape/v4/core/pkg/attestation"
	"github.com/spf13/cobra"
)

const (
	// defaultMaxKeySize bounds PEM private/public key and certificate files read
	// by attest/verify so oversized or special files cannot exhaust memory (CWE-400).
	defaultMaxKeySize int64 = 1 * 1024 * 1024

	attestCmdExamples = `  # Sign a report and write report.json.att.json next to it
  kubescape attest report.json --key signing-key.pem

  # Record which cluster and policy release the report describes
  kubescape attest report.json --key signing-key.pem --cluster prod --policy-version v2.0.301

  # Verify an attestation against the public key
  kubescape verify report.json --attestation report.json.att.json --key signing-key.pub`

	verifyCmdExamples = `  # Verify the sidecar attest wrote next to the report
  kubescape verify report.json --key signing-key.pub

  # Verify a report with an attestation stored elsewhere
  kubescape verify report.json --attestation evidence/report.att.json --key signing-key.pub`
)

// AttestationSidecarPath returns the file a report's attestation is written to
// when the caller does not name one: the report path with ".att.json" added,
// so "report.json" gets "report.json.att.json".
func AttestationSidecarPath(reportPath string) string {
	return reportPath + ".att.json"
}

// GetAttestCommand returns the attest command, which signs an existing scan
// report and writes an in-toto statement in a DSSE envelope next to it.
// ksVersion is the release version the root command was built with, which the
// statement records; linker flags set that and not the build info.
func GetAttestCommand(ksVersion string) *cobra.Command {
	var (
		keyPath       string
		outPath       string
		cluster       string
		policyVersion string
		maxReportSize int64
	)

	cmd := &cobra.Command{
		Use:     "attest <report.json>",
		Short:   "Sign a scan report and write a verifiable attestation next to it",
		Example: attestCmdExamples,
		Long: `Sign an existing Kubescape report and write an in-toto statement in a
DSSE envelope next to it, as <report>.att.json.

The statement records the report digest, its kind, the Kubescape version that
produced the attestation, and, when given, the cluster and policy release the
report describes. It is signed with an Ed25519, ECDSA or RSA private key in PEM
form. Nothing about the report file itself changes.

Input files (report and signing key) must be regular files; directories, FIFOs,
device nodes, and shell process substitutions (<(...)) are rejected. Keys are
limited to 1 MiB.

Use "kubescape verify" to check an attestation against the public key.`,
		SilenceUsage: true,
		Args:         cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reportPath := strings.TrimSpace(args[0])
			if reportPath == "" {
				return errors.New("report file path cannot be empty")
			}
			if strings.TrimSpace(keyPath) == "" {
				return errors.New("--key is required: path to a PEM private key")
			}

			report, err := readReport(reportPath, maxReportSize)
			if err != nil {
				return err
			}
			keyPEM, err := readLimitedFile(keyPath, defaultMaxKeySize, "key", "")
			if err != nil {
				return err
			}
			signer, err := attestation.NewSignerFromPEM(keyPEM)
			if err != nil {
				return fmt.Errorf("failed to load private key %q: %w", keyPath, err)
			}

			statement, err := attestation.NewStatement(filepath.Base(reportPath), report, attestation.StatementOptions{
				ScannerVersion: scannerVersion(ksVersion),
				PolicyVersion:  policyVersion,
				Cluster:        cluster,
			})
			if err != nil {
				return err
			}
			payload, err := statement.Marshal()
			if err != nil {
				return fmt.Errorf("failed to encode attestation statement: %w", err)
			}
			envelope, err := signer.Sign(payload)
			if err != nil {
				return fmt.Errorf("failed to sign attestation: %w", err)
			}
			encoded, err := json.MarshalIndent(envelope, "", "  ")
			if err != nil {
				return fmt.Errorf("failed to encode attestation envelope: %w", err)
			}
			encoded = append(encoded, '\n')

			target := outPath
			if strings.TrimSpace(target) == "" {
				target = AttestationSidecarPath(reportPath)
			}
			if err := ensureDistinctTargets(reportPath, keyPath, target); err != nil {
				return err
			}
			if err := writeAttestation(target, encoded); err != nil {
				return fmt.Errorf("failed to write attestation %q: %w", target, err)
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Wrote attestation for %s to %s (key %s)\n",
				reportPath, target, signer.KeyID()[:16])
			return err
		},
	}

	cmd.Flags().StringVar(&keyPath, "key", "", "Path to a PEM private key (Ed25519, ECDSA or RSA; regular file, max 1 MiB)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Write the attestation here instead of <report>.att.json")
	cmd.Flags().StringVar(&cluster, "cluster", "", "Cluster name the report describes (optional)")
	cmd.Flags().StringVar(&policyVersion, "policy-version", "", "Policy release the report was evaluated against (optional)")
	cmd.Flags().Int64Var(&maxReportSize, "max-report-size", attestation.DefaultMaxReportSize, "Maximum report size to read, in bytes (regular file)")
	return cmd
}

// GetVerifyCommand returns the verify command, which checks a report against
// its attestation and fails when either the signature or the digest differs.
func GetVerifyCommand() *cobra.Command {
	var (
		attestationPath    string
		keyPath            string
		maxReportSize      int64
		maxAttestationSize int64
	)

	cmd := &cobra.Command{
		Use:     "verify <report.json>",
		Short:   "Verify a report against its signed attestation",
		Example: verifyCmdExamples,
		Long: `Verify that a report is the one an attestation was made for.

The command checks the DSSE signature with the given public key, then compares
the report digest recorded in the statement with the file on disk. It exits
non-zero when the attestation was not made by that key, when the statement is
not a Kubescape posture statement, or when the report changed after signing.

Input files (report, attestation, and public key) must be regular files;
directories, FIFOs, device nodes, and shell process substitutions (<(...)) are
rejected. Keys are limited to 1 MiB.`,
		SilenceUsage: true,
		Args:         cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reportPath := strings.TrimSpace(args[0])
			if reportPath == "" {
				return errors.New("report file path cannot be empty")
			}
			if strings.TrimSpace(keyPath) == "" {
				return errors.New("--key is required: path to a PEM public key or certificate")
			}
			attPath := attestationPath
			if strings.TrimSpace(attPath) == "" {
				attPath = AttestationSidecarPath(reportPath)
			}

			report, err := readReport(reportPath, maxReportSize)
			if err != nil {
				return err
			}
			envelopeJSON, err := readLimitedFile(attPath, maxAttestationSize, "attestation", "--max-attestation-size")
			if err != nil {
				return err
			}
			var envelope attestation.Envelope
			if err := json.Unmarshal(envelopeJSON, &envelope); err != nil {
				return fmt.Errorf("failed to decode attestation %q: %w", attPath, err)
			}
			keyPEM, err := readLimitedFile(keyPath, defaultMaxKeySize, "key", "")
			if err != nil {
				return err
			}
			verifier, err := attestation.NewVerifierFromPEM(keyPEM)
			if err != nil {
				return fmt.Errorf("failed to load public key %q: %w", keyPath, err)
			}

			payload, err := verifier.Verify(&envelope)
			if err != nil {
				return err
			}
			statement, err := attestation.ParseStatement(payload)
			if err != nil {
				return err
			}
			if err := statement.VerifyReport(report); err != nil {
				return err
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "OK: %s matches its attestation (kind %s, attested at %s)\n",
				reportPath, statement.Predicate.ReportKind, statement.Predicate.AttestedAt)
			return err
		},
	}

	cmd.Flags().StringVar(&attestationPath, "attestation", "", "Path to the attestation (regular file; default <report>.att.json)")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to a PEM public key or certificate (regular file, max 1 MiB)")
	cmd.Flags().Int64Var(&maxReportSize, "max-report-size", attestation.DefaultMaxReportSize, "Maximum report size to read, in bytes (regular file)")
	cmd.Flags().Int64Var(&maxAttestationSize, "max-attestation-size", attestation.DefaultMaxAttestationSize, "Maximum attestation size to read, in bytes (regular file)")
	return cmd
}

// readReport returns the report bytes. The size check alone is not enough: a
// file can grow after a stat, and some readable files, /proc entries for
// example, report a size of zero and return more.
func readReport(path string, limit int64) ([]byte, error) {
	return readLimitedFile(path, limit, "report", "--max-report-size")
}

// readLimitedFile returns the bytes of a file, reading at most limit of them.
// what names the file in errors and sizeFlag the flag that raises the limit.
func readLimitedFile(path string, limit int64, what, sizeFlag string) ([]byte, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("maximum %s size must be positive, got %d", what, limit)
	}
	preInfo, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s %q: %w", what, path, err)
	}
	if preInfo.IsDir() {
		return nil, fmt.Errorf("%s path %q is a directory", what, path)
	}
	if !preInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s path %q is not a regular file", what, path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s %q: %w", what, path, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to read %s %q: %w", what, path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s path %q is a directory", what, path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s path %q is not a regular file", what, path)
	}
	// One byte past the limit tells an oversized report from one that fits,
	// without reading it all.
	readLimit := limit
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(file, readLimit))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s %q: %w", what, path, err)
	}
	if int64(len(data)) > limit {
		if sizeFlag == "" {
			return nil, fmt.Errorf("%s %q is above the %d byte limit", what, path, limit)
		}
		return nil, fmt.Errorf("%s %q is above the %d byte limit; raise %s to read it", what, path, limit, sizeFlag)
	}
	return data, nil
}

// ensureDistinctTargets refuses an attestation path that is the report or the
// signing key itself, including a symbolic or hard link to either. The write
// replaces its target, so signing would overwrite the report the attestation
// describes or destroy the private key.
func ensureDistinctTargets(reportPath, keyPath, target string) error {
	if sameFile(reportPath, target) {
		return fmt.Errorf("attestation output %q is the report itself: choose another path", target)
	}
	if sameFile(keyPath, target) {
		return fmt.Errorf("attestation output %q is the signing key: choose another path", target)
	}
	return nil
}

// sameFile reports whether the two paths name the same file, following links.
func sameFile(a, b string) bool {
	absA, err := filepath.Abs(a)
	if err != nil {
		return false
	}
	absB, err := filepath.Abs(b)
	if err != nil {
		return false
	}
	if absA == absB {
		return true
	}
	infoA, err := os.Stat(a)
	if err != nil {
		return false
	}
	infoB, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(infoA, infoB)
}

// writeAttestation writes the envelope beside its destination and renames it
// into place, so a link at the destination is replaced instead of followed.
func writeAttestation(target string, data []byte) error {
	dir := filepath.Dir(target)
	temp, err := os.CreateTemp(dir, "."+filepath.Base(target)+".tmp-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, target)
}

// scannerVersion prefers the version the release build injects through linker
// flags; debug.ReadBuildInfo keeps "(devel)" for such builds.
func scannerVersion(injected string) string {
	if version := strings.TrimSpace(injected); version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "unknown"
}
