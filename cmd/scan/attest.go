package scan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kubescape/backend/pkg/versioncheck"
	attestcmd "github.com/kubescape/kubescape/v4/cmd/attest"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attestation"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/spf13/cobra"
)

// scanAttestOptions carries the --attest/--attest-key flags bound on the scan
// command. Keep them out of cautils.ScanInfo: attesting is a CLI concern, and
// the core scan never needs to know a report was signed.
type scanAttestOptions struct {
	enabled bool
	keyPath string
}

// validateScanAttest rejects attestation settings that cannot produce a
// signed report file, before any scanning work starts.
func validateScanAttest(cmd *cobra.Command, o scanAttestOptions, scanInfo *cautils.ScanInfo) error {
	if !o.enabled && strings.TrimSpace(o.keyPath) == "" {
		return nil
	}
	if !o.enabled {
		return errors.New("--attest-key requires --attest: signing a stdout report proves nothing, so attestation needs a report file")
	}
	if strings.TrimSpace(o.keyPath) == "" {
		return errors.New("--attest-key is required with --attest: path to a PEM private key (Ed25519, ECDSA or RSA)")
	}
	if scanInfo != nil && scanInfo.DryRun {
		return errors.New("--attest cannot be combined with --dry-run: a dry run writes no report to sign")
	}
	if scanInfo != nil && scanInfo.EncryptionEnabled {
		return errors.New("--attest cannot be combined with --encrypt: an encrypted report is not the posture report the attestation describes")
	}
	if strings.TrimSpace(scanInfo.Output) == "" {
		return errors.New("--attest requires --output: the signed report must be a file, not stdout")
	}
	if commandFlagChangedForAttest(cmd, "kube-contexts") && len(scanInfo.KubeContexts) > 0 {
		return errors.New("--attest is not supported with --kube-contexts: attest each per-context report with 'kubescape attest' instead")
	}
	formats := splitScanFormats(scanInfo.Format)
	if len(formats) != 1 {
		return fmt.Errorf("--attest requires exactly one --format, got %q: sign a single report file, or attest each file afterwards with 'kubescape attest'", scanInfo.Format)
	}
	// The shared flag validation accepts and normalizes case, so compare the
	// normalized form: `--format JSON` is valid here too.
	format := strings.ToLower(formats[0])
	if format != printer.JsonFormat {
		return fmt.Errorf("--attest requires --format json, got %q: only a JSON posture report can be attested, other formats are not scan reports", format)
	}
	if commandFlagChangedForAttest(cmd, "fleet-config") {
		return errors.New("--attest is not supported with --fleet-config: attest each fleet report afterwards with 'kubescape attest'")
	}
	// The attack-scenario view writes a scenario report to a view-specific
	// path, so the file the scan signs is not the report this check resolves,
	// and the scenario report is not a posture report. Refuse it here rather
	// than sign the wrong file.
	if scanInfo != nil && normalizedView(scanInfo.View) == string(cautils.AttackScenarioViewType) {
		return fmt.Errorf("--attest is not supported with --view=%s: attestation covers posture and vulnerability reports; scan with --format json and attest that report instead", cautils.AttackScenarioViewType)
	}
	// The JSON printer writes the report before signing runs, so a report path
	// that is the signing key would replace the key with report JSON and the
	// attestation could never be made.
	if scanInfo != nil {
		reportPath, explicit := printer.ResolveOutputFile(printer.JsonFormat, scanInfo.Output, printer.DefaultBaseNameForFormat(printer.JsonFormat))
		if explicit && reportPath != "" && reportPath != os.DevNull && sameAttestPath(reportPath, o.keyPath) {
			return fmt.Errorf("--attest: report path %q is the signing key: choose another --output, or the scan would replace the key with the report", reportPath)
		}
	}
	return nil
}

// sameAttestPath reports whether two paths name the same file, following links
// when both exist.
func sameAttestPath(a, b string) bool {
	if a == b {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(infoA, infoB)
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && absA == absB
}

func commandFlagChangedForAttest(cmd *cobra.Command, name string) bool {
	if cmd == nil {
		return false
	}
	if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
		return true
	}
	if f := cmd.PersistentFlags().Lookup(name); f != nil && f.Changed {
		return true
	}
	if p := cmd.Parent(); p != nil {
		if f := p.PersistentFlags().Lookup(name); f != nil && f.Changed {
			return true
		}
	}
	return false
}

func splitScanFormats(format string) []string {
	var out []string
	for _, part := range strings.Split(format, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// attestScanReport signs the JSON report the scan just wrote and stores the
// attestation next to it as <report>.att.json. It reads the file back from
// disk, so the digest covers exactly the bytes a verifier will read.
// policyReleaseThatTookEffect returns the policy release the statement may
// claim. A pinned release only takes effect when the scan downloads it: local
// policy files (--use-from, --use-artifacts-from, air-gapped scans) and the
// Kubescape Cloud backend supply their own policies, so the requested pin is
// dropped there instead of being asserted.
func policyReleaseThatTookEffect(scanInfo *cautils.ScanInfo) string {
	if scanInfo == nil {
		return ""
	}
	if len(scanInfo.UseFrom) > 0 || strings.TrimSpace(scanInfo.UseArtifactsFrom) != "" {
		return ""
	}
	if strings.TrimSpace(scanInfo.AccountID) != "" {
		return ""
	}
	return strings.TrimSpace(scanInfo.ControlsVersion)
}

func attestScanReport(o scanAttestOptions, scanInfo *cautils.ScanInfo) error {
	if !o.enabled {
		return nil
	}
	reportPath, explicit := printer.ResolveOutputFile(printer.JsonFormat, scanInfo.Output, printer.DefaultBaseNameForFormat(printer.JsonFormat))
	if !explicit || reportPath == "" || reportPath == os.DevNull {
		return fmt.Errorf("--attest requires a report file: --output %q does not name one", scanInfo.Output)
	}
	info, err := os.Stat(reportPath)
	if err != nil {
		return fmt.Errorf("--attest: cannot read the report the scan wrote at %q: %w", reportPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("--attest: report path %q is a directory", reportPath)
	}
	if info.Size() > attestation.DefaultMaxReportSize {
		return fmt.Errorf("--attest: report %q is %d bytes, above the %d byte limit", reportPath, info.Size(), attestation.DefaultMaxReportSize)
	}
	report, err := os.ReadFile(reportPath)
	if err != nil {
		return fmt.Errorf("--attest: failed to read the report %q: %w", reportPath, err)
	}
	keyPEM, err := os.ReadFile(o.keyPath)
	if err != nil {
		return fmt.Errorf("--attest: failed to read private key %q: %w", o.keyPath, err)
	}
	signer, err := attestation.NewSignerFromPEM(keyPEM)
	if err != nil {
		return fmt.Errorf("--attest: failed to load private key %q: %w", o.keyPath, err)
	}
	cluster := scanInfo.CustomClusterName
	if scanInfo.Hide {
		// --hide anonymizes the report's identities; signing the raw cluster
		// name would put the identifier back into the sidecar.
		cluster = ""
	}
	encoded, err := attestation.SignReport(filepath.Base(reportPath), report, signer, attestation.StatementOptions{
		ScannerVersion: attestcmd.ScannerVersion(versioncheck.BuildNumber),
		PolicyVersion:  policyReleaseThatTookEffect(scanInfo),
		Cluster:        cluster,
	})
	if err != nil {
		return fmt.Errorf("--attest: %w", err)
	}
	target := attestcmd.AttestationSidecarPath(reportPath)
	// A sidecar path that is the report, or a link to it, must not turn the
	// report into the envelope: the scan would report success over a file that
	// no longer matches the signed digest.
	if targetInfo, err := os.Stat(target); err == nil {
		if reportInfo, err := os.Stat(reportPath); err == nil && os.SameFile(reportInfo, targetInfo) {
			return fmt.Errorf("--attest: attestation path %q is the report itself", target)
		}
		if keyInfo, err := os.Stat(o.keyPath); err == nil && os.SameFile(keyInfo, targetInfo) {
			return fmt.Errorf("--attest: attestation path %q is the signing key", target)
		}
	}
	if err := attestcmd.WriteAttestation(target, encoded); err != nil {
		return fmt.Errorf("--attest: failed to write attestation %q: %w", target, err)
	}
	return nil
}
