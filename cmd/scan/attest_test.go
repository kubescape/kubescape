package scan

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/cmd/attest"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/attestation"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const attestTestReport = `{"results":[{"resourceID":"r1"}],"summaryDetails":{"controls":{}}}`

func writeAttestTestKeys(t *testing.T, dir string) (privPath, pubPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	privPath = filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600))
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	pubPath = filepath.Join(dir, "key.pub")
	require.NoError(t, os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600))
	return privPath, pubPath
}

func scanInfoForAttest(output, format string) *cautils.ScanInfo {
	return &cautils.ScanInfo{Output: output, Format: format}
}

func TestValidateScanAttest(t *testing.T) {
	tests := []struct {
		name    string
		opts    scanAttestOptions
		info    *cautils.ScanInfo
		wantErr string
	}{
		{name: "disabled without key is fine", info: scanInfoForAttest("", "json")},
		{name: "key without attest", opts: scanAttestOptions{keyPath: "k.pem"}, info: scanInfoForAttest("r.json", "json"), wantErr: "--attest-key requires --attest"},
		{name: "attest without key", opts: scanAttestOptions{enabled: true}, info: scanInfoForAttest("r.json", "json"), wantErr: "--attest-key is required"},
		{name: "attest without output", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: scanInfoForAttest("", "json"), wantErr: "--attest requires --output"},
		{name: "attest with pretty format", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: scanInfoForAttest("r.txt", "pretty-printer"), wantErr: "--attest requires --format json"},
		{name: "attest with two formats", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: scanInfoForAttest("r.json", "json,html"), wantErr: "exactly one --format"},
		{name: "attest dry run", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: func() *cautils.ScanInfo { s := scanInfoForAttest("r.json", "json"); s.DryRun = true; return s }(), wantErr: "--dry-run"},
		{name: "attest encrypted", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: func() *cautils.ScanInfo {
			s := scanInfoForAttest("r.json", "json")
			s.EncryptionEnabled = true
			return s
		}(), wantErr: "--encrypt"},
		{name: "attest with attack-scenario view", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: func() *cautils.ScanInfo {
			s := scanInfoForAttest("r.json", "json")
			s.View = "attack-scenario"
			return s
		}(), wantErr: "--view=attack-scenario"},
		{name: "report path is the signing key", opts: scanAttestOptions{enabled: true, keyPath: "key.json"}, info: scanInfoForAttest("key.json", "json"), wantErr: "is the signing key"},
		{name: "valid", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: scanInfoForAttest("r.json", "json")},
		{name: "valid with uppercase format", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: scanInfoForAttest("r.json", "JSON")},
		{name: "valid with padded uppercase format", opts: scanAttestOptions{enabled: true, keyPath: "k.pem"}, info: scanInfoForAttest("r.json", " Json ")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateScanAttest(&cobra.Command{}, tc.opts, tc.info)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			}
		})
	}
}

func TestAttestScanReportSignsWrittenReport(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := writeAttestTestKeys(t, dir)
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))

	info := scanInfoForAttest(reportPath, "json")
	info.ControlsVersion = "v2.0.301"
	info.CustomClusterName = "prod"
	require.NoError(t, attestScanReport(scanAttestOptions{enabled: true, keyPath: privPath}, info))

	sidecar := attest.AttestationSidecarPath(reportPath)
	_, err := os.Stat(sidecar)
	require.NoError(t, err, "attestation sidecar must be written next to the report")

	verify := attest.GetVerifyCommand()
	verify.SetOut(&discardWriter{})
	verify.SetErr(&discardWriter{})
	verify.SetArgs([]string{reportPath, "--key", pubPath})
	require.NoError(t, verify.Execute())
}

func TestAttestScanReportRefusesALinkedSidecar(t *testing.T) {
	for _, tc := range []struct {
		name string
		link func(report, sidecar string) error
	}{
		{"hard link", func(report, sidecar string) error { return os.Link(report, sidecar) }},
		{"symbolic link", func(report, sidecar string) error { return os.Symlink(report, sidecar) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			privPath, _ := writeAttestTestKeys(t, dir)
			reportPath := filepath.Join(dir, "report.json")
			require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))
			require.NoError(t, tc.link(reportPath, attest.AttestationSidecarPath(reportPath)))

			info := scanInfoForAttest(reportPath, "json")
			err := attestScanReport(scanAttestOptions{enabled: true, keyPath: privPath}, info)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "is the report itself")

			report, err := os.ReadFile(reportPath)
			require.NoError(t, err)
			assert.Equal(t, attestTestReport, string(report), "the report must keep its content")
		})
	}
}

func TestAttestScanReportRefusesASidecarThatIsTheSigningKey(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeAttestTestKeys(t, dir)
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))
	keyBefore, err := os.ReadFile(privPath)
	require.NoError(t, err)
	require.NoError(t, os.Link(privPath, attest.AttestationSidecarPath(reportPath)))

	info := scanInfoForAttest(reportPath, "json")
	err = attestScanReport(scanAttestOptions{enabled: true, keyPath: privPath}, info)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the signing key")

	keyAfter, err := os.ReadFile(privPath)
	require.NoError(t, err)
	assert.Equal(t, keyBefore, keyAfter, "the signing key must be unchanged")
}

func TestAttestScanReportReplacesLinkedSidecarWithoutFollowingIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		link func(string, string) error
	}{
		{"symbolic link", func(target, link string) error { return os.Symlink(target, link) }},
		{"hard link", os.Link},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			privPath, _ := writeAttestTestKeys(t, dir)
			reportPath := filepath.Join(dir, "report.json")
			require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))
			target := filepath.Join(dir, "other.txt")
			require.NoError(t, os.WriteFile(target, []byte("keep me"), 0o600))
			sidecar := attest.AttestationSidecarPath(reportPath)
			require.NoError(t, tc.link(target, sidecar))

			info := scanInfoForAttest(reportPath, "json")
			require.NoError(t, attestScanReport(scanAttestOptions{enabled: true, keyPath: privPath}, info))

			kept, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, "keep me", string(kept))
			fi, err := os.Lstat(sidecar)
			require.NoError(t, err)
			assert.True(t, fi.Mode().IsRegular(), "the replacement sidecar must be a regular file, not a link")
		})
	}
}

func TestAttestScanReportDisabledIsNoop(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))
	require.NoError(t, attestScanReport(scanAttestOptions{}, scanInfoForAttest(reportPath, "json")))
	_, err := os.Stat(attest.AttestationSidecarPath(reportPath))
	assert.True(t, os.IsNotExist(err))
}

func TestAttestScanReportRejectsMissingReport(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeAttestTestKeys(t, dir)
	missing := filepath.Join(dir, "nope.json")
	err := attestScanReport(scanAttestOptions{enabled: true, keyPath: privPath}, scanInfoForAttest(missing, "json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot read the report the scan wrote")
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestScanSubcommandsRefuseAttest(t *testing.T) {
	cmd := GetScanCommand(nil)
	cmd.SetArgs([]string{"framework", "nsa", "--attest", "--attest-key", "key.pem", "--output", "r.json", "--format", "json"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "supported on 'kubescape scan' only")
}

func TestPolicyReleaseThatTookEffect(t *testing.T) {
	tests := []struct {
		name string
		info *cautils.ScanInfo
		want string
	}{
		{"pinned release", &cautils.ScanInfo{ControlsVersion: "v2.0.301"}, "v2.0.301"},
		{"local policy file", &cautils.ScanInfo{ControlsVersion: "v2.0.301", UseFrom: []string{"framework.json"}}, ""},
		{"local artifacts", &cautils.ScanInfo{ControlsVersion: "v2.0.301", UseArtifactsFrom: "/tmp/artifacts"}, ""},
		{"cloud backend", &cautils.ScanInfo{ControlsVersion: "v2.0.301", AccountID: "acct-1"}, ""},
		{"no pin", &cautils.ScanInfo{}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, policyReleaseThatTookEffect(tc.info))
		})
	}
}

func TestAttestScanReportDropsTheClusterNameWhenHidden(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeAttestTestKeys(t, dir)
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))

	info := scanInfoForAttest(reportPath, "json")
	info.CustomClusterName = "prod"
	info.Hide = true
	require.NoError(t, attestScanReport(scanAttestOptions{enabled: true, keyPath: privPath}, info))

	envelopeJSON, err := os.ReadFile(attest.AttestationSidecarPath(reportPath))
	require.NoError(t, err)
	var envelope attestation.Envelope
	require.NoError(t, json.Unmarshal(envelopeJSON, &envelope))
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	require.NoError(t, err)
	statement, err := attestation.ParseStatement(payload)
	require.NoError(t, err)
	assert.Empty(t, statement.Predicate.Cluster, "a hidden scan must not sign the raw cluster name")
}

func TestAttestScanReportRejectsOversizedKey(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte(attestTestReport), 0o600))
	oversizedKey := filepath.Join(dir, "oversized.pem")
	require.NoError(t, os.WriteFile(oversizedKey, make([]byte, 1<<20+1), 0o600))

	err := attestScanReport(scanAttestOptions{enabled: true, keyPath: oversizedKey}, scanInfoForAttest(reportPath, "json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--attest:")
	assert.Contains(t, err.Error(), "above the")

	report, readErr := os.ReadFile(reportPath)
	require.NoError(t, readErr)
	assert.Equal(t, attestTestReport, string(report), "the report must be unchanged")
	_, statErr := os.Stat(attest.AttestationSidecarPath(reportPath))
	assert.True(t, os.IsNotExist(statErr), "no sidecar may be written with an unreadable key")
}
