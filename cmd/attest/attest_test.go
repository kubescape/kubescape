package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/kubescape/kubescape/v4/core/pkg/attestation"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const signedReport = `{"results":[],"summaryDetails":{"controls":{}}}`

// writeKeyPair writes a PEM Ed25519 key pair and returns its paths.
func writeKeyPair(t *testing.T, dir string) (privPath, pubPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	privPath = filepath.Join(dir, "signing-key.pem")
	pubPath = filepath.Join(dir, "signing-key.pub")
	require.NoError(t, os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600))
	require.NoError(t, os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600))
	return privPath, pubPath
}

func runCommand(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func writeReport(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestAttestThenVerifySucceeds(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	out, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--cluster", "prod")
	require.NoError(t, err)
	assert.Contains(t, out, "Wrote attestation")

	sidecar := AttestationSidecarPath(reportPath)
	raw, err := os.ReadFile(sidecar)
	require.NoError(t, err)
	var env attestation.Envelope
	require.NoError(t, json.Unmarshal(raw, &env))
	assert.Equal(t, attestation.PayloadType, env.PayloadType)
	require.Len(t, env.Signatures, 1)

	out, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath)
	require.NoError(t, err)
	assert.Contains(t, out, "OK: ")
	assert.Contains(t, out, "kind posture")
}

func TestAttestKeyFallsBackToEnvironment(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)
	t.Setenv("KUBESCAPE_ATTEST_KEY", privPath)

	out, err := runCommand(t, GetAttestCommand(""), reportPath)
	require.NoError(t, err)
	assert.Contains(t, out, "Wrote attestation")

	out, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath)
	require.NoError(t, err)
	assert.Contains(t, out, "OK: ")
}

func TestAttestWritesAnExplicitOutPath(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)
	custom := filepath.Join(dir, "evidence.att.json")

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", custom)
	require.NoError(t, err)

	_, err = os.Stat(custom)
	require.NoError(t, err)
	_, err = os.Stat(AttestationSidecarPath(reportPath))
	assert.True(t, os.IsNotExist(err), "an explicit --out must not also write the default sidecar")
}

func TestVerifyFailsAfterTheReportChanges(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.NoError(t, err)

	writeReport(t, dir, `{"results":[{"resourceID":"sneaky"}],"summaryDetails":{"controls":{}}}`)
	_, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "was changed after it was signed")
}

func TestVerifyFailsWithAnotherKey(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	otherDir := t.TempDir()
	_, otherPubPath := writeKeyPair(t, otherDir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.NoError(t, err)

	_, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", otherPubPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not signed by the given key")
}

func TestAttestRejectsReportThatIsNotAScan(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, `{"task":"not a scan"}`)

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a Kubescape posture or vulnerability report")
}

func TestAttestRequiresAKey(t *testing.T) {
	dir := t.TempDir()
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand(""), reportPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--key is required")
}

func TestVerifyRejectsOversizedReport(t *testing.T) {
	dir := t.TempDir()
	_, pubPath := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath, "--max-report-size", "8")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "above the 8 byte limit")
}

func TestAttestRefusesToOverwriteTheReport(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", reportPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the report itself")

	hardLink := filepath.Join(dir, "hard.json")
	require.NoError(t, os.Link(reportPath, hardLink))
	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", hardLink)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the report itself")

	softLink := filepath.Join(dir, "soft.json")
	require.NoError(t, os.Symlink(reportPath, softLink))
	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", softLink)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the report itself")

	got, err := os.ReadFile(reportPath)
	require.NoError(t, err)
	assert.Equal(t, signedReport, string(got), "the report must be untouched")
}

func TestAttestRefusesToOverwriteTheSigningKey(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)
	keyBytes, err := os.ReadFile(privPath)
	require.NoError(t, err)

	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", privPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the signing key")

	hardLink := filepath.Join(dir, "key-hardlink.pem")
	require.NoError(t, os.Link(privPath, hardLink))
	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", hardLink)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the signing key")

	softLink := filepath.Join(dir, "key-softlink.pem")
	require.NoError(t, os.Symlink(privPath, softLink))
	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath, "--out", softLink)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is the signing key")

	got, err := os.ReadFile(privPath)
	require.NoError(t, err)
	assert.Equal(t, keyBytes, got, "the signing key must remain intact")
	_, err = os.Stat(AttestationSidecarPath(reportPath))
	assert.True(t, os.IsNotExist(err), "no attestation must be written")
}

func TestAttestRecordsTheInjectedVersion(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand("v9.9.9"), reportPath, "--key", privPath)
	require.NoError(t, err)

	envelopeJSON, err := os.ReadFile(AttestationSidecarPath(reportPath))
	require.NoError(t, err)
	var envelope attestation.Envelope
	require.NoError(t, json.Unmarshal(envelopeJSON, &envelope))
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	require.NoError(t, err)
	statement, err := attestation.ParseStatement(payload)
	require.NoError(t, err)
	assert.Equal(t, "v9.9.9", statement.Predicate.Scanner.Version)
}

func TestVerifyRejectsOversizedAttestation(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(AttestationSidecarPath(reportPath), []byte(strings.Repeat(" ", 200)), 0o600))

	_, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath, "--max-attestation-size", "100")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "attestation")
	assert.Contains(t, err.Error(), "above the 100 byte limit")
}

func TestAttestAndVerifyRejectOversizedKey(t *testing.T) {
	dir := t.TempDir()
	privPath, _ := writeKeyPair(t, dir)
	reportPath := writeReport(t, dir, signedReport)

	_, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.NoError(t, err)

	oversizedKeyPath := filepath.Join(dir, "oversized.pem")
	require.NoError(t, os.WriteFile(oversizedKeyPath, make([]byte, defaultMaxKeySize+1), 0o600))

	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", oversizedKeyPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "above the")

	_, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", oversizedKeyPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "above the")

	_, err = runCommand(t, GetAttestCommand(""), reportPath, "--key", dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory")
}

func TestAttestCapturedReports(t *testing.T) {
	for _, tc := range []struct {
		file string
		kind string
	}{
		{"posture-v1.json", "posture"},
		{"posture-v2.json", "posture"},
		{"empty-image.json", "vulnerability"},
		{"multi-image.json", "vulnerability"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			privPath, pubPath := writeKeyPair(t, dir)
			source, err := os.ReadFile(filepath.Join("testdata", "reports", tc.file))
			require.NoError(t, err)
			reportPath := writeReport(t, dir, string(source))
			out, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
			require.NoError(t, err)
			require.Contains(t, out, "Wrote attestation")
			out, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath)
			require.NoError(t, err)
			require.Contains(t, out, "kind "+tc.kind)
			t.Logf("%s verified as %s", tc.file, tc.kind)
		})
	}
}

// Windows PowerShell writes "kubescape scan --format json > report.json" as
// UTF-16 with a byte order mark. attest signs that file as written, and verify
// checks the same bytes.
func TestAttestThenVerifyAReportSavedAsUTF16(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath := writeKeyPair(t, dir)
	units := utf16.Encode([]rune("\ufeff" + signedReport))
	report := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(report[2*i:], u)
	}
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, report, 0o600))

	out, err := runCommand(t, GetAttestCommand(""), reportPath, "--key", privPath)
	require.NoError(t, err)
	assert.Contains(t, out, "Wrote attestation")

	out, err = runCommand(t, GetVerifyCommand(), reportPath, "--key", pubPath)
	require.NoError(t, err)
	assert.Contains(t, out, "kind posture")
}
