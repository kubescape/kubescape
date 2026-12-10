package diff

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// encryptedReportPair returns a report as kubescape scan --encrypt writes it
// (an encrypted resource ID and repository name, and the wrapped data key) and
// the same report after reportcrypto.DecryptReport, the code behind
// kubescape decrypt.
func encryptedReportPair(t *testing.T) (encrypted, decrypted []byte) {
	t.Helper()
	masterKey := []byte("12345678901234567890123456789012")
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	key, err := reportcrypto.NewReportKey(dek)
	require.NoError(t, err)
	wrappedDEK, err := reportcrypto.WrapReportKey(key, masterKey)
	require.NoError(t, err)
	encrypt := func(value string) string {
		t.Helper()
		ciphertext, err := key.EncryptString(value)
		require.NoError(t, err)
		return ciphertext
	}

	report := map[string]any{
		"results": []any{map[string]any{
			"resourceID": "path=123/api=apps/v1/default/Deployment/" + encrypt("web"),
			"controls": []any{map[string]any{
				"controlID": "C-0001",
				// json.Marshal writes < and > as \u003c and \u003e, so the
				// decrypted report also exercises the escaped-string check.
				"name":   "Control <1>",
				"status": map[string]any{"status": "failed"},
			}},
		}},
		"summaryDetails": map[string]any{"controls": map[string]any{
			"C-0001": map[string]any{"scoreFactor": 5.0, "severity": "Medium"},
		}},
		"metadata": map[string]any{
			"targetMetadata": map[string]any{
				"gitRepoContextMetadata": map[string]any{"repo": encrypt("kubescape")},
			},
			"encryptionMetadata": map[string]any{"encryptedDEK": wrappedDEK},
		},
	}
	encrypted, err = json.Marshal(report)
	require.NoError(t, err)
	decrypted, err = reportcrypto.DecryptReport(encrypted, masterKey)
	require.NoError(t, err)
	return encrypted, decrypted
}

// kubescape decrypt keeps the wrapped data key in
// metadata.encryptionMetadata, so its output must not be mistaken for an
// encrypted report: diff tells users to decrypt first, and the decrypted
// report has to be accepted.
func TestDecryptedReportCanBeDiffed(t *testing.T) {
	encrypted, decrypted := encryptedReportPair(t)
	require.Contains(t, string(decrypted), `"encryptedDEK"`, "kubescape decrypt keeps the wrapped data key")
	require.NotContains(t, string(decrypted), "ENC[AES256_GCM,", "no ciphertext remains")
	require.Contains(t, string(decrypted), `\u003c`, "the report has JSON escapes")

	_, err := ComputeFromJSON(encrypted, encrypted, Options{})
	require.ErrorIs(t, err, ErrEncryptedReport)

	head := marshalReport(t, scanReport{
		Results: []resultEntry{makeResult("path=123/api=apps/v1/default/Deployment/web",
			makeControl("C-0001", "Control 1", "passed"))},
		SummaryDetails: summaryDetails{Controls: map[string]controlSummary{"C-0001": {ScoreFactor: 5}}},
	})
	cs, err := ComputeFromJSON(decrypted, head, Options{})
	require.NoError(t, err)
	require.Len(t, cs.Resolved, 1)
	assert.Equal(t, "C-0001", cs.Resolved[0].ControlID)

	basePath := writeRawReport(t, string(decrypted))
	headPath := writeRawReport(t, string(head))
	cs, err = Compute(basePath, headPath)
	require.NoError(t, err)
	assert.Len(t, cs.Resolved, 1)
}

// legacyEncryptedReport returns a report as kubescape scan --encrypt wrote it
// before the master key was derived with Argon2id: the master key wrapped the
// data key directly, in the same ENC[AES256_GCM,...] envelope as the report's
// values. It also returns the report after reportcrypto.DecryptReport.
func legacyEncryptedReport(t *testing.T) (encrypted, decrypted []byte) {
	t.Helper()
	masterKey := []byte("12345678901234567890123456789012")
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	wrappedDEK, err := reportcrypto.UnboundReportKey(masterKey).EncryptString(base64.StdEncoding.EncodeToString(dek))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(wrappedDEK, encryptedValuePrefix), "a legacy wrapped key uses the value envelope")
	repo, err := reportcrypto.UnboundReportKey(dek).EncryptString("kubescape")
	require.NoError(t, err)

	report := map[string]any{
		"results": []any{map[string]any{
			"resourceID": "path=123/api=apps/v1/default/Deployment/web",
			"controls": []any{map[string]any{
				"controlID": "C-0001",
				"name":      "Control <1>",
				"status":    map[string]any{"status": "failed"},
			}},
		}},
		"summaryDetails": map[string]any{"controls": map[string]any{
			"C-0001": map[string]any{"scoreFactor": 5.0, "severity": "Medium"},
		}},
		"metadata": map[string]any{
			"targetMetadata": map[string]any{
				"gitRepoContextMetadata": map[string]any{"repo": repo},
			},
			"encryptionMetadata": map[string]any{"encryptedDEK": wrappedDEK},
		},
	}
	encrypted, err = json.Marshal(report)
	require.NoError(t, err)
	decrypted, err = reportcrypto.DecryptReport(encrypted, masterKey)
	require.NoError(t, err)
	return encrypted, decrypted
}

// A report from a release before the Argon2id change keeps a wrapped data key
// in the value envelope after kubescape decrypt. That key alone must not make
// the decrypted report look encrypted, while a ciphertext anywhere else must.
func TestDecryptedLegacyReportCanBeDiffed(t *testing.T) {
	encrypted, decrypted := legacyEncryptedReport(t)
	require.Equal(t, 1, strings.Count(string(decrypted), encryptedValuePrefix), "only the wrapped data key remains")
	require.Contains(t, string(decrypted), `"encryptedDEK"`)

	_, err := ComputeFromJSON(encrypted, encrypted, Options{})
	require.ErrorIs(t, err, ErrEncryptedReport, "the encrypted report is still refused")

	head := marshalReport(t, scanReport{
		Results: []resultEntry{makeResult("path=123/api=apps/v1/default/Deployment/web",
			makeControl("C-0001", "Control 1", "passed"))},
		SummaryDetails: summaryDetails{Controls: map[string]controlSummary{"C-0001": {ScoreFactor: 5}}},
	})
	cs, err := ComputeFromJSON(decrypted, head, Options{})
	require.NoError(t, err)
	require.Len(t, cs.Resolved, 1)

	cs, err = Compute(writeRawReport(t, string(decrypted)), writeRawReport(t, string(head)))
	require.NoError(t, err)
	assert.Len(t, cs.Resolved, 1)

	// The same key spelled with a JSON escape is still the wrapped key.
	escaped := strings.Replace(string(decrypted), `"ENC[`, `"\u0045NC[`, 1)
	require.NotEqual(t, string(decrypted), escaped)
	_, err = ComputeFromJSON([]byte(escaped), head, Options{})
	require.NoError(t, err)
}

// A plain report can mention the envelope prefix in its text, or hold another
// tool's value in the same notation, such as a SOPS-encrypted value in scanned
// content. Neither is Kubescape report encryption, and decrypting can't change
// either, so such a report must be compared like any other.
func TestPlainReportMentioningThePrefixCanBeDiffed(t *testing.T) {
	const sops = "ENC[AES256_GCM,data:Tr7o=,iv:1=,tag:2=,type:str]"
	reports := map[string]string{
		"control description": `{
			"results": [],
			"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium", "description": "example ENC[AES256_GCM, marker"}}}
		}`,
		"SOPS value in evidence": `{
			"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}, "evidence": [{"value": "` + sops + `"}]}]}],
			"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}}
		}`,
		"SOPS value beside a wrapped key": `{
			"results": [{"resourceID": "pod-1", "controls": [{"controlID": "C-0001", "status": {"status": "failed"}, "evidence": [{"value": "` + sops + `"}]}]}],
			"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium"}}},
			"metadata": {"encryptionMetadata": {"encryptedDEK": "ENC[ARGON2ID_AES256_GCM,salt,nonce,ciphertext]"}}
		}`,
		"prefix spelled with a JSON escape": `{
			"results": [],
			"summaryDetails": {"controls": {"C-0001": {"scoreFactor": 0.5, "severity": "Medium", "description": "example \u0045NC[AES256_GCM, marker"}}}
		}`,
	}
	for name, report := range reports {
		t.Run(name, func(t *testing.T) {
			_, err := ComputeFromJSON([]byte(report), []byte(report), Options{})
			require.NoError(t, err)
			path := writeRawReport(t, report)
			_, err = Compute(path, path)
			require.NoError(t, err)
		})
	}

	// A report kubescape scan --encrypt wrote is still refused.
	encrypted, _ := encryptedReportPair(t)
	_, err := ComputeFromJSON(encrypted, encrypted, Options{})
	require.ErrorIs(t, err, ErrEncryptedReport)
}
