package diff

import (
	"encoding/json"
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
