package reportcrypto

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecryptReportPreservesPlaintextObjectKeys(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	keys := []string{
		"ordinary plaintext key",
		"Plaintext containing ENC[AES256_GCM, marker",
		"ENC[AES256_GCM,",
	}

	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			report := decodeTestObject(t, fixture.data)
			report["futureObject"] = map[string]any{
				key: "preserved value",
			}

			decrypted, err := DecryptReport(
				mustMarshalTestJSON(t, report),
				[]byte(testMasterKey),
			)
			require.NoError(t, err)

			result := decodeTestObject(t, decrypted)
			object := requireTestObject(t, result, "futureObject")
			assert.Equal(t, "preserved value", object[key])
		})
	}
}

func TestDecryptReportRejectsLeftoverCiphertextKeys(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	ciphertext, err := EncryptString("secret-object-key", fixture.dek)
	require.NoError(t, err)

	tests := []struct {
		name string
		key  string
	}{
		{
			name: "actual ciphertext",
			key:  ciphertext,
		},
		{
			name: "embedded ciphertext",
			key:  "before " + ciphertext + " after",
		},
		{
			name: "truncated ciphertext",
			key:  "ENC[AES256_GCM,truncated",
		},
		{
			name: "truncated ciphertext with leading space",
			key:  "ENC[AES256_GCM, bm9uY2U=",
		},
		{
			name: "truncated ciphertext with leading tab",
			key:  "ENC[AES256_GCM,\tbm9uY2U=",
		},
		{
			name: "truncated ciphertext with leading newline",
			key:  "ENC[AES256_GCM,\nbm9uY2U=",
		},
		{
			name: "embedded truncated ciphertext with whitespace",
			key:  "before ENC[AES256_GCM, bm9uY2U= after",
		},
		{
			name: "damaged ciphertext",
			key:  "ENC[AES256_GCM,bm9uY2U=,abc-def]",
		},
		{
			name: "empty ciphertext payload",
			key:  "ENC[AES256_GCM,bm9uY2U=,]",
		},
		{
			name: "ciphertext with whitespace",
			key:  "ENC[AES256_GCM, bm9uY2U=,YWJj]",
		},
		{
			name: "plaintext marker mixed with ciphertext",
			key:  "ENC[AES256_GCM, marker " + ciphertext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := decodeTestObject(t, fixture.data)
			report["futureObject"] = []any{
				map[string]any{
					tt.key: "preserved value",
				},
			}

			_, err := DecryptReport(
				mustMarshalTestJSON(t, report),
				[]byte(testMasterKey),
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "encrypted value remains")
			assert.Contains(t, err.Error(), "futureObject")
			assert.Contains(t, err.Error(), strconv.Quote(tt.key))
		})
	}
}

func TestDecryptReportRejectsCiphertextUnderPlaintextMarkerKey(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	key := "Plaintext containing ENC[AES256_GCM, marker"

	report := decodeTestObject(t, fixture.data)
	report["futureObject"] = map[string]any{
		key: map[string]any{
			"encryptedValue": fixture.encryptedLabel,
		},
	}

	_, err := DecryptReport(
		mustMarshalTestJSON(t, report),
		[]byte(testMasterKey),
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "encrypted value remains")
	assert.Contains(t, err.Error(), "encryptedValue")
}
func TestDecryptReportPreservesMarkerKeyWithSOPSValue(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	key := "Plaintext containing ENC[AES256_GCM, marker"
	value := "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str]"

	report := decodeTestObject(t, fixture.data)
	report["futureObject"] = map[string]any{
		key: value,
	}

	decrypted, err := DecryptReport(
		mustMarshalTestJSON(t, report),
		[]byte(testMasterKey),
	)
	require.NoError(t, err)

	result := decodeTestObject(t, decrypted)
	object := requireTestObject(t, result, "futureObject")
	assert.Equal(t, value, object[key])
}

func TestDecryptReportMarkerClassification(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	tests := []struct {
		name      string
		value     string
		wantError bool
	}{
		{
			name:  "plaintext assignment",
			value: "ENC[AES256_GCM, foo= bar",
		},
		{
			name:  "embedded plaintext assignment",
			value: "before ENC[AES256_GCM, foo= bar",
		},
		{
			name:      "damaged padded fragment",
			value:     "ENC[AES256_GCM, bm9uY2U=",
			wantError: true,
		},
		{
			name:      "embedded damaged fragment",
			value:     "before ENC[AES256_GCM, bm9uY2U= after",
			wantError: true,
		},
		{
			name:      "damaged fragment with tab",
			value:     "ENC[AES256_GCM,\tbm9uY2U=",
			wantError: true,
		},
		{
			name:      "damaged fragment with newline",
			value:     "ENC[AES256_GCM,\nbm9uY2U=",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, placement := range []string{"value", "key"} {
				t.Run(placement, func(t *testing.T) {
					report := decodeTestObject(t, fixture.data)

					key, value := "plaintext", tt.value
					if placement == "key" {
						key, value = tt.value, "preserved value"
					}

					report["futureObject"] = map[string]any{
						key: value,
					}

					decrypted, err := DecryptReport(
						mustMarshalTestJSON(t, report),
						[]byte(testMasterKey),
					)

					if tt.wantError {
						require.Error(t, err)
						assert.Contains(t, err.Error(), "encrypted value remains")
						assert.Contains(t, err.Error(), "futureObject")
						return
					}

					require.NoError(t, err)
					result := decodeTestObject(t, decrypted)
					object := requireTestObject(t, result, "futureObject")
					assert.Equal(t, map[string]any{key: value}, object)
				})
			}
		})
	}
}
