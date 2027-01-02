package reportcrypto

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testMasterKey    = "01234567890123456789012345678901"
	testMasterKeyEnv = "KUBESCAPE_MASTER_KEY"
)

type encryptedReportFixture struct {
	data               []byte
	dek                []byte
	encryptedID        string
	decryptedID        string
	encryptedName      string
	encryptedNamespace string
	encryptedLabel     string
}

func TestDecryptReportRestoresEveryReportCopy(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	decrypted, err := DecryptReport(fixture.data, []byte(testMasterKey))
	require.NoError(t, err)

	report := decodeTestObject(t, decrypted)
	assert.Equal(t, "keep-at-top-level", report["futureReportField"])
	assert.Equal(t, true, report["scanCoverage"].(map[string]any)["degraded"])

	metadata := requireTestObject(t, report, "metadata")
	assert.Equal(t, "keep-in-metadata", metadata["futureMetadataField"])
	target := requireTestObject(t, metadata, "targetMetadata")
	repository := requireTestObject(t, target, "gitRepoContextMetadata")
	assert.Equal(t, "kubescape", repository["repo"])
	assert.Equal(t, "kubescape", repository["owner"])
	assert.Equal(t, "fix/report-roundtrip", repository["branch"])
	assert.Equal(t, "main", repository["defaultBranch"])
	assert.Equal(t, "https://github.com/kubescape/kubescape.git", repository["remoteURL"])
	assert.Equal(t, "/workspace/kubescape", repository["localRootPath"])
	assert.Equal(t, "keep-in-repository", repository["futureRepositoryField"])
	commit := requireTestObject(t, repository, "lastCommit")
	assert.Equal(t, "0123456789abcdef", commit["hash"])
	assert.Equal(t, "Kubescape Maintainer", commit["committerName"])
	assert.Equal(t, "maintainer@example.com", commit["committerEmail"])
	assert.Equal(t, "fix encrypted report decryption", commit["message"])
	assert.Equal(t, "keep-in-commit", commit["futureCommitField"])

	resources := requireTestArray(t, report, "resources")
	require.Len(t, resources, 1)
	resource := resources[0].(map[string]any)
	assertDecryptedResource(t, resource, fixture.decryptedID)
	assert.Equal(t, "keep-on-resource", resource["futureResourceField"])
	assert.Equal(t, "keep-in-source", requireTestObject(t, resource, "source")["futureSourceField"])

	results := requireTestArray(t, report, "results")
	require.Len(t, results, 1)
	result := results[0].(map[string]any)
	assert.Equal(t, fixture.decryptedID, result["resourceID"])
	assert.Equal(t, "keep-on-result", result["futureResultField"])

	rawResource := requireTestObject(t, result, "rawResource")
	assertDecryptedResource(t, rawResource, fixture.decryptedID)
	assert.Equal(t, "keep-on-raw-resource", rawResource["futureRawResourceField"])

	prioritized := requireTestObject(t, result, "prioritizedResource")
	assert.Equal(t, fixture.decryptedID, prioritized["resourceID"])
	assert.Equal(t, "keep-on-priority", prioritized["futurePriorityField"])

	controls := requireTestArray(t, result, "controls")
	require.Len(t, controls, 1)
	control := controls[0].(map[string]any)
	assert.Equal(t, "keep-on-control", control["futureControlField"])
	rules := requireTestArray(t, control, "rules")
	require.Len(t, rules, 1)
	rule := rules[0].(map[string]any)
	assert.Equal(t, "keep-on-rule", rule["futureRuleField"])
	paths := requireTestArray(t, rule, "paths")
	require.Len(t, paths, 2)
	assert.Equal(t, fixture.decryptedID, paths[0].(map[string]any)["resourceID"])
	assert.Equal(t, "unmapped-resource", paths[1].(map[string]any)["resourceID"])
	related := requireTestArray(t, rule, "relatedResourcesIDs")
	assert.Equal(t, []any{fixture.decryptedID, "unmapped-resource"}, related)

	resourceLabels := requireTestObject(t, report, "resourceLabels")
	require.NotContains(t, resourceLabels, fixture.encryptedID)
	labels := requireTestObject(t, resourceLabels, fixture.decryptedID)
	assert.Equal(t, "backend", labels["team"])
	assert.Equal(t, "payments", labels["app.kubernetes.io/name"])
}

func TestDecryptReportSupportsRawResourceOnlyReports(t *testing.T) {
	fixture := newEncryptedReportFixture(t, false, true)

	decrypted, err := DecryptReport(fixture.data, []byte(testMasterKey))
	require.NoError(t, err)

	report := decodeTestObject(t, decrypted)
	assert.NotContains(t, report, "resources")

	results := requireTestArray(t, report, "results")
	require.Len(t, results, 1)
	result := results[0].(map[string]any)
	assert.Equal(t, fixture.decryptedID, result["resourceID"])
	assertDecryptedResource(t, requireTestObject(t, result, "rawResource"), fixture.decryptedID)

	labels := requireTestObject(t, report, "resourceLabels")
	assert.Contains(t, labels, fixture.decryptedID)
	assert.NotContains(t, labels, fixture.encryptedID)
}

func TestDecryptReportSupportsResourceListOnlyReports(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, false)

	decrypted, err := DecryptReport(fixture.data, []byte(testMasterKey))
	require.NoError(t, err)

	report := decodeTestObject(t, decrypted)
	resources := requireTestArray(t, report, "resources")
	require.Len(t, resources, 1)
	assertDecryptedResource(t, resources[0].(map[string]any), fixture.decryptedID)

	results := requireTestArray(t, report, "results")
	require.Len(t, results, 1)
	result := results[0].(map[string]any)
	assert.NotContains(t, result, "rawResource")
	assert.Equal(t, fixture.decryptedID, result["resourceID"])
}

func TestDecryptReportLeavesPlaintextFieldsUntouched(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)

	resources := requireTestArray(t, report, "resources")
	resource := resources[0].(map[string]any)
	object := requireTestObject(t, resource, "object")
	metadata := requireTestObject(t, object, "metadata")
	labels := requireTestObject(t, metadata, "labels")
	labels["plaintext"] = "  keep surrounding whitespace  "
	annotations := requireTestObject(t, metadata, "annotations")
	annotations["multiline"] = "line one\nline two\n"

	fixture.data = mustMarshalTestJSON(t, report)
	decrypted, err := DecryptReport(fixture.data, []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	outputResource := requireTestArray(t, output, "resources")[0].(map[string]any)
	outputObject := requireTestObject(t, outputResource, "object")
	outputMetadata := requireTestObject(t, outputObject, "metadata")
	assert.Equal(t, "  keep surrounding whitespace  ", requireTestObject(t, outputMetadata, "labels")["plaintext"])
	assert.Equal(t, "line one\nline two\n", requireTestObject(t, outputMetadata, "annotations")["multiline"])
}

func TestDecryptReportPreservesNullOptionalSections(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)

	resources := requireTestArray(t, report, "resources")
	resources[0].(map[string]any)["source"] = nil
	results := requireTestArray(t, report, "results")
	result := results[0].(map[string]any)
	result["prioritizedResource"] = nil
	result["controls"] = nil
	result["rawResource"].(map[string]any)["source"] = nil
	report["resourceLabels"] = nil

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	outputResource := requireTestArray(t, output, "resources")[0].(map[string]any)
	assert.Nil(t, outputResource["source"])
	outputResult := requireTestArray(t, output, "results")[0].(map[string]any)
	assert.Nil(t, outputResult["prioritizedResource"])
	assert.Nil(t, outputResult["controls"])
	assert.Nil(t, outputResult["rawResource"].(map[string]any)["source"])
	assert.Nil(t, output["resourceLabels"])
}

func TestDecryptReportHandlesMissingOptionalSections(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)
	delete(report, "resources")
	delete(report, "results")
	delete(report, "resourceLabels")

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	assert.NotContains(t, output, "resources")
	assert.NotContains(t, output, "results")
	assert.NotContains(t, output, "resourceLabels")
	metadata := requireTestObject(t, output, "metadata")
	repository := requireTestObject(t, requireTestObject(t, metadata, "targetMetadata"), "gitRepoContextMetadata")
	assert.Equal(t, "kubescape", repository["repo"])
}

func TestDecryptReportRestoresIDsWithoutResourceObjects(t *testing.T) {
	fixture := newEncryptedReportFixture(t, false, false)

	decrypted, err := DecryptReport(fixture.data, []byte(testMasterKey))
	require.NoError(t, err)

	report := decodeTestObject(t, decrypted)
	result := requireTestArray(t, report, "results")[0].(map[string]any)
	assert.Equal(t, fixture.decryptedID, result["resourceID"])
	prioritized := requireTestObject(t, result, "prioritizedResource")
	assert.Equal(t, fixture.decryptedID, prioritized["resourceID"])
	labels := requireTestObject(t, report, "resourceLabels")
	assert.Contains(t, labels, fixture.decryptedID)
	assert.NotContains(t, labels, fixture.encryptedID)
}

func TestDecryptReportRemapsObjectlessResourceAfterRawResource(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)
	resource := requireTestArray(t, report, "resources")[0].(map[string]any)
	delete(resource, "object")

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	resource = requireTestArray(t, output, "resources")[0].(map[string]any)
	assert.Equal(t, fixture.decryptedID, resource["resourceID"])
	assert.NotContains(t, resource, "object")
}

func TestDecryptReportDoesNotClobberIDForMalformedObject(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, false)
	report := decodeTestObject(t, fixture.data)
	resource := requireTestArray(t, report, "resources")[0].(map[string]any)
	resource["resourceID"] = "apps/v1/prod/Deployment/checkout"
	resource["object"] = map[string]any{"foo": "bar"}
	delete(report, "results")
	delete(report, "resourceLabels")

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	resource = requireTestArray(t, output, "resources")[0].(map[string]any)
	assert.Equal(t, "apps/v1/prod/Deployment/checkout", resource["resourceID"])
	assert.NotEqual(t, "////", resource["resourceID"])
}

func TestDecryptReportRejectsIrreversibleResourceIDPseudonyms(t *testing.T) {
	fixture := newEncryptedReportFixture(t, false, false)
	report := decodeTestObject(t, fixture.data)
	result := requireTestArray(t, report, "results")[0].(map[string]any)
	result["resourceID"] = "ref-0123abcd"
	delete(report, "resourceLabels")

	_, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "irreversible resource ID pseudonym")
	assert.Contains(t, err.Error(), "results[0].resourceID")
}

func TestDecryptReportRejectsLeftoverCiphertext(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	tests := []struct {
		name  string
		field string
		value any
	}{
		{
			name:  "unknown field",
			field: "futureEncryptedField",
			value: fixture.encryptedLabel,
		},
		{
			name:  "dotted key cannot forge wrapped DEK path",
			field: "metadata.encryptionMetadata.encryptedDEK",
			value: map[string]any{"ciphertext": fixture.encryptedLabel},
		},
		{
			name:  "embedded ciphertext",
			field: "futureEncryptedField",
			value: "before " + fixture.encryptedLabel + " after",
		},
		{
			name:  "SOPS value mixed with report ciphertext",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str] " + fixture.encryptedLabel,
		},
		{
			name:  "ciphertext cut off after a space",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, q83vEjRWeJCrze8B,Zm9v",
		},
		{
			name:  "truncated ciphertext with a split nonce",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, q83vEj RWeJCrze8B,Zm9v",
		},
		{
			name:  "truncated ciphertext with an all-letter nonce",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, qRxvEjRWeJCrzeKB, Zm9v",
		},
		{
			name:  "truncated ciphertext with a random camel-shaped all-letter nonce",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, rQvtEsmWkJdnqbPa, Zm9v",
		},
		{
			name:  "wrapped complete envelope with word-like nonce and body",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, abcdefghijklmnop,abcdefghijkl mnopqrstuvwxyz==]",
		},
		{
			name:  "truncated ciphertext with a tab in the nonce",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, q83vEj\tRWeJCrze8B,Zm9",
		},
		{
			name:  "short ciphertext with a closing bracket",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, q83vEjRWeJCrze8B,Zm9v]",
		},
		{
			name:  "short ciphertext with a split nonce and closing bracket",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, q83vEj RWeJCrze8B,Zm9v]",
		},
		{
			name:  "short closed ciphertext embedded in text",
			field: "futureEncryptedField",
			value: "before ENC[AES256_GCM, q83vEj RWeJCrze8B,Zm9v] after",
		},
		{
			name:  "damaged ciphertext",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,bm9uY2U=,abc-def]",
		},
		{
			name:  "ciphertext with a space before the nonce",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, q83vEjRWeJCrze8B,Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg==]",
		},
		{
			name:  "ciphertext with a space and no closing bracket",
			field: "futureEncryptedField",
			value: prefix + " " + strings.TrimSuffix(strings.TrimPrefix(fixture.encryptedLabel, prefix), "]"),
		},
		{
			name:  "ciphertext with a tab before the nonce",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,\tq83vEjRWeJCrze8B,Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg==]",
		},
		{
			name:  "ciphertext wrapped in short lines",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,\nq83vEj\nRWeJCr\nze8B,Zm9v\nYmFyMTIz\nNDU2Nzg5\nMGFiY2Rl\nZg==]",
		},
		{
			name:  "truncated ciphertext with leading space",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM, bm9uY2U=",
		},
		{
			name:  "truncated ciphertext with leading tab",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,\tbm9uY2U=",
		},
		{
			name:  "truncated ciphertext with leading newline",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,\nbm9uY2U=",
		},
		{
			name:  "embedded truncated ciphertext with whitespace",
			field: "futureEncryptedField",
			value: "before ENC[AES256_GCM, bm9uY2U= after",
		},
		{
			name:  "SOPS mixed with whitespace-prefixed truncated ciphertext",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str] ENC[AES256_GCM, bm9uY2U=",
		},
		{
			name:  "truncated ciphertext",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,truncated",
		},
		{
			name:  "empty ciphertext payload",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,bm9uY2U=,]",
		},
		{
			name:  "SOPS mixed with truncated ciphertext",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str] ENC[AES256_GCM,truncated",
		},
		{
			name:  "SOPS mixed with damaged ciphertext",
			field: "futureEncryptedField",
			value: "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str] ENC[AES256_GCM,bm9uY2U=,abc-def]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := decodeTestObject(t, fixture.data)
			report[tt.field] = tt.value

			_, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "encrypted value remains")
			assert.Contains(t, err.Error(), tt.field)
		})
	}
}

func TestDecryptReportAllowsWrappedDEKToRemain(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	decrypted, err := DecryptReport(fixture.data, []byte(testMasterKey))
	require.NoError(t, err)

	report := decodeTestObject(t, decrypted)
	metadata := requireTestObject(t, report, "metadata")
	encryptionMetadata := requireTestObject(t, metadata, "encryptionMetadata")
	assert.Contains(t, encryptionMetadata["encryptedDEK"], kekPrefix)
}

func TestDecryptEmbeddedCiphertextsHandlesSlashesInsideEnvelopes(t *testing.T) {
	dek, err := GenerateDEK()
	require.NoError(t, err)

	var encryptedNamespace string
	for i := 0; i < 256; i++ {
		encryptedNamespace, err = EncryptString("production", dek)
		require.NoError(t, err)
		if strings.Contains(encryptedNamespace, "/") {
			break
		}
	}
	require.Contains(t, encryptedNamespace, "/", "test requires base64 ciphertext containing a slash")

	encryptedName, err := EncryptString("checkout", dek)
	require.NoError(t, err)
	encryptedID := "apps/v1/" + encryptedNamespace + "/Deployment/" + encryptedName

	restored, err := decryptEmbeddedCiphertexts(encryptedID, UnboundReportKey(dek))
	require.NoError(t, err)
	assert.Equal(t, "apps/v1/production/Deployment/checkout", restored)
}

func TestDecryptReportRejectsIncorrectMasterKey(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	_, err := DecryptReport(fixture.data, []byte("abcdefghijklmnopqrstuvwxyzABCDEF"))
	require.Error(t, err)
	assert.Contains(t, strings.ToLower(err.Error()), "decrypt")
}

func TestDecryptReportRejectsTamperedCiphertext(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)
	resources := requireTestArray(t, report, "resources")
	object := requireTestObject(t, resources[0].(map[string]any), "object")
	metadata := requireTestObject(t, object, "metadata")
	tampered := []byte(fixture.encryptedName)
	last := len(tampered) - 1
	if tampered[last] == 'A' {
		tampered[last] = 'B'
	} else {
		tampered[last] = 'A'
	}
	metadata["name"] = string(tampered)

	_, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "resources[0]")
	assert.Contains(t, err.Error(), "metadata")
}

func TestDecryptReportSupportsMultipleEncryptedAliasesForResource(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, false)
	report := decodeTestObject(t, fixture.data)
	resources := requireTestArray(t, report, "resources")

	duplicate := deepCopyTestObject(t, resources[0].(map[string]any))
	duplicate["resourceID"] = "different-encrypted-id"
	report["resources"] = append(resources, duplicate)

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	decryptedResources := requireTestArray(t, output, "resources")
	require.Len(t, decryptedResources, 2)
	assert.Equal(t, fixture.decryptedID, decryptedResources[0].(map[string]any)["resourceID"])
	assert.Equal(t, fixture.decryptedID, decryptedResources[1].(map[string]any)["resourceID"])
}

func TestDecryptReportRejectsResourceLabelCollisions(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)
	labels := requireTestObject(t, report, "resourceLabels")
	labels[fixture.decryptedID] = map[string]any{"team": "plaintext"}

	_, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conflicting value")
}

func TestDecryptReportMergesLabelsFromResourceAliases(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)
	labels := requireTestObject(t, report, "resourceLabels")
	labels[fixture.decryptedID] = map[string]any{"cost-center": "security"}

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	labelsByResource := requireTestObject(t, output, "resourceLabels")
	restored := requireTestObject(t, labelsByResource, fixture.decryptedID)
	assert.Equal(t, "backend", restored["team"])
	assert.Equal(t, "payments", restored["app.kubernetes.io/name"])
	assert.Equal(t, "security", restored["cost-center"])
}

func TestDecryptReportValidationErrorsIncludeFieldContext(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	tests := []struct {
		name        string
		mutate      func(*testing.T, map[string]any)
		wantError   string
		wantContext string
	}{
		{
			name: "empty report",
			mutate: func(t *testing.T, report map[string]any) {
				for key := range report {
					delete(report, key)
				}
			},
			wantError: "metadata not found",
		},
		{
			name: "null metadata",
			mutate: func(t *testing.T, report map[string]any) {
				report["metadata"] = nil
			},
			wantError: "metadata not found",
		},
		{
			name: "metadata array",
			mutate: func(t *testing.T, report map[string]any) {
				report["metadata"] = []any{}
			},
			wantError: "failed to parse metadata",
		},
		{
			name: "resources object",
			mutate: func(t *testing.T, report map[string]any) {
				report["resources"] = map[string]any{}
			},
			wantError: "failed to parse resources",
		},
		{
			name: "resource scalar",
			mutate: func(t *testing.T, report map[string]any) {
				report["resources"] = []any{"not-an-object"}
			},
			wantError: "failed to parse resources",
		},
		{
			name: "resource ID number",
			mutate: func(t *testing.T, report map[string]any) {
				resources := requireTestArray(t, report, "resources")
				resources[0].(map[string]any)["resourceID"] = 42
			},
			wantError:   "failed to parse",
			wantContext: "resources[0].resourceID",
		},
		{
			name: "resource object scalar",
			mutate: func(t *testing.T, report map[string]any) {
				resources := requireTestArray(t, report, "resources")
				resources[0].(map[string]any)["object"] = "not-a-workload"
			},
			wantError:   "failed to parse",
			wantContext: "resources[0].object",
		},
		{
			name: "resource source scalar",
			mutate: func(t *testing.T, report map[string]any) {
				resources := requireTestArray(t, report, "resources")
				resources[0].(map[string]any)["source"] = "not-a-source"
			},
			wantError:   "failed to parse",
			wantContext: "resources[0].source",
		},
		{
			name: "results object",
			mutate: func(t *testing.T, report map[string]any) {
				report["results"] = map[string]any{}
			},
			wantError: "failed to parse results",
		},
		{
			name: "result ID number",
			mutate: func(t *testing.T, report map[string]any) {
				results := requireTestArray(t, report, "results")
				results[0].(map[string]any)["resourceID"] = 42
			},
			wantError:   "failed to parse",
			wantContext: "results[0].resourceID",
		},
		{
			name: "raw resource array",
			mutate: func(t *testing.T, report map[string]any) {
				results := requireTestArray(t, report, "results")
				results[0].(map[string]any)["rawResource"] = []any{}
			},
			wantError:   "failed to parse",
			wantContext: "results[0].rawResource",
		},
		{
			name: "prioritized resource array",
			mutate: func(t *testing.T, report map[string]any) {
				results := requireTestArray(t, report, "results")
				results[0].(map[string]any)["prioritizedResource"] = []any{}
			},
			wantError:   "failed to parse",
			wantContext: "results[0].prioritizedResource",
		},
		{
			name: "controls object",
			mutate: func(t *testing.T, report map[string]any) {
				results := requireTestArray(t, report, "results")
				results[0].(map[string]any)["controls"] = map[string]any{}
			},
			wantError:   "failed to parse",
			wantContext: "results[0].controls",
		},
		{
			name: "rules scalar",
			mutate: func(t *testing.T, report map[string]any) {
				result := requireTestArray(t, report, "results")[0].(map[string]any)
				control := requireTestArray(t, result, "controls")[0].(map[string]any)
				control["rules"] = "not-rules"
			},
			wantError:   "failed to parse",
			wantContext: "results[0].controls[0].rules",
		},
		{
			name: "paths object",
			mutate: func(t *testing.T, report map[string]any) {
				result := requireTestArray(t, report, "results")[0].(map[string]any)
				control := requireTestArray(t, result, "controls")[0].(map[string]any)
				rule := requireTestArray(t, control, "rules")[0].(map[string]any)
				rule["paths"] = map[string]any{}
			},
			wantError:   "failed to parse",
			wantContext: "results[0].controls[0].rules[0].paths",
		},
		{
			name: "related resource IDs contain number",
			mutate: func(t *testing.T, report map[string]any) {
				result := requireTestArray(t, report, "results")[0].(map[string]any)
				control := requireTestArray(t, result, "controls")[0].(map[string]any)
				rule := requireTestArray(t, control, "rules")[0].(map[string]any)
				rule["relatedResourcesIDs"] = []any{42}
			},
			wantError:   "failed to parse",
			wantContext: "relatedResourcesIDs",
		},
		{
			name: "resource labels array",
			mutate: func(t *testing.T, report map[string]any) {
				report["resourceLabels"] = []any{}
			},
			wantError: "failed to parse resourceLabels",
		},
		{
			name: "resource label set scalar",
			mutate: func(t *testing.T, report map[string]any) {
				labels := requireTestObject(t, report, "resourceLabels")
				labels[fixture.encryptedID] = "not-labels"
			},
			wantError:   "failed to parse",
			wantContext: "resourceLabels",
		},
		{
			name: "resource label value number",
			mutate: func(t *testing.T, report map[string]any) {
				labels := requireTestObject(t, report, "resourceLabels")
				labels[fixture.encryptedID].(map[string]any)["team"] = 42
			},
			wantError:   "failed to parse",
			wantContext: "team",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := decodeTestObject(t, fixture.data)
			tt.mutate(t, report)

			_, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantError)
			if tt.wantContext != "" {
				assert.Contains(t, err.Error(), tt.wantContext)
			}
		})
	}
}

func TestDecryptReportRejectsInvalidTopLevelJSON(t *testing.T) {
	tests := []struct {
		name      string
		data      string
		wantError string
	}{
		{name: "empty", data: "", wantError: "report is empty"},
		{name: "whitespace", data: " \n\t", wantError: "report is empty"},
		{name: "truncated", data: `{`, wantError: "failed to parse report"},
		{name: "array", data: `[]`, wantError: "failed to parse report"},
		{name: "null", data: `null`, wantError: "expected an object"},
		{name: "string", data: `"report"`, wantError: "failed to parse report"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecryptReport([]byte(tt.data), []byte(testMasterKey))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantError)
		})
	}
}

func TestDecryptReportFromEnv(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	t.Setenv(testMasterKeyEnv, testMasterKey)

	decrypted, err := DecryptReportFromEnv(fixture.data)
	require.NoError(t, err)
	report := decodeTestObject(t, decrypted)
	assert.Equal(t, fixture.decryptedID, requireTestArray(t, report, "results")[0].(map[string]any)["resourceID"])
}

func TestDecryptReportFromEnvRequiresKey(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	t.Setenv(testMasterKeyEnv, "")

	_, err := DecryptReportFromEnv(fixture.data)
	require.Error(t, err)
	assert.Contains(t, err.Error(), testMasterKeyEnv)
}

func newEncryptedReportFixture(t *testing.T, includeResources, includeRawResource bool) encryptedReportFixture {
	t.Helper()

	dek, err := GenerateDEK()
	require.NoError(t, err)
	encrypt := func(value string) string {
		t.Helper()
		encrypted, err := EncryptString(value, dek)
		require.NoError(t, err)
		return encrypted
	}

	encryptedName := encrypt("payments-api")
	encryptedNamespace := encrypt("production")
	encryptedLabel := encrypt("backend")
	encryptedApplicationLabel := encrypt("payments")
	encryptedAnnotation := encrypt("platform-team")
	encryptedNestedAnnotation := encrypt("pod-template-owner")
	encryptedSourcePath := encrypt("/workspace/kubescape/manifests/payments.yaml")
	encryptedContainerName := encrypt("api")
	encryptedInitContainerName := encrypt("migrate")
	encryptedEphemeralContainerName := encrypt("debugger")
	encryptedImage := encrypt("registry.example.com/payments:v1.2.3")
	encryptedInitImage := encrypt("registry.example.com/migrate:v4")
	encryptedEphemeralImage := encrypt("registry.example.com/debug:v2")
	encryptedEnvValue := encrypt("postgres://user:secret@database:5432/payments")
	encryptedSecretRef := encrypt("payments-database")
	encryptedConfigMapRef := encrypt("payments-settings")
	encryptedEnvFromSecret := encrypt("payments-runtime")
	encryptedEnvFromConfigMap := encrypt("payments-environment")
	encryptedImagePullSecret := encrypt("private-registry")
	encryptedServiceAccount := encrypt("payments-service-account")

	object := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"sourcePath": encryptedSourcePath + ":37",
		"futureObjectField": map[string]any{
			"enabled": true,
		},
		"metadata": map[string]any{
			"name":      encryptedName,
			"namespace": encryptedNamespace,
			"labels": map[string]any{
				"team":                   encryptedLabel,
				"app.kubernetes.io/name": encryptedApplicationLabel,
				"plaintext":              "leave-me-alone",
			},
			"annotations": map[string]any{
				"owner":     encryptedAnnotation,
				"plaintext": "leave-this-too",
			},
		},
		"spec": map[string]any{
			"replicas":           2,
			"serviceAccountName": encryptedServiceAccount,
			"imagePullSecrets": []any{
				map[string]any{"name": encryptedImagePullSecret},
			},
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{
						"owner": encryptedNestedAnnotation,
					},
				},
				"spec": map[string]any{
					"containers": []any{
						map[string]any{
							"name":  encryptedContainerName,
							"image": encryptedImage,
							"env": []any{
								map[string]any{
									"name":  "DATABASE_URL",
									"value": encryptedEnvValue,
								},
								map[string]any{
									"name": "PASSWORD",
									"valueFrom": map[string]any{
										"secretKeyRef": map[string]any{
											"name": encryptedSecretRef,
											"key":  "password",
										},
									},
								},
								map[string]any{
									"name": "LOG_LEVEL",
									"valueFrom": map[string]any{
										"configMapKeyRef": map[string]any{
											"name": encryptedConfigMapRef,
											"key":  "level",
										},
									},
								},
							},
							"envFrom": []any{
								map[string]any{
									"secretRef": map[string]any{"name": encryptedEnvFromSecret},
								},
								map[string]any{
									"configMapRef": map[string]any{"name": encryptedEnvFromConfigMap},
								},
							},
						},
					},
					"initContainers": []any{
						map[string]any{
							"name":  encryptedInitContainerName,
							"image": encryptedInitImage,
						},
					},
					"ephemeralContainers": []any{
						map[string]any{
							"name":  encryptedEphemeralContainerName,
							"image": encryptedEphemeralImage,
						},
					},
				},
			},
		},
	}

	workloadBytes := mustMarshalTestJSON(t, object)
	workload, err := workloadinterface.NewWorkload(workloadBytes)
	require.NoError(t, err)
	encryptedID := workload.GetID()
	decryptedID := "apps/v1/production/Deployment/payments-api"

	source := map[string]any{
		"path":                   encrypt("/workspace/kubescape/manifests/payments.yaml"),
		"relativePath":           encrypt("manifests/payments.yaml"),
		"helmPath":               encrypt("charts/payments"),
		"helmChartName":          encrypt("payments"),
		"helmTemplateFile":       encrypt("templates/deployment.yaml"),
		"helmValuesPaths":        []any{encrypt("values.yaml"), encrypt("values/production.yaml")},
		"kustomizeDirectoryName": encrypt("overlays/production"),
		"futureSourceField":      "keep-in-source",
		"lastCommit": map[string]any{
			"hash":           encrypt("fedcba9876543210"),
			"committerName":  encrypt("Source Author"),
			"committerEmail": encrypt("source@example.com"),
			"message":        encrypt("update payments manifest"),
			"futureField":    "keep-in-source-commit",
		},
	}

	resource := map[string]any{
		"resourceID":          encryptedID,
		"object":              object,
		"source":              source,
		"futureResourceField": "keep-on-resource",
	}
	rawResource := deepCopyTestObject(t, resource)
	rawResource["futureRawResourceField"] = "keep-on-raw-resource"

	wrappedDEK, err := WrapDEK(dek, []byte(testMasterKey))
	require.NoError(t, err)

	result := map[string]any{
		"resourceID": encryptedID,
		"prioritizedResource": map[string]any{
			"resourceID":          encryptedID,
			"severity":            4,
			"futurePriorityField": "keep-on-priority",
		},
		"controls": []any{
			map[string]any{
				"controlID":          "C-0010",
				"name":               "Container Resources",
				"futureControlField": "keep-on-control",
				"rules": []any{
					map[string]any{
						"name":            "Resource limits",
						"futureRuleField": "keep-on-rule",
						"paths": []any{
							map[string]any{"resourceID": encryptedID, "failedPath": "spec.template.spec.containers[0]"},
							map[string]any{"resourceID": "unmapped-resource", "failedPath": "metadata"},
						},
						"relatedResourcesIDs": []any{encryptedID, "unmapped-resource"},
					},
				},
			},
		},
		"futureResultField": "keep-on-result",
	}
	if includeRawResource {
		result["rawResource"] = rawResource
	}

	report := map[string]any{
		"generationTime": "2026-08-14T12:00:00Z",
		"metadata": map[string]any{
			"targetMetadata": map[string]any{
				"gitRepoContextMetadata": map[string]any{
					"provider":              "github",
					"repo":                  encrypt("kubescape"),
					"owner":                 encrypt("kubescape"),
					"branch":                encrypt("fix/report-roundtrip"),
					"defaultBranch":         encrypt("main"),
					"remoteURL":             encrypt("https://github.com/kubescape/kubescape.git"),
					"localRootPath":         encrypt("/workspace/kubescape"),
					"futureRepositoryField": "keep-in-repository",
					"lastCommit": map[string]any{
						"hash":              encrypt("0123456789abcdef"),
						"committerName":     encrypt("Kubescape Maintainer"),
						"committerEmail":    encrypt("maintainer@example.com"),
						"message":           encrypt("fix encrypted report decryption"),
						"futureCommitField": "keep-in-commit",
					},
				},
			},
			"encryptionMetadata": map[string]any{
				"version":      "v1",
				"dekAlgorithm": "AES256_GCM",
				"kekAlgorithm": "AES256_GCM",
				"encryptedDEK": wrappedDEK,
			},
			"futureMetadataField": "keep-in-metadata",
		},
		"results": []any{result},
		"resourceLabels": map[string]any{
			encryptedID: map[string]any{
				"team":                   encryptedLabel,
				"app.kubernetes.io/name": encryptedApplicationLabel,
			},
		},
		"scanCoverage": map[string]any{
			"degraded": true,
		},
		"futureReportField": "keep-at-top-level",
	}
	if includeResources {
		report["resources"] = []any{resource}
	}

	return encryptedReportFixture{
		data:               mustMarshalTestJSON(t, report),
		dek:                dek,
		encryptedID:        encryptedID,
		decryptedID:        decryptedID,
		encryptedName:      encryptedName,
		encryptedNamespace: encryptedNamespace,
		encryptedLabel:     encryptedLabel,
	}
}

func assertDecryptedResource(t *testing.T, resource map[string]any, expectedID string) {
	t.Helper()

	assert.Equal(t, expectedID, resource["resourceID"])
	object := requireTestObject(t, resource, "object")
	assert.Equal(t, "/workspace/kubescape/manifests/payments.yaml:37", object["sourcePath"])
	assert.Equal(t, true, requireTestObject(t, object, "futureObjectField")["enabled"])

	metadata := requireTestObject(t, object, "metadata")
	assert.Equal(t, "payments-api", metadata["name"])
	assert.Equal(t, "production", metadata["namespace"])
	labels := requireTestObject(t, metadata, "labels")
	assert.Equal(t, "backend", labels["team"])
	assert.Equal(t, "payments", labels["app.kubernetes.io/name"])
	assert.Equal(t, "leave-me-alone", labels["plaintext"])
	annotations := requireTestObject(t, metadata, "annotations")
	assert.Equal(t, "platform-team", annotations["owner"])
	assert.Equal(t, "leave-this-too", annotations["plaintext"])

	spec := requireTestObject(t, object, "spec")
	assert.Equal(t, "payments-service-account", spec["serviceAccountName"])
	pullSecrets := requireTestArray(t, spec, "imagePullSecrets")
	assert.Equal(t, "private-registry", pullSecrets[0].(map[string]any)["name"])

	template := requireTestObject(t, spec, "template")
	templateMetadata := requireTestObject(t, template, "metadata")
	assert.Equal(t, "pod-template-owner", requireTestObject(t, templateMetadata, "annotations")["owner"])
	podSpec := requireTestObject(t, template, "spec")
	containers := requireTestArray(t, podSpec, "containers")
	container := containers[0].(map[string]any)
	assert.Equal(t, "api", container["name"])
	assert.Equal(t, "registry.example.com/payments:v1.2.3", container["image"])
	env := requireTestArray(t, container, "env")
	assert.Equal(t, "postgres://user:secret@database:5432/payments", env[0].(map[string]any)["value"])
	secretValueFrom := requireTestObject(t, env[1].(map[string]any), "valueFrom")
	assert.Equal(t, "payments-database", requireTestObject(t, secretValueFrom, "secretKeyRef")["name"])
	configValueFrom := requireTestObject(t, env[2].(map[string]any), "valueFrom")
	assert.Equal(t, "payments-settings", requireTestObject(t, configValueFrom, "configMapKeyRef")["name"])
	envFrom := requireTestArray(t, container, "envFrom")
	assert.Equal(t, "payments-runtime", requireTestObject(t, envFrom[0].(map[string]any), "secretRef")["name"])
	assert.Equal(t, "payments-environment", requireTestObject(t, envFrom[1].(map[string]any), "configMapRef")["name"])

	initContainers := requireTestArray(t, podSpec, "initContainers")
	assert.Equal(t, "migrate", initContainers[0].(map[string]any)["name"])
	assert.Equal(t, "registry.example.com/migrate:v4", initContainers[0].(map[string]any)["image"])
	ephemeralContainers := requireTestArray(t, podSpec, "ephemeralContainers")
	assert.Equal(t, "debugger", ephemeralContainers[0].(map[string]any)["name"])
	assert.Equal(t, "registry.example.com/debug:v2", ephemeralContainers[0].(map[string]any)["image"])

	source := requireTestObject(t, resource, "source")
	assert.Equal(t, "/workspace/kubescape/manifests/payments.yaml", source["path"])
	assert.Equal(t, "manifests/payments.yaml", source["relativePath"])
	assert.Equal(t, "charts/payments", source["helmPath"])
	assert.Equal(t, "payments", source["helmChartName"])
	assert.Equal(t, "templates/deployment.yaml", source["helmTemplateFile"])
	assert.Equal(t, []any{"values.yaml", "values/production.yaml"}, source["helmValuesPaths"])
	assert.Equal(t, "overlays/production", source["kustomizeDirectoryName"])
	assert.Equal(t, "keep-in-source", source["futureSourceField"])
	sourceCommit := requireTestObject(t, source, "lastCommit")
	assert.Equal(t, "fedcba9876543210", sourceCommit["hash"])
	assert.Equal(t, "Source Author", sourceCommit["committerName"])
	assert.Equal(t, "source@example.com", sourceCommit["committerEmail"])
	assert.Equal(t, "update payments manifest", sourceCommit["message"])
	assert.Equal(t, "keep-in-source-commit", sourceCommit["futureField"])
}

func decodeTestObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var object map[string]any
	require.NoError(t, json.Unmarshal(data, &object))
	require.NotNil(t, object)
	return object
}

func requireTestObject(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := parent[key]
	require.True(t, ok, "%s should be present", key)
	object, ok := value.(map[string]any)
	require.True(t, ok, "%s should be an object, got %T", key, value)
	return object
}

func requireTestArray(t *testing.T, parent map[string]any, key string) []any {
	t.Helper()
	value, ok := parent[key]
	require.True(t, ok, "%s should be present", key)
	array, ok := value.([]any)
	require.True(t, ok, "%s should be an array, got %T", key, value)
	return array
}

func mustMarshalTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return data
}

func deepCopyTestObject(t *testing.T, object map[string]any) map[string]any {
	t.Helper()
	return decodeTestObject(t, mustMarshalTestJSON(t, object))
}

func TestDecryptReportRestoresNamespaceSummaries(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	report := decodeTestObject(t, fixture.data)
	report["namespaceSummaries"] = []any{
		map[string]any{"namespace": fixture.encryptedNamespace, "complianceScore": 42},
		map[string]any{"namespace": cautils.ClusterScopedNamespace, "complianceScore": 100},
	}

	decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))
	require.NoError(t, err)

	restored := decodeTestObject(t, decrypted)
	summaries, ok := restored["namespaceSummaries"].([]any)
	require.True(t, ok, "namespaceSummaries must survive decryption")
	require.Len(t, summaries, 2)

	namespaced, ok := summaries[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "production", namespaced["namespace"])
	assert.EqualValues(t, 42, namespaced["complianceScore"])

	clusterScoped, ok := summaries[1].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, cautils.ClusterScopedNamespace, clusterScoped["namespace"],
		"the cluster-scoped entry is never encrypted and must pass through unchanged")
}

func TestIsRBACSubject(t *testing.T) {
	assert.False(t, isRBACSubject(nil))

	deployment, err := workloadinterface.NewWorkload([]byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"}}`))
	require.NoError(t, err)
	assert.False(t, isRBACSubject(deployment))

	widget := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"kind":           "Widget",
		"name":           "custom",
		"relatedObjects": []any{},
	})
	assert.False(t, isRBACSubject(widget))

	userRBAC := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiGroup":       "rbac.authorization.k8s.io",
		"kind":           "User",
		"name":           "alice",
		"relatedObjects": []any{},
	})
	assert.True(t, isRBACSubject(userRBAC))

	groupRBAC := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiGroup":       "rbac.authorization.k8s.io",
		"kind":           "Group",
		"name":           "devs",
		"relatedObjects": []any{},
	})
	assert.True(t, isRBACSubject(groupRBAC))

	userWithAPIVersion := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiVersion":     "rbac.authorization.k8s.io/v1",
		"kind":           "User",
		"name":           "alice",
		"relatedObjects": []any{},
	})
	assert.True(t, isRBACSubject(userWithAPIVersion))

	userNonRBAC := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiGroup":       "custom.auth.io",
		"kind":           "User",
		"name":           "alice",
		"relatedObjects": []any{},
	})
	assert.False(t, isRBACSubject(userNonRBAC))

	userVersionQualifiedAPIGroup := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"apiGroup":       "rbac.authorization.k8s.io/v1",
		"kind":           "User",
		"name":           "alice",
		"relatedObjects": []any{},
	})
	assert.False(t, isRBACSubject(userVersionQualifiedAPIGroup))

	serviceAccount := objectsenvelopes.NewRegoResponseVectorObject(map[string]any{
		"kind":           "ServiceAccount",
		"name":           "default",
		"namespace":      "kube-system",
		"relatedObjects": []any{},
	})
	assert.False(t, isRBACSubject(serviceAccount))
}

func TestDecryptReportPreservesSOPSValues(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	report := decodeTestObject(t, fixture.data)

	const sopsValue = "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str]"
	const plaintextMarker = "Plaintext containing ENC[AES256_GCM, marker"
	resources := requireTestArray(t, report, "resources")
	resource := resources[0].(map[string]any)
	object := requireTestObject(t, resource, "object")

	object["data"] = map[string]any{
		"password": sopsValue,
		"note":     plaintextMarker,
	}

	decrypted, err := DecryptReport(
		mustMarshalTestJSON(t, report),
		[]byte(testMasterKey),
	)
	require.NoError(t, err)

	output := decodeTestObject(t, decrypted)
	outputResources := requireTestArray(t, output, "resources")
	outputResource := outputResources[0].(map[string]any)
	outputObject := requireTestObject(t, outputResource, "object")
	outputData := requireTestObject(t, outputObject, "data")

	assert.Equal(t, sopsValue, outputData["password"])
	assert.Equal(t, plaintextMarker, outputData["note"])
}

func TestHasReportCiphertextRecognizesEncryptedValues(t *testing.T) {
	dek, err := GenerateDEK()
	require.NoError(t, err)

	for _, payload := range []string{
		"",
		"a",
		strings.Repeat("a", 16),
		strings.Repeat("a", 100),
	} {
		ciphertext, err := EncryptString(payload, dek)
		require.NoError(t, err)

		assert.True(t, hasReportCiphertext(ciphertext),
			"validator must recognize generated ciphertext")

		assert.True(t, hasReportCiphertext("before "+ciphertext+" after"),
			"validator must recognize embedded ciphertext")
	}
}

func TestHasReportCiphertextRejectsDamagedValuesAfterPlainText(t *testing.T) {
	const nonce, sealed = "q83vEjRWeJCrze8B", "Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg=="
	wrapped := func(text string, width int) string {
		var b strings.Builder
		for i := 0; i < len(text); i += width {
			b.WriteString("\n" + text[i:min(i+width, len(text))])
		}
		return b.String()
	}
	tests := []struct {
		name string
		tail string
	}{
		{"whitespace-prefixed padded fragment", " bm9uY2U="},
		{"whitespace-prefixed padded fragment with body", " bm9uY2U=,YWJj]"},
		{"space before the nonce", " " + nonce + "," + sealed + "]"},
		{"line break before the nonce", "\r\n" + nonce + "," + sealed + "]"},
		{"cut off before the bracket", " " + nonce + "," + sealed},
		{"wrapped and cut off before the bracket", wrapped(nonce+","+sealed, 4)},
		{"spaces around the comma", " " + nonce + " , " + sealed + " ]"},
		{"cut off in the ciphertext", " " + nonce + ",Zm9v"},
		{"cut off after a spaced comma", " " + nonce + ", Zm9v"},
		{"cut off with spaces around the comma", " " + nonce + " , Zm9v"},
		{"all-letter nonce with a spaced comma", " qRxvEjRWeJCrzeKB, Zm9v"},
		{"all-letter nonce with spaces around the comma", " qRxvEjRWeJCrzeKB , Zm9v"},
		{"random camel-shaped all-letter nonce with a spaced comma", " rQvtEsmWkJdnqbPa, Zm9v"},
		{"space-wrapped ciphertext", " " + nonce + ",Zm9v YmFyMTIzNDU2Nzg5MGFiY2RlZg==]"},
		{"wrapped envelope with word-like nonce and body", " abcdefghijklmnop,abcdefghijkl mnopqrstuvwxyz==]"},
		{"spaced wrapped envelope with word-like nonce and body", " abcdefghijklmnop, abcdefghijkl mnopqrstuvwxyz==]"},
		{"space-wrapped ciphertext with trailing text", " abcdefghijklmnop,Zm9v YmFyMTIzNDU2Nzg5MGFiY2RlZg==]" + strings.Repeat("x", 200)},
		{"wrapped and cut off, lowercase nonce", "\nabcdefgh\nijklmnop,Zm9v"},
		{"wrapped and cut off in the ciphertext", wrapped(nonce+",Zm9v", 4)},
		{"indented lines and cut off in the ciphertext", "\n  " + nonce[:8] + "\n  " + nonce[8:] + ",Zm9v\n"},
		{"quote before the nonce", `"` + nonce + "," + sealed + "]"},
		{"wrapped at 4 characters", wrapped(nonce+","+sealed+"]", 4)},
		{"wrapped at 15 characters", wrapped(nonce+","+sealed+"]", 15)},
		{"wrapped at 17 characters", wrapped(nonce+","+sealed+"]", 17)},
		{"no space, cut off in the ciphertext", nonce + ",Zm9v"},
		{"no space, short nonce", "bm9uY2U=,abc-def]"},
		{"no space, cut off", "bm9uY2U"},
		{"no space, wrapped", "q83vEj\nRWeJCr,Zm9v]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.True(t, hasReportCiphertext(prefix+tt.tail))
			assert.True(t, hasReportCiphertext("see "+prefix+" the marker, and "+prefix+tt.tail), "after a plain mention")
		})
	}
}

// After a space or line break, a damaged nonce or body can look like text.
func TestHasReportCiphertextAcceptsUnrecognizableSpacedEnvelopes(t *testing.T) {
	const nonce, sealed = "q83vEjRWeJCrze8B", "Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZg=="
	for name, tail := range map[string]string{
		"cut off after the comma":        " " + nonce + ",",
		"cut off after the nonce":        " " + nonce,
		"short nonce":                    " bm9uY2U=,abc-def]",
		"excess padding":                 " bm9uY2U===]",
		"nonce missing a character":      " " + nonce[1:] + "," + sealed + "]",
		"comma missing":                  " " + nonce + sealed + "]",
		"a character that is not base64": " " + nonce[:5] + "-" + nonce[6:] + "," + sealed + "]",
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, hasReportCiphertext(prefix+tail))
		})
	}
}

func TestDecryptReportPreservesPlainTextMarkerWithPunctuation(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)
	for _, text := range []string{
		"ENC[AES256_GCM, foo= bar",
		"ENC[AES256_GCM, foo=,bar",
		"ENC[AES256_GCM, key1= bar",
		"ENC[AES256_GCM, sha256= abc",
		"ENC[AES256_GCM, v1== v2",
		"ENC[AES256_GCM,\nplain text, more",
		"ENC[AES256_GCM, the padding symbol is =",
		"ENC[AES256_GCM, plain text, more]",
		"ENC[AES256_GCM, use Kubernetes API",
		"ENC[AES256_GCM, internationalize, localize",
		"ENC[AES256_GCM, internationalize, localization teams publish updates",
		"ENC[AES256_GCM, internationalize, v1beta1",
		"ENC[AES256_GCM, getUserAccountId, value",
		"ENC[AES256_GCM, getUserAccountID, value",
		"ENC[AES256_GCM, getUserIdForName, value",
		"ENC[AES256_GCM, internationalize, localizationteamspublishupdates",
		// All-letter nonces with a word-like camelCase shape remain ambiguous.
		"ENC[AES256_GCM, abcdefgHijklmnoP, Zm9v",
		"ENC[AES256_GCM, Kubernetes API v10, docs",
		"ENC[AES256_GCM, Kubernetes API v10: docs",
		"ENC[AES256_GCM, q83vEj RWeJCrze8B, Zm9v",
		"ENC[AES256_GCM, q83vEj RWeJCrze8,Zm9v",
		"ENC[AES256_GCM, q83vEj RWeJCrze8B, Zm9v]",
		"ENC[AES256_GCM, q83vEj RWeJCrze8,Zm9v]",
		"ENC[AES256_GCM, internationalize, localize]",
		"ENC[AES256_GCM, INTERNATIONALIZE, localize",
		"ENC[AES256_GCM, INTERNATIONALIZE, localize]",
		"ENC[AES256_GCM, PersistentVolume, namespaced",
		`The prefix "ENC[AES256_GCM," means encrypted data; see https://example.com?a=b]`,
	} {
		t.Run(text, func(t *testing.T) {
			report := decodeTestObject(t, fixture.data)
			report["futureField"] = text

			decrypted, err := DecryptReport(mustMarshalTestJSON(t, report), []byte(testMasterKey))

			require.NoError(t, err)
			assert.Equal(t, text, decodeTestObject(t, decrypted)["futureField"])
		})
	}
}

func TestHasReportCiphertextAcceptsPlaintextAndSOPSValues(t *testing.T) {
	sopsString := "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:str]"
	sopsInt := "ENC[AES256_GCM,data:dGVzdA==,iv:dGVzdA==,tag:dGVzdA==,type:int]"

	tests := []struct {
		name  string
		value string
	}{
		{
			name:  "plain assignment",
			value: "ENC[AES256_GCM, foo= bar",
		},
		{
			name:  "assignment followed by comma",
			value: "ENC[AES256_GCM, foo=,bar",
		},
		{
			name:  "assignment containing digit",
			value: "ENC[AES256_GCM, key1= bar",
		},
		{
			name:  "digest assignment",
			value: "ENC[AES256_GCM, sha256= abc",
		},
		{
			name:  "version comparison",
			value: "ENC[AES256_GCM, v1== v2",
		},
		{
			name:  "plain marker mention",
			value: "ENC[AES256_GCM, marker",
		},
		{
			name:  "input output example",
			value: "ENC[AES256_GCM, input/output example",
		},
		{
			name:  "C++ example",
			value: "ENC[AES256_GCM, C++ example",
		},
		{
			name:  "plain text",
			value: "ENC[AES256_GCM, plain text",
		},
		{
			name:  "marker followed by whitespace",
			value: "ENC[AES256_GCM, ",
		},
		{
			name:  "SOPS string value",
			value: sopsString,
		},
		{
			name:  "SOPS integer value",
			value: sopsInt,
		},
		{
			name:  "multiple SOPS values",
			value: sopsString + " " + sopsInt,
		},
		{
			name:  "marker at end of string",
			value: "Plaintext containing ENC[AES256_GCM,",
		},
		{
			name:  "marker followed by newline",
			value: "ENC[AES256_GCM,\nplain text",
		},
		{
			name:  "marker followed by text with a comma",
			value: "ENC[AES256_GCM,\nplain text, more",
		},
		{
			name:  "marker followed by a word and a comma",
			value: "ENC[AES256_GCM, prefix, then the rest",
		},
		{
			name:  "marker followed by text with brackets",
			value: "values start with ENC[AES256_GCM, (see [docs])",
		},
		{
			name:  "marker in quotes",
			value: `the prefix "ENC[AES256_GCM,", which marks a value`,
		},
		{
			name:  "marker in backticks",
			value: "the prefix `ENC[AES256_GCM,`, which marks a value]",
		},
		{
			name:  "marker followed by a path and a digest",
			value: "ENC[AES256_GCM, /usr/local/share/kubescape, sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		},
		{
			name:  "marker followed by an ellipsis",
			value: "values look like ENC[AES256_GCM,...], see the docs",
		},
		{
			name:  "marker in a JSON string",
			value: `{"a":"ENC[AES256_GCM,","b":"x"}`,
		},
		{
			name:  "marker followed by text that ends in padding",
			value: "ENC[AES256_GCM, the padding symbol is =",
		},
		{
			name:  "marker followed by text that looks like padding and a closing bracket",
			value: "ENC[AES256_GCM, plain text, more]",
		},
		{
			name:  "marker in quotes followed by a URL with a closing bracket",
			value: `the prefix "ENC[AES256_GCM," is explained in https://example.com?a=b]`,
		},
		{
			name:  "marker followed by a 16 letter word and a comma",
			value: "ENC[AES256_GCM, responsibilities are listed below",
		},
		{
			name:  "marker followed by a 16 letter word and prose after a comma",
			value: "ENC[AES256_GCM, internationalize, localization teams publish updates",
		},
		{
			name:  "marker followed by a 16 letter word and version-like prose",
			value: "ENC[AES256_GCM, internationalize, v1beta1",
		},
		{
			name:  "marker followed by an API version and kind",
			value: "ENC[AES256_GCM, marker in apps/v1/Deployment",
		},
		{
			name:  "marker followed by a field and value",
			value: "ENC[AES256_GCM, marker readOnlyRootFilesystem=true, and more",
		},
		{
			name:  "marker followed by spaces around an equals sign",
			value: "ENC[AES256_GCM,\nmarker with replicas = 3, and more",
		},
		{
			name:  "marker followed by text, a comma and a bracket pair",
			value: "ENC[AES256_GCM,\nplain text, more [docs]",
		},
		{
			name:  "marker in a list of strings",
			value: `args ["ENC[AES256_GCM,", "x=y"]`,
		},
		{
			name:  "marker followed by 16 letters and a comma",
			value: "ENC[AES256_GCM, misconfiguration, for example",
		},
		{
			name:  "marker followed by a value cut off within its nonce",
			value: "ENC[AES256_GCM, abc",
		},
		{
			name:  "marker followed by a word and text in brackets",
			value: "ENC[AES256_GCM, see [docs], then the rest",
		},
		{
			name:  "two markers in plain text",
			value: "ENC[AES256_GCM, one, ENC[AES256_GCM, two, three",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.False(t, hasReportCiphertext(tt.value))
		})
	}
}

func TestDecryptReportRejectsWhitespacePrefixedPaddedFragments(t *testing.T) {
	fixture := newEncryptedReportFixture(t, true, true)

	for _, value := range []string{
		"ENC[AES256_GCM, bm9uY2U=",
		"ENC[AES256_GCM, bm9uY2U=,YWJj]",
	} {
		t.Run(value, func(t *testing.T) {
			report := decodeTestObject(t, fixture.data)
			report["futureField"] = value

			_, err := DecryptReport(
				mustMarshalTestJSON(t, report),
				[]byte(testMasterKey),
			)

			require.Error(t, err)
			assert.Contains(t, err.Error(), "encrypted value remains")
		})
	}
}
