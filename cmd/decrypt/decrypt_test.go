package decrypt

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unicode/utf16"

	"github.com/kubescape/kubescape/v4/core/pkg/reportcrypto"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

func TestDecryptCommandSilencesUsageForRuntimeErrors(t *testing.T) {
	assert.True(t, GetDecryptCommand().SilenceUsage)
}

func TestDecryptCommand(t *testing.T) {
	tests := []struct {
		name string
	}{
		{
			name: "preserves unknown fields",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dek, err := reportcrypto.GenerateDEK()
			require.NoError(t, err)

			masterKey := []byte(
				"12345678901234567890123456789012",
			)

			encryptedRepo, err :=
				reportcrypto.EncryptString(
					"kubescape",
					dek,
				)
			require.NoError(t, err)

			encryptedPath, err :=
				reportcrypto.EncryptString(
					"/workspace/manifests/nginx/deployment.yaml",
					dek,
				)
			require.NoError(t, err)

			encryptedRelativePath, err :=
				reportcrypto.EncryptString(
					"manifests/nginx/deployment.yaml",
					dek,
				)
			require.NoError(t, err)

			encryptedName, err :=
				reportcrypto.EncryptString(
					"nginx-deployment",
					dek,
				)
			require.NoError(t, err)

			encryptedNamespace, err :=
				reportcrypto.EncryptString(
					"production",
					dek,
				)
			require.NoError(t, err)

			encryptedContainerName, err :=
				reportcrypto.EncryptString(
					"api",
					dek,
				)
			require.NoError(t, err)

			encryptedImage, err :=
				reportcrypto.EncryptString(
					"nginx:latest",
					dek,
				)
			require.NoError(t, err)

			encryptedEnvValue, err :=
				reportcrypto.EncryptString(
					"postgres://user:s3cret@db:5432/app",
					dek,
				)
			require.NoError(t, err)
			encryptedSecretRef, err :=
				reportcrypto.EncryptString(
					"payment-secret",
					dek,
				)
			require.NoError(t, err)

			encryptedConfigMapRef, err :=
				reportcrypto.EncryptString(
					"payment-config",
					dek,
				)
			require.NoError(t, err)

			encryptedEnvFromSecret, err :=
				reportcrypto.EncryptString(
					"application-secret",
					dek,
				)
			require.NoError(t, err)

			encryptedEnvFromConfigMap, err :=
				reportcrypto.EncryptString(
					"application-config",
					dek,
				)
			require.NoError(t, err)

			encryptedImagePullSecret, err :=
				reportcrypto.EncryptString(
					"registry-secret",
					dek,
				)
			require.NoError(t, err)

			encryptedServiceAccount, err :=
				reportcrypto.EncryptString(
					"payment-service-account",
					dek,
				)
			require.NoError(t, err)

			encryptedLabel, err :=
				reportcrypto.EncryptString(
					"backend",
					dek,
				)
			require.NoError(t, err)

			encryptedAnnotation, err :=
				reportcrypto.EncryptString(
					"payments-service",
					dek,
				)
			require.NoError(t, err)

			encryptedSourcePath, err :=
				reportcrypto.EncryptString(
					"/workspace/manifests/nginx/deployment.yaml",
					dek,
				)
			require.NoError(t, err)
			wrappedDEK, err :=
				reportcrypto.WrapDEK(
					dek,
					masterKey,
				)
			require.NoError(t, err)

			report := map[string]any{
				"resourceLabels": map[string]any{
					"resource-1": map[string]any{
						"team": encryptedLabel,
					},
				},
				"scanCoverage": map[string]any{
					"all": true,
				},
				"resources": []map[string]any{
					{
						"resourceID":  "resource-1",
						"customField": "must-survive",
						"object": map[string]any{
							"apiVersion": "apps/v1",
							"kind":       "Deployment",
							"sourcePath": encryptedSourcePath + ":27",
							"metadata": map[string]any{
								"name":      encryptedName,
								"namespace": encryptedNamespace,
								"labels": map[string]any{
									"app": encryptedLabel,
								},
								"annotations": map[string]any{
									"owner": encryptedAnnotation,
								},
							},
							"spec": map[string]any{
								"serviceAccountName": encryptedServiceAccount,
								"imagePullSecrets": []any{
									map[string]any{
										"name": encryptedImagePullSecret,
									},
								},

								"containers": []any{
									map[string]any{
										"name":  encryptedContainerName,
										"image": encryptedImage,
										"env": []any{
											map[string]any{
												"name":  "DATABASE_CONN",
												"value": encryptedEnvValue,
											},
											map[string]any{
												"name": "SECRET_TOKEN",
												"valueFrom": map[string]any{
													"secretKeyRef": map[string]any{
														"name": encryptedSecretRef,
													},
												},
											},
											map[string]any{
												"name": "CONFIG_PATH",
												"valueFrom": map[string]any{
													"configMapKeyRef": map[string]any{
														"name": encryptedConfigMapRef,
													},
												},
											},
										},
										"envFrom": []any{
											map[string]any{
												"secretRef": map[string]any{
													"name": encryptedEnvFromSecret,
												},
											},
											map[string]any{
												"configMapRef": map[string]any{
													"name": encryptedEnvFromConfigMap,
												},
											},
										},
									},
								},
							},
						},
						"source": map[string]any{
							"path":         encryptedPath,
							"relativePath": encryptedRelativePath,
						},
					},
				},
				"results": []map[string]any{
					{
						"resourceID": "resource-1",
						"rawResource": map[string]any{
							"resourceID": "resource-1",
							"object": map[string]any{
								"apiVersion": "apps/v1",
								"kind":       "Deployment",
								"metadata": map[string]any{
									"name":      encryptedName,
									"namespace": encryptedNamespace,
								},
							},
						},
						"prioritizedResource": map[string]any{
							"resourceID": "resource-1",
						},
						"controls": []map[string]any{
							{
								"rules": []map[string]any{
									{
										"paths": []map[string]any{
											{
												"resourceID": "resource-1",
											},
										},
										"relatedResourcesIDs": []string{
											"resource-1",
										},
									},
								},
							},
						},
					},
				},
				"metadata": map[string]any{
					"targetMetadata": map[string]any{
						"gitRepoContextMetadata": map[string]any{
							"repo": encryptedRepo,
						},
					},
					"encryptionMetadata": map[string]any{
						"encryptedDEK": wrappedDEK,
					},
				},
			}

			data, err := json.Marshal(report)
			require.NoError(t, err)

			tmp, err := os.CreateTemp(
				"",
				"encrypted-*.json",
			)
			require.NoError(t, err)

			defer os.Remove(tmp.Name())

			_, err = tmp.Write(data)
			require.NoError(t, err)

			require.NoError(t, tmp.Close())

			t.Setenv(
				"KUBESCAPE_MASTER_KEY",
				string(masterKey),
			)

			cmd := GetDecryptCommand()
			var buf bytes.Buffer
			cmd.SetOut(&buf)

			err = cmd.RunE(
				cmd,
				[]string{tmp.Name()},
			)

			require.NoError(t, err)

			var output map[string]any

			err = json.Unmarshal(
				buf.Bytes(),
				&output,
			)
			require.NoError(t, err)

			assert.Contains(t, output, "resourceLabels")

			assert.Contains(t, output, "scanCoverage")

			metadata, ok :=
				output["metadata"].(map[string]any)
			require.True(t, ok, "metadata should be an object")

			targetMetadata, ok :=
				metadata["targetMetadata"].(map[string]any)
			require.True(t, ok, "targetMetadata should be an object")

			repoMetadata, ok :=
				targetMetadata["gitRepoContextMetadata"].(map[string]any)
			require.True(t, ok, "gitRepoContextMetadata should be an object")

			assert.Equal(t, "kubescape", repoMetadata["repo"])

			resources, ok := output["resources"].([]any)
			require.True(t, ok, "resources should be an array")

			require.Len(t, resources, 1)

			resource, ok := resources[0].(map[string]any)
			require.True(t, ok, "resource should be an object")

			resourceID, ok := resource["resourceID"].(string)
			require.True(t, ok, "resourceID should be a string")

			assert.Equal(t, "apps/v1/production/Deployment/nginx-deployment", resourceID)

			assert.Equal(t, "must-survive", resource["customField"])
			results, ok := output["results"].([]any)
			require.True(t, ok, "results should be an array")

			require.Len(t, results, 1)

			result, ok := results[0].(map[string]any)
			require.True(t, ok, "result should be an object")
			assert.Equal(t, resourceID, result["resourceID"])

			rawResource, ok := result["rawResource"].(map[string]any)
			require.True(t, ok, "rawResource should be an object")
			assert.Equal(t, resourceID, rawResource["resourceID"])
			rawObject := rawResource["object"].(map[string]any)
			rawMetadata := rawObject["metadata"].(map[string]any)
			assert.Equal(t, "nginx-deployment", rawMetadata["name"])
			assert.Equal(t, "production", rawMetadata["namespace"])

			prioritized, ok := result["prioritizedResource"].(map[string]any)
			require.True(t, ok, "prioritizedResource should be an object")
			assert.Equal(t, resourceID, prioritized["resourceID"])

			controls, ok := result["controls"].([]any)
			require.True(t, ok, "controls should be an array")
			require.Len(t, controls, 1)

			control, ok := controls[0].(map[string]any)
			require.True(t, ok, "control should be an object")

			rules, ok := control["rules"].([]any)
			require.True(t, ok, "rules should be an array")

			require.Len(t, rules, 1)

			object, ok := resource["object"].(map[string]any)
			require.True(t, ok, "object should be an object")

			metadataObj, ok := object["metadata"].(map[string]any)
			require.True(t, ok, "metadata should be an object")

			assert.Equal(t, "nginx-deployment", metadataObj["name"])
			assert.Equal(t, "production", metadataObj["namespace"])

			labels := metadataObj["labels"].(map[string]any)

			assert.Equal(t, "backend", labels["app"])

			annotations := metadataObj["annotations"].(map[string]any)

			assert.Equal(t, "payments-service", annotations["owner"])

			assert.Equal(t, "/workspace/manifests/nginx/deployment.yaml:27", object["sourcePath"])

			spec, ok := object["spec"].(map[string]any)
			require.True(t, ok)

			assert.Equal(t, "payment-service-account", spec["serviceAccountName"])

			pullSecrets := spec["imagePullSecrets"].([]any)
			require.Len(t, pullSecrets, 1)

			pullSecret := pullSecrets[0].(map[string]any)

			assert.Equal(t, "registry-secret", pullSecret["name"])

			containers := spec["containers"].([]any)
			require.Len(t, containers, 1)

			container := containers[0].(map[string]any)

			assert.Equal(t, "api", container["name"])

			assert.Equal(t, "nginx:latest", container["image"])

			env := container["env"].([]any)
			require.Len(t, env, 3)

			db := env[0].(map[string]any)

			assert.Equal(t, "postgres://user:s3cret@db:5432/app", db["value"])

			secret := env[1].(map[string]any)

			valueFrom := secret["valueFrom"].(map[string]any)

			secretKey := valueFrom["secretKeyRef"].(map[string]any)

			assert.Equal(t, "payment-secret", secretKey["name"])

			config := env[2].(map[string]any)

			valueFrom = config["valueFrom"].(map[string]any)

			configMap := valueFrom["configMapKeyRef"].(map[string]any)

			assert.Equal(t, "payment-config", configMap["name"])

			envFrom := container["envFrom"].([]any)
			require.Len(t, envFrom, 2)

			secretRef := envFrom[0].(map[string]any)

			secretObj := secretRef["secretRef"].(map[string]any)

			assert.Equal(t, "application-secret", secretObj["name"])

			configRef := envFrom[1].(map[string]any)

			configObj := configRef["configMapRef"].(map[string]any)

			assert.Equal(t, "application-config", configObj["name"])

			source, ok := resource["source"].(map[string]any)
			require.True(t, ok, "source should be an object")

			assert.Equal(t, "/workspace/manifests/nginx/deployment.yaml", source["path"])
			assert.Equal(t, "manifests/nginx/deployment.yaml", source["relativePath"])

			rule, ok := rules[0].(map[string]any)
			require.True(t, ok, "rule should be an object")

			paths, ok := rule["paths"].([]any)
			require.True(t, ok, "paths should be an array")
			require.Len(t, paths, 1)

			path, ok := paths[0].(map[string]any)
			require.True(t, ok, "path should be an object")
			assert.Equal(t, resourceID, path["resourceID"])

			related, ok := rule["relatedResourcesIDs"].([]any)
			require.True(t, ok, "relatedResourcesIDs should be an array")

			require.Len(t, related, 1)
			assert.Equal(t, resourceID, related[0])

			resourceLabels := output["resourceLabels"].(map[string]any)
			restoredLabels, ok := resourceLabels[resourceID].(map[string]any)
			require.True(t, ok, "resourceLabels should use the restored resource ID")
			assert.Equal(t, "backend", restoredLabels["team"])
		})
	}
}

func TestDecryptCommandReturnsReadError(t *testing.T) {
	cmd := GetDecryptCommand()
	err := cmd.RunE(cmd, []string{"/path/that/does/not/exist/report.json"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read report")
	assert.Contains(t, err.Error(), "report.json")
}

func TestDecryptCommandReturnsWriteError(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	masterKey := []byte("12345678901234567890123456789012")
	wrappedDEK, err := reportcrypto.WrapReportKey(reportcrypto.UnboundReportKey(dek), masterKey)
	require.NoError(t, err)

	report := map[string]any{
		"metadata": map[string]any{
			"encryptionMetadata": map[string]any{
				"encryptedDEK": wrappedDEK,
			},
		},
	}
	data, err := json.Marshal(report)
	require.NoError(t, err)

	tmp, err := os.CreateTemp("", "encrypted-write-error-*.json")
	require.NoError(t, err)
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	require.NoError(t, err)
	require.NoError(t, tmp.Close())

	t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))
	wantErr := errors.New("output unavailable")
	cmd := GetDecryptCommand()
	cmd.SetOut(failingWriter{err: wantErr})

	err = cmd.RunE(cmd, []string{tmp.Name()})
	require.Error(t, err)
	assert.ErrorIs(t, err, wantErr)
	assert.Contains(t, err.Error(), "failed to write decrypted report")
}

func TestDecryptCommandRejectsOversizedReport(t *testing.T) {
	dir := t.TempDir()
	oversizedPath := filepath.Join(dir, "oversized.json")
	f, err := os.OpenFile(oversizedPath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(DefaultMaxReportSize+1))
	require.NoError(t, f.Close())

	cmd := GetDecryptCommand()
	err = cmd.RunE(cmd, []string{oversizedPath})
	require.Error(t, err)
	assert.ErrorIs(t, err, errReportTooLarge)
}

func TestDecryptCommandHonorsMaxReportSizeFlag(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	masterKey := []byte("12345678901234567890123456789012")
	wrappedDEK, err := reportcrypto.WrapReportKey(reportcrypto.UnboundReportKey(dek), masterKey)
	require.NoError(t, err)

	report := map[string]any{
		"metadata": map[string]any{
			"encryptionMetadata": map[string]any{
				"encryptedDEK": wrappedDEK,
			},
		},
	}
	data, err := json.Marshal(report)
	require.NoError(t, err)

	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, data, 0o600))

	t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))

	// Rejects when --max-report-size is smaller than report
	cmdSmall := GetDecryptCommand()
	require.NoError(t, cmdSmall.Flags().Set("max-report-size", fmt.Sprintf("%d", len(data)-1)))
	err = cmdSmall.RunE(cmdSmall, []string{reportPath})
	require.Error(t, err)
	assert.ErrorIs(t, err, errReportTooLarge)

	// Accepts when --max-report-size is larger than report
	cmdLarge := GetDecryptCommand()
	require.NoError(t, cmdLarge.Flags().Set("max-report-size", fmt.Sprintf("%d", len(data)+1000)))
	var out bytes.Buffer
	cmdLarge.SetOut(&out)
	err = cmdLarge.RunE(cmdLarge, []string{reportPath})
	require.NoError(t, err)
	assert.NotEmpty(t, out.String())
}

func TestDecryptCommandHonorsMaxReportSizeEnvVar(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	masterKey := []byte("12345678901234567890123456789012")
	wrappedDEK, err := reportcrypto.WrapReportKey(reportcrypto.UnboundReportKey(dek), masterKey)
	require.NoError(t, err)

	report := map[string]any{
		"metadata": map[string]any{
			"encryptionMetadata": map[string]any{
				"encryptedDEK": wrappedDEK,
			},
		},
	}
	data, err := json.Marshal(report)
	require.NoError(t, err)

	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, data, 0o600))

	t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))

	// Rejects when KUBESCAPE_MAX_REPORT_SIZE is smaller than report
	t.Setenv(MaxReportSizeEnvVar, fmt.Sprintf("%d", len(data)-1))
	cmdSmall := GetDecryptCommand()
	err = cmdSmall.RunE(cmdSmall, []string{reportPath})
	require.Error(t, err)
	assert.ErrorIs(t, err, errReportTooLarge)

	// Accepts when KUBESCAPE_MAX_REPORT_SIZE is larger than report
	t.Setenv(MaxReportSizeEnvVar, fmt.Sprintf("%d", len(data)+1000))
	cmdLarge := GetDecryptCommand()
	var out bytes.Buffer
	cmdLarge.SetOut(&out)
	err = cmdLarge.RunE(cmdLarge, []string{reportPath})
	require.NoError(t, err)
	assert.NotEmpty(t, out.String())
}

func TestDecryptCommandRejectsInvalidMaxReportSize(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, []byte("{}"), 0o600))

	// Negative flag value
	cmd := GetDecryptCommand()
	require.NoError(t, cmd.Flags().Set("max-report-size", "-10"))
	err := cmd.RunE(cmd, []string{reportPath})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be greater than 0")

	// Invalid env var
	t.Setenv(MaxReportSizeEnvVar, "not-a-number")
	cmdEnv := GetDecryptCommand()
	err = cmdEnv.RunE(cmdEnv, []string{reportPath})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be a positive integer")
}

func TestDecryptCommandRejectsNonRegularFile(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err == nil {
		cmd := GetDecryptCommand()
		err = cmd.RunE(cmd, []string{"/dev/null"})
		require.Error(t, err)
		assert.ErrorIs(t, err, errReportNotRegular)
	}
}

func TestDecryptCommandRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	cmd := GetDecryptCommand()
	err := cmd.RunE(cmd, []string{dir})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory, not a file")
}

func TestDecryptCommandRejectsEmptyOrWhitespacePath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "empty string", path: ""},
		{name: "spaces only", path: "   "},
		{name: "tabs and newlines", path: "\t\n\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := GetDecryptCommand()
			err := cmd.RunE(cmd, []string{tc.path})
			require.Error(t, err)
			assert.EqualError(t, err, "report file path cannot be empty")
		})
	}
}

func TestOpenReportRejectsEmptyOrWhitespacePath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "empty string", path: ""},
		{name: "spaces only", path: "   "},
		{name: "tabs and newlines", path: "\t\n\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := openReport(tc.path)
			assert.Nil(t, file)
			require.Error(t, err)
			assert.EqualError(t, err, "report file path cannot be empty")
		})
	}
}

func TestDecryptCommandTrimsWhitespaceAroundPath(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	masterKey := []byte("12345678901234567890123456789012")
	wrappedDEK, err := reportcrypto.WrapReportKey(reportcrypto.UnboundReportKey(dek), masterKey)
	require.NoError(t, err)

	report := map[string]any{
		"metadata": map[string]any{
			"encryptionMetadata": map[string]any{
				"encryptedDEK": wrappedDEK,
			},
		},
	}
	data, err := json.Marshal(report)
	require.NoError(t, err)

	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(reportPath, data, 0o600))

	t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))

	cmd := GetDecryptCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	err = cmd.RunE(cmd, []string{"  " + reportPath + "  "})
	require.NoError(t, err)
	assert.NotEmpty(t, out.String())
}

func encodeUTF16WithBOM(text []byte, order binary.ByteOrder) []byte {
	runes := bytes.Runes(text)
	units := append([]uint16{0xFEFF}, utf16.Encode(runes)...)
	out := make([]byte, len(units)*2)
	for i, u := range units {
		order.PutUint16(out[i*2:], u)
	}
	return out
}

func TestDecryptCommandSupportsBOMAndUTF16(t *testing.T) {
	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	masterKey := []byte("12345678901234567890123456789012")
	reportKey := reportcrypto.UnboundReportKey(dek)
	wrappedDEK, err := reportcrypto.WrapReportKey(reportKey, masterKey)
	require.NoError(t, err)
	encryptedEnv, err := reportKey.EncryptString("bom-secret-value")
	require.NoError(t, err)

	report := map[string]any{
		"resources": []map[string]any{
			{
				"resourceID": "res-1",
				"object": map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"spec": map[string]any{
						"containers": []any{
							map[string]any{
								"name": "app",
								"env": []any{
									map[string]any{
										"name":  "TOKEN",
										"value": encryptedEnv,
									},
								},
							},
						},
					},
				},
			},
		},
		"metadata": map[string]any{
			"encryptionMetadata": map[string]any{
				"encryptedDEK": wrappedDEK,
			},
		},
	}
	plainJSON, err := json.Marshal(report)
	require.NoError(t, err)

	cases := []struct {
		name string
		data []byte
	}{
		{
			name: "utf8 no bom",
			data: plainJSON,
		},
		{
			name: "utf8 bom",
			data: append([]byte{0xEF, 0xBB, 0xBF}, plainJSON...),
		},
		{
			name: "utf16le bom",
			data: encodeUTF16WithBOM(plainJSON, binary.LittleEndian),
		},
		{
			name: "utf16be bom",
			data: encodeUTF16WithBOM(plainJSON, binary.BigEndian),
		},
	}

	t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reportPath := filepath.Join(t.TempDir(), "encrypted.json")
			require.NoError(t, os.WriteFile(reportPath, tc.data, 0o600))

			cmd := GetDecryptCommand()
			var out bytes.Buffer
			cmd.SetOut(&out)

			require.NoError(t, cmd.RunE(cmd, []string{reportPath}))

			var decoded map[string]any
			require.NoError(t, json.Unmarshal(out.Bytes(), &decoded))

			resources := decoded["resources"].([]any)
			res := resources[0].(map[string]any)
			obj := res["object"].(map[string]any)
			spec := obj["spec"].(map[string]any)
			containers := spec["containers"].([]any)
			container := containers[0].(map[string]any)
			env := container["env"].([]any)
			entry := env[0].(map[string]any)
			assert.Equal(t, "bom-secret-value", entry["value"])
		})
	}
}

func TestDecryptCommandRejectsInvalidUTF16BOM(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "truncated-utf16.json")
	require.NoError(t, os.WriteFile(reportPath, []byte{0xFF, 0xFE, '{'}, 0o600))

	cmd := GetDecryptCommand()
	err := cmd.RunE(cmd, []string{reportPath})
	require.Error(t, err)
	assert.ErrorIs(t, err, textencoding.ErrInvalidUTF16)
}
func TestDecryptCommandSecureOutput(t *testing.T) {
    dek, err := reportcrypto.GenerateDEK()
    require.NoError(t, err)

    masterKey := []byte("12345678901234567890123456789012")

    wrappedDEK, err := reportcrypto.WrapReportKey(
        reportcrypto.UnboundReportKey(dek), masterKey,
    )
    require.NoError(t, err)

    report := map[string]any{
        "metadata": map[string]any{
            "encryptionMetadata": map[string]any{
                "encryptedDEK": wrappedDEK,
            },
        },
    }

    data, err := json.Marshal(report)
    require.NoError(t, err)

    t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))

    dir := t.TempDir()
    inputPath := filepath.Join(dir, "encrypted.json")
    require.NoError(t, os.WriteFile(inputPath, data, 0o600))

    expected, err := reportcrypto.DecryptReportFromEnv(data)
    require.NoError(t, err)

    for _, tc := range []struct {
        name     string
        flag     string
        existing bool
    }{
        {"new_file", "-o", false},
        {"existing_file", "--output", true},
    } {
        t.Run(tc.name, func(t *testing.T) {
            outputPath := filepath.Join(t.TempDir(), "decrypted.json")

            if tc.existing {
                require.NoError(t, os.WriteFile(
                    outputPath, []byte("old content"), 0o644,
                ))
                require.NoError(t, os.Chmod(outputPath, 0o644))
            }

            cmd := GetDecryptCommand()
            var out bytes.Buffer
            cmd.SetOut(&out)
            cmd.SetArgs([]string{inputPath, tc.flag, outputPath})

            require.NoError(t, cmd.Execute())

            result, err := os.ReadFile(outputPath)
            require.NoError(t, err)
            assert.JSONEq(t, string(expected), string(result))

            info, err := os.Stat(outputPath)
            require.NoError(t, err)
            assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

            assert.Empty(t, out.String())

            original, err := os.ReadFile(inputPath)
            require.NoError(t, err)
            assert.Equal(t, data, original)
        })
    }
}
func TestDecryptCommandRejectsInputOverwrite(t *testing.T) {
    dir := t.TempDir()
    inputPath := filepath.Join(dir, "report.json")
    original := []byte(`{"test":"original report"}`)

    require.NoError(t, os.WriteFile(inputPath, original, 0o600))

    symlinkPath := filepath.Join(dir, "symlink.json")
    require.NoError(t, os.Symlink(inputPath, symlinkPath))

    hardlinkPath := filepath.Join(dir, "hardlink.json")
    require.NoError(t, os.Link(inputPath, hardlinkPath))

    for _, outputPath := range []string{
        inputPath,
        symlinkPath,
        hardlinkPath,
    } {
        t.Run(filepath.Base(outputPath), func(t *testing.T) {
            cmd := GetDecryptCommand()
            cmd.SetArgs([]string{inputPath, "-o", outputPath})

            err := cmd.Execute()
            require.Error(t, err)
            assert.Contains(t, err.Error(),
                "output file must not overwrite the input report")

            content, err := os.ReadFile(inputPath)
            require.NoError(t, err)
            assert.Equal(t, original, content)
        })
    }
}
func makeEncryptedSecretReportJSON(t *testing.T, masterKey []byte, secretValue string) []byte {
	t.Helper()

	dek, err := reportcrypto.GenerateDEK()
	require.NoError(t, err)
	reportKey := reportcrypto.UnboundReportKey(dek)
	wrappedDEK, err := reportcrypto.WrapReportKey(reportKey, masterKey)
	require.NoError(t, err)
	encryptedEnv, err := reportKey.EncryptString(secretValue)
	require.NoError(t, err)

	report := map[string]any{
		"resources": []map[string]any{
			{
				"resourceID": "res-1",
				"object": map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"spec": map[string]any{
						"containers": []any{
							map[string]any{
								"name": "app",
								"env": []any{
									map[string]any{
										"name":  "TOKEN",
										"value": encryptedEnv,
									},
								},
							},
						},
					},
				},
			},
		},
		"metadata": map[string]any{
			"encryptionMetadata": map[string]any{
				"encryptedDEK": wrappedDEK,
			},
		},
	}

	data, err := json.Marshal(report)
	require.NoError(t, err)
	return data
}

func assertDecryptedTokenValue(t *testing.T, output []byte, expected string) {
	t.Helper()

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(output, &decoded))

	resources := decoded["resources"].([]any)
	res := resources[0].(map[string]any)
	obj := res["object"].(map[string]any)
	spec := obj["spec"].(map[string]any)
	containers := spec["containers"].([]any)
	container := containers[0].(map[string]any)
	env := container["env"].([]any)
	entry := env[0].(map[string]any)
	assert.Equal(t, expected, entry["value"])
}

func TestDecryptCommandPreservesSymlinkParentTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink traversal test")
	}

	masterKey := []byte("12345678901234567890123456789012")
	t.Setenv("KUBESCAPE_MASTER_KEY", string(masterKey))

	const expectedSecret = "expected-symlink-target-secret"
	const lexicalSiblingValue = "wrong-lexical-parent-secret"

	t.Run("relative path avoids decrypting wrong lexical sibling", func(t *testing.T) {
		root := t.TempDir()
		workDir := filepath.Join(root, "work")
		targetChild := filepath.Join(root, "target", "child")
		require.NoError(t, os.MkdirAll(workDir, 0o755))
		require.NoError(t, os.MkdirAll(targetChild, 0o755))

		expectedPath := filepath.Join(root, "target", "encrypted.json")
		decoyPath := filepath.Join(workDir, "encrypted.json")
		require.NoError(t, os.WriteFile(expectedPath, makeEncryptedSecretReportJSON(t, masterKey, expectedSecret), 0o600))
		require.NoError(t, os.WriteFile(decoyPath, makeEncryptedSecretReportJSON(t, masterKey, lexicalSiblingValue), 0o600))

		linkPath := filepath.Join(workDir, "link")
		require.NoError(t, os.Symlink(targetChild, linkPath))

		t.Chdir(workDir)
		// Construct with explicit separator instead of filepath.Join so "link/.." stays intact.
		reportArg := "link" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "encrypted.json"

		cmd := GetDecryptCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		require.NoError(t, cmd.RunE(cmd, []string{reportArg}))
		assertDecryptedTokenValue(t, out.Bytes(), expectedSecret)
	})

	t.Run("absolute path resolves through symlinked parent when lexical parent has no file", func(t *testing.T) {
		root := t.TempDir()
		subDir := filepath.Join(root, "sub")
		targetChild := filepath.Join(root, "real", "child")
		require.NoError(t, os.MkdirAll(subDir, 0o755))
		require.NoError(t, os.MkdirAll(targetChild, 0o755))

		expectedPath := filepath.Join(root, "real", "encrypted.json")
		require.NoError(t, os.WriteFile(expectedPath, makeEncryptedSecretReportJSON(t, masterKey, expectedSecret), 0o600))

		linkPath := filepath.Join(subDir, "link")
		require.NoError(t, os.Symlink(targetChild, linkPath))

		reportArg := linkPath + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "encrypted.json"

		cmd := GetDecryptCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		require.NoError(t, cmd.RunE(cmd, []string{reportArg}))
		assertDecryptedTokenValue(t, out.Bytes(), expectedSecret)
	})
}
