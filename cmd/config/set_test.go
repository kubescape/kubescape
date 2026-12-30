package config

import (
	"fmt"
	"testing"

	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/mocks"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
)

// setCachedConfigErr implements SetCachedConfig failure for RunE error propagation tests.
type setCachedConfigErr struct {
	mocks.MockIKubescape
}

func (setCachedConfigErr) SetCachedConfig(*metav1.SetConfig) error {
	return fmt.Errorf("persist failed")
}

func TestGetSetCmd(t *testing.T) {
	// Create a mock Kubescape interface
	mockKubescape := &mocks.MockIKubescape{}

	// Call the GetConfigCmd function
	configSetCmd := getSetCmd(mockKubescape)

	assert.Equal(t, "set", configSetCmd.Use)
	assert.Equal(t, stringKeysToSlice(supportConfigSet), configSetCmd.ValidArgs)

	err := configSetCmd.RunE(&cobra.Command{}, []string{"accountID=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"})
	assert.Nil(t, err)

	err = configSetCmd.RunE(&cobra.Command{}, []string{})
	assert.ErrorContains(t, err, "missing arguments")
	assert.ErrorContains(t, err, "supported keys:")
}

func TestGetSetCmd_SetCachedConfigReturnsError(t *testing.T) {
	cmd := getSetCmd(&setCachedConfigErr{})
	err := cmd.RunE(&cobra.Command{}, []string{"accountID=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"})
	assert.EqualError(t, err, "persist failed")
}

// Should return a slice of keys when given a non-empty map
func TestStringKeysToSlice(t *testing.T) {
	m := map[string]func(*metav1.SetConfig, string) error{
		"key1": nil,
		"key2": nil,
		"key3": nil,
	}
	result := stringKeysToSlice(m)
	expected := []string{"key1", "key2", "key3"}
	assert.ElementsMatch(t, expected, result)
}

func TestParseSetArgs_InvalidFormat(t *testing.T) {
	args := []string{"key"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid argument")
	assert.ErrorContains(t, err, "key")
	assert.ErrorContains(t, err, "supported keys:")
}

func TestParseSetArgs_AccessKey(t *testing.T) {
	args := []string{"accessKey", "value1"}
	setConfig, _ := parseSetArgs(args)
	assert.Equal(t, "", setConfig.Account)
	assert.Equal(t, "value1", setConfig.AccessKey)
	assert.Equal(t, "", setConfig.CloudReportURL)
	assert.Equal(t, "", setConfig.CloudAPIURL)
}

func TestParseSetArgs_Single(t *testing.T) {
	args := []string{"accountID=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}
	setConfig, _ := parseSetArgs(args)
	assert.Equal(t, "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80", setConfig.Account)
	assert.Equal(t, "", setConfig.AccessKey)
	assert.Equal(t, "", setConfig.CloudReportURL)
	assert.Equal(t, "", setConfig.CloudAPIURL)
}

func TestParseSetArgs_InvalidKey(t *testing.T) {
	args := []string{"invalidKey=value1"}
	_, err := parseSetArgs(args)
	assert.EqualError(t, err, `key "invalidKey" unknown; supported: accessKey/accountID/cloudAPIURL/cloudReportURL/clusterName`)
}

func TestParseSetArgs_CaseInsensitiveAndKebabCase(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantField string
		wantVal   string
	}{
		{name: "accountId camelCase", args: []string{"accountId=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}, wantField: "account", wantVal: "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		{name: "accountid lowercase", args: []string{"accountid=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}, wantField: "account", wantVal: "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		{name: "account-id kebab-case", args: []string{"account-id=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}, wantField: "account", wantVal: "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		{name: "account_id snake-case", args: []string{"account_id", "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}, wantField: "account", wantVal: "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		{name: "account alias", args: []string{"account=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}, wantField: "account", wantVal: "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		{name: "ACCOUNT_ID uppercase", args: []string{"ACCOUNT_ID=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"}, wantField: "account", wantVal: "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},

		{name: "accesskey lowercase", args: []string{"accesskey=val-key"}, wantField: "accessKey", wantVal: "val-key"},
		{name: "access-key kebab-case", args: []string{"access-key=val-key"}, wantField: "accessKey", wantVal: "val-key"},
		{name: "access_key snake-case", args: []string{"access_key", "val-key"}, wantField: "accessKey", wantVal: "val-key"},
		{name: "ACCESS_KEY uppercase", args: []string{"ACCESS_KEY=val-key"}, wantField: "accessKey", wantVal: "val-key"},

		{name: "cloudApiUrl mixedCase", args: []string{"cloudApiUrl=https://api.example.com"}, wantField: "cloudAPIURL", wantVal: "https://api.example.com"},
		{name: "cloud-api-url kebab-case", args: []string{"cloud-api-url=https://api.example.com"}, wantField: "cloudAPIURL", wantVal: "https://api.example.com"},
		{name: "cloud_api_url snake-case", args: []string{"cloud_api_url", "https://api.example.com"}, wantField: "cloudAPIURL", wantVal: "https://api.example.com"},

		{name: "cloudReportUrl mixedCase", args: []string{"cloudReportUrl=https://report.example.com"}, wantField: "cloudReportURL", wantVal: "https://report.example.com"},
		{name: "cloud-report-url kebab-case", args: []string{"cloud-report-url=https://report.example.com"}, wantField: "cloudReportURL", wantVal: "https://report.example.com"},
		{name: "cloud_report_url snake-case", args: []string{"cloud_report_url", "https://report.example.com"}, wantField: "cloudReportURL", wantVal: "https://report.example.com"},

		{name: "clusterName camelCase", args: []string{"clusterName=my-cluster"}, wantField: "clusterName", wantVal: "my-cluster"},
		{name: "clustername lowercase", args: []string{"clustername=my-cluster"}, wantField: "clusterName", wantVal: "my-cluster"},
		{name: "cluster-name kebab-case", args: []string{"cluster-name=my-cluster"}, wantField: "clusterName", wantVal: "my-cluster"},
		{name: "cluster_name snake-case", args: []string{"cluster_name", "my-cluster"}, wantField: "clusterName", wantVal: "my-cluster"},
		{name: "CLUSTER_NAME uppercase", args: []string{"CLUSTER_NAME=my-cluster"}, wantField: "clusterName", wantVal: "my-cluster"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setConfig, err := parseSetArgs(tt.args)
			assert.NoError(t, err)
			assert.NotNil(t, setConfig)

			switch tt.wantField {
			case "account":
				assert.Equal(t, tt.wantVal, setConfig.Account)
			case "accessKey":
				assert.Equal(t, tt.wantVal, setConfig.AccessKey)
			case "cloudAPIURL":
				assert.Equal(t, tt.wantVal, setConfig.CloudAPIURL)
			case "cloudReportURL":
				assert.Equal(t, tt.wantVal, setConfig.CloudReportURL)
			case "clusterName":
				assert.Equal(t, tt.wantVal, setConfig.ClusterName)
			}
		})
	}
}

func TestParseSetArgs_TooManyArgs(t *testing.T) {
	_, err := parseSetArgs([]string{"accountID", "v", "extra"})
	assert.ErrorContains(t, err, "too many arguments")
	assert.ErrorContains(t, err, "supported keys:")
}

func TestParseSetArgs_AccountID_Invalid(t *testing.T) {
	args := []string{"accountID=not-a-uuid"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid accountID")
}

func TestParseSetArgs_CloudAPIURL_Invalid(t *testing.T) {
	args := []string{"cloudAPIURL=hello-world"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid cloudAPIURL")
	assert.ErrorContains(t, err, "invalid URI for request")
}

func TestParseSetArgs_CloudAPIURL_InvalidScheme(t *testing.T) {
	args := []string{"cloudAPIURL=ftp://example.com"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid cloudAPIURL")
	assert.ErrorContains(t, err, "URL scheme must be http or https")
}

func TestParseSetArgs_CloudReportURL_Invalid(t *testing.T) {
	args := []string{"cloudReportURL=hello-world"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid cloudReportURL")
	assert.ErrorContains(t, err, "invalid URI for request")
}

func TestParseSetArgs_CloudReportURL_InvalidScheme(t *testing.T) {
	args := []string{"cloudReportURL=ftp://example.com"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid cloudReportURL")
	assert.ErrorContains(t, err, "URL scheme must be http or https")
}

func TestParseSetArgs_CloudAPIURL_EmptyHost(t *testing.T) {
	args := []string{"cloudAPIURL=http://"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid cloudAPIURL")
	assert.ErrorContains(t, err, "URL host must not be empty")
}

func TestParseSetArgs_CloudReportURL_EmptyHost(t *testing.T) {
	args := []string{"cloudReportURL=https://"}
	setConfig, err := parseSetArgs(args)
	assert.Nil(t, setConfig)
	assert.ErrorContains(t, err, "invalid cloudReportURL")
	assert.ErrorContains(t, err, "URL host must not be empty")
}

func TestParseSetArgs_CloudURLsRejectPortWithoutHost(t *testing.T) {
	for _, key := range []string{"cloudAPIURL", "cloudReportURL"} {
		t.Run(key, func(t *testing.T) {
			setConfig, err := parseSetArgs([]string{key + "=https://:8443"})
			assert.Nil(t, setConfig)
			assert.ErrorContains(t, err, "URL host must not be empty")
		})
	}
}

func TestParseSetArgs_EmptyValue(t *testing.T) {
	tests := []struct {
		name string
		args []string
		key  string
	}{
		{"empty after equals", []string{"accountID="}, "accountID"},
		{"empty second argument", []string{"accessKey", ""}, "accessKey"},
		{"whitespace only", []string{"accessKey", "   "}, "accessKey"},
		{"whitespace url", []string{"cloud-api-url=  "}, "cloud-api-url"},
		{"whitespace cluster-name", []string{"cluster-name=  "}, "cluster-name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setConfig, err := parseSetArgs(tt.args)
			assert.Nil(t, setConfig)
			assert.ErrorContains(t, err, fmt.Sprintf("value for key %q cannot be empty", tt.key))
			assert.ErrorContains(t, err, "config delete "+tt.key)
		})
	}
}

func TestParseSetArgs_TrimsValue(t *testing.T) {
	setConfig, err := parseSetArgs([]string{"accessKey", " value1\n"})
	assert.NoError(t, err)
	assert.Equal(t, "value1", setConfig.AccessKey)

	setConfig, err = parseSetArgs([]string{"clusterName", " test-cluster \n"})
	assert.NoError(t, err)
	assert.Equal(t, "test-cluster", setConfig.ClusterName)
}

func TestGetSetCmd_ArgsValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "no arguments is rejected",
			args:    []string{},
			wantErr: "accepts between 1 and 2 arg(s), received 0",
		},
		{
			name:    "too many arguments is rejected",
			args:    []string{"accountID", "foo", "bar"},
			wantErr: "accepts between 1 and 2 arg(s), received 3",
		},
		{
			name: "single argument accepted",
			args: []string{"accountID=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		},
		{
			name: "two arguments accepted",
			args: []string{"accountID", "6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mocks.MockIKubescape{}
			cmd := getSetCmd(mock)
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs(tt.args)

			err := cmd.Execute()
			if tt.wantErr != "" {
				assert.EqualError(t, err, tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGetSetCmd_NilKubescape(t *testing.T) {
	cmd := getSetCmd(nil)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"accountID=6f2c3e1a-9b4d-4c8e-a1f2-3b4c5d6e7f80"})

	err := cmd.Execute()
	assert.EqualError(t, err, "uninitialized kubescape interface")
}
