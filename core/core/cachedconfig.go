package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/core/cautils"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
)

var ErrInvalidCachedConfig = errors.New("cached configuration is invalid")

func (ks *Kubescape) SetCachedConfig(setConfig *metav1.SetConfig) error {
	if setConfig == nil {
		return errors.New("uninitialized set parameters")
	}
	tenant := cautils.NewLocalConfigFromCache()
	if err := tenant.LoadError(); err != nil {
		return err
	}

	if setConfig.Account != "" {
		configObj := tenant.GetConfigObj()
		if configObj.AccountID != "" && configObj.AccountID != setConfig.Account &&
			configObj.AccessKey != "" && setConfig.AccessKey == "" {
			// The cached access key is bound to the previous account; keeping it
			// would pair the new account ID with a credential that does not belong to it.
			configObj.AccessKey = ""
			logger.L().Warning(fmt.Sprintf("the cached access key belonged to the previous account %q and was removed; set the access key for account %q with 'kubescape config set accessKey <key>'", configObj.AccountID, setConfig.Account))
		}
		configObj.AccountID = setConfig.Account
	}
	if setConfig.AccessKey != "" {
		tenant.GetConfigObj().AccessKey = setConfig.AccessKey
	}

	if setConfig.CloudAPIURL != "" {
		tenant.GetConfigObj().CloudAPIURL = setConfig.CloudAPIURL
	}
	if setConfig.CloudReportURL != "" {
		tenant.GetConfigObj().CloudReportURL = setConfig.CloudReportURL
	}
	if setConfig.ClusterName != "" {
		tenant.GetConfigObj().ClusterName = setConfig.ClusterName
		tenant.GetConfigObj().ExplicitClusterName = true
	}

	return tenant.UpdateCachedConfig()
}

func getNormalizedKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.ReplaceAll(key, "-", "")
	key = strings.ReplaceAll(key, "_", "")
	if key == "account" {
		return "accountid"
	}
	return key
}

// View cached configurations
func (ks *Kubescape) ViewCachedConfig(viewConfig *metav1.ViewConfig) error {
	if viewConfig == nil {
		viewConfig = &metav1.ViewConfig{}
	}
	tenant := cautils.GetTenantConfig(ks.Context(), "", "", "", "", kubernetesAPIFunc()) // change k8sinterface
	configObj := tenant.GetConfigObj()

	if viewConfig.Key != "" {
		normalizedKey := getNormalizedKey(viewConfig.Key)
		var foundField *cautils.ConfigOutputField

		for _, field := range cautils.ConfigOutputFields(configObj) {
			if strings.ToLower(field.Name) == normalizedKey {
				// Make a copy so we can take its address safely if needed, or just assign it
				f := field
				foundField = &f
				break
			}
		}

		if foundField == nil {
			return fmt.Errorf("key %q is not supported", viewConfig.Key)
		}
		if foundField.Value == "" && !viewConfig.IncludeEmpty {
			return fmt.Errorf("key %q is not set", viewConfig.Key)
		}

		if viewConfig.Writer != nil {
			formatted, err := cautils.FormatConfigFieldOutput(*foundField, viewConfig.OutputFormat)
			if err != nil {
				return err
			}
			_, err = viewConfig.Writer.Write(formatted)
			return err
		}
		return nil
	}

	outputFormat := strings.ToLower(strings.TrimSpace(viewConfig.OutputFormat))
	if outputFormat == "" {
		outputFormat = "text"
	}

	formatted, err := cautils.FormatConfigOutput(configObj, outputFormat, viewConfig.IncludeEmpty)
	if err != nil {
		return err
	}

	if viewConfig.Writer != nil {
		// Text output with nothing set is empty, which looks like the command
		// failed silently. JSON and YAML keep printing an empty object.
		if outputFormat == "text" && len(strings.TrimSpace(string(formatted))) == 0 {
			_, err = fmt.Fprintln(viewConfig.Writer, emptyCachedConfigMessage)
			return err
		}
		_, err = fmt.Fprint(viewConfig.Writer, string(formatted))
		return err
	}

	return nil
}

const emptyCachedConfigMessage = "No configuration values are set. Set one with 'kubescape config set', or pass --include-empty to list every key."

func (ks *Kubescape) ValidateCachedConfig(validateConfig *metav1.ValidateConfig) error {
	if validateConfig == nil {
		validateConfig = &metav1.ValidateConfig{}
	}
	if err := cautils.NewLocalConfigFromCache().LoadError(); err != nil {
		return err
	}
	tenant := cautils.GetTenantConfig(ks.Context(), "", "", "", "", getKubernetesApi()) // change k8sinterface
	if err := cautils.ValidateConfigProfile(cautils.ConfigValidationProfile(validateConfig.Profile)); err != nil {
		return err
	}
	result := cautils.ValidateConfig(tenant.GetConfigObj(), cautils.ConfigValidationProfile(validateConfig.Profile))
	outputFormat := validateConfig.Format
	if outputFormat == "" {
		outputFormat = "text"
	}

	formatted, err := cautils.FormatConfigValidationResult(result, outputFormat, validateConfig.IncludeOK)
	if err != nil {
		return err
	}

	if validateConfig.Writer != nil {
		if _, err := fmt.Fprint(validateConfig.Writer, string(formatted)); err != nil {
			return err
		}
	}

	if !result.Valid {
		return ErrInvalidCachedConfig
	}
	return nil
}

func (ks *Kubescape) DeleteCachedConfig(deleteConfig *metav1.DeleteConfig) error {
	if deleteConfig == nil || len(deleteConfig.Keys) == 0 {
		tenant := cautils.GetTenantConfig(ks.Context(), "", "", "", "", nil)
		return tenant.DeleteCachedConfig(ks.Context())
	}

	tenant := cautils.NewLocalConfigFromCache()
	if err := tenant.LoadError(); err != nil {
		return err
	}
	return deleteCachedConfigKeys(tenant.GetConfigObj(), deleteConfig.Keys, tenant.UpdateCachedConfig)
}

func deleteCachedConfigKeys(configObj *cautils.ConfigObj, keys []string, persist func() error) error {
	normalizedKeys := make([]string, len(keys))
	for i, key := range keys {
		normalizedKey := getNormalizedKey(key)
		switch normalizedKey {
		case "accountid", "clustername", "cloudreporturl", "cloudapiurl", "accesskey":
			normalizedKeys[i] = normalizedKey
		default:
			return fmt.Errorf("unknown key: %s", key)
		}
	}

	var removedAccessKey bool
	var removedAccountID string
	for _, normalizedKey := range normalizedKeys {
		switch normalizedKey {
		case "accountid":
			if configObj.AccessKey != "" {
				// The cached access key is bound to the deleted account; keeping it
				// would pair it with the next account ID that gets configured.
				removedAccessKey = true
				removedAccountID = configObj.AccountID
				configObj.AccessKey = ""
			}
			configObj.AccountID = ""
		case "clustername":
			configObj.ClusterName = ""
			configObj.ExplicitClusterName = false
		case "cloudreporturl":
			configObj.CloudReportURL = ""
		case "cloudapiurl":
			configObj.CloudAPIURL = ""
		case "accesskey":
			configObj.AccessKey = ""
		}
	}

	if err := persist(); err != nil {
		return err
	}
	if removedAccessKey {
		logger.L().Warning(fmt.Sprintf("the cached access key belonged to the deleted account %q and was removed", removedAccountID))
	}
	return nil
}
