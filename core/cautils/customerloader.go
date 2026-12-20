package cautils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/google/uuid"
	v1 "github.com/kubescape/backend/pkg/client/v1"
	"github.com/kubescape/backend/pkg/servicediscovery"
	servicediscoveryv1 "github.com/kubescape/backend/pkg/servicediscovery/v1"
	servicediscoveryv2 "github.com/kubescape/backend/pkg/servicediscovery/v2"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// cloudConfigMapLabelSelector is the label selector used to locate the Kubescape
// config ConfigMap in the cluster. It is a kubernetes label selector, not a
// credential; gosec's G101 rule over-matches the key=value form and is suppressed
// via the G101 entry in .gosec.json.
const cloudConfigMapLabelSelector = "kubescape.io/infra=config" // #nosec G101 -- kubernetes label selector, not a credential

const (
	configFileName     string = "config"
	kubescapeNamespace string = "kubescape"

	kubescapeConfigMapName string = "kubescape-config" // deprecated - for backward compatibility

	credsLabelSelectors string = "kubescape.io/infra=credentials" //nolint:gosec

	// env vars
	DefaultConfigMapNamespaceEnvVar string = "KS_DEFAULT_CONFIGMAP_NAMESPACE"
	AccountIdEnvVar                 string = "KS_ACCOUNT_ID"
	AccessKeyEnvVar                 string = "KS_ACCESS_KEY"
	CloudApiUrlEnvVar               string = "KS_CLOUD_API_URL"
	CloudReportUrlEnvVar            string = "KS_CLOUD_REPORT_URL"

	defaultConfigMapNamespaceEnvVar string = DefaultConfigMapNamespaceEnvVar
	accountIdEnvVar                 string = AccountIdEnvVar
	accessKeyEnvVar                 string = AccessKeyEnvVar
	cloudApiUrlEnvVar               string = CloudApiUrlEnvVar
	cloudReportUrlEnvVar            string = CloudReportUrlEnvVar
)

var (
	// ErrConfigFileNotRegular is returned when a configuration file is not a regular file.
	ErrConfigFileNotRegular = errors.New("configuration file is not a regular file")
	// ErrConfigFileTooLarge is returned when a configuration file exceeds the maximum allowed size.
	ErrConfigFileTooLarge = errors.New("configuration file exceeds maximum size limit")
)

func ConfigFileFullPath() string { return getter.GetDefaultPath(configFileName + ".json") }

// ======================================================================================
// =============================== Config structure =====================================
// ======================================================================================

type ConfigObj struct {
	AccountID           string `json:"accountID,omitempty"`
	ClusterName         string `json:"clusterName,omitempty"`
	CloudReportURL      string `json:"cloudReportURL,omitempty"`
	CloudAPIURL         string `json:"cloudAPIURL,omitempty"`
	AccessKey           string `json:"accessKey,omitempty"`
	ExplicitClusterName bool   `json:"-"`

	// savedClusterName is the explicitly configured name that overrideClusterName
	// replaced for the current run. It is what gets written back to the file.
	savedClusterName string
}

// overrideClusterName sets the cluster name for the current run only. A name
// loaded from the configuration file is kept aside, so that saving the
// configuration later does not replace it with the name of this run.
func (co *ConfigObj) overrideClusterName(name string) {
	if co.ExplicitClusterName {
		co.savedClusterName = co.ClusterName
		co.ExplicitClusterName = false
	}
	co.ClusterName = name
}

// Config - convert ConfigObj to config file
func (co *ConfigObj) Config() []byte {
	b, err := marshalConfigObj(co)
	if err == nil {
		return b
	}

	return []byte{}
}

func (co *ConfigObj) updateEmptyFields(inCO *ConfigObj) error {
	if inCO == nil {
		return nil
	}

	// Cluster data is a fallback source. Values already loaded from the local
	// cache or the in-cluster service discovery file have higher precedence and
	// must not be replaced merely because the ConfigMap also contains them.
	if co.AccountID == "" && inCO.AccountID != "" {
		co.AccountID = inCO.AccountID
	}
	if co.CloudAPIURL == "" && inCO.CloudAPIURL != "" {
		co.CloudAPIURL = inCO.CloudAPIURL
	}
	if co.CloudReportURL == "" && inCO.CloudReportURL != "" {
		co.CloudReportURL = inCO.CloudReportURL
	}
	if co.ClusterName == "" && inCO.ClusterName != "" {
		co.ClusterName = inCO.ClusterName
		co.ExplicitClusterName = inCO.ExplicitClusterName
	}

	return nil
}

// ======================================================================================
// =============================== interface ============================================
// ======================================================================================
type ITenantConfig interface {
	UpdateCachedConfig() error
	DeleteCachedConfig(ctx context.Context) error
	GenerateAccountID() (string, error)
	DeleteCredentials() error

	// getters
	GetContextName() string
	GetAccountID() string
	GetAccessKey() string
	GetConfigObj() *ConfigObj
	GetCloudReportURL() string
	GetCloudAPIURL() string
}

// ======================================================================================
// ============================ Local Config ============================================
// ======================================================================================
// Config when scanning YAML files or URL but not a Kubernetes cluster

var _ ITenantConfig = &LocalConfig{}

type LocalConfig struct {
	configObj *ConfigObj
	// loadErr is why the saved config file could not be read, if it exists but was not loaded.
	loadErr error
}

// ErrCachedConfigUnreadable is returned when the saved config file exists but cannot be read or parsed.
var ErrCachedConfigUnreadable = errors.New("saved configuration file cannot be read")

// LoadError reports why the saved config file was not loaded. It is nil when the file loaded or does not exist.
// Writing the config back after such a failure would replace the file's unread contents, such as the account ID
// and access key, so callers that persist changes should check it first.
func (lc *LocalConfig) LoadError() error {
	if lc == nil || lc.loadErr == nil {
		return nil
	}
	return unreadableConfigError(lc.loadErr)
}

func unreadableConfigError(loadErr error) error {
	return fmt.Errorf("%w: %s: %w; fix or remove the file (kubescape config delete removes it) and try again", ErrCachedConfigUnreadable, ConfigFileFullPath(), loadErr)
}

// NewLocalConfigFromCache loads only the saved local configuration.
func NewLocalConfigFromCache() *LocalConfig {
	lc := &LocalConfig{
		configObj: &ConfigObj{},
	}
	if err := loadCachedConfigFile(lc.configObj); err != nil {
		lc.loadErr = err
		logger.L().Warning("failed to load cached config file, its saved settings are ignored", helpers.String("path", ConfigFileFullPath()), helpers.Error(err))
	}
	return lc
}

// loadCachedConfigFile loads the saved config file into configObj. A missing
// file, or a path that is not a regular file, is not an error. Any other
// failure is returned, including a failure to even look the file up (for
// example a cache directory the user cannot search): treating that as "no file"
// would let a later write replace a config that is really there.
func loadCachedConfigFile(configObj *ConfigObj) error {
	info, err := os.Stat(ConfigFileFullPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil
	}
	return loadConfigFromFile(configObj)
}

func NewLocalConfig(accountID, accessKey, clusterName, customClusterName string) *LocalConfig {
	lc := NewLocalConfigFromCache()

	if err := loadUrlsFromFile(lc.configObj); err != nil {
		logger.L().Debug("failed to load urls from config file", helpers.Error(err))
	}
	applyDiscoveredCloudURLs(lc.configObj)

	updateCredentials(lc.configObj, accountID, accessKey)
	updateCloudURLs(lc.configObj)

	// If a custom cluster name is provided then set that name, else use the cluster's original name
	if customClusterName != "" {
		lc.configObj.overrideClusterName(AdoptClusterName(customClusterName))
	} else if clusterName != "" {
		lc.configObj.overrideClusterName(AdoptClusterName(clusterName)) // override config clusterName
	}

	return lc
}

func (lc *LocalConfig) GetConfigObj() *ConfigObj {
	if lc == nil {
		return nil
	}
	return lc.configObj
}
func (lc *LocalConfig) GetAccountID() string {
	if lc == nil || lc.configObj == nil {
		return ""
	}
	return lc.configObj.AccountID
}
func (lc *LocalConfig) GetContextName() string {
	if lc == nil || lc.configObj == nil {
		return ""
	}
	return lc.configObj.ClusterName
}
func (lc *LocalConfig) GetCloudReportURL() string {
	if lc == nil || lc.configObj == nil {
		return ""
	}
	return lc.configObj.CloudReportURL
}
func (lc *LocalConfig) GetCloudAPIURL() string {
	if lc == nil || lc.configObj == nil {
		return ""
	}
	return lc.configObj.CloudAPIURL
}
func (lc *LocalConfig) GetAccessKey() string {
	if lc == nil || lc.configObj == nil {
		return ""
	}
	return lc.configObj.AccessKey
}

func (lc *LocalConfig) GenerateAccountID() (string, error) {
	previousID := lc.configObj.AccountID
	lc.configObj.AccountID = uuid.NewString()
	if err := lc.UpdateCachedConfig(); err != nil {
		lc.configObj.AccountID = previousID
		return "", err
	}
	return lc.configObj.AccountID, nil
}

func (lc *LocalConfig) DeleteCredentials() error {
	lc.configObj.AccessKey = ""
	lc.configObj.AccountID = ""
	return lc.UpdateCachedConfig()
}

func (lc *LocalConfig) UpdateCachedConfig() error {
	if lc == nil || lc.configObj == nil {
		return errors.New("uninitialized local config")
	}
	if err := lc.LoadError(); err != nil {
		return err
	}
	logger.L().Debug("updating cached config", helpers.Interface("configObj", lc.configObj))
	return updateConfigFile(lc.configObj)
}

func (lc *LocalConfig) DeleteCachedConfig(_ context.Context) error {
	return deleteCachedConfigFile()
}

// ======================================================================================
// ========================== Cluster Config ============================================
// ======================================================================================

// ClusterConfig configuration of specific cluster
/*

Supported environments variables:
KS_DEFAULT_CONFIGMAP_NAME  // name of configmap, if not set default is 'kubescape'
KS_DEFAULT_CONFIGMAP_NAMESPACE   // configmap namespace, if not set default is 'default'

KS_ACCOUNT_ID

The cache directory (where this config file is stored, see ConfigFileFullPath) is
configurable via the --cache-dir flag or the KS_CACHE_DIR environment variable; see
initCacheDir in cmd/rootutils.go. It defaults to getter.DefaultLocalStore ($HOME/.kubescape).
*/
var _ ITenantConfig = &ClusterConfig{}

type ClusterConfig struct {
	k8s                *k8sinterface.KubernetesApi
	configObj          *ConfigObj
	configMapNamespace string
	// loadErr is why the saved config file could not be read, if it exists but was not loaded.
	loadErr error
}

func NewClusterConfig(ctx context.Context, k8s *k8sinterface.KubernetesApi, accountID, accessKey, clusterName, customClusterName string) *ClusterConfig {
	c := &ClusterConfig{
		k8s:                k8s,
		configObj:          &ConfigObj{},
		configMapNamespace: GetConfigMapNamespace(),
	}

	// first, load from file
	if err := loadCachedConfigFile(c.configObj); err != nil {
		c.loadErr = err
		logger.L().Warning("failed to load cached config file, its saved settings are ignored", helpers.String("path", ConfigFileFullPath()), helpers.Error(err))
	}

	if err := loadUrlsFromFile(c.configObj); err != nil {
		logger.L().Debug("failed to load urls from config file", helpers.Error(err))
	}
	applyDiscoveredCloudURLs(c.configObj)

	// second, load urls from config map
	if err := c.updateConfigEmptyFieldsFromKubescapeConfigMap(ctx); err != nil {
		logger.L().Debug("failed to load config from Kubescape ConfigMap in cluster",
			helpers.String("namespace", c.configMapNamespace), helpers.Error(err))
	}

	// third, credentials from secret
	if err := c.updateConfigEmptyFieldsFromCredentialsSecret(ctx); err != nil {
		logger.L().Debug("failed to load credentials from Kubescape Secret in cluster",
			helpers.String("namespace", c.configMapNamespace), helpers.Error(err))
	}

	updateCredentials(c.configObj, accountID, accessKey)
	updateCloudURLs(c.configObj)

	// If a custom cluster name is provided then set that name, else use the cluster's original name
	if customClusterName != "" {
		c.configObj.overrideClusterName(AdoptClusterName(customClusterName))
	} else if clusterName != "" {
		c.configObj.overrideClusterName(AdoptClusterName(clusterName)) // override config clusterName
	}

	if c.configObj.ClusterName == "" {
		c.configObj.ClusterName = AdoptClusterName(k8sinterface.GetContextName())
	} else { // override the cluster name if it has unwanted characters
		c.configObj.overrideClusterName(AdoptClusterName(c.configObj.ClusterName))
	}
	initializeCloudAPI(c)
	return c
}

func (c *ClusterConfig) GetConfigObj() *ConfigObj {
	if c == nil {
		return nil
	}
	return c.configObj
}
func (c *ClusterConfig) GetDefaultNS() string {
	if c == nil {
		return ""
	}
	return c.configMapNamespace
}
func (c *ClusterConfig) GetAccountID() string {
	if c == nil || c.configObj == nil {
		return ""
	}
	return c.configObj.AccountID
}
func (c *ClusterConfig) GetCloudReportURL() string {
	if c == nil || c.configObj == nil {
		return ""
	}
	return c.configObj.CloudReportURL
}
func (c *ClusterConfig) GetCloudAPIURL() string {
	if c == nil || c.configObj == nil {
		return ""
	}
	return c.configObj.CloudAPIURL
}
func (c *ClusterConfig) GetAccessKey() string {
	if c == nil || c.configObj == nil {
		return ""
	}
	return c.configObj.AccessKey
}

func (c *ClusterConfig) UpdateCachedConfig() error {
	if c == nil || c.configObj == nil {
		return errors.New("uninitialized cluster config")
	}
	if c.loadErr != nil {
		return unreadableConfigError(c.loadErr)
	}
	logger.L().Debug("updating cached config", helpers.Interface("configObj", c.configObj))
	return updateConfigFile(c.configObj)
}

func (c *ClusterConfig) DeleteCachedConfig(_ context.Context) error {
	return deleteCachedConfigFile()
}
func (c *ClusterConfig) GetContextName() string {
	if c == nil || c.configObj == nil {
		return ""
	}
	return c.configObj.ClusterName
}

func (c *ClusterConfig) ToMapString() map[string]any {
	m := map[string]any{}
	if bc, err := json.Marshal(c.configObj); err == nil { // #nosec G117 -- config persists the cloud access key by design; secret handled as a credential
		if err := json.Unmarshal(bc, &m); err != nil {
			logger.L().Error("failed to unmarshal config", helpers.Error(err))
		}
	}
	return m
}

func (c *ClusterConfig) updateConfigEmptyFieldsFromKubescapeConfigMap(ctx context.Context) error {
	configMaps, err := c.k8s.KubernetesClient.CoreV1().ConfigMaps(c.configMapNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: cloudConfigMapLabelSelector,
	})
	if err != nil {
		return err
	}
	var ksConfigMap *corev1.ConfigMap
	if len(configMaps.Items) == 0 {
		// try to find configmaps by name (for backward compatibility)
		var getErr error
		ksConfigMap, getErr = c.k8s.KubernetesClient.CoreV1().ConfigMaps(c.configMapNamespace).Get(ctx, kubescapeConfigMapName, metav1.GetOptions{})
		if getErr != nil && !apierrors.IsNotFound(getErr) {
			return getErr
		}
	} else {
		// use the first configmap with the label
		ksConfigMap = &configMaps.Items[0]
	}

	if ksConfigMap != nil {
		if jsonConf, ok := ksConfigMap.Data["clusterData"]; ok {
			tempCO := ConfigObj{}
			if err = json.Unmarshal([]byte(jsonConf), &tempCO); err != nil {
				return err
			}
			if err := c.configObj.updateEmptyFields(&tempCO); err != nil {
				return err
			}
		}
	}

	return err
}

func (c *ClusterConfig) updateConfigEmptyFieldsFromCredentialsSecret(ctx context.Context) error {
	secrets, err := c.k8s.KubernetesClient.CoreV1().Secrets(c.configMapNamespace).List(ctx,
		metav1.ListOptions{LabelSelector: credsLabelSelectors})
	if err != nil {
		return err
	}

	if len(secrets.Items) == 0 {
		return nil
	}

	if jsonConf, ok := secrets.Items[0].Data["account"]; ok {
		if account := string(jsonConf); account != "" {
			c.configObj.AccountID = account
		}
	}

	if jsonConf, ok := secrets.Items[0].Data["accessKey"]; ok {
		if accessKey := string(jsonConf); accessKey != "" {
			c.configObj.AccessKey = accessKey
		}
	}

	return nil
}

func existsConfigFile() bool {
	info, err := os.Stat(ConfigFileFullPath())
	return err == nil && !info.IsDir() && info.Mode().IsRegular()
}

// chmod is a package-level indirection so tests can simulate a chmod failure
// (e.g. EPERM on a restrictive mount) without needing real filesystem
// permission tricks, which don't reliably fail for the owning user.
var chmod = os.Chmod

// configMarshal is a package-level indirection so tests can simulate a
// marshal failure without needing a struct whose MarshalJSON returns an error.
// It mirrors the chmod seam used for directory-permission testing.
var configMarshal = func(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ") //nolint:gosec,nolintlint // G117: AccessKey is intentionally persisted to the local config file
}

// marshalConfigObj serializes co for persistence. Unless ClusterName was
// explicitly configured, the snapshot gets the name that was saved before this
// run overrode it, or none, because auto-derived runtime cluster contexts must
// not be saved to the configuration file. Serializing the
// snapshot keeps the shared runtime config unchanged for concurrent readers.
func marshalConfigObj(co *ConfigObj) ([]byte, error) {
	snapshot := *co
	if !snapshot.ExplicitClusterName {
		snapshot.ClusterName = snapshot.savedClusterName
	}
	return configMarshal(&snapshot)
}

func updateConfigFile(configObj *ConfigObj) error {
	fullPath := ConfigFileFullPath()
	dir := filepath.Dir(fullPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Tighten permissions on a pre-existing directory in case it was
	// created with broader permissions by an older version. This is a
	// best-effort hardening step: MkdirAll above already applies 0700 to
	// directories it creates, so a failure here (e.g. chmod is rejected on
	// some mounted volumes such as an emptyDir mounted as non-root) must
	// not prevent the config from being persisted.
	if err := chmod(dir, 0700); err != nil {
		mode := "unknown"
		if fi, statErr := os.Stat(dir); statErr == nil {
			mode = fi.Mode().Perm().String()
		}
		logger.L().Warning("failed to tighten permissions on config directory", helpers.String("dir", dir), helpers.String("currentMode", mode), helpers.Error(err))
	}

	// Write via a temp file in the same directory, then rename it over the
	// target. os.CreateTemp always creates the file at mode 0600, and rename
	// replaces the destination's inode outright - so the final file always
	// ends up at the correct permissions on a fresh inode, regardless of
	// whatever mode a pre-existing config.json (e.g. from an older kubescape
	// version) had, and without needing a chmod on the target path at all.
	tmpFile, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	data, err := marshalConfigObj(configObj)
	if err != nil {
		tmpFile.Close() // #nosec G104 -- best-effort close on the error path; the original error is already returned
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close() // #nosec G104 -- best-effort close on the error path; the original error is already returned
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, fullPath); err != nil {
		return err
	}
	removeTmp = false
	return nil
}

func (c *ClusterConfig) GenerateAccountID() (string, error) {
	previousID := c.configObj.AccountID
	c.configObj.AccountID = uuid.NewString()
	if err := c.UpdateCachedConfig(); err != nil {
		c.configObj.AccountID = previousID
		return "", err
	}
	return c.configObj.AccountID, nil
}

func (c *ClusterConfig) DeleteCredentials() error {
	c.configObj.AccountID = ""
	c.configObj.AccessKey = ""
	return c.UpdateCachedConfig()
}

func (c *ClusterConfig) updateConfigData(configMap *corev1.ConfigMap) {
	if len(configMap.Data) == 0 {
		configMap.Data = make(map[string]string)
	}
	m := c.ToMapString()
	for k, v := range m {
		if s, ok := v.(string); ok {
			configMap.Data[k] = s
		}
	}
}

// readBoundedConfigFile opens path for reading, verifies that it is a regular file,
// and reads at most GetMaxFileSize() bytes.
func readBoundedConfigFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrConfigFileNotRegular)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrConfigFileNotRegular, path)
	}

	limit := GetMaxFileSize()
	if info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrConfigFileTooLarge, path, limit)
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrConfigFileTooLarge, path, limit)
	}
	return data, nil
}

func loadConfigFromFile(configObj *ConfigObj) error {
	dat, err := readBoundedConfigFile(ConfigFileFullPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // no config file
		}
		return err
	}
	if err := readConfig(dat, configObj); err != nil {
		return err
	}
	if configObj.ClusterName != "" {
		configObj.ExplicitClusterName = true
	}
	return nil
}
func readConfig(dat []byte, configObj *ConfigObj) error {

	if len(dat) == 0 {
		return nil
	}

	// A file saved by Windows PowerShell or Notepad starts with a byte order
	// mark, which encoding/json rejects, so the saved account would be ignored.
	dat, err := textencoding.DecodeBOM(dat)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(dat, configObj); err != nil {
		return err
	}
	return nil
}

// servicesConfigPath is the path to the services discovery config file mounted
// in-cluster. It is a var (not a const) so tests can point it at a temp file.
var servicesConfigPath = "/etc/config/services.json"

// SetServicesConfigPath overrides the services discovery config file path and returns a restore function.
func SetServicesConfigPath(path string) func() {
	original := servicesConfigPath
	servicesConfigPath = path
	return func() {
		servicesConfigPath = original
	}
}

var (
	discoveredURLsMu sync.RWMutex
	discoveredURLs   CloudURLs
)

// SetDiscoveredCloudURLs remembers the URLs a --server service discovery
// returned, for this process only. Normally discovery saves them to the cached
// config, which is what later loads read. When the cached config cannot be
// written (it is unreadable and is kept as it is), this keeps the selected
// backend in effect instead of letting the cluster ConfigMap fill the gap.
// Empty values leave the corresponding URL alone.
func SetDiscoveredCloudURLs(apiURL, reportURL string) {
	discoveredURLsMu.Lock()
	defer discoveredURLsMu.Unlock()
	discoveredURLs = CloudURLs{CloudAPIURL: apiURL, CloudReportURL: reportURL}
}

func applyDiscoveredCloudURLs(obj *ConfigObj) {
	discoveredURLsMu.RLock()
	defer discoveredURLsMu.RUnlock()
	if discoveredURLs.CloudAPIURL != "" {
		obj.CloudAPIURL = discoveredURLs.CloudAPIURL
	}
	if discoveredURLs.CloudReportURL != "" {
		obj.CloudReportURL = discoveredURLs.CloudReportURL
	}
}

func loadUrlsFromFile(obj *ConfigObj) error {
	dat, err := readBoundedConfigFile(servicesConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // no config file
		}
		return err
	}
	services, err := servicediscovery.GetServices(
		servicediscoveryv2.NewServiceDiscoveryStreamV2(dat),
	)
	if err != nil {
		// try to parse as v1
		services, err = servicediscovery.GetServices(
			servicediscoveryv1.NewServiceDiscoveryStreamV1(dat),
		)
		if err != nil {
			return err
		}
	}
	if services.GetApiServerUrl() != "" {
		obj.CloudAPIURL = services.GetApiServerUrl()
	}
	if services.GetReportReceiverHttpUrl() != "" {
		obj.CloudReportURL = services.GetReportReceiverHttpUrl()
	}
	return nil
}

func DeleteConfigFile() error {
	return os.Remove(ConfigFileFullPath())
}

// deleteCachedConfigFile removes the cached config file and reports any failure,
// since the file holds the account ID and access key. A config file that does
// not exist has nothing left to delete, so that is not an error.
func deleteCachedConfigFile() error {
	if err := DeleteConfigFile(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete cached config: %w", err)
	}
	return nil
}

func AdoptClusterName(clusterName string) string {
	re, err := regexp.Compile(`[^\w]+`)
	if err != nil {
		return clusterName
	}
	return re.ReplaceAllString(clusterName, "-")
}

// GetConfigMapNamespace returns the namespace of the cluster config, which is the same for all in-cluster components
func GetConfigMapNamespace() string {
	if n := os.Getenv(defaultConfigMapNamespaceEnvVar); n != "" {
		return n
	}
	return kubescapeNamespace
}

func updateCredentials(configObj *ConfigObj, accountID, accessKey string) {
	// Explicit flags take precedence over env vars; env vars are only applied as fallback.
	newAccessKey := accessKey
	if newAccessKey == "" {
		newAccessKey = os.Getenv(accessKeyEnvVar)
	}

	newAccountID := accountID
	if newAccountID == "" {
		newAccountID = os.Getenv(accountIdEnvVar)
	}

	if newAccountID != "" && configObj.AccountID != "" && newAccountID != configObj.AccountID && newAccessKey == "" {
		// When the account ID is explicitly changed to a different account
		// and no matching access key is provided, the previous account's
		// access key must not be retained.
		configObj.AccessKey = ""
	} else if newAccessKey != "" {
		configObj.AccessKey = newAccessKey
	}

	if newAccountID != "" {
		configObj.AccountID = newAccountID
	}
}

func getCloudURLsFromEnv(cloudURLs *CloudURLs) {
	// load from env
	if cloudAPIURL := os.Getenv(cloudApiUrlEnvVar); cloudAPIURL != "" {
		logger.L().Debug("cloud API URL updated from env var", helpers.Interface(cloudApiUrlEnvVar, cloudAPIURL))
		cloudURLs.CloudAPIURL = cloudAPIURL
	}
	if cloudReportURL := os.Getenv(cloudReportUrlEnvVar); cloudReportURL != "" {
		logger.L().Debug("cloud Report URL updated from env var", helpers.Interface(cloudReportUrlEnvVar, cloudReportURL))
		cloudURLs.CloudReportURL = cloudReportURL
	}
}

func updateCloudURLs(configObj *ConfigObj) {
	cloudURLs := &CloudURLs{}

	getCloudURLsFromEnv(cloudURLs)

	if cloudURLs.CloudAPIURL != "" {
		configObj.CloudAPIURL = cloudURLs.CloudAPIURL // override config CloudAPIURL
	}
	if cloudURLs.CloudReportURL != "" {
		configObj.CloudReportURL = cloudURLs.CloudReportURL // override config CloudReportURL
	}

}

func initializeCloudAPI(c ITenantConfig) *v1.KSCloudAPI {
	if ksCloud := getter.GetKSCloudAPIConnector(); ksCloud != nil {

		if val := c.GetCloudAPIURL(); val != "" && val != ksCloud.GetCloudAPIURL() {
			logger.L().Debug("updating KS Cloud API from config", helpers.String("old", ksCloud.GetCloudAPIURL()), helpers.String("new", val))
			if err := ksCloud.SetCloudAPIURL(val); err != nil {
				logger.L().Warning("failed to apply KS Cloud API URL from config", helpers.Error(err))
			}
		}
		if val := c.GetCloudReportURL(); val != "" && val != ksCloud.GetCloudReportURL() {
			logger.L().Debug("updating KS Cloud Report from config", helpers.String("old", ksCloud.GetCloudReportURL()), helpers.String("new", val))
			if err := ksCloud.SetCloudReportURL(val); err != nil {
				logger.L().Warning("failed to apply KS Cloud Report URL from config", helpers.Error(err))
			}
		}
		// Identity is taken from the config as-is, empty included. The connector
		// is a process global and --kube-contexts scans several clusters in one
		// process, each reaching here through NewClusterConfig; guarded on
		// non-empty like the URLs above, an unconfigured cluster kept whatever
		// tenant the previous cluster left behind and, with --submit, reported
		// under it (#3773). An empty account ID or access key means "not
		// onboarded", not "same as last time". The URLs keep their guard on
		// purpose: they name the backend rather than the tenant, and
		// initializeSaaSEnv seeds them on the connector before any config
		// exists — which is what the back-propagation block below relies on.
		if val := c.GetAccountID(); val != ksCloud.GetAccountID() {
			logger.L().Debug("updating Account ID from config", helpers.String("old", ksCloud.GetAccountID()), helpers.String("new", val))
			ksCloud.SetAccountID(val)
		}
		if val := c.GetAccessKey(); val != ksCloud.GetAccessKey() {
			logger.L().Debug("updating Access Key from config", helpers.Int("old (len)", len(ksCloud.GetAccessKey())), helpers.Int("new (len)", len(val)))
			ksCloud.SetAccessKey(val)
		}

		// Back-propagate URLs from connector to configObj when configObj has no URL but connector does.
		// This handles the API_URL-based live service discovery path where initializeSaaSEnv sets URLs
		// on the global connector before any scan runs, but configObj.CloudReportURL is never populated
		// (e.g. when running without services.json and without KS_CLOUD_REPORT_URL env var).
		if co := c.GetConfigObj(); co != nil {
			if co.CloudReportURL == "" && ksCloud.GetCloudReportURL() != "" {
				logger.L().Debug("updating Cloud Report URL in config from connector", helpers.String("cloudReportURL", ksCloud.GetCloudReportURL()))
				co.CloudReportURL = ksCloud.GetCloudReportURL()
			}
			if co.CloudAPIURL == "" && ksCloud.GetCloudAPIURL() != "" {
				logger.L().Debug("updating Cloud API URL in config from connector", helpers.String("cloudAPIURL", ksCloud.GetCloudAPIURL()))
				co.CloudAPIURL = ksCloud.GetCloudAPIURL()
			}
		}

		getter.SetKSCloudAPIConnector(ksCloud)
	} else {
		logger.L().Debug("initializing KS Cloud API from config", helpers.String("accountID", c.GetAccountID()), helpers.String("cloudAPIURL", c.GetCloudAPIURL()), helpers.String("cloudReportURL", c.GetCloudReportURL()))
		cloud, err := v1.NewKSCloudAPI(
			c.GetCloudAPIURL(),
			c.GetCloudReportURL(),
			c.GetAccountID(),
			c.GetAccessKey())
		if err != nil {
			logger.L().Error("failed to create KS Cloud client", helpers.Error(err))
			return nil
		}
		getter.SetKSCloudAPIConnector(cloud)
	}

	return getter.GetKSCloudAPIConnector()
}

func GetTenantConfig(ctx context.Context, accountID, accessKey, clusterName, customClusterName string, k8s *k8sinterface.KubernetesApi) ITenantConfig {
	if !k8sinterface.IsConnectedToCluster() || k8s == nil {
		lc := NewLocalConfig(accountID, accessKey, clusterName, customClusterName)
		initializeCloudAPI(lc)
		return lc
	}
	return NewClusterConfig(ctx, k8s, accountID, accessKey, clusterName, customClusterName)
}

// InitCloudAPI initializes the KS Cloud API connector from the given tenant configuration.
func InitCloudAPI(c ITenantConfig) *v1.KSCloudAPI {
	return initializeCloudAPI(c)
}
