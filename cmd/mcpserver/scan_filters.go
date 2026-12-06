package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor/cel"
	"github.com/kubescape/kubescape/v4/core/pkg/pathcontainment"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/mark3labs/mcp-go/mcp"
	"k8s.io/apimachinery/pkg/labels"
)

const (
	defaultFailedResourcesLimit = maxFailedResources
	maxFailedResourcesLimit     = maxFailedResources
)

type scanFilterArgs struct {
	includeKinds          string
	excludeKinds          string
	labelSelector         string
	excludeControls       []string
	minSeverity           string
	maxSeverity           string
	excludedNamespaces    string
	limit                 int
	honorInlineExceptions bool
	exceptions            string
	customRules           string
	customRulesDigest     string
	customPolicyYAML      string
	customRulesFramework  *reporthandling.Framework
}

func (f scanFilterArgs) keySuffix() string {
	parts := make([]string, 0, 12)
	if f.minSeverity != "" {
		parts = append(parts, "minSev="+url.QueryEscape(f.minSeverity))
	}
	if f.maxSeverity != "" {
		parts = append(parts, "maxSev="+url.QueryEscape(f.maxSeverity))
	}
	if f.includeKinds != "" {
		parts = append(parts, "includeKinds="+url.QueryEscape(f.includeKinds))
	}
	if f.excludeKinds != "" {
		parts = append(parts, "excludeKinds="+url.QueryEscape(f.excludeKinds))
	}
	if f.labelSelector != "" {
		parts = append(parts, "labelSelector="+url.QueryEscape(f.labelSelector))
	}
	if f.excludedNamespaces != "" {
		parts = append(parts, "excludeNS="+url.QueryEscape(f.excludedNamespaces))
	}
	if len(f.excludeControls) > 0 {
		sortedControls := append([]string(nil), f.excludeControls...)
		sort.Strings(sortedControls)
		parts = append(parts, "excludeControls="+url.QueryEscape(strings.Join(sortedControls, ",")))
	}
	if f.honorInlineExceptions {
		parts = append(parts, "honorInline=true")
	}
	if f.exceptions != "" {
		parts = append(parts, "exceptions="+url.QueryEscape(f.exceptions))
	}
	if f.customRules != "" {
		parts = append(parts, "customRules="+url.QueryEscape(f.customRules))
		if f.customRulesDigest != "" {
			parts = append(parts, "customRulesHash="+f.customRulesDigest)
		}
	}
	if f.customPolicyYAML != "" {
		sum := sha256.Sum256([]byte(f.customPolicyYAML))
		parts = append(parts, "customPolicy="+hex.EncodeToString(sum[:]))
	}
	if len(parts) == 0 {
		return ""
	}
	return ":" + strings.Join(parts, ":")
}

func (f scanFilterArgs) applyToRequest(req *scanRequest) {
	req.includeKinds = f.includeKinds
	req.excludeKinds = f.excludeKinds
	req.labelSelector = f.labelSelector
	req.excludeControls = f.excludeControls
	req.minSeverity = f.minSeverity
	req.maxSeverity = f.maxSeverity
	req.excludedNamespaces = f.excludedNamespaces
	req.limit = f.limit
	req.honorInlineExceptions = f.honorInlineExceptions
	req.exceptionsPath = f.exceptions
	req.customRulesFramework = f.customRulesFramework
}

func withOptionalExcludeControlsProperty(desc string) mcp.ToolOption {
	return func(t *mcp.Tool) {
		t.InputSchema.Properties["exclude_controls"] = map[string]any{
			"anyOf": []any{
				map[string]any{"type": "null"},
				map[string]any{"type": "string"},
				map[string]any{
					"type":  "array",
					"items": map[string]any{"type": "string"},
				},
			},
			"description": desc,
		}
	}
}

func commonExceptionOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithBoolean("honor_inline_exceptions",
			mcp.Description("Honor kubescape.io/skip-* annotations on resources as inline exception policies (optional, default false)"),
		),
		mcp.WithString("exceptions",
			mcp.Description("Path to a Kubescape exceptions JSON file to apply during the scan (optional)"),
		),
	}
}

func scanFilterOptions() []mcp.ToolOption {
	opts := []mcp.ToolOption{
		mcp.WithString("min_severity",
			mcp.Description("Minimum control severity to include in the scan results: Critical, High, Medium, Low (optional, case-insensitive)"),
		),
		mcp.WithString("max_severity",
			mcp.Description("Maximum control severity to include in the scan results: Critical, High, Medium, Low (optional, case-insensitive)"),
		),
		mcp.WithString("include_kinds",
			mcp.Description("Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. \"Deployment,DaemonSet\")"),
		),
		mcp.WithString("exclude_kinds",
			mcp.Description("Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. \"Job,CronJob\")"),
		),
		mcp.WithString("label_selector",
			mcp.Description("Kubernetes label selector to filter collected resources (optional, e.g. \"app=web,env!=dev\")"),
		),
		mcp.WithString("exclude_namespaces",
			mcp.Description("Comma-separated namespaces to exclude from the scan (optional, e.g. \"kube-system,kube-public\")"),
		),
		withOptionalExcludeControlsProperty("Control IDs to exclude from the scan: a comma-separated string (e.g. \"C-0012,C-0017\") or an array of strings (optional)"),
		mcp.WithNumber("limit",
			mcp.Description("Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100)"),
		),
	}
	return append(opts, commonExceptionOptions()...)
}

func iacScanFilterOptions() []mcp.ToolOption {
	opts := []mcp.ToolOption{
		mcp.WithString("min_severity",
			mcp.Description("Minimum control severity to include in the scan results: Critical, High, Medium, Low (optional, case-insensitive)"),
		),
		mcp.WithString("max_severity",
			mcp.Description("Maximum control severity to include in the scan results: Critical, High, Medium, Low (optional, case-insensitive)"),
		),
		mcp.WithString("include_kinds",
			mcp.Description("Comma-separated Kubernetes resource kinds to include (optional, case-insensitive; e.g. \"Deployment,DaemonSet\")"),
		),
		mcp.WithString("exclude_kinds",
			mcp.Description("Comma-separated Kubernetes resource kinds to exclude (optional, case-insensitive; e.g. \"Job,CronJob\")"),
		),
		withOptionalExcludeControlsProperty("Control IDs to exclude from the scan: a comma-separated string (e.g. \"C-0012,C-0017\") or an array of strings (optional)"),
		mcp.WithNumber("limit",
			mcp.Description("Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100)"),
		),
		mcp.WithString("custom_rules",
			mcp.Description("Path to user-authored custom rules: a ValidatingAdmissionPolicy .yaml/.yml file (or '---'-separated bundle), a bare .rego file, a rule directory (raw.rego + rule.metadata.json), or a directory of custom rules (optional)"),
		),
	}
	return append(opts, commonExceptionOptions()...)
}

func workloadScanFilterOptions() []mcp.ToolOption {
	opts := []mcp.ToolOption{
		mcp.WithString("min_severity",
			mcp.Description("Minimum control severity to include in the scan results: Critical, High, Medium, Low (optional, case-insensitive)"),
		),
		mcp.WithString("max_severity",
			mcp.Description("Maximum control severity to include in the scan results: Critical, High, Medium, Low (optional, case-insensitive)"),
		),
		withOptionalExcludeControlsProperty("Control IDs to exclude from the scan: a comma-separated string (e.g. \"C-0012,C-0017\") or an array of strings (optional)"),
		mcp.WithNumber("limit",
			mcp.Description("Maximum number of failed resources to return on the initial page, 1–100 (optional, default 100)"),
		),
	}
	return append(opts, commonExceptionOptions()...)
}

func parseSeverityValue(arguments map[string]any, argName string) (string, *mcp.CallToolResult) {
	val, toolErr := mcpStringArg(arguments, argName)
	if toolErr != nil || val == "" {
		return "", toolErr
	}
	sev := vulnexposure.ParseSeverity(val)
	if sev == vulnexposure.SeverityUnknown || sev == vulnexposure.SeverityNegligible {
		return "", mcpToolError(ErrCodeInvalidArgument,
			fmt.Sprintf("%s must be one of Critical, High, Medium, Low (got %q)", argName, val),
			map[string]any{"argument": argName, "supported_values": []string{"Critical", "High", "Medium", "Low"}})
	}
	return sev.String(), nil
}

func parseScanFilterArgs(arguments map[string]any, activeNamespace string) (scanFilterArgs, *mcp.CallToolResult) {
	var filters scanFilterArgs

	minSev, toolErr := parseSeverityValue(arguments, "min_severity")
	if toolErr != nil {
		return filters, toolErr
	}
	filters.minSeverity = minSev

	maxSev, toolErr := parseSeverityValue(arguments, "max_severity")
	if toolErr != nil {
		return filters, toolErr
	}
	filters.maxSeverity = maxSev

	if filters.minSeverity != "" && filters.maxSeverity != "" {
		minRank := vulnexposure.ParseSeverity(filters.minSeverity)
		maxRank := vulnexposure.ParseSeverity(filters.maxSeverity)
		if minRank > maxRank {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("min_severity (%s) cannot be higher than max_severity (%s)", filters.minSeverity, filters.maxSeverity),
				map[string]any{"min_severity": filters.minSeverity, "max_severity": filters.maxSeverity})
		}
	}

	includeKinds, toolErr := mcpStringArg(arguments, "include_kinds")
	if toolErr != nil {
		return filters, toolErr
	}
	if strings.TrimSpace(includeKinds) != "" {
		hasValid := false
		for _, k := range strings.Split(includeKinds, ",") {
			if strings.TrimSpace(k) != "" {
				hasValid = true
				break
			}
		}
		if !hasValid {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("include_kinds value %q contains no valid kind names", includeKinds),
				map[string]any{"argument": "include_kinds"})
		}
		filters.includeKinds = strings.TrimSpace(includeKinds)
	}

	excludeKinds, toolErr := mcpStringArg(arguments, "exclude_kinds")
	if toolErr != nil {
		return filters, toolErr
	}
	if strings.TrimSpace(excludeKinds) != "" {
		hasValid := false
		for _, k := range strings.Split(excludeKinds, ",") {
			if strings.TrimSpace(k) != "" {
				hasValid = true
				break
			}
		}
		if !hasValid {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("exclude_kinds value %q contains no valid kind names", excludeKinds),
				map[string]any{"argument": "exclude_kinds"})
		}
		filters.excludeKinds = strings.TrimSpace(excludeKinds)
	}

	labelSelector, toolErr := mcpStringArg(arguments, "label_selector")
	if toolErr != nil {
		return filters, toolErr
	}
	if strings.TrimSpace(labelSelector) != "" {
		if _, err := labels.Parse(labelSelector); err != nil {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("invalid label_selector %q: %v", labelSelector, err),
				map[string]any{"argument": "label_selector", "error": err.Error()})
		}
		filters.labelSelector = strings.TrimSpace(labelSelector)
	}

	excludeNS, toolErr := mcpStringArg(arguments, "exclude_namespaces")
	if toolErr != nil {
		return filters, toolErr
	}
	if strings.TrimSpace(excludeNS) != "" {
		trimmedNS := strings.TrimSpace(activeNamespace)
		if trimmedNS != "" && trimmedNS != "*" {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				"namespace and exclude_namespaces cannot be used together",
				map[string]any{"argument": "exclude_namespaces"})
		}
		filters.excludedNamespaces = strings.TrimSpace(excludeNS)
	}

	if rawExcludeControls, hasExcludeControls := arguments["exclude_controls"]; hasExcludeControls && !unsetControlList(rawExcludeControls) {
		excludeControls, toolErr := parseControlIDsNamed("exclude_controls", rawExcludeControls, hasExcludeControls)
		if toolErr != nil {
			return filters, toolErr
		}
		filters.excludeControls = excludeControls
	}

	limit := defaultFailedResourcesLimit
	if requestedLimit, set, argErr := mcpIntArg(arguments, "limit"); argErr != nil {
		return filters, argErr
	} else if set {
		if requestedLimit < 1 || requestedLimit > maxFailedResourcesLimit {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("limit must be between 1 and %d", maxFailedResourcesLimit),
				map[string]any{"argument": "limit"})
		}
		limit = requestedLimit
	}
	filters.limit = limit

	honorInline, toolErr := mcpBoolArg(arguments, "honor_inline_exceptions")
	if toolErr != nil {
		return filters, toolErr
	}
	filters.honorInlineExceptions = honorInline

	exceptionsPath, toolErr := mcpStringArg(arguments, "exceptions")
	if toolErr != nil {
		return filters, toolErr
	}
	filters.exceptions = exceptionsPath

	customRules, toolErr := mcpStringArg(arguments, "custom_rules")
	if toolErr != nil {
		return filters, toolErr
	}
	filters.customRules = customRules

	if rawInlinePolicy, exists := arguments["custom_policy_yaml"]; exists && rawInlinePolicy != nil {
		rawPolicy, ok := rawInlinePolicy.(string)
		if !ok {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				"custom_policy_yaml argument must be a string",
				map[string]any{"argument": "custom_policy_yaml"})
		}
		if len(rawPolicy) > maxManifestBytes {
			return filters, mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("custom_policy_yaml exceeds maximum allowed size of %d bytes", maxManifestBytes),
				map[string]any{"argument": "custom_policy_yaml"})
		}
		// Preserve exact YAML indentation (leading whitespace on line 1 can be
		// meaningful if every root key is uniformly indented); TrimSpace only
		// detects an empty/whitespace-only argument.
		if strings.TrimSpace(rawPolicy) != "" {
			filters.customPolicyYAML = rawPolicy
		}
	}

	return filters, nil
}

// resolveExceptionFilters validates and confines filters.exceptions to the
// server's workspace root when --workspace is configured.
func (ksServer *KubescapeMcpserver) resolveExceptionFilters(filters *scanFilterArgs) *mcp.CallToolResult {
	if filters.exceptions == "" {
		return nil
	}
	resolved, toolErr := ksServer.containToWorkspace("exceptions", filters.exceptions)
	if toolErr != nil {
		return toolErr
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return mcpToolError(ErrCodeInvalidArgument,
			fmt.Sprintf("exceptions file %q is not accessible: %v", filters.exceptions, err),
			map[string]any{"argument": "exceptions"})
	}
	if !info.Mode().IsRegular() {
		return mcpToolError(ErrCodeInvalidArgument,
			fmt.Sprintf("exceptions path %q must be a regular file", filters.exceptions),
			map[string]any{"argument": "exceptions"})
	}
	filters.exceptions = resolved
	return nil
}

// resolveCustomRulesFilters validates custom_rules and custom_policy_yaml,
// loading filesystem custom rules once through the workspace *os.Root (refusing
// symlink escapes and compiling Rego and CEL rules upfront) so CollectPolicies
// never reopens paths from disk after validation.
func (ksServer *KubescapeMcpserver) resolveCustomRulesFilters(filters *scanFilterArgs) *mcp.CallToolResult {
	if filters.customRules != "" && filters.customPolicyYAML != "" {
		return mcpToolError(ErrCodeInvalidArgument,
			"custom_rules and custom_policy_yaml cannot be used together",
			map[string]any{"argument": "custom_policy_yaml"})
	}
	if filters.customRules != "" {
		resolved, toolErr := ksServer.containToWorkspace("custom_rules", filters.customRules)
		if toolErr != nil {
			return toolErr
		}
		var (
			fw  *reporthandling.Framework
			err error
		)
		if ksServer.workspaceDir != "" {
			if err := verifyCustomRulesTreeContained(ksServer.workspaceDir, resolved); err != nil {
				return mcpToolError(ErrCodeInvalidArgument,
					fmt.Sprintf("invalid or unauthorized path: custom_rules: %v", err),
					map[string]any{"argument": "custom_rules"})
			}
			root, closeRoot, rootErr := ksServer.openWorkspaceRoot()
			if rootErr != nil {
				return mcpToolError(ErrCodeInvalidArgument,
					fmt.Sprintf("invalid or unauthorized path: custom_rules: %v", rootErr),
					map[string]any{"argument": "custom_rules"})
			}
			defer closeRoot()
			fw, err = getter.LoadCustomRulesUnderRoot(root, resolved)
		} else {
			fw, err = getter.LoadCustomRules(resolved)
		}
		if err != nil {
			msg := fmt.Sprintf("invalid custom_rules %q: %v", filters.customRules, err)
			if errors.Is(err, pathcontainment.ErrPathEscapesWorkspace) {
				msg = fmt.Sprintf("invalid or unauthorized path: custom_rules: %v", err)
			}
			return mcpToolError(ErrCodeInvalidArgument, msg, map[string]any{"argument": "custom_rules"})
		}
		if err := validateCustomRules(context.Background(), fw); err != nil {
			return mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("invalid custom_rules %q: %v", filters.customRules, err),
				map[string]any{"argument": "custom_rules"})
		}
		filters.customRules = resolved
		filters.customRulesFramework = fw
		filters.customRulesDigest = frameworkSnapshotDigest(fw)
	}
	if filters.customPolicyYAML != "" {
		fw, err := getter.LoadCustomRulesFromVAPYAML([]byte(filters.customPolicyYAML))
		if err != nil {
			return mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("invalid custom_policy_yaml: %v", err),
				map[string]any{"argument": "custom_policy_yaml"})
		}
		if err := validateCustomRules(context.Background(), fw); err != nil {
			return mcpToolError(ErrCodeInvalidArgument,
				fmt.Sprintf("invalid custom_policy_yaml: %v", err),
				map[string]any{"argument": "custom_policy_yaml"})
		}
		filters.customRulesFramework = fw
	}
	return nil
}

func validateCustomRules(ctx context.Context, fw *reporthandling.Framework) error {
	if fw == nil {
		return nil
	}
	var celDocs [][]byte
	for _, control := range fw.Controls {
		for _, rule := range control.Rules {
			if rule.RuleLanguage == reporthandling.CELLanguage {
				celDocs = append(celDocs, []byte(rule.Rule))
				continue
			}
			if rule.RuleLanguage != "" && rule.RuleLanguage != reporthandling.RegoLanguage && rule.RuleLanguage != reporthandling.RegoLanguage2 {
				return fmt.Errorf("control %s: unsupported rule language %q", control.ControlID, rule.RuleLanguage)
			}
			moduleName := rule.Name
			if moduleName == "" {
				moduleName = control.ControlID
			}
			if err := opaprocessor.ValidateRegoRule(ctx, moduleName, rule.Rule); err != nil {
				return fmt.Errorf("control %s: %w", control.ControlID, err)
			}
		}
	}
	if err := cel.ValidateVAPExpressions(celDocs...); err != nil {
		return err
	}
	return nil
}

func frameworkSnapshotDigest(fw *reporthandling.Framework) string {
	if fw == nil {
		return ""
	}
	raw, err := json.Marshal(fw)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func verifyCustomRulesTreeContained(workspaceDir, rootPath string) error {
	info, err := os.Lstat(rootPath)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return nil
	}
	return filepath.WalkDir(rootPath, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			if _, err := pathcontainment.ResolveContainedPath(workspaceDir, p); err != nil {
				return err
			}
		}
		return nil
	})
}

// unsetControlList reports whether an optional control-ID list argument was sent
// without a value: JSON null, a blank string or an empty array. Like the other
// optional filters, that leaves the filter off instead of failing the call (see
// mcpStringArg). A value that holds only separators is still rejected.
func unsetControlList(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	case []any:
		return len(v) == 0
	}
	return false
}

func (ksServer *KubescapeMcpserver) parseScanFilters(arguments map[string]any, activeNamespace string) (scanFilterArgs, *mcp.CallToolResult) {
	filters, toolErr := parseScanFilterArgs(arguments, activeNamespace)
	if toolErr != nil {
		return filters, toolErr
	}
	if filters.customRules != "" {
		return scanFilterArgs{}, mcpToolError(ErrCodeInvalidArgument,
			"custom_rules is only supported for local IaC and manifest scans",
			map[string]any{"argument": "custom_rules"})
	}
	if filters.customPolicyYAML != "" {
		return scanFilterArgs{}, mcpToolError(ErrCodeInvalidArgument,
			"custom_policy_yaml is only supported for scan_manifest",
			map[string]any{"argument": "custom_policy_yaml"})
	}
	if toolErr := ksServer.resolveExceptionFilters(&filters); toolErr != nil {
		return scanFilterArgs{}, toolErr
	}
	return filters, nil
}

func (ksServer *KubescapeMcpserver) parseLocalIaCFilters(arguments map[string]any) (scanFilterArgs, *mcp.CallToolResult) {
	return ksServer.parseLocalScanFilters(arguments, false)
}

func (ksServer *KubescapeMcpserver) parseManifestFilters(arguments map[string]any) (scanFilterArgs, *mcp.CallToolResult) {
	return ksServer.parseLocalScanFilters(arguments, true)
}

func (ksServer *KubescapeMcpserver) parseLocalScanFilters(arguments map[string]any, allowInlinePolicy bool) (scanFilterArgs, *mcp.CallToolResult) {
	filters, toolErr := parseLocalIaCFilterArgs(arguments)
	if toolErr != nil {
		return filters, toolErr
	}
	if !allowInlinePolicy && filters.customPolicyYAML != "" {
		return scanFilterArgs{}, mcpToolError(ErrCodeInvalidArgument,
			"custom_policy_yaml is only supported for scan_manifest; use custom_rules for file-based custom rules",
			map[string]any{"argument": "custom_policy_yaml"})
	}
	if toolErr := ksServer.resolveExceptionFilters(&filters); toolErr != nil {
		return scanFilterArgs{}, toolErr
	}
	if toolErr := ksServer.resolveCustomRulesFilters(&filters); toolErr != nil {
		return scanFilterArgs{}, toolErr
	}
	return filters, nil
}

func parseLocalIaCFilterArgs(arguments map[string]any) (scanFilterArgs, *mcp.CallToolResult) {
	if _, ok := arguments["label_selector"]; ok {
		return scanFilterArgs{}, mcpToolError(ErrCodeInvalidArgument,
			"label_selector is not supported for local IaC scans: a local IaC scan evaluates files, not cluster resources",
			map[string]any{"argument": "label_selector"})
	}
	if _, ok := arguments["exclude_namespaces"]; ok {
		return scanFilterArgs{}, mcpToolError(ErrCodeInvalidArgument,
			"exclude_namespaces is not supported for local IaC scans: a local IaC scan evaluates files, not Kubernetes namespaces",
			map[string]any{"argument": "exclude_namespaces"})
	}
	return parseScanFilterArgs(arguments, "")
}
