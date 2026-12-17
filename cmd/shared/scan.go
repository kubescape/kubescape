package shared

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	reporthandlingapis "github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/labels"
)

// ScanFormats and ImageScanFormats are derived from printer.AllFormats and
// printer.ImageFormats to keep a single source of truth — see printresults.go
// for why the two lists differ (not every printer supports image scans, e.g. gitlab-codequality).
var (
	ScanFormats      = printer.AllFormats
	ImageScanFormats = printer.ImageFormats
	PatchFormats     = slices.DeleteFunc(slices.Clone(printer.ImageFormats), func(format string) bool {
		return format == printer.ExceptionsFormat
	})
)

// SupportedViews lists the views supported by the --view flag.
var SupportedViews = []string{
	string(cautils.ResourceViewType),
	string(cautils.ControlViewType),
	string(cautils.SecurityViewType),
	string(cautils.NamespaceViewType),
	string(cautils.AttackScenarioViewType),
}

var ErrUnknownSeverity = fmt.Errorf("unknown severity. Supported severities are: %s", strings.Join(reporthandlingapis.GetSupportedSeverities(), ", "))

// ErrBadThreshold is returned when a numeric threshold is outside the valid range [0, 100].
var ErrBadThreshold = fmt.Errorf("bad argument: out of range threshold")

var (
	ErrKeepLocalOrSubmit        = fmt.Errorf("you can use `keep-local` or `submit`, but not both")
	ErrOmitRawResourcesOrSubmit = fmt.Errorf("you can use `omit-raw-resources` or `submit`, but not both")
)

// ValidateThresholds validates that FailThreshold, ComplianceThreshold and
// FailCoverageThreshold are all within [0, 100]. This mirrors the check in
// validateFrameworkScanInfo and validateControlScanInfo.
func ValidateThresholds(scanInfo *cautils.ScanInfo) error {
	if err := ValidateThreshold("fail-threshold", scanInfo.FailThreshold); err != nil {
		return err
	}
	if err := ValidateThreshold("compliance-threshold", scanInfo.ComplianceThreshold); err != nil {
		return err
	}
	return ValidateThreshold("fail-coverage-below", scanInfo.FailCoverageThreshold)
}

// ValidateThreshold returns an error wrapping ErrBadThreshold, and naming the
// flag and its value, when value is NaN or outside [0, 100].
func ValidateThreshold(flag string, value float32) error {
	if math.IsNaN(float64(value)) || value < 0 || value > 100 {
		return fmt.Errorf("%w: --%s must be between 0 and 100, got %v", ErrBadThreshold, flag, value)
	}
	return nil
}

// ValidateSeverity returns an error if a given severity is not known, nil otherwise
func ValidateSeverity(severity string) error {
	trimmed := strings.TrimSpace(severity)
	for _, val := range reporthandlingapis.GetSupportedSeverities() {
		if strings.EqualFold(trimmed, val) {
			return nil
		}
	}
	return ErrUnknownSeverity
}

// ValidateSeverityRange returns an error when min is greater than max, which
// would produce empty output rather than an obvious error. Both values must
// already have been validated by ValidateSeverity before this is called.
func ValidateSeverityRange(min, max string) error {
	if severityOrdinal(min) > severityOrdinal(max) {
		return fmt.Errorf("min severity cannot be greater than max severity (%s > %s)", min, max)
	}
	return nil
}

// severityOrdinal maps a severity string to the same integer ordinal used by
// reporthandlingapis.ControlSeverityToInt so that CLI-layer comparisons stay
// in sync with the core library. Unknown values map to SeverityUnknown (0).
func severityOrdinal(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case strings.ToLower(reporthandlingapis.SeverityCriticalString):
		return reporthandlingapis.SeverityCritical
	case strings.ToLower(reporthandlingapis.SeverityHighString):
		return reporthandlingapis.SeverityHigh
	case strings.ToLower(reporthandlingapis.SeverityMediumString):
		return reporthandlingapis.SeverityMedium
	case strings.ToLower(reporthandlingapis.SeverityLowString):
		return reporthandlingapis.SeverityLow
	default:
		return reporthandlingapis.SeverityUnknown
	}
}

// ValidateScanFormat returns an error if any comma-separated entry in format is not a supported format.
func ValidateScanFormat(format string, supported []string) error {
	var entries int
	for f := range strings.SplitSeq(format, ",") {
		raw := strings.TrimSpace(f)
		if raw == "" {
			continue
		}
		entries++
		if !slices.Contains(supported, strings.ToLower(raw)) {
			return fmt.Errorf("invalid format %q, supported formats: %s", raw, strings.Join(supported, ", "))
		}
	}
	// Reject separator/whitespace-only input (e.g. "," or " ") that resolves to no format.
	// A truly empty value is left to the caller's "format cannot be empty" check.
	if entries == 0 && strings.TrimSpace(format) != "" {
		return fmt.Errorf("invalid format %q, supported formats: %s", format, strings.Join(supported, ", "))
	}
	return nil
}

// NormalizeScanFormats converts a comma-separated format string into a trimmed, lowercased, comma-separated string without empty entries.
func NormalizeScanFormats(format string) string {
	var entries []string
	for f := range strings.SplitSeq(format, ",") {
		if trimmed := strings.ToLower(strings.TrimSpace(f)); trimmed != "" {
			entries = append(entries, trimmed)
		}
	}
	return strings.Join(entries, ",")
}

// NormalizeView returns view trimmed and lowercased.
func NormalizeView(view string) string {
	return strings.ToLower(strings.TrimSpace(view))
}

// ValidateView returns an error if view is not one of the supported views.
func ValidateView(view string) error {
	trimmed := NormalizeView(view)
	if trimmed == "" {
		return fmt.Errorf("view cannot be empty, supported views: %s", strings.Join(SupportedViews, ", "))
	}
	if !slices.Contains(SupportedViews, trimmed) {
		return fmt.Errorf("invalid view %q, supported views: %s", view, strings.Join(SupportedViews, ", "))
	}
	return nil
}

// ValidateCommonScanFlags validates flags that are common to all scan subcommands
func ValidateCommonScanFlags(cmd *cobra.Command, scanInfo *cautils.ScanInfo, supportedFormats []string) error {
	if scanInfo.Submit.GetBool() && scanInfo.Local {
		return ErrKeepLocalOrSubmit
	}
	if scanInfo.Submit.GetBool() && scanInfo.OmitRawResources {
		return ErrOmitRawResourcesOrSubmit
	}

	if scanInfo.FailThresholdSeverity != "" {
		if err := ValidateSeverity(scanInfo.FailThresholdSeverity); err != nil {
			return err
		}
		scanInfo.FailThresholdSeverity = strings.ToLower(strings.TrimSpace(scanInfo.FailThresholdSeverity))
	} else if commandFlagChanged(cmd, "severity-threshold") {
		return ErrUnknownSeverity
	}
	if scanInfo.MinSeverity != "" {
		if err := ValidateSeverity(scanInfo.MinSeverity); err != nil {
			return err
		}
		scanInfo.MinSeverity = strings.ToLower(strings.TrimSpace(scanInfo.MinSeverity))
	} else if commandFlagChanged(cmd, "min-severity") {
		return ErrUnknownSeverity
	}
	if scanInfo.MaxSeverity != "" {
		if err := ValidateSeverity(scanInfo.MaxSeverity); err != nil {
			return err
		}
		scanInfo.MaxSeverity = strings.ToLower(strings.TrimSpace(scanInfo.MaxSeverity))
	} else if commandFlagChanged(cmd, "max-severity") {
		return ErrUnknownSeverity
	}
	if scanInfo.MinSeverity != "" && scanInfo.MaxSeverity != "" {
		if err := ValidateSeverityRange(scanInfo.MinSeverity, scanInfo.MaxSeverity); err != nil {
			return err
		}
	}
	f := cmd.Flags().Lookup("format")
	if f == nil {
		f = cmd.InheritedFlags().Lookup("format")
	}
	if f != nil && f.Changed && strings.TrimSpace(scanInfo.Format) == "" {
		return fmt.Errorf("format cannot be empty, supported formats: %s", strings.Join(supportedFormats, ", "))
	}
	if err := ValidateScanFormat(scanInfo.Format, supportedFormats); err != nil {
		return err
	}
	if scanInfo.Format != "" {
		scanInfo.Format = NormalizeScanFormats(scanInfo.Format)
	}
	fView := cmd.Flags().Lookup("view")
	if fView == nil {
		fView = cmd.InheritedFlags().Lookup("view")
	}
	if scanInfo.ScanType == cautils.ScanTypeImage {
		if fView != nil && fView.Changed {
			return fmt.Errorf("--view is not supported for image scans: an image scan evaluates vulnerabilities, not posture views")
		}
	} else {
		if fView != nil && fView.Changed && strings.TrimSpace(scanInfo.View) == "" {
			return fmt.Errorf("view cannot be empty, supported views: %s", strings.Join(SupportedViews, ", "))
		}
		if scanInfo.View != "" {
			if err := ValidateView(scanInfo.View); err != nil {
				return err
			}
			scanInfo.View = NormalizeView(scanInfo.View)
		}
	}
	if scanInfo.View == string(cautils.AttackScenarioViewType) {
		if err := validateAttackScenarioViewFlags(cmd, scanInfo); err != nil {
			return err
		}
	}
	if scanInfo.ScanImages && scanInfo.ScanType != cautils.ScanTypeImage {
		for _, format := range strings.Split(scanInfo.Format, ",") {
			switch strings.TrimSpace(format) {
			case printer.GitLabSASTFormat:
				return fmt.Errorf("gitlab-sast requires separate posture and image scans; use json or sarif for a combined scan with --scan-images")
			case printer.GitLabCodeQualityFormat:
				return fmt.Errorf("gitlab-codequality cannot carry image vulnerabilities; use json or sarif for a combined scan with --scan-images")
			case printer.GitHubActionsFormat:
				return fmt.Errorf("github-actions requires separate posture and image scans; use json or sarif for a combined scan with --scan-images")
			case printer.ExceptionsFormat:
				return fmt.Errorf("exceptions requires separate posture and image scans; use json or sarif for a combined scan with --scan-images")
			}
		}
	}
	if scanInfo.ScanType != cautils.ScanTypeImage && !scanInfo.ScanImages {
		for _, format := range strings.Split(scanInfo.Format, ",") {
			f := strings.TrimSpace(format)
			if f == printer.CycloneDXFormat || f == printer.SPDXFormat || f == printer.GitLabContainerScanningFormat {
				return fmt.Errorf("format %q requires scanned images: add --scan-images, or run %q to scan an image directly", f, cautils.ExecName()+" scan image")
			}
		}
	}
	if err := ValidateKindFilters(scanInfo); err != nil {
		return err
	}
	if scanInfo.ScanType != cautils.ScanTypeWorkload && scanInfo.ScanType != cautils.ScanTypeImage {
		if err := ValidateNamespaceFiltersWithCommand(cmd, scanInfo); err != nil {
			return err
		}
	}
	if err := ValidateExcludePaths(scanInfo); err != nil {
		return err
	}
	if strings.TrimSpace(scanInfo.LabelSelector) == "" && scanInfo.LabelSelector != "" {
		return fmt.Errorf("invalid --label-selector %q: must not be whitespace-only", scanInfo.LabelSelector)
	}
	if scanInfo.LabelSelector != "" {
		if _, err := labels.Parse(scanInfo.LabelSelector); err != nil {
			return fmt.Errorf("invalid --label-selector %q: %w", scanInfo.LabelSelector, err)
		}
	}
	if err := ValidateExcludeControls(scanInfo); err != nil {
		return err
	}
	for _, selection := range []struct {
		name string
		flag string
		val  string
	}{
		{"include-controls", "--include-controls", scanInfo.IncludeControls},
		{"skip-controls", "--skip-controls", scanInfo.SkipControls},
	} {
		if commandFlagChanged(cmd, selection.name) && strings.TrimSpace(selection.val) == "" {
			return fmt.Errorf("%s contains an empty control identifier", selection.flag)
		}
	}
	if err := ValidateControlFilters(scanInfo); err != nil {
		return err
	}
	if scanInfo.MaxDBAge < 0 {
		return fmt.Errorf("invalid --max-db-age %q: must be a positive duration (e.g. 120h) or 0 for the default", scanInfo.MaxDBAge)
	}
	if err := validateEPSSThreshold(scanInfo.EPSSThreshold); err != nil {
		return err
	}
	if err := validateImageRiskGateScope(scanInfo); err != nil {
		return err
	}
	for _, flag := range []struct {
		name string
		val  *string
		err  string
	}{
		{"output", &scanInfo.Output, "output file path cannot be empty"},
		{"controls-config", &scanInfo.ControlsInputs, "--controls-config needs a file path"},
		{"exceptions", &scanInfo.UseExceptions, "--exceptions needs a file path"},
		{"use-artifacts-from", &scanInfo.UseArtifactsFrom, "--use-artifacts-from needs a directory path"},
		{"custom-rules", &scanInfo.CustomRules, "--custom-rules needs a path"},
		{"file-path", &scanInfo.FilePath, "--file-path needs a file path"},
		{"chart-path", &scanInfo.ChartPath, "--chart-path needs a path"},
	} {
		if scanInfo.ScanType == cautils.ScanTypeImage && (flag.name == "file-path" || flag.name == "chart-path") {
			continue
		}
		if commandFlagChanged(cmd, flag.name) {
			trimmed := strings.TrimSpace(*flag.val)
			if trimmed == "" {
				return errors.New(flag.err)
			}
			*flag.val = trimmed
		} else if *flag.val != "" {
			*flag.val = strings.TrimSpace(*flag.val)
		}
	}

	ApplyDBAgeGatePresence(cmd, scanInfo)
	return nil
}

// validateAttackScenarioViewFlags keeps the first CLI integration explicit:
// it renders one versioned ScenarioReport from a root posture scan. Features
// that still operate on or publish the posture report are rejected instead of
// silently receiving different semantics.
func validateAttackScenarioViewFlags(cmd *cobra.Command, scanInfo *cautils.ScanInfo) error {
	if cmd == nil || cmd.Name() != "scan" {
		return fmt.Errorf("--view=%s is currently supported only by the root 'kubescape scan' command", cautils.AttackScenarioViewType)
	}
	if len(cmd.Flags().Args()) > 0 || len(scanInfo.InputPatterns) > 0 || scanInfo.InMemoryManifest || scanInfo.FilePath != "" || scanInfo.ChartPath != "" {
		return fmt.Errorf("--view=%s currently requires a live root cluster scan; file, directory, stdin, Helm, and Git inputs are not supported", cautils.AttackScenarioViewType)
	}
	for _, format := range strings.Split(scanInfo.Format, ",") {
		switch strings.TrimSpace(format) {
		case printer.PrettyFormat, printer.JsonFormat:
		default:
			return fmt.Errorf("--view=%s currently supports only %s and %s output", cautils.AttackScenarioViewType, printer.PrettyFormat, printer.JsonFormat)
		}
	}

	if scanInfo.Submit.GetBool() {
		return fmt.Errorf("--view=%s cannot be combined with --submit: submission currently publishes a posture report, not ScenarioReport", cautils.AttackScenarioViewType)
	}
	if len(scanInfo.NotifyURLs) > 0 {
		return fmt.Errorf("--view=%s cannot be combined with --notify: notifications currently publish a posture summary, not ScenarioReport", cautils.AttackScenarioViewType)
	}
	if scanInfo.ScanContract != nil {
		return fmt.Errorf("--view=%s does not yet define scan-contract output and gate semantics", cautils.AttackScenarioViewType)
	}
	if scanInfo.UseArtifactsFrom != "" || commandFlagChanged(cmd, "use-artifacts-from") {
		return fmt.Errorf("--use-artifacts-from is not supported with --view=%s because artifact defaults can change policies, control inputs, exceptions, and attack tracks", cautils.AttackScenarioViewType)
	}
	if len(scanInfo.KubeContexts) > 0 {
		return fmt.Errorf("--view=%s does not yet support multi-context fleet scans", cautils.AttackScenarioViewType)
	}
	if scanInfo.DryRun {
		return fmt.Errorf("--view=%s cannot be combined with --dry-run because a dry run does not collect or evaluate evidence", cautils.AttackScenarioViewType)
	}
	if scanInfo.EncryptionEnabled {
		return fmt.Errorf("--view=%s does not yet support the encrypted posture-report envelope", cautils.AttackScenarioViewType)
	}
	if scanInfo.PrintAttackTree || commandFlagChanged(cmd, "print-attack-tree") {
		return fmt.Errorf("--print-attack-tree is a separate posture attack-track view and cannot be combined with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.ShowEvidence || commandFlagChanged(cmd, "show-evidence") {
		return fmt.Errorf("--show-evidence is not supported with --view=%s; use --verbose for bounded scenario reasons", cautils.AttackScenarioViewType)
	}
	if scanInfo.ShowSecrets || commandFlagChanged(cmd, "show-secrets") {
		return fmt.Errorf("--show-secrets is not supported with --view=%s because raw evidence values are never printed", cautils.AttackScenarioViewType)
	}
	if commandFlagChanged(cmd, "format-version") {
		return fmt.Errorf("--format-version is not supported with --view=%s; ScenarioReport carries its own versioned format field", cautils.AttackScenarioViewType)
	}
	if scanInfo.FormatVersion != "" && scanInfo.FormatVersion != "v2" {
		return fmt.Errorf("--view=%s emits a self-versioned ScenarioReport and cannot use posture format version %q", cautils.AttackScenarioViewType, scanInfo.FormatVersion)
	}
	if commandFlagChanged(cmd, "watch") {
		return fmt.Errorf("--watch is not supported with --view=%s because each refresh would need an explicit ScenarioReport diff contract", cautils.AttackScenarioViewType)
	}

	for _, flagName := range []string{
		"min-severity", "max-severity", "severity-threshold", "fail-threshold",
		"compliance-threshold", "fail-coverage-below", "fail-on-degraded-config",
		"baseline", "baseline-fail-on-new", "baseline-severity-threshold", "baseline-granularity",
		"fail-on-kev", "epss-threshold", "only-fixable",
	} {
		if commandFlagChanged(cmd, flagName) {
			return fmt.Errorf("--%s is a result filter or exit gate and is not defined for --view=%s", flagName, cautils.AttackScenarioViewType)
		}
	}
	for _, flagName := range []string{
		"include-controls", "skip-controls", "exclude-controls", "include-namespaces", "exclude-namespaces", "exceptions", "audit-exceptions", "omit-raw-resources",
	} {
		if commandFlagChanged(cmd, flagName) {
			return fmt.Errorf("--%s changes posture collection or report semantics and is not supported with --view=%s", flagName, cautils.AttackScenarioViewType)
		}
	}
	for _, filter := range []struct {
		name  string
		value string
	}{
		{name: "include-kinds", value: scanInfo.IncludeKinds},
		{name: "exclude-kinds", value: scanInfo.ExcludeKinds},
		{name: "label-selector", value: scanInfo.LabelSelector},
	} {
		if filter.value != "" || commandFlagChanged(cmd, filter.name) {
			return fmt.Errorf("--%s changes posture collection semantics and is not supported with --view=%s", filter.name, cautils.AttackScenarioViewType)
		}
	}
	if scanInfo.IncludeNamespaces != "" {
		return fmt.Errorf("--include-namespaces changes posture collection semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.ExcludedNamespaces != "" {
		return fmt.Errorf("--exclude-namespaces changes posture collection semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.IncludeControls != "" {
		return fmt.Errorf("--include-controls changes posture collection semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.SkipControls != "" {
		return fmt.Errorf("--skip-controls changes posture collection semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if len(scanInfo.ExcludeControls) > 0 {
		return fmt.Errorf("--exclude-controls changes posture collection semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.UseExceptions != "" {
		return fmt.Errorf("--exceptions changes posture result semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.AuditExceptions {
		return fmt.Errorf("--audit-exceptions changes posture report semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.HonorInlineExceptions.GetBool() || commandFlagChanged(cmd, "honor-inline-exceptions") {
		return fmt.Errorf("--honor-inline-exceptions changes posture result semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	if scanInfo.OmitRawResources {
		return fmt.Errorf("--omit-raw-resources changes posture report semantics and is not supported with --view=%s", cautils.AttackScenarioViewType)
	}
	return nil
}

// validateEPSSThreshold returns an error wrapping ErrBadThreshold when
// --epss-threshold is NaN or outside [0, 1]. EPSS is a probability, so a
// larger value could never fail a scan.
func validateEPSSThreshold(threshold float64) error {
	if math.IsNaN(threshold) || threshold < 0 || threshold > 1 {
		return fmt.Errorf("%w: --epss-threshold must be between 0 and 1, got %v", ErrBadThreshold, threshold)
	}
	return nil
}

// validateImageRiskGateScope rejects an exploitability gate on a scan that
// evaluates no images, where it would otherwise pass silently. A dry run stops
// after the RBAC preflight, so it never scans images even with --scan-images.
func validateImageRiskGateScope(scanInfo *cautils.ScanInfo) error {
	if scanInfo.DryRun {
		if scanInfo.FailOnKEV {
			return fmt.Errorf("--fail-on-kev cannot be used with --dry-run: a dry run does not scan images")
		}
		if scanInfo.EPSSThreshold > 0 {
			return fmt.Errorf("--epss-threshold cannot be used with --dry-run: a dry run does not scan images")
		}
	}
	if scanInfo.ScanImages || scanInfo.ScanType == cautils.ScanTypeImage {
		return nil
	}
	if scanInfo.FailOnKEV {
		return fmt.Errorf("--fail-on-kev evaluates image vulnerabilities: use 'kubescape scan image' or add --scan-images")
	}
	if scanInfo.EPSSThreshold > 0 {
		return fmt.Errorf("--epss-threshold evaluates image vulnerabilities: use 'kubescape scan image' or add --scan-images")
	}
	return nil
}

// ApplyDBAgeGatePresence records whether the DB age-gate flags were explicitly
// passed (even false/zero) so explicit CLI values win over KS_* environment
// fallbacks in ResolveDBAgeGate. It runs inside ValidateCommonScanFlags, which
// every scan subcommand invokes, and is a no-op when the flags are not
// registered on the command (e.g. unit tests with bare commands).
func ApplyDBAgeGatePresence(cmd *cobra.Command, scanInfo *cautils.ScanInfo) {
	if flag := cmd.Flags().Lookup("fail-on-stale-db"); flag != nil {
		scanInfo.FailOnStaleDBSet = flag.Changed
	} else if flag := cmd.InheritedFlags().Lookup("fail-on-stale-db"); flag != nil {
		scanInfo.FailOnStaleDBSet = flag.Changed
	}
	if flag := cmd.Flags().Lookup("max-db-age"); flag != nil {
		scanInfo.MaxDBAgeSet = flag.Changed
	} else if flag := cmd.InheritedFlags().Lookup("max-db-age"); flag != nil {
		scanInfo.MaxDBAgeSet = flag.Changed
	}
}

func commandFlagChanged(cmd *cobra.Command, name string) bool {
	if cmd == nil {
		return false
	}
	if f := cmd.Flags().Lookup(name); f != nil {
		return f.Changed
	}
	if f := cmd.InheritedFlags().Lookup(name); f != nil {
		return f.Changed
	}
	return false
}

func ValidateExcludeControls(scanInfo *cautils.ScanInfo) error {
	for _, control := range scanInfo.ExcludeControls {
		if strings.TrimSpace(control) == "" {
			return fmt.Errorf("--exclude-controls contains an empty control identifier")
		}
	}
	return nil
}

// ValidateControlFilters rejects empty or whitespace-only control identifiers in --include-controls and --skip-controls.
func ValidateControlFilters(scanInfo *cautils.ScanInfo) error {
	for _, selection := range []struct {
		flag  string
		value string
	}{
		{"--include-controls", scanInfo.IncludeControls},
		{"--skip-controls", scanInfo.SkipControls},
	} {
		if selection.value == "" {
			continue
		}
		for _, token := range strings.Split(selection.value, ",") {
			if strings.TrimSpace(token) == "" {
				return fmt.Errorf("%s contains an empty control identifier", selection.flag)
			}
		}
	}
	return nil
}

// ValidateExcludePaths fails the command on a malformed pattern before any resource is collected.
func ValidateExcludePaths(scanInfo *cautils.ScanInfo) error {
	if err := cautils.ValidateCommandLinePatterns(scanInfo.ExcludePaths); err != nil {
		return fmt.Errorf("--exclude-path: %w", err)
	}
	return nil
}

// ValidateKindFilters returns an error when --include-kinds or --exclude-kinds
// contain only whitespace tokens, which would silently discard every resource.
func ValidateKindFilters(scanInfo *cautils.ScanInfo) error {
	if err := validateKindList("--include-kinds", scanInfo.IncludeKinds); err != nil {
		return err
	}
	return validateKindList("--exclude-kinds", scanInfo.ExcludeKinds)
}

func validateKindList(flag, value string) error {
	if value == "" {
		return nil
	}
	for _, k := range strings.Split(value, ",") {
		if strings.TrimSpace(k) != "" {
			return nil
		}
	}
	return fmt.Errorf("%s value %q contains no valid kind names", flag, value)
}

// ValidateNamespaceFilters returns an error when --include-namespaces or --exclude-namespaces
// contain only whitespace or separator tokens, which would silently result in invalid or empty filtering.
func ValidateNamespaceFilters(scanInfo *cautils.ScanInfo) error {
	return ValidateNamespaceFiltersWithCommand(nil, scanInfo)
}

// ValidateNamespaceFiltersWithCommand validates namespace filter flags, rejecting empty or whitespace-only
// values when explicitly set via command flags or scanInfo.
func ValidateNamespaceFiltersWithCommand(cmd *cobra.Command, scanInfo *cautils.ScanInfo) error {
	if err := validateNamespaceList(cmd, "include-namespaces", "--include-namespaces", scanInfo.IncludeNamespaces); err != nil {
		return err
	}
	return validateNamespaceList(cmd, "exclude-namespaces", "--exclude-namespaces", scanInfo.ExcludedNamespaces)
}

func validateNamespaceList(cmd *cobra.Command, flagName, flag, value string) error {
	if value == "" {
		if commandFlagChanged(cmd, flagName) {
			return fmt.Errorf("%s value %q contains no valid namespace names", flag, value)
		}
		return nil
	}
	for _, ns := range strings.Split(value, ",") {
		if strings.TrimSpace(ns) != "" {
			return nil
		}
	}
	return fmt.Errorf("%s value %q contains no valid namespace names", flag, value)
}
