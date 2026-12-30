package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	contractv1alpha1 "github.com/kubescape/kubescape/v4/core/pkg/scancontract/v1alpha1"
	reporthandlingapis "github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const (
	validateContractFormatText  = "text"
	validateContractFormatJSON  = "json"
	validateContractFormatSARIF = "sarif"
)

var validateContractSupportedFormats = []string{
	validateContractFormatText,
	validateContractFormatJSON,
	validateContractFormatSARIF,
}

func validateContractFormat(outputFormat string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(outputFormat))
	supported := strings.Join(validateContractSupportedFormats, ", ")
	if trimmed == "" {
		return "", fmt.Errorf("format cannot be empty, supported formats: %s", supported)
	}
	if !slices.Contains(validateContractSupportedFormats, trimmed) {
		return "", fmt.Errorf("unsupported format %q, supported: %s", outputFormat, supported)
	}
	return trimmed, nil
}

func getValidateContractCmd(scanInfo *cautils.ScanInfo) *cobra.Command {
	var contractName string
	var outputFormat string

	cmd := &cobra.Command{
		Use:   "validate-contract <file>",
		Short: "Validate and select a repository scan contract without running a scan",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (commandFlagChanged(cmd, "output") || scanInfo.Output != "") && strings.TrimSpace(scanInfo.Output) == "" {
				return errors.New("output file path cannot be empty")
			}

			normalizedFormat, err := validateContractFormat(outputFormat)
			if err != nil {
				return err
			}

			var validationErr error
			var selected *contractv1alpha1.SelectedContract
			var inputInfo os.FileInfo
			if commandFlagChanged(cmd, "contract") && strings.TrimSpace(contractName) == "" {
				validationErr = errors.New("--contract needs a contract name")
			} else {
				selected, inputInfo, validationErr = contractv1alpha1.LoadFileWithInfo(args[0], contractv1alpha1.LoadOptions{
					ContractName:        contractName,
					RunningVersion:      versioncheck.BuildNumber,
					SupportedFormats:    shared.ScanFormats,
					SupportedSeverities: reporthandlingapis.GetSupportedSeverities(),
				})
			}
			if validationErr != nil && normalizedFormat != validateContractFormatSARIF {
				return validationErr
			}

			var output []byte
			switch normalizedFormat {
			case validateContractFormatText:
				output = []byte(fmt.Sprintf("Scan contract %q is valid\nSelected contract: %s\nContract digest: %s\n", selected.Metadata.Name, selected.ContractName, selected.ContractDigest))
			case validateContractFormatJSON:
				output, err = json.MarshalIndent(selected, "", "  ")
				if err != nil {
					return fmt.Errorf("encode validated contract: %w", err)
				}
				output = append(output, '\n')
			case validateContractFormatSARIF:
				output, err = validateContractSARIF(args[0], selected, validationErr)
				if err != nil {
					return err
				}
			}

			if scanInfo.Output != "" {
				if err := writeValidatedContractOutput(args[0], inputInfo, scanInfo.Output, output); err != nil {
					return err
				}
				if normalizedFormat == validateContractFormatSARIF && validationErr != nil {
					cmd.SilenceUsage = true
					cmd.SilenceErrors = true
					return validationErr
				}
				return nil
			}
			if _, err = cmd.OutOrStdout().Write(output); err != nil {
				return err
			}
			if normalizedFormat == validateContractFormatSARIF && validationErr != nil {
				cmd.SilenceUsage = true
				cmd.SilenceErrors = true
				return validationErr
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&contractName, "contract", "", "Named contract to validate; defaults to spec.defaultContract")
	cmd.Flags().StringVarP(&outputFormat, "format", "f", "text", `Output format. Supported: "text", "json", "sarif"`)
	cmd.Example = strings.Join([]string{
		"  kubescape scan validate-contract kubescape.yaml",
		"  kubescape scan validate-contract kubescape.yaml --contract ci --format json",
		"  kubescape scan validate-contract kubescape.yaml --format sarif",
	}, "\n")
	return cmd
}

// Test-only hooks invoked before anchored output validation and between
// validation and atomic replacement, enabling deterministic parent-directory
// rename/swap regression tests.
var (
	beforeValidateContractOutputHook func()
	afterValidateContractOutputHook  func()
)

func writeValidatedContractOutput(input string, inputInfo os.FileInfo, outputPath string, data []byte) (err error) {
	if handled, nullErr := tryWritePlatformNullDevice(outputPath, data); handled || nullErr != nil {
		return nullErr
	}

	var initialInputStatErr error
	if inputInfo == nil {
		if fi, statErr := os.Stat(input); statErr == nil {
			inputInfo = fi
		} else {
			initialInputStatErr = statErr
		}
	}

	anchored, err := cautils.OpenAnchoredOutput(outputPath)
	if err != nil {
		return fmt.Errorf("prepare validation output %q: %w", outputPath, err)
	}
	defer func() {
		if closeErr := anchored.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if beforeValidateContractOutputHook != nil {
		beforeValidateContractOutputHook()
	}
	isNullDevice, destinationExists, err := validateAnchoredContractOutput(input, inputInfo, initialInputStatErr, outputPath, anchored)
	if err != nil {
		return err
	}
	if afterValidateContractOutputHook != nil {
		afterValidateContractOutputHook()
	}
	if isNullDevice {
		return writeAnchoredNullDevice(anchored, data)
	}
	if destinationExists {
		err = anchored.WriteAtomically(data, 0o600)
	} else {
		err = anchored.WriteAtomicallyIfNotExists(data, 0o600)
	}
	if err != nil {
		return fmt.Errorf("write validation output: %w", err)
	}
	return nil
}

func validateAnchoredContractOutput(input string, inputInfo os.FileInfo, initialInputStatErr error, output string, anchored *cautils.AnchoredOutput) (bool, bool, error) {
	destination, err := anchored.Lstat()
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("inspect validation output %q: %w", output, err)
	}
	if destination.IsDir() {
		return false, false, fmt.Errorf("validation output %q is a directory", output)
	}

	currentInputInfo, currentStatErr := os.Stat(input)

	if destination.Mode()&os.ModeSymlink != 0 {
		// Check whether the symlink resolves to the loaded or current input file
		// identity so callers still receive the specific input-overwrite diagnostic;
		// refuse all destination symlinks regardless.
		if target, linkErr := anchored.Readlink(); linkErr == nil {
			if targetInfo, statErr := statAnchoredSymlinkTarget(anchored, target); statErr == nil {
				if (inputInfo != nil && os.SameFile(inputInfo, targetInfo)) || (currentStatErr == nil && os.SameFile(currentInputInfo, targetInfo)) {
					return false, false, fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
				}
			}
		}
		return false, false, fmt.Errorf("refusing to write validation output through symlink %q", output)
	}

	if inputInfo != nil && os.SameFile(inputInfo, destination) {
		return false, false, fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
	}
	if currentStatErr == nil && os.SameFile(currentInputInfo, destination) {
		return false, false, fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
	}

	if isAnchoredNullDevice(destination) {
		return true, true, nil
	}

	if !destination.Mode().IsRegular() {
		return false, false, fmt.Errorf("refusing to write validation output to non-regular file %q", output)
	}

	if (currentStatErr != nil && !errors.Is(currentStatErr, os.ErrNotExist)) ||
		(inputInfo == nil && initialInputStatErr != nil && !errors.Is(initialInputStatErr, os.ErrNotExist)) {
		statErr := currentStatErr
		if statErr == nil || errors.Is(statErr, os.ErrNotExist) {
			statErr = initialInputStatErr
		}
		return false, false, fmt.Errorf("cannot verify whether validation output %q would overwrite input contract %q: %w", output, input, statErr)
	}

	// Preserve os.WriteFile semantics for existing regular destinations:
	// require write access on the destination file itself (without truncating)
	// so atomic temp-file rename cannot overwrite a read-only file using only
	// parent-directory permissions.
	writable, openErr := anchored.OpenWriteOnly()
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("open validation output %q for writing: %w", output, openErr)
	}
	openedInfo, statErr := writable.Stat()
	_ = writable.Close()
	if statErr != nil {
		return false, false, fmt.Errorf("inspect validation output %q: %w", output, statErr)
	}
	if !openedInfo.Mode().IsRegular() {
		return false, false, fmt.Errorf("refusing to write validation output to non-regular file %q", output)
	}
	if inputInfo != nil && os.SameFile(inputInfo, openedInfo) {
		return false, false, fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
	}
	if currentStatErr == nil && os.SameFile(currentInputInfo, openedInfo) {
		return false, false, fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
	}

	return false, true, nil
}

func statAnchoredSymlinkTarget(anchored *cautils.AnchoredOutput, target string) (os.FileInfo, error) {
	if !filepath.IsAbs(target) {
		if info, err := anchored.StatTarget(target); err == nil {
			return info, nil
		}
		// Fallback for relative symlinks escaping the anchored root: resolve
		// against the un-cleaned parent path so symlink/.. segments still follow
		// filesystem resolution.
		parentDir := anchored.Parent()
		if resolvedParent, parentErr := filepath.EvalSymlinks(parentDir); parentErr == nil {
			parentDir = resolvedParent
		}
		target = parentDir + string(os.PathSeparator) + target
	}
	return os.Stat(target)
}

type validateContractSARIFReport struct {
	Version string                     `json:"version"`
	Schema  string                     `json:"$schema"`
	Runs    []validateContractSARIFRun `json:"runs"`
}

type validateContractSARIFRun struct {
	Tool        validateContractSARIFTool         `json:"tool"`
	Invocations []validateContractSARIFInvocation `json:"invocations"`
	Artifacts   []validateContractSARIFArtifact   `json:"artifacts,omitempty"`
	Results     []validateContractSARIFResult     `json:"results"`
}

type validateContractSARIFTool struct {
	Driver validateContractSARIFDriver `json:"driver"`
}

type validateContractSARIFDriver struct {
	Name            string                      `json:"name"`
	InformationURI  string                      `json:"informationUri,omitempty"`
	SemanticVersion string                      `json:"semanticVersion,omitempty"`
	Rules           []validateContractSARIFRule `json:"rules"`
}

type validateContractSARIFRule struct {
	ID               string                       `json:"id"`
	Name             string                       `json:"name"`
	ShortDescription validateContractSARIFMessage `json:"shortDescription"`
	FullDescription  validateContractSARIFMessage `json:"fullDescription"`
	HelpURI          string                       `json:"helpUri,omitempty"`
}

type validateContractSARIFInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
	ExitCode            int  `json:"exitCode"`
}

type validateContractSARIFArtifact struct {
	Location validateContractSARIFArtifactLocation `json:"location"`
}

type validateContractSARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type validateContractSARIFResult struct {
	RuleID    string                          `json:"ruleId"`
	Level     string                          `json:"level"`
	Message   validateContractSARIFMessage    `json:"message"`
	Locations []validateContractSARIFLocation `json:"locations,omitempty"`
}

type validateContractSARIFLocation struct {
	PhysicalLocation validateContractSARIFPhysicalLocation `json:"physicalLocation"`
}

type validateContractSARIFPhysicalLocation struct {
	ArtifactLocation validateContractSARIFArtifactLocation `json:"artifactLocation"`
	Region           validateContractSARIFRegion           `json:"region,omitempty"`
}

type validateContractSARIFRegion struct {
	StartLine int `json:"startLine,omitempty"`
}

type validateContractSARIFMessage struct {
	Text string `json:"text"`
}

func validateContractSARIF(path string, selected *contractv1alpha1.SelectedContract, validationErr error) ([]byte, error) {
	report := validateContractSARIFReport{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []validateContractSARIFRun{
			{
				Tool: validateContractSARIFTool{
					Driver: validateContractSARIFDriver{
						Name:           "Kubescape",
						InformationURI: "https://kubescape.io",
						Rules:          validateContractSARIFRules(),
					},
				},
				Invocations: []validateContractSARIFInvocation{
					{
						ExecutionSuccessful: validationErr == nil,
						ExitCode:            validateContractSARIFExitCode(validationErr),
					},
				},
				Artifacts: []validateContractSARIFArtifact{
					{Location: validateContractSARIFArtifactLocation{URI: validateContractArtifactURI(path)}},
				},
				Results: validateContractSARIFResults(path, validationErr),
			},
		},
	}
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode validate-contract SARIF: %w", err)
	}
	return append(out, '\n'), nil
}

func validateContractSARIFRules() []validateContractSARIFRule {
	return []validateContractSARIFRule{
		{
			ID:               "kubescape.scan-contract.valid",
			Name:             "Scan contract validation",
			ShortDescription: validateContractSARIFMessage{Text: "Validate a Kubescape scan contract"},
			FullDescription:  validateContractSARIFMessage{Text: "Checks that a repository scan contract is syntactically valid and compatible with this Kubescape version."},
		},
	}
}

func validateContractSARIFLine(err error) int {
	// yaml.v3 exposes typed decode lines in TypeError.Errors, but parser
	// syntax errors are ordinary wrapped errors with a "yaml: line N:" prefix.
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
		if line := parseYAMLDiagnosticLine(typeErr.Errors[0]); line > 0 {
			return line
		}
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if line := parseYAMLDiagnosticLine(cause.Error()); line > 0 {
			return line
		}
	}
	return 1
}

func parseYAMLDiagnosticLine(diagnostic string) int {
	diagnostic = strings.TrimPrefix(diagnostic, "yaml: ")
	linePrefix, hasLine := strings.CutPrefix(diagnostic, "line ")
	lineText, _, hasColon := strings.Cut(linePrefix, ":")
	line, err := strconv.Atoi(lineText)
	if !hasLine || !hasColon || err != nil || line < 1 {
		return 0
	}
	return line
}

func validateContractSARIFResults(path string, validationErr error) []validateContractSARIFResult {
	if validationErr != nil {
		return []validateContractSARIFResult{
			{
				RuleID:  "kubescape.scan-contract.valid",
				Level:   "error",
				Message: validateContractSARIFMessage{Text: validationErr.Error()},
				Locations: []validateContractSARIFLocation{
					{
						PhysicalLocation: validateContractSARIFPhysicalLocation{
							ArtifactLocation: validateContractSARIFArtifactLocation{URI: validateContractArtifactURI(path)},
							Region:           validateContractSARIFRegion{StartLine: validateContractSARIFLine(validationErr)},
						},
					},
				},
			},
		}
	}
	return []validateContractSARIFResult{}
}

func validateContractSARIFExitCode(validationErr error) int {
	if validationErr != nil {
		return 1
	}
	return 0
}

func validateContractArtifactURI(path string) string {
	if path == "" {
		return ""
	}
	if source := safeScanContractSource(path); source != "external" {
		path = source
	} else if resolved, err := resolvePath(path); err == nil {
		path = resolved
	}
	uri := url.URL{Path: filepath.ToSlash(path)}
	if filepath.IsAbs(path) {
		uri.Scheme = "file"
		if !strings.HasPrefix(uri.Path, "/") {
			uri.Path = "/" + uri.Path
		}
	}
	return uri.String()
}
