package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kubescape/backend/pkg/versioncheck"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	contractv1alpha1 "github.com/kubescape/kubescape/v4/core/pkg/scancontract/v1alpha1"
	reporthandlingapis "github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/spf13/cobra"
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
			normalizedFormat, err := validateContractFormat(outputFormat)
			if err != nil {
				return err
			}

			var validationErr error
			var selected *contractv1alpha1.SelectedContract
			if commandFlagChanged(cmd, "contract") && strings.TrimSpace(contractName) == "" {
				validationErr = errors.New("--contract needs a contract name")
			} else {
				selected, validationErr = contractv1alpha1.LoadFile(args[0], contractv1alpha1.LoadOptions{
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
				if err := writeValidatedContractOutput(args[0], scanInfo.Output, output); err != nil {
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

// afterValidateContractOutputHook is an optional test-only hook invoked after
// anchored output validation succeeds and before atomic replacement runs,
// enabling deterministic parent-directory-swap regression tests.
var afterValidateContractOutputHook func()

func writeValidatedContractOutput(input, outputPath string, data []byte) (err error) {
	anchored, err := cautils.OpenAnchoredOutput(outputPath)
	if err != nil {
		return fmt.Errorf("prepare validation output %q: %w", outputPath, err)
	}
	defer func() {
		if closeErr := anchored.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if err := validateAnchoredContractOutput(input, outputPath, anchored); err != nil {
		return err
	}
	if afterValidateContractOutputHook != nil {
		afterValidateContractOutputHook()
	}
	if err := anchored.WriteAtomically(data, 0o600); err != nil {
		return fmt.Errorf("write validation output: %w", err)
	}
	return nil
}

func validateAnchoredContractOutput(input, output string, anchored *cautils.AnchoredOutput) error {
	destination, err := anchored.Lstat()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect validation output %q: %w", output, err)
	}
	if destination.IsDir() {
		return fmt.Errorf("validation output %q is a directory", output)
	}

	source, srcErr := os.Stat(input)
	if srcErr != nil && !errors.Is(srcErr, os.ErrNotExist) {
		return fmt.Errorf("inspect input contract %q: %w", input, srcErr)
	}

	if destination.Mode()&os.ModeSymlink != 0 {
		// Check whether the symlink resolves to the input contract so callers
		// still receive the specific input-overwrite diagnostic; refuse all
		// destination symlinks regardless.
		if srcErr == nil {
			if target, linkErr := anchored.Readlink(); linkErr == nil {
				resolvedTarget := target
				if !filepath.IsAbs(resolvedTarget) {
					parentDir := filepath.Dir(anchored.Path())
					if resolvedParent, parentErr := filepath.EvalSymlinks(parentDir); parentErr == nil {
						parentDir = resolvedParent
					}
					resolvedTarget = filepath.Join(parentDir, resolvedTarget)
				}
				if targetInfo, targetErr := os.Stat(resolvedTarget); targetErr == nil && os.SameFile(source, targetInfo) {
					return fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
				}
			}
		}
		return fmt.Errorf("refusing to write validation output through symlink %q", output)
	}

	if !destination.Mode().IsRegular() {
		return fmt.Errorf("refusing to write validation output to non-regular file %q", output)
	}

	if errors.Is(srcErr, os.ErrNotExist) {
		// SARIF can report a missing input file to an existing output file.
		return nil
	}
	// Compare file identities so hard links and alternate path spellings are covered.
	if os.SameFile(source, destination) {
		return fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
	}
	return nil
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
							Region:           validateContractSARIFRegion{StartLine: 1},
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
