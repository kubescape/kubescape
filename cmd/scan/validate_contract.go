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
			outputPath, err := normalizeValidateContractOutput(cmd, scanInfo.Output)
			if err != nil {
				return err
			}
			if outputPath != "" {
				if err := validateContractOutput(args[0], outputPath); err != nil {
					return err
				}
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

			if outputPath != "" {
				if err := writeValidateContractOutput(args[0], outputPath, output); err != nil {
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

// normalizeValidateContractOutput normalizes the --output flag once and resolves
// existing parent components (including symlinks) without collapsing parent
// traversals across symlinks or dereferencing a symlink at the final target.
func normalizeValidateContractOutput(cmd *cobra.Command, rawOutput string) (string, error) {
	if !commandFlagChanged(cmd, "output") && rawOutput == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(rawOutput)
	if trimmed == "" {
		return "", errors.New("output file path cannot be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("output file path cannot contain null bytes")
	}
	if trimmed == os.DevNull {
		return os.DevNull, nil
	}
	return resolveValidateContractOutputPath(trimmed)
}

func splitOutputPath(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == filepath.Separator
	})
}

func isOutputPathSeparator(b byte) bool {
	return b == '/' || b == filepath.Separator
}

func resolveValidateContractOutputPath(rawPath string) (string, error) {
	vol := filepath.VolumeName(rawPath)
	var cur string
	if filepath.IsAbs(rawPath) {
		cur = filepath.Clean(vol + string(filepath.Separator))
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve current working directory for validation output: %w", err)
		}
		canonWd, err := filepath.EvalSymlinks(wd)
		if err != nil {
			return "", fmt.Errorf("resolve working directory symlinks for validation output: %w", err)
		}
		cur = canonWd
	}

	segments := splitOutputPath(rawPath[len(vol):])
	if len(segments) == 0 {
		// Root or volume-root path; destination validation rejects it as a directory.
		return cur, nil
	}

	endsWithSep := isOutputPathSeparator(rawPath[len(rawPath)-1])
	lastSeg := segments[len(segments)-1]
	dirOnlyTarget := endsWithSep || lastSeg == "." || lastSeg == ".."

	parentSegs := segments
	var leaf string
	if !dirOnlyTarget {
		parentSegs = segments[:len(segments)-1]
		leaf = lastSeg
	}

	resolvedDir, missingTail, err := resolveOutputParentComponents(cur, parentSegs)
	if err != nil {
		return "", err
	}

	if dirOnlyTarget {
		if len(missingTail) > 0 {
			return "", fmt.Errorf("validation output %q is a directory path, not a file", rawPath)
		}
		info, statErr := os.Stat(resolvedDir)
		if statErr != nil {
			return "", fmt.Errorf("inspect validation output %q: %w", rawPath, statErr)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("validation output %q is not a directory", rawPath)
		}
		return resolvedDir, nil
	}

	parts := make([]string, 0, 1+len(missingTail)+1)
	parts = append(parts, resolvedDir)
	parts = append(parts, missingTail...)
	parts = append(parts, leaf)
	return filepath.Join(parts...), nil
}

func resolveOutputParentComponents(cur string, segments []string) (string, []string, error) {
	var missingTail []string
	for _, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(missingTail) > 0 {
				missingTail = missingTail[:len(missingTail)-1]
				continue
			}
			fi, err := os.Stat(cur)
			if err != nil {
				return "", nil, fmt.Errorf("inspect validation output parent %q: %w", cur, err)
			}
			if !fi.IsDir() {
				return "", nil, fmt.Errorf("validation output parent %q is not a directory", cur)
			}
			cur = filepath.Dir(cur)
			continue
		}
		if len(missingTail) > 0 {
			missingTail = append(missingTail, seg)
			continue
		}

		next := filepath.Join(cur, seg)
		fi, err := os.Lstat(next)
		if os.IsNotExist(err) {
			missingTail = append(missingTail, seg)
			continue
		}
		if err != nil {
			return "", nil, fmt.Errorf("inspect validation output parent %q: %w", next, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, evalErr := filepath.EvalSymlinks(next)
			if evalErr != nil {
				return "", nil, fmt.Errorf("resolve symbolic link in validation output parent %q: %w", next, evalErr)
			}
			targetInfo, statErr := os.Stat(resolved)
			if statErr != nil {
				return "", nil, fmt.Errorf("inspect validation output parent %q: %w", next, statErr)
			}
			if !targetInfo.IsDir() {
				return "", nil, fmt.Errorf("validation output parent %q is not a directory", next)
			}
			cur = resolved
			continue
		}
		if !fi.IsDir() {
			return "", nil, fmt.Errorf("validation output parent %q is not a directory", next)
		}
		cur = next
	}
	if canonical, err := filepath.EvalSymlinks(cur); err == nil {
		cur = canonical
	}
	return cur, missingTail, nil
}

func validateContractOutput(input, output string) error {
	if output == "" {
		return errors.New("output file path cannot be empty")
	}
	if output == os.DevNull {
		return nil
	}
	linfo, lerr := os.Lstat(output)
	if lerr != nil && !os.IsNotExist(lerr) {
		return fmt.Errorf("inspect validation output %q: %w", output, lerr)
	}
	if destination, statErr := os.Stat(output); statErr == nil {
		source, srcErr := os.Stat(input)
		if srcErr == nil {
			// Compare file identities so symlinks, hard links, and alternate path spellings are covered.
			if os.SameFile(source, destination) {
				return fmt.Errorf("validation output %q would overwrite input contract %q; choose a different output file", output, input)
			}
		} else if !os.IsNotExist(srcErr) {
			return fmt.Errorf("inspect input contract %q: %w", input, srcErr)
		}
	}
	if lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write validation output to symbolic link %q", output)
		}
		if linfo.IsDir() {
			return fmt.Errorf("validation output %q is a directory, not a file", output)
		}
		if !linfo.Mode().IsRegular() {
			return fmt.Errorf("validation output %q is not a regular file", output)
		}
	}
	return nil
}

func writeValidateContractOutput(input, outputPath string, data []byte) error {
	if err := validateContractOutput(input, outputPath); err != nil {
		return err
	}
	if outputPath == os.DevNull {
		return nil
	}
	if err := cautils.WriteFileAtomically(outputPath, data, 0o600); err != nil {
		return fmt.Errorf("write validation output: %w", err)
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
