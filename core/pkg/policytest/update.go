package policytest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/opaprocessor"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/resources"
)

const (
	expectedFileName = "expected.json"
	dataFileName     = "data.json"
)

// UpdateResult is the outcome of regenerating one case's expected.json.
type UpdateResult struct {
	RuleName string
	CaseName string
	Changed  bool
	Err      error
}

// EvaluateCase runs rule against the case input and returns the responses the
// evaluator produced. It does not read expected.json, so it works for a case
// that does not have one yet.
func EvaluateCase(ctx context.Context, rule RuleUnderTest, c Case) ([]reporthandling.RuleResponse, error) {
	resourcesToScan, err := LoadCaseInput(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("load input: %w", err)
	}

	data, err := LoadCaseData(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("load data: %w", err)
	}

	// A scan hands the configured control inputs to the processor through
	// the session, and the processor passes each rule only the inputs its
	// controlConfigInputs declare. The cloud provider reaches rules as
	// data.dataControlInputs.cloudProvider from the report, where a scan
	// records the provider it detected.
	sessionObj := cautils.NewOPASessionObjMock()
	sessionObj.RegoInputData = data
	sessionObj.Report.ClusterCloudProvider = data.DataControlInputs["cloudProvider"]
	if rule.Rule.RuleLanguage == reporthandling.CELLanguage {
		sessionObj.CELNamespaceContext = make(map[string]workloadinterface.IMetadata)
		for _, resource := range resourcesToScan {
			if resource.GetKind() == "Namespace" && resource.GetApiVersion() == "v1" && resource.GetName() != "" {
				sessionObj.CELNamespaceContext[resource.GetName()] = resource
			}
		}
	}
	proc := opaprocessor.NewOPAProcessor(sessionObj, &resources.RegoDependenciesData{}, "", "", "", false, nil)

	got, err := proc.EvaluateRule(ctx, &rule.Rule, resourcesToScan, rule.Name)
	if err != nil {
		return nil, fmt.Errorf("evaluate rule: %w", err)
	}
	return got, nil
}

// WriteExpected writes responses to the case's expected.json and reports
// whether it rewrote the file. A file the rule already satisfies is left
// untouched: equality here is the same comparison RunRule applies, so a fixture
// that differs only in field order, path order or an omitted empty list is not
// rewritten for cosmetic reasons.
func WriteExpected(c Case, responses []reporthandling.RuleResponse) (bool, error) {
	if responses == nil {
		responses = []reporthandling.RuleResponse{}
	}

	if existing, err := LoadCaseExpected(c.Dir); err == nil && Compare(responses, existing) == "" {
		return false, nil
	}

	encoded, err := json.MarshalIndent(responses, "", "    ")
	if err != nil {
		return false, fmt.Errorf("encode responses: %w", err)
	}
	encoded = append(encoded, '\n')

	path := filepath.Join(c.Dir, expectedFileName)
	if err := os.WriteFile(path, encoded, filePerm); err != nil {
		return false, fmt.Errorf("write %s: %w", expectedFileName, err)
	}
	return true, nil
}

// expectedDestination resolves the expected.json path that updating c writes
// to, following symlinked case directories and files, including dangling
// symlinks. If expected.json does not exist yet, resolving its directory is
// enough to compare destinations.
func expectedDestination(c Case) (string, error) {
	path, err := filepath.Abs(filepath.Join(c.Dir, expectedFileName))
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", expectedFileName, err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("resolve case directory: %w", err)
	}
	resolved, err := resolvePath(filepath.Join(dir, expectedFileName))
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", expectedFileName, err)
	}
	return resolved, nil
}

var (
	lstatPath       = os.Lstat
	readlinkPath    = os.Readlink
	driveWorkingDir = func(volume string) (string, error) {
		return filepath.Abs(volume + ".")
	}
)

// resolvePath walks path components in filesystem order so symlinks in
// directories are followed before a later ".." is applied. Only a missing
// final component is kept so destinations of dangling links can be compared.
func resolvePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(abs)
	resolved := rootForVolume(volume)
	pending := splitPathComponents(abs[len(volume):])
	symlinks := 0
	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		if component == ".." {
			resolved = filepath.Dir(resolved)
			continue
		}

		candidate := filepath.Join(resolved, component)
		info, err := lstatPath(candidate)
		if err != nil {
			if !os.IsNotExist(err) || len(pending) > 0 {
				return "", err
			}
			resolved = candidate
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if len(pending) > 0 && !info.IsDir() {
				return "", fmt.Errorf("%s: not a directory", candidate)
			}
			resolved = candidate
			continue
		}

		symlinks++
		if symlinks > 255 {
			return "", fmt.Errorf("too many levels of symbolic links")
		}
		target, err := readlinkPath(candidate)
		if err != nil {
			return "", err
		}
		targetVol := filepath.VolumeName(target)
		switch {
		case filepath.IsAbs(target):
			resolved = rootForVolume(targetVol)
			pending = append(splitPathComponents(target[len(targetVol):]), pending...)
		case runtime.GOOS == "windows" && targetVol == "" && target != "" && os.IsPathSeparator(target[0]):
			// On Windows, a rooted symlink target (\dir\file) anchors at the
			// root of the link's own volume rather than its parent directory.
			resolved = rootForVolume(filepath.VolumeName(candidate))
			pending = append(splitPathComponents(target), pending...)
		case runtime.GOOS == "windows" && targetVol != "":
			// On Windows, a drive-relative target (C:dir\file) anchors at that
			// drive's current working directory rather than the link's parent.
			driveCwd, err := driveWorkingDir(targetVol)
			if err != nil {
				return "", err
			}
			cwdVol := filepath.VolumeName(driveCwd)
			resolved = rootForVolume(cwdVol)
			components := append(splitPathComponents(driveCwd[len(cwdVol):]), splitPathComponents(target[len(targetVol):])...)
			pending = append(components, pending...)
		default:
			pending = append(splitPathComponents(target), pending...)
		}
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(resolved))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(resolved)), nil
}

func rootForVolume(volume string) string {
	if volume == "" {
		return string(filepath.Separator)
	}
	return volume + string(filepath.Separator)
}

func splitPathComponents(path string) []string {
	if path == "" {
		return nil
	}
	parts := strings.Split(filepath.ToSlash(path), "/")
	components := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		components = append(components, part)
	}
	return components
}

// sameDestination compares resolved destinations. Existing files are compared
// by identity, while missing paths need Windows case folding because the final
// filename spelling is not canonicalized by the filesystem.
func sameDestination(a, b string, aInfo, bInfo os.FileInfo) bool {
	if a == b {
		return true
	}
	if aInfo != nil && bInfo != nil {
		return os.SameFile(aInfo, bInfo)
	}
	return aInfo == nil && bInfo == nil && runtime.GOOS == "windows" && strings.EqualFold(a, b)
}

// CheckUpdateDestinations rejects selected updates that would write to an
// expected.json resolved to by another discovered logical case, either through
// a symlinked path or a hard link. Symlinked case directories are valid for
// read-only policy test runs, but writing through one would overwrite the
// baseline of a case the update did not select. An unrelated case whose
// baseline cannot be resolved does not block filtered updates unless it is
// selected.
func CheckUpdateDestinations(allRules, selectedRules []RuleUnderTest) error {
	selected := make(map[string]bool)
	for _, rule := range selectedRules {
		for _, c := range rule.Cases {
			selected[rule.Name+"/"+c.Name] = true
		}
	}

	type caseDestination struct {
		label       string
		destination string
		info        os.FileInfo
	}
	var cases []caseDestination
	for _, rule := range allRules {
		for _, c := range rule.Cases {
			label := rule.Name + "/" + c.Name
			destination, err := expectedDestination(c)
			if err != nil {
				if selected[label] {
					return fmt.Errorf("case %s: %w", label, err)
				}
				continue
			}
			info, err := os.Stat(destination)
			if err != nil {
				if !os.IsNotExist(err) {
					if selected[label] {
						return fmt.Errorf("case %s: %w", label, err)
					}
					continue
				}
				info = nil
			}
			cases = append(cases, caseDestination{label: label, destination: destination, info: info})
		}
	}

	for _, target := range cases {
		if !selected[target.label] {
			continue
		}
		var sharedWith []string
		for _, other := range cases {
			if other.label == target.label {
				continue
			}
			if sameDestination(target.destination, other.destination, target.info, other.info) {
				sharedWith = append(sharedWith, other.label)
			}
		}
		if len(sharedWith) == 0 {
			continue
		}
		return fmt.Errorf("cannot update case %s: %s is shared with %s; each logical case must have its own %s",
			target.label, target.destination, strings.Join(sharedWith, ", "), expectedFileName)
	}
	return nil
}

// UpdateRule regenerates expected.json for every case under rule.
func UpdateRule(ctx context.Context, rule RuleUnderTest) []UpdateResult {
	results := make([]UpdateResult, 0, len(rule.Cases))
	for _, c := range rule.Cases {
		result := UpdateResult{RuleName: rule.Name, CaseName: c.Name}

		responses, err := EvaluateCase(ctx, rule, c)
		if err != nil {
			result.Err = err
			results = append(results, result)
			continue
		}

		changed, err := WriteExpected(c, responses)
		result.Changed = changed
		result.Err = err
		results = append(results, result)
	}
	return results
}
