package v1alpha1

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"gopkg.in/yaml.v3"
)

// maxContractBytes is the maximum allowed size for scan contract files (32 MiB),
// matching cautils.DefaultMaxFileSize to prevent uncontrolled resource consumption
// from oversized inputs or decompression bombs (CWE-400).
const maxContractBytes int64 = 32 * 1024 * 1024

var (
	ErrContractNotRegular = errors.New("scan contract is not a regular file")
	ErrContractTooLarge   = errors.New("scan contract exceeds maximum size limit")
)

// openContractFile opens path for reading and rejects non-regular files (such as FIFOs,
// device nodes, or directories). O_NONBLOCK ensures that opening a FIFO without a writer
// fails or returns immediately rather than blocking the process indefinitely.
// Preserve the path so a symlink followed by .. is resolved by the filesystem.
func openContractFile(path string) (*os.File, os.FileInfo, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, nil, fmt.Errorf("%q is a directory, not a file", path)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, nil, fmt.Errorf("%w: %q", ErrContractNotRegular, path)
	}
	return file, info, nil
}

// readContractFileWithInfo returns the contents of the scan contract at path
// alongside the os.FileInfo captured from the opened file handle. It bounds the
// read to at most maxContractBytes+1 bytes (32 MiB + 1 byte) for overflow
// detection, rejecting files that exceed the limit.
func readContractFileWithInfo(path string) ([]byte, os.FileInfo, error) {
	file, info, err := openContractFile(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	if info.Size() > maxContractBytes {
		return nil, info, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrContractTooLarge, path, maxContractBytes)
	}

	data, err := io.ReadAll(io.LimitReader(file, maxContractBytes+1))
	if err != nil {
		return nil, info, err
	}
	if int64(len(data)) > maxContractBytes {
		return nil, info, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrContractTooLarge, path, maxContractBytes)
	}
	return data, info, nil
}

type LoadOptions struct {
	ContractName        string
	RunningVersion      string
	SupportedFormats    []string
	SupportedSeverities []string
}

func LoadFile(path string, options LoadOptions) (*SelectedContract, error) {
	selected, _, err := LoadFileWithInfo(path, options)
	return selected, err
}

// LoadFileWithInfo loads and validates the scan contract at path, also returning
// the os.FileInfo captured from the opened file handle when available (including
// when validation of an existing regular file fails).
func LoadFileWithInfo(path string, options LoadOptions) (*SelectedContract, os.FileInfo, error) {
	contents, info, err := readContractFileWithInfo(path)
	if err != nil {
		return nil, info, fmt.Errorf("read scan contract: %w", err)
	}
	selected, err := Load(contents, options)
	if err != nil {
		return nil, info, fmt.Errorf("validate scan contract %q: %w", path, err)
	}
	return selected, info, nil
}

func Load(contents []byte, options LoadOptions) (*SelectedContract, error) {
	if len(bytes.TrimSpace(contents)) == 0 {
		return nil, errors.New("contract document is empty")
	}

	var envelope struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Spec       struct {
			MinimumKubescapeVersion string `yaml:"minimumKubescapeVersion"`
			// Leave duplicate field checks to strict decoding after version validation.
			Fields map[string]yaml.Node `yaml:",inline"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(contents, &envelope); err != nil {
		return nil, fmt.Errorf("decode version envelope: %w", err)
	}
	if err := validateVersionEnvelope(envelope.APIVersion, envelope.Kind, envelope.Spec.MinimumKubescapeVersion, options.RunningVersion); err != nil {
		return nil, err
	}

	decoder := yaml.NewDecoder(bytes.NewReader(contents))
	decoder.KnownFields(true)
	var document Document
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("strictly decode %s %s: %w", APIVersion, Kind, err)
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("contract file must contain exactly one YAML document")
		}
		return nil, fmt.Errorf("decode trailing YAML document: %w", err)
	}

	contracts := envelope.Spec.Fields["contracts"]
	if err := checkContractKeys(&contracts, make(map[*yaml.Node]bool)); err != nil {
		return nil, err
	}
	if err := validateDocument(&document, options); err != nil {
		return nil, err
	}

	// Decoding into map[string]Contract turns both null and {} into Contract{}.
	// Read the effective entries as nodes so YAML merges still honor overrides.
	var entries map[string]yaml.Node
	if err := contracts.Decode(&entries); err != nil {
		return nil, fmt.Errorf("decode spec.contracts: %w", err)
	}
	for name, entry := range entries {
		if entry.ShortTag() == "!!null" {
			return nil, fmt.Errorf("spec.contracts.%s cannot be null", name)
		}
	}

	contractName := options.ContractName
	if contractName == "" {
		contractName = document.Spec.DefaultContract
	}
	if contractName == "" {
		return nil, errors.New("no contract selected: pass --contract or set spec.defaultContract")
	}
	contract, ok := document.Spec.Contracts[contractName]
	if !ok {
		return nil, fmt.Errorf("contract %q does not exist", contractName)
	}

	selected := &SelectedContract{
		APIVersion:              document.APIVersion,
		Kind:                    document.Kind,
		Metadata:                document.Metadata,
		MinimumKubescapeVersion: document.Spec.MinimumKubescapeVersion,
		ContractName:            contractName,
		Contract:                contract,
		DigestSchema:            DigestSchema,
	}
	digest, err := Digest(selected)
	if err != nil {
		return nil, err
	}
	selected.ContractDigest = digest
	return selected, nil
}

// yaml.v3 compares keys before resolving aliases. By the time we validate the
// decoded map, a repeated name has already overwritten the earlier contract.
func checkContractKeys(contracts *yaml.Node, visited map[*yaml.Node]bool) error {
	if contracts.Kind == yaml.AliasNode {
		contracts = contracts.Alias
	}
	if visited[contracts] {
		return nil
	}
	visited[contracts] = true
	if contracts.Kind == yaml.SequenceNode {
		for _, source := range contracts.Content {
			if err := checkContractKeys(source, visited); err != nil {
				return err
			}
		}
		return nil
	}
	if contracts.Kind != yaml.MappingNode {
		return nil
	}
	seen := make(map[string]int, len(contracts.Content)/2)
	for i := 0; i < len(contracts.Content); i += 2 {
		key := contracts.Content[i]
		// Each merge source has its own keys. Local overrides are valid.
		if key.Kind == yaml.ScalarNode && key.Value == "<<" &&
			(key.Tag == "" || key.Tag == "!" || key.ShortTag() == "!!merge") {
			if err := checkContractKeys(contracts.Content[i+1], visited); err != nil {
				return err
			}
			continue
		}
		var decoded *string
		if err := key.Decode(&decoded); err != nil {
			return fmt.Errorf("decode contract name at line %d: %w", key.Line, err)
		}
		if decoded == nil {
			continue // yaml.v3 skips null keys when decoding a map keyed by strings.
		}
		name := *decoded
		if line, ok := seen[name]; ok {
			return fmt.Errorf("line %d: mapping key %q already defined at line %d", key.Line, name, line)
		}
		seen[name] = key.Line
	}
	return nil
}
