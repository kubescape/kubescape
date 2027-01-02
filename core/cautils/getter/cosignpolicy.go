package getter

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const cosignPolicyFile = "KUBESCAPE_COSIGN_POLICY_FILE"

// cosignPolicyInputs are the inputs that a configured policy owns.
var cosignPolicyInputs = []string{
	"cosignRekorURL",
	"cosignRequireTransparencyLog",
	"trustedCosignIdentities",
	"trustedCosignPublicKeys",
}

// CosignPolicyInputs returns the names of the inputs that ApplyCosignPolicy
// takes from the configured policy, also those the policy does not set. There
// are none when no policy is configured.
func CosignPolicyInputs() []string {
	if _, set := os.LookupEnv(cosignPolicyFile); !set {
		return nil
	}
	return slices.Clone(cosignPolicyInputs)
}

// ApplyCosignPolicy runs after source selection and fallback, before rules
// filter their declared inputs. A configured policy owns the entire group:
// inheriting even an omitted setting could change who or what is trusted.
func ApplyCosignPolicy(inputs map[string][]string) (map[string][]string, error) {
	effective, _, err := ApplyCosignPolicyWithDigest(inputs)
	return effective, err
}

// ApplyCosignPolicyWithDigest hashes the same bytes it decodes. The digest
// is empty when no operator policy is configured.
func ApplyCosignPolicyWithDigest(inputs map[string][]string) (map[string][]string, string, error) {
	path, set := os.LookupEnv(cosignPolicyFile)
	if !set {
		return inputs, "", nil
	}
	if !filepath.IsAbs(path) {
		return nil, "", errors.New(cosignPolicyFile + " requires an absolute path")
	}
	raw, err := readPolicyFile(path)
	if err != nil {
		return nil, "", errors.New(cosignPolicyFile + ": cannot read or decode signature policy")
	}
	policy, err := decodeControlsInputs(raw)
	if err != nil {
		// Don't expose a server-local path or file contents to MCP callers.
		return nil, "", errors.New(cosignPolicyFile + ": cannot read or decode signature policy")
	}
	if err := validateCosignPolicy(policy); err != nil {
		return nil, "", fmt.Errorf("%s: %w", cosignPolicyFile, err)
	}
	// Inputs may be shared across requests. Never edit the getter's map.
	effective := maps.Clone(inputs)
	if effective == nil {
		return policy, contentDigest(raw), nil
	}
	for _, name := range cosignPolicyInputs {
		delete(effective, name)
	}
	maps.Copy(effective, policy)
	return effective, contentDigest(raw), nil
}

func validateCosignPolicy(policy map[string][]string) error {
	for name, values := range policy {
		switch name {
		case "trustedCosignPublicKeys", "trustedCosignIdentities":
			for _, value := range values {
				if strings.TrimSpace(value) == "" {
					return errors.New("empty signer entry")
				}
			}
		case "cosignRequireTransparencyLog":
			if len(values) != 1 || (values[0] != "true" && values[0] != "false") {
				return errors.New("cosignRequireTransparencyLog requires one true or false value")
			}
		case "cosignRekorURL":
			if len(values) != 1 {
				return errors.New("cosignRekorURL requires one URL")
			}
			u, err := url.Parse(values[0])
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return errors.New("cosignRekorURL requires an HTTPS endpoint without credentials, query or fragment")
			}
		default:
			return errors.New("unknown signature policy input")
		}
	}
	if len(policy["trustedCosignPublicKeys"])+len(policy["trustedCosignIdentities"]) == 0 {
		return errors.New("configure trustedCosignPublicKeys or trustedCosignIdentities")
	}
	return nil
}
