package anonymizer

import (
	"strings"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
)

// controlIdentityTransformer memoizes transformed control identifiers and
// names so every reference to a control receives the same pseudonym or
// ciphertext, including randomized encryption.
type controlIdentityTransformer struct {
	transformer Transformer
	ids         map[string]string
	names       map[string]string
	policies    map[string]string
}

func newControlIdentityTransformer(transformer Transformer) *controlIdentityTransformer {
	return &controlIdentityTransformer{
		transformer: transformer,
		ids:         make(map[string]string),
		names:       make(map[string]string),
		policies:    make(map[string]string),
	}
}

func (t *controlIdentityTransformer) controlID(value string) (string, error) {
	return t.transform(t.ids, "control", value)
}

// requestedControlIDs transforms the control IDs a scan was asked for. A request
// ignores case, so "c-0013" gets the value of the scanned control C-0013.
func (t *controlIdentityTransformer) requestedControlIDs(requested []string, scanned reportsummary.ControlSummaries) ([]string, error) {
	ids := make([]string, len(requested))
	for i, id := range requested {
		ids[i] = id
		if _, ok := scanned[id]; ok {
			continue
		}
		for scannedID := range scanned {
			if strings.EqualFold(scannedID, id) {
				ids[i] = scannedID
				break
			}
		}
	}
	return transformControlIDSlice(ids, t)
}

func (t *controlIdentityTransformer) controlName(value string) (string, error) {
	return t.transform(t.names, "control-name", value)
}

func (t *controlIdentityTransformer) vapPolicyName(value string) (string, error) {
	return t.transform(t.policies, "vap-policy", value)
}

func (t *controlIdentityTransformer) transform(memo map[string]string, prefix, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if transformed, ok := memo[value]; ok {
		return transformed, nil
	}
	transformed, err := t.transformer.Transform(prefix, value)
	if err != nil {
		return "", err
	}
	memo[value] = transformed
	return transformed, nil
}
