package anonymizer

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
