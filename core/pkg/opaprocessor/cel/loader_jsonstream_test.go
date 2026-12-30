package cel

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func jsonVAP(name string) string {
	return fmt.Sprintf(`{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","metadata":{"name":%q},"spec":{"validations":[{"expression":"true"}]}}`, name)
}

func yamlVAP(name string) string {
	return fmt.Sprintf("apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: %s\nspec:\n  validations:\n    - expression: \"true\"\n", name)
}

func policyNames(docs []VAPDocument) []string {
	names := make([]string, 0, len(docs))
	for _, d := range docs {
		names = append(names, d.VAP.PolicyName)
	}
	return names
}

// JSON objects one after another (`jq -c '.items[]'`) are one chunk to the
// YAML reader. Each object is its own policy, as predict pss reads workloads.
func TestParseVAPDocuments_JSONStream(t *testing.T) {
	for name, tc := range map[string]struct {
		input string
		want  []string
	}{
		"one per line":             {jsonVAP("a") + "\n" + jsonVAP("b") + "\n", []string{"a", "b"}},
		"same line":                {jsonVAP("a") + jsonVAP("b"), []string{"a", "b"}},
		"after a YAML document":    {yamlVAP("a") + "---\n" + jsonVAP("b") + "\n" + jsonVAP("c"), []string{"a", "b", "c"}},
		"between YAML documents":   {yamlVAP("a") + "---\n" + jsonVAP("b") + jsonVAP("c") + "\n---\n" + yamlVAP("d"), []string{"a", "b", "c", "d"}},
		"indented and pretty":      {"  {\n    \"apiVersion\": \"admissionregistration.k8s.io/v1\",\n    \"kind\": \"ValidatingAdmissionPolicy\",\n    \"metadata\": {\"name\": \"a\"},\n    \"spec\": {\"validations\": [{\"expression\": \"true\"}]}\n  }\n" + jsonVAP("b"), []string{"a", "b"}},
		"after a leading ---":      {"---\n" + jsonVAP("a") + "\n" + jsonVAP("b"), []string{"a", "b"}},
		"comment after the stream": {jsonVAP("a") + "\n" + jsonVAP("b") + "\n# end of rules\n", []string{"a", "b"}},
		"preamble and empty doc":   {"# @baseScore 9\n---\n---\n" + jsonVAP("a") + "\n" + jsonVAP("b") + "\n", []string{"a", "b"}},
		"end marker after stream":  {jsonVAP("a") + "\n" + jsonVAP("b") + "\n...\n", []string{"a", "b"}},
		"one object and ...":       {jsonVAP("a") + "\n...\n", []string{"a"}},
		"one object and ... # end": {jsonVAP("a") + "\n... # end\n# more\n", []string{"a"}},
		"a single JSON object":     {jsonVAP("a"), []string{"a"}},
		"one object and a comment": {jsonVAP("a") + "\n# a comment\n", []string{"a"}},
		"flow-style YAML mapping":  {`{apiVersion: admissionregistration.k8s.io/v1, kind: ValidatingAdmissionPolicy, metadata: {name: a}, spec: {validations: [{expression: "true"}]}}`, []string{"a"}},
	} {
		t.Run(name, func(t *testing.T) {
			docs, err := ParseVAPDocuments([]byte(tc.input))
			require.NoError(t, err)
			assert.Equal(t, tc.want, policyNames(docs))
		})
	}
}

// The CEL evaluator parses each rule's Raw again on its own, so every streamed
// policy has to keep only its own object.
func TestParseVAPDocuments_JSONStreamRawIsOnePolicy(t *testing.T) {
	for name, preamble := range map[string]string{
		"comment":                      "# @baseScore 9\n",
		"comment and an empty doc":     "# @baseScore 9\n---\n---\n",
		"leading --- and an empty doc": "---\n# @baseScore 9\n---\n---\n",
	} {
		t.Run(name, func(t *testing.T) {
			docs, err := ParseVAPDocuments([]byte(preamble + jsonVAP("a") + "\n" + jsonVAP("b") + "\n"))
			require.NoError(t, err)
			require.Len(t, docs, 2)

			// A comment above the stream stays with the first policy, the way a
			// preamble belongs to the document that follows it.
			assert.Contains(t, string(docs[0].Raw), "# @baseScore 9")
			assert.NotContains(t, string(docs[1].Raw), "@baseScore")
			for i, d := range docs {
				vap, err := ParseVAP(d.Raw)
				require.NoError(t, err, "document %d", i+1)
				assert.Equal(t, d.VAP.PolicyName, vap.PolicyName)
			}
		})
	}

	// A comment or `...` after the stream stays with the last policy. Before the
	// stream was split, the whole document was the one policy's Raw, so a
	// trailing `@baseScore` was still read.
	for name, tail := range map[string]string{
		"trailing comment":         "# @baseScore 9\n",
		"end marker and comment":   "...\n# @baseScore 9\n",
		"comment after end marker": "... # end\n# @baseScore 9\n",
	} {
		t.Run(name, func(t *testing.T) {
			docs, err := ParseVAPDocuments([]byte(jsonVAP("a") + "\n" + jsonVAP("b") + "\n" + tail))
			require.NoError(t, err)
			require.Len(t, docs, 2)
			assert.NotContains(t, string(docs[0].Raw), "@baseScore")
			assert.Contains(t, string(docs[1].Raw), "# @baseScore 9")
			for i, d := range docs {
				vap, err := ParseVAP(d.Raw)
				require.NoError(t, err, "document %d", i+1)
				assert.Equal(t, d.VAP.PolicyName, vap.PolicyName)
			}
		})
	}

	single := jsonVAP("a") + "\n"
	docs, err := ParseVAPDocuments([]byte(single))
	require.NoError(t, err)
	require.Len(t, docs, 1)
	assert.Equal(t, single, string(docs[0].Raw), "a single object is kept as it was")
}

// Nothing after the objects may disappear: what can't be read is an error, and
// each streamed policy goes through the same checks as a YAML one.
func TestParseVAPDocuments_JSONStreamErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		input, want string
	}{
		"junk after the objects":      {jsonVAP("a") + "\n" + jsonVAP("b") + "\nnot json", "document 1"},
		"cut off second object":       {jsonVAP("a") + "\n" + `{"apiVersion":`, "document 1"},
		"object after the end marker": {jsonVAP("a") + "\n...\n" + jsonVAP("b") + "\n", "document 1"},
		"junk after the end marker":   {jsonVAP("a") + "\n" + jsonVAP("b") + "\n...\nnot json\n", "document 1"},
		"second is not a policy":      {jsonVAP("a") + `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}`, "document 2: expected admissionregistration.k8s.io/v1 ValidatingAdmissionPolicy, got v1 ConfigMap"},
		"duplicate key in second":     {jsonVAP("a") + `{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","metadata":{"name":"b","name":"c"},"spec":{"validations":[{"expression":"true"}]}}`, "document 2"},
		"array is still not allowed":  {"[" + jsonVAP("a") + "," + jsonVAP("b") + "]", "cannot unmarshal array"},
	} {
		t.Run(name, func(t *testing.T) {
			docs, err := ParseVAPDocuments([]byte(tc.input))
			require.Error(t, err, "got %v", policyNames(docs))
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
