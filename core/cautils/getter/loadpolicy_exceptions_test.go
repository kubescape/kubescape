package getter

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetExceptionsRejectsAccidentalMatchAll(t *testing.T) {
	load := func(t *testing.T, entry string) (IExceptionsGetter, []armotypes.PostureExceptionPolicy, error) {
		path := filepath.Join(t.TempDir(), "exceptions.json")
		require.NoError(t, os.WriteFile(path, []byte("["+entry+"]"), 0o600))
		getter := NewLoadPolicy([]string{path})
		exceptions, err := getter.GetExceptions(context.Background(), "")
		return getter, exceptions, err
	}
	const pod = `"resources": [{"designatorType": "Attributes", "attributes": {"kind": "Pod"}}]`
	const c57 = `"posturePolicies": [{"controlID": "C-0057"}]`

	for name, entry := range map[string]string{
		"both misspelled":         `{"resource": [], "posturePolicy": []}`,
		"policies misspelled":     `{` + pod + `, "posturePolicy": [{"controlID": "C-0057"}]}`,
		"resources misspelled":    `{"resource": [], ` + c57 + `}`,
		"control ID misspelled":   `{` + pod + `, "posturePolicies": [{"controlIDs": "C-0057"}]}`,
		"empty entry":             `{}`,
		"nothing limits it":       `{"objectSelector": {}}`,
		"empty policy":            `{"posturePolicies": [{}]}`,
		"one empty policy":        `{"posturePolicies": [{"controlID": "C-0057"}, {}]}`,
		"selector misspelled":     `{` + pod + `, ` + c57 + `, "objectSeletor": {"matchLabels": {"a": "b"}}}`,
		"match labels misspelled": `{` + pod + `, ` + c57 + `, "objectSelector": {"matchLabel": {"a": "b"}}}`,
		"expiry misspelled":       `{"expiryDate": "2000-01-01T00:00:00Z", ` + c57 + `}`,
		"action misspelled":       `{"action": ["alertOnly"], ` + c57 + `}`,
		"unknown key":             `{"note": "x", ` + pod + `, ` + c57 + `}`,
		"unscoped alertOnly":      `{"actions": ["alertOnly"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			// A valid entry alongside does not rescue the file.
			primary, _, err := load(t, `{`+c57+`}, `+entry)
			require.ErrorContains(t, err, "invalid exception at index 1")

			// Nor may a cluster exception stand in for the rejected file.
			cluster := &exceptionsGetterStub{exceptions: []armotypes.PostureExceptionPolicy{{}}}
			merged, err := NewMergedExceptionsGetter(primary, cluster).GetExceptions(context.Background(), "")
			require.Error(t, err)
			assert.Empty(t, merged)
		})
	}

	for name, entry := range map[string]string{
		"selector only":  `{"objectSelector": {"matchLabels": {"a": "b"}}}`,
		"with reason":    `{"reason": "accepted", "policyType": "postureExceptionPolicy", "actions": ["alertOnly"], ` + c57 + `}`,
		"resources only": `{` + pod + `}`,
		"policies only":  `{` + c57 + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, exceptions, err := load(t, entry)
			require.NoError(t, err)
			assert.Len(t, exceptions, 1)
		})
	}

	t.Run("escaped field name keeps its restriction", func(t *testing.T) {
		_, exceptions, err := load(t, `{"posture\u0050olicies": [{"controlID": "C-0057"}]}`)
		require.NoError(t, err)
		require.Len(t, exceptions, 1)
		require.Len(t, exceptions[0].PosturePolicies, 1)
		assert.Equal(t, "C-0057", exceptions[0].PosturePolicies[0].ControlID)
	})
}
