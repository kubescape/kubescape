package mcpserver

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A connection URI can carry a password with an empty user name, the usual form
// for Redis and Celery brokers. Its password must be reported like one with a
// user name, and a variable reference must still be exempt.
func TestDetectSecretExposure_URICredentialsWithEmptyUser(t *testing.T) {
	cases := []struct {
		name        string
		url         string
		wantFinding bool
	}{
		{"user and password", "re" + "dis://" + "default:" + "S3cret" + "Pass99" + "@redis.prod:6379/0", true},
		{"password with an empty user", "re" + "dis://" + ":" + "S3cret" + "Pass99" + "@redis.prod:6379/0", true},
		{"empty user in an amqp broker URL", "am" + "qp://" + ":" + "S3cret" + "Pass99" + "@rabbit.prod:5672/", true},
		{"variable password with an empty user", "re" + "dis://" + ":$(REDIS_PASSWORD)@redis.prod:6379/0", false},
		{"no credentials", "re" + "dis://" + "redis.prod:6379/0", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// REDIS_URL and CELERY_BROKER_URL are not sensitive key names, so only
			// the URI rule can catch the password.
			dep := testSecretDeployment("prod", "web", []map[string]any{{
				"name": "app",
				"env":  []any{map[string]any{"name": "REDIS_URL", "value": c.url}},
			}})
			cm := testSecretConfigMap("prod", "cfg", map[string]string{"CELERY_BROKER_URL": c.url})
			s := newSecretExposureTestServer(t, dep, cm)
			res := registeredToolResult(t, dispatchRegisteredTool(t, s, "detect_secret_exposure", map[string]any{"namespace": "prod"}))
			require.False(t, res.IsError, toolResultText(t, res))

			var out struct {
				FindingsCount int `json:"findingsCount"`
				Findings      []struct {
					ResourceKind string `json:"resourceKind"`
					RuleID       string `json:"ruleId"`
				} `json:"findings"`
			}
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, res)), &out))
			t.Logf("%s: findingsCount=%d findings=%+v", c.name, out.FindingsCount, out.Findings)

			if !c.wantFinding {
				assert.Zero(t, out.FindingsCount)
				return
			}
			require.Len(t, out.Findings, 2, "one finding for the ConfigMap and one for the Deployment")
			for _, f := range out.Findings {
				assert.Equal(t, "URI_CREDENTIALS", f.RuleID, f.ResourceKind)
			}
		})
	}
}
