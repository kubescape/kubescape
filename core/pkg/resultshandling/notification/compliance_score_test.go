package notification

import (
	"encoding/json"
	"testing"

	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarshalPayloadComplianceScore(t *testing.T) {
	tests := []struct {
		name  string
		score float32
		want  string
	}{
		{name: "uncalculated", score: -1, want: "N/A"},
		{name: "zero", score: 0, want: "0.0%"},
		{name: "fractional", score: 75.5, want: "75.5%"},
		{name: "near_perfect", score: 99.999, want: "99.9%"},
		{name: "perfect", score: 100, want: "100.0%"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summary := &reportsummary.SummaryDetails{ComplianceScore: tt.score}

			raw, err := MarshalPayload("https://hooks.slack.com/services/T000/B000/secret", summary)
			require.NoError(t, err)
			var slack slackPayload
			require.NoError(t, json.Unmarshal(raw, &slack))
			require.Len(t, slack.Blocks, 2)
			require.Len(t, slack.Blocks[1].Fields, 2)
			slackScore := slack.Blocks[1].Fields[1].Text

			raw, err = MarshalPayload("https://contoso.webhook.office.com/webhookb2/id", summary)
			require.NoError(t, err)
			sets := teamsFactsByBlock(decodeTeamsCard(t, raw))
			require.Len(t, sets, 1)
			require.NotEmpty(t, sets[0])
			teamsScore := sets[0][0]

			t.Logf("Slack summary: %q", slack.Text)
			t.Logf("Slack score field: %q", slackScore)
			t.Logf("Teams score field: %q = %q", teamsScore.Title, teamsScore.Value)
			assert.Equal(t, "Kubescape scan completed: "+tt.want+" compliance; 0 of 0 controls failed.", slack.Text)
			assert.Equal(t, "*Compliance score*\n"+tt.want, slackScore)
			assert.Equal(t, teamsFact{Title: "Compliance score", Value: tt.want}, teamsScore)
		})
	}
}
