package networkpolicy

import (
	"strings"
	"testing"
)

func TestCilium_EnableDefaultDenyWithoutRulesSetsDirectionScope(t *testing.T) {
	t.Run("egress enableDefaultDeny true with only ingress rules affects egress", func(t *testing.T) {
		idx := buildCilium(t, nil, nil,
			cnp("prod", "deny-egress", m{
				"endpointSelector":  matchLabels("app", "db"),
				"enableDefaultDeny": m{"egress": true},
				"ingress":           l{m{}},
			}),
		)

		for _, p := range []*PortSpec{tcp(80), nil} {
			eg, _ := wantVerdict(t, idx, db, web, p, Unknown)
			if eg.Uncertainty.Code != UncertaintyUnsupportedPolicy || eg.Uncertainty.Providers != "cilium" {
				t.Errorf("port %v: egress uncertainty = %+v", p, eg.Uncertainty)
			}
			if !strings.Contains(eg.Reason, "cilium.io/CiliumNetworkPolicy prod/deny-egress") {
				t.Errorf("port %v: reason %q does not name policy", p, eg.Reason)
			}
		}
	})

	t.Run("ingress enableDefaultDeny true without any rules affects ingress only", func(t *testing.T) {
		idx := buildCilium(t, nil, nil,
			cnp("prod", "deny-ingress", m{
				"endpointSelector":  matchLabels("app", "db"),
				"enableDefaultDeny": m{"ingress": true},
			}),
		)

		for _, p := range []*PortSpec{tcp(80), nil} {
			_, ing := wantVerdict(t, idx, web, db, p, Unknown)
			if ing.Uncertainty.Code != UncertaintyUnsupportedPolicy || ing.Uncertainty.Providers != "cilium" {
				t.Errorf("port %v: ingress uncertainty = %+v", p, ing.Uncertainty)
			}
			if !strings.Contains(ing.Reason, "cilium.io/CiliumNetworkPolicy prod/deny-ingress") {
				t.Errorf("port %v: reason %q does not name policy", p, ing.Reason)
			}
		}

		// Egress is untouched when only ingress enableDefaultDeny is set.
		wantVerdict(t, idx, db, web, tcp(80), Allowed)
	})
}
