package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	storagefake "github.com/kubescape/storage/pkg/generated/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// list_vulnerabilities_in_manifest marks a package that only the image's
// report has as not loaded only when the workload's filtered report was made
// from a profile that had finished learning. kubescape.io/completion alone
// says the container was watched from its start, which node-agent sets while
// the profile is still learning, so such a package stays unknown.
func TestListVulnerabilitiesInManifestLoadedNeedsACompletedProfile(t *testing.T) {
	const imageID = "sha256:0001"
	loaded := vulnMatch("CVE-2026-0001", "Critical", "libssl3", "3.0.11", "fixed", "3.0.13")
	idle := vulnMatch("CVE-2026-0002", "High", "libxml2", "2.9.14", "not-fixed")
	image := &storagev1beta1.VulnerabilityManifest{
		ObjectMeta: metav1.ObjectMeta{
			Name: "nginx-0001", Namespace: "kubescape",
			Labels:      map[string]string{helpersv1.ContextMetadataKey: helpersv1.ContextMetadataKeyNonFiltered},
			Annotations: map[string]string{helpersv1.ImageIDMetadataKey: imageID},
		},
		Spec: storagev1beta1.VulnerabilityManifestSpec{Payload: storagev1beta1.GrypeDocument{Matches: []storagev1beta1.Match{loaded, idle}}},
	}
	for name, tc := range map[string]struct {
		profileStatus string
		wantIdle      string
		wantComplete  bool
	}{
		"profile still learning":    {profileStatus: helpersv1.Learning, wantIdle: "unknown"},
		"profile status not stated": {wantIdle: "unknown"},
		"profile completed":         {profileStatus: helpersv1.Completed, wantIdle: "no", wantComplete: true},
	} {
		t.Run(name, func(t *testing.T) {
			filtered := &storagev1beta1.VulnerabilityManifest{
				ObjectMeta: metav1.ObjectMeta{
					Name: "deployment-web-nginx", Namespace: "kubescape",
					Labels: map[string]string{helpersv1.ContextMetadataKey: helpersv1.ContextMetadataKeyFiltered},
					Annotations: map[string]string{
						helpersv1.ImageIDMetadataKey:       imageID,
						helpersv1.WlidMetadataKey:          "wlid://cluster-kind/namespace-shop/deployment-web",
						helpersv1.ContainerNameMetadataKey: "nginx",
						helpersv1.CompletionMetadataKey:    helpersv1.Full,
					},
				},
				Spec: storagev1beta1.VulnerabilityManifestSpec{Payload: storagev1beta1.GrypeDocument{Matches: []storagev1beta1.Match{loaded}}},
			}
			if tc.profileStatus != "" {
				filtered.Annotations["kubescape.io/profile-status"] = tc.profileStatus
			}
			server := &KubescapeMcpserver{ksClient: storagefake.NewClientset(image, filtered).SpdxV1beta1()}
			result, err := server.CallTool(context.Background(), "list_vulnerabilities_in_manifest", map[string]any{
				"namespace": "kubescape", "manifest_name": "deployment-web-nginx", "loaded_only": false,
			})
			require.NoError(t, err)
			require.False(t, result.IsError, toolResultText(t, result))
			var resp struct {
				Vulnerabilities []struct {
					ID     string `json:"id"`
					Loaded string `json:"loaded"`
				} `json:"vulnerabilities"`
				Runtime *struct {
					ProfilingComplete bool `json:"profiling_complete"`
				} `json:"runtime"`
			}
			require.NoError(t, json.Unmarshal([]byte(toolResultText(t, result)), &resp))
			got := map[string]string{}
			for _, v := range resp.Vulnerabilities {
				got[v.ID] = v.Loaded
			}
			assert.Equal(t, map[string]string{"CVE-2026-0001": "yes", "CVE-2026-0002": tc.wantIdle}, got)
			require.NotNil(t, resp.Runtime)
			assert.Equal(t, tc.wantComplete, resp.Runtime.ProfilingComplete)
		})
	}
}
