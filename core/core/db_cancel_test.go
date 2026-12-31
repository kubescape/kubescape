package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/stretchr/testify/require"
)

// Every command that loads the vulnerability database has to stop when it is
// canceled, also while the mirror does not answer.
func TestCancelStopsTheVulnerabilityDatabaseUpdate(t *testing.T) {
	pod := workloadinterface.NewWorkloadObj(map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "web", "namespace": "default"},
		"spec":       map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.27"}}},
	})
	commands := map[string]func(ctx context.Context, scanInfo *cautils.ScanInfo) error{
		"scan image": func(ctx context.Context, scanInfo *cautils.ScanInfo) error {
			_, err := NewKubescape(ctx).ScanImageContext(ctx, &ksmetav1.ImageScanInfo{Images: []string{"nginx:1.27"}}, scanInfo)
			return err
		},
		"patch": func(ctx context.Context, scanInfo *cautils.ScanInfo) error {
			_, err := NewKubescape(ctx).Patch(&ksmetav1.PatchInfo{Image: "nginx:1.27"}, scanInfo)
			return err
		},
		"scan workload": func(ctx context.Context, scanInfo *cautils.ScanInfo) error {
			scanData := &cautils.OPASessionObj{
				AllResources:       map[string]workloadinterface.IMetadata{pod.GetID(): pod},
				ResourceSource:     map[string]reporthandling.Source{},
				SingleResourceScan: pod,
			}
			return scanImages(cautils.ScanTypeWorkload, scanData, ctx, nil, scanInfo, nil)
		},
	}
	for name, run := range commands {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			mirror := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				cancel()
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer mirror.Close()
			defer close(release)

			result := make(chan error, 1)
			go func() { result <- run(ctx, &cautils.ScanInfo{ListingURL: mirror.URL + "/latest.json"}) }()

			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(10 * time.Second):
				t.Fatal("still waiting for the mirror 10 seconds after the cancellation")
			}
		})
	}
}
