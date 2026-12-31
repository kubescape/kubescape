package imagescan

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	grafeaspb "google.golang.org/genproto/googleapis/grafeas/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGCPAdaptor_ReportsUnsuccessfulScanOutcome(t *testing.T) {
	const (
		pending     = grafeaspb.DiscoveryOccurrence_PENDING
		scanning    = grafeaspb.DiscoveryOccurrence_SCANNING
		success     = grafeaspb.DiscoveryOccurrence_FINISHED_SUCCESS
		failed      = grafeaspb.DiscoveryOccurrence_FINISHED_FAILED
		unsupported = grafeaspb.DiscoveryOccurrence_FINISHED_UNSUPPORTED
	)
	older := time.Date(2025, time.March, 1, 8, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)
	invalidFailure := discoveryOccurrence(failed, time.Time{})
	invalidFailure.UpdateTime = &timestamppb.Timestamp{Seconds: 253402300800} // Year 10000, beyond the protobuf range.

	tests := []struct {
		name        string
		occurrences []*grafeaspb.Occurrence
		want        ScanStatus
	}{
		{"failed", []*grafeaspb.Occurrence{discoveryOccurrence(failed, older)}, ScanStatusFailed},
		{"failed without timestamp", []*grafeaspb.Occurrence{discoveryOccurrence(failed, time.Time{})}, ScanStatusFailed},
		{"scanning supersedes failure with invalid timestamp", []*grafeaspb.Occurrence{invalidFailure, discoveryOccurrence(scanning, newer)}, ""},
		{"unsupported", []*grafeaspb.Occurrence{discoveryOccurrence(unsupported, older)}, ScanStatusUnsupported},
		{"newer unsupported replaces failed", []*grafeaspb.Occurrence{discoveryOccurrence(failed, older), discoveryOccurrence(unsupported, newer)}, ScanStatusUnsupported},
		{"failed rescan after pending", []*grafeaspb.Occurrence{discoveryOccurrence(pending, older), discoveryOccurrence(failed, newer)}, ScanStatusFailed},
		{"rescan running after failure", []*grafeaspb.Occurrence{discoveryOccurrence(failed, older), discoveryOccurrence(scanning, newer)}, ""},
		{"rescan with the same timestamp as failure", []*grafeaspb.Occurrence{discoveryOccurrence(failed, older), discoveryOccurrence(pending, older)}, ""},
		{"success outlives a newer failure", []*grafeaspb.Occurrence{discoveryOccurrence(success, older), discoveryOccurrence(failed, newer)}, ScanStatusScanned},
		{"no discovery", nil, ""},
	}

	images := []ContainerImageIdentifier{{
		Registry: "us-docker.pkg.dev", Repository: "my-project/my-repo/my-image", Hash: "sha256:1234",
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Grafeas does not promise an order, so both orders must agree.
			reversed := slices.Clone(tt.occurrences)
			slices.Reverse(reversed)
			for _, occurrences := range [][]*grafeaspb.Occurrence{tt.occurrences, reversed} {
				adaptor := NewGCPAdaptor()
				adaptor.client = &mockGCPClient{occurrences: occurrences}

				statuses, err := adaptor.GetImagesScanStatus(context.Background(), images)
				require.NoError(t, err)
				require.Len(t, statuses, 1)
				assert.Equal(t, tt.want, statuses[0].Status, "scan status")
				assert.Equal(t, tt.want == ScanStatusScanned, statuses[0].IsScanAvailable, "scan available")
				if tt.want != ScanStatusScanned {
					assert.Zero(t, statuses[0].LastScanDate, "only a successful scan sets the date")
				}

				reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
				require.NoError(t, err)
				require.Len(t, reports, 1)
				assert.Equal(t, tt.want, reports[0].Status, "report status")
			}
		})
	}
}

// A listing that stops early may be missing a successful or newer scan, so a
// failure seen before the error is not a final answer.
func TestGCPAdaptor_IncompleteDiscoveryDoesNotReportFailure(t *testing.T) {
	adaptor := NewGCPAdaptor()
	adaptor.client = &mockGCPClient{
		occurrences: []*grafeaspb.Occurrence{
			discoveryOccurrence(grafeaspb.DiscoveryOccurrence_FINISHED_FAILED, time.Date(2025, time.March, 1, 8, 0, 0, 0, time.UTC)),
		},
		mockErr:    fmt.Errorf("provider page failed"),
		errorAfter: 1,
	}

	statuses, err := adaptor.GetImagesScanStatus(context.Background(), []ContainerImageIdentifier{{
		Registry: "us-docker.pkg.dev", Repository: "my-project/my-repo/my-image", Hash: "sha256:1234",
	}})
	require.ErrorContains(t, err, "provider page failed")
	require.Len(t, statuses, 1)
	assert.Empty(t, statuses[0].Status)
}
