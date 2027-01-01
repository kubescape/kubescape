package printer

import (
	"fmt"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildImageScanSummaryScoresAcrossImages(t *testing.T) {
	finding := func(id string, metadata *vulnerability.Metadata) match.Match {
		return match.Match{
			Package: pkg.Package{ID: "1", Name: "zlib", Version: "1.2.11"},
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: id},
				Metadata:  metadata,
			},
		}
	}
	high := finding("CVE-2026-1001", &vulnerability.Metadata{Severity: " hIGH "})
	unknown := finding("CVE-2026-1002", nil)
	data := []cautils.ImageScanData{
		{Image: "app:1", Matches: match.NewMatches(unknown, high)},
		{Image: "app:2", Matches: match.NewMatches(high)},
	}

	summary := BuildImageScanSummary(data)
	require.Len(t, summary.CVEs, 3)
	assert.Equal(t, "CVE-2026-1001", summary.CVEs[0].ID)
	assert.Equal(t, "CVE-2026-1002", summary.CVEs[1].ID)
	assert.Equal(t, "app:2", summary.CVEs[2].Image)
	score := summary.PackageScores["zlib@1.2.11"]
	require.NotNil(t, score)
	assert.Equal(t, 8, score.Score)
	assert.Equal(t, map[string]int{"High": 2, "Unknown": 1}, score.MapSeverityToCVEsNumber)
}

func BenchmarkImageReportSummary(b *testing.B) {
	for _, images := range []int{1, 100} {
		b.Run(fmt.Sprintf("images=%d", images), func(b *testing.B) {
			data := make([]cautils.ImageScanData, images)
			for i := range data {
				matches := match.NewMatches()
				for j := range 500 {
					name := fmt.Sprintf("lib-%d", j%100)
					id := fmt.Sprintf("CVE-2026-%04d", j+1000)
					matches.Add(match.Match{
						Package: pkg.Package{ID: pkg.ID(name), Name: name, Version: "1.0.0"},
						Vulnerability: vulnerability.Vulnerability{
							Reference: vulnerability.Reference{ID: id},
							Metadata:  &vulnerability.Metadata{ID: id, Severity: "High"},
						},
					})
				}
				data[i] = cautils.ImageScanData{Image: fmt.Sprintf("app-%d:latest", i), Matches: matches}
			}
			b.ReportAllocs()
			for b.Loop() {
				BuildImageScanSummary(data)
			}
		})
	}
}
