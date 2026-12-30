package imagescan

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

const maxRegistryAPIResponseBytes int64 = 64 << 20

func readRegistryAPIResponse(body io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = maxRegistryAPIResponseBytes
	}

	// LimitReader needs one byte past limit to detect an oversized response,
	// but limit+1 overflows at math.MaxInt64 and wraps negative, so LimitReader
	// would return EOF immediately and silently drop the whole body.
	readLimit := limit
	if limit < math.MaxInt64 {
		readLimit = limit + 1
	}

	data, err := io.ReadAll(io.LimitReader(body, readLimit))
	if err != nil {
		return nil, fmt.Errorf("failed to read registry api response: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("registry api response exceeds the %d-byte limit", limit)
	}
	return data, nil
}

// FetchImagesInformation provides a shared implementation for GetImagesInformation across adaptors.
func FetchImagesInformation(imageIDs []ContainerImageIdentifier) ([]ContainerImageInformation, error) {
	var infos []ContainerImageInformation
	for _, imageID := range imageIDs {
		infos = append(infos, ContainerImageInformation{
			ImageID: imageID,
			Bom:     []string{},
		})
	}
	return infos, nil
}

// NormalizeSeverity converts common provider severity strings to Kubescape standard.
func NormalizeSeverity(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "Critical"
	case "high", "important":
		return "High"
	case "medium", "moderate":
		return "Medium"
	case "low":
		return "Low"
	case "minimal", "informational", "negligible", "none":
		return "Negligible"
	case "untriaged", "unassigned":
		// No assessment is not an assessment of negligible risk. Keep these
		// findings unknown so downstream gates retain their fail-closed behavior.
		return "Unknown"
	default:
		return "Unknown"
	}
}

// ProcessImages iterates over imageIDs and calls the provided fetch function, handling errors and aggregating results.
//
// On error the result from processFunc is still appended so callers always
// receive a 1:1 mapping between input imageIDs and output results. The
// aggregated error communicates which images encountered failures; callers
// must check the returned error to distinguish a clean result from one
// produced during a failed API call.
func ProcessImages[T any](
	imageIDs []ContainerImageIdentifier,
	processFunc func(imageID ContainerImageIdentifier) (T, error),
) ([]T, error) {
	var results []T
	var aggErr error

	for _, imageID := range imageIDs {
		res, err := processFunc(imageID)
		if err != nil {
			logger.L().Warning("image scan error, result may be incomplete", helpers.Error(err))
			aggErr = errors.Join(aggErr, err)
		}

		results = append(results, res)
	}

	return results, aggErr
}
