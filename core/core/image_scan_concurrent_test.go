package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	stereoscopeimage "github.com/anchore/stereoscope/pkg/image"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockImageScanService struct {
	mu          sync.Mutex
	scanCalls   int
	delay       time.Duration
	errByImage  map[string]error
	dataByImage map[string]*cautils.ImageScanData
	invokedC    chan string
	inFlight    int
	maxInFlight int
	platforms   map[string][]string
	onScan      func(string)
}

// newMockImageScanService creates an initialized mockImageScanService with the given simulated delay.
func newMockImageScanService(delay time.Duration) *mockImageScanService {
	return &mockImageScanService{
		delay:       delay,
		errByImage:  make(map[string]error),
		dataByImage: make(map[string]*cautils.ImageScanData),
		invokedC:    make(chan string, 100),
		platforms:   make(map[string][]string),
	}
}

// ScanWithOptions simulates scanning an image with platform scan options recorded.
func (m *mockImageScanService) ScanWithOptions(ctx context.Context, img string, creds imagescan.RegistryCredentials, vulnExceptions, sevExceptions []string, options imagescan.ScanOptions) (*cautils.ImageScanData, error) {
	m.mu.Lock()
	m.platforms[img] = append(m.platforms[img], options.Platform)
	m.mu.Unlock()

	data, err := m.Scan(ctx, img, creds, vulnExceptions, sevExceptions)
	if data == nil || err != nil {
		return data, err
	}
	copy := *data
	copy.Platform = options.Platform
	return &copy, nil
}

// Scan simulates scanning an image, recording the call at entry and applying any configured delay or error.
func (m *mockImageScanService) Scan(ctx context.Context, img string, creds imagescan.RegistryCredentials, vulnExceptions, sevExceptions []string) (*cautils.ImageScanData, error) {
	m.mu.Lock()
	m.scanCalls++
	m.inFlight++
	if m.inFlight > m.maxInFlight {
		m.maxInFlight = m.inFlight
	}
	onScan := m.onScan
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.inFlight--
		m.mu.Unlock()
	}()

	if onScan != nil {
		onScan(img)
	}

	if m.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(m.delay):
		}
	}

	m.mu.Lock()
	err, hasErr := m.errByImage[img]
	data, hasData := m.dataByImage[img]
	m.mu.Unlock()

	select {
	case m.invokedC <- img:
	default:
	}

	if hasErr {
		return nil, err
	}
	if hasData {
		return data, nil
	}

	return &cautils.ImageScanData{
		Image: img,
	}, nil
}

func TestCategorizationOfScanErrors(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected ScanErrorCategory
	}{
		{
			name:     "Nil error",
			err:      nil,
			expected: "",
		},
		{
			name:     "DNS Timeout error",
			err:      &net.DNSError{Err: "no such host", Name: "registry.example.com"},
			expected: ErrCategoryDNSTimeout,
		},
		{
			name:     "Credentials error",
			err:      errors.New("unauthorized: authentication required"),
			expected: ErrCategoryCredentials,
		},
		{
			name:     "Parser error",
			err:      errors.New("failed to parse manifest: unknown format"),
			expected: ErrCategoryParser,
		},
		{
			name:     "General error",
			err:      errors.New("unexpected database disconnection"),
			expected: ErrCategoryGeneral,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cat := CategorizeScanError(tt.err)
			assert.Equal(t, tt.expected, cat)
		})
	}
}

func TestScanErrorAggregator(t *testing.T) {
	agg := NewScanErrorAggregator()
	assert.False(t, agg.HasErrors())
	assert.Equal(t, "", agg.Error())

	agg.Add("img-dns", &net.DNSError{Err: "no such host", Name: "bad.io"})
	agg.Add("img-auth", errors.New("401 unauthorized"))
	agg.Add("img-auth2", errors.New("forbidden login"))
	agg.Add("img-parse", errors.New("malformed manifest syntax"))

	assert.True(t, agg.HasErrors())
	summary := agg.Summary()
	assert.Equal(t, 1, summary[ErrCategoryDNSTimeout])
	assert.Equal(t, 2, summary[ErrCategoryCredentials])
	assert.Equal(t, 1, summary[ErrCategoryParser])

	errStr := agg.Error()
	assert.Contains(t, errStr, "Aggregated image scan errors:")
	assert.Contains(t, errStr, "Registry DNSTimeout/Unreachable")
	assert.Contains(t, errStr, "Registry Credentials/Authentication")
	assert.Contains(t, errStr, "Image Manifest/Parser Issue")
}

func TestImageScanOrchestrator_Concurrency(t *testing.T) {
	mockSvc := newMockImageScanService(10 * time.Millisecond)
	orchestrator := NewImageScanOrchestrator(mockSvc, 4)
	ctx := context.Background()

	var jobs []ImageScanJob
	for i := 1; i <= 8; i++ {
		jobs = append(jobs, ImageScanJob{
			Image: fmt.Sprintf("docker.io/test/image:%d", i),
		})
	}

	results := orchestrator.ScanImages(ctx, jobs)

	assert.Equal(t, 8, len(results))
	assert.Equal(t, 8, mockSvc.scanCalls)

	for _, r := range results {
		assert.NoError(t, r.Error)
		assert.NotNil(t, r.ScanData)
	}

	assert.LessOrEqual(t, mockSvc.maxInFlight, 4, "Maximum in-flight calls should not exceed configured concurrency of 4")
	assert.Greater(t, mockSvc.maxInFlight, 0, "Should have executed concurrently")
}

func TestImageScanOrchestratorForwardsTargetPlatform(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	orchestrator := NewImageScanOrchestrator(mockSvc, 2)

	results := orchestrator.ScanImages(context.Background(), []ImageScanJob{
		{Image: "example/app:latest", Platform: "linux/amd64"},
		{Image: "example/app:latest", Platform: "linux/arm64"},
	})

	require.Len(t, results, 2)
	actualPlatforms := make(map[string]bool)
	for _, result := range results {
		require.NoError(t, result.Error)
		require.NotNil(t, result.ScanData)
		assert.Equal(t, result.Platform, result.ScanData.Platform)
		assert.Equal(t, result.Image, result.ScanData.Image)
		assert.Equal(t, result.Image, result.ScanData.RequestedImage)
		actualPlatforms[result.Platform] = true
	}
	assert.Equal(t, map[string]bool{
		"linux/amd64": true,
		"linux/arm64": true,
	}, actualPlatforms)

	mockSvc.mu.Lock()
	defer mockSvc.mu.Unlock()
	assert.ElementsMatch(t, []string{"linux/amd64", "linux/arm64"}, mockSvc.platforms["example/app:latest"])
}

func TestImageScanOrchestratorRecordsRequestedImageAcrossRegistryFallback(t *testing.T) {
	original := "internal.registry.svc/team/app:v2"
	mapped := "registry.example.com/team/app:v2"
	svc := newMockImageScanService(0)
	svc.errByImage[original] = &net.DNSError{Err: "no such host", Name: "internal.registry.svc"}
	svc.dataByImage[mapped] = &cautils.ImageScanData{Image: mapped}

	results := NewImageScanOrchestrator(svc, 1).ScanImages(context.Background(), []ImageScanJob{{
		Image: original, Platform: "linux/arm64",
		RegistryMapping: map[string]string{"internal.registry.svc": "registry.example.com"},
	}})

	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)
	require.NotNil(t, results[0].ScanData)
	assert.Equal(t, original, results[0].ScanData.RequestedImage)
	assert.Equal(t, mapped, results[0].ScanData.Image)
	assert.Equal(t, "linux/arm64", results[0].ScanData.Platform)
}

func TestImageScanOrchestratorIncludesPlatformInErrors(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	mockSvc.errByImage["example/app:latest"] = errors.New("manifest unavailable")
	orchestrator := NewImageScanOrchestrator(mockSvc, 1)

	results := orchestrator.ScanImages(context.Background(), []ImageScanJob{{
		Image: "example/app:latest", Platform: "linux/arm64",
	}})

	require.Len(t, results, 1)
	require.Error(t, results[0].Error)
	require.NotNil(t, orchestrator.GetErrorAggregator())
	assert.Contains(t, orchestrator.GetErrorAggregator().Error(), "example/app:latest [linux/arm64]")
}

func TestImageScanOrchestratorSkipsUnavailableBestEffortPlatform(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	mockSvc.errByImage["example/app:latest"] = &stereoscopeimage.ErrPlatformMismatch{
		ExpectedPlatform: "linux/arm64",
		Err:              errors.New("image only contains linux/amd64"),
	}
	orchestrator := NewImageScanOrchestrator(mockSvc, 1)

	results := orchestrator.ScanImages(context.Background(), []ImageScanJob{{
		Image: "example/app:latest", Platform: "linux/arm64", SkipUnavailablePlatform: true,
	}})

	require.Len(t, results, 1)
	assert.NoError(t, results[0].Error)
	assert.Error(t, results[0].SkipReason)
	assert.False(t, orchestrator.GetErrorAggregator().HasErrors())
}

func TestImageScanOrchestratorFailsUnavailableRequiredPlatform(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	mockSvc.errByImage["example/app:latest"] = errors.New(
		"no child with platform linux/arm64 in index registry.example/app:latest",
	)
	orchestrator := NewImageScanOrchestrator(mockSvc, 1)

	results := orchestrator.ScanImages(context.Background(), []ImageScanJob{{
		Image: "example/app:latest", Platform: "linux/arm64",
	}})

	require.Len(t, results, 1)
	assert.Error(t, results[0].Error)
	assert.NoError(t, results[0].SkipReason)
	assert.True(t, orchestrator.GetErrorAggregator().HasErrors())
}

func TestUnavailablePlatformErrorClassificationIsConservative(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "typed mismatch", err: &stereoscopeimage.ErrPlatformMismatch{ExpectedPlatform: "linux/arm64", Err: errors.New("mismatch")}, want: true},
		{name: "registry index child missing", err: errors.New("no child with platform linux/arm64 in index app"), want: true},
		{name: "containerd manifest missing", err: errors.New("no manifest found in manifest list for platform linux/arm64"), want: true},
		{name: "authentication", err: errors.New("unauthorized: authentication required")},
		{name: "network", err: &net.DNSError{Err: "no such host", Name: "registry.example"}},
		{name: "generic manifest", err: errors.New("manifest unknown")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isUnavailablePlatformError(tt.err))
		})
	}
}

type legacyImageScanService struct {
	calls int
}

func (s *legacyImageScanService) Scan(_ context.Context, image string, _ imagescan.RegistryCredentials, _, _ []string) (*cautils.ImageScanData, error) {
	s.calls++
	return &cautils.ImageScanData{Image: image}, nil
}

func TestScanImageForPlatformPreservesLegacyEmptyPlatform(t *testing.T) {
	svc := &legacyImageScanService{}

	data, err := scanImageForPlatform(context.Background(), svc, "example/app:latest", imagescan.RegistryCredentials{}, nil, nil, "")

	require.NoError(t, err)
	require.NotNil(t, data)
	assert.Equal(t, "example/app:latest", data.Image)
	assert.Empty(t, data.Platform)
	assert.Equal(t, 1, svc.calls)
}

func TestScanImageForPlatformRejectsUnsupportedService(t *testing.T) {
	svc := &legacyImageScanService{}

	data, err := scanImageForPlatform(context.Background(), svc, "example/app:latest", imagescan.RegistryCredentials{}, nil, nil, "linux/arm64")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not support target platform")
	assert.Nil(t, data)
	assert.Zero(t, svc.calls)
}

func TestScanWithRegistryMappingPreservesPlatformOnFallback(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	original := "internal.registry.svc/team/app:v2"
	mapped := "registry.example.com/team/app:v2"
	mockSvc.errByImage[original] = &net.DNSError{Err: "no such host", Name: "internal.registry.svc"}
	mockSvc.dataByImage[mapped] = &cautils.ImageScanData{Image: mapped}

	data, err := scanWithRegistryMapping(
		context.Background(),
		mockSvc,
		original,
		[]imagescan.RegistryCredentials{{}},
		map[string]string{"internal.registry.svc": "registry.example.com"},
		nil,
		nil,
		"linux/arm64",
	)

	require.NoError(t, err)
	require.NotNil(t, data)
	assert.Equal(t, mapped, data.Image)
	assert.Equal(t, "linux/arm64", data.Platform)
	mockSvc.mu.Lock()
	defer mockSvc.mu.Unlock()
	assert.Equal(t, []string{"linux/arm64"}, mockSvc.platforms[original])
	assert.Equal(t, []string{"linux/arm64"}, mockSvc.platforms[mapped])
}

// TestScanWithRegistryMappingPreservesSourceSelector exercises a failed source
// scan followed by a successful mirror scan without changing provider selection.
func TestScanWithRegistryMappingPreservesSourceSelector(t *testing.T) {
	for _, selector := range []string{"registry", "oci-registry", "pull", "image"} {
		t.Run(selector, func(t *testing.T) {
			original := selector + ":internal.registry.svc/team/app:v2"
			mapped := selector + ":registry.example.com/team/app:v2"
			svc := newMockImageScanService(0)
			svc.errByImage[original] = &net.DNSError{Err: "no such host", Name: "internal.registry.svc"}
			svc.dataByImage[mapped] = &cautils.ImageScanData{Image: mapped}

			data, err := scanWithRegistryMapping(context.Background(), svc, original,
				nil, map[string]string{"internal.registry.svc": "registry.example.com"}, nil, nil, "linux/arm64")

			require.NoError(t, err)
			require.NotNil(t, data)
			assert.Equal(t, mapped, data.Image)
			assert.Equal(t, "linux/arm64", data.Platform)
			assert.Equal(t, 2, svc.scanCalls, "scan the original and then the mapped image")
			assert.Equal(t, []string{"linux/arm64"}, svc.platforms[mapped])
		})
	}
}

func TestScanWithRegistryMappingReportsPlatformCapabilityError(t *testing.T) {
	legacy := &legacyImageScanService{}

	data, err := scanWithRegistryMapping(
		context.Background(),
		legacy,
		"registry.example.com/team/app:v2",
		[]imagescan.RegistryCredentials{{}},
		nil,
		nil,
		nil,
		"linux/amd64",
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), `does not support target platform "linux/amd64"`)
	assert.Nil(t, data)
	assert.Zero(t, legacy.calls)
}

func TestScanImageJobsOrdersImageVariantsDeterministically(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	results := &resultshandling.ResultsHandler{}
	jobs := []ImageScanJob{
		{Image: "registry.example.com/zeta:v1", Platform: "linux/arm64"},
		{Image: "registry.example.com/app:v2", Platform: "windows/amd64"},
		{Image: "registry.example.com/app:v2", Platform: "linux/arm64"},
		{Image: "registry.example.com/app:v2", Platform: "linux/amd64"},
	}

	err := scanImageJobs(context.Background(), mockSvc, 4, jobs, results)

	require.NoError(t, err)
	require.Len(t, results.ImageScanData, 4)
	assert.Equal(t, []string{
		"registry.example.com/app:v2 [linux/amd64]",
		"registry.example.com/app:v2 [linux/arm64]",
		"registry.example.com/app:v2 [windows/amd64]",
		"registry.example.com/zeta:v1 [linux/arm64]",
	}, []string{
		results.ImageScanData[0].Target(),
		results.ImageScanData[1].Target(),
		results.ImageScanData[2].Target(),
		results.ImageScanData[3].Target(),
	})
}

func TestScanImageJobsScansEachVariantExactlyOnce(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	results := &resultshandling.ResultsHandler{}
	jobs := []ImageScanJob{
		{Image: "registry.example.com/app:v2", Platform: "linux/amd64"},
		{Image: "registry.example.com/app:v2", Platform: "linux/arm64"},
		{Image: "registry.example.com/app:v2", Platform: "windows/amd64"},
	}

	err := scanImageJobs(context.Background(), mockSvc, 2, jobs, results)

	require.NoError(t, err)
	assert.Equal(t, 3, mockSvc.scanCalls)
	require.Len(t, results.ImageScanData, 3)
	mockSvc.mu.Lock()
	defer mockSvc.mu.Unlock()
	assert.ElementsMatch(t,
		[]string{"linux/amd64", "linux/arm64", "windows/amd64"},
		mockSvc.platforms["registry.example.com/app:v2"],
	)
}

func TestScanImageJobsKeepsAvailableResultWhenInferredVariantIsMissing(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	mockSvc.dataByImage["example/available:latest"] = &cautils.ImageScanData{Image: "example/available:latest"}
	mockSvc.errByImage["example/missing:latest"] = &stereoscopeimage.ErrPlatformMismatch{
		ExpectedPlatform: "linux/arm64",
		Err:              errors.New("image only contains linux/amd64"),
	}
	results := &resultshandling.ResultsHandler{}

	err := scanImageJobs(context.Background(), mockSvc, 2, []ImageScanJob{
		{Image: "example/available:latest", Platform: "linux/amd64", SkipUnavailablePlatform: true},
		{Image: "example/missing:latest", Platform: "linux/arm64", SkipUnavailablePlatform: true},
	}, results)

	require.NoError(t, err)
	require.Len(t, results.ImageScanData, 1)
	assert.Equal(t, "example/available:latest", results.ImageScanData[0].Image)
}

func TestImageScanTargetDoesNotChangeRegistryReference(t *testing.T) {
	tests := []struct {
		image    string
		platform string
		want     string
	}{
		{
			image: "nginx:latest",
			want:  "nginx:latest",
		},
		{
			image:    "registry.example.com:5000/team/app@sha256:0123456789abcdef",
			platform: "linux/amd64",
			want:     "registry.example.com:5000/team/app@sha256:0123456789abcdef [linux/amd64]",
		},
		{
			image:    "docker-archive:/tmp/image.tar",
			platform: "linux/arm64",
			want:     "docker-archive:/tmp/image.tar [linux/arm64]",
		},
		{
			image:    "oci-dir:/tmp/layout",
			platform: "windows/amd64",
			want:     "oci-dir:/tmp/layout [windows/amd64]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			assert.Equal(t, tt.want, imageScanTarget(tt.image, tt.platform))
		})
	}
}

func TestScanImageJobsReturnsErrorsAndPreservesPartialResults(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	scanErr := errors.New("unauthorized: authentication required")
	mockSvc.errByImage["private.example/fail:latest"] = scanErr
	mockSvc.dataByImage["example/success:latest"] = &cautils.ImageScanData{Image: "example/success:latest"}
	results := &resultshandling.ResultsHandler{}

	err := scanImageJobs(context.Background(), mockSvc, 2, []ImageScanJob{
		{Image: "private.example/fail:latest"},
		{Image: "example/success:latest"},
	}, results)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "private.example/fail:latest")
	assert.Contains(t, err.Error(), scanErr.Error())
	require.Len(t, results.ImageScanData, 1)
	assert.Equal(t, "example/success:latest", results.ImageScanData[0].Image)
}

func TestScanImageJobsReturnsCancellationError(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	results := &resultshandling.ResultsHandler{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := scanImageJobs(ctx, mockSvc, 1, []ImageScanJob{
		{Image: "example/canceled:latest"},
	}, results)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "example/canceled:latest")
	assert.Contains(t, err.Error(), context.Canceled.Error())
	assert.Zero(t, mockSvc.scanCalls)
	assert.Empty(t, results.ImageScanData)
}

func TestScanImageJobsReturnsDiscoveryAndWorkerErrorsWithPartialResults(t *testing.T) {
	newPod := func(name string, containers interface{}) *workloadinterface.Workload {
		return workloadinterface.NewWorkloadObj(map[string]interface{}{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": "image-scan-test",
			},
			"spec": map[string]interface{}{
				"containers": containers,
			},
		})
	}

	malformed := newPod("malformed", "not-a-container-list")
	failing := newPod("worker-failure", []interface{}{
		map[string]interface{}{"name": "app", "image": "private.example/fail:latest"},
	})
	successful := newPod("worker-success", []interface{}{
		map[string]interface{}{"name": "app", "image": "example/success:latest"},
	})
	scanData := cautils.NewOPASessionObjMock()
	for _, workload := range []*workloadinterface.Workload{malformed, failing, successful} {
		scanData.AllResources[workload.GetID()] = workload
	}

	images, _, discoveryErrors := collectImageScanTargets(
		cautils.ScanTypeCluster,
		scanData,
		context.Background(),
		cautils.ContextFile,
		nil,
		"",
	)
	require.Len(t, discoveryErrors, 1)
	assert.Contains(t, discoveryErrors[0].Error(), "kind: Pod")
	assert.Contains(t, discoveryErrors[0].Error(), "name: malformed")
	assert.Contains(t, discoveryErrors[0].Error(), "namespace: image-scan-test")

	jobs := make([]ImageScanJob, 0, images.Cardinality())
	for image := range images.Iter() {
		jobs = append(jobs, ImageScanJob{Image: image.Image, Platform: image.Platform})
	}
	mockSvc := newMockImageScanService(0)
	workerErr := errors.New("unauthorized: authentication required")
	mockSvc.errByImage["private.example/fail:latest"] = workerErr
	mockSvc.dataByImage["example/success:latest"] = &cautils.ImageScanData{Image: "example/success:latest"}
	results := &resultshandling.ResultsHandler{}

	err := scanImageJobsWithDiscoveryErrors(context.Background(), mockSvc, 2, jobs, results, discoveryErrors)

	require.Error(t, err)
	assert.Contains(t, err.Error(), discoveryErrors[0].Error())
	assert.Contains(t, err.Error(), "private.example/fail:latest")
	assert.Contains(t, err.Error(), workerErr.Error())
	require.Len(t, results.ImageScanData, 1)
	assert.Equal(t, "example/success:latest", results.ImageScanData[0].Image)
}

// TestScanWithRegistryMappingRespectsContextCancellation is a regression test
// for the bug where a pre-cancelled context was not checked between credential
// retries, causing scanWithRegistryMapping to launch further scans even after
// the caller had cancelled the operation.
func TestScanWithRegistryMappingRespectsContextCancellation(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	img := "registry.example.com/team/app:v1"
	cred1 := imagescan.RegistryCredentials{Username: "mock-user-1"}
	cred2 := imagescan.RegistryCredentials{Username: "mock-user-2"}
	mockSvc.errByImage[img] = errors.New("unauthorized: authentication required")
	mockSvc.dataByImage[img] = &cautils.ImageScanData{Image: img}

	// Cancel the context before calling so the loop must exit immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	data, err := scanWithRegistryMapping(
		ctx,
		mockSvc,
		img,
		[]imagescan.RegistryCredentials{cred1, cred2},
		nil,
		nil,
		nil,
		"",
	)

	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, data)

	// The mock must not have been invoked at all — the ctx.Done() guard fires
	// before the first scanImageForPlatform call.
	mockSvc.mu.Lock()
	defer mockSvc.mu.Unlock()
	assert.Zero(t, mockSvc.scanCalls,
		"expected zero scan calls when context is already cancelled")
}

// TestScanWithRegistryMappingStopsAfterBetweenAttemptCancellation verifies that
// when a context cancellation occurs during or after the first credential attempt,
// scanWithRegistryMapping does not launch subsequent credential attempts.
func TestScanWithRegistryMappingStopsAfterBetweenAttemptCancellation(t *testing.T) {
	mockSvc := newMockImageScanService(0)
	img := "registry.example.com/team/app:v1"
	cred1 := imagescan.RegistryCredentials{Username: "mock-user-1"}
	cred2 := imagescan.RegistryCredentials{Username: "mock-user-2"}
	mockSvc.errByImage[img] = errors.New("unauthorized: authentication required")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mockSvc.onScan = func(string) {
		cancel()
	}

	data, err := scanWithRegistryMapping(
		ctx,
		mockSvc,
		img,
		[]imagescan.RegistryCredentials{cred1, cred2},
		nil,
		nil,
		nil,
		"",
	)

	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, data)

	mockSvc.mu.Lock()
	defer mockSvc.mu.Unlock()
	assert.Equal(t, 1, mockSvc.scanCalls,
		"expected exactly one scan call; second credential must not be attempted after cancellation")
}

// stereoscopeAuthImageScanService simulates registry pulls while enforcing
// stereoscope's real RegistryOptions.Authenticator host-matching contract.
type stereoscopeAuthImageScanService struct {
	mu             sync.Mutex
	attempts       []string
	resolutionErr  map[string]error
	acceptedUserBy map[string]string
	allowAnonymous map[string]bool
	onScan         func(image string)
}

func (s *stereoscopeAuthImageScanService) Scan(_ context.Context, image string, creds imagescan.RegistryCredentials, _, _ []string) (*cautils.ImageScanData, error) {
	if s.onScan != nil {
		s.onScan(image)
	}

	host, ok := imageRegistryHost(image)
	if !ok {
		return nil, fmt.Errorf("invalid image reference %q", image)
	}

	opts := stereoscopeimage.RegistryOptions{
		Credentials: []stereoscopeimage.RegistryCredentials{{
			Authority: creds.Authority,
			Username:  creds.Username,
			Password:  creds.Password,
			Token:     creds.Token,
		}},
	}
	authn := opts.Authenticator(host)
	authIdentity := "anonymous"
	if authn != nil {
		cfg, err := authn.Authorization()
		if err == nil && cfg != nil {
			switch {
			case cfg.RegistryToken != "":
				authIdentity = "token:" + cfg.RegistryToken
			case cfg.Username != "":
				authIdentity = cfg.Username
			}
		}
	}

	s.mu.Lock()
	s.attempts = append(s.attempts, fmt.Sprintf("%s[%s](rawAuth=%s)", image, authIdentity, creds.Authority))
	resErr := s.resolutionErr[image]
	wantIdentity := s.acceptedUserBy[host]
	anonAllowed := s.allowAnonymous[host]
	s.mu.Unlock()

	if resErr != nil {
		return nil, resErr
	}
	if anonAllowed && authIdentity == "anonymous" {
		return &cautils.ImageScanData{Image: image}, nil
	}
	if wantIdentity != "" && authIdentity == wantIdentity {
		return &cautils.ImageScanData{Image: image}, nil
	}
	return nil, errors.New("UNAUTHORIZED: authentication required")
}

func TestScanWithRegistryMappingCredentialSelectionAndAuthority(t *testing.T) {
	const (
		origHost   = "internal.registry.svc:5000"
		mirrorHost = "mirror.example.com"
		origImage  = origHost + "/team/app:v1"
		mirrorImg  = mirrorHost + "/team/app:v1"
	)
	mapping := map[string]string{origHost: mirrorHost}
	origCred := imagescan.RegistryCredentials{Authority: origHost, Username: "orig-user", Password: containerTypesPlaceholderPassword}
	mirrorCred := imagescan.RegistryCredentials{Authority: mirrorHost, Username: "mirror-user", Password: containerTypesPlaceholderPassword}
	staleMirrorCred := imagescan.RegistryCredentials{Authority: mirrorHost, Username: "stale-user", Password: containerTypesPlaceholderPassword}
	unscopedCred := imagescan.RegistryCredentials{Username: "unscoped-user", Password: containerTypesPlaceholderPassword}
	dnsErr := &net.DNSError{Err: "no such host", Name: "internal.registry.svc"}

	t.Run("unreachable original dials once then uses mapped host credentials", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{mirrorHost: "mirror-user"},
		}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{origCred, mirrorCred}, mapping, nil, nil, "")

		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, mirrorImg, res.Image)
		assert.Equal(t, []string{
			origImage + "[orig-user](rawAuth=" + origHost + ")",
			mirrorImg + "[mirror-user](rawAuth=" + mirrorHost + ")",
		}, svc.attempts)
	})

	t.Run("only original credentials exist: falls back anonymously without leaking orig credentials", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			allowAnonymous: map[string]bool{mirrorHost: true},
		}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{origCred}, mapping, nil, nil, "")

		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, mirrorImg, res.Image)
		assert.Equal(t, []string{
			origImage + "[orig-user](rawAuth=" + origHost + ")",
			mirrorImg + "[anonymous](rawAuth=)",
		}, svc.attempts)
	})

	t.Run("private mirror rejects when only original-host credentials exist", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{mirrorHost: "mirror-user"},
		}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{origCred}, mapping, nil, nil, "")

		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, dnsErr)
		assert.Contains(t, err.Error(), "UNAUTHORIZED")
		assert.Equal(t, []string{
			origImage + "[orig-user](rawAuth=" + origHost + ")",
			mirrorImg + "[anonymous](rawAuth=)",
		}, svc.attempts)
	})

	t.Run("reachable private original skips mirror creds and succeeds on first try", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			acceptedUserBy: map[string]string{origHost: "orig-user"},
		}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{mirrorCred, origCred}, mapping, nil, nil, "")

		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, origImage, res.Image)
		assert.Equal(t, []string{
			origImage + "[orig-user](rawAuth=" + origHost + ")",
		}, svc.attempts)
	})

	t.Run("multiple mirror credentials retry only against mirror after single original resolution error", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{mirrorHost: "mirror-user"},
		}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{origCred, staleMirrorCred, mirrorCred}, mapping, nil, nil, "")

		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, mirrorImg, res.Image)
		assert.Equal(t, []string{
			origImage + "[orig-user](rawAuth=" + origHost + ")",
			mirrorImg + "[stale-user](rawAuth=" + mirrorHost + ")",
			mirrorImg + "[mirror-user](rawAuth=" + mirrorHost + ")",
		}, svc.attempts)
	})

	t.Run("host-scoped mirror credentials precede unscoped fallback", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{mirrorHost: "unscoped-user"},
		}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{unscopedCred, mirrorCred}, mapping, nil, nil, "")

		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, []string{
			origImage + "[unscoped-user](rawAuth=)",
			mirrorImg + "[mirror-user](rawAuth=" + mirrorHost + ")",
			mirrorImg + "[unscoped-user](rawAuth=)",
		}, svc.attempts)
	})

	t.Run("cancels cleanly between resolution error and mirror retry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{mirrorHost: "mirror-user"},
			onScan: func(image string) {
				if image == origImage {
					cancel()
				}
			},
		}

		res, err := scanWithRegistryMapping(ctx, svc, origImage,
			[]imagescan.RegistryCredentials{origCred, mirrorCred}, mapping, nil, nil, "")

		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, res)
		assert.Len(t, svc.attempts, 1)
	})

	t.Run("cancels cleanly between mapped mirror credential retries", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{mirrorHost: "mirror-user"},
			onScan: func(image string) {
				if image == mirrorImg {
					cancel()
				}
			},
		}

		res, err := scanWithRegistryMapping(ctx, svc, origImage,
			[]imagescan.RegistryCredentials{origCred, staleMirrorCred, mirrorCred}, mapping, nil, nil, "")

		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, res)
		assert.Equal(t, []string{
			origImage + "[orig-user](rawAuth=" + origHost + ")",
			mirrorImg + "[stale-user](rawAuth=" + mirrorHost + ")",
		}, svc.attempts)
	})

	t.Run("Docker Hub authority aliases match mapped docker.io targets", func(t *testing.T) {
		svc := &stereoscopeAuthImageScanService{
			resolutionErr:  map[string]error{origImage: dnsErr},
			acceptedUserBy: map[string]string{"docker.io": "token:" + containerTypesPlaceholderToken},
		}
		hubCred := imagescan.RegistryCredentials{Authority: "index.docker.io", Token: containerTypesPlaceholderToken}

		res, err := scanWithRegistryMapping(context.Background(), svc, origImage,
			[]imagescan.RegistryCredentials{origCred, hubCred},
			map[string]string{origHost: "docker.io"}, nil, nil, "")

		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, "docker.io/team/app:v1", res.Image)
	})
}
