package imagescan

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resourcegraph/armresourcegraph"
	"github.com/stretchr/testify/require"
)

func destroyedAzureImage() ContainerImageIdentifier {
	return ContainerImageIdentifier{
		Registry:   "myacr.azurecr.io",
		Repository: "app",
		Hash:       "sha256:0123456789abcdef",
	}
}

func requireAzureSessionDestroyed(t *testing.T, adaptor *AzureAdaptor) {
	t.Helper()
	images := []ContainerImageIdentifier{destroyedAzureImage()}
	_, err := adaptor.GetImagesScanStatus(context.Background(), images)
	require.ErrorContains(t, err, "not initialized")
	_, err = adaptor.GetImagesVulnerabilities(context.Background(), images)
	require.ErrorContains(t, err, "not initialized")
	_, err = adaptor.GetImagesInformation(context.Background(), images)
	require.ErrorContains(t, err, "not initialized")
}

func TestAzureDestroyInvalidatesSessionAndAllowsNewLogin(t *testing.T) {
	api := &mockAzureClient{resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		if req.Query != nil && *req.Query == "securityresources | limit 1" {
			return armresourcegraph.ClientResourcesResponse{}, nil
		}
		t.Error("destroyed session made an API request")
		return armresourcegraph.ClientResourcesResponse{}, nil
	}}
	adaptor := NewAzureAdaptor()
	adaptor.credProvider = func(*azidentity.DefaultAzureCredentialOptions) (azcore.TokenCredential, error) {
		return nil, nil
	}
	adaptor.clientFactory = func(azcore.TokenCredential, *arm.ClientOptions) (AzureAPI, error) {
		return api, nil
	}
	require.NoError(t, adaptor.Login(context.Background(), destroyedAzureImage().Registry, RegistryCredentials{}))

	require.NoError(t, adaptor.Destroy())
	require.NoError(t, adaptor.Destroy())
	requireAzureSessionDestroyed(t, adaptor)

	require.NoError(t, adaptor.Login(context.Background(), destroyedAzureImage().Registry, RegistryCredentials{}))
	infos, err := adaptor.GetImagesInformation(context.Background(), []ContainerImageIdentifier{destroyedAzureImage()})
	require.NoError(t, err)
	require.Len(t, infos, 1)

	require.NoError(t, adaptor.Destroy())
	requireAzureSessionDestroyed(t, adaptor)
}

func TestAzureDestroyPreservesInFlightPagination(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	calls := 0
	api := &mockAzureClient{resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		calls++
		if calls == 1 {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
				return armresourcegraph.ClientResourcesResponse{}, ctx.Err()
			}
			return armresourcegraph.ClientResourcesResponse{
				SkipToken: to.Ptr("next"),
				Data: []interface{}{
					map[string]interface{}{
						"id":          "CVE-1",
						"severity":    "High",
						"description": "first",
					},
				},
			}, nil
		}
		if req.Options == nil || req.Options.SkipToken == nil || *req.Options.SkipToken != "next" {
			return armresourcegraph.ClientResourcesResponse{}, fmt.Errorf("lost next-page token")
		}
		return armresourcegraph.ClientResourcesResponse{
			Data: []interface{}{
				map[string]interface{}{
					"id":          "CVE-2",
					"severity":    "Medium",
					"description": "second",
				},
			},
		}, nil
	}}
	adaptor := NewAzureAdaptor()
	adaptor.client = api
	adaptor.registryHost = destroyedAzureImage().Registry

	type outcome struct {
		reports []ContainerImageVulnerabilityReport
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		reports, err := adaptor.GetImagesVulnerabilities(ctx, []ContainerImageIdentifier{destroyedAzureImage()})
		done <- outcome{reports, err}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("scan did not start")
	}

	require.NoError(t, adaptor.Destroy())
	requireAzureSessionDestroyed(t, adaptor)
	unblock()

	select {
	case result := <-done:
		require.NoError(t, result.err)
		require.Len(t, result.reports, 1)
		require.Len(t, result.reports[0].Vulnerabilities, 2)
	case <-ctx.Done():
		t.Fatal("in-flight scan did not finish")
	}
	require.Equal(t, 2, calls)
}

func TestAzureDestroyWaitsForPendingLoginPublication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()

	adaptor := NewAzureAdaptor()
	adaptor.credProvider = func(*azidentity.DefaultAzureCredentialOptions) (azcore.TokenCredential, error) {
		return nil, nil
	}
	adaptor.clientFactory = func(azcore.TokenCredential, *arm.ClientOptions) (AzureAPI, error) {
		return &mockAzureClient{resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
			if req.Query != nil && *req.Query == "securityresources | limit 1" {
				close(entered)
				select {
				case <-resume:
					return armresourcegraph.ClientResourcesResponse{}, nil
				case <-ctx.Done():
					return armresourcegraph.ClientResourcesResponse{}, ctx.Err()
				}
			}
			t.Error("destroyed session made an API request")
			return armresourcegraph.ClientResourcesResponse{}, nil
		}}, nil
	}

	loginDone := make(chan error, 1)
	go func() { loginDone <- adaptor.Login(ctx, destroyedAzureImage().Registry, RegistryCredentials{}) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("login did not start")
	}

	destroyStarted, destroyDone := make(chan struct{}), make(chan error, 1)
	go func() { close(destroyStarted); destroyDone <- adaptor.Destroy() }()
	<-destroyStarted
	// Teardown must not return while the earlier login can still publish.
	select {
	case err := <-destroyDone:
		require.NoError(t, err)
		t.Fatal("Destroy returned before pending login finished")
	case <-time.After(30 * time.Millisecond):
	}

	unblock()
	select {
	case err := <-loginDone:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("login did not finish")
	}
	select {
	case err := <-destroyDone:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("Destroy did not finish")
	}
	requireAzureSessionDestroyed(t, adaptor)
}

func TestAzureDestroyZeroValueIsSafe(t *testing.T) {
	adaptor := &AzureAdaptor{}
	require.NoError(t, adaptor.Destroy())
	require.NoError(t, adaptor.Destroy())
	requireAzureSessionDestroyed(t, adaptor)
}
