package imagescan

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resourcegraph/armresourcegraph"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockAzureClient struct {
	resourcesOut func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error)
}

func (m *mockAzureClient) Resources(ctx context.Context, query armresourcegraph.QueryRequest, options *armresourcegraph.ClientResourcesOptions) (armresourcegraph.ClientResourcesResponse, error) {
	if m.resourcesOut != nil {
		return m.resourcesOut(query)
	}
	return armresourcegraph.ClientResourcesResponse{}, nil
}

func TestAzureAdaptor_Login_Success(t *testing.T) {
	adaptor := NewAzureAdaptor()

	adaptor.credProvider = func(options *azidentity.DefaultAzureCredentialOptions) (azcore.TokenCredential, error) {
		return nil, nil // mock credential
	}
	adaptor.clientFactory = func(cred azcore.TokenCredential, options *arm.ClientOptions) (AzureAPI, error) {
		return &mockAzureClient{}, nil
	}

	err := adaptor.Login(context.Background(), "test.azurecr.io", RegistryCredentials{})
	assert.NoError(t, err)
	assert.NotNil(t, adaptor.client)
}

func TestAzureAdaptor_Login_ExplicitCreds(t *testing.T) {
	adaptor := NewAzureAdaptor()
	err := adaptor.Login(context.Background(), "test.azurecr.io", RegistryCredentials{Username: "foo"})
	assert.ErrorContains(t, err, "explicit credentials are intentionally unsupported")
}

func TestAzureAdaptor_Login_NormalizesRegistryHost(t *testing.T) {
	for _, registry := range []string{
		"myacr.azurecr.io",
		"https://myacr.azurecr.io",
		" myacr.azurecr.io ",
		"myacr.azurecr.io/",
		"HTTPS://MyACR.azurecr.io/",
	} {
		t.Run(registry, func(t *testing.T) {
			adaptor := NewAzureAdaptor()
			adaptor.credProvider = func(options *azidentity.DefaultAzureCredentialOptions) (azcore.TokenCredential, error) {
				return nil, nil
			}
			adaptor.clientFactory = func(cred azcore.TokenCredential, options *arm.ClientOptions) (AzureAPI, error) {
				return &mockAzureClient{}, nil
			}

			require.NoError(t, adaptor.Login(context.Background(), registry, RegistryCredentials{}))
			assert.Equal(t, "myacr.azurecr.io", adaptor.registryHost)

			_, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
				{Registry: "myacr.azurecr.io", Repository: "app", Hash: "sha256:1234"},
			})
			assert.NoError(t, err)
		})
	}
}

func TestAzureAdaptor_Login_RejectsInvalidRegistry(t *testing.T) {
	for _, registry := range []string{"https://", "user:pw@myacr.azurecr.io"} {
		t.Run(registry, func(t *testing.T) {
			adaptor := NewAzureAdaptor()
			adaptor.credProvider = func(options *azidentity.DefaultAzureCredentialOptions) (azcore.TokenCredential, error) {
				return nil, nil
			}
			adaptor.clientFactory = func(cred azcore.TokenCredential, options *arm.ClientOptions) (AzureAPI, error) {
				return &mockAzureClient{}, nil
			}

			assert.ErrorContains(t, adaptor.Login(context.Background(), registry, RegistryCredentials{}), "invalid azure registry")
			assert.Nil(t, adaptor.client)
			assert.Empty(t, adaptor.registryHost)
		})
	}
}

func TestAzureAdaptor_resolveAzureCloudConfig(t *testing.T) {
	_, err := resolveAzureCloudConfig("test.docker.io")
	assert.ErrorContains(t, err, "invalid Azure registry format")

	_, err = resolveAzureCloudConfig("test.azurecr.us")
	assert.NoError(t, err)

	_, err = resolveAzureCloudConfig("MyRegistry.azurecr.io")
	assert.NoError(t, err)

	// Azure Germany (.azurecr.de) was retired in October 2021 and is
	// intentionally not supported.
	_, err = resolveAzureCloudConfig("test.azurecr.de")
	assert.ErrorContains(t, err, "invalid Azure registry format")
}

func TestNewDefaultAzureCredential(t *testing.T) {
	cred, err := newDefaultAzureCredential(&azidentity.DefaultAzureCredentialOptions{
		ClientOptions: azcore.ClientOptions{Cloud: cloud.AzurePublic},
	})
	require.NoError(t, err)
	assert.NotNil(t, cred)
}

func TestAzureAdaptor_KQLValidation(t *testing.T) {
	adaptor := NewAzureAdaptor()
	adaptor.registryHost = "test.azurecr.io"

	// Mixed-case validation test
	err := validateAzureImageID(ContainerImageIdentifier{Registry: "Test.AzureCR.io", Repository: "repo", Hash: "sha256:123"}, adaptor.registryHost)
	assert.NoError(t, err)

	err = validateAzureImageID(ContainerImageIdentifier{Registry: "wrong.azurecr.io", Repository: "repo", Hash: "sha256:123"}, adaptor.registryHost)
	assert.ErrorContains(t, err, "does not match logged-in registry")

	// KQL breakout injection test
	err = validateAzureImageID(ContainerImageIdentifier{Registry: "test.azurecr.io", Repository: "repo\" or 1=1", Hash: "sha256:123"}, adaptor.registryHost)
	assert.ErrorContains(t, err, "invalid characters")

	err = validateAzureImageID(ContainerImageIdentifier{Registry: "test.azurecr.io", Repository: "repo", Hash: "$()"}, adaptor.registryHost)
	assert.ErrorContains(t, err, "invalid characters")
}

func TestAzureAdaptor_GetImagesInformation_Guards(t *testing.T) {
	adaptor := NewAzureAdaptor()
	_, err := adaptor.GetImagesInformation(context.Background(), nil)
	assert.ErrorContains(t, err, "azure client not initialized")
}

func TestAzureAdaptor_NormalizeSeverity(t *testing.T) {
	assert.Equal(t, "Critical", NormalizeSeverity("Critical"))
	assert.Equal(t, "High", NormalizeSeverity("High"))
	assert.Equal(t, "Medium", NormalizeSeverity("Medium"))
	assert.Equal(t, "Low", NormalizeSeverity("Low"))
	assert.Equal(t, "Negligible", NormalizeSeverity("Informational"))
	assert.Equal(t, "Unknown", NormalizeSeverity("SomethingElse"))
}

func TestAzureAdaptor_GetImagesScanStatus(t *testing.T) {
	tests := []struct {
		name          string
		mockFunc      func(t *testing.T, req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error)
		images        []ContainerImageIdentifier
		expectedScan  bool
		expectedError bool
	}{
		{
			name: "scan complete with timeGenerated",
			mockFunc: func(t *testing.T, req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				return armresourcegraph.ClientResourcesResponse{
					QueryResponse: armresourcegraph.QueryResponse{
						TotalRecords: to.Ptr[int64](1),
						Data: []interface{}{
							map[string]interface{}{
								"timeGenerated": "2023-01-01T12:00:00Z",
							},
						},
					},
				}, nil
			},
			expectedScan: true,
		},
		{
			name: "scan pending or no data",
			mockFunc: func(t *testing.T, req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				return armresourcegraph.ClientResourcesResponse{
					QueryResponse: armresourcegraph.QueryResponse{
						TotalRecords: to.Ptr[int64](0),
					},
				}, nil
			},
			expectedScan: false,
		},
		{
			name: "arg api error path",
			mockFunc: func(t *testing.T, req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				return armresourcegraph.ClientResourcesResponse{}, fmt.Errorf("arg failed")
			},
			expectedError: true,
		},
		{
			name: "invalid identifier (validation error)",
			mockFunc: func(t *testing.T, req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				t.Fatalf("API should not be called for invalid identifier")
				return armresourcegraph.ClientResourcesResponse{}, nil
			},
			images: []ContainerImageIdentifier{
				{Registry: "test.azurecr.io", Repository: "invalid'repo", Hash: "sha256:1234"},
			},
			expectedError: true,
		},
		{
			name: "mixed valid and invalid identifiers",
			mockFunc: func(t *testing.T, req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				assert.Contains(t, *req.Query, "sha256:valid")
				assert.NotContains(t, *req.Query, "sha256:invalid")
				return armresourcegraph.ClientResourcesResponse{
					QueryResponse: armresourcegraph.QueryResponse{
						TotalRecords: to.Ptr[int64](1),
						Data: []interface{}{
							map[string]interface{}{
								"timeGenerated": "2023-01-01T12:00:00Z",
							},
						},
					},
				}, nil
			},
			images: []ContainerImageIdentifier{
				{Registry: "test.azurecr.io", Repository: "invalid'repo", Hash: "sha256:invalid"},
				{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:valid"},
			},
			expectedError: true,
			expectedScan:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adaptor := NewAzureAdaptor()
			adaptor.registryHost = "test.azurecr.io"
			adaptor.client = &mockAzureClient{
				resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
					return tt.mockFunc(t, req)
				},
			}

			images := tt.images
			if images == nil {
				images = []ContainerImageIdentifier{
					{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
				}
			}

			statuses, err := adaptor.GetImagesScanStatus(context.Background(), images)
			if tt.expectedError {
				assert.Error(t, err)
				assert.Len(t, statuses, len(images))
				if tt.name == "mixed valid and invalid identifiers" {
					assert.False(t, statuses[0].IsScanAvailable, "invalid identifier should result in failed scan status")
					assert.True(t, statuses[1].IsScanAvailable, "valid identifier should process successfully")
				}
			} else {
				assert.NoError(t, err)
				assert.Len(t, statuses, len(images))
				assert.Equal(t, tt.expectedScan, statuses[0].IsScanAvailable)
				if tt.name == "scan complete with timeGenerated" {
					expectedTime, _ := time.Parse(time.RFC3339Nano, "2023-01-01T12:00:00Z")
					assert.Equal(t, expectedTime, statuses[0].LastScanDate)
				}
			}
		})
	}
}

func TestAzureAdaptor_GetImagesVulnerabilities_ValidationErrors(t *testing.T) {
	adaptor := NewAzureAdaptor()
	adaptor.registryHost = "test.azurecr.io"

	apiCalled := false
	adaptor.client = &mockAzureClient{
		resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
			apiCalled = true
			assert.Contains(t, *req.Query, "test-repo")
			assert.NotContains(t, *req.Query, "invalid'repo")
			return armresourcegraph.ClientResourcesResponse{
				QueryResponse: armresourcegraph.QueryResponse{
					Data: []interface{}{
						map[string]interface{}{
							"id":          "vuln1",
							"severity":    "High",
							"description": "Test vuln 1",
						},
					},
				},
			}, nil
		},
	}

	images := []ContainerImageIdentifier{
		{Registry: "test.azurecr.io", Repository: "invalid'repo", Hash: "sha256:1234"},
		{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
	}

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
	assert.Error(t, err)
	assert.Len(t, reports, 2)
	assert.True(t, apiCalled, "API should have been called for the valid identifier")

	// First report should be empty due to validation error
	assert.Empty(t, reports[0].Vulnerabilities)

	// Second report should contain the vulnerability from the API
	assert.Len(t, reports[1].Vulnerabilities, 1)
	assert.Equal(t, "vuln1", reports[1].Vulnerabilities[0].ID)
}

func TestAzureAdaptor_GetImagesVulnerabilities_EmptyFindingsEvidence(t *testing.T) {
	t.Run("empty findings with positive completion evidence", func(t *testing.T) {
		assessmentQueried := false
		adaptor := NewAzureAdaptor()
		adaptor.registryHost = "test.azurecr.io"
		adaptor.client = &mockAzureClient{
			resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				if strings.Contains(*req.Query, "subassessments") {
					return armresourcegraph.ClientResourcesResponse{
						QueryResponse: armresourcegraph.QueryResponse{Data: []interface{}{}},
					}, nil
				}
				assessmentQueried = true
				return armresourcegraph.ClientResourcesResponse{
					QueryResponse: armresourcegraph.QueryResponse{
						TotalRecords: to.Ptr[int64](1),
						Data: []interface{}{
							map[string]interface{}{"timeGenerated": "2023-01-01T12:00:00Z"},
						},
					},
				}, nil
			},
		}

		images := []ContainerImageIdentifier{
			{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
		}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.NoError(t, err)
		require.Len(t, reports, 1)
		assert.True(t, assessmentQueried)
		assert.Equal(t, ScanStatusScanned, reports[0].Status)
		assert.Empty(t, reports[0].Vulnerabilities)
	})

	t.Run("empty findings without completion evidence leaves status unset", func(t *testing.T) {
		assessmentQueried := false
		adaptor := NewAzureAdaptor()
		adaptor.registryHost = "test.azurecr.io"
		adaptor.client = &mockAzureClient{
			resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				if strings.Contains(*req.Query, "subassessments") {
					return armresourcegraph.ClientResourcesResponse{
						QueryResponse: armresourcegraph.QueryResponse{Data: []interface{}{}},
					}, nil
				}
				assessmentQueried = true
				return armresourcegraph.ClientResourcesResponse{
					QueryResponse: armresourcegraph.QueryResponse{
						TotalRecords: to.Ptr[int64](0),
					},
				}, nil
			},
		}

		images := []ContainerImageIdentifier{
			{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
		}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.NoError(t, err)
		require.Len(t, reports, 1)
		assert.True(t, assessmentQueried)
		assert.Empty(t, reports[0].Status, "never assessed image must not be marked scanned")
		assert.Empty(t, reports[0].Vulnerabilities)
	})

	t.Run("empty findings with parent assessment error propagates error", func(t *testing.T) {
		adaptor := NewAzureAdaptor()
		adaptor.registryHost = "test.azurecr.io"
		adaptor.client = &mockAzureClient{
			resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
				if strings.Contains(*req.Query, "subassessments") {
					return armresourcegraph.ClientResourcesResponse{
						QueryResponse: armresourcegraph.QueryResponse{Data: []interface{}{}},
					}, nil
				}
				return armresourcegraph.ClientResourcesResponse{}, errors.New("parent query error")
			},
		}

		images := []ContainerImageIdentifier{
			{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
		}

		reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "parent query error")
		require.Len(t, reports, 1)
		assert.Empty(t, reports[0].Status)
	})
}

func TestAzureAdaptor_GetImagesVulnerabilities_PaginationAndCVE(t *testing.T) {
	callCount := 0

	adaptor := NewAzureAdaptor()
	adaptor.registryHost = "test.azurecr.io"
	adaptor.client = &mockAzureClient{
		resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
			callCount++
			if callCount == 1 {
				return armresourcegraph.ClientResourcesResponse{
					QueryResponse: armresourcegraph.QueryResponse{
						Data: []interface{}{
							map[string]interface{}{
								"id":          "vuln1",
								"severity":    "High",
								"description": "Test vuln 1",
								"cve": []interface{}{
									map[string]interface{}{"title": "CVE-2023-1111"},
									map[string]interface{}{"title": "CVE-2023-2222"},
								},
							},
						},
						SkipToken: to.Ptr("token"),
					},
				}, nil
			}
			return armresourcegraph.ClientResourcesResponse{
				QueryResponse: armresourcegraph.QueryResponse{
					Data: []interface{}{
						map[string]interface{}{
							"id":          "vuln2",
							"severity":    "Medium",
							"description": "Test vuln 2",
						},
					},
					SkipToken: nil,
				},
			}, nil
		},
	}

	images := []ContainerImageIdentifier{
		{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
	}

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
	assert.NoError(t, err)
	assert.Len(t, reports, 1)
	assert.Len(t, reports[0].Vulnerabilities, 3)
	assert.Equal(t, 2, callCount) // Ensure pagination looped exactly twice

	vuln1 := reports[0].Vulnerabilities[0]
	assert.Equal(t, "CVE-2023-1111", vuln1.ID) // Primary CVE extracted
	assert.Equal(t, "High", vuln1.Severity)

	vuln2 := reports[0].Vulnerabilities[1]
	assert.Equal(t, "CVE-2023-2222", vuln2.ID) // Second CVE extracted
	assert.Equal(t, "High", vuln2.Severity)

	vuln3 := reports[0].Vulnerabilities[2]
	assert.Equal(t, "vuln2", vuln3.ID) // Fallback to ID
}

func TestAzureAdaptor_GetImagesVulnerabilities_Cap(t *testing.T) {
	// A bounded prefix is still returned, but omission must be reported.
	adaptor := NewAzureAdaptor()
	adaptor.registryHost = "test.azurecr.io"
	adaptor.client = &mockAzureClient{
		resourcesOut: func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
			data := make([]interface{}, 1005)
			for i := 0; i < 1005; i++ {
				data[i] = map[string]interface{}{"id": fmt.Sprintf("vuln%d", i)}
			}
			return armresourcegraph.ClientResourcesResponse{
				QueryResponse: armresourcegraph.QueryResponse{Data: data},
			}, nil
		},
	}

	images := []ContainerImageIdentifier{
		{Registry: "test.azurecr.io", Repository: "test-repo", Hash: "sha256:1234"},
	}

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), images)
	assert.ErrorContains(t, err, "incomplete")
	assert.Len(t, reports, 1)
	assert.Len(t, reports[0].Vulnerabilities, 1000) // Retain the bounded prefix
}

func TestNextAzureVulnerabilityToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		skipToken    *string
		seen         map[string]struct{}
		pagesFetched int
		wantToken    string
		wantNext     bool
		wantError    string
	}{
		{
			name:         "nil token completes pagination",
			seen:         map[string]struct{}{},
			pagesFetched: 1,
		},
		{
			name:         "empty token completes pagination",
			skipToken:    to.Ptr(""),
			seen:         map[string]struct{}{},
			pagesFetched: 1,
		},
		{
			name:         "new token advances pagination",
			skipToken:    to.Ptr("page-two"),
			seen:         map[string]struct{}{},
			pagesFetched: 1,
			wantToken:    "page-two",
			wantNext:     true,
		},
		{ //nolint:gosec // opaque pagination cursor fixture, not a credential
			name:         "opaque token is not normalized",
			skipToken:    to.Ptr(" token-with-space "),
			seen:         map[string]struct{}{},
			pagesFetched: 1,
			wantToken:    " token-with-space ",
			wantNext:     true,
		},
		{
			name:         "blank token is malformed",
			skipToken:    to.Ptr(" \t "),
			seen:         map[string]struct{}{},
			pagesFetched: 1,
			wantError:    "blank skip token",
		},
		{
			name:         "immediate repeat is rejected",
			skipToken:    to.Ptr("page-two"),
			seen:         map[string]struct{}{"page-two": {}},
			pagesFetched: 2,
			wantError:    `repeated skip token "page-two"`,
		},
		{
			name:         "cycle to old token is rejected",
			skipToken:    to.Ptr("page-two"),
			seen:         map[string]struct{}{"page-two": {}, "page-three": {}},
			pagesFetched: 3,
			wantError:    `repeated skip token "page-two"`,
		},
		{
			name:         "last allowed page may complete",
			seen:         map[string]struct{}{},
			pagesFetched: maxAzureVulnerabilityPages,
		},
		{
			name:         "last allowed page may not continue",
			skipToken:    to.Ptr("too-many"),
			seen:         map[string]struct{}{},
			pagesFetched: maxAzureVulnerabilityPages,
			wantError:    "exceeded max pages",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := len(tt.seen)
			token, hasNext, err := nextAzureVulnerabilityToken(tt.skipToken, tt.seen, tt.pagesFetched)

			if tt.wantError != "" {
				require.ErrorContains(t, err, tt.wantError)
				assert.Empty(t, token)
				assert.False(t, hasNext)
				assert.Len(t, tt.seen, before)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantToken, token)
			assert.Equal(t, tt.wantNext, hasNext)
			if tt.wantNext {
				assert.Contains(t, tt.seen, tt.wantToken)
			} else {
				assert.Len(t, tt.seen, before)
			}
		})
	}
}

func TestAzureAdaptorPaginationStopsOnImmediateTokenRepeat(t *testing.T) {
	t.Parallel()

	callCount := 0
	requestedTokens := []string{}
	adaptor := newAzurePaginationTestAdaptor(func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		callCount++
		requestedTokens = append(requestedTokens, azureRequestSkipToken(req))
		return azureVulnerabilityPage("stalled", fmt.Sprintf("CVE-%d", callCount)), nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("stalled-repository"),
	})

	require.ErrorContains(t, err, `repeated skip token "stalled"`)
	assert.Equal(t, 2, callCount, "the repeated token must stop a third network request")
	assert.Equal(t, []string{"", "stalled"}, requestedTokens)
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-1", "CVE-2"}, vulnerabilityIDs(reports[0]))
}

func TestAzureAdaptorPaginationStopsOnTokenCycle(t *testing.T) {
	t.Parallel()

	pages := []armresourcegraph.ClientResourcesResponse{
		azureVulnerabilityPage("cursor-a", "CVE-FIRST"),
		azureVulnerabilityPage("cursor-b", "CVE-SECOND"),
		azureVulnerabilityPage("cursor-a", "CVE-THIRD"),
	}
	requests := []string{}
	adaptor := newAzurePaginationTestAdaptor(func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		requests = append(requests, azureRequestSkipToken(req))
		return pages[len(requests)-1], nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("cyclic-repository"),
	})

	require.ErrorContains(t, err, `repeated skip token "cursor-a"`)
	assert.Equal(t, []string{"", "cursor-a", "cursor-b"}, requests)
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-FIRST", "CVE-SECOND", "CVE-THIRD"}, vulnerabilityIDs(reports[0]))
}

func TestAzureAdaptorPaginationRejectsBlankToken(t *testing.T) {
	t.Parallel()

	callCount := 0
	adaptor := newAzurePaginationTestAdaptor(func(armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		callCount++
		return azureVulnerabilityPage("  ", "CVE-PARTIAL"), nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("blank-token"),
	})

	require.ErrorContains(t, err, "blank skip token")
	assert.Equal(t, 1, callCount)
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-PARTIAL"}, vulnerabilityIDs(reports[0]))
}

func TestAzureAdaptorPaginationTreatsEmptyTokenAsCompletion(t *testing.T) {
	t.Parallel()

	callCount := 0
	adaptor := newAzurePaginationTestAdaptor(func(armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		callCount++
		return azureVulnerabilityPage("", "CVE-FINAL"), nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("empty-token"),
	})

	require.NoError(t, err)
	assert.Equal(t, 1, callCount)
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-FINAL"}, vulnerabilityIDs(reports[0]))
}

func TestAzureAdaptorPaginationUsesEveryDistinctTokenOnce(t *testing.T) {
	t.Parallel()

	pages := map[string]armresourcegraph.ClientResourcesResponse{
		"":       azureVulnerabilityPage("second", "CVE-FIRST"),
		"second": azureVulnerabilityPage("third", "CVE-SECOND"),
		"third":  azureFinalVulnerabilityPage("CVE-THIRD"),
	}
	requests := []string{}
	adaptor := newAzurePaginationTestAdaptor(func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		token := azureRequestSkipToken(req)
		requests = append(requests, token)
		page, ok := pages[token]
		if !ok {
			return armresourcegraph.ClientResourcesResponse{}, fmt.Errorf("unexpected token %q", token)
		}
		return page, nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("healthy"),
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"", "second", "third"}, requests)
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-FIRST", "CVE-SECOND", "CVE-THIRD"}, vulnerabilityIDs(reports[0]))
}

func TestAzureAdaptorPaginationKeepsOtherImageResults(t *testing.T) {
	t.Parallel()

	callsByRepository := map[string]int{}
	adaptor := newAzurePaginationTestAdaptor(func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		query := toValue(req.Query)
		repository := "healthy"
		if strings.Contains(query, `repositoryName == "stalled"`) {
			repository = "stalled"
		}
		callsByRepository[repository]++
		if repository == "healthy" {
			return azureFinalVulnerabilityPage("CVE-HEALTHY"), nil
		}
		return azureVulnerabilityPage("same", fmt.Sprintf("CVE-STALL-%d", callsByRepository[repository])), nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("healthy"),
		azureTestImage("stalled"),
	})

	require.ErrorContains(t, err, "repeated skip token")
	require.Len(t, reports, 2)
	assert.Equal(t, []string{"CVE-HEALTHY"}, vulnerabilityIDs(reports[0]))
	assert.Equal(t, []string{"CVE-STALL-1", "CVE-STALL-2"}, vulnerabilityIDs(reports[1]))
	assert.Equal(t, map[string]int{"healthy": 1, "stalled": 2}, callsByRepository)
}

func TestAzureAdaptorPaginationKeepsPartialDataOnAPIFailure(t *testing.T) {
	t.Parallel()

	callCount := 0
	adaptor := newAzurePaginationTestAdaptor(func(armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		callCount++
		if callCount == 1 {
			return azureVulnerabilityPage("second", "CVE-FIRST"), nil
		}
		return armresourcegraph.ClientResourcesResponse{}, fmt.Errorf("temporary ARG failure")
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("partial"),
	})

	require.ErrorContains(t, err, "temporary ARG failure")
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-FIRST"}, vulnerabilityIDs(reports[0]))
	assert.Equal(t, 2, callCount)
}

func TestAzureAdaptorPaginationCursorStateIsScopedPerImage(t *testing.T) {
	t.Parallel()

	callsByRepository := map[string]int{}
	adaptor := newAzurePaginationTestAdaptor(func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		query := toValue(req.Query)
		repository := "first"
		if strings.Contains(query, `repositoryName == "second"`) {
			repository = "second"
		}
		callsByRepository[repository]++
		if req.Options.SkipToken == nil {
			return azureVulnerabilityPage("shared-token", repository+"-first"), nil
		}
		assert.Equal(t, "shared-token", *req.Options.SkipToken)
		return azureFinalVulnerabilityPage(repository + "-second"), nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("first"),
		azureTestImage("second"),
	})

	require.NoError(t, err)
	require.Len(t, reports, 2)
	assert.Equal(t, []string{"first-first", "first-second"}, vulnerabilityIDs(reports[0]))
	assert.Equal(t, []string{"second-first", "second-second"}, vulnerabilityIDs(reports[1]))
	assert.Equal(t, map[string]int{"first": 2, "second": 2}, callsByRepository)
}

func TestAzureAdaptorPaginationAdvancesAcrossEmptyDataPages(t *testing.T) {
	t.Parallel()

	requests := []string{}
	adaptor := newAzurePaginationTestAdaptor(func(req armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error) {
		token := azureRequestSkipToken(req)
		requests = append(requests, token)
		if token == "" {
			return armresourcegraph.ClientResourcesResponse{
				QueryResponse: armresourcegraph.QueryResponse{SkipToken: to.Ptr("after-empty")},
			}, nil
		}
		return azureFinalVulnerabilityPage("CVE-AFTER-EMPTY"), nil
	})

	reports, err := adaptor.GetImagesVulnerabilities(context.Background(), []ContainerImageIdentifier{
		azureTestImage("sparse"),
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"", "after-empty"}, requests)
	require.Len(t, reports, 1)
	assert.Equal(t, []string{"CVE-AFTER-EMPTY"}, vulnerabilityIDs(reports[0]))
}

func newAzurePaginationTestAdaptor(fetch func(armresourcegraph.QueryRequest) (armresourcegraph.ClientResourcesResponse, error)) *AzureAdaptor {
	adaptor := NewAzureAdaptor()
	adaptor.registryHost = "test.azurecr.io"
	adaptor.client = &mockAzureClient{resourcesOut: fetch}
	return adaptor
}

func azureTestImage(repository string) ContainerImageIdentifier {
	return ContainerImageIdentifier{
		Registry:   "test.azurecr.io",
		Repository: repository,
		Hash:       "sha256:1234",
	}
}

func azureVulnerabilityPage(skipToken, vulnerabilityID string) armresourcegraph.ClientResourcesResponse {
	return armresourcegraph.ClientResourcesResponse{
		QueryResponse: armresourcegraph.QueryResponse{
			Data: []interface{}{
				map[string]interface{}{
					"id":          vulnerabilityID,
					"severity":    "High",
					"description": "fixture vulnerability",
				},
			},
			SkipToken: to.Ptr(skipToken),
		},
	}
}

func azureFinalVulnerabilityPage(vulnerabilityID string) armresourcegraph.ClientResourcesResponse {
	page := azureVulnerabilityPage("unused", vulnerabilityID)
	page.SkipToken = nil
	return page
}

func azureRequestSkipToken(req armresourcegraph.QueryRequest) string {
	if req.Options == nil || req.Options.SkipToken == nil {
		return ""
	}
	return *req.Options.SkipToken
}

func toValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// --- newACRKeychain / azureACRKeychain ---

type stubTokenCredential struct {
	token     azcore.AccessToken
	err       error
	calls     int
	gotScopes []string
}

func (s *stubTokenCredential) GetToken(_ context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	s.calls++
	s.gotScopes = opts.Scopes
	if s.err != nil {
		return azcore.AccessToken{}, s.err
	}
	return s.token, nil
}

// fakeJWT builds a JWT-shaped (but unsigned) string with the given payload
// claims, matching the format tenantIDFromToken parses.
func fakeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	require.NoError(t, err)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return header + "." + payload + ".signature"
}

// newRedirectingClient returns an *http.Client whose connections are
// transparently redirected to target regardless of the requested host,
// skipping TLS verification. It lets tests exercise the real
// "https://<registry>/..." URL construction in exchangeForACRRefreshToken
// against a local httptest server, even though that server's certificate
// isn't valid for the requested (fake ACR) hostname.
func newRedirectingClient(target string) *http.Client {
	dialer := &net.Dialer{}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, target)
			},
			//nolint:gosec // test-only client talking to a local httptest server
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func TestACRKeychainResolveNonACRRegistryIsAnonymousWithoutTouchingAzure(t *testing.T) {
	credCalled := false
	k := &azureACRKeychain{
		httpClient: http.DefaultClient,
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			credCalled = true
			return nil, errors.New("should not be called")
		},
	}

	auth, err := k.Resolve(stubResource{registry: "docker.io"})
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth)
	assert.False(t, credCalled, "should not attempt Azure auth for a non-ACR registry")
}

func TestACRKeychainResolveSoftFailsToAnonymousWhenCredentialUnavailable(t *testing.T) {
	k := &azureACRKeychain{
		httpClient: http.DefaultClient,
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return nil, errors.New("no azure credential in this environment")
		},
	}

	auth, err := k.Resolve(stubResource{registry: "myregistry.azurecr.io"})
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth, "should fall back to Anonymous, not error, so MultiKeychain can try the next keychain")
}

func TestACRKeychainResolveSuccessReturnsIdentityTokenAuthenticator(t *testing.T) {
	token := fakeJWT(t, map[string]any{"tid": "11111111-1111-1111-1111-111111111111"})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		assert.Equal(t, "myregistry.azurecr.io", r.PostForm.Get("service"))
		assert.Equal(t, token, r.PostForm.Get("access_token"))
		assert.Equal(t, "11111111-1111-1111-1111-111111111111", r.PostForm.Get("tenant"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refresh_token":"acr-refresh-token"}`))
	}))
	defer server.Close()

	stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: token, ExpiresOn: time.Now().Add(time.Hour)}}
	k := &azureACRKeychain{
		httpClient: newRedirectingClient(server.Listener.Addr().String()),
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return stubCred, nil
		},
	}

	authenticator, err := k.Resolve(stubResource{registry: "myregistry.azurecr.io"})
	require.NoError(t, err)
	require.NotEqual(t, authn.Anonymous, authenticator)

	cfg, err := authenticator.Authorization()
	require.NoError(t, err)
	assert.Equal(t, "acr-refresh-token", cfg.IdentityToken)

	require.Len(t, stubCred.gotScopes, 1)
	// azure-sdk-for-go's own arm/runtime/pipeline.go builds ARM token scopes
	// as conf.Audience+"/.default", and conf.Audience already ends in "/"
	// (see arm/runtime/runtime.go's init()) - the double slash below is
	// what every ARM client in the SDK actually sends, not a bug here.
	assert.Equal(t, "https://management.core.windows.net//.default", stubCred.gotScopes[0])
}

func TestACRKeychainUsesSovereignCloudAudience(t *testing.T) {
	tests := []struct {
		registry     string
		wantAudience string
	}{
		{"myregistry.azurecr.io", "https://management.core.windows.net//.default"},
		{"myregistry.azurecr.cn", "https://management.core.chinacloudapi.cn//.default"},
		{"myregistry.azurecr.us", "https://management.core.usgovcloudapi.net//.default"},
	}

	for _, tt := range tests {
		t.Run(tt.registry, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"refresh_token":"acr-refresh-token"}`))
			}))
			defer server.Close()

			stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: "aad-access-token", ExpiresOn: time.Now().Add(time.Hour)}}
			k := &azureACRKeychain{
				httpClient: newRedirectingClient(server.Listener.Addr().String()),
				credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
					return stubCred, nil
				},
			}

			_, err := k.Resolve(stubResource{registry: tt.registry})
			require.NoError(t, err)
			require.Len(t, stubCred.gotScopes, 1)
			assert.Equal(t, tt.wantAudience, stubCred.gotScopes[0])
		})
	}
}

func TestACRKeychainAcrIdentityTokenErrorsWhenAADTokenAcquisitionFails(t *testing.T) {
	stubCred := &stubTokenCredential{err: errors.New("aad unavailable")}
	k := &azureACRKeychain{
		httpClient: http.DefaultClient,
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return stubCred, nil
		},
	}

	_, err := k.acrIdentityToken(context.Background(), "myregistry.azurecr.io", cloud.AzurePublic)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to acquire Azure AD access token")
}

func TestACRKeychainAcrIdentityTokenErrorsWhenNoARMAudienceConfigured(t *testing.T) {
	k := &azureACRKeychain{
		httpClient: http.DefaultClient,
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return &stubTokenCredential{}, nil
		},
	}

	_, err := k.acrIdentityToken(context.Background(), "myregistry.azurecr.io", cloud.Configuration{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no Azure Resource Manager audience configured")
}

func TestACRKeychainExchangeErrorsOnNonOKStatus(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
	}))
	defer server.Close()

	k := &azureACRKeychain{httpClient: server.Client()}
	_, err := k.exchangeForACRRefreshToken(context.Background(), server.Listener.Addr().String(), "aad-access-token", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
}

func TestACRKeychainExchangeErrorsOnEmptyRefreshToken(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	k := &azureACRKeychain{httpClient: server.Client()}
	_, err := k.exchangeForACRRefreshToken(context.Background(), server.Listener.Addr().String(), "aad-access-token", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no refresh token")
}

func TestACRKeychainExchangeErrorsOnMalformedJSON(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer server.Close()

	k := &azureACRKeychain{httpClient: server.Client()}
	_, err := k.exchangeForACRRefreshToken(context.Background(), server.Listener.Addr().String(), "aad-access-token", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse")
}

func TestACRKeychainExchangeErrorsOnNetworkFailure(t *testing.T) {
	k := &azureACRKeychain{httpClient: &http.Client{Timeout: 2 * time.Second}}
	_, err := k.exchangeForACRRefreshToken(context.Background(), "127.0.0.1:1", "aad-access-token", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to reach ACR token exchange endpoint")
}

func TestACRKeychainExchangeErrorsOnInvalidRegistryURL(t *testing.T) {
	k := &azureACRKeychain{httpClient: http.DefaultClient}
	_, err := k.exchangeForACRRefreshToken(context.Background(), "bad host\n", "aad-access-token", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to build ACR token exchange request")
}

func TestACRKeychainExchangeOmitsTenantWhenEmpty(t *testing.T) {
	var sawTenantParam bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		_, sawTenantParam = r.PostForm["tenant"]
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refresh_token":"acr-refresh-token"}`))
	}))
	defer server.Close()

	k := &azureACRKeychain{httpClient: server.Client()}
	_, err := k.exchangeForACRRefreshToken(context.Background(), server.Listener.Addr().String(), "aad-access-token", "")
	require.NoError(t, err)
	assert.False(t, sawTenantParam)
}

// --- tenantIDFromToken ---

func TestTenantIDFromToken(t *testing.T) {
	token := fakeJWT(t, map[string]any{"tid": "22222222-2222-2222-2222-222222222222", "aud": "https://management.azure.com/"})
	assert.Equal(t, "22222222-2222-2222-2222-222222222222", tenantIDFromToken(token))
}

func TestTenantIDFromTokenHandlesMalformedInput(t *testing.T) {
	assert.Empty(t, tenantIDFromToken("not-a-jwt"))
	assert.Empty(t, tenantIDFromToken("only.two"))
	assert.Empty(t, tenantIDFromToken("one.two.three.four"))
	assert.Empty(t, tenantIDFromToken("header.not-valid-base64!!!.sig"))
	assert.Empty(t, tenantIDFromToken(fakeJWT(t, map[string]any{"aud": "no-tid-claim"})))

	// Valid base64, but the decoded bytes aren't JSON at all.
	notJSONPayload := base64.RawURLEncoding.EncodeToString([]byte("not json"))
	assert.Empty(t, tenantIDFromToken("header."+notJSONPayload+".sig"))
}

// --- end-to-end: a real go-containerregistry pull authenticated through the
// Azure keychain ---
//
// Every other test above checks that Resolve() returns the right
// authn.Authenticator in isolation. This one instead plugs that authenticator
// into a real remote.Get call against a fake OCI Distribution registry that
// enforces the exact challenge/token flow ACR uses, proving the full chain
// actually works together end to end: WWW-Authenticate Bearer challenge on
// /v2/ -> our ACR /oauth2/exchange call -> IdentityToken handed to
// go-containerregistry -> its own OAuth2 refresh_token grant against
// /oauth2/token -> a Bearer-authenticated manifest pull. It also exercises
// newRegistryKeychain's real composition (authn.DefaultKeychain checked
// first, falling through to the Azure keychain), not just the Azure piece in
// isolation.
func TestACRKeychainAuthenticatesARealRegistryPull(t *testing.T) {
	const registryHost = "myregistry.azurecr.io"
	const repo = "team/app"
	const tag = "v1"
	const bearerToken = "bearer-access-token" // #nosec G101 -- test fixture, not a credential
	const manifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":2,"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},"layers":[]}`

	mux := http.NewServeMux()
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://%s/oauth2/token",service=%q`, registryHost, registryHost))
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/oauth2/exchange", func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		assert.Equal(t, "access_token", r.PostForm.Get("grant_type"))
		assert.Equal(t, registryHost, r.PostForm.Get("service"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refresh_token":"acr-refresh-token"}`))
	})
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		assert.Equal(t, "refresh_token", r.PostForm.Get("grant_type"))
		assert.Equal(t, "acr-refresh-token", r.PostForm.Get("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + bearerToken + `"}`))
	})
	mux.HandleFunc("/v2/"+repo+"/manifests/"+tag, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bearerToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		_, _ = w.Write([]byte(manifest))
	})

	server := httptest.NewTLSServer(mux)
	defer server.Close()

	redirectingClient := newRedirectingClient(server.Listener.Addr().String())

	stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: "aad-access-token", ExpiresOn: time.Now().Add(time.Hour)}}
	azureKC := &azureACRKeychain{
		httpClient: redirectingClient,
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return stubCred, nil
		},
	}
	// Mirrors newRegistryKeychain's real composition (authn.DefaultKeychain,
	// then the Azure keychain) rather than using the Azure piece bare - proves
	// the actual production keychain shape, not just its Azure half.
	kc := authn.NewMultiKeychain(authn.DefaultKeychain, azureKC)

	ref, err := name.ParseReference(registryHost + "/" + repo + ":" + tag)
	require.NoError(t, err)

	desc, err := remote.Get(ref,
		remote.WithAuthFromKeychain(kc),
		remote.WithTransport(redirectingClient.Transport),
	)
	require.NoError(t, err)
	assert.Equal(t, 1, stubCred.calls, "the AAD token should be fetched once and then reused for the manifest pull")
	assert.NotEmpty(t, desc.Manifest)
}

func TestACRKeychainCachesCredentialAndTokenAcrossResolves(t *testing.T) {
	const registryHost = "cached.azurecr.io"
	var mu sync.Mutex
	credCalls := 0
	exchangeCalls := 0
	nowTime := time.Unix(1700000000, 0)

	jwtWithExp := func(exp time.Time) string {
		return fakeJWT(t, map[string]any{
			"tid": "22222222-2222-2222-2222-222222222222",
			"exp": exp.Unix(),
		})
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		exchangeCalls++
		callNum := exchangeCalls
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		tok := jwtWithExp(nowTime.Add(5 * time.Minute))
		if callNum > 1 {
			tok = jwtWithExp(nowTime.Add(15 * time.Minute))
		}
		_, _ = w.Write([]byte(`{"refresh_token":"` + tok + `"}`))
	}))
	defer server.Close()

	stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: "aad-tok", ExpiresOn: nowTime.Add(time.Hour)}}
	k := &azureACRKeychain{
		httpClient: newRedirectingClient(server.Listener.Addr().String()),
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			mu.Lock()
			credCalls++
			mu.Unlock()
			return stubCred, nil
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return nowTime
		},
	}

	ref, err := name.ParseReference(registryHost + "/team/app:v1")
	require.NoError(t, err)

	for i := 0; i < 10; i++ {
		auth, err := k.Resolve(ref.Context())
		require.NoError(t, err)
		assert.NotEqual(t, authn.Anonymous, auth)
	}

	assert.Equal(t, 1, credCalls, "credential should be constructed once per cloud")
	assert.Equal(t, 1, stubCred.calls, "AAD token should be fetched once")
	assert.Equal(t, 1, exchangeCalls, "10 Resolves for one host should trigger 1 exchange")

	// Advance past JWT exp - 1m skew -> triggers refresh.
	mu.Lock()
	nowTime = nowTime.Add(5 * time.Minute)
	mu.Unlock()

	auth, err := k.Resolve(ref.Context())
	require.NoError(t, err)
	assert.NotEqual(t, authn.Anonymous, auth)
	assert.Equal(t, 1, credCalls, "credential must remain cached after token expiry")
	assert.Equal(t, 2, exchangeCalls, "expired refresh token should trigger a new exchange")
}

func TestACRKeychainSingleflightCoalescesConcurrentResolves(t *testing.T) {
	const registryHost = "concurrent.azurecr.io"
	var mu sync.Mutex
	exchangeCalls := 0
	entered := make(chan struct{})
	release := make(chan struct{})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		exchangeCalls++
		first := exchangeCalls == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refresh_token":"acr-shared-token"}`))
	}))
	defer server.Close()

	stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: "aad-tok", ExpiresOn: time.Now().Add(time.Hour)}}
	k := &azureACRKeychain{
		httpClient: newRedirectingClient(server.Listener.Addr().String()),
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return stubCred, nil
		},
	}

	ref, err := name.ParseReference(registryHost + "/team/app:v1")
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			auth, resolveErr := k.ResolveContext(context.Background(), ref.Context())
			assert.NoError(t, resolveErr)
			assert.NotEqual(t, authn.Anonymous, auth)
		}()
	}

	<-entered
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	assert.Equal(t, 1, exchangeCalls, "concurrent Resolves for the same host should coalesce into 1 exchange")
}

func TestACRKeychainResolveContextCancelledAbortsAndNonACRSkips(t *testing.T) {
	var credCalls int
	k := &azureACRKeychain{
		httpClient: http.DefaultClient,
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			credCalls++
			return nil, fmt.Errorf("should not be called")
		},
	}

	// Non-ACR host makes zero Azure calls.
	dockerRef, err := name.ParseReference("docker.io/library/alpine:latest")
	require.NoError(t, err)
	auth, err := k.ResolveContext(context.Background(), dockerRef.Context())
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth)
	assert.Equal(t, 0, credCalls)

	// Cancelled ctx aborts immediately with context.Canceled.
	acrRef, err := name.ParseReference("myreg.azurecr.io/team/app:v1")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	auth, err = k.ResolveContext(ctx, acrRef.Context())
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, authn.Anonymous, auth)
	assert.Equal(t, 0, credCalls)
}

func TestSanitizeACRExchangeErrorBodyTruncatesAndRedacts(t *testing.T) {
	jwt := fakeJWT(t, map[string]any{"sub": "test-subject"})
	jwtSig := strings.Split(jwt, ".")[2]
	tokVal := "dummy" + "Val99"
	bearerVal := "opaque" + "Bearer88"
	headerVal := "hdr" + "Bearer77"
	escapedVal := "esc" + "Secret66"
	raw := fmt.Sprintf(
		`{"error":"bad_req","access_%s":"%s","authorization":"Bearer %s","msg":"{\"access_%s\":\"%s\"}","note":"%s authorization: Bearer %s Bearer standalone%s %s"}`,
		"token", tokVal, bearerVal, "token", escapedVal, jwt, headerVal, tokVal, strings.Repeat("x", 400),
	)
	got := sanitizeACRExchangeErrorBody([]byte(raw))
	assert.NotContains(t, got, tokVal)
	assert.NotContains(t, got, bearerVal)
	assert.NotContains(t, got, headerVal)
	assert.NotContains(t, got, escapedVal)
	assert.NotContains(t, got, jwtSig)
	assert.Contains(t, got, "[REDACTED]")
	assert.Contains(t, got, "[REDACTED_JWT]")
	assert.True(t, strings.HasSuffix(got, "... (truncated)"))
	assert.LessOrEqual(t, len(got), acrExchangeErrBodyLimit+len("... (truncated)"))

	// JSON escape sequences (Unicode and escaped slashes) inside values must be fully redacted.
	unicodeEsc := fmt.Sprintf(`{"access_%s":"\u0061%s"}`, "token", "unicVal55")
	gotUnicode := sanitizeACRExchangeErrorBody([]byte(unicodeEsc))
	assert.NotContains(t, gotUnicode, "unicVal55")
	assert.NotContains(t, gotUnicode, `\u0061`)
	assert.Contains(t, gotUnicode, "[REDACTED]")

	slashEsc := fmt.Sprintf(`{"access_%s":"%s\/%s"}`, "token", "prePart", "slashSuffix44")
	gotSlash := sanitizeACRExchangeErrorBody([]byte(slashEsc))
	assert.NotContains(t, gotSlash, "prePart")
	assert.NotContains(t, gotSlash, "slashSuffix44")
	assert.Contains(t, gotSlash, "[REDACTED]")

	// Truncation must preserve valid UTF-8 character boundaries (255 ASCII + 3-byte '€' + tail).
	utf8Input := strings.Repeat("a", acrExchangeErrBodyLimit-1) + "€" + "trailing"
	gotUTF8 := sanitizeACRExchangeErrorBody([]byte(utf8Input))
	assert.True(t, utf8.ValidString(gotUTF8), "truncated output must remain valid UTF-8")
	assert.True(t, strings.HasSuffix(gotUTF8, "... (truncated)"))
	prefix := strings.TrimSuffix(gotUTF8, "... (truncated)")
	assert.LessOrEqual(t, len(prefix), acrExchangeErrBodyLimit)
	assert.Equal(t, strings.Repeat("a", acrExchangeErrBodyLimit-1), prefix)
}

func TestACRKeychainAuthenticatorRefreshesAfterExpiry(t *testing.T) {
	const registryHost = "refresh-auth.azurecr.io"
	var mu sync.Mutex
	nowTime := time.Unix(1700000000, 0)
	exchangeCalls := 0
	var tok1, tok2 string

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		exchangeCalls++
		callNum := exchangeCalls
		curNow := nowTime
		mu.Unlock()
		var tok string
		if callNum == 1 {
			tok = fakeJWT(t, map[string]any{"exp": curNow.Add(2 * time.Minute).Unix()})
			tok1 = tok
		} else {
			tok = fakeJWT(t, map[string]any{"exp": curNow.Add(10 * time.Minute).Unix()})
			tok2 = tok
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refresh_token":"` + tok + `"}`))
	}))
	defer server.Close()

	stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: "aad-tok", ExpiresOn: nowTime.Add(time.Hour)}}
	k := &azureACRKeychain{
		httpClient: newRedirectingClient(server.Listener.Addr().String()),
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return stubCred, nil
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return nowTime
		},
	}

	ref, err := name.ParseReference(registryHost + "/team/app:v1")
	require.NoError(t, err)

	auth, err := k.ResolveContext(context.Background(), ref.Context())
	require.NoError(t, err)
	cfg1, err := auth.Authorization()
	require.NoError(t, err)
	assert.Equal(t, tok1, cfg1.IdentityToken)
	assert.Equal(t, 1, exchangeCalls)

	// Advance past tok1's exp - 1m skew and call Authorization on the SAME authenticator.
	mu.Lock()
	nowTime = nowTime.Add(90 * time.Second)
	mu.Unlock()

	cfg2, err := auth.Authorization()
	require.NoError(t, err)
	assert.Equal(t, tok2, cfg2.IdentityToken)
	assert.NotEqual(t, tok1, tok2)
	assert.Equal(t, 2, exchangeCalls)
}

func TestACRKeychainNearExpiryJWTIsNotCachedForFallbackInterval(t *testing.T) {
	now := time.Unix(1700000000, 0)
	k := &azureACRKeychain{
		now: func() time.Time { return now },
	}
	for _, tc := range []struct {
		name      string
		delta     time.Duration
		wantCache bool
	}{
		{name: "already expired", delta: -10 * time.Second, wantCache: false},
		{name: "expires in 30s (within skew)", delta: 30 * time.Second, wantCache: false},
		{name: "expires at exactly 1m skew", delta: time.Minute, wantCache: false},
		{name: "expires in 61s (just outside skew)", delta: 61 * time.Second, wantCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok := fakeJWT(t, map[string]any{"exp": now.Add(tc.delta).Unix()})
			k.setCachedToken(tc.name+".azurecr.io", tok, now)
			_, ok := k.getCachedToken(tc.name+".azurecr.io", now)
			assert.Equal(t, tc.wantCache, ok)
		})
	}
	// Expired entries are evicted when accessed after expiry.
	soon := fakeJWT(t, map[string]any{"exp": now.Add(61 * time.Second).Unix()})
	k.setCachedToken("evict.azurecr.io", soon, now)
	_, ok := k.getCachedToken("evict.azurecr.io", now.Add(2*time.Second))
	assert.False(t, ok)
	k.tokenMu.RLock()
	_, exists := k.tokenCache["evict.azurecr.io"]
	k.tokenMu.RUnlock()
	assert.False(t, exists, "expired entry must be deleted from tokenCache")
}

func TestNewACRKeychainImplementsContextKeychainDirectly(t *testing.T) {
	kc := newACRKeychain()
	_, ok := kc.(authn.ContextKeychain)
	assert.True(t, ok, "newACRKeychain must expose authn.ContextKeychain without a blind 30m RefreshingKeychain wrapper")
}

func TestACRKeychainSingleflightLeaderCancelDoesNotFailFollower(t *testing.T) {
	const registryHost = "leadercancel.azurecr.io"
	entered := make(chan struct{})
	release := make(chan struct{})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refresh_token":"acr-shared-after-cancel"}`))
	}))
	defer server.Close()

	stubCred := &stubTokenCredential{token: azcore.AccessToken{Token: "aad-tok", ExpiresOn: time.Now().Add(time.Hour)}}
	k := &azureACRKeychain{
		httpClient: newRedirectingClient(server.Listener.Addr().String()),
		credProvider: func(cloud.Configuration) (azcore.TokenCredential, error) {
			return stubCred, nil
		},
	}

	ref, err := name.ParseReference(registryHost + "/team/app:v1")
	require.NoError(t, err)

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, resolveErr := k.ResolveContext(leaderCtx, ref.Context())
		leaderDone <- resolveErr
	}()

	<-entered
	followerDone := make(chan authn.Authenticator, 1)
	followerErr := make(chan error, 1)
	go func() {
		auth, resolveErr := k.ResolveContext(context.Background(), ref.Context())
		followerErr <- resolveErr
		followerDone <- auth
	}()

	time.Sleep(25 * time.Millisecond)
	cancelLeader()
	assert.ErrorIs(t, <-leaderDone, context.Canceled)

	close(release)
	require.NoError(t, <-followerErr)
	assert.NotEqual(t, authn.Anonymous, <-followerDone, "follower with live ctx must still receive credentials when leader cancels")
}
