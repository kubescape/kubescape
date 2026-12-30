package imagescan

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestECRLoginAcceptsRegistryURLForms(t *testing.T) {
	for _, tt := range []struct {
		name     string
		registry string
		region   string
	}{
		// Plain hosts accepted before URL forms were supported.
		{"standard", "123456789012.dkr.ecr.us-east-1.amazonaws.com", "us-east-1"},
		{"gov", "999999999999.dkr.ecr.us-gov-west-1.amazonaws.com", "us-gov-west-1"},
		{"fips", "123456789012.dkr.ecr-fips.us-east-1.amazonaws.com", "us-east-1"},
		{"dual-stack", "123456789012.dkr-ecr.eu-west-1.on.aws", "eu-west-1"},
		{"dual-stack fips", "123456789012.dkr-ecr-fips.us-east-2.on.aws", "us-east-2"},
		{"china", "123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn", "cn-north-1"},
		{"china dual-stack", "123456789012.dkr-ecr.cn-northwest-1.on.amazonwebservices.com.cn", "cn-northwest-1"},
		// URL forms: the scheme never reaches the registry, so it is dropped.
		{"https", "https://123456789012.dkr.ecr.us-east-1.amazonaws.com", "us-east-1"},
		{"upper-case https", "HTTPS://123456789012.dkr.ecr.us-east-1.amazonaws.com", "us-east-1"},
		{"http", "http://123456789012.dkr.ecr.us-east-1.amazonaws.com", "us-east-1"},
		{"trailing slash", "123456789012.dkr.ecr.us-east-1.amazonaws.com/", "us-east-1"},
		{"surrounding spaces", "  123456789012.dkr.ecr.us-east-1.amazonaws.com\t", "us-east-1"},
		{"https dual-stack trailing slash", " https://123456789012.dkr-ecr.eu-west-1.on.aws// ", "eu-west-1"},
		{"https china dual-stack", "https://123456789012.dkr-ecr.cn-north-1.on.amazonwebservices.com.cn", "cn-north-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adaptor := NewAWSECRAdaptor()
			var gotRegion string
			adaptor.configProvider = func(_ context.Context, options ...func(*config.LoadOptions) error) (aws.Config, error) {
				var opts config.LoadOptions
				for _, apply := range options {
					require.NoError(t, apply(&opts))
				}
				gotRegion = opts.Region
				return aws.Config{Region: opts.Region}, nil
			}
			adaptor.clientFactory = func(aws.Config) ECRAPI { return &mockECRClient{} }

			require.NoError(t, adaptor.Login(context.Background(), tt.registry, RegistryCredentials{}))
			assert.Equal(t, tt.region, gotRegion)
			assert.NotNil(t, adaptor.clientSnapshot())
		})
	}
}

func TestECRLoginRejectsInvalidRegistryURLForms(t *testing.T) {
	for _, tt := range []struct {
		name     string
		registry string
		wantErr  string
	}{
		{"empty", "", "invalid ecr registry: registry host cannot be empty"},
		{"spaces only", "   ", "invalid ecr registry: registry host cannot be empty"},
		{"scheme only", "https://", "invalid ecr registry: registry host cannot be empty"},
		{"scheme and slash only", "http:///", "invalid ecr registry: registry host cannot be empty"},
		{"userinfo", "user:pw@123456789012.dkr.ecr.us-east-1.amazonaws.com", "invalid ecr registry: registry host must not contain userinfo"},
		{"https userinfo", "https://user:pw@123456789012.dkr.ecr.us-east-1.amazonaws.com", "invalid ecr registry: registry host must not contain userinfo"},
		{"at sign in region", "123456789012.dkr.ecr.us@east-1.amazonaws.com", "invalid ecr registry: registry host must not contain userinfo"},
		{"bad account", "123456789012x.dkr.ecr.us-east-1.amazonaws.com", `ECR registry "123456789012x.dkr.ecr.us-east-1.amazonaws.com" must contain a 12-digit account ID`},
		{"https bad account", "https://12345.dkr.ecr.us-east-1.amazonaws.com", `ECR registry "12345.dkr.ecr.us-east-1.amazonaws.com" must contain a 12-digit account ID`},
		{"repository path", "https://123456789012.dkr.ecr.us-east-1.amazonaws.com/repo", "invalid private ECR registry"},
		{"not ecr", "https://not-ecr.example", "invalid private ECR registry"},
		{"public ecr", "public.ecr.aws", "invalid private ECR registry"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adaptor := NewAWSECRAdaptor()
			adaptor.configProvider = func(context.Context, ...func(*config.LoadOptions) error) (aws.Config, error) {
				t.Fatal("rejected registry must not load AWS config")
				return aws.Config{}, nil
			}

			err := adaptor.Login(context.Background(), tt.registry, RegistryCredentials{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.Nil(t, adaptor.clientSnapshot())
		})
	}
}
