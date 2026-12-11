package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	resultsdiff "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
	"github.com/spf13/cobra"
)

var (
	imageExample = fmt.Sprintf(`
  Scan one or more images for vulnerabilities. 

  # Scan the 'nginx' image
  %[1]s scan image "nginx"

  # Scan several images in a single run, sharing one vulnerability database load
  %[1]s scan image "nginx:1.27" "redis:7" "postgres:16"

  # Scan several images with four concurrent workers
  %[1]s scan image "nginx:1.27" "redis:7" --image-scan-concurrency 4

  # Scan the 'nginx' image and see the full report 
  %[1]s scan image "nginx" -v

  # Scan the 'nginx' image and use exceptions
  # (exceptions require registry references; archive, directory, and SBOM
  # inputs combined with --exceptions fail per image with
  # "Image Exceptions/Unsupported Input")
  %[1]s scan image "nginx" --exceptions exceptions.json

  # Scan the linux/amd64 variant from a multi-architecture image index
  %[1]s scan image "nginx" --platform linux/amd64

  # Fail only on High or Critical vulnerabilities that are new since a saved report
  %[1]s scan image "app:pr-42" --baseline app-main.json --baseline-fail-on-new --baseline-severity-threshold high

`, cautils.ExecName())
)

// getImageCmd returns the scan image command
func getImageCmd(ks meta.IKubescape, scanInfo *cautils.ScanInfo) *cobra.Command {
	var registryProvider, registryOrg, registryUser, registryURL string
	cmd := &cobra.Command{
		Use:     "image <image>:<tag> [<image>:<tag>...] [flags]",
		Short:   "Scan one or more images for vulnerabilities",
		Example: imageExample,
		Args: func(cmd *cobra.Command, args []string) error {
			return validateImageCmdInputs(args, registryProvider, registryOrg, registryUser, registryURL)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}

			ctx, cancel := deriveTimeoutContext(scanInfo, ks)
			defer cancel()

			if err := validateImageCmdInputs(args, registryProvider, registryOrg, registryUser, registryURL); err != nil {
				return err
			}

			// Validate the effective command mode, before the core image scanner runs.
			scanInfo.SetScanType(cautils.ScanTypeImage)
			if err := shared.ValidateCommonScanFlags(cmd, scanInfo, shared.ImageScanFormats); err != nil {
				return err
			}
			if len(scanInfo.ExcludeControls) > 0 || commandFlagChanged(cmd, "exclude-controls") {
				return fmt.Errorf("--exclude-controls is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if scanInfo.SkipControls != "" || commandFlagChanged(cmd, "skip-controls") {
				return fmt.Errorf("--skip-controls is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if scanInfo.IncludeControls != "" || commandFlagChanged(cmd, "include-controls") {
				return fmt.Errorf("--include-controls is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if scanInfo.CustomRules != "" || commandFlagChanged(cmd, "custom-rules") {
				return fmt.Errorf("--custom-rules is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if scanInfo.ControlTimeout != 0 || commandFlagChanged(cmd, "control-timeout") {
				return fmt.Errorf("--control-timeout is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if scanInfo.ControlsVersion != "" || commandFlagChanged(cmd, "controls-version") {
				return fmt.Errorf("--controls-version is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if (scanInfo.BaselineGranularity != "" && scanInfo.BaselineGranularity != "evidence") || commandFlagChanged(cmd, "baseline-granularity") {
				return fmt.Errorf("--baseline-granularity is not supported for image scans: an image baseline is compared by vulnerability, package and package type")
			}
			if scanInfo.ComplianceThreshold != 0 || commandFlagChanged(cmd, "compliance-threshold") {
				return fmt.Errorf("--compliance-threshold is not supported for image scans: an image scan evaluates vulnerabilities, not posture compliance scores (use --severity-threshold instead)")
			}
			if scanInfo.FailCoverageThreshold != 0 || commandFlagChanged(cmd, "fail-coverage-below") {
				return fmt.Errorf("--fail-coverage-below is not supported for image scans: an image scan evaluates vulnerabilities, not posture control coverage (use --severity-threshold instead)")
			}
			if scanInfo.FailOnDegradedConfig || commandFlagChanged(cmd, "fail-on-degraded-config") {
				return fmt.Errorf("--fail-on-degraded-config is not supported for image scans: an image scan evaluates vulnerabilities, not posture control configurations")
			}
			if scanInfo.ControlsInputs != "" || commandFlagChanged(cmd, "controls-config") {
				return fmt.Errorf("--controls-config is not supported for image scans: an image scan evaluates vulnerabilities, not posture controls")
			}
			if scanInfo.IncludeNamespaces != "" || commandFlagChanged(cmd, "include-namespaces") {
				return fmt.Errorf("--include-namespaces is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes namespaces")
			}
			if scanInfo.ExcludedNamespaces != "" || commandFlagChanged(cmd, "exclude-namespaces") {
				return fmt.Errorf("--exclude-namespaces is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes namespaces")
			}
			if scanInfo.IncludeKinds != "" || commandFlagChanged(cmd, "include-kinds") {
				return fmt.Errorf("--include-kinds is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes resource kinds")
			}
			if scanInfo.ExcludeKinds != "" || commandFlagChanged(cmd, "exclude-kinds") {
				return fmt.Errorf("--exclude-kinds is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes resource kinds")
			}
			if scanInfo.LabelSelector != "" || commandFlagChanged(cmd, "label-selector") {
				return fmt.Errorf("--label-selector is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes resource labels")
			}
			if scanInfo.Incremental || commandFlagChanged(cmd, "incremental") {
				return fmt.Errorf("--incremental is not supported for image scans: an image scan evaluates vulnerabilities, not cached resource manifests")
			}
			if scanInfo.DryRun || commandFlagChanged(cmd, "dry-run") {
				return fmt.Errorf("--dry-run is not supported for image scans: an image scan evaluates vulnerabilities, not cluster resource permissions")
			}
			if len(scanInfo.HelmValueFiles) > 0 || commandFlagChanged(cmd, "values") {
				return fmt.Errorf("--values is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if len(scanInfo.HelmSetValues) > 0 || commandFlagChanged(cmd, "set") {
				return fmt.Errorf("--set is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if len(scanInfo.HelmSetStringValues) > 0 || commandFlagChanged(cmd, "set-string") {
				return fmt.Errorf("--set-string is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if len(scanInfo.HelmSetFileValues) > 0 || commandFlagChanged(cmd, "set-file") {
				return fmt.Errorf("--set-file is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if scanInfo.HelmReleaseName != "" || commandFlagChanged(cmd, "release-name") {
				return fmt.Errorf("--release-name is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if scanInfo.HelmReleaseNamespace != "" || commandFlagChanged(cmd, "release-namespace") {
				return fmt.Errorf("--release-namespace is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if scanInfo.HelmKubeVersion != "" || commandFlagChanged(cmd, "kube-version") {
				return fmt.Errorf("--kube-version is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if len(scanInfo.HelmAPIVersions) > 0 || commandFlagChanged(cmd, "api-versions") {
				return fmt.Errorf("--api-versions is not supported for image scans: an image scan evaluates vulnerabilities, not Helm charts")
			}
			if scanInfo.FilePath != "" || commandFlagChanged(cmd, "file-path") {
				return fmt.Errorf("--file-path is not supported for image scans: an image scan evaluates vulnerabilities, not local manifest files")
			}
			if scanInfo.HostSensorEnabled.Get() != nil || commandFlagChanged(cmd, "host-scan") {
				return fmt.Errorf("--host-scan is not supported for image scans: an image scan evaluates vulnerabilities, not cluster host nodes")
			}
			if scanInfo.PrintAttackTree || commandFlagChanged(cmd, "print-attack-tree") {
				return fmt.Errorf("--print-attack-tree is not supported for image scans: an image scan evaluates vulnerabilities, not posture attack paths")
			}
			if scanInfo.EnableRegoPrint || commandFlagChanged(cmd, "enable-rego-prints") {
				return fmt.Errorf("--enable-rego-prints is not supported for image scans: an image scan evaluates vulnerabilities, not Rego rules")
			}
			if commandFlagChanged(cmd, "whole-cluster-policy") {
				return fmt.Errorf("--whole-cluster-policy is not supported for image scans: an image scan evaluates vulnerabilities, not whole-cluster controls")
			}
			if scanInfo.EnableStreaming || commandFlagChanged(cmd, "enable-streaming") {
				return fmt.Errorf("--enable-streaming is not supported for image scans: an image scan evaluates vulnerabilities, not cluster resource streaming")
			}
			if scanInfo.CustomClusterName != "" || commandFlagChanged(cmd, "cluster-name") {
				return fmt.Errorf("--cluster-name is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes clusters")
			}
			if len(scanInfo.LabelsToCopy) > 0 || commandFlagChanged(cmd, "labels-to-copy") {
				return fmt.Errorf("--labels-to-copy is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes workload labels")
			}
			if scanInfo.FleetReport != "" || commandFlagChanged(cmd, "fleet-report") {
				return fmt.Errorf("--fleet-report is not supported for image scans: an image scan evaluates vulnerabilities, not multi-cluster fleet reports")
			}
			if scanInfo.ReferenceCluster != "" || commandFlagChanged(cmd, "reference-cluster") {
				return fmt.Errorf("--reference-cluster is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes clusters")
			}
			if commandFlagChanged(cmd, "parallel") {
				return fmt.Errorf("--parallel is not supported for image scans: an image scan evaluates vulnerabilities, not multi-cluster scans (use --image-scan-concurrency instead)")
			}
			if commandFlagChanged(cmd, "retries") {
				return fmt.Errorf("--retries is not supported for image scans: an image scan evaluates vulnerabilities, not Kubernetes cluster API servers")
			}
			if commandFlagChanged(cmd, "fleet-config") {
				return fmt.Errorf("--fleet-config is not supported for image scans: an image scan evaluates vulnerabilities, not multi-cluster fleet configurations")
			}
			if commandFlagChanged(cmd, "scan-contract") {
				return fmt.Errorf("--scan-contract is supported for posture scans, not image scans")
			}
			if commandFlagChanged(cmd, "contract") {
				return fmt.Errorf("--contract is supported for posture scans, not image scans")
			}
			if commandFlagChanged(cmd, "contract-allow") {
				return fmt.Errorf("--contract-allow is supported for posture scans, not image scans")
			}
			if err := shared.ValidateImageScanAnonymization(scanInfo); err != nil {
				return err
			}
			if err := validateBaselineInputs(cmd, scanInfo); err != nil {
				return err
			}
			if err := validateImageBaselineReport(scanInfo.Baseline); err != nil {
				return err
			}
			if err := shared.ValidateImageScanInfo(scanInfo); err != nil {
				return err
			}
			credentials := shared.ImageCredentials{
				Authority: scanInfo.RegistryAuthority,
				Username:  scanInfo.RegistryUsername,
				Password:  scanInfo.RegistryPassword,
				Token:     scanInfo.RegistryToken,
			}.Trimmed()
			if err := shared.ValidateImageCredentials(credentials); err != nil {
				return err
			}
			if strings.EqualFold(strings.TrimSpace(registryProvider), "harbor") {
				if err := validateHarborCredentialTransport(ctx, registryURL, credentials); err != nil {
					return err
				}
			}

			// The invocation is valid from this point on. Runtime and result-gate
			// failures should not print command usage.
			cmd.SilenceUsage = true

			images := normalizeImageArgs(args)
			if strings.TrimSpace(registryProvider) != "" {
				enumerated, err := enumerateRegistryImages(ctx, registryProvider, registryOrg, registryUser, registryURL, credentials)
				if err != nil {
					return err
				}
				images = mergeEnumeratedImages(images, enumerated)
			}

			imgScanInfo := &metav1.ImageScanInfo{
				Authority:          credentials.Authority,
				Images:             images,
				Platform:           scanInfo.ImagePlatform,
				Username:           credentials.Username,
				Password:           credentials.Password,
				Token:              credentials.Token,
				Exceptions:         scanInfo.UseExceptions,
				UseDefaultMatchers: scanInfo.UseDefaultMatchers,
			}
			if isGHCRProvider(registryProvider) && imgScanInfo.Token != "" && imgScanInfo.Username == "" && imgScanInfo.Password == "" {
				imgScanInfo.Username = "oauth2"
				imgScanInfo.Password = imgScanInfo.Token
				imgScanInfo.Token = ""
			}
			scanInfo.InputPatterns = images

			exceedsSeverityThreshold, err := ks.ScanImageContext(ctx, imgScanInfo, scanInfo)
			if !exceedsSeverityThreshold {
				return err
			}

			// Keep the severity breach visible when an exploitability gate or
			// another deferred failure is reported alongside it.
			thresholdErr := fmt.Errorf("result exceeds severity threshold: %s", scanInfo.FailThresholdSeverity)
			if err == nil {
				return thresholdErr
			}
			return errors.Join(err, thresholdErr)
		},
	}

	cmd.PersistentFlags().StringVarP(&scanInfo.RegistryUsername, "username", "u", "", "Username for registry login")
	cmd.PersistentFlags().StringVarP(&scanInfo.RegistryPassword, "password", "p", "", "Password for registry login")
	cmd.PersistentFlags().StringVar(&scanInfo.ImagePlatform, "platform", "", "OCI platform to scan, for example linux/amd64 or linux/arm64/v8")
	cmd.Flags().StringVar(&registryProvider, "registry", "", "Container registry provider to enumerate images from (e.g. ghcr)")
	cmd.Flags().StringVar(&registryOrg, "org", "", "Organization or namespace to enumerate when --registry is set")
	cmd.Flags().StringVar(&registryUser, "user", "", "User account to enumerate when --registry is set")
	cmd.Flags().StringVar(&registryURL, "registry-url", "", "Registry address for self-hosted providers (required for --registry harbor), e.g. harbor.example.com or https://harbor.example.com:8443")

	return cmd
}

func validateImageCmdInputs(args []string, registryProvider, registryOrg, registryUser, registryURL string) error {
	reg := strings.TrimSpace(registryProvider)
	org := strings.TrimSpace(registryOrg)
	user := strings.TrimSpace(registryUser)
	regURL := strings.TrimSpace(registryURL)
	if reg == "" {
		if org != "" || user != "" {
			return errors.New("--org and --user require --registry")
		}
		if regURL != "" {
			return errors.New("--registry-url requires --registry")
		}
		return validateImageArgs(args)
	}
	if org == "" && user == "" {
		return errors.New("--registry requires --org or --user")
	}
	if org != "" && user != "" {
		return errors.New("--org and --user cannot be used together")
	}
	switch strings.ToLower(reg) {
	case "ghcr", "ghcr.io":
		if regURL != "" {
			return errors.New("--registry-url is not supported for --registry ghcr")
		}
	case "quay", "quay.io":
		if user != "" {
			return errors.New("--user is not supported for --registry quay (use --org)")
		}
		if regURL != "" {
			return errors.New("--registry-url is not supported for --registry quay")
		}
	case "harbor":
		if user != "" {
			return errors.New("--user is not supported for --registry harbor (use --org)")
		}
		if regURL == "" {
			return errors.New("--registry harbor requires --registry-url")
		}
		if err := validateHarborRegistryURL(regURL); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported --registry provider %q (supported: ghcr, quay, harbor)", registryProvider)
	}
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("image name cannot be empty")
		}
	}
	return nil
}

// validateHarborRegistryURL rejects addresses whose image references the scanner would resolve elsewhere.
func validateHarborRegistryURL(raw string) error {
	scheme, host := splitHarborRegistryURL(raw)
	if host == "" {
		return errors.New("--registry-url must include a host")
	}
	ref, err := reference.ParseNormalizedNamed(host + "/project/image")
	if err != nil {
		return fmt.Errorf("invalid --registry-url %q: %w", raw, err)
	}
	if reference.Domain(ref) != host {
		return fmt.Errorf("--registry-url %q has no dot or port, so image names built from it would point to Docker Hub; add the port, for example %s:443", raw, host)
	}
	if scheme == "http" {
		reg, err := name.NewRegistry(host)
		if err != nil {
			return fmt.Errorf("invalid --registry-url %q: %w", raw, err)
		}
		if reg.Scheme() != "http" {
			return fmt.Errorf("image scans of %s use HTTPS, so --registry-url with http:// only works for localhost, loopback and private network addresses; use https://", host)
		}
	}
	return nil
}

func splitHarborRegistryURL(raw string) (scheme, host string) {
	host = strings.TrimSpace(raw)
	lower := strings.ToLower(host)
	scheme = "https"
	if strings.HasPrefix(lower, "http://") {
		scheme = "http"
		host = host[len("http://"):]
	} else if strings.HasPrefix(lower, "https://") {
		host = host[len("https://"):]
	}
	return scheme, strings.TrimRight(host, "/")
}

// validateHarborCredentialTransport rejects credentials for hosts whose image scans may fall back to plain http.
func validateHarborCredentialTransport(ctx context.Context, registryURL string, credentials shared.ImageCredentials) error {
	_, host := splitHarborRegistryURL(registryURL)
	reg, err := name.NewRegistry(host)
	if err != nil {
		return fmt.Errorf("invalid --registry-url %q: %w", registryURL, err)
	}
	if reg.Scheme() != "http" {
		return nil
	}
	if credentials.Token != "" || (credentials.Username != "" && credentials.Password != "") {
		return fmt.Errorf("registry credentials can't be used with --registry-url %s: scans of localhost, loopback and private IP addresses can fall back to plain http and send them unencrypted; use a DNS name for this Harbor", host)
	}
	cfg, err := savedDockerCredentials(ctx, reg)
	if err != nil {
		return fmt.Errorf("reading docker credentials for %s: %w", host, err)
	}
	if cfg != nil && *cfg != (authn.AuthConfig{}) {
		return fmt.Errorf("--registry-url %s has saved credentials in your docker config, and scans of localhost, loopback and private IP addresses can fall back to plain http and send them unencrypted; use a DNS name for this Harbor", host)
	}
	return nil
}

var resolveDockerCredentials = func(reg name.Registry) (*authn.AuthConfig, error) {
	auth, err := authn.DefaultKeychain.Resolve(reg)
	if err != nil {
		return nil, err
	}
	return auth.Authorization()
}

// savedDockerCredentials stops waiting when ctx ends, because a docker credential helper can hang and the lookup takes no context.
func savedDockerCredentials(ctx context.Context, reg name.Registry) (*authn.AuthConfig, error) {
	type result struct {
		cfg *authn.AuthConfig
		err error
	}
	done := make(chan result, 1)
	go func() {
		cfg, err := resolveDockerCredentials(reg)
		done <- result{cfg, err}
	}()
	select {
	case r := <-done:
		return r.cfg, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func mergeEnumeratedImages(existing, enumerated []string) []string {
	merged := make([]string, 0, len(existing)+len(enumerated))
	seen := make(map[string]struct{}, len(existing)+len(enumerated))
	for _, img := range existing {
		if _, dup := seen[img]; !dup {
			seen[img] = struct{}{}
			merged = append(merged, img)
		}
	}
	for _, img := range enumerated {
		img = strings.TrimSpace(img)
		if img == "" {
			continue
		}
		if _, dup := seen[img]; !dup {
			seen[img] = struct{}{}
			merged = append(merged, img)
		}
	}
	return merged
}

var (
	ghcrAdaptorFactory   = imagescan.NewGHCRAdaptor
	quayAdaptorFactory   = imagescan.NewQuayAdaptor
	harborAdaptorFactory = imagescan.NewHarborAdaptor
)

func isGHCRProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "ghcr", "ghcr.io":
		return true
	default:
		return false
	}
}

func enumerateRegistryImages(ctx context.Context, provider, org, user, registryURL string, credentials shared.ImageCredentials) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "ghcr", "ghcr.io":
		adaptor := ghcrAdaptorFactory()
		defer func() { _ = adaptor.Destroy() }()
		if err := adaptor.Login(ctx, "ghcr.io", imagescan.RegistryCredentials{
			Authority: credentials.Authority,
			Username:  credentials.Username,
			Password:  credentials.Password,
			Token:     credentials.Token,
		}); err != nil {
			return nil, err
		}
		owner, isOrg := strings.TrimSpace(org), true
		if owner == "" {
			owner, isOrg = strings.TrimSpace(user), false
		}
		images, err := adaptor.ListImages(ctx, owner, isOrg)
		if err != nil {
			return nil, err
		}
		if len(images) == 0 {
			return nil, fmt.Errorf("no tagged images found in ghcr for %q", owner)
		}
		return images, nil
	case "quay", "quay.io":
		adaptor := quayAdaptorFactory()
		defer func() { _ = adaptor.Destroy() }()
		if err := adaptor.Login(ctx, "quay.io", imagescan.RegistryCredentials{
			Authority: credentials.Authority,
			Username:  credentials.Username,
			Password:  credentials.Password,
			Token:     credentials.Token,
		}); err != nil {
			return nil, err
		}
		images, err := adaptor.ListImages(ctx, strings.TrimSpace(org))
		if err != nil {
			return nil, err
		}
		if len(images) == 0 {
			return nil, fmt.Errorf("no tagged images found in quay for %q", strings.TrimSpace(org))
		}
		return images, nil
	case "harbor":
		adaptor := harborAdaptorFactory()
		defer func() { _ = adaptor.Destroy() }()
		if err := adaptor.Login(ctx, registryURL, imagescan.RegistryCredentials{
			Authority: credentials.Authority,
			Username:  credentials.Username,
			Password:  credentials.Password,
			Token:     credentials.Token,
		}); err != nil {
			return nil, err
		}
		images, err := adaptor.ListImages(ctx, strings.TrimSpace(org))
		if err != nil {
			return nil, err
		}
		if len(images) == 0 {
			return nil, fmt.Errorf("no tagged images found in harbor for %q", strings.TrimSpace(org))
		}
		return images, nil
	default:
		return nil, fmt.Errorf("unsupported --registry provider %q (supported: ghcr, quay, harbor)", provider)
	}
}

func validateImageArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("the command takes at least one image name as an argument")
	}
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("image name cannot be empty")
		}
	}
	return nil
}

// normalizeImageArgs trims whitespace, deduplicates image scan targets, and canonicalizes
// paths to local tarball archives with their expected source prefix.
func normalizeImageArgs(args []string) []string {
	images := make([]string, 0, len(args))
	seen := make(map[string]struct{}, len(args))
	for _, arg := range args {
		image := localArchiveReference(strings.TrimSpace(arg))
		if _, duplicate := seen[image]; duplicate {
			continue
		}
		seen[image] = struct{}{}
		images = append(images, image)
	}
	return images
}

// localArchiveReference checks whether image names an existing local .tar archive file
// without an explicit archive scheme prefix, canonicalizing it to "docker-archive:<path>".
func localArchiveReference(image string) string {
	if !strings.HasSuffix(image, ".tar") || strings.HasPrefix(image, "docker-archive:") || strings.HasPrefix(image, "oci-archive:") {
		return image
	}
	if _, err := os.Stat(image); err != nil {
		return image
	}
	return "docker-archive:" + image
}

func validateImageBaselineReport(path string) error {
	if path == "" {
		return nil
	}
	switch resultsdiff.ReportKindOf(path) {
	case resultsdiff.VulnerabilityReport:
		return nil
	case resultsdiff.PostureReport:
		return fmt.Errorf("--baseline %q is a posture report: an image scan is compared against a report from %q", path, cautils.ExecName()+" scan image --format json")
	default:
		return fmt.Errorf("--baseline %q is not a readable image scan report: create one with %q", path, cautils.ExecName()+" scan image --format json")
	}
}
