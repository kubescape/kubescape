package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/meta"
	metav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	resultsdiff "github.com/kubescape/kubescape/v4/core/pkg/resultshandling/diff"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry"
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
  # Scan matching packages and tags from a GHCR organization
  %[1]s scan image --registry ghcr --org acme --package-filter "backend-*" --tag-filter "v2.*"

  # Scan matching repositories and tags from a Quay organization
  %[1]s scan image --registry quay --org acme --package-filter "backend-*" --tag-filter "v2.*"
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
	var registryFilters imagescan.RegistryFilters
	var allowHTTPRegistry bool
	var listOnly bool
	var trustedTokenHosts []string
	cmd := &cobra.Command{
		Use:     "image <image>:<tag> [<image>:<tag>...] [flags]",
		Short:   "Scan one or more images for vulnerabilities",
		Example: imageExample,
		Args: func(cmd *cobra.Command, args []string) error {
			if listOnly {
				scanInfo.Format = strings.ToLower(strings.TrimSpace(scanInfo.Format))
				if err := validateRegistryListOnly(cmd, args, registryProvider, scanInfo.Format); err != nil {
					return err
				}
			}
			if err := validateRegistryFilters(registryProvider, registryFilters); err != nil {
				return err
			}
			return validateImageCmdInputs(args, registryProvider, registryOrg, registryUser, registryURL, allowHTTPRegistry)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			listOutput := cmd.OutOrStdout()

			if listOnly {
				originalStdout := os.Stdout
				defer func() { os.Stdout = originalStdout }()
				os.Stdout = os.Stderr
			}

			if ks == nil {
				return errors.New("uninitialized kubescape interface")
			}

			ctx, cancel := deriveTimeoutContext(scanInfo, ks)
			defer cancel()

			if err := validateImageCmdInputs(args, registryProvider, registryOrg, registryUser, registryURL, allowHTTPRegistry); err != nil {
				return err
			}
			if err := validateRegistryFilters(registryProvider, registryFilters); err != nil {
				return err
			}

			// Validate the effective command mode, before the core image scanner runs.
			scanInfo.SetScanType(cautils.ScanTypeImage)
			if scanInfo.Submit.GetBool() || commandFlagChanged(cmd, "submit") {
				return fmt.Errorf("--submit is not supported for image scans: image scan results are not uploaded to Kubescape SaaS")
			}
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
			if len(scanInfo.UseFrom) > 0 || commandFlagChanged(cmd, "use-from") {
				return fmt.Errorf("--use-from is not supported for image scans: an image scan evaluates vulnerabilities, not posture policies")
			}
			if scanInfo.UseDefault || commandFlagChanged(cmd, "use-default") {
				return fmt.Errorf("--use-default is not supported for image scans: an image scan evaluates vulnerabilities, not posture policies")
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
			if p := strings.ToLower(strings.TrimSpace(registryProvider)); p == "harbor" || p == "docker-v2" || p == "dockerv2" || p == "registry-v2" {
				if err := validateHarborRegistryMapping(registryURL, scanInfo.RegistryMapping, allowHTTPRegistry); err != nil {
					return err
				}
				// Registry image references use the lowercased host, and the scanner matches the authority exactly;
				// credentials without an authority are scoped to the registry host so they are not sent to other images.
				_, regHost := splitHarborRegistryURL(registryURL)
				hasAuthenticator := credentials.Token != "" || (credentials.Username != "" && credentials.Password != "")
				if strings.EqualFold(credentials.Authority, regHost) || (credentials.Authority == "" && hasAuthenticator) {
					credentials.Authority = regHost
				}
			}

			// The invocation is valid from this point on. Runtime and result-gate
			// failures should not print command usage.
			cmd.SilenceUsage = true

			images := normalizeImageArgs(args)
			var listingErr error
			if strings.TrimSpace(registryProvider) != "" {
				enumerated, err := enumerateRegistryImages(ctx, registryProvider, registryOrg, registryUser, registryURL, allowHTTPRegistry, credentials, registryFilters, trustedTokenHosts...)
				if err != nil {
					err = &registryListingError{err: err}
					var incomplete *imagescan.GHCRIncompleteListingError
					if !errors.As(err, &incomplete) {
						if !listOnly && telemetry.Active() {
							telemetry.RecordScan(ctx, telemetry.ScanOutcome{
								Target:     string(cautils.ScanTypeImage),
								Incomplete: true,
							})
						}
						return err
					}
					listingErr = err
					logger.L().Warning(incomplete.Error())
				}
				images = mergeEnumeratedImages(images, enumerated)
				if len(images) == 0 && listingErr != nil {
					if !listOnly && telemetry.Active() {
						telemetry.RecordScan(ctx, telemetry.ScanOutcome{
							Target:     string(cautils.ScanTypeImage),
							Incomplete: true,
						})
					}
					return listingErr
				}
			}

			if listOnly {
				return errors.Join(writeRegistryImageList(listOutput, scanInfo.Format, images), listingErr)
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
				IncompleteListing:  listingErr,
			}
			if isGHCRProvider(registryProvider) && imgScanInfo.Token != "" && imgScanInfo.Username == "" && imgScanInfo.Password == "" {
				imgScanInfo.Username = "oauth2"
				imgScanInfo.Password = imgScanInfo.Token
				imgScanInfo.Token = ""
			}
			scanInfo.InputPatterns = images

			exceedsSeverityThreshold, err := ks.ScanImageContext(ctx, imgScanInfo, scanInfo)
			if listingErr != nil && !errors.Is(err, listingErr) {
				err = errors.Join(err, listingErr)
			}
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
	cmd.Flags().BoolVar(&listOnly, "list-only", false, "List discovered registry images without vulnerability scanning (supports plain text and JSON)")
	cmd.Flags().StringVar(&registryProvider, "registry", "", "Container registry provider to enumerate images from (e.g. ghcr)")
	cmd.Flags().StringVar(&registryOrg, "org", "", "Organization or namespace to enumerate when --registry is set")
	cmd.Flags().StringVar(&registryUser, "user", "", "User account to enumerate when --registry is set")
	cmd.Flags().StringVar(&registryFilters.Package, "package-filter", "", "Glob pattern for package names when --registry is set")
	cmd.Flags().StringVar(&registryFilters.Tag, "tag-filter", "", "Glob pattern for image tags when --registry is set")
	cmd.Flags().StringVar(&registryURL, "registry-url", "", "Registry address for self-hosted providers (required for --registry harbor), e.g. harbor.example.com or https://harbor.example.com:8443")
	cmd.Flags().BoolVar(&allowHTTPRegistry, "allow-http-registry", false, "Allow a localhost, loopback or private-network --registry-url for --registry harbor; image pulls and the Harbor login may then use plain http and send credentials unencrypted")
	cmd.Flags().StringSliceVar(&trustedTokenHosts, "trusted-token-hosts", nil, "Comma-separated list of trusted Bearer token realm hosts (host or host:port) for --registry docker-v2")

	return cmd
}
func validateRegistryListOnly(cmd *cobra.Command, args []string, provider, format string) error {
	if strings.TrimSpace(provider) == "" {
		return errors.New("--list-only requires --registry")
	}

	if len(args) != 0 {
		return errors.New("--list-only cannot be combined with positional image arguments")
	}

	switch format {
	case "", "pretty-printer", "json":
	default:
		return fmt.Errorf("--list-only does not support format %q; use the default text output or json", format)
	}

	for _, flag := range []string{
		"output",
		"platform",
		"image-scan-concurrency",
		"severity-threshold",
		"only-fixable",
		"fail-on-kev",
		"epss-threshold",
		"min-severity",
		"max-severity",
		"notify",
		"use-default-matchers",
		"audit-exceptions",
		"baseline",
		"baseline-fail-on-new",
		"baseline-severity-threshold",
		"exceptions",
		"skip-db-update",
		"fail-on-stale-db",
		"max-db-age",
		"grype-db-url",
		"registry-mapping",
		"format-version",
	} {
		if commandFlagChanged(cmd, flag) {
			return fmt.Errorf("--%s is not supported with --list-only", flag)
		}
	}

	return nil
}

func writeRegistryImageList(out io.Writer, format string, images []string) error {
	slices.Sort(images)
	images = slices.Compact(images)

	if format == "json" {
		return json.NewEncoder(out).Encode(images)
	}

	for _, image := range images {
		if _, err := fmt.Fprintln(out, image); err != nil {
			return err
		}
	}

	return nil
}

func validateRegistryFilters(provider string, filters imagescan.RegistryFilters) error {
	if strings.TrimSpace(provider) == "" &&
		(filters.Package != "" || filters.Tag != "") {
		return errors.New("--package-filter and --tag-filter require --registry")
	}

	return filters.Validate()
}

func validateImageCmdInputs(args []string, registryProvider, registryOrg, registryUser, registryURL string, allowHTTPRegistry bool) error {
	reg := strings.TrimSpace(registryProvider)
	org := strings.TrimSpace(registryOrg)
	user := strings.TrimSpace(registryUser)
	regURL := strings.TrimSpace(registryURL)
	if allowHTTPRegistry && !strings.EqualFold(reg, "harbor") && !strings.EqualFold(reg, "docker-v2") && !strings.EqualFold(reg, "dockerv2") && !strings.EqualFold(reg, "registry-v2") {
		return errors.New("--allow-http-registry is only supported for --registry harbor or docker-v2")
	}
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
		if err := validateHarborRegistryURL(regURL, allowHTTPRegistry); err != nil {
			return err
		}
	case "docker-v2", "dockerv2", "registry-v2":
		if user != "" {
			return fmt.Errorf("--user is not supported for --registry %s (use --org)", reg)
		}
		if regURL == "" {
			return fmt.Errorf("--registry %s requires --registry-url", reg)
		}
		if err := validateHarborRegistryURL(regURL, allowHTTPRegistry); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported --registry provider %q (supported: ghcr, quay, harbor, docker-v2)", registryProvider)
	}
	for _, arg := range args {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("image name cannot be empty")
		}
	}
	return nil
}

// validateHarborRegistryURL rejects addresses whose image references the scanner would resolve elsewhere or may reach over plain http.
func validateHarborRegistryURL(raw string, allowHTTP bool) error {
	scheme, host := splitHarborRegistryURL(raw)
	if host == "" {
		return errors.New("--registry-url must include a host")
	}
	if strings.ContainsAny(host, "/?#@ ") {
		return fmt.Errorf("--registry-url %q must be only a host and optional port, without a path, query or user", raw)
	}
	if err := validateHarborRegistryPort(host); err != nil {
		return fmt.Errorf("invalid --registry-url %q: %w", raw, err)
	}
	fallback := fallbackCapableHost(host)
	if fallback && !allowHTTP {
		return fmt.Errorf("--registry-url %s is a localhost, loopback, private or numeric IP address; image pulls from such addresses may use plain http and send registry credentials unencrypted, so they are refused; use a DNS name for this Harbor, or add --allow-http-registry for a local or test Harbor", host)
	}
	ref, err := reference.ParseNormalizedNamed(host + "/project/image")
	if err != nil || reference.Domain(ref) != host {
		if strings.ContainsAny(host, ".:") {
			return fmt.Errorf("invalid --registry-url %q: not a valid registry host", raw)
		}
		if err != nil {
			return fmt.Errorf("invalid --registry-url %q: %w", raw, err)
		}
		return fmt.Errorf("--registry-url %q has no dot or port, so image names built from it would point to Docker Hub; add the port, for example %s:443", raw, host)
	}
	reg, err := name.NewRegistry(host)
	if err != nil {
		return fmt.Errorf("invalid --registry-url %q: %w", raw, err)
	}
	if scheme == "http" && (!fallback || reg.Scheme() != "http") {
		return fmt.Errorf("image scans of %s use HTTPS, so use https:// in --registry-url", host)
	}
	return nil
}

// fallbackCapableHost reports whether host is a localhost, loopback, private, link-local, unspecified or numeric address; registry clients and container runtimes disagree about which of these get plain http, so all of them are treated as unsafe.
func fallbackCapableHost(host string) bool {
	if reg, err := name.NewRegistry(host); err == nil && reg.Scheme() == "http" {
		return true
	}
	h := strings.ToLower(host)
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end > 0 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		h, _, _ = strings.Cut(h, ":")
	}
	h = strings.TrimSuffix(h, ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()
	}
	return isNumericHost(h)
}

// isNumericHost reports whether h is a non-canonical numeric IPv4 form such as 127.1, 2130706433 or 0x7f000001.
func isNumericHost(h string) bool {
	labels := strings.Split(h, ".")
	if h == "" || len(labels) > 4 {
		return false
	}
	for _, label := range labels {
		digits, base := label, "0123456789"
		if strings.HasPrefix(label, "0x") {
			digits, base = label[2:], "0123456789abcdef"
		} else if label == "" {
			return false
		}
		if strings.Trim(digits, base) != "" {
			return false
		}
	}
	return true
}

// validateHarborRegistryPort rejects a port that is not an unsigned decimal number from 1 to 65535.
func validateHarborRegistryPort(host string) error {
	i := strings.LastIndex(host, ":")
	if i < 0 || strings.HasSuffix(host, "]") || (!strings.HasPrefix(host, "[") && strings.Count(host, ":") > 1) {
		return nil
	}
	portStr := host[i+1:]
	if portStr == "" {
		return fmt.Errorf("port %q must be a number from 1 to 65535", portStr)
	}
	for j := 0; j < len(portStr); j++ {
		if portStr[j] < '0' || portStr[j] > '9' {
			return fmt.Errorf("port %q must be a number from 1 to 65535", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port %q must be a number from 1 to 65535", portStr)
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
	// Registry hosts are case-insensitive and a trailing dot names the same host, so every later check uses this one form.
	host = strings.ToLower(strings.TrimRight(host, "/"))
	if i := strings.LastIndex(host, ":"); i > 0 && host[i-1] == '.' {
		host = host[:i-1] + host[i:]
	} else {
		host = strings.TrimSuffix(host, ".")
	}
	return scheme, host
}

// validateHarborRegistryMapping rejects a mapping that would send Harbor images to a localhost, loopback, private or numeric IP address, where image pulls may use plain http.
func validateHarborRegistryMapping(registryURL string, mapping map[string]string, allowHTTP bool) error {
	if allowHTTP || len(mapping) == 0 {
		return nil
	}
	_, host := splitHarborRegistryURL(registryURL)
	lookupHost := host
	if ref, err := reference.ParseNormalizedNamed(host + "/project/image"); err == nil {
		lookupHost = reference.Domain(ref)
	}
	from, to, matched := imagescan.LookupRegistryMapping(mapping, lookupHost)
	if !matched {
		return nil
	}
	toHost, _, _ := strings.Cut(strings.TrimSpace(to), "/")
	if fallbackCapableHost(toHost) {
		return fmt.Errorf("--registry-mapping %s=%s maps the Harbor registry to a localhost, loopback, private or numeric IP address, where image pulls may use plain http; map it to a DNS name, or add --allow-http-registry for a local or test Harbor", from, to)
	}
	return nil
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
		if _, dup := seen[img]; dup {
			continue
		}
		seen[img] = struct{}{}
		// An enumerated registry:<ref> also duplicates a positional <ref>; it replaces it so the
		// image is scanned once and still only through the registry provider.
		if bare := strings.TrimPrefix(img, "registry:"); bare != img {
			if i := slices.Index(merged, bare); i >= 0 {
				merged[i] = img
				continue
			}
		}
		merged = append(merged, img)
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

func enumerateRegistryImages(ctx context.Context, provider, org, user, registryURL string, allowHTTP bool, credentials shared.ImageCredentials, filters imagescan.RegistryFilters, trustedTokenHosts ...string) ([]string, error) {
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
		images, err := adaptor.ListImagesWithFilters(ctx, owner, isOrg, filters)
		if err != nil {
			return images, err
		}
		if len(images) == 0 {
			if filters.Package != "" || filters.Tag != "" {
				return nil, fmt.Errorf("no images match the supplied filters in ghcr for %q (package-filter=%q, tag-filter=%q)", owner, filters.Package, filters.Tag)
			}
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
		images, err := adaptor.ListImagesWithFilters(ctx, strings.TrimSpace(org), filters)
		if err != nil {
			return nil, err
		}
		if len(images) == 0 {
			if filters.Package != "" || filters.Tag != "" {
				return nil, fmt.Errorf("no images match the supplied filters in quay for %q (package-filter=%q, tag-filter=%q)", strings.TrimSpace(org), filters.Package, filters.Tag)
			}
			return nil, fmt.Errorf("no tagged images found in quay for %q", strings.TrimSpace(org))
		}
		return images, nil
	case "harbor":
		var opts []imagescan.HarborAdaptorOption
		if allowHTTP {
			opts = append(opts, imagescan.WithHarborInsecureHTTPCredentials())
		}
		adaptor := harborAdaptorFactory(opts...)
		defer func() { _ = adaptor.Destroy() }()
		scheme, host := splitHarborRegistryURL(registryURL)
		if err := adaptor.Login(ctx, scheme+"://"+host, imagescan.RegistryCredentials{
			Authority: credentials.Authority,
			Username:  credentials.Username,
			Password:  credentials.Password,
			Token:     credentials.Token,
		}); err != nil {
			return nil, err
		}
		images, err := adaptor.ListImagesWithFilters(ctx, strings.TrimSpace(org), filters)
		if err != nil {
			return nil, err
		}
		if len(images) == 0 {
			if filters.Package != "" || filters.Tag != "" {
				return nil, fmt.Errorf("no images match the supplied filters in harbor for %q (package-filter=%q, tag-filter=%q)", strings.TrimSpace(org), filters.Package, filters.Tag)
			}
			return nil, fmt.Errorf("no tagged images found in harbor for %q", strings.TrimSpace(org))
		}
		// The registry: selector keeps container daemons, which have their own http fallback rules, from pulling these images.
		for i, img := range images {
			images[i] = "registry:" + img
		}
		return images, nil
	case "docker-v2", "dockerv2", "registry-v2":
		var opts []imagescan.DockerRegistryV2Option
		if allowHTTP {
			opts = append(opts, imagescan.WithDockerRegistryV2InsecureHTTPCredentials())
		}
		if len(trustedTokenHosts) > 0 {
			opts = append(opts, imagescan.WithDockerRegistryV2TrustedTokenHosts(trustedTokenHosts...))
		}
		adaptor := imagescan.NewDockerRegistryV2Adaptor(opts...)
		defer func() { _ = adaptor.Destroy() }()
		scheme, host := splitHarborRegistryURL(registryURL)
		targetURL := scheme + "://" + host
		if err := adaptor.Login(ctx, targetURL, imagescan.RegistryCredentials{
			Authority: credentials.Authority,
			Username:  credentials.Username,
			Password:  credentials.Password,
			Token:     credentials.Token,
		}); err != nil {
			return nil, err
		}
		images, err := adaptor.ListImagesWithFilters(ctx, strings.TrimSpace(org), filters)
		if err != nil {
			return nil, err
		}
		if len(images) == 0 {
			if filters.Package != "" || filters.Tag != "" {
				return nil, fmt.Errorf("no images match the supplied filters in docker-v2 for %q (package-filter=%q, tag-filter=%q)", strings.TrimSpace(org), filters.Package, filters.Tag)
			}
			return nil, fmt.Errorf("no tagged images found in docker-v2 for %q", strings.TrimSpace(org))
		}
		for i, img := range images {
			images[i] = "registry:" + img
		}
		return images, nil
	default:
		return nil, fmt.Errorf("unsupported --registry provider %q (supported: ghcr, quay, harbor, docker-v2)", provider)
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
