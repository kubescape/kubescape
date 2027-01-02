package predict

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/kubescape/k8s-interface/k8sinterface"
	"github.com/kubescape/kubescape/v4/cmd/shared"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/pss"
	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

type pssFlags struct {
	namespace     string
	allNamespaces bool
	level         string
	workload      string
	format        string
	output        string
	verbose       bool

	// stdin supplies the manifests when the only path argument is "-".
	stdin io.Reader

	// stdout receives formatted output when --output is unset.
	stdout io.Writer

	stderr io.Writer
}

// stdinPath is the path argument that reads local manifests from stdin.
const stdinPath = "-"

var pssCmdExamples = fmt.Sprintf(`
  Predict Pod Security Standards compliance for workloads.

  # Predict Restricted compliance for all workloads in production namespace
  %[1]s predict pss -n production

  # Predict Baseline compliance only
  %[1]s predict pss -n production --level Baseline

  # Check a specific workload
  %[1]s predict pss -n production --workload Deployment/legacy-api

  # Scan local manifest files
  %[1]s predict pss ./manifests/

  # Scan manifests read from stdin, such as a rendered Helm chart
  # (pipefail makes a failed helm template fail the pipeline)
  set -o pipefail
  helm template ./chart | %[1]s predict pss -

  # Scan and output JSON
  %[1]s predict pss -n production -f json -o pss-report.json

  # Scan and output JUnit XML for CI/CD
  %[1]s predict pss ./manifests/ -f junit -o pss-results.xml

  # Scan and output SARIF for GitHub Code Scanning
  %[1]s predict pss ./manifests/ -f sarif -o pss.sarif

  # Scan and output Markdown for pull request comments or CI job summaries
  %[1]s predict pss ./manifests/ -f markdown -o pss-report.md

  # Emit GitHub Actions workflow annotations and step summary
  %[1]s predict pss ./manifests/ -f github-actions

  # Scan and output GitLab Code Quality report for Merge Request widgets
  %[1]s predict pss ./manifests/ -f gitlab-codequality -o gl-code-quality-report.json

  # Check which namespaces in the cluster are ready to enforce Restricted
  %[1]s predict pss --all-namespaces --level Restricted
`, cautils.ExecName())

func getPSSCmd() *cobra.Command {
	flags := &pssFlags{}

	pssCmd := &cobra.Command{
		Use:   "pss [<path>.../`-`] [flags]",
		Short: "Predict Pod Security Standards (PSS) compliance for workloads",
		Long: `Evaluate workloads against the Kubernetes Pod Security Standards (Privileged,
Baseline, Restricted) and report which workloads would fail at the target
level, what specifically violates, and overall namespace readiness.

When run without positional arguments, scans live cluster workloads in the
specified namespace, or in every namespace with --all-namespaces, along with
each namespace's pod-security.kubernetes.io/enforce label. When given file
paths or directories, scans local YAML manifests instead. A single "-" reads
the manifests from stdin.

This helps answer: "What would break if I enforced Baseline/Restricted on
this namespace?" — without touching the cluster's admission configuration.`,
		Example: pssCmdExamples,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			flags.stdin = cmd.InOrStdin()
			flags.stdout = cmd.OutOrStdout()
			flags.stderr = cmd.ErrOrStderr()
			if cmd.Flags().Changed("output") {
				trimmed := strings.TrimSpace(flags.output)
				if trimmed == "" {
					return errors.New("--output requires a file path")
				}
				flags.output = trimmed
			}
			return runPSS(cmd.Context(), flags, args)
		},
	}

	pssCmd.Flags().StringVarP(&flags.namespace, "namespace", "n", "", "Namespace to evaluate (required in cluster mode unless --all-namespaces is set; filters by namespace in local mode)")
	pssCmd.Flags().BoolVarP(&flags.allNamespaces, "all-namespaces", "A", false, "Evaluate workloads in every namespace of the live cluster and report readiness per namespace")
	pssCmd.Flags().StringVar(&flags.level, "level", "Restricted", "Target PSS level: Privileged, Baseline, or Restricted")
	pssCmd.Flags().StringVar(&flags.workload, "workload", "", "Filter to a specific workload (Kind/Name or bare Name)")
	pssCmd.Flags().StringVarP(&flags.format, "format", "f", "pretty-printer", `Output format: "pretty-printer", "json", "table", "sarif", "junit", "markdown", "github-actions", "gitlab-codequality"`)
	pssCmd.Flags().StringVarP(&flags.output, "output", "o", "", "Output file path (default: stdout)")
	pssCmd.Flags().BoolVarP(&flags.verbose, "verbose", "v", false, "Show passing workloads in addition to failing ones")

	registerPSSFlagCompletions(pssCmd)

	return pssCmd
}

func registerPSSFlagCompletions(cmd *cobra.Command) {
	completions := map[string][]string{
		"format": pssFormats,
		"level": {
			pss.Privileged.String(),
			pss.Baseline.String(),
			pss.Restricted.String(),
		},
	}

	for flagName, values := range completions {
		if err := cmd.RegisterFlagCompletionFunc(flagName, shared.CompleteValues(values)); err != nil {
			panic(err)
		}
	}
}

// pssFormats lists supported output formats for the predict pss command.
var pssFormats = []string{"pretty-printer", "json", "table", "sarif", "junit", "markdown", "github-actions", "gitlab-codequality"}

func runPSS(ctx context.Context, flags *pssFlags, args []string) error {
	// Validate level
	targetLevel, ok := pss.ParseLevel(flags.level)
	if !ok {
		return fmt.Errorf("invalid PSS level %q; must be one of Privileged, Baseline, Restricted", flags.level)
	}

	// Validate format
	trimmedFormat := strings.TrimSpace(flags.format)
	if trimmedFormat == "" {
		return fmt.Errorf("format cannot be empty; supported: %s", strings.Join(pssFormats, ", "))
	}
	formatLower := strings.ToLower(trimmedFormat)
	validFormat := false
	for _, f := range pssFormats {
		if formatLower == f {
			validFormat = true
			break
		}
	}
	if !validFormat {
		return fmt.Errorf("unsupported format %q; supported: %s", flags.format, strings.Join(pssFormats, ", "))
	}

	if flags.output != "" {
		trimmed := strings.TrimSpace(flags.output)
		if trimmed == "" {
			return errors.New("--output requires a file path")
		}
		flags.output = trimmed
	}

	// Determine mode: cluster vs. local
	isClusterMode := len(args) == 0
	if formatLower == "gitlab-codequality" {
		if isClusterMode {
			return errors.New("gitlab-codequality format is only supported when scanning local manifest files inside a repository; cluster scans have no repository file paths")
		}
		if len(args) == 1 && args[0] == "-" {
			return errors.New("gitlab-codequality format is only supported when scanning local manifest files inside a repository; stdin has no repository file path")
		}
	}
	flags.workload = strings.TrimSpace(flags.workload)
	// Only a bare name may match multiple kinds.
	if kind, name, qualified := strings.Cut(flags.workload, "/"); qualified {
		if strings.TrimSpace(kind) == "" || strings.TrimSpace(name) == "" || strings.Contains(name, "/") {
			return fmt.Errorf("invalid --workload %q: expected Kind/Name or a bare name", flags.workload)
		}
	}
	flags.namespace = strings.TrimSpace(flags.namespace)

	if flags.allNamespaces {
		if !isClusterMode {
			return errors.New("--all-namespaces (-A) evaluates live cluster workloads and cannot be combined with file paths")
		}
		if flags.namespace != "" {
			return errors.New("--all-namespaces (-A) cannot be combined with --namespace (-n)")
		}
	}

	previous, err := validatePSSOutput(flags.output, args, flags.stdin)
	if err != nil {
		return err
	}

	var result pss.NamespaceResult

	if isClusterMode {
		if flags.namespace == "" && !flags.allNamespaces {
			return fmt.Errorf("--namespace (-n) is required when scanning a live cluster (no file paths provided); use --all-namespaces (-A) to scan every namespace")
		}
		stderr := flags.stderr
		if stderr == nil {
			stderr = os.Stderr
		}

		workloads, err := fetchClusterWorkloadsFn(
			ctx, flags.namespace, flags.workload, stderr,
		)
		if err != nil {
			return err
		}
		// Deduplicate in cluster mode (local files rarely have owner refs)
		if flags.workload == "" {
			workloads = pss.DeduplicateWorkloads(workloads)
		}
		// Sort for deterministic output
		sort.Slice(workloads, func(i, j int) bool {
			return workloadLess(&workloads[i], &workloads[j])
		})
		result = pss.Aggregate(flags.namespace, workloads, targetLevel)
		if flags.allNamespaces {
			result.AllNamespaces = true
			if flags.workload == "" {
				levels, warnings, err := fetchNamespaceEnforceLevelsFn(ctx)
				stderr := flags.stderr
				if stderr == nil {
					stderr = os.Stderr
				}
				if err != nil {
					fmt.Fprintf(stderr, "Warning: cannot read namespace pod-security labels; enforced levels are omitted: %v\n", err)
				} else {
					for _, w := range warnings {
						fmt.Fprintf(stderr, "Warning: %s\n", w)
					}
					result.ApplyEnforceLevels(levels)
				}
			}
		}
	} else {
		workloads, skipped, err := parseLocalInputs(flags.stdin, args)
		if err != nil {
			return err
		}
		warnSkippedPodSpecs(flags, skipped)
		namespace := flags.namespace // may be empty for local scans
		if namespace != "" {
			parsedCount := len(workloads)
			workloads = slices.DeleteFunc(workloads, func(w pss.LocalWorkload) bool {
				return w.GetNamespace() != "" && w.GetNamespace() != namespace
			})
			// A namespace that matches nothing is most likely a typo; fail
			// loudly instead of reporting an empty, passing scan. Manifests
			// that contain no workloads at all keep the existing behavior.
			if parsedCount > 0 && len(workloads) == 0 {
				return fmt.Errorf("no workloads found in namespace %q in the provided manifests", namespace)
			}
		}

		// Apply workload filter if specified
		if flags.workload != "" {
			workloads = slices.DeleteFunc(workloads, func(w pss.LocalWorkload) bool {
				return !workloadMatches(&w.Unstructured, flags.workload)
			})
			if len(workloads) == 0 {
				return fmt.Errorf("workload %q not found in the provided manifests", flags.workload)
			}
		}

		// Sort for deterministic output
		sort.Slice(workloads, func(i, j int) bool {
			return workloadLess(&workloads[i].Unstructured, &workloads[j].Unstructured)
		})
		result = pss.AggregateLocal(namespace, workloads, targetLevel)
	}

	if flags.workload != "" {
		result.Namespaces = nil
	}

	// Write output
	if err := previous.writeOutput(result, formatLower, flags.output, flags.verbose, flags.stdout); err != nil {
		return err
	}

	// Return error if any workloads fail (triggers exit code 1)
	if result.HasFailures() {
		return fmt.Errorf("PSS compliance check failed: %d/%d workload(s) violated target level %s",
			result.FailingWorkloads, result.TotalWorkloads, result.TargetLevel.String())
	}
	if result.UnevaluatedWorkloads > 0 {
		return fmt.Errorf("PSS evaluation incomplete: %d/%d workload(s) could not be evaluated",
			result.UnevaluatedWorkloads, result.TotalWorkloads)
	}
	return nil
}

// parseLocalInputs parses the manifests at paths, or reads them from stdin
// when the only path is "-". Like the scan commands, "-" cannot be combined
// with other paths.
func parseLocalInputs(stdin io.Reader, paths []string) (workloads, skipped []pss.LocalWorkload, err error) {
	if !slices.Contains(paths, stdinPath) {
		return pss.ParseLocalManifests(paths)
	}
	if len(paths) > 1 {
		return nil, nil, fmt.Errorf("usage: stdin input '-' cannot be combined with other input paths")
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	return pss.ParseLocalManifestsFromReader(stdin, "stdin")
}

// warnSkippedPodSpecs names, on stderr, the objects in scope that embed a
// PodSpec but are not evaluated. The result covers the evaluated workloads
// only, so without this a privileged Argo Rollout goes unnoticed next to a
// passing Deployment. Names come from the manifests, so they are quoted.
func warnSkippedPodSpecs(flags *pssFlags, skipped []pss.LocalWorkload) {
	stderr := flags.stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	for i := range skipped {
		w := &skipped[i]
		name := w.GetName()
		if ns := w.GetNamespace(); ns != "" {
			if flags.namespace != "" && ns != flags.namespace {
				continue
			}
			name = ns + "/" + name
		}
		if flags.workload != "" && !workloadMatches(&w.Unstructured, flags.workload) {
			continue
		}
		var location string
		if w.Source != nil {
			location = fmt.Sprintf(" in %q", fmt.Sprintf("%s:%d", w.Source.File, w.Source.Line))
		}
		fmt.Fprintf(stderr, "Warning: workload %q%s embeds a PodSpec that is not evaluated\n",
			w.GetAPIVersion()+"/"+w.GetKind()+" "+name, location)
	}
}

func fetchNamespaceEnforceLevels(ctx context.Context) (map[string]pss.Level, error) {
	levels, _, err := fetchNamespaceEnforceLevelsWithWarnings(ctx)
	return levels, err
}

func fetchNamespaceEnforceLevelsWithWarnings(ctx context.Context) (map[string]pss.Level, []string, error) {
	config := clusterConfigFn()
	if config == nil {
		return nil, nil, errors.New("no cluster connection")
	}
	dynClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, nil, err
	}
	return pss.FetchNamespaceEnforceLevelsWithWarnings(ctx, dynClient)
}

// fetchClusterWorkloads connects to the cluster and lists workloads.
func fetchClusterWorkloads(
	ctx context.Context,
	namespace, workloadFilter string,
	stderr io.Writer,
) ([]unstructured.Unstructured, error) {
	if err := k8sinterface.LoadK8sConfig(); err != nil {
		return nil, fmt.Errorf("cannot connect to cluster: ensure KUBECONFIG is set or running inside a cluster: %w", err)
	}
	k8sinterface.SetConnectedToCluster(true)
	k8sClient := k8sinterface.NewKubernetesApi()
	return fetchClusterWorkloadsWithClient(
		ctx, k8sClient.DynamicClient, namespace, workloadFilter, stderr,
	)
}

func fetchClusterWorkloadsWithClient(
	ctx context.Context,
	client dynamic.Interface,
	namespace, workloadFilter string,
	stderr io.Writer,
) ([]unstructured.Unstructured, error) {

	targets := pss.DefaultWorkloadTargets
	var filterKind string
	if workloadFilter != "" && strings.Contains(workloadFilter, "/") {
		parts := strings.SplitN(workloadFilter, "/", 2)
		filterKind = normalizeFilterKind(parts[0])
		if filterKind != "" {
			if filtered := pss.FilterTargetsByKind(targets, filterKind); filtered != nil {
				targets = filtered
			}
		}
	}

	workloads, err := pss.FetchNamespaceWorkloads(
		ctx,
		client,
		namespace,
		targets,
	)
	if err != nil {
		return nil, err
	}

	if len(workloads) == 0 && namespace != "" {
		namespaceGVR := schema.GroupVersionResource{
			Group:    "",
			Version:  "v1",
			Resource: "namespaces",
		}

		_, err := client.
			Resource(namespaceGVR).
			Get(ctx, namespace, metav1.GetOptions{})

		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf(
				"namespace %q does not exist: %w", namespace, err,
			)
		}

		if apierrors.IsForbidden(err) {
			fmt.Fprintf(
				stderr,
				"Warning: cannot verify namespace %q: %v\n",
				namespace, err,
			)
		} else if err != nil {
			return nil, fmt.Errorf(
				"cannot verify namespace %q: %w", namespace, err,
			)
		}
	}

	// Apply workload name filter
	if workloadFilter != "" {
		workloads = filterWorkloads(workloads, workloadFilter)
		if len(workloads) == 0 {
			if namespace == "" {
				return nil, fmt.Errorf("workload %q not found in any namespace", workloadFilter)
			}
			return nil, fmt.Errorf("workload %q not found in namespace %q", workloadFilter, namespace)
		}
	}

	return workloads, nil
}

// filterWorkloads filters workloads by a "Kind/Name" or bare "Name" string.
func filterWorkloads(workloads []unstructured.Unstructured, filter string) []unstructured.Unstructured {
	var selected []unstructured.Unstructured
	for i := range workloads {
		if workloadMatches(&workloads[i], filter) {
			selected = append(selected, workloads[i])
		}
	}
	return selected
}

// workloadMatches reports whether w matches a "Kind/Name" or bare "Name" filter.
func workloadMatches(w *unstructured.Unstructured, filter string) bool {
	var filterKind, filterName string
	if strings.Contains(filter, "/") {
		parts := strings.SplitN(filter, "/", 2)
		filterKind = normalizeFilterKind(parts[0])
		filterName = strings.TrimSpace(parts[1])
	} else {
		filterName = strings.TrimSpace(filter)
	}

	nameMatches := w.GetName() == filterName
	kindMatches := filterKind == "" || strings.EqualFold(w.GetKind(), filterKind)
	return nameMatches && kindMatches
}

// normalizeFilterKind maps the kind in a "Kind/Name" filter to its canonical
// form, so the short names and plurals kubectl accepts (deploy/api,
// deployments/api, sts/db) select the same workloads as Deployment/api.
func normalizeFilterKind(kind string) string {
	return cautils.NormalizeWorkloadKind(strings.TrimSpace(kind))
}

// workloadLess orders workloads by Kind, then Name.
func workloadLess(a, b *unstructured.Unstructured) bool {
	if a.GetKind() != b.GetKind() {
		return a.GetKind() < b.GetKind()
	}
	return a.GetName() < b.GetName()
}
