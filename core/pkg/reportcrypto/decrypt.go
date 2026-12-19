package reportcrypto

import (
	"fmt"
	"strings"

	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/opa-utils/objectsenvelopes"
	"github.com/kubescape/opa-utils/reporthandling"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	rbacv1 "k8s.io/api/rbac/v1"
)

// DEKFromMetadata extracts and unwraps the DEK stored in
// EncryptionMetadata using the supplied master key.
//
// This is the first step of the decryption workflow:
//
//	EncryptionMetadata.EncryptedDEK
//	          ↓
//	     UnwrapDEK()
//	          ↓
//	          DEK
func DEKFromMetadata(
	metadata *reporthandlingv2.Metadata,
	masterKey []byte,
) (*ReportKey, error) {

	if metadata == nil {
		return nil, fmt.Errorf("metadata is nil")
	}

	if metadata.EncryptionMetadata == nil {
		return nil, fmt.Errorf("encryption metadata not found")
	}

	if metadata.EncryptionMetadata.EncryptedDEK == "" {
		return nil, fmt.Errorf("encrypted DEK not found")
	}

	return UnwrapReportKey(
		metadata.EncryptionMetadata.EncryptedDEK,
		masterKey,
	)
}

// DecryptRepoContextMetadata decrypts all repository context fields
// previously encrypted by ApplyEncrypted.
//
// This operation mutates the supplied metadata object in place.
//
// Current fields:
//
//   - Repo
//   - Owner
//   - Branch
//   - RemoteURL
//   - LastCommit.Message
//   - DefaultBranch
//   - LocalRootPath
//   - LastCommit.Hash
//   - LastCommit.CommitterName
//   - LastCommit.CommitterEmail
//
// Additional fields can be added as encryption coverage expands.
func DecryptRepoContextMetadata(
	metadata *reporthandlingv2.Metadata,
	masterKey []byte,
) error {

	dek, err := DEKFromMetadata(
		metadata,
		masterKey,
	)
	if err != nil {
		return err
	}

	defer dek.Zero()

	return decryptRepoContextMetadata(metadata, dek)
}

// decryptDirectoryContextMetadata and decryptFileContextMetadata restore the
// scan location the anonymizer encrypted.
func decryptDirectoryContextMetadata(metadata *reporthandlingv2.Metadata, dek *ReportKey) error {
	if metadata == nil {
		return fmt.Errorf("metadata is nil")
	}

	directoryMetadata := metadata.ContextMetadata.DirectoryContextMetadata
	if directoryMetadata == nil {
		return nil
	}

	var err error

	if directoryMetadata.BasePath != "" {
		directoryMetadata.BasePath, err = decryptIfEncrypted(directoryMetadata.BasePath, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt basePath: %w", err)
		}
	}

	if directoryMetadata.HostName != "" {
		directoryMetadata.HostName, err = decryptIfEncrypted(directoryMetadata.HostName, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt hostName: %w", err)
		}
	}

	return nil
}

func decryptFileContextMetadata(metadata *reporthandlingv2.Metadata, dek *ReportKey) error {
	if metadata == nil {
		return fmt.Errorf("metadata is nil")
	}

	fileMetadata := metadata.ContextMetadata.FileContextMetadata
	if fileMetadata == nil {
		return nil
	}

	var err error

	if fileMetadata.FilePath != "" {
		fileMetadata.FilePath, err = decryptIfEncrypted(fileMetadata.FilePath, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt filePath: %w", err)
		}
	}

	if fileMetadata.HostName != "" {
		fileMetadata.HostName, err = decryptIfEncrypted(fileMetadata.HostName, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt hostName: %w", err)
		}
	}

	return nil
}

// decryptClusterMetadata restores the cluster identity encrypted by the
// anonymizer, in both places a report carries it: the target metadata and the
// deprecated top-level copy. Namespace counts are re-keyed into a fresh map
// because the keys themselves are ciphertext.
func decryptClusterMetadata(metadata *reporthandlingv2.Metadata, dek *ReportKey) error {
	if metadata == nil {
		return fmt.Errorf("metadata is nil")
	}

	for _, clusterMetadata := range []*reporthandlingv2.ClusterMetadata{
		metadata.ContextMetadata.ClusterContextMetadata,
		&metadata.ClusterMetadata,
	} {
		if clusterMetadata == nil {
			continue
		}

		if err := decryptClusterMetadataFields(clusterMetadata, dek); err != nil {
			return err
		}
	}

	return nil
}

// decryptScanMetadata restores the namespace scope and local policy file paths
// the anonymizer encrypted in scan metadata. The scan contract restates the
// same namespaces, so its resolved scope is restored as well.
func decryptScanMetadata(metadata *reporthandlingv2.Metadata, dek *ReportKey) error {
	if metadata == nil {
		return fmt.Errorf("metadata is nil")
	}

	scan := &metadata.ScanMetadata

	var err error

	if scan.ControlsInputs != "" {
		if scan.ControlsInputs, err = decryptIfEncrypted(scan.ControlsInputs, dek); err != nil {
			return fmt.Errorf("failed to decrypt controlsInputs: %w", err)
		}
	}

	if scan.UseExceptions != "" {
		if scan.UseExceptions, err = decryptIfEncrypted(scan.UseExceptions, dek); err != nil {
			return fmt.Errorf("failed to decrypt useExceptions: %w", err)
		}
	}

	if scan.IncludeNamespaces, err = decryptNamespaceList(scan.IncludeNamespaces, dek); err != nil {
		return fmt.Errorf("failed to decrypt includeNamespaces: %w", err)
	}

	if scan.ExcludedNamespaces, err = decryptNamespaceList(scan.ExcludedNamespaces, dek); err != nil {
		return fmt.Errorf("failed to decrypt excludedNamespaces: %w", err)
	}

	contract := scan.ScanContract
	if contract == nil {
		return nil
	}

	if contract.Source, err = decryptIfEncrypted(contract.Source, dek); err != nil {
		return fmt.Errorf("failed to decrypt scan contract source: %w", err)
	}

	for i := range contract.RunnerInputs {
		if contract.RunnerInputs[i].Source, err = decryptIfEncrypted(contract.RunnerInputs[i].Source, dek); err != nil {
			return fmt.Errorf("failed to decrypt scan contract runner input source: %w", err)
		}
	}

	if contract.Effective != nil && contract.Effective.Scope != nil {
		scope := contract.Effective.Scope

		if scope.IncludeNamespaces, err = decryptNamespaceList(scope.IncludeNamespaces, dek); err != nil {
			return fmt.Errorf("failed to decrypt scan contract includeNamespaces: %w", err)
		}

		if scope.ExcludeNamespaces, err = decryptNamespaceList(scope.ExcludeNamespaces, dek); err != nil {
			return fmt.Errorf("failed to decrypt scan contract excludedNamespaces: %w", err)
		}
	}

	if contract.OrdinaryCLIOverrides != nil && contract.OrdinaryCLIOverrides.Scope != nil {
		scope := contract.OrdinaryCLIOverrides.Scope

		for _, namespaces := range []*[]string{scope.IncludeNamespaces, scope.ExcludeNamespaces} {
			if namespaces == nil {
				continue
			}
			if *namespaces, err = decryptNamespaceList(*namespaces, dek); err != nil {
				return fmt.Errorf("failed to decrypt scan contract override namespaces: %w", err)
			}
		}
	}

	return nil
}

func decryptNamespaceList(namespaces []string, dek *ReportKey) ([]string, error) {
	if len(namespaces) == 0 {
		return namespaces, nil
	}

	decrypted := make([]string, len(namespaces))
	for i, namespace := range namespaces {
		value, err := decryptIfEncrypted(namespace, dek)
		if err != nil {
			return nil, err
		}
		decrypted[i] = value
	}

	return decrypted, nil
}

func decryptClusterMetadataFields(clusterMetadata *reporthandlingv2.ClusterMetadata, dek *ReportKey) error {
	var err error

	if clusterMetadata.ContextName != "" {
		clusterMetadata.ContextName, err = decryptIfEncrypted(clusterMetadata.ContextName, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt contextName: %w", err)
		}
	}

	if cloudMetadata := clusterMetadata.CloudMetadata; cloudMetadata != nil {
		for name, field := range map[string]*string{
			"fullName":   &cloudMetadata.FullName,
			"shortName":  &cloudMetadata.ShortName,
			"prefixName": &cloudMetadata.PrefixName,
		} {
			if *field == "" {
				continue
			}

			if *field, err = decryptIfEncrypted(*field, dek); err != nil {
				return fmt.Errorf("failed to decrypt %s: %w", name, err)
			}
		}
	}

	if clusterMetadata.MapNamespaceToNumberOfResources == nil {
		return nil
	}

	namespaceCounts := make(map[string]int, len(clusterMetadata.MapNamespaceToNumberOfResources))

	for namespace, count := range clusterMetadata.MapNamespaceToNumberOfResources {
		if namespace != "" {
			namespace, err = decryptIfEncrypted(namespace, dek)
			if err != nil {
				return fmt.Errorf("failed to decrypt namespace: %w", err)
			}
		}

		namespaceCounts[namespace] += count
	}

	clusterMetadata.MapNamespaceToNumberOfResources = namespaceCounts

	return nil
}

// decryptRepoContextMetadata performs the repository metadata portion
// of report decryption with an already unwrapped data-encryption key. Keeping
// this internal avoids unwrapping the same key twice during whole-report
// decryption while the exported helper retains its existing master-key API.
func decryptRepoContextMetadata(metadata *reporthandlingv2.Metadata, dek *ReportKey) error {
	if metadata == nil {
		return fmt.Errorf("metadata is nil")
	}
	var err error

	repoMetadata :=
		metadata.ContextMetadata.RepoContextMetadata

	if repoMetadata == nil {
		return nil
	}

	if repoMetadata.Repo != "" {
		repoMetadata.Repo, err =
			decryptIfEncrypted(repoMetadata.Repo, dek)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt repo: %w",
				err,
			)
		}
	}

	if repoMetadata.Owner != "" {
		repoMetadata.Owner, err =
			decryptIfEncrypted(repoMetadata.Owner, dek)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt owner: %w",
				err,
			)
		}
	}

	if repoMetadata.Branch != "" {
		repoMetadata.Branch, err =
			decryptIfEncrypted(repoMetadata.Branch, dek)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt branch: %w",
				err,
			)
		}
	}

	if repoMetadata.DefaultBranch != "" {
		repoMetadata.DefaultBranch, err =
			decryptIfEncrypted(
				repoMetadata.DefaultBranch,
				dek,
			)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt default branch: %w",
				err,
			)
		}
	}

	if repoMetadata.RemoteURL != "" {
		repoMetadata.RemoteURL, err =
			decryptIfEncrypted(
				repoMetadata.RemoteURL,
				dek,
			)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt remoteURL: %w",
				err,
			)
		}
	}

	if repoMetadata.LocalRootPath != "" {
		repoMetadata.LocalRootPath, err =
			decryptIfEncrypted(
				repoMetadata.LocalRootPath,
				dek,
			)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt localRootPath: %w",
				err,
			)
		}
	}

	if err := decryptLastCommit(
		&repoMetadata.LastCommit,
		dek,
	); err != nil {
		return err
	}

	return nil
}

// decryptLastCommit decrypts all commit metadata fields that may have
// been encrypted by transformLastCommit.
//
// This operation mutates the supplied LastCommit object in place.
func decryptLastCommit(
	commit *reporthandling.LastCommit,
	dek *ReportKey,
) error {
	if commit == nil {
		return nil
	}

	var err error

	if commit.Hash != "" {
		commit.Hash, err = decryptIfEncrypted(
			commit.Hash,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt commit hash: %w",
				err,
			)
		}
	}

	if commit.CommitterName != "" {
		commit.CommitterName, err = decryptIfEncrypted(
			commit.CommitterName,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt committer name: %w",
				err,
			)
		}
	}

	if commit.CommitterEmail != "" {
		commit.CommitterEmail, err = decryptIfEncrypted(
			commit.CommitterEmail,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt committer email: %w",
				err,
			)
		}
	}

	if commit.Message != "" {
		commit.Message, err = decryptIfEncrypted(
			commit.Message,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt commit message: %w",
				err,
			)
		}
	}

	return nil
}

// DecryptResourceSource decrypts source metadata previously encrypted
// by transformResourceSource.
//
// This operation mutates the supplied Source object in place.
//
// Current coverage:
//
//   - Path
//   - RelativePath
//   - HelmPath
//   - HelmChartName
//   - HelmTemplateFile
//   - HelmValuesPaths
//   - KustomizeDirectoryName
//   - LastCommit.Hash
//   - LastCommit.CommitterName
//   - LastCommit.CommitterEmail
//   - LastCommit.Message
func DecryptResourceSource(
	source *reporthandling.Source,
	dek *ReportKey,
) error {
	if source == nil {
		return nil
	}

	var err error

	if source.Path != "" {
		source.Path, err = decryptIfEncrypted(
			source.Path,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt path: %w",
				err,
			)
		}
	}

	if source.RelativePath != "" {
		source.RelativePath, err = decryptIfEncrypted(
			source.RelativePath,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt relative path: %w",
				err,
			)
		}
	}

	if source.HelmPath != "" {
		source.HelmPath, err = decryptIfEncrypted(
			source.HelmPath,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt helm path: %w",
				err,
			)
		}
	}

	if source.HelmChartName != "" {
		source.HelmChartName, err = decryptIfEncrypted(
			source.HelmChartName,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt helm chart name: %w",
				err,
			)
		}
	}

	if source.HelmTemplateFile != "" {
		source.HelmTemplateFile, err = decryptIfEncrypted(
			source.HelmTemplateFile,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt helm template file: %w",
				err,
			)
		}
	}

	if source.KustomizeDirectoryName != "" {
		source.KustomizeDirectoryName, err = decryptIfEncrypted(
			source.KustomizeDirectoryName,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt kustomize directory name: %w",
				err,
			)
		}
	}

	for i := range source.HelmValuesPaths {
		if source.HelmValuesPaths[i] == "" {
			continue
		}

		source.HelmValuesPaths[i], err = decryptIfEncrypted(
			source.HelmValuesPaths[i],
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt helm values path[%d]: %w",
				i,
				err,
			)
		}
	}

	if err := decryptLastCommit(
		&source.LastCommit,
		dek,
	); err != nil {
		return err
	}

	return nil
}

// DecryptResourceMetadata decrypts resource identifiers previously
// encrypted by transformResourceMetadata.
//
// This operation mutates the supplied resource metadata in place.
//
// Current coverage:
//
//   - Name
//   - Namespace
func DecryptResourceMetadata(
	resource workloadinterface.IMetadata,
	dek *ReportKey,
) error {
	if resource == nil {
		return nil
	}

	var err error

	if name := resource.GetName(); name != "" {
		name, err = decryptIfEncrypted(
			name,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt resource name: %w",
				err,
			)
		}

		resource.SetName(name)
	}

	if namespace := resource.GetNamespace(); namespace != "" {
		namespace, err = decryptIfEncrypted(
			namespace,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt resource namespace: %w",
				err,
			)
		}

		resource.SetNamespace(namespace)
	}

	return decryptRegoRelatedObjects(resource, func(obj workloadinterface.IMetadata) error {
		return DecryptResourceMetadata(obj, dek)
	})
}

// decryptRegoRelatedObjects applies decryptFn to each related object of a
// RegoResponseVectorObject, whether the rule attached one object or a list of
// them, and writes any updated object map back.
func decryptRegoRelatedObjects(
	resource workloadinterface.IMetadata,
	decryptFn func(workloadinterface.IMetadata) error,
) error {
	regoObj, ok := resource.(*objectsenvelopes.RegoResponseVectorObject)
	if !ok {
		return nil
	}

	rawRelated, ok := regoObj.GetObject()[objectsenvelopes.RelatedObjectsKey]
	if !ok || rawRelated == nil {
		return nil
	}

	decryptEntry := func(m map[string]any) (map[string]any, error) {
		obj := objectsenvelopes.NewObject(m)
		if obj == nil {
			return m, nil
		}
		if err := decryptFn(obj); err != nil {
			return nil, err
		}
		if updated := obj.GetObject(); updated != nil {
			return updated, nil
		}
		return m, nil
	}

	switch relatedList := rawRelated.(type) {
	case map[string]any:
		updated, err := decryptEntry(relatedList)
		if err != nil {
			return err
		}
		regoObj.GetObject()[objectsenvelopes.RelatedObjectsKey] = updated
	case []map[string]any:
		for i, item := range relatedList {
			updated, err := decryptEntry(item)
			if err != nil {
				return err
			}
			relatedList[i] = updated
		}
	case []any:
		for i, item := range relatedList {
			if m, ok := item.(map[string]any); ok {
				updated, err := decryptEntry(m)
				if err != nil {
					return err
				}
				relatedList[i] = updated
			}
		}
	}

	return nil
}

// decryptIfEncrypted decrypts value when it carries the ENC[...] envelope and
// returns it untouched otherwise.
//
// Surrounding whitespace is tolerated when detecting and decrypting an
// envelope, but a value that is not an envelope is returned exactly as it was
// received. Trimming it would silently rewrite plaintext that was never
// encrypted in the first place — annotation values such as
// kubectl.kubernetes.io/last-applied-configuration routinely carry a trailing
// newline that is part of the data.
func decryptIfEncrypted(value string, dek *ReportKey) (string, error) {
	if value == "" {
		return value, nil
	}

	trimmed := strings.TrimSpace(value)

	if !strings.HasPrefix(trimmed, "ENC[") {
		return value, nil
	}

	return dek.DecryptString(trimmed)
}

// DecryptResourceLabels restores encrypted resource label values, in metadata
// and in the pod template and selector of a workload.
//
// Every label value is passed through decryptIfEncrypted, which leaves
// plaintext values unchanged while restoring encrypted values.
func DecryptResourceLabels(resource workloadinterface.IMetadata, dek *ReportKey) error {

	if resource == nil {
		return nil
	}

	bw, ok := resource.(workloadinterface.IWorkload)
	if !ok {
		return nil
	}

	for key, value := range bw.GetLabels() {
		if value == "" {
			continue
		}

		decryptedValue, err := decryptIfEncrypted(
			value,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt label %q: %w",
				key,
				err,
			)
		}

		bw.SetLabel(
			key,
			decryptedValue,
		)
	}

	// --encrypt also encrypts the copied labels in a pod template and the
	// workload selector. A Pod keeps its labels in metadata only.
	object := bw.GetObject()
	if object == nil || len(workloadinterface.PodMetadata(bw.GetKind())) <= 1 {
		return nil
	}
	template := workloadinterface.NewWorkloadObj(object)
	for key, value := range template.GetPodLabels() {
		if value == "" {
			continue
		}
		decryptedValue, err := decryptIfEncrypted(value, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt pod template label %q: %w", key, err)
		}
		template.SetPodLabel(key, decryptedValue)
	}
	matchLabels, matchExpressions := workloadSelector(object, bw.GetKind())
	for key, raw := range matchLabels {
		value, ok := raw.(string)
		if !ok || value == "" {
			continue
		}
		decryptedValue, err := decryptIfEncrypted(value, dek)
		if err != nil {
			return fmt.Errorf("failed to decrypt selector label %q: %w", key, err)
		}
		matchLabels[key] = decryptedValue
	}
	for _, raw := range matchExpressions {
		expression, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		values, _ := expression["values"].([]any)
		for i, rawValue := range values {
			value, ok := rawValue.(string)
			if !ok || value == "" {
				continue
			}
			decryptedValue, err := decryptIfEncrypted(value, dek)
			if err != nil {
				return fmt.Errorf("failed to decrypt selector expression value for %v: %w", expression["key"], err)
			}
			values[i] = decryptedValue
		}
	}

	return nil
}

// workloadSelector returns the matchLabels and matchExpressions of the selector
// of a workload with a pod template: spec.selector, or
// spec.jobTemplate.spec.selector for a CronJob. Changes to them change the
// object.
func workloadSelector(object map[string]any, kind string) (matchLabels map[string]any, matchExpressions []any) {
	podMetadata := workloadinterface.PodMetadata(kind)
	if len(podMetadata) < 3 {
		return nil, nil
	}
	path := append(append([]string{}, podMetadata[:len(podMetadata)-2]...), "selector")
	value, ok := workloadinterface.InspectWorkload(object, path...)
	if !ok {
		return nil, nil
	}
	selector, _ := value.(map[string]any)
	matchLabels, _ = selector["matchLabels"].(map[string]any)
	matchExpressions, _ = selector["matchExpressions"].([]any)
	return matchLabels, matchExpressions
}

// DecryptResourceAnnotations restores encrypted annotation values
// throughout a workload object, including nested workload templates.
func DecryptResourceAnnotations(resource workloadinterface.IMetadata, dek *ReportKey) error {

	if resource == nil {
		return nil
	}

	obj := resource.GetObject()
	if obj == nil {
		return nil
	}

	if err := decryptAnnotationNodes(
		obj,
		dek,
	); err != nil {
		return err
	}

	resource.SetObject(obj)

	return nil
}

// decryptAnnotationNodes recursively traverses resource objects to
// locate metadata.annotations blocks regardless of workload nesting
// depth.
func decryptAnnotationNodes(node any, dek *ReportKey) error {

	switch v := node.(type) {

	case map[string]any:

		if err := decryptAnnotationMap(
			v,
			dek,
		); err != nil {
			return err
		}

		for _, child := range v {
			if err := decryptAnnotationNodes(
				child,
				dek,
			); err != nil {
				return err
			}
		}

	case []any:

		for _, item := range v {
			if err := decryptAnnotationNodes(
				item,
				dek,
			); err != nil {
				return err
			}
		}
	}

	return nil
}

// decryptAnnotationMap restores encrypted annotation values while
// preserving annotation keys.
func decryptAnnotationMap(obj map[string]any, dek *ReportKey) error {

	rawMetadata, ok := obj["metadata"]
	if !ok || rawMetadata == nil {
		return nil
	}

	metadata, ok := rawMetadata.(map[string]any)
	if !ok {
		return nil
	}

	rawAnnotations, ok := metadata["annotations"]
	if !ok || rawAnnotations == nil {
		return nil
	}

	annotations, ok := rawAnnotations.(map[string]any)
	if !ok {
		return nil
	}

	for key, value := range annotations {

		str, ok := value.(string)
		if !ok || str == "" {
			continue
		}

		decryptedValue, err := decryptIfEncrypted(
			str,
			dek,
		)
		if err != nil {
			return fmt.Errorf(
				"failed to decrypt annotation %q: %w",
				key,
				err,
			)
		}

		annotations[key] = decryptedValue
	}

	return nil
}

// DecryptResourceObjectSourcePath restores object.sourcePath while
// preserving trailing line-number context, including relatedObjects on
// RegoResponseVectorObject instances.
func DecryptResourceObjectSourcePath(resource workloadinterface.IMetadata, dek *ReportKey) error {

	if resource == nil {
		return nil
	}

	if obj := resource.GetObject(); obj != nil {
		if rawSourcePath, ok := obj["sourcePath"]; ok {
			if sourcePath, ok := rawSourcePath.(string); ok && sourcePath != "" {
				decryptedPath, err := decryptSourcePath(
					sourcePath,
					dek,
				)
				if err != nil {
					return err
				}

				obj["sourcePath"] = decryptedPath
				resource.SetObject(obj)
			}
		}
	}

	return decryptRegoRelatedObjects(resource, func(obj workloadinterface.IMetadata) error {
		return DecryptResourceObjectSourcePath(obj, dek)
	})
}

// decryptSourcePath restores the path portion of a sourcePath while
// preserving any trailing line-number suffix.
func decryptSourcePath(sourcePath string, dek *ReportKey) (string, error) {

	lastColon := strings.LastIndex(
		sourcePath,
		":",
	)

	if lastColon == -1 {
		return decryptIfEncrypted(
			sourcePath,
			dek,
		)
	}

	pathPart := sourcePath[:lastColon]
	linePart := sourcePath[lastColon:]

	if pathPart == "" {
		return decryptIfEncrypted(
			sourcePath,
			dek,
		)
	}

	decryptedPath, err := decryptIfEncrypted(
		pathPart,
		dek,
	)
	if err != nil {
		return "",
			fmt.Errorf(
				"failed to decrypt source path: %w",
				err,
			)
	}

	return decryptedPath + linePart, nil
}

// isRBACBindingKind reports whether kind names a Kubernetes RBAC binding resource.
func isRBACBindingKind(kind string) bool {
	return kind == "RoleBinding" || kind == "ClusterRoleBinding"
}

// DecryptRBACBindingReferences restores encrypted subject names/namespaces and
// roleRef names on RoleBinding and ClusterRoleBinding objects, including
// bindings embedded in RegoResponseVectorObject relatedObjects.
func DecryptRBACBindingReferences(resource workloadinterface.IMetadata, dek *ReportKey) error {
	if resource == nil {
		return nil
	}

	if isRBACBindingKind(resource.GetKind()) {
		if obj := resource.GetObject(); obj != nil {
			if err := decryptRBACSubjects(obj, dek); err != nil {
				return err
			}
			if err := decryptRBACRoleRef(obj, dek); err != nil {
				return err
			}
			resource.SetObject(obj)
		}
	}

	return decryptRegoRelatedObjects(resource, func(obj workloadinterface.IMetadata) error {
		return DecryptRBACBindingReferences(obj, dek)
	})
}

// decryptRBACSubjects restores encrypted name and namespace fields across
// unstructured and typed RBAC binding subject slices.
func decryptRBACSubjects(obj map[string]any, dek *ReportKey) error {
	rawSubjects, ok := obj["subjects"]
	if !ok || rawSubjects == nil {
		return nil
	}

	switch subjects := rawSubjects.(type) {
	case []map[string]any:
		for _, subject := range subjects {
			if err := decryptRBACSubjectMap(subject, dek); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range subjects {
			subject, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if err := decryptRBACSubjectMap(subject, dek); err != nil {
				return err
			}
		}
	case []rbacv1.Subject:
		for i := range subjects {
			if err := decryptStringField(&subjects[i].Name, "RBAC subject name", dek); err != nil {
				return err
			}
			if err := decryptStringField(&subjects[i].Namespace, "RBAC subject namespace", dek); err != nil {
				return err
			}
		}
		obj["subjects"] = subjects
	}

	return nil
}

// decryptRBACSubjectMap restores encrypted name and namespace fields on an
// unstructured RBAC subject map.
func decryptRBACSubjectMap(subject map[string]any, dek *ReportKey) error {
	if err := decryptMapStringField(subject, "name", "RBAC subject name", dek); err != nil {
		return err
	}
	return decryptMapStringField(subject, "namespace", "RBAC subject namespace", dek)
}

// decryptRBACRoleRef restores the encrypted role name on an RBAC binding's
// roleRef field.
func decryptRBACRoleRef(obj map[string]any, dek *ReportKey) error {
	rawRoleRef, ok := obj["roleRef"]
	if !ok || rawRoleRef == nil {
		return nil
	}

	switch roleRef := rawRoleRef.(type) {
	case map[string]any:
		return decryptMapStringField(roleRef, "name", "RBAC roleRef name", dek)
	case rbacv1.RoleRef:
		if err := decryptStringField(&roleRef.Name, "RBAC roleRef name", dek); err != nil {
			return err
		}
		obj["roleRef"] = roleRef
	case *rbacv1.RoleRef:
		if roleRef != nil {
			return decryptStringField(&roleRef.Name, "RBAC roleRef name", dek)
		}
	}

	return nil
}

// decryptMapStringField restores a non-empty encrypted string field at key in m.
func decryptMapStringField(m map[string]any, key, fieldDesc string, dek *ReportKey) error {
	if m == nil {
		return nil
	}
	val, ok := m[key].(string)
	if !ok || val == "" {
		return nil
	}
	if err := decryptStringField(&val, fieldDesc, dek); err != nil {
		return err
	}
	m[key] = val
	return nil
}

// decryptStringField restores a non-empty encrypted *string in place.
func decryptStringField(target *string, fieldDesc string, dek *ReportKey) error {
	if target == nil || *target == "" {
		return nil
	}
	decrypted, err := decryptIfEncrypted(*target, dek)
	if err != nil {
		return fmt.Errorf("failed to decrypt %s: %w", fieldDesc, err)
	}
	*target = decrypted
	return nil
}
