package imagescan

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	syftFile "github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	containerregistryV1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const (
	modelConfigMediaTypePrefix = "application/vnd.docker.ai.model.config."
	ggufLayerMediaType         = "application/vnd.docker.ai.gguf.v3"
	safetensorsLayerMediaType  = "application/vnd.docker.ai.safetensors"
	modelFileMediaType         = "application/vnd.docker.ai.model.file"
	licenseMediaType           = "application/vnd.docker.ai.license"

	modelFormatGGUF        = "gguf"
	modelFormatSafeTensors = "safetensors"

	// Caps matching Syft's ocimodelsource range-GET limits.
	maxGGUFModelHeaderBytes        = 8 * 1024 * 1024
	maxSafeTensorsModelHeaderBytes = 8*1024*1024 + 8
	maxModelCompanionBytes         = 4 * 1024 * 1024
)

type modelLayerFileInfo struct {
	tempPath  string
	mediaType string
}

type guardedModelFileResolver struct {
	layerFiles map[string]modelLayerFileInfo
	locations  map[string]syftFile.Location
	entryKeys  []string
	ref        string
}

var (
	_ syftFile.Resolver             = (*guardedModelFileResolver)(nil)
	_ syftFile.OCIMediaTypeResolver = (*guardedModelFileResolver)(nil)
)

func guardedModelEntryKey(digest, mediaType string) string {
	return digest + "|" + mediaType
}

func newGuardedModelFileResolver(layerFiles map[string]modelLayerFileInfo, ref string) *guardedModelFileResolver {
	locations := make(map[string]syftFile.Location, len(layerFiles))
	entryKeys := make([]string, 0, len(layerFiles))
	for entryKey := range layerFiles {
		coords := syftFile.NewCoordinates("/", entryKey)
		locations[entryKey] = syftFile.NewVirtualLocationFromCoordinates(coords, "/")
		entryKeys = append(entryKeys, entryKey)
	}
	slices.Sort(entryKeys)
	return &guardedModelFileResolver{
		layerFiles: layerFiles,
		locations:  locations,
		entryKeys:  entryKeys,
		ref:        ref,
	}
}

func (r *guardedModelFileResolver) ImageReference() string {
	return r.ref
}

func (r *guardedModelFileResolver) FilesByMediaType(types ...string) ([]syftFile.Location, error) {
	var matches []syftFile.Location
	for _, entryKey := range r.entryKeys {
		info := r.layerFiles[entryKey]
		for _, pattern := range types {
			matched, err := filepath.Match(pattern, info.mediaType)
			if err != nil {
				return nil, fmt.Errorf("invalid media type pattern %q: %w", pattern, err)
			}
			if matched {
				if loc, ok := r.locations[entryKey]; ok {
					matches = append(matches, loc)
				}
				break
			}
		}
	}
	return matches, nil
}

func (r *guardedModelFileResolver) FileContentsByLocation(location syftFile.Location) (io.ReadCloser, error) {
	info, ok := r.layerFiles[location.FileSystemID]
	if !ok {
		return nil, fmt.Errorf("no file found for entry %q", location.FileSystemID)
	}
	return os.Open(info.tempPath)
}

func (r *guardedModelFileResolver) FileMetadataByLocation(_ syftFile.Location) (syftFile.Metadata, error) {
	return syftFile.Metadata{}, nil
}

func (r *guardedModelFileResolver) HasPath(path string) bool {
	return path == "/" && len(r.layerFiles) > 0
}

func (r *guardedModelFileResolver) FilesByPath(_ ...string) ([]syftFile.Location, error) {
	return nil, nil
}

func (r *guardedModelFileResolver) FilesByGlob(_ ...string) ([]syftFile.Location, error) {
	return nil, nil
}

func (r *guardedModelFileResolver) FilesByMIMEType(_ ...string) ([]syftFile.Location, error) {
	return nil, nil
}

func (r *guardedModelFileResolver) RelativeFileByPath(_ syftFile.Location, _ string) *syftFile.Location {
	return nil
}

func (r *guardedModelFileResolver) AllLocations(ctx context.Context) <-chan syftFile.Location {
	ch := make(chan syftFile.Location)
	go func() {
		defer close(ch)
		for _, entryKey := range r.entryKeys {
			select {
			case <-ctx.Done():
				return
			case ch <- r.locations[entryKey]:
			}
		}
	}()
	return ch
}

type guardedOCIModelSource struct {
	id        artifact.ID
	reference string
	metadata  source.OCIModelMetadata
	tempDir   string
	resolver  *guardedModelFileResolver
	mutex     sync.Mutex
}

var _ source.Source = (*guardedOCIModelSource)(nil)

func (s *guardedOCIModelSource) ID() artifact.ID {
	return s.id
}

func (s *guardedOCIModelSource) Describe() source.Description {
	return source.Description{
		ID:       string(s.id),
		Name:     s.reference,
		Metadata: s.metadata,
	}
}

func (s *guardedOCIModelSource) FileResolver(_ source.Scope) (syftFile.Resolver, error) {
	return s.resolver, nil
}

func (s *guardedOCIModelSource) Close() error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.tempDir == "" {
		return nil
	}
	err := os.RemoveAll(s.tempDir)
	s.tempDir = ""
	s.resolver = nil
	return err
}

func detectModelArtifactFormat(layers []containerregistryV1.Descriptor) string {
	hasSafeTensors := false
	for _, layer := range layers {
		switch string(layer.MediaType) {
		case ggufLayerMediaType:
			return modelFormatGGUF
		case safetensorsLayerMediaType:
			hasSafeTensors = true
		}
	}
	if hasSafeTensors {
		return modelFormatSafeTensors
	}
	return ""
}

func fetchGuardedModelBlobRange(ctx context.Context, digestRef name.Digest, maxBytes int64, remoteOpts []remote.Option) ([]byte, error) {
	opts := append(slices.Clone(remoteOpts), remote.WithContext(ctx))
	layer, err := remote.Layer(digestRef, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch layer: %w", err)
	}
	reader, err := layer.Compressed()
	if err != nil {
		return nil, fmt.Errorf("failed to get layer reader: %w", err)
	}
	defer func() {
		_ = reader.Close()
	}()

	data := make([]byte, maxBytes)
	n, err := io.ReadFull(reader, data)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("failed to read layer data: %w", err)
	}
	return data[:n], nil
}

func storeGuardedModelBlob(tempDir, digest, suffix, mediaType string, data []byte, layerFiles map[string]modelLayerFileInfo) error {
	safeDigest := strings.ReplaceAll(digest, ":", "-")
	tempPath := filepath.Join(tempDir, safeDigest+suffix)
	if err := os.WriteFile(tempPath, data, 0o600); err != nil {
		return fmt.Errorf("failed to write model header file: %w", err)
	}
	// Key by digest+mediaType so companion metadata sharing a digest with a
	// weight or license layer never overwrites it regardless of manifest order.
	layerFiles[guardedModelEntryKey(digest, mediaType)] = modelLayerFileInfo{
		tempPath:  tempPath,
		mediaType: mediaType,
	}
	return nil
}

func isOCIModelManifest(rawManifest []byte) bool {
	if len(rawManifest) == 0 {
		return false
	}
	var manifest containerregistryV1.Manifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return false
	}
	return strings.HasPrefix(string(manifest.Config.MediaType), modelConfigMediaTypePrefix)
}

// provideOCIModelFromRegistryWithGuard fetches a Docker AI OCI model artifact
// using the scanner-owned httpsOnlyAuthTransport and authority-scoped
// credentials, preserving authenticated HTTPS private models while blocking
// credential transmission over plaintext HTTP or HTTP redirects.
func provideOCIModelFromRegistryWithGuard(ctx context.Context, userInput string, creds RegistryCredentials, _ ScanOptions, keychain authn.Keychain) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	normalizedInput := normalizeRegistryReferenceForRemote(userInput)
	ref, err := name.ParseReference(strings.TrimSpace(normalizedInput))
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("invalid OCI model reference %q: %w", userInput, err)
	}

	_, remoteOpts, _, err := prepareGuardedRemoteClient(ctx, ref, creds, keychain, nil)
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}

	desc, err := remote.Get(ref, remoteOpts...)
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}

	return provideOCIModelFromDescriptorWithGuard(ctx, normalizedInput, ref, desc, remoteOpts)
}

func provideOCIModelFromDescriptorWithGuard(ctx context.Context, normalizedInput string, ref name.Reference, desc *remote.Descriptor, remoteOpts []remote.Option) ([]pkg.Package, pkg.Context, *sbom.SBOM, error) {
	manifest := &containerregistryV1.Manifest{}
	if err := json.Unmarshal(desc.Manifest, manifest); err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("failed to unmarshal model manifest: %w", err)
	}
	if !strings.HasPrefix(string(manifest.Config.MediaType), modelConfigMediaTypePrefix) {
		return nil, pkg.Context{}, nil, fmt.Errorf("not an OCI model artifact (config media type: %s)", manifest.Config.MediaType)
	}
	format := detectModelArtifactFormat(manifest.Layers)
	if format == "" {
		return nil, pkg.Context{}, nil, errors.New("model artifact has no GGUF or SafeTensors weight layers")
	}

	v1Img, err := desc.Image()
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("failed to get model image: %w", err)
	}
	cfgFile, err := v1Img.ConfigFile()
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("failed to get model config file: %w", err)
	}
	rawConfig, err := v1Img.RawConfigFile()
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("failed to get raw model config: %w", err)
	}

	layerMeta := make([]source.LayerMetadata, len(manifest.Layers))
	var totalSize int64
	for i, l := range manifest.Layers {
		if l.Size < 0 || l.Size > math.MaxInt64-totalSize {
			return nil, pkg.Context{}, nil, fmt.Errorf("invalid layer size %d for digest %s", l.Size, l.Digest.String())
		}
		layerMeta[i] = source.LayerMetadata{
			MediaType: string(l.MediaType),
			Digest:    l.Digest.String(),
			Size:      l.Size,
		}
		totalSize += l.Size
	}

	tempDir, err := os.MkdirTemp("", "kubescape-oci-model-")
	if err != nil {
		return nil, pkg.Context{}, nil, fmt.Errorf("failed to create model temp directory: %w", err)
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(tempDir)
		}
	}()

	layerFiles := make(map[string]modelLayerFileInfo)
	repo := ref.Context()
	for _, layer := range manifest.Layers {
		switch string(layer.MediaType) {
		case ggufLayerMediaType:
			data, fetchErr := fetchGuardedModelBlobRange(ctx, repo.Digest(layer.Digest.String()), maxGGUFModelHeaderBytes, remoteOpts)
			if fetchErr != nil {
				return nil, pkg.Context{}, nil, fmt.Errorf("failed to fetch GGUF layer header: %w", fetchErr)
			}
			if storeErr := storeGuardedModelBlob(tempDir, layer.Digest.String(), ".gguf", string(layer.MediaType), data, layerFiles); storeErr != nil {
				return nil, pkg.Context{}, nil, storeErr
			}
		case safetensorsLayerMediaType:
			if format != modelFormatSafeTensors {
				continue
			}
			data, fetchErr := fetchGuardedModelBlobRange(ctx, repo.Digest(layer.Digest.String()), maxSafeTensorsModelHeaderBytes, remoteOpts)
			if fetchErr != nil {
				return nil, pkg.Context{}, nil, fmt.Errorf("failed to fetch safetensors layer header: %w", fetchErr)
			}
			if storeErr := storeGuardedModelBlob(tempDir, layer.Digest.String(), ".safetensors", string(layer.MediaType), data, layerFiles); storeErr != nil {
				return nil, pkg.Context{}, nil, storeErr
			}
		case modelFileMediaType, licenseMediaType:
			if format != modelFormatSafeTensors {
				continue
			}
			data, fetchErr := fetchGuardedModelBlobRange(ctx, repo.Digest(layer.Digest.String()), maxModelCompanionBytes+1, remoteOpts)
			if fetchErr != nil {
				return nil, pkg.Context{}, nil, fmt.Errorf("failed to fetch companion layer: %w", fetchErr)
			}
			suffix := ".model.file"
			if string(layer.MediaType) == licenseMediaType {
				suffix = ".license"
			}
			if storeErr := storeGuardedModelBlob(tempDir, layer.Digest.String(), suffix, string(layer.MediaType), data, layerFiles); storeErr != nil {
				return nil, pkg.Context{}, nil, storeErr
			}
		}
	}
	if format == modelFormatSafeTensors && len(rawConfig) > 0 {
		if storeErr := storeGuardedModelBlob(tempDir, manifest.Config.Digest.String(), ".config.json", string(manifest.Config.MediaType), rawConfig, layerFiles); storeErr != nil {
			return nil, pkg.Context{}, nil, storeErr
		}
	}

	var tags []string
	if tagged, ok := ref.(name.Tag); ok && tagged.TagStr() != "" {
		tags = []string{tagged.TagStr()}
	}
	manifestDigest := desc.Digest.String()
	var repoDigests []string
	if manifestDigest != "" {
		repoDigests = []string{ref.Context().String() + "@" + manifestDigest}
	}
	annotations := manifest.Annotations
	if annotations == nil {
		annotations = make(map[string]string)
	}

	srcMeta := source.OCIModelMetadata{
		UserInput:      ref.String(),
		ID:             manifestDigest,
		ManifestDigest: manifestDigest,
		MediaType:      string(manifest.MediaType),
		Tags:           tags,
		Size:           totalSize,
		Layers:         layerMeta,
		RawManifest:    desc.Manifest,
		RawConfig:      rawConfig,
		RepoDigests:    repoDigests,
		Architecture:   cfgFile.Architecture,
		Variant:        cfgFile.Variant,
		OS:             cfgFile.OS,
		Labels:         cfgFile.Config.Labels,
		Annotations:    annotations,
	}

	sum := sha256.Sum256([]byte(ref.String() + "@" + manifestDigest))
	src := &guardedOCIModelSource{
		id:        artifact.ID(fmt.Sprintf("%x", sum[:])),
		reference: normalizedInput,
		metadata:  srcMeta,
		tempDir:   tempDir,
		resolver:  newGuardedModelFileResolver(layerFiles, ref.String()),
	}
	cleanupDir = false
	defer func() {
		_ = src.Close()
	}()

	s, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, pkg.Context{}, nil, err
	}
	if s == nil {
		return nil, pkg.Context{}, nil, errors.New("no SBOM provided")
	}

	return packagesFromSyftSBOM(src.Describe(), s)
}
