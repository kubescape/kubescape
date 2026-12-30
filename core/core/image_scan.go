package core

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/anchore/go-homedir"
	stereoscopeimage "github.com/anchore/stereoscope/pkg/image"
	"github.com/distribution/reference"
	"github.com/gabriel-vasile/mimetype"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/klauspost/compress/zstd"
	"github.com/sylabs/sif/v2/pkg/sif"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	ksmetav1 "github.com/kubescape/kubescape/v4/core/meta/datastructures/v1"
	"github.com/kubescape/kubescape/v4/core/pkg/filesizelimit"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/core/pkg/telemetry"
	"github.com/kubescape/kubescape/v4/internal/textencoding"
	"github.com/kubescape/kubescape/v4/pkg/imagescan"
)

// Data structure to represent attributes
type Attributes struct {
	Registry     string `json:"registry"`
	Organization string `json:"organization,omitempty"`
	ImageName    string `json:"imageName"`
	ImageTag     string `json:"imageTag,omitempty"`
}

// Data structure for a target
type Target struct {
	DesignatorType string     `json:"designatorType"`
	Attributes     Attributes `json:"attributes"`
}

// Data structure for metadata
type Metadata struct {
	Name string `json:"name"`
}

// Data structure for vulnerabilities and severities
type VulnerabilitiesIgnorePolicy struct {
	Metadata        Metadata `json:"metadata"`
	Kind            string   `json:"kind"`
	Targets         []Target `json:"targets"`
	Vulnerabilities []string `json:"vulnerabilities"`
	Severities      []string `json:"severities"`
	ExpirationDate  string   `json:"expirationDate,omitempty"`
}

func (p *VulnerabilitiesIgnorePolicy) expiresAt() (time.Time, bool, error) {
	value := strings.TrimSpace(p.ExpirationDate)
	if value == "" {
		return time.Time{}, false, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, true, nil
	}
	day, err := time.Parse(time.DateOnly, value)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("expirationDate %q is neither an RFC 3339 timestamp (2026-12-31T18:00:00Z) nor a date (2026-12-31)", p.ExpirationDate)
	}
	return day.AddDate(0, 0, 1), true, nil
}

func imageExceptionPolicyName(policies []VulnerabilitiesIgnorePolicy, index int) string {
	if name := policies[index].Metadata.Name; name != "" {
		return name
	}
	return fmt.Sprintf("#%d", index)
}

func splitExpiredImageExceptions(policies []VulnerabilitiesIgnorePolicy, now time.Time) (active []VulnerabilitiesIgnorePolicy, expired []string) {
	active = make([]VulnerabilitiesIgnorePolicy, 0, len(policies))
	for i := range policies {
		if expiry, ok, _ := policies[i].expiresAt(); ok && !expiry.After(now) {
			expired = append(expired, imageExceptionPolicyName(policies, i))
			continue
		}
		active = append(active, policies[i])
	}
	return active, expired
}

// maxImageExceptionsBytes is the maximum allowed size for image exception files (32 MiB),
// matching cautils.DefaultMaxFileSize to prevent uncontrolled resource consumption
// from oversized inputs or decompression bombs (CWE-400).
const maxImageExceptionsBytes int64 = 32 * 1024 * 1024

var (
	// ErrImageExceptionsNotRegular is returned when an image exceptions file is not a regular file.
	ErrImageExceptionsNotRegular = errors.New("image exceptions file is not a regular file")
	// ErrImageExceptionsTooLarge is returned when an image exceptions file exceeds the maximum allowed size.
	ErrImageExceptionsTooLarge = errors.New("image exceptions file exceeds maximum size limit")
	// ErrImageInputNotRegular is returned when an image input, archive, or blob file is not a regular file.
	ErrImageInputNotRegular = errors.New("image input file is not a regular file")
	// ErrImageBlobTooLarge is returned when an image blob or archive entry exceeds the maximum allowed size.
	ErrImageBlobTooLarge = errors.New("image blob exceeds maximum size limit")
)

// openLocalRegularFile opens path for reading and rejects anything but a regular file.
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and descriptor validation
// ensures named pipes, character/block devices, and directories are rejected promptly.
// Path is passed directly to preserve symlink traversal semantics.
func openLocalRegularFile(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrImageInputNotRegular)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("%w: %q", ErrImageInputNotRegular, path)
	}
	return file, nil
}

// openLocalRegularFileFunc is injectable so tests can assert archive open counts.
var openLocalRegularFileFunc = openLocalRegularFile

// readBoundedBlob reads at most filesizelimit.GetMaxFileSize() bytes from blobPath.
func readBoundedBlob(blobPath string) ([]byte, error) {
	f, err := openLocalRegularFile(blobPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	limit := filesizelimit.GetMaxFileSize()
	info, err := f.Stat()
	if err == nil && info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrImageBlobTooLarge, blobPath, limit)
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrImageBlobTooLarge, blobPath, limit)
	}
	return data, nil
}

// openImageExceptionsFile opens path for reading and rejects anything but a regular file.
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and the check is
// made on the opened descriptor so a path swapped afterwards cannot slip past.
func openImageExceptionsFile(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	file, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if info.IsDir() {
		file.Close()
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrImageExceptionsNotRegular)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%w: %q", ErrImageExceptionsNotRegular, path)
	}
	return file, nil
}

// readImageExceptionsFile returns the contents of the image exceptions file at path,
// reading at most maxImageExceptionsBytes bytes so that reading remains bounded.
func readImageExceptionsFile(path string) ([]byte, error) {
	file, err := openImageExceptionsFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err == nil && info.Size() > maxImageExceptionsBytes {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrImageExceptionsTooLarge, path, maxImageExceptionsBytes)
	}

	data, err := io.ReadAll(io.LimitReader(file, maxImageExceptionsBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxImageExceptionsBytes {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrImageExceptionsTooLarge, path, maxImageExceptionsBytes)
	}
	return data, nil
}

// Loads exception policies from exceptions json object.
//
// Unknown JSON fields are rejected so that typos in key names (e.g.
// "image_name" instead of "imageName") surface as errors instead of
// silently widening an exception to match every image.
func GetImageExceptionsFromFile(filePath string) ([]VulnerabilitiesIgnorePolicy, error) {
	// Read the JSON file
	jsonFile, err := readImageExceptionsFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("error reading exceptions file: %w", err)
	}

	// A byte order mark is not part of the JSON text, and the decoder would
	// reject the whole file at the first byte. Windows editors and PowerShell's
	// Out-File -Encoding utf8 write a UTF-8 one; Windows PowerShell 5.1's ">"
	// and Out-File write UTF-16LE with one.
	jsonFile, err = textencoding.DecodeBOM(jsonFile)
	if err != nil {
		return nil, fmt.Errorf("error decoding exceptions file: %w", err)
	}

	// Decode with DisallowUnknownFields so misspelled keys are caught
	// instead of silently falling through to zero-value (empty) patterns,
	// which the regex matcher treats as "match everything".
	var policies []VulnerabilitiesIgnorePolicy
	dec := json.NewDecoder(bytes.NewReader(jsonFile))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&policies); err != nil {
		return nil, fmt.Errorf("error unmarshaling exceptions file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("error unmarshaling exceptions file: unexpected data after JSON array")
	}
	if err := validateImageExceptionTargetRegexes(policies); err != nil {
		return nil, fmt.Errorf("error validating exceptions file: %w", err)
	}
	for i := range policies {
		if _, _, err := policies[i].expiresAt(); err != nil {
			return nil, fmt.Errorf("error validating exceptions file: image exception policy %q: %w", imageExceptionPolicyName(policies, i), err)
		}
	}

	return policies, nil
}

type imageExceptionTargetField struct {
	name  string
	value string
}

func imageExceptionTargetFields(attributes Attributes) []imageExceptionTargetField {
	return []imageExceptionTargetField{
		{name: "registry", value: attributes.Registry},
		{name: "organization", value: attributes.Organization},
		{name: "imageName", value: attributes.ImageName},
		{name: "imageTag", value: attributes.ImageTag},
	}
}

type unanchoredImageExceptionPattern struct {
	policy      string
	targetIndex int
	field       string
	pattern     string
}

func isAnchoredRegex(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	return isAnchoredAST(re)
}

func isAnchoredAST(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return false
		}
		for _, sub := range re.Sub {
			if !isAnchoredAST(sub) {
				return false
			}
		}
		return true
	case syntax.OpCapture:
		return len(re.Sub) == 1 && isAnchoredAST(re.Sub[0])
	case syntax.OpConcat:
		if len(re.Sub) < 2 {
			return false
		}
		return startsWithAnchor(re.Sub[0]) && endsWithAnchor(re.Sub[len(re.Sub)-1])
	default:
		return false
	}
}

func hasEdgeAnchor(re *syntax.Regexp, checkStart bool) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpBeginText:
		return checkStart
	case syntax.OpEndLine, syntax.OpEndText:
		return !checkStart
	case syntax.OpAlternate:
		if len(re.Sub) == 0 {
			return false
		}
		for _, sub := range re.Sub {
			if !hasEdgeAnchor(sub, checkStart) {
				return false
			}
		}
		return true
	case syntax.OpCapture:
		return len(re.Sub) == 1 && hasEdgeAnchor(re.Sub[0], checkStart)
	case syntax.OpConcat:
		if len(re.Sub) == 0 {
			return false
		}
		idx := len(re.Sub) - 1
		if checkStart {
			idx = 0
		}
		return hasEdgeAnchor(re.Sub[idx], checkStart)
	default:
		return false
	}
}

func startsWithAnchor(re *syntax.Regexp) bool {
	return hasEdgeAnchor(re, true)
}

func endsWithAnchor(re *syntax.Regexp) bool {
	return hasEdgeAnchor(re, false)
}

func findUnanchoredImageExceptionPatterns(policies []VulnerabilitiesIgnorePolicy, now time.Time) []unanchoredImageExceptionPattern {
	var warnings []unanchoredImageExceptionPattern
	for policyIndex := range policies {
		if expiry, ok, _ := policies[policyIndex].expiresAt(); ok && !expiry.After(now) {
			continue
		}
		policyName := imageExceptionPolicyName(policies, policyIndex)
		for targetIndex := range policies[policyIndex].Targets {
			for _, field := range imageExceptionTargetFields(policies[policyIndex].Targets[targetIndex].Attributes) {
				if field.value != "" && !isAnchoredRegex(field.value) {
					warnings = append(warnings, unanchoredImageExceptionPattern{
						policy:      policyName,
						targetIndex: targetIndex,
						field:       field.name,
						pattern:     field.value,
					})
				}
			}
		}
	}
	return warnings
}

func validateImageExceptionTargetRegexes(policies []VulnerabilitiesIgnorePolicy) error {
	for policyIndex := range policies {
		policyName := imageExceptionPolicyName(policies, policyIndex)
		for targetIndex := range policies[policyIndex].Targets {
			for _, field := range imageExceptionTargetFields(policies[policyIndex].Targets[targetIndex].Attributes) {
				if _, err := regexp.Compile(field.value); err != nil {
					return fmt.Errorf("image exception policy %q target %d field %s contains an invalid regular expression: %w", policyName, targetIndex, field.name, err)
				}
			}
		}
	}
	return nil
}

// isRawSBOMInput mirrors grype's raw-SBOM resolution, which runs before any
// selector extraction (getSBOMReader: stdin → purl: → sbom: → isPossibleSBOM
// on the raw spelling → default). A literal file — including one whose name
// carries a scheme-shaped prefix such as "docker:nginx" — is opened and MIME
// sniffed; text/plain descendants decode as SBOM documents. The check is a
// single open plus a prefix sample, so misses cost one failed open.
func isRawSBOMInput(trimmed string) bool {
	expandedPath, err := homedir.Expand(trimmed)
	if err != nil {
		return false
	}
	f, err := openLocalRegularFile(expandedPath)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	mType, err := mimetype.DetectReader(io.LimitReader(f, filesizelimit.GetMaxFileSize()))
	if err != nil {
		return false
	}
	for cur := mType; cur != nil; cur = cur.Parent() {
		if cur.Is("text/plain") {
			return true
		}
	}
	return false
}

// classifyImageInput reports whether img is a registry reference or a
// non-registry input (archive, local directory, SBOM, ...). It returns the
// detected scheme ("" when none) for error messages. stat reports local path
// existence and is injectable so tests stay hermetic; callers pass osStatExists.
//
// Classification uses exact input semantics in this order:
//
//	-1. raw SBOM content (grype's isPossibleSBOM runs before selector
//	   extraction): an existing text/plain-descendant file — whatever its
//	   name, including selector-shaped spellings like "docker:nginx" —
//	   decodes as an SBOM document → non-registry;
//	0. generic "image:" prefix (Syft's ImageTag; every stereoscope archive/SIF/
//	   OCI-directory provider is tagged "image" and grype strips that tag via
//	   ExtractSchemeSource before resolution) — peel exactly once, then
//	   resolve the remainder the way the narrowed image providers do (content
//	   validation, not a second scheme pass). Peeling once reproduces grype
//	   for every shape, including "image:image:nginx" where the remainder
//	   "image:nginx" correctly derives the synthetic identity
//	   docker.io/library/image:nginx.
//	1. known local-source scheme (docker-archive:, oci-dir:, dir:, purl:,
//	   local-file:, local-directory:, singularity:, snap:, ...) → non-registry;
//	2. the RAW trimmed input exists on disk → non-registry. Checking the raw
//	   string before any tag/digest stripping is deliberate: stripping first
//	   would let an unrelated local "team/my.tar" reject the valid registry
//	   reference "team/my.tar:v1", and would miss bare names like "rootfs" or
//	   "sbom.json". An existing local path always wins over registry
//	   interpretation — a loud error beats a silent exception skip;
//	3. unambiguous tarball path (absolute or ./-relative .tar/.tgz) →
//	   non-registry even when the file is absent (the scan itself will then
//	   fail loudly on the missing file, not silently on exceptions);
//	4. unparseable as a registry reference → non-registry;
//	5. otherwise registry.
const (
	envImageClassifyMaxBytes           = "KS_IMAGE_CLASSIFY_MAX_BYTES"
	defaultImageClassifyMinBytes       = int64(4) << 30 // 4 GiB
	defaultImageClassifySizeMultiplier = int64(8)
	defaultImageClassifyMaxEntries     = 1_000_000
	defaultImageClassifyMaxLayers      = 512
	defaultImageClassifyTimeout        = 30 * time.Second
	defaultZstdClassifyMaxWindow       = 128 << 20 // 128 MiB
	defaultZstdClassifyMaxMemory       = 128 << 20 // 128 MiB
)

type imageClassifyCacheCtxKey struct{}

type imageClassifyCacheKey struct {
	path    string
	size    int64
	modTime int64
	isDir   bool
	generic bool
}

type imageClassifyCache struct {
	mu      sync.Mutex
	entries map[imageClassifyCacheKey]bool
}

func withImageClassifyCache(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(imageClassifyCacheCtxKey{}).(*imageClassifyCache); ok {
		return ctx
	}
	return context.WithValue(ctx, imageClassifyCacheCtxKey{}, &imageClassifyCache{
		entries: make(map[imageClassifyCacheKey]bool),
	})
}

func imageClassifyCacheFromContext(ctx context.Context) *imageClassifyCache {
	if ctx == nil {
		return nil
	}
	cache, _ := ctx.Value(imageClassifyCacheCtxKey{}).(*imageClassifyCache)
	return cache
}

func (c *imageClassifyCache) lookup(path string, info os.FileInfo) (bool, bool) {
	return c.lookupKind(path, info, false)
}

func (c *imageClassifyCache) store(path string, info os.FileInfo, local bool) {
	c.storeKind(path, info, false, local)
}

func (c *imageClassifyCache) lookupKind(path string, info os.FileInfo, generic bool) (bool, bool) {
	if c == nil || info == nil {
		return false, false
	}
	key := imageClassifyCacheKey{
		path:    filepath.Clean(path),
		size:    info.Size(),
		modTime: info.ModTime().UnixNano(),
		isDir:   info.IsDir(),
		generic: generic,
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.entries[key]
	return v, ok
}

func (c *imageClassifyCache) storeKind(path string, info os.FileInfo, generic bool, local bool) {
	if c == nil || info == nil {
		return
	}
	key := imageClassifyCacheKey{
		path:    filepath.Clean(path),
		size:    info.Size(),
		modTime: info.ModTime().UnixNano(),
		isDir:   info.IsDir(),
		generic: generic,
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = local
}

var (
	errImageClassifyBudgetExceeded = errors.New("image classification budget exceeded")
	errImageClassifyOperational    = errors.New("image classification operational failure")
)

// imageClassifyBudget bounds total decompressed bytes, temporary writes, tar
// entries, layer count, and wall-clock time while classifying whether an input
// is a local OCI image.
type imageClassifyBudget struct {
	ctx               context.Context
	maxBytes          int64
	decompressedBytes int64
	maxTempBytes      int64
	tempBytes         int64
	maxEntries        int
	entries           int
	maxLayers         int
	hasByteOverride   bool
}

func newImageClassifyBudget(ctx context.Context, compressedSize int64) (*imageClassifyBudget, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Always bound classification to defaultImageClassifyTimeout even if the
	// caller's scan context has a longer deadline; an earlier parent deadline
	// still takes precedence.
	ctx, cancel := context.WithTimeout(ctx, defaultImageClassifyTimeout)
	maxBytes := defaultImageClassifyMinBytes
	if compressedSize > 0 && compressedSize <= math.MaxInt64/defaultImageClassifySizeMultiplier {
		if scaled := compressedSize * defaultImageClassifySizeMultiplier; scaled > maxBytes {
			maxBytes = scaled
		}
	}
	hasByteOverride := false
	if raw, ok := os.LookupEnv(envImageClassifyMaxBytes); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			if parsed, err := strconv.ParseInt(trimmed, 10, 64); err == nil && parsed > 0 {
				maxBytes = parsed
				hasByteOverride = true
			} else {
				logger.L().Warning(fmt.Sprintf("ignoring invalid %s=%q (want positive integer bytes)", envImageClassifyMaxBytes, raw))
			}
		}
	}
	return &imageClassifyBudget{
		ctx:             ctx,
		maxBytes:        maxBytes,
		maxTempBytes:    maxBytes,
		maxEntries:      defaultImageClassifyMaxEntries,
		maxLayers:       defaultImageClassifyMaxLayers,
		hasByteOverride: hasByteOverride,
	}, cancel
}

func (b *imageClassifyBudget) checkContext() error {
	if b == nil || b.ctx == nil {
		return nil
	}
	if err := b.ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errImageClassifyBudgetExceeded, err)
	}
	return nil
}

func (b *imageClassifyBudget) remainingBytes() int64 {
	if b == nil {
		return layerReadLimit
	}
	rem := b.maxBytes - b.decompressedBytes
	if rem < 0 {
		return 0
	}
	return rem
}

func (b *imageClassifyBudget) remainingTempBytes() int64 {
	if b == nil {
		return layerReadLimit
	}
	rem := b.maxTempBytes - b.tempBytes
	if rem < 0 {
		return 0
	}
	return rem
}

func (b *imageClassifyBudget) consumeBytes(n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	if err := b.checkContext(); err != nil {
		return err
	}
	if n > b.maxBytes-b.decompressedBytes {
		b.decompressedBytes = b.maxBytes
		return fmt.Errorf("%w: decompressed byte budget exceeded (%d bytes)", errImageClassifyBudgetExceeded, b.maxBytes)
	}
	b.decompressedBytes += n
	return nil
}

func (b *imageClassifyBudget) consumeTempBytes(n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	if err := b.checkContext(); err != nil {
		return err
	}
	if n > b.maxTempBytes-b.tempBytes {
		b.tempBytes = b.maxTempBytes
		return fmt.Errorf("%w: temporary write budget exceeded (%d bytes)", errImageClassifyBudgetExceeded, b.maxTempBytes)
	}
	b.tempBytes += n
	return nil
}

func (b *imageClassifyBudget) consumeEntry() error {
	if b == nil {
		return nil
	}
	if err := b.checkContext(); err != nil {
		return err
	}
	b.entries++
	if b.entries > b.maxEntries {
		return fmt.Errorf("%w: tar entry budget exceeded (%d entries)", errImageClassifyBudgetExceeded, b.maxEntries)
	}
	return nil
}

func (b *imageClassifyBudget) checkLayers(n int) error {
	if b == nil {
		return nil
	}
	if err := b.checkContext(); err != nil {
		return err
	}
	if n > b.maxLayers {
		return fmt.Errorf("%w: layer budget exceeded (%d > %d)", errImageClassifyBudgetExceeded, n, b.maxLayers)
	}
	return nil
}

type contextAwareReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr contextAwareReader) Read(p []byte) (int, error) {
	if cr.ctx != nil {
		if err := cr.ctx.Err(); err != nil {
			return 0, fmt.Errorf("%w: %w", errImageClassifyBudgetExceeded, err)
		}
	}
	return cr.r.Read(p)
}

// budgetReader charges all bytes read from r (including tar headers and padding)
// against budget before returning them to the caller, propagating budget
// exhaustion as an error rather than io.EOF.
type budgetReader struct {
	r      io.Reader
	budget *imageClassifyBudget
}

func (br *budgetReader) Read(p []byte) (int, error) {
	if err := br.budget.checkContext(); err != nil {
		return 0, err
	}
	if br.budget != nil {
		rem := br.budget.remainingBytes()
		if rem == 0 {
			var probe [1]byte
			n, err := br.r.Read(probe[:])
			if n > 0 {
				return 0, br.budget.consumeBytes(1)
			}
			return 0, err
		}
		if int64(len(p)) > rem {
			p = p[:int(rem)]
		}
	}
	n, err := br.r.Read(p)
	if n > 0 {
		if bErr := br.budget.consumeBytes(int64(n)); bErr != nil {
			return 0, bErr
		}
	}
	return n, err
}

// budgetSeekReader preserves io.Seeker on *os.File so tar.Reader.Next can seek
// past unread payloads while checking budget context on both Read and Seek.
type budgetSeekReader struct {
	f      *os.File
	budget *imageClassifyBudget
}

func (bsr *budgetSeekReader) Read(p []byte) (int, error) {
	if err := bsr.budget.checkContext(); err != nil {
		return 0, err
	}
	return bsr.f.Read(p)
}

func (bsr *budgetSeekReader) Seek(offset int64, whence int) (int64, error) {
	if err := bsr.budget.checkContext(); err != nil {
		return 0, err
	}
	return bsr.f.Seek(offset, whence)
}

func classifyImageInput(img string, stat func(string) bool) (registry bool, scheme string, errEmpty error) {
	return classifyImageInputWithCtx(context.Background(), img, stat)
}

func classifyImageInputWithCtx(ctx context.Context, img string, stat func(string) bool) (registry bool, scheme string, errEmpty error) {
	trimmed := strings.TrimSpace(img)
	if trimmed == "" {
		return false, "", fmt.Errorf("image name cannot be empty")
	}
	if isRawSBOMInput(trimmed) {
		return false, "sbom", nil
	}
	if rest, prefix := peelGenericImageSelector(trimmed); prefix != "" {
		// Grype strips "image:" once and passes the remainder literally to
		// the narrowed image providers — no second scheme pass. Locality is
		// decided the way those providers decide it (content, not suffixes):
		// an ordinary local file (e.g. "nginx") is rejected by the file
		// providers and falls through to the daemon pull, while "dir:latest"
		// is never re-interpreted as a local dir source.
		if strings.TrimSpace(rest) == "" {
			return false, prefix, fmt.Errorf("image name cannot be empty")
		}
		if isImageRemainderLocalWithCtx(ctx, rest) {
			return false, prefix, nil
		}
		if _, err := reference.ParseNormalizedNamed(rest); err != nil {
			return false, prefix, nil
		}
		return true, "", nil
	}
	return classifyRemainder(trimmed, stat)
}

// isImageRemainderLocal reports whether the remainder after a generic
// "image:" strip would be handled by grype's narrowed image providers as
// local content. It mirrors provider acceptance instead of guessing from
// suffixes or bare existence, because both directions disagree silently
// otherwise: an extensionless or colon-named tarball must be local, while a
// plain directory or corrupt archive must fall through to daemon/registry.
// Accepts: OCI-layout directories (layout + index with one manifest, or
// several with equal digests, plus a decoding config and layer reads for
// everything referenced — mirroring the OCI directory provider's gate and
// content validation), docker tarballs (tarball.ImageFromPath reads
// manifest+config only — no layer unpack), SIF images (header load), and
// OCI-layout tarballs (the provider's untar-then-directory-gate reproduced
// as an entry walk: cleaned names, duplicate overwrite with no truncation,
// complete index, decoding config, streamed layer reads, no gunzip).
// Anything else defers to the daemon parser, exactly like the providers'
// fallthrough.
func isImageRemainderLocal(rest string) bool {
	local, _ := isImageRemainderLocalState(context.Background(), rest)
	return local
}

func isImageRemainderLocalWithCtx(ctx context.Context, rest string) bool {
	local, _ := isImageRemainderLocalState(ctx, rest)
	return local
}

// isImageRemainderLocalState reports whether rest is local OCI/Docker/SIF content,
// and whether classification was inconclusive because the classification budget
// was exceeded.
func isImageRemainderLocalState(ctx context.Context, rest string) (local bool, inconclusive bool) {
	if rest == "" {
		return false, false
	}
	info, err := os.Stat(rest)
	if err != nil {
		// Absent absolute archive-ish path stays loud-local (the scanner
		// fails on the open, never silently), matching the bare pipeline's
		// tarball rule.
		lower := strings.ToLower(rest)
		isArchive := strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tgz") ||
			strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".sif")
		return isArchive && (strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, "./") || strings.HasPrefix(rest, "../")), false
	}
	if info.IsDir() {
		return isOCILayoutDirState(ctx, rest)
	}
	if !info.Mode().IsRegular() {
		return false, false
	}
	cache := imageClassifyCacheFromContext(ctx)
	if cache != nil {
		if cached, ok := cache.lookupKind(rest, info, true); ok {
			return cached, false
		}
	}
	// Share one 30s deadline across the Docker precheck and OCI tarball scan.
	if ctx == nil {
		ctx = context.Background()
	}
	classifyCtx, cancel := context.WithTimeout(ctx, defaultImageClassifyTimeout)
	defer cancel()

	// Bound the Docker archive probe before calling tarball.ImageFromPath so a
	// pure OCI tarball (which lacks manifest.json) is not walked unboundedly.
	if hasManifest, probeInconclusive := hasDockerManifestInTar(classifyCtx, rest); probeInconclusive {
		return false, true
	} else if hasManifest && isTarballFile(rest) {
		if cache != nil {
			cache.storeKind(rest, info, true, true)
		}
		return true, false
	}
	if isSIFFile(rest) {
		if cache != nil {
			cache.storeKind(rest, info, true, true)
		}
		return true, false
	}
	ociLocal, ociRetryable := isOCILayoutTarballState(classifyCtx, rest)
	if !ociRetryable && cache != nil {
		cache.storeKind(rest, info, true, ociLocal)
	}
	return ociLocal, ociRetryable
}

type tarManifestEntry struct {
	typeflag byte
	linkname string
}

func hasDockerManifestInTar(ctx context.Context, path string) (found bool, inconclusive bool) {
	f, err := openLocalRegularFileFunc(path)
	if err != nil {
		return false, false
	}
	defer func() { _ = f.Close() }()

	var archiveSize int64
	if info, statErr := f.Stat(); statErr == nil {
		archiveSize = info.Size()
	}
	budget, cancel := newImageClassifyBudget(ctx, archiveSize)
	defer cancel()

	members := make(map[string]tarManifestEntry)
	tr := tar.NewReader(&budgetSeekReader{f: f, budget: budget})
	for {
		if err := budget.checkContext(); err != nil {
			return false, true
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return false, errors.Is(err, errImageClassifyBudgetExceeded)
		}
		if err := budget.consumeEntry(); err != nil {
			return false, true
		}
		rel, ok := tarEntryRelPath(hdr.Name)
		if !ok {
			return false, false
		}
		switch hdr.Typeflag {
		case tar.TypeReg:
			if rel == "manifest.json" {
				return true, false
			}
			members[rel] = tarManifestEntry{typeflag: tar.TypeReg}
		case tar.TypeSymlink, tar.TypeLink:
			members[rel] = tarManifestEntry{typeflag: hdr.Typeflag, linkname: hdr.Linkname}
		}
	}
	return resolveManifestInTar(members, "manifest.json"), false
}

func resolveManifestInTar(members map[string]tarManifestEntry, name string) bool {
	cur := name
	seen := make(map[string]struct{}, 8)
	for range 16 {
		if _, dup := seen[cur]; dup {
			return false
		}
		seen[cur] = struct{}{}
		entry, ok := members[cur]
		if !ok {
			return false
		}
		if entry.typeflag == tar.TypeReg {
			return true
		}
		var target string
		switch entry.typeflag {
		case tar.TypeLink:
			var valid bool
			target, valid = tarEntryRelPath(entry.linkname)
			if !valid {
				return false
			}
		case tar.TypeSymlink:
			link := entry.linkname
			if strings.HasPrefix(link, "/") {
				return false
			}
			dir := filepath.ToSlash(filepath.Dir(cur))
			var valid bool
			if dir == "." {
				target, valid = tarEntryRelPath(link)
			} else {
				target, valid = tarEntryRelPath(dir + "/" + link)
			}
			if !valid {
				return false
			}
		default:
			return false
		}
		cur = target
	}
	return false
}

// isOCILayoutDir mirrors the OCI directory provider's acceptance gate
// (pkg/image/oci directoryImageProvider.Provide) without unpacking layers
// to disk: a readable layout whose index carries exactly one manifest — or
// several with equal digests — whose manifest reads, whose config decodes,
// and whose layers all read as tar streams. Corrupt-but-present blobs are
// rejected and Syft falls through to daemon/registry; accepting them here
// would hand a registry-resolved scan a local identity.
func isOCILayoutDir(path string) bool {
	ok, _ := isOCILayoutDirState(context.Background(), path)
	return ok
}

func isOCILayoutDirState(ctx context.Context, path string) (local bool, inconclusive bool) {
	cache := imageClassifyCacheFromContext(ctx)
	var dirInfo os.FileInfo
	if cache != nil {
		if info, err := os.Stat(path); err == nil {
			dirInfo = info
			if cached, ok := cache.lookup(path, info); ok && cached {
				return true, false
			}
		}
	}

	ok, limitErr := isOCILayoutDirUncached(ctx, path)
	// Only cache positive directory verdicts so repaired child blobs are
	// re-evaluated on subsequent checks within the same ScanImageContext.
	if ok && cache != nil && dirInfo != nil {
		cache.store(path, dirInfo, true)
	}
	return ok, limitErr != nil
}

func isOCILayoutDirUncached(ctx context.Context, path string) (local bool, limitErr error) {
	budget, cancel := newImageClassifyBudget(ctx, 0)
	defer cancel()

	if err := budget.checkContext(); err != nil {
		return false, err
	}
	if _, err := readBoundedBlob(filepath.Join(path, "index.json")); err != nil {
		return false, nil
	}
	pathObj, err := layout.FromPath(path)
	if err != nil {
		return false, nil
	}
	index, err := layout.ImageIndexFromPath(path)
	if err != nil {
		return false, nil
	}
	manifest, err := index.IndexManifest()
	if err != nil || len(manifest.Manifests) == 0 {
		return false, nil
	}
	first := manifest.Manifests[0].Digest
	for _, m := range manifest.Manifests[1:] {
		if m.Digest != first {
			return false, nil
		}
	}
	manifestRaw, err := readBoundedBlob(filepath.Join(path, "blobs", digestPath(first.String())))
	if err != nil {
		return false, nil
	}
	var desc ociManifestBlobDescriptor
	if err := json.Unmarshal(manifestRaw, &desc); err != nil {
		return false, nil
	}
	// Keep layout.Image check to match directoryImageProvider's validation.
	if _, err := pathObj.Image(first); err != nil {
		return false, nil
	}
	if err := budget.checkLayers(len(desc.Layers)); err != nil {
		logger.L().Debug("OCI layout directory classification exceeded budget; falling back to registry/daemon path", helpers.String("path", path), helpers.Error(err))
		return false, err
	}
	configBody, err := readBoundedBlob(filepath.Join(path, "blobs", digestPath(desc.Config.Digest)))
	if err != nil {
		return false, nil
	}
	var config v1.ConfigFile
	if err := json.Unmarshal(configBody, &config); err != nil {
		return false, nil
	}

	var totalCompressed int64
	for _, layer := range desc.Layers {
		if info, statErr := os.Stat(filepath.Join(path, "blobs", digestPath(layer.Digest))); statErr == nil {
			totalCompressed += info.Size()
		}
	}
	if totalCompressed > 0 && totalCompressed <= math.MaxInt64/defaultImageClassifySizeMultiplier {
		if scaled := totalCompressed * defaultImageClassifySizeMultiplier; scaled > budget.maxBytes {
			if !budget.hasByteOverride {
				budget.maxBytes = scaled
				budget.maxTempBytes = scaled
			}
		}
	}

	for _, layer := range desc.Layers {
		f, err := openLocalRegularFileFunc(filepath.Join(path, "blobs", digestPath(layer.Digest)))
		if err != nil {
			return false, nil
		}
		err = validateLayerStreamWithBudget(f, budget)
		_ = f.Close()
		if err != nil {
			logger.L().Debug("OCI layout directory layer validation failed; falling back to registry/daemon path", helpers.String("path", path), helpers.Error(err))
			if errors.Is(err, errImageClassifyBudgetExceeded) {
				return false, err
			}
			return false, nil
		}
	}
	if err := budget.checkContext(); err != nil {
		return false, err
	}
	return true, nil
}

// validateLayerStream validates one layer the way the provider's layer Read
// does: the blob must decompress (when compressed) and walk as a tar stream
// to EOF, and an entry escaping the layer root fails the read. Bodies stream
// without buffering and never touch disk.
func validateLayerStream(r io.Reader) error {
	return validateLayerStreamWithBudget(r, nil)
}

func validateLayerStreamWithBudget(r io.Reader, budget *imageClassifyBudget) error {
	if budget != nil {
		if err := budget.checkContext(); err != nil {
			return err
		}
		r = contextAwareReader{ctx: budget.ctx, r: r}
	}
	head := make([]byte, 4)
	n, err := io.ReadFull(r, head)
	if err != nil {
		// Empty layers carry no content; anything else truncated is corrupt.
		return err
	}
	body := io.MultiReader(bytes.NewReader(head[:n]), r)
	if head[0] == 0x1f && head[1] == 0x8b {
		br := bufio.NewReader(body)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		gz.Multistream(false)
		defer func() { _ = gz.Close() }()
		mr := &multiMemberGzipReader{br: br, gz: gz}
		if err := walkLayerTarWithBudget(mr, budget); err != nil {
			return err
		}
		// Drain any remaining padding in the current gzip member (Multistream
		// stays false so gz validates its trailer without advancing into a
		// trailing member), then require compressed EOF.
		if _, err := io.Copy(io.Discard, &budgetReader{r: gz, budget: budget}); err != nil {
			return err
		}
		if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
			if err != nil {
				return err
			}
			return fmt.Errorf("trailing data after gzip layer stream")
		}
		return nil
	} else if bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		// Match go-containerregistry's compression sniffing: OCI layers
		// may use Zstandard as well as gzip, regardless of their media type.
		decoder, err := zstd.NewReader(body,
			zstd.WithDecoderMaxMemory(defaultZstdClassifyMaxMemory),
			zstd.WithDecoderMaxWindow(defaultZstdClassifyMaxWindow),
		)
		if err != nil {
			return err
		}
		defer decoder.Close()
		body = decoder
	}
	return walkLayerTarWithBudget(body, budget)
}

type multiMemberGzipReader struct {
	br *bufio.Reader
	gz *gzip.Reader
}

func (m *multiMemberGzipReader) Read(p []byte) (int, error) {
	for {
		n, err := m.gz.Read(p)
		if !errors.Is(err, io.EOF) {
			return n, err
		}
		if n > 0 {
			return n, nil
		}
		// Current gzip member ended; advance only if another member follows.
		if _, peekErr := m.br.ReadByte(); peekErr != nil {
			if errors.Is(peekErr, io.EOF) {
				return 0, io.EOF
			}
			return 0, peekErr
		}
		if unreadErr := m.br.UnreadByte(); unreadErr != nil {
			return 0, unreadErr
		}
		if resetErr := m.gz.Reset(m.br); resetErr != nil {
			return 0, resetErr
		}
		m.gz.Multistream(false)
	}
}

// layerReadLimit bounds one layer-entry stream the way the provider bounds
// its per-file extraction reads (2 GiB): reaching it fails the read on both
// sides, and it keeps classification from unpacking bombs.
const layerReadLimit = 2 << 30

// walkLayerTar consumes a layer tar stream the way the provider's unpack
// does: every entry must parse, and an entry escaping the layer root fails
// the whole read.
func walkLayerTar(r io.Reader) error {
	return walkLayerTarWithBudget(r, nil)
}

func walkLayerTarWithBudget(r io.Reader, budget *imageClassifyBudget) error {
	if budget != nil {
		r = &budgetReader{r: r, budget: budget}
	}
	tr := tar.NewReader(r)
	for {
		if err := budget.checkContext(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := budget.consumeEntry(); err != nil {
			return err
		}
		if _, ok := tarEntryRelPath(hdr.Name); !ok {
			return fmt.Errorf("layer entry escapes layer root: %q", hdr.Name)
		}
		// Cap each entry at layerReadLimit (2 GiB) separately from the shared
		// decompressed-byte budget enforced by budgetReader.
		n, err := io.Copy(io.Discard, io.LimitReader(tr, layerReadLimit+1))
		if err != nil {
			return err
		}
		if n > layerReadLimit {
			return fmt.Errorf("layer entry exceeds read limit")
		}
	}
}

// ociManifestBlobDescriptor is the minimal manifest shape needed to verify
// the blobs the provider's Read would unpack, without unpacking them.
type ociManifestBlobDescriptor struct {
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

// isTarballFile mirrors the docker-archive provider: manifest.json plus its
// config must read. Reads metadata only, never layers.
func isTarballFile(path string) bool {
	img, err := tarball.ImageFromPath(path, nil)
	return err == nil && img != nil
}

// isSIFFile mirrors the SIF provider's acceptance: the container header must
// load read-only. UnloadContainer closes the handle immediately.
func isSIFFile(path string) bool {
	f, err := sif.LoadContainerFromPath(path, sif.OptLoadWithFlag(os.O_RDONLY))
	if err != nil {
		return false
	}
	_ = f.UnloadContainer()
	return true
}

// ociIndexManifestDescriptor is the minimal index.json shape needed to apply
// the manifest-count gate without a full layout parse.
type ociIndexManifestDescriptor struct {
	Manifests []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
}

// isOCILayoutTarball mirrors the OCI-archive provider without extracting:
// the provider untars to a temp dir (no gunzip — a gzipped stream fails the
// tar parse and falls through) and applies the directory gate there, so the
// walk reproduces both: entry names cleaned exactly the way filepath.Join
// cleans them on extraction, directories tracked so parentless members fail
// like the extractor's parentless OpenFile, duplicates overlaid with the
// extractor's no-truncate semantics, the complete index decoded, the config
// decoded, and every layer streamed as a tar stream. Anything else fails
// closed to the daemon path.
type tarEntrySpan struct {
	offset int64
	size   int64
	sparse bool
}

func isSparseTarHeader(hdr *tar.Header) bool {
	if hdr == nil {
		return false
	}
	if hdr.Typeflag == tar.TypeGNUSparse {
		return true
	}
	if len(hdr.PAXRecords) == 0 {
		return false
	}
	return hdr.PAXRecords["GNU.sparse.major"] != "" ||
		hdr.PAXRecords["GNU.sparse.size"] != "" ||
		hdr.PAXRecords["GNU.sparse.realsize"] != ""
}

func isOCILayoutTarball(path string) bool {
	ok, _ := isOCILayoutTarballState(context.Background(), path)
	return ok
}

func isOCILayoutTarballWithCtx(ctx context.Context, path string) bool {
	ok, _ := isOCILayoutTarballState(ctx, path)
	return ok
}

func isOCILayoutTarballState(ctx context.Context, path string) (local bool, inconclusive bool) {
	cache := imageClassifyCacheFromContext(ctx)
	var fileInfo os.FileInfo
	if cache != nil {
		if info, err := os.Stat(path); err == nil {
			fileInfo = info
			if cached, ok := cache.lookup(path, info); ok {
				return cached, false
			}
		}
	}

	ok, retryable := isOCILayoutTarballUncached(ctx, path)
	if !retryable && cache != nil && fileInfo != nil {
		cache.store(path, fileInfo, ok)
	}
	return ok, retryable
}

func isOCILayoutTarballUncached(ctx context.Context, path string) (local bool, retryable bool) {
	f, err := openLocalRegularFileFunc(path)
	if err != nil {
		return false, false
	}
	defer func() { _ = f.Close() }()

	var archiveSize int64
	if info, statErr := f.Stat(); statErr == nil {
		archiveSize = info.Size()
	}
	budget, cancel := newImageClassifyBudget(ctx, archiveSize)
	defer cancel()

	entries, err := indexTarEntries(f, budget)
	if err != nil {
		logger.L().Debug("OCI layout tarball indexing failed; falling back to registry/daemon path", helpers.String("path", path), helpers.Error(err))
		return false, errors.Is(err, errImageClassifyBudgetExceeded)
	}
	limit := filesizelimit.GetMaxFileSize()
	indexBody, err := readOverlayFromSpans(f, entries["index.json"], "index.json", limit, budget)
	if err != nil {
		return false, errors.Is(err, errImageClassifyBudgetExceeded)
	}
	var desc ociIndexManifestDescriptor
	if err := json.Unmarshal(indexBody, &desc); err != nil || len(desc.Manifests) == 0 {
		return false, false
	}
	first := desc.Manifests[0].Digest
	for _, m := range desc.Manifests[1:] {
		if m.Digest != first {
			return false, false
		}
	}
	manifestRel := "blobs/" + digestPath(first)
	manifestBody, err := readOverlayFromSpans(f, entries[manifestRel], manifestRel, limit, budget)
	if err != nil {
		return false, errors.Is(err, errImageClassifyBudgetExceeded)
	}
	var blobDesc ociManifestBlobDescriptor
	if err := json.Unmarshal(manifestBody, &blobDesc); err != nil {
		return false, false
	}
	if err := budget.checkLayers(len(blobDesc.Layers)); err != nil {
		logger.L().Debug("OCI layout tarball classification exceeded layer budget; falling back to registry/daemon path", helpers.String("path", path), helpers.Error(err))
		return false, true
	}
	configRel := "blobs/" + digestPath(blobDesc.Config.Digest)
	configBody, err := readOverlayFromSpans(f, entries[configRel], configRel, limit, budget)
	if err != nil {
		return false, errors.Is(err, errImageClassifyBudgetExceeded)
	}
	var config v1.ConfigFile
	if err := json.Unmarshal(configBody, &config); err != nil {
		return false, false
	}
	for _, layer := range blobDesc.Layers {
		layerRel := "blobs/" + digestPath(layer.Digest)
		if err := validateTarLayerSpans(f, entries[layerRel], layerRel, budget); err != nil {
			logger.L().Debug("OCI layout tarball layer validation failed; falling back to registry/daemon path", helpers.String("path", path), helpers.String("layer", layerRel), helpers.Error(err))
			return false, errors.Is(err, errImageClassifyBudgetExceeded) || errors.Is(err, errImageClassifyOperational)
		}
	}
	if err := budget.checkContext(); err != nil {
		return false, true
	}
	return true, false
}

func indexTarEntries(f *os.File, budget *imageClassifyBudget) (map[string][]tarEntrySpan, error) {
	if err := budget.checkContext(); err != nil {
		return nil, err
	}
	// Preserve io.Seeker so tar.Reader.Next can seek past unread payloads in
	// regular files instead of reading every byte.
	tr := tar.NewReader(&budgetSeekReader{f: f, budget: budget})
	entries := make(map[string][]tarEntrySpan)
	for {
		if err := budget.checkContext(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		if err := budget.consumeEntry(); err != nil {
			return nil, err
		}
		rel, ok := tarEntryRelPath(hdr.Name)
		if !ok {
			return nil, fmt.Errorf("entry escapes extraction root: %q", hdr.Name)
		}
		sparse := isSparseTarHeader(hdr)
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		offset, seekErr := f.Seek(0, io.SeekCurrent)
		if seekErr != nil {
			return nil, seekErr
		}
		entries[rel] = append(entries[rel], tarEntrySpan{
			offset: offset,
			size:   hdr.Size,
			sparse: sparse,
		})
	}
}

func hasSparseSpan(spans []tarEntrySpan) bool {
	for _, s := range spans {
		if s.sparse {
			return true
		}
	}
	return false
}

func readOverlayFromSpans(f *os.File, spans []tarEntrySpan, rel string, limit int64, budget *imageClassifyBudget) ([]byte, error) {
	if len(spans) == 0 {
		return nil, fmt.Errorf("entry not found: %q", rel)
	}
	if hasSparseSpan(spans) {
		var final []byte
		err := streamTarEntryBodiesBounded(f, rel, len(spans), budget, func(body io.Reader) error {
			if err := budget.checkContext(); err != nil {
				return err
			}
			chunk, err := io.ReadAll(io.LimitReader(&budgetReader{r: contextAwareReader{ctx: budget.ctx, r: body}, budget: budget}, limit+1))
			if err != nil {
				return err
			}
			if int64(len(chunk)) > limit {
				return fmt.Errorf("%w: entry %q exceeds the %d byte limit", ErrImageBlobTooLarge, rel, limit)
			}
			final = overlayNoTruncate(final, chunk)
			return nil
		})
		if err != nil {
			return nil, err
		}
		return final, nil
	}
	var final []byte
	for _, span := range spans {
		if err := budget.checkContext(); err != nil {
			return nil, err
		}
		if span.size > limit {
			return nil, fmt.Errorf("%w: entry %q exceeds the %d byte limit", ErrImageBlobTooLarge, rel, limit)
		}
		sr := io.NewSectionReader(f, span.offset, span.size)
		chunk, err := io.ReadAll(io.LimitReader(&budgetReader{r: contextAwareReader{ctx: budget.ctx, r: sr}, budget: budget}, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(chunk)) > limit {
			return nil, fmt.Errorf("%w: entry %q exceeds the %d byte limit", ErrImageBlobTooLarge, rel, limit)
		}
		if int64(len(chunk)) != span.size {
			return nil, fmt.Errorf("incomplete read of entry %q: got %d bytes, want %d", rel, len(chunk), span.size)
		}
		final = overlayNoTruncate(final, chunk)
	}
	return final, nil
}

func validateTarLayerSpans(f *os.File, spans []tarEntrySpan, rel string, budget *imageClassifyBudget) error {
	if len(spans) == 0 {
		return fmt.Errorf("entry not found: %q", rel)
	}
	if len(spans) == 1 && !spans[0].sparse {
		sr := io.NewSectionReader(f, spans[0].offset, spans[0].size)
		return validateLayerStreamWithBudget(sr, budget)
	}
	if len(spans) == 1 && spans[0].sparse {
		return streamTarEntryBodiesBounded(f, rel, 1, budget, func(body io.Reader) error {
			return validateLayerStreamWithBudget(body, budget)
		})
	}
	tmpDir, err := os.MkdirTemp("", "oci-classify-layer-")
	if err != nil {
		return fmt.Errorf("%w: %w", errImageClassifyOperational, err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	tmpPath := filepath.Join(tmpDir, "layer")
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w", errImageClassifyOperational, err)
	}
	defer func() { _ = tmp.Close() }()

	if hasSparseSpan(spans) {
		err = streamTarEntryBodiesBounded(f, rel, len(spans), budget, func(body io.Reader) error {
			rem := budget.remainingTempBytes()
			if _, seekErr := tmp.Seek(0, io.SeekStart); seekErr != nil {
				return fmt.Errorf("%w: %w", errImageClassifyOperational, seekErr)
			}
			r := contextAwareReader{ctx: budget.ctx, r: body}
			n, copyErr := io.Copy(tmp, io.LimitReader(r, rem))
			if copyErr != nil {
				return copyErr
			}
			if err := budget.consumeTempBytes(n); err != nil {
				return err
			}
			if n == rem {
				var extra [1]byte
				extraN, extraErr := r.Read(extra[:])
				if extraN > 0 {
					return budget.consumeTempBytes(1)
				}
				if extraErr != nil && !errors.Is(extraErr, io.EOF) {
					return extraErr
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		for _, span := range spans {
			rem := budget.remainingTempBytes()
			if span.size > rem {
				return budget.consumeTempBytes(span.size)
			}
			if _, err := tmp.Seek(0, io.SeekStart); err != nil {
				return fmt.Errorf("%w: %w", errImageClassifyOperational, err)
			}
			sr := io.NewSectionReader(f, span.offset, span.size)
			n, err := io.Copy(tmp, contextAwareReader{ctx: budget.ctx, r: sr})
			if err != nil {
				return err
			}
			if n != span.size {
				return fmt.Errorf("incomplete copy of layer %q: copied %d bytes, want %d", rel, n, span.size)
			}
			if err := budget.consumeTempBytes(n); err != nil {
				return err
			}
		}
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("%w: %w", errImageClassifyOperational, err)
	}
	return validateLayerStreamWithBudget(tmp, budget)
}

func streamTarEntryBodiesBounded(f *os.File, rel string, expectedOccurrences int, budget *imageClassifyBudget, fn func(io.Reader) error) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	tr := tar.NewReader(&budgetSeekReader{f: f, budget: budget})
	seen := 0
	for {
		if err := budget.checkContext(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if err := budget.consumeEntry(); err != nil {
			return err
		}
		entryRel, ok := tarEntryRelPath(hdr.Name)
		if !ok {
			return fmt.Errorf("entry escapes extraction root: %q", hdr.Name)
		}
		if entryRel != rel || hdr.Typeflag != tar.TypeReg {
			continue
		}
		seen++
		if err := fn(tr); err != nil {
			return err
		}
		if expectedOccurrences > 0 && seen >= expectedOccurrences {
			return nil
		}
	}
	if seen == 0 {
		return fmt.Errorf("entry not found: %q", rel)
	}
	if expectedOccurrences > 0 && seen != expectedOccurrences {
		return fmt.Errorf("incomplete replay of %q: got %d occurrences, want %d", rel, seen, expectedOccurrences)
	}
	return nil
}

// digestPath maps an "algo:hex" digest to its layout-relative blob path.
// Malformed digests map to a path no entry can hold.
func digestPath(digest string) string {
	algo, hex, ok := strings.Cut(digest, ":")
	if !ok || algo == "" || hex == "" || strings.ContainsAny(hex, `/\.`) {
		return "\x00invalid"
	}
	return algo + "/" + hex
}

// overlayNoTruncate replays the provider's extraction write for one entry:
// the body lands at offset zero of the same path without truncation, so a
// longer body replaces the file while a shorter body overwrites the prefix
// and keeps the earlier tail.
func overlayNoTruncate(cur, body []byte) []byte {
	if len(body) >= len(cur) {
		if cap(cur) >= len(body) {
			out := cur[:len(body)]
			copy(out, body)
			return out
		}
		out := make([]byte, len(body))
		copy(out, body)
		return out
	}
	copy(cur, body)
	return cur
}

// walkTarEntries returns the final materialized index.json body of one
// plain-tar stream — duplicates overlaid with the extractor's no-truncate
// semantics, so the first entry never wins by position. ok is false when the
// stream is not a readable tar, an entry would escape the extraction root
// (the provider hard-fails the whole extraction on those), or no
// index.json is present. The index entry is bounded by the archive itself
// and the provider reads the extracted index.json whole, so no size cap
// applies here either.
func walkTarEntries(path string) (indexBody []byte, ok bool) {
	f, err := openLocalRegularFileFunc(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	limit := filesizelimit.GetMaxFileSize()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false
		}
		rel, ok := tarEntryRelPath(hdr.Name)
		if !ok {
			return nil, false
		}
		switch hdr.Typeflag {
		case tar.TypeReg:
			// The provider creates parent directories for regular files,
			// so explicit directory headers are optional.
		default:
			continue
		}
		if rel != "index.json" {
			continue
		}
		if hdr.Size > limit {
			return nil, false
		}
		body, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil || int64(len(body)) > limit {
			return nil, false
		}
		indexBody = overlayNoTruncate(indexBody, body)
	}
	if indexBody == nil {
		return nil, false
	}
	return indexBody, true
}

// overlayTarEntryBody returns the final materialized body of the regular
// file at rel: every occurrence overlaid in order with the extractor's
// no-truncate semantics.
func overlayTarEntryBody(path, rel string) ([]byte, error) {
	var final []byte
	found := false
	limit := filesizelimit.GetMaxFileSize()
	err := streamTarEntryBodies(path, rel, func(body io.Reader) error {
		chunk, err := io.ReadAll(io.LimitReader(body, limit+1))
		if err != nil {
			return err
		}
		if int64(len(chunk)) > limit {
			return fmt.Errorf("%w: entry %q exceeds the %d byte limit", ErrImageBlobTooLarge, rel, limit)
		}
		final = overlayNoTruncate(final, chunk)
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("entry not found: %q", rel)
	}
	return final, nil
}

// streamTarEntryBodies calls fn with the body of every regular-file
// occurrence of rel in order, mirroring the same cleaning and rejection
// walkTarEntries applies. Bodies stream bounded by their entries.
func streamTarEntryBodies(path, rel string, fn func(io.Reader) error) error {
	f, err := openLocalRegularFileFunc(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		entryRel, ok := tarEntryRelPath(hdr.Name)
		if !ok {
			return fmt.Errorf("entry escapes extraction root: %q", hdr.Name)
		}
		if entryRel != rel || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := fn(tr); err != nil {
			return err
		}
	}
}

// tarEntryRelPath cleans a tar entry name exactly the way the provider's
// extraction does (filepath.Join with the destination) and reports the path
// relative to the extraction root. ok is false when the entry would escape
// the root — the provider hard-fails the whole extraction on such an entry,
// so the archive is not a usable OCI layout.
func tarEntryRelPath(name string) (rel string, ok bool) {
	const dst = string(filepath.Separator) + "oci-classify"
	target := filepath.Join(dst, name)
	rel, err := filepath.Rel(dst, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// classifyRemainder runs steps 1-5 of the pipeline on an already-trimmed,
// already-peeled input. Split from classifyImageInput so the generic "image:"
// peel happens exactly once: a nested "image:image:nginx" remainder keeps its
// inner prefix and derives docker.io/library/image:nginx, matching grype.
func classifyRemainder(trimmed string, stat func(string) bool) (registry bool, scheme string, errEmpty error) {
	if scheme := detectScheme(trimmed); scheme != "" {
		return false, scheme, nil
	}
	if stat != nil && stat(trimmed) {
		return false, "", nil
	}
	lower := strings.ToLower(trimmed)
	isTar := strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz")
	if isTar && (strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../")) {
		return false, "", nil
	}
	if _, err := reference.ParseNormalizedNamed(trimmed); err != nil {
		return false, "", nil
	}
	return true, "", nil
}

// peelGenericImageSelector detects Syft's unstripped generic "image:" prefix
// (all stereoscope-backed providers are tagged "image" and grype strips that
// tag via SplitN on the first colon) without treating registry refs that
// merely contain a slash before the colon as selectors. One peel only.
func peelGenericImageSelector(trimmed string) (string, string) {
	lower := strings.ToLower(trimmed)
	idx := strings.Index(lower, ":")
	if idx < 0 {
		return "", ""
	}
	candidate := lower[:idx]
	// No slash guard needed: the only accepted candidate is the bare word
	// "image", which cannot contain one — so "example.io/image/foo:v1"
	// never peels.
	if candidate != "image" {
		return "", ""
	}
	rest := strings.TrimSpace(trimmed[idx+1:])
	return rest, trimmed[:idx]
}

// selectorKind classifies how grype resolves an explicit source selector
// after ExtractSchemeSource strips it.
type selectorKind int

const (
	selectorNone selectorKind = iota
	// selectorLocal: the remainder is opaque local content; the input is
	// fail-closed non-registry for exception purposes.
	selectorLocal
	// selectorRegistry: the remainder must parse as a registry reference;
	// exception identity derives from it.
	selectorRegistry
	// selectorImage: Syft's generic tag; the remainder goes to the narrowed
	// image providers (see classifyImageInput step 0).
	selectorImage
)

// sourceSelectors is the effective provider contract, enumerated once and
// shared by classification (detectScheme), preflight
// (isNonRegistryForExceptions) and attribute derivation
// (imageAttributesForExceptions). Verified against grype v0.104.1 / syft
// v1.42.3 and the replaced Stereoscope: FileTag..RegistryTag, provider
// Names, syft local-file/local-directory/snap/oci-model, and ImageTag on
// every stereoscope-backed provider. Daemon/registry schemes ("docker",
// "podman", "containerd", "oci-registry", "oci-model") plus the generic
// "registry", "daemon" and "pull" tags resolve to registry pulls, so their
// remainders carry derivable registry identity.
var sourceSelectors = []struct {
	name string
	kind selectorKind
}{
	{"docker-archive", selectorLocal},
	{"oci-archive", selectorLocal},
	{"oci-dir", selectorLocal},
	{"dir", selectorLocal},
	{"file", selectorLocal},
	{"sbom", selectorLocal},
	{"purl", selectorLocal},
	{"local-file", selectorLocal},
	{"local-directory", selectorLocal},
	{"singularity", selectorLocal},
	{"snap", selectorLocal},
	{"docker", selectorRegistry},
	{"podman", selectorRegistry},
	{"containerd", selectorRegistry},
	{"oci-registry", selectorRegistry},
	{"oci-model", selectorRegistry},
	{"registry", selectorRegistry},
	{"daemon", selectorRegistry},
	{"pull", selectorRegistry},
	{"image", selectorImage},
}

// lookupSourceSelector returns the contract kind for a lowercased,
// slash-free scheme candidate, or selectorNone when it is not a selector.
func lookupSourceSelector(s string) selectorKind {
	for _, sel := range sourceSelectors {
		if sel.name == s {
			return sel.kind
		}
	}
	return selectorNone
}

// isKnownInputScheme reports whether s is a local-source scheme that can
// never denote a registry reference.
func isKnownInputScheme(s string) bool {
	return lookupSourceSelector(s) == selectorLocal
}

// isRegistrySelectorScheme reports whether s is a selector whose remainder
// must parse as a registry reference (daemon/registry pulls and the generic
// registry/daemon/pull tags).
func isRegistrySelectorScheme(s string) bool {
	return lookupSourceSelector(s) == selectorRegistry
}

// detectScheme extracts a known local-source scheme prefix (preserving the
// original casing for error messages), or "" when the input has none. A
// registry port (myregistry.io:5000/...) never qualifies: its prefix contains
// "/" (or is not a known scheme), so tagged registry refs stay registry.
func detectScheme(trimmed string) string {
	lower := strings.ToLower(trimmed)
	if i := strings.Index(lower, ":"); i != -1 {
		candidate := lower[:i]
		if !strings.Contains(candidate, "/") && isKnownInputScheme(candidate) {
			return trimmed[:i]
		}
	}
	return ""
}

// osStatExists is the production existence check passed as classifyImageInput's stat.
func osStatExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// isNonRegistryInput is the production wrapper around classifyImageInput.
func isNonRegistryInput(img string) bool {
	return isNonRegistryInputWithStat(img, osStatExists)
}

// isNonRegistryInputWithStat is the injectable-stat variant so exception
// plumbing stays hermetic in tests; production passes osStatExists.
func isNonRegistryInputWithStat(img string, stat func(string) bool) bool {
	return isNonRegistryInputWithStatCtx(context.Background(), img, stat)
}

func isNonRegistryInputWithStatCtx(ctx context.Context, img string, stat func(string) bool) bool {
	registry, _, errEmpty := classifyImageInputWithCtx(ctx, img, stat)
	return errEmpty != nil || !registry
}

func stripRegistrySelectorScheme(trimmed string) (string, string, bool) {
	idx := strings.Index(trimmed, ":")
	if idx < 0 {
		return "", "", false
	}
	candidateLower := strings.ToLower(trimmed[:idx])
	if strings.Contains(candidateLower, "/") || !isRegistrySelectorScheme(candidateLower) {
		return "", "", false
	}
	rest := strings.TrimSpace(trimmed[idx+1:])
	return rest, trimmed[:idx], true
}

func imageAttributesForExceptions(image string, stat func(string) bool) (Attributes, string, error) {
	return imageAttributesForExceptionsWithCtx(context.Background(), image, stat)
}

func imageAttributesForExceptionsWithCtx(ctx context.Context, image string, stat func(string) bool) (Attributes, string, error) {
	trimmed := strings.TrimSpace(image)
	// Raw-SBOM content wins before any selector handling, mirroring grype's
	// getSBOMReader order (purl:/sbom: cases operate on stripped paths and
	// cannot collide with a literal existing file of the full spelling).
	if isRawSBOMInput(trimmed) {
		return Attributes{}, "sbom", fmt.Errorf("image exceptions cannot target non-registry input %q (detected %q): scan by registry reference or remove --exceptions", image, "sbom")
	}
	if rest, scheme, ok := stripRegistrySelectorScheme(trimmed); ok {
		// Daemon/registry selectors never touch the filesystem (grype
		// narrows to daemon/pull providers), so the remainder skips the
		// existence/archive pipeline and goes straight to registry parse:
		// a local file named like the remainder must not shadow it.
		if rest == "" {
			return Attributes{}, scheme, fmt.Errorf("image name cannot be empty")
		}
		if attrs, err := getAttributesFromImage(rest); err == nil {
			return attrs, "", nil
		}
		return Attributes{}, scheme, fmt.Errorf("image exceptions cannot target non-registry input %q (detected %q): scan by registry reference or remove --exceptions", image, scheme)
	}
	if rest, scheme := peelGenericImageSelector(trimmed); rest != "" {
		if rest == "" {
			return Attributes{}, "", fmt.Errorf("image name cannot be empty")
		}
		if local, inconclusive := isImageRemainderLocalState(ctx, rest); local || inconclusive {
			if inconclusive {
				return Attributes{}, scheme, fmt.Errorf("image classification did not finish for %q (detected %q): cannot apply image exceptions without completing local input check", image, scheme)
			}
			return Attributes{}, scheme, fmt.Errorf("image exceptions cannot target non-registry input %q (detected %q): scan by registry reference or remove --exceptions", image, scheme)
		}
		if attrs, err := getAttributesFromImage(rest); err == nil {
			return attrs, "", nil
		}
		return Attributes{}, "", fmt.Errorf("failed to generate image attributes for %q: %w", image, fmt.Errorf("unable to parse stripped remainder %q", rest))
	}
	if _, _, errEmpty := classifyImageInputWithCtx(ctx, image, stat); errEmpty != nil {
		return Attributes{}, "", errEmpty
	}
	if isNonRegistryInputWithStatCtx(ctx, image, stat) {
		_, scheme, _ := classifyImageInputWithCtx(ctx, image, stat)
		return Attributes{}, scheme, fmt.Errorf("image exceptions cannot target non-registry input %q (detected %q): scan by registry reference or remove --exceptions", image, scheme)
	}
	attrs, err := getAttributesFromImage(image)
	if err != nil {
		return Attributes{}, "", fmt.Errorf("failed to generate image attributes for %q: %w", image, err)
	}
	return attrs, "", nil
}

func matchPolicies(cache imageExceptionRegexCache, policies []VulnerabilitiesIgnorePolicy, attrs Attributes) ([]string, []string) {
	uniqueVulns := make(map[string][]string)
	uniqueSevers := make(map[string][]string)
	for _, policy := range policies {
		if isTargetImage(cache, policy.Targets, attrs) {
			for _, vulnerability := range policy.Vulnerabilities {
				// grype's IgnoreRule matching is case-sensitive and advisory
				// sources do not share a single casing convention: CVE IDs
				// are uppercase, while GHSA IDs keep a lowercase suffix
				// (e.g. "GHSA-jc7w-c686-c4v9"). Emit the trimmed original
				// casing, uppercase and lowercase variants, and the canonical
				// GHSA form so users can list IDs in any casing without the
				// filter silently missing a match (kubescape issues #1870, #5796).
				vulnerability = strings.TrimSpace(vulnerability)
				if vulnerability == "" {
					continue
				}
				uniqueVulns[vulnerability] = append(uniqueVulns[vulnerability], vulnerability)
				vulnerabilityUppercase := strings.ToUpper(vulnerability)
				if vulnerabilityUppercase != vulnerability {
					uniqueVulns[vulnerabilityUppercase] = append(uniqueVulns[vulnerabilityUppercase], vulnerability)
				}
				vulnerabilityLowercase := strings.ToLower(vulnerability)
				if vulnerabilityLowercase != vulnerability && vulnerabilityLowercase != vulnerabilityUppercase {
					uniqueVulns[vulnerabilityLowercase] = append(uniqueVulns[vulnerabilityLowercase], vulnerability)
				}
				// Neither all-upper nor all-lower casing yields the canonical
				// mixed-case GHSA form, so an ID written entirely in one case
				// would otherwise never match (kubescape issue #5796).
				if canonical, ok := canonicalGHSAID(vulnerability); ok && canonical != vulnerability {
					uniqueVulns[canonical] = append(uniqueVulns[canonical], vulnerability)
				}
			}
			for _, severity := range policy.Severities {
				severityUppercase := strings.ToUpper(severity)
				uniqueSevers[severityUppercase] = append(uniqueSevers[severityUppercase], severity)
			}
		}
	}
	uniqueVulnsList := make([]string, 0, len(uniqueVulns))
	for vuln := range uniqueVulns {
		uniqueVulnsList = append(uniqueVulnsList, vuln)
	}
	uniqueSeversList := make([]string, 0, len(uniqueSevers))
	for sever := range uniqueSevers {
		uniqueSeversList = append(uniqueSeversList, sever)
	}
	return uniqueVulnsList, uniqueSeversList
}

// canonicalGHSAID returns the canonical GitHub Security Advisory form of id
// (uppercase "GHSA-" prefix, lowercase suffix, e.g. "GHSA-jc7w-c686-c4v9")
// when id carries a GHSA prefix in any casing. It reports false for every
// other identifier so non-GHSA IDs are left untouched.
func canonicalGHSAID(id string) (string, bool) {
	const prefix = "GHSA-"
	if len(id) <= len(prefix) || !strings.EqualFold(id[:len(prefix)], prefix) {
		return "", false
	}
	return prefix + strings.ToLower(id[len(prefix):]), true
}

func isNonRegistryForExceptions(img string, stat func(string) bool) bool {
	return isNonRegistryForExceptionsWithCtx(context.Background(), img, stat)
}

func isNonRegistryForExceptionsWithCtx(ctx context.Context, img string, stat func(string) bool) bool {
	trimmed := strings.TrimSpace(img)
	if isRawSBOMInput(trimmed) {
		return true
	}
	if rest, _, ok := stripRegistrySelectorScheme(trimmed); ok {
		// Mirror the resolver: daemon/registry selectors skip the
		// filesystem pipeline; only an unparseable remainder is loud.
		if rest == "" {
			return true
		}
		_, err := getAttributesFromImage(rest)
		return err != nil
	}
	if rest, _ := peelGenericImageSelector(trimmed); rest != "" {
		if rest == "" {
			return true
		}
		if local, inconclusive := isImageRemainderLocalState(ctx, rest); local || inconclusive {
			return true
		}
		_, err := getAttributesFromImage(rest)
		return err != nil
	}
	if _, _, errEmpty := classifyImageInputWithCtx(ctx, img, stat); errEmpty != nil {
		return true
	}
	return isNonRegistryInputWithStatCtx(ctx, img, stat)
}

// getAttributesFromImage identifies registry, organization, image name and
// tag from a registry-style image reference. Non-registry inputs fail here;
// callers must not fall back to zero-value attributes (see
// getUniqueVulnerabilitiesAndSeverities for the fail-closed contract).
func getAttributesFromImage(imgName string) (Attributes, error) {
	ref, err := reference.ParseNormalizedNamed(imgName)
	if err != nil {
		return Attributes{}, err
	}

	registry := reference.Domain(ref)
	path := reference.Path(ref)

	organization := ""
	imageName := path
	if idx := strings.LastIndex(path, "/"); idx != -1 {
		organization = path[:idx]
		imageName = path[idx+1:]
	}

	imageTag := "latest"
	if tagged, ok := ref.(reference.Tagged); ok {
		imageTag = tagged.Tag()
	} else if digested, ok := ref.(reference.Digested); ok {
		// No explicit tag on a digest-pinned reference: fall back to the
		// digest as ImageTag (deliberate choice, not Docker/OCI reference
		// semantics - Docker resolves a "name:tag@digest" reference by the
		// digest, ignoring the tag, but for *exception-policy matching* the
		// tag the user wrote is what they meant to target). This means an
		// exception policy that targets a specific ImageTag (e.g. "v3.*")
		// cannot match a purely digest-pinned scan, since ImageTag will be
		// the digest instead; only Registry/Organization/ImageName targets
		// (and an ImageTag target of "" - "any tag") can match it.
		imageTag = digested.Digest().String()
	}

	attributes := Attributes{
		Registry:     registry,
		Organization: organization,
		ImageName:    imageName,
		ImageTag:     imageTag,
	}

	return attributes, nil
}

// regexStringMatch reports whether pattern matches target. Unanchored
// matching is intentional (exception targets use partial regexes); an
// invalid pattern logs and returns false rather than panicking.
func regexStringMatch(pattern, target string) bool {
	return imageExceptionRegexCache{}.match(pattern, target)
}

// imageExceptionRegexCache keeps each valid target pattern compiled for one scan.
type imageExceptionRegexCache map[string]*regexp.Regexp

func (c imageExceptionRegexCache) match(pattern, target string) bool {
	re, ok := c[pattern]
	if !ok {
		var err error
		if re, err = regexp.Compile(pattern); err != nil {
			logger.L().StopError(fmt.Sprintf("Failed to generate regular expression: %s", err))
			return false
		}
		c[pattern] = re
	}
	return re.MatchString(target)
}

// isTargetImage reports whether the image attributes match any exception
// policy target (registry, organization, image name, tag — all regex).
func isTargetImage(cache imageExceptionRegexCache, targets []Target, attributes Attributes) bool {
	for _, target := range targets {
		if cache.match(target.Attributes.Registry, attributes.Registry) && cache.match(target.Attributes.Organization, attributes.Organization) && cache.match(target.Attributes.ImageName, attributes.ImageName) && cache.match(target.Attributes.ImageTag, attributes.ImageTag) {
			return true
		}
	}

	return false
}

// Generates a list of unique CVE-IDs and the severities which are to be excluded for
// the image being scanned. Returns an error when exceptions are configured for
// a non-registry input (archive, local directory, SBOM, ...), where exception
// targets are undefinable — callers must surface it per image, never swallow it.
//
// exceptionsConfigured tracks whether --exceptions was explicitly passed,
// independently of how many policies the file held: an explicitly configured
// but empty file (valid [] or null) must still reject non-registry inputs,
// while an unconfigured run keeps the old lenient path.
func getUniqueVulnerabilitiesAndSeverities(policies []VulnerabilitiesIgnorePolicy, image string, exceptionsConfigured bool) ([]string, []string, error) {
	return getUniqueVulnerabilitiesAndSeveritiesWithCtx(context.Background(), imageExceptionRegexCache{}, policies, image, exceptionsConfigured)
}

func getUniqueVulnerabilitiesAndSeveritiesWithCtx(ctx context.Context, cache imageExceptionRegexCache, policies []VulnerabilitiesIgnorePolicy, image string, exceptionsConfigured bool) ([]string, []string, error) {
	if len(policies) == 0 && !exceptionsConfigured {
		return nil, nil, nil
	}

	// Derive the registry identity grype resolves after stripping any
	// Syft/stereoscope selector; the raw input is preserved for scanner
	// dispatch (job.Image keeps the original).
	imageAttributes, _, err := imageAttributesForExceptionsWithCtx(ctx, image, osStatExists)
	if err != nil {
		return nil, nil, err
	}

	// Iterate over each policy and its vulnerabilities/severities.
	// Include the exceptions only if the image is one of the targets.
	vulns, severs := matchPolicies(cache, policies, imageAttributes)

	return vulns, severs, nil
}

// applyRegistryMapping replaces the registry part of the image name if a match
// is found in the provided mapping. The returned bool indicates whether a
// mapping key actually matched; callers should only retry when matched is true.
// Non-registry inputs are never mapped (a mapping key can never match them).
func extractImageReferenceAndSelector(imgName string) (imageRef string, sourcePrefix string, nonRegistry bool) {
	return extractImageReferenceAndSelectorWithCtx(context.Background(), imgName)
}

func extractImageReferenceAndSelectorWithCtx(ctx context.Context, imgName string) (imageRef string, sourcePrefix string, nonRegistry bool) {
	imageReference := strings.TrimSpace(imgName)
	if rest, selector, ok := stripRegistrySelectorScheme(imageReference); ok {
		// Explicit registry/daemon sources bypass local-file detection, as
		// the scanner does. Preserve the source choice on the mirror attempt.
		return rest, selector + ":", false
	}
	// Registry mapping can never match a non-registry input; skip parsing
	// so archives don't produce confusing mapping errors.
	if isNonRegistryInputWithStatCtx(ctx, imgName, osStatExists) {
		return imageReference, "", true
	}
	if rest, selector := peelGenericImageSelector(imageReference); selector != "" {
		return rest, selector + ":", false
	}
	return imageReference, "", false
}

func imageRegistryHost(imgName string) (string, bool) {
	return imageRegistryHostWithSelectorMode(imgName, true)
}

func imageRegistryHostWithSelectorMode(imgName string, allowSourceSelectors bool) (string, bool) {
	host, _, ok := imageRegistryTarget(context.Background(), imgName, allowSourceSelectors)
	return host, ok
}

func imageRegistryTarget(ctx context.Context, imgName string, allowSourceSelectors bool) (string, string, bool) {
	imageReference := strings.TrimSpace(imgName)
	if allowSourceSelectors {
		var nonRegistry bool
		imageReference, _, nonRegistry = extractImageReferenceAndSelectorWithCtx(ctx, imgName)
		if nonRegistry {
			return "", "", false
		}
	}
	if imageReference == "" {
		return "", "", false
	}
	ref, err := reference.ParseNormalizedNamed(imageReference)
	if err != nil {
		return "", "", false
	}
	return reference.Domain(ref), reference.Path(ref), true
}

// imageHasImmutableDigest reports whether imgName resolves to a registry
// reference pinned to an immutable digest (for example, repo@sha256:... or
// repo:tag@sha256:...). A mutable tag resolves independently on each credential
// attempt and can point to a different manifest by the time a later attempt
// runs, so an earlier platform mismatch is only safe to retain across later
// failures when tied to an immutable digest.
func imageHasImmutableDigest(ctx context.Context, imgName string) bool {
	return imageHasImmutableDigestWithSelectorMode(ctx, imgName, true)
}

func imageHasImmutableDigestWithSelectorMode(ctx context.Context, imgName string, allowSourceSelectors bool) bool {
	imageReference := strings.TrimSpace(imgName)
	if allowSourceSelectors {
		var nonRegistry bool
		imageReference, _, nonRegistry = extractImageReferenceAndSelectorWithCtx(ctx, imgName)
		if nonRegistry {
			return false
		}
		if rest, _, ok := stripRegistrySelectorScheme(imageReference); ok {
			imageReference = rest
		}
	}
	if imageReference == "" {
		return false
	}
	ref, err := reference.ParseNormalizedNamed(imageReference)
	if err != nil {
		return false
	}
	_, digested := ref.(reference.Digested)
	return digested
}

func applyRegistryMapping(imgName string, registryMapping map[string]string) (string, bool, error) {
	return applyRegistryMappingWithSelectorMode(imgName, registryMapping, true)
}

func applyWorkloadRegistryMapping(imgName string, registryMapping map[string]string) (string, bool, error) {
	return applyRegistryMappingWithSelectorMode(imgName, registryMapping, false)
}

func applyRegistryMappingWithSelectorMode(imgName string, registryMapping map[string]string, allowSourceSelectors bool) (string, bool, error) {
	if len(registryMapping) == 0 {
		return imgName, false, nil
	}
	imageReference := strings.TrimSpace(imgName)
	sourcePrefix := ""
	if allowSourceSelectors {
		var nonRegistry bool
		imageReference, sourcePrefix, nonRegistry = extractImageReferenceAndSelector(imgName)
		if nonRegistry {
			return imgName, false, nil
		}
	}
	canonicalImageName, err := cautils.NormalizeImageName(imageReference)
	if err != nil {
		return "", false, err
	}
	tokens := strings.Split(canonicalImageName, "/")
	registry := tokens[0]
	if _, altRegistry, ok := imagescan.LookupRegistryMapping(registryMapping, registry); ok {
		tokens[0] = altRegistry
		mappedName := strings.Join(tokens, "/")
		if _, err := reference.ParseNormalizedNamed(mappedName); err != nil {
			return "", false, fmt.Errorf("invalid image reference after applying registry mapping: %w", err)
		}
		return sourcePrefix + mappedName, true, nil
	}
	return imgName, false, nil
}

// isResolutionError checks if the error is related to unreachable registry hosts
// (DNS resolution failures, connection refused, timeouts). It uses typed error
// checks first and falls back to substring matching for wrapped errors.
func isResolutionError(err error) bool {
	if err == nil {
		return false
	}

	// Typed error checks — stable across Go and library versions.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	// Belt-and-braces: substring fallback for deeply wrapped errors where
	// the typed original has been lost.
	errStr := err.Error()
	return strings.Contains(errStr, "no such host") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "i/o timeout")
}

// scanWithRegistryMapping attempts to scan an image and, on a resolution error,
// retries using a mapped registry if one is configured. It returns the scan
// results or a combined error preserving both the original and fallback context.
type imageScanService interface {
	Scan(context.Context, string, imagescan.RegistryCredentials, []string, []string) (*cautils.ImageScanData, error)
}

type platformImageScanService interface {
	ScanWithOptions(context.Context, string, imagescan.RegistryCredentials, []string, []string, imagescan.ScanOptions) (*cautils.ImageScanData, error)
}

func scanImageForPlatform(
	ctx context.Context,
	svc imageScanService,
	img string,
	creds imagescan.RegistryCredentials,
	vulnExceptions, sevExceptions []string,
	platform string,
) (*cautils.ImageScanData, error) {
	return scanTargetForPlatform(ctx, svc, img, creds, vulnExceptions, sevExceptions, platform, true)
}

func scanTargetForPlatform(
	ctx context.Context,
	svc imageScanService,
	img string,
	creds imagescan.RegistryCredentials,
	vulnExceptions, sevExceptions []string,
	platform string,
	allowSourceSelectors bool,
) (*cautils.ImageScanData, error) {
	if allowSourceSelectors {
		if err := validateLocalImageInputWithCtx(ctx, img); err != nil {
			return nil, err
		}
		if platform == "" {
			return svc.Scan(ctx, img, creds, vulnExceptions, sevExceptions)
		}
	}

	platformSvc, ok := svc.(platformImageScanService)
	if !ok {
		if allowSourceSelectors || platform != "" {
			return nil, fmt.Errorf("image scanner does not support target platform %q", platform)
		}
		return svc.Scan(ctx, img, creds, vulnExceptions, sevExceptions)
	}
	return platformSvc.ScanWithOptions(ctx, img, creds, vulnExceptions, sevExceptions, imagescan.ScanOptions{
		Platform:        platform,
		LiteralImageRef: !allowSourceSelectors,
	})
}

// credentialsMatchRegistry mirrors stereoscope's authority matching so credentials
// scoped to one registry host are never sent to a different host (including a
// mapped mirror whose authority does not match).
func credentialsMatchRegistry(creds imagescan.RegistryCredentials, host string) bool {
	authority := strings.TrimSpace(creds.Authority)
	if authority == "" {
		return true
	}
	if strings.HasPrefix(strings.ToLower(authority), "http://") {
		return false
	}
	return imagescan.CanonicalDockerAuthority(imagescan.NormalizeRegistryAuthority(authority)) == imagescan.CanonicalDockerAuthority(host)
}

// credentialsForImage returns the deduplicated subset of credsList that applies
// to image's registry and repository, ordered with host-scoped entries before wildcard
// (empty-authority) entries. An empty credential, which leaves the login to the
// keychain, follows if none match or all of them are from a service account.
// Fallback credentials come after all of these: a resolution error ends the
// attempts and moves on to the mapped mirror, so an earlier fallback could keep
// one of the others from being tried.
func credentialsForImage(image string, credsList []imagescan.RegistryCredentials) []imagescan.RegistryCredentials {
	return credentialsForImageWithCtxAndSelectorMode(context.Background(), image, credsList, true)
}

// credentialsForImageWithCtxAndSelectorMode returns the deduplicated subset of
// credsList that applies to image's registry host, ordered with host-scoped
// entries before wildcard (empty-authority) entries, or a single empty
// anonymous credential if none match.
func credentialsForImageWithCtxAndSelectorMode(ctx context.Context, image string, credsList []imagescan.RegistryCredentials, allowSourceSelectors bool) []imagescan.RegistryCredentials {
	if len(credsList) == 0 {
		return []imagescan.RegistryCredentials{{}}
	}
	host, repository, ok := imageRegistryTarget(ctx, image, allowSourceSelectors)
	if !ok {
		// An unparseable target cannot establish a repository match.
		unscoped := slices.DeleteFunc(slices.Clone(credsList), func(c imagescan.RegistryCredentials) bool { return c.RepositoryPath != "" || c.TargetImage != "" })
		if len(unscoped) == 0 {
			return []imagescan.RegistryCredentials{{}}
		}
		return unscoped
	}
	var specific, wildcard, fallbacks []imagescan.RegistryCredentials
	explicit := false
	seen := make(map[imagescan.RegistryCredentials]struct{}, len(credsList))
	for _, creds := range credsList {
		if creds.TargetImage != "" && creds.TargetImage != image {
			continue
		}
		trimmed := creds.Trimmed()
		if trimmed == (imagescan.RegistryCredentials{}) {
			continue
		}
		if !credentialsMatchRegistry(trimmed, host) || !matchesRepository(creds.RepositoryPath, repository) {
			continue
		}
		// Before the duplicates are dropped: a login that is also passed explicitly
		// is explicit, even when the copy of the service account comes first.
		explicit = explicit || !creds.FromServiceAccount
		if creds.Fallback {
			fallbacks = append(fallbacks, creds)
			continue
		}
		if trimmed.Authority == "" {
			if _, dup := seen[trimmed]; !dup {
				seen[trimmed] = struct{}{}
				wildcard = append(wildcard, creds)
			}
			continue
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			specific = append(specific, creds)
		}
	}

	matched := make([]imagescan.RegistryCredentials, 0, len(specific)+len(wildcard))
	matched = append(matched, specific...)
	matched = append(matched, wildcard...)
	// The keychain is only used without explicit credentials. Those of a service
	// account must not keep it from being tried, as nobody chose them for the scan.
	if !explicit {
		matched = append(matched, imagescan.RegistryCredentials{})
	}
	for _, creds := range fallbacks {
		trimmed := creds.Trimmed()
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			matched = append(matched, creds)
		}
	}
	return matched
}

// scanWithRegistryMapping attempts to scan an image across candidate registry credentials
// matching its registry host, falling back to a mapped mirror on resolution errors
// without re-dialing the unreachable original host, and aborting promptly if ctx is cancelled.
func scanWithRegistryMapping(
	ctx context.Context,
	svc imageScanService,
	img string,
	credsList []imagescan.RegistryCredentials,
	registryMapping map[string]string,
	vulnExceptions, sevExceptions []string,
	platform string,
) (*cautils.ImageScanData, error) {
	return scanWithRegistryMappingWithSelectorMode(ctx, svc, img, credsList, registryMapping, vulnExceptions, sevExceptions, platform, true)
}

func scanWithRegistryMappingWithSelectorMode(
	ctx context.Context,
	svc imageScanService,
	img string,
	credsList []imagescan.RegistryCredentials,
	registryMapping map[string]string,
	vulnExceptions, sevExceptions []string,
	platform string,
	allowSourceSelectors bool,
) (*cautils.ImageScanData, error) {
	if allowSourceSelectors {
		if err := validateLocalImageInputWithCtx(ctx, img); err != nil {
			return nil, err
		}
	}

	origCreds := credentialsForImageWithCtxAndSelectorMode(ctx, img, credsList, allowSourceSelectors)
	immutableManifest := imageHasImmutableDigestWithSelectorMode(ctx, img, allowSourceSelectors)
	var lastErr, platformErr error
	var scanData *cautils.ImageScanData

	for _, creds := range origCreds {
		// An earlier login could read the image, which lacks the platform. A
		// refused fallback must not replace that result with a failed pull,
		// nor may a cancellation that is only noticed because one is queued.
		if creds.Fallback && (platformErr != nil || isUnavailablePlatformError(lastErr)) {
			break
		}

		// Respect context cancellation between credential retries so that a
		// cancelled scan does not continue launching new attempts.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		scanData, lastErr = scanTargetForPlatform(ctx, svc, img, creds, vulnExceptions, sevExceptions, platform, allowSourceSelectors)
		if lastErr == nil {
			return scanData, nil
		}
		// A cancelled scan must not look like an unavailable platform.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Only retain an earlier platform mismatch across later credential
		// failures when the image reference is pinned to an immutable digest.
		// A mutable tag can move between attempts, so stale mismatch evidence
		// must not hide a later pull failure or turn it into a skipped job.
		if isUnavailablePlatformError(lastErr) {
			if immutableManifest {
				if platformErr == nil {
					platformErr = lastErr
				}
			} else {
				logger.L().Warning(fmt.Sprintf("Credential attempt for mutable image %s reported unavailable platform: %s", img, lastErr))
			}
		}

		if len(registryMapping) > 0 && isResolutionError(lastErr) {
			logger.L().Warning(fmt.Sprintf("Failed to scan image %s: %s. Trying registry mapping...", img, lastErr))

			mappedImage, matched, mapErr := applyRegistryMappingWithSelectorMode(img, registryMapping, allowSourceSelectors)
			if mapErr != nil {
				return nil, fmt.Errorf("scan failed for %s (%w) and failed to construct mapped image: %w", img, lastErr, mapErr)
			}
			if matched {
				// Only logged: in the returned error, in any form, it would turn a failed
				// mirror pull into a skipped platform. Nobody has read the mirror yet.
				if platformErr != nil {
					logger.L().Warning(fmt.Sprintf("An earlier credential could read image %s: %s", img, platformErr))
				}
				return scanMappedImageWithSelectorMode(ctx, svc, img, mappedImage, lastErr, credsList, vulnExceptions, sevExceptions, platform, allowSourceSelectors)
			}
		}
	}

	return nil, cmp.Or(platformErr, lastErr)
}

func scanMappedImageWithSelectorMode(
	ctx context.Context,
	svc imageScanService,
	origImg, mappedImage string,
	origErr error,
	credsList []imagescan.RegistryCredentials,
	vulnExceptions, sevExceptions []string,
	platform string,
	allowSourceSelectors bool,
) (*cautils.ImageScanData, error) {
	logger.L().Info(fmt.Sprintf("Scanning mapped image %s (original: %s)...", mappedImage, origImg))

	mappedCreds := credentialsForImageWithCtxAndSelectorMode(ctx, mappedImage, credsList, allowSourceSelectors)
	var fallbackErrs []error
	for _, creds := range mappedCreds {
		// The errors are joined, so this mirror is already reported as lacking the
		// platform. A fallback could only run into the deadline and hide that.
		if creds.Fallback && isUnavailablePlatformError(errors.Join(fallbackErrs...)) {
			break
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		scanData, fallbackErr := scanTargetForPlatform(ctx, svc, mappedImage, creds, vulnExceptions, sevExceptions, platform, allowSourceSelectors)
		if fallbackErr == nil {
			return scanData, nil
		}
		// The mismatch of an earlier attempt must not hide the cancellation.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fallbackErrs = append(fallbackErrs, fallbackErr)
	}

	return nil, fmt.Errorf("scan failed for %s (%w) and for mapped image %s: %w", origImg, origErr, mappedImage, errors.Join(fallbackErrs...))
}

// ScanImage scans imgScanInfo.Image using ks.Context() as the operation's
// context. It is a compatibility wrapper around ScanImageContext for callers
// that have not migrated to passing their own context explicitly; see
// ScanImageContext's documentation for why that matters when a *Kubescape
// instance is reused or scan operations can overlap.
func (ks *Kubescape) ScanImage(imgScanInfo *ksmetav1.ImageScanInfo, scanInfo *cautils.ScanInfo) (bool, error) {
	return ks.ScanImageContext(ks.Context(), imgScanInfo, scanInfo)
}

// onBeforeImageScanServiceInit is an internal test hook invoked right before image scanner service initialization.
var onBeforeImageScanServiceInit func()

// onBeforeImageScanJobs is an internal test hook invoked right before image scan jobs begin.
var onBeforeImageScanJobs func()

// isUnambiguousLocalPath reports whether a path is unambiguously a local filesystem path
// (absolute, dot-relative, parent-relative, or home-relative) which can never be a valid
// registry reference format.
func isUnambiguousLocalPath(p string) bool {
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return true
	}
	if strings.HasPrefix(p, "./") || strings.HasPrefix(p, ".\\") ||
		strings.HasPrefix(p, "../") || strings.HasPrefix(p, "..\\") {
		return true
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") || p == "~" {
		return true
	}
	return false
}

// resolveLocalImageTarget checks if an image target specifies a local file or directory
// via a supported local selector (docker-archive:, oci-archive:, oci-dir:, dir:, file:,
// local-file:, local-directory:, singularity:, snap:, sbom:, purl:), an unambiguous local
// filesystem path, or an existing file/directory on disk.
// It returns the underlying filesystem path and true if it identifies a local target.
// Registry references (including those with tags or repository names ending in .tar, .tgz,
// .tar.gz, or .sif, or explicit registry selectors like registry: or docker:) return "", false.
func resolveLocalImageTarget(image string) (string, bool) {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return "", false
	}

	// Raw SBOM content (an existing text/plain SBOM file) decodes as a local source.
	if isRawSBOMInput(trimmed) {
		expanded, err := homedir.Expand(trimmed)
		if err == nil {
			return expanded, true
		}
		return trimmed, true
	}

	// Explicit registry selectors (docker:, podman:, containerd:, oci-registry:, oci-model:,
	// registry:, daemon:, pull:) always denote registry/daemon sources, never local files.
	if _, _, ok := stripRegistrySelectorScheme(trimmed); ok {
		return "", false
	}

	// Syft's generic "image:" prefix: peel once, then evaluate remainder.
	if rest, _ := peelGenericImageSelector(trimmed); rest != "" {
		trimmed = rest
		if _, _, ok := stripRegistrySelectorScheme(trimmed); ok {
			return "", false
		}
	}

	// Explicit local scheme (docker-archive:, oci-archive:, oci-dir:, dir:, file:, sbom:, etc.)
	// always indicates an intended local file or directory.
	if scheme := detectScheme(trimmed); scheme != "" {
		rawPath := strings.TrimSpace(strings.TrimPrefix(trimmed, scheme+":"))
		if expanded, err := homedir.Expand(rawPath); err == nil {
			return expanded, true
		}
		return rawPath, true
	}

	// If the exact path exists on disk, it is a local target.
	// (Raw input matching an existing path beats registry interpretation).
	if expanded, err := homedir.Expand(trimmed); err == nil {
		if _, err := os.Stat(expanded); err == nil {
			return expanded, true
		}
	}

	// If the input does not exist on disk, check whether it is an unambiguous local filesystem path
	// (starts with '/', './', '../', '~', or Windows drive/backslash).
	// Unambiguous paths cannot be registry references.
	if isUnambiguousLocalPath(trimmed) {
		expanded, err := homedir.Expand(trimmed)
		if err == nil {
			return expanded, true
		}
		return trimmed, true
	}

	// Suffix-only references that do not exist on disk:
	// A reference such as "registry.example/team/app:release.tar" or "nginx:release.tar"
	// parses as a valid normalized registry reference and must not be classified as a local archive.
	if _, err := reference.ParseNormalizedNamed(trimmed); err == nil {
		return "", false
	}

	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".sif") {
		if expanded, err := homedir.Expand(trimmed); err == nil {
			return expanded, true
		}
		return trimmed, true
	}

	return "", false
}

// validateLocalImageInput verifies that local image inputs (archives, directories, SBOMs,
// or local files) exist and are regular files (or valid directories for directory schemes).
// Non-blocking regular-file checks reject special files (FIFOs, devices) without imposing
// a whole-file size limit on streaming image archives.
// Returns nil for registry image references.
func validateLocalImageInput(image string) error {
	return validateLocalImageInputWithCtx(context.Background(), image)
}

func validateLocalImageInputWithCtx(ctx context.Context, image string) error {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return fmt.Errorf("image name cannot be empty")
	}

	localPath, isLocal := resolveLocalImageTarget(trimmed)
	if !isLocal || localPath == "" {
		return nil
	}

	if rest, _ := peelGenericImageSelector(trimmed); rest != "" {
		trimmed = rest
	}

	scheme := strings.ToLower(detectScheme(trimmed))
	isDirScheme := scheme == "dir" || scheme == "oci-dir" || scheme == "local-directory"

	expanded, err := homedir.Expand(localPath)
	if err == nil {
		localPath = expanded
	}

	if isDirScheme {
		info, err := os.Stat(localPath)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%q is not a directory: %w", localPath, ErrImageInputNotRegular)
		}
		if scheme == "oci-dir" {
			ok, limitErr := isOCILayoutDirUncached(ctx, localPath)
			if !ok {
				if limitErr != nil {
					if ctx != nil && ctx.Err() != nil {
						return fmt.Errorf("scan canceled: %w", ctx.Err())
					}
					return fmt.Errorf("OCI layout directory classification limit exceeded for %q: %w", localPath, limitErr)
				}
				return fmt.Errorf("invalid OCI layout directory: %q", localPath)
			}
		}
		return nil
	}

	f, err := openLocalRegularFile(localPath)
	if err != nil {
		// If an existing directory was passed without an explicit directory scheme, accept valid directories
		if info, statErr := os.Stat(localPath); statErr == nil && info.IsDir() {
			return nil
		}
		return err
	}
	_ = f.Close()

	return nil
}

// ScanImageContext scans every image in imgScanInfo.Images using the given ctx
// for scan jobs and output setup, rather than re-reading ks.Context() at each
// stage as ScanImage's predecessor did (matching Kubescape.Scan's own
// ScanContext migration, #3237). Scanner initialization, including vulnerability
// database loading, is not bound to ctx and may continue after cancellation.
// Callers that need a deadline or cancellation
// should derive ctx themselves and pass it in directly, instead of calling
// ks.SetContext beforehand: mutating the shared *Kubescape's context is not
// safe if the instance is reused or another operation could run
// concurrently against it. The images share one vulnerability database load
// and the worker pool the cluster scan already uses, so an image that fails
// never hides the results of the ones that succeeded.
//
// Image exceptions (--exceptions) require registry references. A non-registry
// input (archive, local directory, SBOM) combined with exceptions is reported
// as a per-image "Image Exceptions/Unsupported Input" error: siblings still
// scan, the report covers succeeded images, and the returned error keeps the
// exit code non-zero. Thresholds are evaluated over succeeded scans only.
func (ks *Kubescape) ScanImageContext(ctx context.Context, imgScanInfo *ksmetav1.ImageScanInfo, scanInfo *cautils.ScanInfo) (bool, error) {
	if imgScanInfo == nil {
		return false, errors.New("uninitialized image scan parameters")
	}
	if scanInfo == nil {
		return false, errors.New("uninitialized scan parameters")
	}

	ctx = withImageClassifyCache(ctx)
	images := imgScanInfo.Images
	if len(images) == 0 {
		recordIncompleteImageScan(ctx, scanInfo)
		return false, fmt.Errorf("no image provided to scan")
	}

	scanInfo.SetScanType(cautils.ScanTypeImage)

	// Ensure scanInfo knows about every image target and underlying local file for output safety checks,
	// while preserving any existing input patterns.
	for _, img := range imgScanInfo.Images {
		if !slices.Contains(scanInfo.InputPatterns, img) {
			scanInfo.InputPatterns = append(scanInfo.InputPatterns, img)
		}
		if localPath, isLocal := resolveLocalImageTarget(img); isLocal && localPath != "" {
			if !slices.Contains(scanInfo.InputPatterns, localPath) {
				scanInfo.InputPatterns = append(scanInfo.InputPatterns, localPath)
			}
		}
	}

	// Validate output printer configuration and destination safety upfront before pulls and scans start.
	if err := ValidateOutputPrinters(scanInfo); err != nil {
		recordIncompleteImageScan(ctx, scanInfo)
		return false, err
	}

	logger.L().Start(imageScanStartMessage(images))

	var exceptionPolicies []VulnerabilitiesIgnorePolicy
	var err error
	if imgScanInfo.Exceptions != "" {
		exceptionPolicies, err = GetImageExceptionsFromFile(imgScanInfo.Exceptions)
		if err != nil {
			logger.L().StopError(fmt.Sprintf("Failed to load exceptions from file: %s", imgScanInfo.Exceptions))
			recordIncompleteImageScan(ctx, scanInfo)
			return false, err
		}
		now := time.Now()
		unanchored := findUnanchoredImageExceptionPatterns(exceptionPolicies, now)
		var expired []string
		exceptionPolicies, expired = splitExpiredImageExceptions(exceptionPolicies, now)
		for _, name := range expired {
			logger.L().Warning("image exception policy has expired; its vulnerabilities are reported again", helpers.String("policy", name), helpers.String("exceptions", imgScanInfo.Exceptions))
		}
		for _, w := range unanchored {
			logger.L().Warning("image exception target pattern is unanchored and matches substrings; anchor with ^...$ for an exact match",
				helpers.String("policy", w.policy),
				helpers.Int("target", w.targetIndex),
				helpers.String("field", w.field),
				helpers.String("pattern", w.pattern),
				helpers.String("exceptions", imgScanInfo.Exceptions),
			)
		}
	}

	// Fail fast before the Grype DB download when every image is a
	// non-registry input combined with --exceptions. The guard keys on flag
	// presence, not policy count: an explicitly configured empty file still
	// rejects. Source selection mirrors the resolver (isNonRegistryForExceptions)
	// so stripped selectors (image:, docker:, ...) never false-trigger here
	// while producing per-image errors later. Mixed scans fall through
	// to per-image errors so valid registry siblings still scan. Every image
	// gets its own categorized error (with its own scheme) so multi-archive
	// runs report each offender, not just the first.
	if imgScanInfo.Exceptions != "" {
		allNonRegistry := true
		for _, image := range images {
			if _, _, errEmpty := classifyImageInputWithCtx(ctx, image, osStatExists); errEmpty != nil {
				allNonRegistry = false
				break
			}
			if !isNonRegistryForExceptionsWithCtx(ctx, image, osStatExists) {
				allNonRegistry = false
				break
			}
		}
		if allNonRegistry {
			errs := make([]error, 0, len(images))
			for _, image := range images {
				// Scheme comes from the resolver so stripped selectors
				// report the same detected value as per-job errors.
				_, scheme, _ := imageAttributesForExceptionsWithCtx(ctx, image, osStatExists)
				errs = append(errs, fmt.Errorf("[%s] image exceptions cannot target non-registry input %q (detected %q): scan by registry reference or remove --exceptions %q", ErrCategoryExceptionUnsupported, image, scheme, imgScanInfo.Exceptions))
			}
			err := errors.Join(errs...)
			logger.L().StopError(err.Error())
			recordIncompleteImageScan(ctx, scanInfo)
			return false, err
		}
	}

	// Fail fast before scanner initialization and Grype DB download when every
	// image fails local input validation (e.g. non-regular FIFO, oversized archive, or missing local file).
	if len(images) > 0 {
		allLocalInputErr := true
		var firstLocalErr error
		for _, image := range images {
			if err := validateLocalImageInputWithCtx(ctx, image); err != nil {
				if firstLocalErr == nil {
					firstLocalErr = err
				}
			} else {
				allLocalInputErr = false
				break
			}
		}
		if allLocalInputErr && firstLocalErr != nil {
			errs := make([]error, 0, len(images))
			for _, image := range images {
				errs = append(errs, fmt.Errorf("failed to scan image %s: %w", image, validateLocalImageInputWithCtx(ctx, image)))
			}
			err := errors.Join(errs...)
			logger.L().StopError(err.Error())
			recordIncompleteImageScan(ctx, scanInfo)
			if len(images) == 1 {
				return false, fmt.Errorf("failed to scan image %s: %w", images[0], firstLocalErr)
			}
			return false, err
		}
	}

	failOnStale, maxDBAge := imagescan.ResolveDBAgeGate(scanInfo.FailOnStaleDB, scanInfo.FailOnStaleDBSet, scanInfo.MaxDBAge, scanInfo.MaxDBAgeSet)
	distCfg, installCfg, shouldUpdate, err := imagescan.NewDefaultDBConfig(scanInfo.ListingURL, scanInfo.SkipDBUpdate, failOnStale)
	if err != nil {
		logger.L().StopError(fmt.Sprintf("Invalid Grype database URL '%s': %v", imagescan.RedactDBURLCredentials(scanInfo.ListingURL), err))
		recordIncompleteImageScan(ctx, scanInfo)
		return false, err
	}
	if onBeforeImageScanServiceInit != nil {
		onBeforeImageScanServiceInit()
	}
	svc, err := imagescan.NewScanServiceWithMatchersAndSources(distCfg, installCfg, imgScanInfo.UseDefaultMatchers, nil, shouldUpdate)
	if err != nil {
		logger.L().StopError(fmt.Sprintf("Failed to initialize image scanner: %s", err))
		recordIncompleteImageScan(ctx, scanInfo)
		return false, err
	}
	defer svc.Close()

	// Warn on a stale vulnerability DB (always); fail only with --fail-on-stale-db.
	// The failure is deferred until after results are printed so the user keeps the report.
	staleDBErr := imagescan.EnforceDBAge(svc, shouldUpdate, failOnStale, maxDBAge)

	jobs := buildImageScanJobsWithCtx(ctx, imgScanInfo, scanInfo, exceptionPolicies)

	resultsHandler := resultshandling.NewResultsHandler(nil, nil, nil)
	if onBeforeImageScanJobs != nil {
		onBeforeImageScanJobs()
	}
	scanErr := scanImageJobs(ctx, svc, scanInfo.ImageScanConcurrency, jobs, resultsHandler)
	scanErr = unwrapSingleImageError(scanErr)
	if len(resultsHandler.ImageScanData) == 0 {
		logger.L().StopError(imageScanFailureMessage(images))
		recordIncompleteImageScan(ctx, scanInfo)
		return false, errors.Join(scanErr, imgScanInfo.IncompleteListing)
	}
	logger.L().StopSuccess(imageScanSuccessMessage(images, resultsHandler.ImageScanData))

	threshold := imagescan.ParseSeverity(scanInfo.FailThresholdSeverity)
	exceedsSeverityThreshold := false
	for i := range resultsHandler.ImageScanData {
		if svc.ExceedsSeverityThreshold(threshold, resultsHandler.ImageScanData[i].Matches, scanInfo.OnlyFixable) {
			exceedsSeverityThreshold = true
			break
		}
	}

	// Like the stale-DB failure, a tripped exploitability gate is returned
	// after the results are printed, so the user keeps the report.
	riskGates := imagescan.RiskGates{FailOnKEV: scanInfo.FailOnKEV, EPSSThreshold: scanInfo.EPSSThreshold}
	riskErr := imagescan.CheckRiskGates(riskGates, resultsHandler.ImageScanData, scanInfo.OnlyFixable)

	published, publishErr := publishImageScanResultsWithError(ctx, resultsHandler, scanInfo, scanErr, imgScanInfo.IncompleteListing)
	if !published {
		return false, errors.Join(scanErr, publishErr)
	}

	return exceedsSeverityThreshold, errors.Join(staleDBErr, riskErr, publishErr)
}

func recordIncompleteImageScan(ctx context.Context, scanInfo *cautils.ScanInfo) {
	if !telemetry.Active() {
		return
	}
	target := ""
	if scanInfo != nil {
		target = string(scanInfo.ScanType)
	}
	telemetry.RecordScan(ctx, telemetry.ScanOutcome{
		Target:     target,
		Incomplete: true,
	})
}

// publishImageScanResults prints and saves the results, sends notifications and
// runs the baseline comparison. published is false when the output could not be
// set up, so nothing was shown.
//
// A report and a notification carry no marker for images that were never
// listed, so with incompleteListing the findings are shown on the terminal
// only and nothing is compared against a baseline.
func publishImageScanResults(ctx context.Context, resultsHandler *resultshandling.ResultsHandler, scanInfo *cautils.ScanInfo, allImagesScanned bool, incompleteListing error) (published bool, err error) {
	var scanErr error
	if !allImagesScanned {
		scanErr = errors.New("one or more images failed to scan")
	}
	return publishImageScanResultsWithError(ctx, resultsHandler, scanInfo, scanErr, incompleteListing)
}

func publishImageScanResultsWithError(ctx context.Context, resultsHandler *resultshandling.ResultsHandler, scanInfo *cautils.ScanInfo, scanErr error, incompleteListing error) (published bool, err error) {
	allImagesScanned := scanErr == nil
	if incompleteListing != nil {
		// A report asked to be discarded stays discarded, not moved to the terminal.
		if format, output := scanInfo.Format, scanInfo.Output; strings.TrimSpace(output) != os.DevNull {
			scanInfo.Format, scanInfo.Output = printer.PrettyFormat, ""
			defer func() { scanInfo.Format, scanInfo.Output = format, output }()
		}
		logger.L().Warning("the image list is incomplete: no report file or notification is written")
		// This is also what holds the notification back.
		resultsHandler.SetScanError(incompleteListing)
	}

	// Printers open their output files on construction, so they are built only
	// once at least one image has produced results.
	outputPrinters, err := GetOutputPrinters(scanInfo, ctx, "")
	if err != nil {
		if !allImagesScanned || incompleteListing != nil {
			recordIncompleteImageScan(ctx, scanInfo)
		}
		return false, errors.Join(err, incompleteListing)
	}
	resultsHandler.PrinterObjs = outputPrinters
	resultsHandler.UiPrinter = GetUIPrinter(ctx, scanInfo, "")

	resultsHandler.MarkIncomplete(scanErr)
	handleErr := resultsHandler.HandleResults(ctx, scanInfo)
	baselineErr := enforceImageBaseline(resultsHandler, scanInfo, allImagesScanned && incompleteListing == nil, os.Stderr)

	return true, errors.Join(handleErr, baselineErr)
}

// buildImageScanJobs converts imgScanInfo.Images into per-image scan jobs.
// Exceptions are resolved per image; resolution failures are stored on the
// job (ExceptionErr) rather than aborting the whole run, so a non-registry
// input never poisons sibling registry images.
func buildImageScanJobs(imgScanInfo *ksmetav1.ImageScanInfo, scanInfo *cautils.ScanInfo, exceptionPolicies []VulnerabilitiesIgnorePolicy) []ImageScanJob {
	return buildImageScanJobsWithCtx(context.Background(), imgScanInfo, scanInfo, exceptionPolicies)
}

func buildImageScanJobsWithCtx(ctx context.Context, imgScanInfo *ksmetav1.ImageScanInfo, scanInfo *cautils.ScanInfo, exceptionPolicies []VulnerabilitiesIgnorePolicy) []ImageScanJob {
	creds := imagescan.RegistryCredentials{
		Authority: imgScanInfo.Authority,
		Username:  imgScanInfo.Username,
		Password:  imgScanInfo.Password,
		Token:     imgScanInfo.Token,
	}

	// Each exception target pattern is compiled once for the run, not per image.
	regexCache := imageExceptionRegexCache{}

	jobs := make([]ImageScanJob, 0, len(imgScanInfo.Images))
	for _, image := range imgScanInfo.Images {
		// Resolving exceptions parses the image as a registry reference, which
		// archive and directory references are not, so it stays behind the
		// check for the explicitly configured flag — not the parsed policy
		// count, so an empty-but-configured file still validates. Resolution
		// failures are stored per job so one archive never poisons sibling
		// registry images.
		var vulnerabilityExceptions, severityExceptions []string
		var exceptionErr error
		if imgScanInfo.Exceptions != "" {
			vulnerabilityExceptions, severityExceptions, exceptionErr = getUniqueVulnerabilitiesAndSeveritiesWithCtx(ctx, regexCache, exceptionPolicies, image, true)
			if exceptionErr != nil {
				exceptionErr = fmt.Errorf("%w (exceptions from %q)", exceptionErr, imgScanInfo.Exceptions)
			}
		}
		var inputErr error
		if err := validateLocalImageInputWithCtx(ctx, image); err != nil {
			inputErr = err
		}
		jobs = append(jobs, ImageScanJob{
			Image:                   image,
			Platform:                imgScanInfo.Platform,
			RegistryCredentials:     []imagescan.RegistryCredentials{creds},
			VulnerabilityExceptions: vulnerabilityExceptions,
			SeverityExceptions:      severityExceptions,
			RegistryMapping:         scanInfo.RegistryMapping,
			InputErr:                inputErr,
			ExceptionErr:            exceptionErr,
		})
	}
	return jobs
}

// imageScanStartMessage renders the progress message for the image list.
func imageScanStartMessage(images []string) string {
	if len(images) == 1 {
		return fmt.Sprintf("Scanning image %s...", images[0])
	}
	return fmt.Sprintf("Scanning %s...", countedNoun(len(images), "image"))
}

// unwrapSingleImageError reports the cause directly when an aggregate holds a
// single image failure, so scanning one image keeps the plain error it
// reported before the command grew multi-image support.
func unwrapSingleImageError(err error) error {
	var aggregated *ScanErrorAggregator
	if !errors.As(err, &aggregated) {
		return err
	}
	failure, ok := aggregated.SingleError()
	if !ok {
		return err
	}
	return fmt.Errorf("failed to scan image %s: %w", failure.Image, failure.Err)
}

// imageScanFailureMessage carries no cause: scanImageJobs has already logged
// every per-image error, and the failure itself is returned to the caller to
// be reported once more.
func imageScanFailureMessage(images []string) string {
	if len(images) == 1 {
		return fmt.Sprintf("Failed to scan image %s", images[0])
	}
	return fmt.Sprintf("Failed to scan %s", countedNoun(len(images), "image"))
}

// imageScanSuccessMessage renders the final message; it reflects partial
// success when fewer images produced results than were requested.
func imageScanSuccessMessage(images []string, scanned []cautils.ImageScanData) string {
	switch {
	case len(images) == 1:
		return fmt.Sprintf("Successfully scanned image: %s", images[0])
	case len(scanned) < len(images):
		return fmt.Sprintf("Successfully scanned %d of %s", len(scanned), countedNoun(len(images), "image"))
	default:
		return fmt.Sprintf("Successfully scanned %s", countedNoun(len(images), "image"))
	}
}

// countedNoun renders "1 image" / "3 images" for log and CLI messages.
func countedNoun(n int, singular string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %ss", n, singular)
}

// ScanErrorCategory defines distinct vulnerability scan failure categories.
type ScanErrorCategory string

const (
	ErrCategoryDNSTimeout  ScanErrorCategory = "Registry DNSTimeout/Unreachable"
	ErrCategoryCredentials ScanErrorCategory = "Registry Credentials/Authentication" // #nosec G101 -- descriptive error category label, not a hardcoded credential
	ErrCategoryParser      ScanErrorCategory = "Image Manifest/Parser Issue"
	ErrCategoryGeneral     ScanErrorCategory = "General Error"
	// ErrCategoryExceptionUnsupported groups per-image failures where image
	// exceptions were requested for a non-registry input (archive, local
	// directory, SBOM, ...). Kept distinct from General Error so dashboards
	// can tell "user asked for the impossible" apart from scanner breakage.
	ErrCategoryExceptionUnsupported ScanErrorCategory = "Image Exceptions/Unsupported Input"
)

// formatExceptionUnsupportedError tags err with the category prefix that
// CategorizeScanError recognizes, keeping these failures distinct from
// General errors in aggregator summaries. Single formatting site for the
// worker, the fail-fast branch, and tests.
func formatExceptionUnsupportedError(err error) error {
	return fmt.Errorf("[%s] %w", ErrCategoryExceptionUnsupported, err)
}

// CategorizeScanError inspects an error and assigns a ScanErrorCategory.
// Explicit "[Category] ..." prefixes (emitted by this package's own error
// paths) win over the heuristic substring checks below, so intentionally
// categorized failures survive aggregation instead of collapsing to General.
func CategorizeScanError(err error) ScanErrorCategory {
	if err == nil {
		return ""
	}
	if strings.Contains(err.Error(), "["+string(ErrCategoryExceptionUnsupported)+"]") {
		return ErrCategoryExceptionUnsupported
	}
	if isResolutionError(err) {
		return ErrCategoryDNSTimeout
	}
	errStr := strings.ToLower(err.Error())
	if strings.Contains(errStr, "unauthorized") ||
		strings.Contains(errStr, "authentication required") ||
		strings.Contains(errStr, "forbidden") ||
		strings.Contains(errStr, "401") ||
		strings.Contains(errStr, "403") ||
		strings.Contains(errStr, "credentials") ||
		strings.Contains(errStr, "login") ||
		strings.Contains(errStr, "auth") {
		return ErrCategoryCredentials
	}
	if strings.Contains(errStr, "manifest") ||
		strings.Contains(errStr, "parse") ||
		strings.Contains(errStr, "syntax") ||
		strings.Contains(errStr, "unmarshal") ||
		strings.Contains(errStr, "decode") ||
		strings.Contains(errStr, "unknown format") ||
		strings.Contains(errStr, "invalid") ||
		strings.Contains(errStr, "malformed") {
		return ErrCategoryParser
	}
	return ErrCategoryGeneral
}

// CategorizedScanError groups an error with its target image and classification.
type CategorizedScanError struct {
	Image    string
	Category ScanErrorCategory
	Err      error
}

// ScanErrorAggregator collects and aggregates categorized errors across concurrent worker scans.
type ScanErrorAggregator struct {
	mu     sync.Mutex
	Errors []CategorizedScanError
}

// NewScanErrorAggregator creates a new thread-safe error aggregator.
func NewScanErrorAggregator() *ScanErrorAggregator {
	return &ScanErrorAggregator{
		Errors: make([]CategorizedScanError, 0),
	}
}

// Add appends a categorized error to the aggregator.
func (a *ScanErrorAggregator) Add(image string, err error) {
	if err == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Errors = append(a.Errors, CategorizedScanError{
		Image:    image,
		Category: CategorizeScanError(err),
		Err:      err,
	})
}

// Summary returns the tally of errors grouped by category.
func (a *ScanErrorAggregator) Summary() map[ScanErrorCategory]int {
	a.mu.Lock()
	defer a.mu.Unlock()
	summary := make(map[ScanErrorCategory]int)
	for _, e := range a.Errors {
		summary[e.Category]++
	}
	return summary
}

// SingleError returns the only collected failure when exactly one was recorded,
// letting callers that scanned a single image report its cause directly.
func (a *ScanErrorAggregator) SingleError() (CategorizedScanError, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.Errors) != 1 {
		return CategorizedScanError{}, false
	}
	return a.Errors[0], true
}

// Unwrap returns the underlying slice of collected errors, enabling
// standard errors.Is and errors.As traversal across aggregated scan failures.
func (a *ScanErrorAggregator) Unwrap() []error {
	a.mu.Lock()
	defer a.mu.Unlock()
	errs := make([]error, 0, len(a.Errors))
	for _, e := range a.Errors {
		errs = append(errs, e.Err)
	}
	return errs
}

// HasErrors indicates whether any scan errors occurred.
func (a *ScanErrorAggregator) HasErrors() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.Errors) > 0
}

// Error formats the aggregated scan errors as a multiline string.
func (a *ScanErrorAggregator) Error() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.Errors) == 0 {
		return ""
	}
	summary := make(map[ScanErrorCategory][]string)
	for _, e := range a.Errors {
		summary[e.Category] = append(summary[e.Category], fmt.Sprintf("%s (%v)", e.Image, e.Err))
	}
	var b strings.Builder
	b.WriteString("Aggregated image scan errors:\n")
	for cat, list := range summary {
		fmt.Fprintf(&b, "[%s]: %d errors\n", cat, len(list))
		for _, msg := range list {
			fmt.Fprintf(&b, "  - %s\n", msg)
		}
	}
	return b.String()
}

// ImageScanJob represents an item of work for the concurrent scanner.
type ImageScanJob struct {
	Image                   string
	Platform                string
	SkipUnavailablePlatform bool
	// LiteralImageRef indicates Image came from a Kubernetes workload spec
	// rather than CLI input, so names like "registry:2", "docker:27-dind", or
	// "dir:1.0" must not be stripped as Syft source selectors or validated as
	// local files.
	LiteralImageRef         bool
	RegistryCredentials     []imagescan.RegistryCredentials
	VulnerabilityExceptions []string
	SeverityExceptions      []string
	RegistryMapping         map[string]string
	// InputErr carries a local input validation error (non-regular file,
	// oversized archive, etc.). Workers surface it without scanner dispatch.
	InputErr error
	// ExceptionErr carries a per-image exception-resolution failure (e.g.
	// exceptions requested for a non-registry input). Workers surface it as
	// the job result without invoking the scanner.
	ExceptionErr error
}

// ImageScanResult conveys the scan output and categorized errors from a worker.
type ImageScanResult struct {
	Image      string
	Platform   string
	ScanData   *cautils.ImageScanData
	Error      error
	SkipReason error
}

func imageScanTarget(image, platform string) string {
	return cautils.ImageScanTarget(image, platform)
}

const defaultImageScanConcurrency = 5

func imageScanWorkers(concurrency int) int {
	if concurrency <= 0 {
		return defaultImageScanConcurrency
	}
	return concurrency
}

// ImageScanOrchestrator coordinates concurrent image scan execution across a worker pool.
type ImageScanOrchestrator struct {
	concurrency     int
	svc             imageScanService
	errorAggregator *ScanErrorAggregator
}

// NewImageScanOrchestrator instantiates an orchestrator with a worker pool size.
func NewImageScanOrchestrator(svc imageScanService, concurrency int) *ImageScanOrchestrator {
	return &ImageScanOrchestrator{
		concurrency:     imageScanWorkers(concurrency),
		svc:             svc,
		errorAggregator: NewScanErrorAggregator(),
	}
}

// ScanImages processes multiple image scanning jobs concurrently using the worker pool.
func (o *ImageScanOrchestrator) ScanImages(ctx context.Context, jobs []ImageScanJob) []ImageScanResult {
	if len(jobs) == 0 {
		return nil
	}

	jobChan := make(chan ImageScanJob, len(jobs))
	resultChan := make(chan ImageScanResult, len(jobs))

	for _, job := range jobs {
		jobChan <- job
	}
	close(jobChan)

	var wg sync.WaitGroup
	workers := o.concurrency
	if workers > len(jobs) {
		workers = len(jobs)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobChan {
				target := imageScanTarget(job.Image, job.Platform)
				// Exception-resolution failures surface first: an archive with
				// --exceptions must report as unsupported even if it also has
				// a platform hint or mapping that would otherwise skip it.
				if job.ExceptionErr != nil {
					if o.errorAggregator != nil {
						o.errorAggregator.Add(target, formatExceptionUnsupportedError(job.ExceptionErr))
					}
					resultChan <- ImageScanResult{
						Image:    job.Image,
						Platform: job.Platform,
						Error:    formatExceptionUnsupportedError(job.ExceptionErr),
					}
					continue
				}
				inputErr := job.InputErr
				if inputErr == nil && !job.LiteralImageRef {
					inputErr = validateLocalImageInputWithCtx(ctx, job.Image)
				}
				if inputErr != nil {
					if o.errorAggregator != nil {
						o.errorAggregator.Add(target, inputErr)
					}
					resultChan <- ImageScanResult{
						Image:    job.Image,
						Platform: job.Platform,
						Error:    inputErr,
					}
					continue
				}
				select {
				case <-ctx.Done():
					cancelErr := fmt.Errorf("scan canceled: %w", ctx.Err())
					if o.errorAggregator != nil {
						o.errorAggregator.Add(target, cancelErr)
					}
					resultChan <- ImageScanResult{
						Image:    job.Image,
						Platform: job.Platform,
						Error:    cancelErr,
					}
					continue
				default:
				}

				scanData, err := scanWithRegistryMappingWithSelectorMode(
					ctx, o.svc, job.Image, job.RegistryCredentials,
					job.RegistryMapping, job.VulnerabilityExceptions, job.SeverityExceptions, job.Platform, !job.LiteralImageRef,
				)
				if scanData != nil {
					scanData.RequestedImage = job.Image
				}
				if scanData != nil && scanData.Platform == "" {
					scanData.Platform = job.Platform
				}
				if err != nil && job.SkipUnavailablePlatform && isUnavailablePlatformError(err) {
					resultChan <- ImageScanResult{
						Image: job.Image, Platform: job.Platform, SkipReason: err,
					}
					continue
				}
				if err != nil {
					if o.errorAggregator != nil {
						o.errorAggregator.Add(target, err)
					}
				}
				resultChan <- ImageScanResult{
					Image:    job.Image,
					Platform: job.Platform,
					ScanData: scanData,
					Error:    err,
				}
			}
		}()
	}

	wg.Wait()
	close(resultChan)

	results := make([]ImageScanResult, 0, len(jobs))
	for res := range resultChan {
		results = append(results, res)
	}
	return results
}

func isUnavailablePlatformError(err error) bool {
	if err == nil {
		return false
	}
	var platformMismatch *stereoscopeimage.ErrPlatformMismatch
	if errors.As(err, &platformMismatch) {
		return true
	}

	message := strings.ToLower(err.Error())
	return (strings.Contains(message, "no child with platform ") && strings.Contains(message, " in index ")) ||
		strings.Contains(message, "no manifest found in manifest list for platform ")
}

// GetErrorAggregator returns the orchestrator's scan error aggregator.
func (o *ImageScanOrchestrator) GetErrorAggregator() *ScanErrorAggregator {
	return o.errorAggregator
}
