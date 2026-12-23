package cautils

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bmatcuk/doublestar/v4"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// IgnoreFileName is the optional file, read from the scan root, listing paths to
// keep out of a local scan.
const IgnoreFileName = ".kubescapeignore"

var (
	ErrEmptyIgnorePattern    = errors.New("exclusion pattern is empty")
	ErrInvalidIgnorePattern  = errors.New("invalid exclusion pattern")
	ErrUnusableIgnorePattern = errors.New("exclusion pattern carries no rule")
)

type ignoreRule struct {
	pattern  string
	negate   bool
	dirOnly  bool
	anchored bool
	// descendantPrefix is set for a "dir/**" pattern, which covers everything below
	// dir without covering dir itself, so a later "!dir/keep.yaml" can re-include.
	descendantPrefix string
}

// PathFilter keeps paths out of a local scan. Patterns follow gitignore syntax: "#"
// starts a comment, "!" re-includes, a trailing "/" restricts a pattern to directories,
// a leading or embedded "/" anchors it to the scan root, and "**" spans any number of
// directories. The last pattern that matches a path decides it, and a path below an
// excluded directory cannot be re-included.
//
// Two deliberate differences from git: one ignore file is read, at the scan root, not
// one per directory; and surrounding whitespace is trimmed, so an indented line applies.
//
// Helm charts, Kustomize configurations and Terraform modules are excluded whole, because
// their own renderers decide which files they read. A pattern naming a single file inside
// one of them has no effect unless it excludes the directory.
type PathFilter struct {
	root  string
	rules []ignoreRule
}

// NewPathFilter compiles patterns into a filter anchored at root, returning nil when no
// pattern carries a rule.
func NewPathFilter(root string, patterns []string) (*PathFilter, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}

	rules := make([]ignoreRule, 0, len(patterns))
	for _, pattern := range patterns {
		rule, ok, err := parseIgnoreRule(pattern)
		if err != nil {
			return nil, err
		}
		if ok {
			rules = append(rules, rule)
		}
	}
	if len(rules) == 0 {
		return nil, nil
	}

	return &PathFilter{root: filepath.Clean(absRoot), rules: rules}, nil
}

// NewScanPathFilter builds the filter for a scan of input, combining the ignore file at
// the scan root with the patterns given on the command line. Command line patterns are
// applied last so they can re-include what the ignore file excluded.
func NewScanPathFilter(input string, patterns []string, useIgnoreFile bool, depthOpt ...int) (*PathFilter, error) {
	root := ignoreRoot(input, depthOpt...)

	var combined []string
	if useIgnoreFile {
		ignoreFile := filepath.Join(root, IgnoreFileName)
		filePatterns, err := loadIgnoreFilePatterns(root, GetClonedPath(input, depthOpt...))
		if err != nil {
			return nil, &IgnoreFileError{Path: ignoreFile, Err: err}
		}
		if err := ValidateIgnorePatterns(filePatterns); err != nil {
			return nil, &IgnoreFileError{Path: ignoreFile, Err: fmt.Errorf("%s: %w", ignoreFile, err)}
		}
		combined = append(combined, filePatterns...)
	}
	combined = append(combined, patterns...)
	if len(combined) == 0 {
		return nil, nil
	}

	return NewPathFilter(root, combined)
}

// ValidateIgnorePatterns returns the first pattern that does not compile.
func ValidateIgnorePatterns(patterns []string) error {
	for _, pattern := range patterns {
		if _, _, err := parseIgnoreRule(pattern); err != nil {
			return err
		}
	}
	return nil
}

// ValidateCommandLinePatterns is ValidateIgnorePatterns plus the checks that only make
// sense for a typed argument: a blank or commented pattern is a formatting choice in a
// file, but on the command line it is a mistake that would silently exclude nothing.
func ValidateCommandLinePatterns(patterns []string) error {
	for _, pattern := range patterns {
		_, ok, err := parseIgnoreRule(pattern)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %q is blank or a comment", ErrUnusableIgnorePattern, pattern)
		}
	}
	return nil
}

// IgnoreFileError is the error NewScanPathFilter returns when the ignore file
// at the scan root can't be read or holds an invalid pattern. Path is the file
// it read, which the message names; the message is the wrapped error's.
type IgnoreFileError struct {
	Path string
	Err  error
}

func (e *IgnoreFileError) Error() string { return e.Err.Error() }

func (e *IgnoreFileError) Unwrap() error { return e.Err }

var (
	// ErrIgnoreFileNotRegular is returned when an ignore file is not a regular file.
	ErrIgnoreFileNotRegular = errors.New("ignore file is not a regular file")
	// ErrIgnoreFileTooLarge is returned when an ignore file exceeds the maximum allowed size.
	ErrIgnoreFileTooLarge = errors.New("ignore file exceeds maximum size limit")
)

// openIgnoreFile opens path for reading and rejects anything but a regular file.
// A pre-open stat check prevents opening device nodes (e.g. tape or character devices).
// O_NONBLOCK keeps opening a FIFO from waiting for a writer, and descriptor-based
// validation ensures a path swapped after stat cannot slip past.
//
// clone is the directory of a cloned repository that path is in, or "" for local
// input. A cloned repository is untrusted, so a symlink that leads out of it is
// refused, also when it is one of the directories in path.
func openIgnoreFile(path, clone string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, os.ErrNotExist
	}
	cleaned := filepath.Clean(path)
	stat, open, name := os.Stat, os.OpenFile, cleaned
	if clone != "" {
		root, err := os.OpenRoot(clone)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		if name, err = filepath.Rel(clone, cleaned); err != nil {
			return nil, err
		}
		stat, open = root.Stat, root.OpenFile
	}
	statInfo, err := stat(name)
	if err != nil {
		return nil, err
	}
	if statInfo.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrIgnoreFileNotRegular)
	}
	if !statInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrIgnoreFileNotRegular, path)
	}

	file, err := open(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
		return nil, fmt.Errorf("%q is a directory, not a file: %w", path, ErrIgnoreFileNotRegular)
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("%w: %q", ErrIgnoreFileNotRegular, path)
	}
	return file, nil
}

// readIgnoreFile returns the contents of the ignore file at path, reading at most
// getMaxFileSize() bytes (configurable via KUBESCAPE_MAX_FILE_SIZE, defaulting to
// DefaultMaxFileSize) so that reading remains bounded. For clone see openIgnoreFile.
func readIgnoreFile(path, clone string) ([]byte, error) {
	file, err := openIgnoreFile(path, clone)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	limit := getMaxFileSize()

	info, err := file.Stat()
	if err == nil && info.Size() > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrIgnoreFileTooLarge, path, limit)
	}

	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds the %d byte limit", ErrIgnoreFileTooLarge, path, limit)
	}
	return data, nil
}

// LoadIgnoreFilePatterns reads the ignore file at root. A missing file is not an error.
func LoadIgnoreFilePatterns(root string) ([]string, error) {
	return loadIgnoreFilePatterns(root, "")
}

func loadIgnoreFilePatterns(root, clone string) ([]string, error) {
	path := filepath.Join(root, IgnoreFileName)
	content, err := readIgnoreFile(path, clone)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read %s: %w", path, err)
	}

	content, err = decodeIgnoreFile(content)
	if err != nil {
		return nil, fmt.Errorf("failed to decode %s: %w", path, err)
	}

	var patterns []string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		patterns = append(patterns, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", path, err)
	}

	return patterns, nil
}

// decodeIgnoreFile normalises the encodings editors commonly write on Windows.
// A UTF-8 BOM is dropped, and a UTF-16 file carrying a BOM is decoded to UTF-8
// so that its patterns do not keep the NUL bytes of the original encoding.
// UTF-32 is rejected rather than guessed at, since its byte order marks overlap
// the UTF-16 ones and decoding it as UTF-16 would produce garbage patterns.
func decodeIgnoreFile(content []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(content, []byte("\xef\xbb\xbf")):
		return content[len("\xef\xbb\xbf"):], nil
	case bytes.HasPrefix(content, []byte("\xff\xfe\x00\x00")), bytes.HasPrefix(content, []byte("\x00\x00\xfe\xff")):
		// UTF-32 marks are checked first: UTF-32LE starts with the UTF-16LE mark.
		return nil, errors.New("unsupported UTF-32 encoding, save the file as UTF-8 or UTF-16")
	case bytes.HasPrefix(content, []byte("\xff\xfe")), bytes.HasPrefix(content, []byte("\xfe\xff")):
		return decodeUTF16(content)
	}
	return content, nil
}

// decodeUTF16 converts a BOM-prefixed UTF-16 document to UTF-8 and refuses input
// the decoder would silently paper over, so a typo cannot turn into a pattern
// that excludes the wrong paths.
func decodeUTF16(content []byte) ([]byte, error) {
	if len(content)%2 != 0 {
		return nil, errors.New("invalid UTF-16 input: truncated code unit")
	}
	// The decoder substitutes U+FFFD for unpaired surrogates instead of failing,
	// so they are checked on the code units. Checking the decoded text for U+FFFD
	// would also reject a file that holds the character itself.
	if !utf16SurrogatesPaired(content) {
		return nil, errors.New("invalid UTF-16 input: undecodable code unit")
	}
	decoded, _, err := transform.Bytes(unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder(), content)
	if err != nil {
		return nil, fmt.Errorf("invalid UTF-16 input: %w", err)
	}
	return decoded, nil
}

// utf16SurrogatesPaired reports whether every surrogate in a BOM-prefixed
// UTF-16 document is part of a high-low pair.
func utf16SurrogatesPaired(content []byte) bool {
	var order binary.ByteOrder = binary.LittleEndian
	if bytes.HasPrefix(content, []byte("\xfe\xff")) {
		order = binary.BigEndian
	}
	for i := 0; i+1 < len(content); i += 2 {
		switch unit := order.Uint16(content[i:]); {
		case unit >= 0xd800 && unit <= 0xdbff:
			if i+3 >= len(content) {
				return false
			}
			if next := order.Uint16(content[i+2:]); next < 0xdc00 || next > 0xdfff {
				return false
			}
			i += 2
		case unit >= 0xdc00 && unit <= 0xdfff:
			return false
		}
	}
	return true
}

// Excluded reports whether path is kept out of the scan. Paths outside the filter root
// are never excluded.
func (f *PathFilter) Excluded(path string, isDir bool) bool {
	if f == nil || len(f.rules) == 0 {
		return false
	}

	relative, ok := f.relative(path)
	if !ok {
		return false
	}

	// relative[:i] is the ancestor at this level, relative[start:i] its own name.
	excluded := false
	start := 0
	for i := 0; i <= len(relative); i++ {
		if i < len(relative) && relative[i] != '/' {
			continue
		}
		isLeaf := i == len(relative)
		for _, rule := range f.rules {
			if rule.matches(relative[:i], relative[start:i], !isLeaf || isDir) {
				excluded = !rule.negate
			}
		}
		// Nothing below an excluded directory can be re-included.
		if excluded && !isLeaf {
			return true
		}
		start = i + 1
	}

	return excluded
}

// Patterns returns the compiled patterns, in the order they are applied.
func (f *PathFilter) Patterns() []string {
	if f == nil {
		return nil
	}
	patterns := make([]string, 0, len(f.rules))
	for _, rule := range f.rules {
		patterns = append(patterns, rule.String())
	}
	return patterns
}

// Root returns the directory the patterns are matched against.
func (f *PathFilter) Root() string {
	if f == nil {
		return ""
	}
	return f.root
}

func (f *PathFilter) relative(path string) (string, bool) {
	absolute := path
	if !filepath.IsAbs(absolute) {
		var err error
		if absolute, err = filepath.Abs(absolute); err != nil {
			return "", false
		}
	}

	relative, err := filepath.Rel(f.root, filepath.Clean(absolute))
	if err != nil {
		return "", false
	}
	relative = filepath.ToSlash(relative)
	if relative == "." || relative == ".." || strings.HasPrefix(relative, "../") {
		return "", false
	}

	return relative, true
}

func (r ignoreRule) matches(target, segment string, isDir bool) bool {
	if r.dirOnly && !isDir {
		return false
	}
	subject := segment
	if r.anchored {
		subject = target
	}
	// "dir/**" covers what is below dir, not dir itself. The prefix can carry its own
	// glob metadata, so it has to be matched against the subject, not compared to it.
	if r.descendantPrefix != "" && globMatch(r.descendantPrefix, subject) {
		return false
	}
	return globMatch(r.pattern, subject)
}

func globMatch(pattern, subject string) bool {
	matched, err := doublestar.Match(pattern, subject)
	return err == nil && matched
}

func (r ignoreRule) String() string {
	var builder strings.Builder
	if r.negate {
		builder.WriteString("!")
	}
	if r.anchored {
		builder.WriteString("/")
	}
	builder.WriteString(r.pattern)
	if r.dirOnly {
		builder.WriteString("/")
	}
	return builder.String()
}

// parseIgnoreRule compiles a single line. The second return value is false for a blank
// line or a comment, which carry no rule.
func parseIgnoreRule(line string) (ignoreRule, bool, error) {
	pattern := strings.TrimSpace(line)
	if pattern == "" || strings.HasPrefix(pattern, "#") {
		return ignoreRule{}, false, nil
	}

	var rule ignoreRule
	if strings.HasPrefix(pattern, "!") {
		rule.negate = true
		pattern = strings.TrimSpace(pattern[1:])
	}
	if strings.HasSuffix(pattern, "/") {
		rule.dirOnly = true
		pattern = strings.TrimRight(pattern, "/")
	}
	// A leading "./" names the scan root the way a leading "/" does, so it anchors the
	// pattern even when no other "/" is left in it.
	if rest, ok := strings.CutPrefix(pattern, "./"); ok {
		pattern = rest
		rule.anchored = true
	}
	if strings.HasPrefix(pattern, "/") {
		rule.anchored = true
		pattern = strings.TrimLeft(pattern, "/")
	} else if strings.Contains(pattern, "/") {
		rule.anchored = true
	}

	if pattern == "" {
		return ignoreRule{}, false, fmt.Errorf("%w: %q", ErrEmptyIgnorePattern, line)
	}
	if !doublestar.ValidatePattern(pattern) {
		return ignoreRule{}, false, fmt.Errorf("%w: %q", ErrInvalidIgnorePattern, line)
	}

	rule.pattern = pattern
	rule.descendantPrefix = descendantPrefix(rule)
	return rule, true, nil
}

// descendantPrefix returns what a "dir/**" pattern sits below, so the directory itself can
// be told apart from its contents. Repeated trailing "/**" collapse, the way git treats them.
// A prefix that matches any path at all leaves nothing to tell apart, so it carries no guard.
func descendantPrefix(rule ignoreRule) string {
	if !rule.anchored {
		return ""
	}
	prefix := rule.pattern
	for strings.HasSuffix(prefix, "/**") {
		prefix = strings.TrimSuffix(prefix, "/**")
	}
	if prefix == rule.pattern || prefix == "" || prefix == "**" {
		return ""
	}
	return prefix
}

// IgnoreRoot is the directory NewScanPathFilter reads the ignore file from for
// input.
func IgnoreRoot(input string) string {
	return ignoreRoot(input)
}

// ignoreRoot resolves the directory a scan input is anchored at. A file or a glob is
// anchored at its parent directory, so patterns stay relative to the same place.
func ignoreRoot(input string, depthOpt ...int) string {
	if input == "" {
		return "."
	}
	if clonedRepo := GetClonedPath(input, depthOpt...); clonedRepo != "" {
		// The folder or file the URL names, as the file loader reads it. The
		// loader reports a path that is not in the clone.
		if clonedInput, err := ClonedInputPath(input, depthOpt...); err == nil {
			clonedRepo = clonedInput
		}
		input = clonedRepo
	}
	if isDir(input) {
		return input
	}
	// File discovery treats existing files literally, even when an ancestor's
	// name contains glob characters. Keep their exclusions at the same parent.
	if isFile(input) {
		return filepath.Dir(input)
	}
	return literalDir(input)
}

// GlobInputRoot returns the directory a glob scan input reads from, and true.
// For example, "manifests/*.yaml" and "manifests/**/deploy.yaml" both read from
// "manifests". Existing files and directories and non-glob inputs give false
// and return the input itself.
func GlobInputRoot(input string) (string, bool) {
	if isFile(input) || isDir(input) || !hasGlobMeta(input) {
		return input, false
	}
	return literalDir(input), true
}

// literalDir returns the deepest ancestor directory of path that exists or carries
// no glob metadata. Existing directories preserve literal names such as
// "manifests[old]", while "manifests/*/nested/*.yaml" anchors at "manifests".
func literalDir(path string) string {
	dir := filepath.Dir(path)
	for hasGlobMeta(dir) && !isDir(dir) {
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return dir
}
