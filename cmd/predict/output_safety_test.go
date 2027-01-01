package predict

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kubescape/kubescape/v4/core/pkg/pss"
)

const outputSafetyManifest = `apiVersion: v1
kind: Pod
metadata:
  name: unsafe
  namespace: prod
spec:
  containers:
  - name: app
    image: nginx
    securityContext:
      privileged: true
`

func TestPSSReportCannotOverwriteInputManifests(t *testing.T) {
	for _, format := range pssFormats {
		for _, inputKind := range []string{"file", "directory", "uppercase extension", "second input", "filtered namespace", "unsupported kind", "symlink output", "hardlink output", "symlink input"} {
			t.Run(format+"/"+inputKind, func(t *testing.T) {
				dir := t.TempDir()
				input := filepath.Join(dir, "workload.yaml")
				if inputKind == "uppercase extension" {
					input = filepath.Join(dir, "workload.YAML")
				}
				manifest := outputSafetyManifest
				if inputKind == "unsupported kind" {
					manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n"
				}
				require.NoError(t, os.WriteFile(input, []byte(manifest), 0o600))
				before, err := os.Stat(input)
				require.NoError(t, err)
				paths, output := []string{input}, input
				flags := &pssFlags{level: "Baseline", format: format, output: output}
				switch inputKind {
				case "directory", "uppercase extension":
					paths = []string{dir}
				case "second input":
					other := filepath.Join(dir, "other.yaml")
					require.NoError(t, os.WriteFile(other, []byte(outputSafetyManifest), 0o600))
					paths = []string{other, input}
				case "filtered namespace":
					flags.namespace = "dev"
				case "symlink output":
					output = filepath.Join(dir, "report.json")
					require.NoError(t, os.Symlink(input, output))
				case "hardlink output":
					output = filepath.Join(dir, "report.json")
					require.NoError(t, os.Link(input, output))
				case "symlink input":
					alias := filepath.Join(dir, "alias.yaml")
					require.NoError(t, os.Symlink(input, alias))
					paths = []string{alias}
				}
				flags.output = output
				err = runPSS(context.Background(), flags, paths)
				require.ErrorContains(t, err, "would overwrite input manifest")
				after, err := os.ReadFile(input)
				require.NoError(t, err)
				require.Equal(t, manifest, string(after), "prediction must leave the source bytes untouched")
				info, err := os.Stat(input)
				require.NoError(t, err)
				require.Equal(t, before.Mode(), info.Mode(), "report permissions must not be applied to a manifest")
				require.True(t, os.SameFile(before, info))
			})
		}
	}
}

func TestPSSProtectsManifestsReadThroughDirectoryAliases(t *testing.T) {
	dir := t.TempDir()
	sources := filepath.Join(dir, "sources")
	require.NoError(t, os.Mkdir(sources, 0o750))
	input := filepath.Join(sources, "pod.json")
	manifest := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app"},"spec":{"containers":[{"name":"app","image":"nginx"}]}}`
	require.NoError(t, os.WriteFile(input, []byte(manifest), 0o600))
	alias := filepath.Join(dir, "scan-root")
	require.NoError(t, os.Symlink(sources, alias))
	err := runPSS(context.Background(), &pssFlags{
		level: "Privileged", format: "json", output: input,
	}, []string{alias})
	require.ErrorContains(t, err, "would overwrite input manifest")
	after, err := os.ReadFile(input)
	require.NoError(t, err)
	require.Equal(t, manifest, string(after))
}

func TestPSSProtectsFileBackedStdin(t *testing.T) {
	for _, alias := range []bool{false, true} {
		t.Run(map[bool]string{false: "same file", true: "hardlink"}[alias], func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "stdin.yaml")
			require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
			file, err := os.Open(input)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			output := input
			if alias {
				output = filepath.Join(dir, "output.json")
				require.NoError(t, os.Link(input, output))
			}
			err = runPSS(context.Background(), &pssFlags{
				level: "Baseline", format: "json", output: output, stdin: file,
			}, []string{"-"})
			require.ErrorContains(t, err, "would overwrite input manifest")
			require.ErrorContains(t, err, "stdin")
			data, err := os.ReadFile(input)
			require.NoError(t, err)
			require.Equal(t, outputSafetyManifest, string(data))
		})
	}
}

func TestPSSSeparateReportStillWritten(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{false: "new report", true: "existing report"}[existing], func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "pod.yaml")
			output := filepath.Join(t.TempDir(), "nested", "report.json")
			require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
			if existing {
				require.NoError(t, os.MkdirAll(filepath.Dir(output), 0o750))
				require.NoError(t, os.WriteFile(output, []byte("previous report"), 0o600))
			}
			err := runPSS(context.Background(), &pssFlags{
				level: "Baseline", format: "json", output: output,
			}, []string{dir})
			require.ErrorContains(t, err, "PSS compliance check failed")
			report := readJSONReport(t, output)
			require.Equal(t, 1, report.Summary.Failing)
			data, err := os.ReadFile(input)
			require.NoError(t, err)
			require.Equal(t, outputSafetyManifest, string(data))
		})
	}
}

func TestPSSDirectoryWithPreviousJSONReport(t *testing.T) {
	for _, destination := range []string{"same file", "stdout"} {
		t.Run(destination, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "pod.yaml")
			output := filepath.Join(dir, "pss-report.JSON")
			manifest := strings.ReplaceAll(outputSafetyManifest, "privileged: true", "privileged: false")
			manifest = strings.ReplaceAll(manifest, "\n", "\r\n")
			require.NoError(t, os.WriteFile(input, []byte(manifest), 0o600))

			paths := []string{dir}
			flags := &pssFlags{level: "Baseline", format: "json", output: output}
			require.NoError(t, runPSS(context.Background(), flags, paths))
			first, err := os.ReadFile(output)
			require.NoError(t, err)
			report := readJSONReport(t, output)
			require.Equal(t, jsonSummary{
				TotalWorkloads: 1, Passing: 1, CurrentEffective: "Baseline",
			}, report.Summary)
			require.Empty(t, report.FailingWorkload)

			if destination == "stdout" {
				var stdout bytes.Buffer
				flags.output = ""
				flags.stdout = &stdout
				require.NoError(t, runPSS(context.Background(), flags, paths))
				require.Equal(t, first, stdout.Bytes())
			} else {
				require.NoError(t, runPSS(context.Background(), flags, paths))
			}
			after, err := os.ReadFile(output)
			require.NoError(t, err)
			require.Equal(t, first, after)
			if destination == "same file" {
				flags.level = "Privileged"
				require.NoError(t, runPSS(context.Background(), flags, paths))
				report.TargetLevel = "Privileged"
				require.Equal(t, report, readJSONReport(t, output))
			}
			original, err := os.ReadFile(input)
			require.NoError(t, err)
			require.Equal(t, manifest, string(original))
		})
	}
}

func TestPSSOutputCheckMatchesNonrecursiveInputSelection(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
	// A non-manifest file in the directory is not an input. Reusing it as a
	// report is allowed, unlike an explicit path with the same extension.
	output := filepath.Join(dir, "report.txt")
	require.NoError(t, os.WriteFile(output, []byte("previous"), 0o600))
	err := runPSS(context.Background(), &pssFlags{
		level: "Privileged", format: "json", output: output,
	}, []string{dir})
	require.NoError(t, err)
	require.Equal(t, 1, readJSONReport(t, output).Summary.TotalWorkloads)

	// Directory parsing is non-recursive, so files under nested directories
	// must not be treated as source manifests either.
	nested := filepath.Join(dir, "reports")
	require.NoError(t, os.Mkdir(nested, 0o750))
	output = filepath.Join(nested, "report.json")
	require.NoError(t, os.WriteFile(output, []byte("{}"), 0o600))
	err = runPSS(context.Background(), &pssFlags{
		level: "Privileged", format: "json", output: output,
	}, []string{dir})
	require.NoError(t, err)
	require.Equal(t, 1, readJSONReport(t, output).Summary.TotalWorkloads)
}

func TestPSSNonFileStdinCanWriteExistingOutput(t *testing.T) {
	output := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(output, []byte("previous"), 0o600))
	err := runPSS(context.Background(), &pssFlags{
		level: "Privileged", format: "json", output: output,
		stdin: strings.NewReader(outputSafetyManifest),
	}, []string{"-"})
	require.NoError(t, err)
	require.Equal(t, 1, readJSONReport(t, output).Summary.TotalWorkloads)
}

func TestPSSExplicitInputIsProtectedRegardlessOfExtension(t *testing.T) {
	for _, extension := range []string{".txt", ".manifest", ""} {
		t.Run("extension="+extension, func(t *testing.T) {
			input := filepath.Join(t.TempDir(), "pod"+extension)
			require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
			cwd, err := os.Getwd()
			require.NoError(t, err)
			// Resolve symlinks: the kernel walks ".." from the real directory,
			// so a path relative to a symlinked working directory would point
			// elsewhere.
			cwd, err = filepath.EvalSymlinks(cwd)
			require.NoError(t, err)
			relative, err := filepath.Rel(cwd, input)
			require.NoError(t, err)
			// The extension filter only applies to directory entries. An
			// explicitly supplied file is always parsed, even without a suffix.
			err = runPSS(context.Background(), &pssFlags{
				level: "Privileged", format: "json", output: relative,
			}, []string{input})
			require.ErrorContains(t, err, "would overwrite input manifest")
			data, err := os.ReadFile(input)
			require.NoError(t, err)
			require.Equal(t, outputSafetyManifest, string(data))
		})
	}
}

func TestPSSUnreadableStdinDoesNotTouchPreviousReport(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.yaml")
	output := filepath.Join(dir, "report.json")
	require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
	require.NoError(t, os.WriteFile(output, []byte("previous report"), 0o600))
	stdin, err := os.Open(input)
	require.NoError(t, err)
	require.NoError(t, stdin.Close())
	err = runPSS(context.Background(), &pssFlags{
		level: "Baseline", format: "json", output: output, stdin: stdin,
	}, []string{"-"})
	require.Error(t, err)
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "previous report", string(data))
}

func rawJoinPath(parts ...string) string {
	return strings.Join(parts, string(filepath.Separator))
}

func TestPSSOutputRejectsFinalSymlinkThroughMissingParentBeforeCreatingDirectories(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
	alias := filepath.Join(dir, "alias.yaml")
	if err := os.Symlink(rawJoinPath("new", "..", "pod.yaml"), alias); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
	missing := filepath.Join(dir, "new")
	output := rawJoinPath(missing, "..", "alias.yaml")

	err := runPSS(context.Background(), &pssFlags{
		level: "Privileged", format: "json", output: output,
	}, []string{input})
	require.ErrorContains(t, err, "would overwrite input manifest")
	require.NotContains(t, err.Error(), "refusing to write output")

	data, err := os.ReadFile(input)
	require.NoError(t, err)
	require.Equal(t, outputSafetyManifest, string(data))
	_, err = os.Stat(missing)
	require.True(t, os.IsNotExist(err), "rejected output must not create directories")
}

func TestPSSOutputAllowsAliasThroughMissingDirectoryThatWillBeCreated(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
	realDir := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(realDir, 0o750))
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(rawJoinPath("new", "..", "real"), alias); err != nil {
		if isPredictSymlinkPrivilegeError(err) {
			t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
		}
		require.NoError(t, err)
	}
	missing := filepath.Join(dir, "new")
	output := rawJoinPath(missing, "..", "alias", "report.json")

	err := runPSS(context.Background(), &pssFlags{
		level: "Privileged", format: "json", output: output,
	}, []string{input})
	require.NoError(t, err)

	data, err := os.ReadFile(input)
	require.NoError(t, err)
	require.Equal(t, outputSafetyManifest, string(data))
	require.Equal(t, 1, readJSONReport(t, filepath.Join(realDir, "report.json")).Summary.TotalWorkloads)
	if runtime.GOOS != "windows" {
		_, err = os.Stat(missing)
		require.NoError(t, err, "successful write should leave the directory MkdirAll created")
	}
}

func TestResolvePSSOutputPathBoundsSymlinkExpansions(t *testing.T) {
	dir := t.TempDir()
	for i := range 19 {
		link := filepath.Join(dir, fmt.Sprintf("l%d", i))
		target := "new"
		if i > 0 {
			prev := fmt.Sprintf("l%d", i-1)
			target = rawJoinPath(prev, "..", prev)
		}
		if err := os.Symlink(target, link); err != nil {
			if isPredictSymlinkPrivilegeError(err) {
				t.Skipf("symlink creation requires elevated privilege on this host: %v", err)
			}
			require.NoError(t, err)
		}
	}
	output := rawJoinPath(dir, "new", "..", "l18", "report.json")

	_, err := resolvePSSOutputPath(output, false)
	require.ErrorContains(t, err, "too many symbolic link expansions")
}

func TestPSSOutputRejectsAliasThroughMissingParent(t *testing.T) {
	t.Run("file input", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		missing := filepath.Join(dir, "missing")
		output := rawJoinPath(missing, "..", "pod.yaml")

		err := runPSS(context.Background(), &pssFlags{
			level: "Privileged", format: "json", output: output,
		}, []string{input})
		require.ErrorContains(t, err, "would overwrite input manifest")

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		_, err = os.Stat(missing)
		require.True(t, os.IsNotExist(err))
	})

	t.Run("multiple missing parents", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		missing := filepath.Join(dir, "a")
		output := rawJoinPath(missing, "b", "..", "..", "pod.yaml")

		err := runPSS(context.Background(), &pssFlags{
			level: "Privileged", format: "json", output: output,
		}, []string{input})
		require.ErrorContains(t, err, "would overwrite input manifest")

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		_, err = os.Stat(missing)
		require.True(t, os.IsNotExist(err))
	})

	t.Run("directory input", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		missing := filepath.Join(dir, "missing")
		output := rawJoinPath(missing, "..", "pod.yaml")

		err := runPSS(context.Background(), &pssFlags{
			level: "Privileged", format: "json", output: output,
		}, []string{dir})
		require.ErrorContains(t, err, "would overwrite input manifest")

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		_, err = os.Stat(missing)
		require.True(t, os.IsNotExist(err))
	})

	t.Run("file-backed stdin", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		file, err := os.Open(input)
		require.NoError(t, err)
		defer func() { require.NoError(t, file.Close()) }()

		missing := filepath.Join(dir, "missing")
		output := rawJoinPath(missing, "..", "pod.yaml")
		err = runPSS(context.Background(), &pssFlags{
			level: "Baseline", format: "json", output: output, stdin: file,
		}, []string{"-"})
		require.ErrorContains(t, err, "would overwrite input manifest")

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		_, err = os.Stat(missing)
		require.True(t, os.IsNotExist(err))
	})

	t.Run("symlink destination through missing parent", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		alias := filepath.Join(dir, "alias.yaml")
		require.NoError(t, os.Symlink(input, alias))

		missing := filepath.Join(dir, "missing")
		output := rawJoinPath(missing, "..", "alias.yaml")
		err := runPSS(context.Background(), &pssFlags{
			level: "Privileged", format: "json", output: output,
		}, []string{input})
		require.ErrorContains(t, err, "would overwrite input manifest")

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		_, err = os.Stat(missing)
		require.True(t, os.IsNotExist(err))
	})

	t.Run("symlinked parent resolves on filesystem", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		sub := filepath.Join(dir, "sub")
		nested := filepath.Join(sub, "nested")
		require.NoError(t, os.MkdirAll(nested, 0o750))
		link := filepath.Join(dir, "link")
		require.NoError(t, os.Symlink(nested, link))

		output := rawJoinPath(link, "..", "pod.yaml")
		err := runPSS(context.Background(), &pssFlags{
			level: "Privileged", format: "json", output: output,
		}, []string{input})
		require.NoError(t, err)

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		require.Equal(t, 1, readJSONReport(t, filepath.Join(sub, "pod.yaml")).Summary.TotalWorkloads)
	})

	t.Run("separate output through missing parent still writes", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "pod.yaml")
		require.NoError(t, os.WriteFile(input, []byte(outputSafetyManifest), 0o600))
		output := rawJoinPath(dir, "missing", "..", "report.json")

		err := runPSS(context.Background(), &pssFlags{
			level: "Privileged", format: "json", output: output,
		}, []string{input})
		require.NoError(t, err)

		data, err := os.ReadFile(input)
		require.NoError(t, err)
		require.Equal(t, outputSafetyManifest, string(data))
		require.Equal(t, 1, readJSONReport(t, filepath.Join(dir, "report.json")).Summary.TotalWorkloads)
	})
}

// Scanning a directory again must work when its last gitlab-codequality report
// is still in it, with and without issues in that report.
func TestPSSDirectoryWithPreviousGitLabReport(t *testing.T) {
	testPSSDirectoryRerun(t, "gitlab-codequality", "gl-code-quality-report.json")
}

func TestPSSDirectoryWithPreviousSARIFReport(t *testing.T) {
	testPSSDirectoryRerun(t, "sarif", "pss.sarif.json")
}

func testPSSDirectoryRerun(t *testing.T, format, filename string) {
	t.Helper()
	for name, tc := range map[string]struct {
		manifest string
		fails    bool
	}{
		"with issues":    {outputSafetyManifest, true},
		"without issues": {strings.ReplaceAll(outputSafetyManifest, "privileged: true", "privileged: false"), false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir) // the report holds paths relative to the working directory
			output := filepath.Join(dir, filename)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte(tc.manifest), 0o600))
			flags := &pssFlags{level: "Baseline", format: format, output: output}

			var reports [][]byte
			for range 2 {
				err := runPSS(context.Background(), flags, []string{dir})
				if tc.fails {
					require.ErrorContains(t, err, "1/1 workload(s) violated target level Baseline")
				} else {
					require.NoError(t, err)
				}
				report, err := os.ReadFile(output)
				require.NoError(t, err)
				reports = append(reports, report)
			}
			require.Equal(t, string(reports[0]), string(reports[1]))
		})
	}
}

func TestPSSDoesNotOverwriteAmbiguousSARIF(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "pss.sarif.json")
	pod := strings.ReplaceAll(outputSafetyManifest, "privileged: true", "privileged: false")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pod.yaml"), []byte(pod), 0o600))
	var report bytes.Buffer
	flags := &pssFlags{level: "Baseline", format: "sarif", stdout: &report}
	require.NoError(t, runPSS(context.Background(), flags, []string{dir}))
	ambiguous := bytes.Replace(report.Bytes(), []byte(`"runs":`), []byte(`"runs":[],"Runs":`), 1)
	require.NotEqual(t, report.Bytes(), ambiguous)
	require.NoError(t, os.WriteFile(output, ambiguous, 0o600))

	flags.output = output
	require.ErrorContains(t, runPSS(context.Background(), flags, []string{dir}), "would overwrite input manifest")
	got, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, ambiguous, got)
}

type preflightReader func([]byte) (int, error)

func (read preflightReader) Read(p []byte) (int, error) { return read(p) }

func TestPSSReportChangedDuringScan(t *testing.T) {
	for _, existing := range []bool{true, false} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "report.json")
			if existing {
				require.NoError(t, writeOutput(sampleResult(), "json", path, false))
			}
			replacement := filepath.Join(dir, "replacement")
			require.NoError(t, os.WriteFile(replacement, []byte(outputSafetyManifest), 0o600))
			input := strings.NewReader(outputSafetyManifest)
			stdin := preflightReader(func(p []byte) (int, error) {
				if input.Len() == len(outputSafetyManifest) {
					require.NoError(t, os.Rename(replacement, path))
				}
				return input.Read(p)
			})
			err := runPSS(context.Background(), &pssFlags{level: "Baseline", format: "json", output: path, stdin: stdin}, []string{"-"})
			data, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			require.Equal(t, outputSafetyManifest, string(data))
			require.ErrorContains(t, err, "changed path")
		})
	}
}

func TestPSSReportFailedRefresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, writeOutput(sampleResult(), "json", path, false))
	prior, err := os.ReadFile(path)
	require.NoError(t, err)
	require.ErrorContains(t, writeOutput(sampleResult(), "unsupported", path, false), "unsupported format")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, string(prior), string(data))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestPSSReportPartialWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	require.NoError(t, writeOutput(sampleResult(), "json", path, false))
	prior, err := os.ReadFile(path)
	require.NoError(t, err)
	previous, err := validatePSSOutput(path, []string{dir}, nil)
	require.NoError(t, err)
	require.NotNil(t, previous)
	err = refreshPSSReport(path, previous, func(w io.Writer) error {
		_, err := io.WriteString(w, `{"summary":`)
		require.NoError(t, err)
		return io.ErrShortWrite
	})
	require.ErrorIs(t, err, io.ErrShortWrite)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, prior, data)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestPSSReportReplacedInScannedDirectory(t *testing.T) {
	for _, format := range []string{"json", "gitlab-codequality", "sarif"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			path := filepath.Join(dir, "report.json")
			pod := filepath.Join(dir, "pod.yaml")
			require.NoError(t, os.WriteFile(pod, []byte(outputSafetyManifest), 0o600))
			flags := &pssFlags{format: format, level: "Privileged", output: path}
			require.NoError(t, runPSS(context.Background(), flags, []string{dir}))
			previous, err := validatePSSOutput(path, []string{dir}, nil)
			require.NoError(t, err)
			require.NotNil(t, previous)
			// Replace the validated report before the directory parser reads it.
			const manifest = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"replacement"},"spec":{"containers":[{"name":"app","image":"nginx"}]}}`
			tmp := filepath.Join(dir, "new")
			require.NoError(t, os.WriteFile(tmp, []byte(manifest), 0o600))
			require.NoError(t, os.Rename(tmp, path))
			workloads, _, err := parseLocalInputs(nil, []string{dir})
			require.NoError(t, err)
			require.Len(t, workloads, 2)
			result := pss.AggregateLocal("", workloads, pss.Baseline)
			require.ErrorContains(t, previous.writeOutput(result, format, path, false), "changed path")
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, manifest, string(got))
		})
	}
}
