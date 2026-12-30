//go:build windows

package webhook

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jwalton/gchalk"
	"github.com/kubescape/kubescape/v4/internal/termcolor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingUnwrapWriter struct {
	inner *os.File
	buf   bytes.Buffer
}

func (w *recordingUnwrapWriter) Write(p []byte) (int, error) {
	if _, err := w.inner.Write(p); err != nil {
		return 0, err
	}
	return w.buf.Write(p)
}

func (w *recordingUnwrapWriter) Unwrap() io.Writer { return w.inner }

func cleanSubprocessEnvWindows(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "FORCE_COLOR=") || strings.HasPrefix(upper, "NO_COLOR=") || strings.HasPrefix(upper, "TERM=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

func TestHelperProcess_WebhookPrettyWindows(t *testing.T) {
	if os.Getenv("GO_WANT_WEBHOOK_COLOR_HELPER_WIN") != "1" {
		return
	}
	rep := sampleReport(os.TempDir())
	if err := writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, os.Stdout); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func runWebhookRedirectedWindows(t *testing.T, toDisk bool, env ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess_WebhookPrettyWindows$", "--") //nolint:gosec // G204: test subprocess re-executes test binary
	cmd.Env = cleanSubprocessEnvWindows(append([]string{"GO_WANT_WEBHOOK_COLOR_HELPER_WIN=1"}, env...)...)
	if toDisk {
		outPath := filepath.Join(t.TempDir(), "redirected.txt")
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		require.NoError(t, err)
		cmd.Stdout = f
		err = cmd.Run()
		_ = f.Close()
		require.NoError(t, err)
		data, readErr := os.ReadFile(outPath)
		require.NoError(t, readErr)
		return string(data)
	}
	out, err := cmd.Output()
	require.NoError(t, err)
	return string(out)
}

func TestWriteWebhookOutput_WindowsRedirectedStdoutAndUnsupportedDevice(t *testing.T) {
	for _, mode := range []struct {
		name   string
		toDisk bool
	}{
		{name: "pipe", toDisk: false},
		{name: "disk_file", toDisk: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			out := runWebhookRedirectedWindows(t, mode.toDisk, "FORCE_COLOR=1")
			assert.Contains(t, out, "\x1b[", "FORCE_COLOR=1 must emit ANSI styling on redirected Windows stdout")

			out200 := runWebhookRedirectedWindows(t, mode.toDisk, "FORCE_COLOR=200")
			assert.Contains(t, out200, "\x1b[", "FORCE_COLOR=200 must emit ANSI styling on redirected Windows stdout")

			plainDefault := runWebhookRedirectedWindows(t, mode.toDisk)
			assert.NotContains(t, plainDefault, "\x1b[")

			plainGarbage := runWebhookRedirectedWindows(t, mode.toDisk, "FORCE_COLOR=garbage")
			assert.NotContains(t, plainGarbage, "\x1b[")

			plainNoColor := runWebhookRedirectedWindows(t, mode.toDisk, "FORCE_COLOR=1", "NO_COLOR=1")
			assert.NotContains(t, plainNoColor, "\x1b[")
		})
	}

	t.Run("non-console char device stays plain", func(t *testing.T) {
		nul, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = nul.Close() })

		rep := sampleReport(t.TempDir())
		for _, lvl := range []struct {
			name  string
			level gchalk.ColorLevel
		}{
			{name: "zero global level", level: gchalk.LevelNone},
			{name: "positive global level", level: gchalk.LevelAnsi256},
		} {
			for _, fc := range []string{"", "1"} {
				fcName := fc
				if fcName == "" {
					fcName = "unset"
				}
				t.Run(lvl.name+"/FORCE_COLOR="+fcName, func(t *testing.T) {
					clearColorEnvForWebhookTest(t)
					if fc != "" {
						t.Setenv("FORCE_COLOR", fc)
					}
					origLevel := gchalk.GetLevel()
					t.Cleanup(func() { gchalk.SetLevel(origLevel) })
					gchalk.SetLevel(lvl.level)

					// Verify NUL (FILE_TYPE_CHAR without console mode) stays at LevelNone even when colored=true.
					builder := termcolor.BuilderFor(nul, true)
					assert.Equal(t, gchalk.LevelNone, builder.GetLevel())
					assert.Equal(t, "plain", builder.Red("plain"))

					rw := &recordingUnwrapWriter{inner: nul}
					wrappedBuilder := termcolor.BuilderFor(rw, true)
					assert.Equal(t, gchalk.LevelNone, wrappedBuilder.GetLevel())
					assert.Equal(t, "plain", wrappedBuilder.Red("plain"))

					require.NoError(t, writeWebhookOutput(rep, "pretty-printer", "", false, nil, nil, rw))
					assert.NotContains(t, rw.buf.String(), "\x1b[")
					assert.Contains(t, rw.buf.String(), "Admission Webhook Coverage Analysis")
				})
			}
		}
	})
}

func TestWriteWebhookOutput_WindowsLexicalParentOutputSafety(t *testing.T) {
	const originalRealPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: real-web\n"
	const originalWorkPod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: work-web\n"

	requireWindowsSymlink := func(t *testing.T, target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create Windows symlinks on this host: %v", err)
		}
	}

	t.Run("allows writing existing work\\pod.yaml via work\\link\\..\\pod.yaml when real\\pod.yaml is input", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		workPod := filepath.Join(workDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalRealPod), 0o600))
		require.NoError(t, os.WriteFile(workPod, []byte(originalWorkPod), 0o600))

		linkPath := filepath.Join(workDir, "link")
		requireWindowsSymlink(t, childDir, linkPath)

		rep := sampleReport(root)
		outPath := linkPath + `\..\pod.yaml`
		require.NoError(t, writeWebhookOutput(rep, "json", outPath, false, []string{realPod}, nil, nil))

		writtenWork, err := os.ReadFile(workPod)
		require.NoError(t, err)
		assert.Contains(t, string(writtenWork), `"operation": "CREATE"`)

		keptReal, err := os.ReadFile(realPod)
		require.NoError(t, err)
		assert.Equal(t, originalRealPod, string(keptReal))
	})

	t.Run("allows creating nonexistent work\\pod.yaml via work\\link\\..\\pod.yaml when real\\pod.yaml is input", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		workPod := filepath.Join(workDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalRealPod), 0o600))

		linkPath := filepath.Join(workDir, "link")
		requireWindowsSymlink(t, childDir, linkPath)

		rep := sampleReport(root)
		outPath := linkPath + `\..\pod.yaml`
		require.NoError(t, writeWebhookOutput(rep, "json", outPath, false, []string{realPod}, nil, nil))

		writtenWork, err := os.ReadFile(workPod)
		require.NoError(t, err)
		assert.Contains(t, string(writtenWork), `"operation": "CREATE"`)

		keptReal, err := os.ReadFile(realPod)
		require.NoError(t, err)
		assert.Equal(t, originalRealPod, string(keptReal))
	})

	t.Run("still refuses genuine overwrite via directory symlink and case-folded missing parent", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(realDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		realPod := filepath.Join(realDir, "pod.yaml")
		require.NoError(t, os.WriteFile(realPod, []byte(originalRealPod), 0o600))

		directLink := filepath.Join(workDir, "direct-link")
		requireWindowsSymlink(t, realDir, directLink)

		rep := sampleReport(root)
		for _, alias := range []string{
			filepath.Join(directLink, "pod.yaml"),
			directLink + `\missing\..\pod.yaml`,
			strings.ToUpper(directLink + `\missing\..\pod.yaml`),
			realDir + `\missing\..\POD.YAML`,
		} {
			err := writeWebhookOutput(rep, "json", alias, false, []string{realPod}, nil, nil)
			require.ErrorContains(t, err, "refusing to overwrite input manifest", alias)
		}

		keptReal, err := os.ReadFile(realPod)
		require.NoError(t, err)
		assert.Equal(t, originalRealPod, string(keptReal))
	})

	t.Run("emits work/pod.yaml SARIF URI when Windows opens work\\link\\..\\pod.yaml", func(t *testing.T) {
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		childDir := filepath.Join(realDir, "child")
		workDir := filepath.Join(root, "work")
		require.NoError(t, os.MkdirAll(childDir, 0o755))
		require.NoError(t, os.MkdirAll(workDir, 0o755))

		require.NoError(t, os.WriteFile(filepath.Join(workDir, "pod.yaml"), []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: dev\n  labels:\n    env: dev\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: work-app\n  namespace: dev\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(realDir, "pod.yaml"), []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: real-app\n  namespace: dev\n"), 0o600))
		whFile := filepath.Join(root, "wh.yaml")
		require.NoError(t, os.WriteFile(whFile, []byte(sampleValidatingWebhook), 0o600))

		linkPath := filepath.Join(workDir, "link")
		requireWindowsSymlink(t, childDir, linkPath)

		t.Chdir(root)
		rep, _, err := analyzeLocalInputs(nil, []string{`work\link\..\pod.yaml`}, []string{whFile})
		require.NoError(t, err)
		require.Len(t, rep.Analysis.Workloads, 1)
		assert.Equal(t, "work-app", rep.Analysis.Workloads[0].Name)

		var buf bytes.Buffer
		require.NoError(t, writeWebhookOutput(rep, "sarif", "", false, nil, nil, &buf))
		assert.Contains(t, buf.String(), `"uri": "work/pod.yaml"`)
		assert.NotContains(t, buf.String(), `"uri": "real/pod.yaml"`)
	})
}

func TestWriteWebhookOutput_WindowsCaseSensitiveDirectoryOutputSafety(t *testing.T) {
	const originalUpper = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: upper-pod\n"
	const originalLower = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: lower-pod\n"

	t.Run("allows writing existing distinct pod.yaml when Pod.yaml is input in case-sensitive directory", func(t *testing.T) {
		root := t.TempDir()
		csDir := filepath.Join(root, "case-sensitive")
		require.NoError(t, os.MkdirAll(csDir, 0o755))
		enableWindowsCaseSensitiveDir(t, csDir)

		upperPod := filepath.Join(csDir, "Pod.yaml")
		lowerPod := filepath.Join(csDir, "pod.yaml")
		require.NoError(t, os.WriteFile(upperPod, []byte(originalUpper), 0o600))
		require.NoError(t, os.WriteFile(lowerPod, []byte(originalLower), 0o600))

		rep := sampleReport(root)
		require.NoError(t, writeWebhookOutput(rep, "json", lowerPod, false, []string{upperPod}, nil, nil))

		writtenLower, err := os.ReadFile(lowerPod)
		require.NoError(t, err)
		assert.Contains(t, string(writtenLower), `"operation": "CREATE"`)

		keptUpper, err := os.ReadFile(upperPod)
		require.NoError(t, err)
		assert.Equal(t, originalUpper, string(keptUpper))
	})

	t.Run("allows creating nonexistent pod.yaml when Pod.yaml is input in case-sensitive directory", func(t *testing.T) {
		root := t.TempDir()
		csDir := filepath.Join(root, "case-sensitive")
		require.NoError(t, os.MkdirAll(csDir, 0o755))
		enableWindowsCaseSensitiveDir(t, csDir)

		upperPod := filepath.Join(csDir, "Pod.yaml")
		lowerPod := filepath.Join(csDir, "pod.yaml")
		require.NoError(t, os.WriteFile(upperPod, []byte(originalUpper), 0o600))

		rep := sampleReport(root)
		require.NoError(t, writeWebhookOutput(rep, "json", lowerPod, false, []string{upperPod}, nil, nil))

		writtenLower, err := os.ReadFile(lowerPod)
		require.NoError(t, err)
		assert.Contains(t, string(writtenLower), `"operation": "CREATE"`)

		keptUpper, err := os.ReadFile(upperPod)
		require.NoError(t, err)
		assert.Equal(t, originalUpper, string(keptUpper))
	})

	t.Run("still refuses genuine overwrite of Pod.yaml in case-sensitive directory", func(t *testing.T) {
		root := t.TempDir()
		csDir := filepath.Join(root, "case-sensitive")
		require.NoError(t, os.MkdirAll(csDir, 0o755))
		enableWindowsCaseSensitiveDir(t, csDir)

		upperPod := filepath.Join(csDir, "Pod.yaml")
		require.NoError(t, os.WriteFile(upperPod, []byte(originalUpper), 0o600))

		rep := sampleReport(root)
		for _, alias := range []string{
			upperPod,
			csDir + `\missing\..\Pod.yaml`,
		} {
			err := writeWebhookOutput(rep, "json", alias, false, []string{upperPod}, nil, nil)
			require.ErrorContains(t, err, "refusing to overwrite input manifest", alias)
		}

		keptUpper, err := os.ReadFile(upperPod)
		require.NoError(t, err)
		assert.Equal(t, originalUpper, string(keptUpper))
	})
}
