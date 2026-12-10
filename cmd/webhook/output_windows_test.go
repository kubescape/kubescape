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
