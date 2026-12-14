package termcolor

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/jwalton/gchalk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clearEnv unsets NO_COLOR, FORCE_COLOR and TERM for the test and restores them after.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"NO_COLOR", "FORCE_COLOR", "TERM"} {
		orig, existed := os.LookupEnv(key)
		require.NoError(t, os.Unsetenv(key))
		t.Cleanup(func() {
			if existed {
				_ = os.Setenv(key, orig)
			} else {
				_ = os.Unsetenv(key)
			}
		})
	}
}

// fakeTerminal makes isTerminal report tty and isCygwinTerminal report cygwin.
func fakeTerminal(t *testing.T, tty, cygwin bool) {
	t.Helper()
	origTerminal, origCygwin := isTerminal, isCygwinTerminal
	t.Cleanup(func() { isTerminal, isCygwinTerminal = origTerminal, origCygwin })
	isTerminal = func(uintptr) bool { return tty }
	isCygwinTerminal = func(uintptr) bool { return cygwin }
}

func tempFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "termcolor-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestEnvLevel(t *testing.T) {
	tests := []struct {
		name       string
		noColor    *string
		forceColor *string
		wantLevel  gchalk.ColorLevel
		wantSet    bool
	}{
		{name: "neither set"},
		{name: "empty NO_COLOR is unset", noColor: ptr("")},
		{name: "non-empty NO_COLOR", noColor: ptr("1"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "NO_COLOR wins over FORCE_COLOR", noColor: ptr("1"), forceColor: ptr("3"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "empty NO_COLOR leaves FORCE_COLOR", noColor: ptr(""), forceColor: ptr("1"), wantLevel: gchalk.LevelBasic, wantSet: true},
		{name: "empty FORCE_COLOR is unset", forceColor: ptr("")},
		{name: "FORCE_COLOR=0", forceColor: ptr("0"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR=false", forceColor: ptr("false"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR=FALSE", forceColor: ptr("FALSE"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR=true", forceColor: ptr("true"), wantLevel: gchalk.LevelBasic, wantSet: true},
		{name: "FORCE_COLOR=1", forceColor: ptr("1"), wantLevel: gchalk.LevelBasic, wantSet: true},
		{name: "FORCE_COLOR=-1", forceColor: ptr("-1"), wantLevel: gchalk.LevelBasic, wantSet: true},
		{name: "FORCE_COLOR=2", forceColor: ptr("2"), wantLevel: gchalk.LevelAnsi256, wantSet: true},
		{name: "FORCE_COLOR=3", forceColor: ptr("3"), wantLevel: gchalk.LevelAnsi16m, wantSet: true},
		{name: "FORCE_COLOR out of int range", forceColor: ptr("99999999999999999999"), wantLevel: gchalk.LevelAnsi16m, wantSet: true},
		{name: "FORCE_COLOR not a number", forceColor: ptr("yes"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR out of int range with trailing text", forceColor: ptr("99999999999999999999x"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR garbage string", forceColor: ptr("garbage"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR negative out of int range", forceColor: ptr("-99999999999999999999"), wantLevel: gchalk.LevelBasic, wantSet: true},
		{name: "FORCE_COLOR negative out of int range with trailing text", forceColor: ptr("-99999999999999999999x"), wantLevel: gchalk.LevelNone, wantSet: true},
		{name: "FORCE_COLOR sign only", forceColor: ptr("+"), wantLevel: gchalk.LevelNone, wantSet: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv(t)
			if tt.noColor != nil {
				t.Setenv("NO_COLOR", *tt.noColor)
			}
			if tt.forceColor != nil {
				t.Setenv("FORCE_COLOR", *tt.forceColor)
			}

			level, set := EnvLevel()
			assert.Equal(t, tt.wantSet, set)
			assert.Equal(t, tt.wantLevel, level)
		})
	}
}

func TestEnabled(t *testing.T) {
	tests := []struct {
		name   string
		env    map[string]string
		tty    bool
		cygwin bool
		file   bool
		want   bool
	}{
		{name: "terminal file", tty: true, file: true, want: true},
		{name: "cygwin terminal file", cygwin: true, file: true, want: true},
		{name: "file that is not a terminal", file: true, want: false},
		{name: "non-file writer", tty: true, want: false},
		{name: "FORCE_COLOR on a non-file writer", env: map[string]string{"FORCE_COLOR": "1"}, want: true},
		{name: "FORCE_COLOR=0 on a terminal", env: map[string]string{"FORCE_COLOR": "0"}, tty: true, file: true, want: false},
		{name: "FORCE_COLOR=false on a terminal", env: map[string]string{"FORCE_COLOR": "false"}, tty: true, file: true, want: false},
		{name: "FORCE_COLOR=garbage on a terminal", env: map[string]string{"FORCE_COLOR": "garbage"}, tty: true, file: true, want: false},
		{name: "FORCE_COLOR=garbage on a redirected writer", env: map[string]string{"FORCE_COLOR": "garbage"}, want: false},
		{name: "NO_COLOR on a terminal", env: map[string]string{"NO_COLOR": "1"}, tty: true, file: true, want: false},
		{name: "empty NO_COLOR on a terminal", env: map[string]string{"NO_COLOR": ""}, tty: true, file: true, want: true},
		{name: "empty FORCE_COLOR on a file that is not a terminal", env: map[string]string{"FORCE_COLOR": ""}, file: true, want: false},
		{name: "TERM=dumb on a terminal", env: map[string]string{"TERM": "dumb"}, tty: true, file: true, want: false},
		{name: "FORCE_COLOR wins over TERM=dumb", env: map[string]string{"TERM": "dumb", "FORCE_COLOR": "1"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			fakeTerminal(t, tt.tty, tt.cygwin)

			var w io.Writer = &bytes.Buffer{}
			if tt.file {
				w = tempFile(t)
			}
			assert.Equal(t, tt.want, Enabled(w))
		})
	}
}

type wrapper struct {
	w       io.Writer
	noColor bool
}

func (w *wrapper) Write(p []byte) (int, error) { return w.w.Write(p) }
func (w *wrapper) Unwrap() io.Writer           { return w.w }
func (w *wrapper) DisableColor() bool          { return w.noColor }

func TestEnabledLooksThroughWrappers(t *testing.T) {
	clearEnv(t)
	fakeTerminal(t, true, false)
	f := tempFile(t)

	assert.True(t, Enabled(&wrapper{w: &wrapper{w: f}}), "a wrapped terminal gets color")
	assert.False(t, Enabled(&wrapper{w: f, noColor: true}), "DisableColor turns color off")
	assert.False(t, Enabled(&wrapper{w: &wrapper{w: f, noColor: true}}), "DisableColor deeper in the chain turns color off")

	t.Setenv("FORCE_COLOR", "1")
	assert.False(t, Enabled(&wrapper{w: f, noColor: true}), "DisableColor wins over FORCE_COLOR")
}

func TestEnabledNilWriters(t *testing.T) {
	clearEnv(t)
	fakeTerminal(t, true, true)

	var nilFile *os.File
	assert.False(t, Enabled(nilFile))
	assert.False(t, Enabled(nil))
	assert.False(t, IsTerminal(nil))
}

func ptr(s string) *string { return &s }

func TestBuilder(t *testing.T) {
	orig := gchalk.GetLevel()
	t.Cleanup(func() { gchalk.SetLevel(orig) })

	t.Run("uncolored builder emits plain text", func(t *testing.T) {
		gchalk.SetLevel(gchalk.LevelAnsi256)
		assert.Equal(t, "v4.0.0", Builder(false).Green("v4.0.0"))
	})

	t.Run("colored builder keeps gchalk's level", func(t *testing.T) {
		clearEnv(t)
		gchalk.SetLevel(gchalk.LevelAnsi256)
		assert.Equal(t, gchalk.LevelAnsi256, Builder(true).GetLevel())
	})

	t.Run("colored builder uses FORCE_COLOR's level when gchalk's is lower", func(t *testing.T) {
		clearEnv(t)
		// gchalk cannot parse 200 and leaves color off; FORCE_COLOR selects true color.
		t.Setenv("FORCE_COLOR", "200")
		gchalk.SetLevel(gchalk.LevelNone)
		// Stand in for a console that handles ANSI sequences, since the real
		// check fails on Windows when test output is redirected.
		orig := virtualTerminal
		t.Cleanup(func() { virtualTerminal = orig })
		virtualTerminal = func() bool { return true }
		assert.Equal(t, gchalk.LevelAnsi16m, Builder(true).GetLevel())
	})

	t.Run("colored builder keeps gchalk's level when FORCE_COLOR's is lower", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("FORCE_COLOR", "1")
		gchalk.SetLevel(gchalk.LevelAnsi256)
		assert.Equal(t, gchalk.LevelAnsi256, Builder(true).GetLevel())
	})

	t.Run("colored builder stays plain when the terminal cannot handle ANSI sequences", func(t *testing.T) {
		clearEnv(t)
		for _, initLevel := range []gchalk.ColorLevel{gchalk.LevelNone, gchalk.LevelAnsi256} {
			for _, val := range []string{"1", "200"} {
				t.Setenv("FORCE_COLOR", val)
				gchalk.SetLevel(initLevel)
				orig := virtualTerminal
				t.Cleanup(func() { virtualTerminal = orig })
				virtualTerminal = func() bool { return false }
				b := Builder(true)
				assert.Equal(t, gchalk.LevelNone, b.GetLevel())
				assert.Equal(t, "plain", b.Red("plain"))
			}
		}
	})

	t.Run("malformed FORCE_COLOR stays plain even with colored=false policy", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("FORCE_COLOR", "garbage")
		gchalk.SetLevel(gchalk.LevelAnsi256)
		assert.False(t, Enabled(&bytes.Buffer{}))
		b := Builder(Enabled(&bytes.Buffer{}))
		assert.Equal(t, gchalk.LevelNone, b.GetLevel())
		assert.Equal(t, "plain", b.Green("plain"))
	})

	t.Run("BuilderFor inspects wrapped writer and enforces unsupported console safety", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("FORCE_COLOR", "1")

		orig := virtualTerminalWriter
		t.Cleanup(func() { virtualTerminalWriter = orig })

		for _, tc := range []struct {
			name      string
			initLevel gchalk.ColorLevel
			wantLevel gchalk.ColorLevel
		}{
			{name: "from LevelNone", initLevel: gchalk.LevelNone, wantLevel: gchalk.LevelBasic},
			{name: "from positive global level", initLevel: gchalk.LevelAnsi256, wantLevel: gchalk.LevelAnsi256},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gchalk.SetLevel(tc.initLevel)

				virtualTerminalWriter = func(io.Writer) bool { return false }
				b := BuilderFor(&wrapper{w: &bytes.Buffer{}}, true)
				assert.Equal(t, gchalk.LevelNone, b.GetLevel())
				assert.Equal(t, "ok", b.Green("ok"))

				virtualTerminalWriter = func(io.Writer) bool { return true }
				b2 := BuilderFor(&wrapper{w: &bytes.Buffer{}}, true)
				assert.Equal(t, tc.wantLevel, b2.GetLevel())
				assert.Contains(t, b2.Green("ok"), "\x1b[")
			})
		}
	})

	t.Run("colored builder colors when gchalk turned color off at startup", func(t *testing.T) {
		clearEnv(t)
		// What gchalk does for an empty NO_COLOR.
		gchalk.SetLevel(gchalk.LevelNone)
		b := Builder(true)
		if supportsVirtualTerminal() {
			assert.Equal(t, gchalk.LevelBasic, b.GetLevel())
			assert.Contains(t, b.Green("v4.0.0"), "\x1b[")
		} else {
			assert.Equal(t, gchalk.LevelNone, b.GetLevel())
		}
	})
}
