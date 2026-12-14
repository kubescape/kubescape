//go:build windows

package termcolor

import (
	"bytes"
	"os"
	"testing"

	"github.com/jwalton/gchalk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestSupportsVirtualTerminalHandle(t *testing.T) {
	restore := func(t *testing.T) {
		origGet, origSet, origType := getConsoleMode, setConsoleMode, getFileType
		t.Cleanup(func() {
			getConsoleMode, setConsoleMode, getFileType = origGet, origSet, origType
		})
	}

	t.Run("console with VT already enabled returns true", func(t *testing.T) {
		restore(t)
		getConsoleMode = func(_ windows.Handle, mode *uint32) error {
			*mode = windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
			return nil
		}
		setConsoleMode = func(windows.Handle, uint32) error {
			t.Fatal("SetConsoleMode should not be called when VT is already enabled")
			return nil
		}
		assert.True(t, supportsVirtualTerminalHandle(windows.Handle(1)))
	})

	t.Run("console that enables VT returns true", func(t *testing.T) {
		restore(t)
		getConsoleMode = func(_ windows.Handle, mode *uint32) error {
			*mode = 0
			return nil
		}
		var setCalled bool
		setConsoleMode = func(_ windows.Handle, mode uint32) error {
			setCalled = true
			assert.NotZero(t, mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
			return nil
		}
		assert.True(t, supportsVirtualTerminalHandle(windows.Handle(1)))
		assert.True(t, setCalled)
	})

	t.Run("legacy console that rejects VT stays plain for FORCE_COLOR=1 and 200", func(t *testing.T) {
		for _, lvl := range []struct {
			name  string
			level gchalk.ColorLevel
		}{
			{name: "zero global level", level: gchalk.LevelNone},
			{name: "positive global level", level: gchalk.LevelAnsi256},
		} {
			for _, fc := range []string{"1", "200"} {
				t.Run(lvl.name+"/FORCE_COLOR="+fc, func(t *testing.T) {
					restore(t)
					clearEnv(t)
					t.Setenv("FORCE_COLOR", fc)
					origLevel := gchalk.GetLevel()
					t.Cleanup(func() { gchalk.SetLevel(origLevel) })
					gchalk.SetLevel(lvl.level)

					getConsoleMode = func(_ windows.Handle, mode *uint32) error {
						*mode = 0
						return nil
					}
					setConsoleMode = func(windows.Handle, uint32) error {
						return windows.ERROR_INVALID_PARAMETER
					}

					assert.False(t, supportsVirtualTerminalHandle(windows.Handle(1)))
					f, err := os.CreateTemp(t.TempDir(), "fake-console-*")
					require.NoError(t, err)
					t.Cleanup(func() { _ = f.Close() })

					// Explicit unsupported console writer must stay plain even when stdout was VT-capable.
					bf := BuilderFor(f, true)
					assert.Equal(t, gchalk.LevelNone, bf.GetLevel())
					assert.Equal(t, "plain", bf.Red("plain"))

					bw := BuilderFor(&wrapper{w: f}, true)
					assert.Equal(t, gchalk.LevelNone, bw.GetLevel())
					assert.Equal(t, "plain", bw.Red("plain"))

					origStdout := os.Stdout
					t.Cleanup(func() { os.Stdout = origStdout })
					// Ensure supportsVirtualTerminal invokes our stubbed handle check.
					os.Stdout = f

					b := Builder(Enabled(&bytes.Buffer{}))
					assert.Equal(t, gchalk.LevelNone, b.GetLevel())
					assert.Equal(t, "plain", b.Red("plain"))
				})
			}
		}
	})

	t.Run("redirected pipe allows forced color", func(t *testing.T) {
		restore(t)
		clearEnv(t)
		t.Setenv("FORCE_COLOR", "200")
		origLevel := gchalk.GetLevel()
		t.Cleanup(func() { gchalk.SetLevel(origLevel) })
		gchalk.SetLevel(gchalk.LevelNone)

		getConsoleMode = func(windows.Handle, *uint32) error {
			return windows.ERROR_INVALID_HANDLE
		}
		getFileType = func(windows.Handle) (uint32, error) {
			return windows.FILE_TYPE_PIPE, nil
		}
		assert.True(t, supportsVirtualTerminalHandle(windows.Handle(1)))
		b := Builder(true)
		assert.Equal(t, gchalk.LevelAnsi16m, b.GetLevel())
		assert.Contains(t, b.Green("ok"), "\x1b[")
	})

	t.Run("redirected disk file allows forced color", func(t *testing.T) {
		restore(t)
		getConsoleMode = func(windows.Handle, *uint32) error {
			return windows.ERROR_INVALID_HANDLE
		}
		getFileType = func(windows.Handle) (uint32, error) {
			return windows.FILE_TYPE_DISK, nil
		}
		assert.True(t, supportsVirtualTerminalHandle(windows.Handle(1)))
	})

	t.Run("non-console char device returns false", func(t *testing.T) {
		restore(t)
		getConsoleMode = func(windows.Handle, *uint32) error {
			return windows.ERROR_INVALID_HANDLE
		}
		getFileType = func(windows.Handle) (uint32, error) {
			return windows.FILE_TYPE_CHAR, nil
		}
		assert.False(t, supportsVirtualTerminalHandle(windows.Handle(1)))
	})

	t.Run("console access error returns false", func(t *testing.T) {
		restore(t)
		getConsoleMode = func(windows.Handle, *uint32) error {
			return windows.ERROR_ACCESS_DENIED
		}
		assert.False(t, supportsVirtualTerminalHandle(windows.Handle(1)))
	})

	t.Run("real OS pipe handle allows forced color and NUL stays plain", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = r.Close()
			_ = w.Close()
		})
		assert.True(t, supportsVirtualTerminalHandle(windows.Handle(w.Fd())))

		nul, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = nul.Close() })
		assert.False(t, supportsVirtualTerminalHandle(windows.Handle(nul.Fd())))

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
					clearEnv(t)
					if fc != "" {
						t.Setenv("FORCE_COLOR", fc)
					}
					origLevel := gchalk.GetLevel()
					t.Cleanup(func() { gchalk.SetLevel(origLevel) })
					gchalk.SetLevel(lvl.level)

					assert.Contains(t, BuilderFor(w, true).Green("ok"), "\x1b[")

					assert.Equal(t, gchalk.LevelNone, BuilderFor(nul, true).GetLevel())
					assert.Equal(t, "plain", BuilderFor(nul, true).Red("plain"))
					assert.Equal(t, gchalk.LevelNone, BuilderFor(&wrapper{w: nul}, true).GetLevel())
					assert.Equal(t, "plain", BuilderFor(&wrapper{w: nul}, true).Red("plain"))
				})
			}
		}
	})
}
