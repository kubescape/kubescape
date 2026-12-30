//go:build linux

package cautils

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// gchalk reads NO_COLOR once at process start, so these tests run the
// formatter in a fresh process with a terminal on stdout.

func readPTY(f *os.File) ([]byte, error) {
	var buf bytes.Buffer
	b := make([]byte, 1024)
	for {
		n, err := f.Read(b)
		if n > 0 {
			buf.Write(b[:n])
		}
		if err != nil {
			var pathErr *os.PathError
			if errors.Is(err, io.EOF) || errors.Is(err, syscall.EIO) || (errors.As(err, &pathErr) && errors.Is(pathErr.Err, syscall.EIO)) {
				return buf.Bytes(), nil
			}
			return buf.Bytes(), err
		}
	}
}

func openPTY(t *testing.T) (*os.File, *os.File) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("skipping terminal test: /dev/ptmx unavailable: %v", err)
	}

	var ptn uint32
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, ptmx.Fd(), unix.TIOCGPTN, uintptr(unsafe.Pointer(&ptn)))
	if errno != 0 {
		_ = ptmx.Close()
		t.Skipf("skipping terminal test: TIOCGPTN failed: %v", errno)
	}

	var unlock uint32
	_, _, errno = unix.Syscall(unix.SYS_IOCTL, ptmx.Fd(), unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock)))
	if errno != 0 {
		_ = ptmx.Close()
		t.Skipf("skipping terminal test: TIOCSPTLCK failed: %v", errno)
	}

	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptn), os.O_RDWR, 0)
	if err != nil {
		_ = ptmx.Close()
		t.Skipf("skipping terminal test: opening slave pty failed: %v", err)
	}

	return ptmx, pts
}

func cleanSubprocessEnv(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "FORCE_COLOR=") || strings.HasPrefix(kv, "NO_COLOR=") || strings.HasPrefix(kv, "TERM=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

func TestHelperProcess_ConfigOutputText(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	out, err := FormatConfigOutput(&ConfigObj{AccountID: "acct-1"}, "text", true)
	if err != nil {
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(out)
	os.Exit(0)
}

func runConfigOutputOnTerminal(t *testing.T, env ...string) string {
	t.Helper()
	master, slave := openPTY(t)
	defer master.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess_ConfigOutputText$", "--") //nolint:gosec // G204: test subprocess re-executes test binary
	cmd.Env = cleanSubprocessEnv(append([]string{"GO_WANT_HELPER_PROCESS=1", "TERM=xterm-256color"}, env...)...)
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.Stdin = slave

	require.NoError(t, cmd.Start())
	_ = slave.Close()

	out, err := readPTY(master)
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	return string(out)
}

func TestFormatConfigOutputText_FreshProcess_Terminal_EmptyNoColor(t *testing.T) {
	out := runConfigOutputOnTerminal(t, "NO_COLOR=")
	assert.Contains(t, out, "\x1b[", "an empty NO_COLOR counts as unset, so a terminal gets color")
	assert.Contains(t, out, "acct-1")
}

func TestFormatConfigOutputText_FreshProcess_Terminal_NonEmptyNoColor(t *testing.T) {
	out := runConfigOutputOnTerminal(t, "NO_COLOR=1")
	assert.NotContains(t, out, "\x1b[", "a non-empty NO_COLOR turns color off")
	assert.Contains(t, out, "accountID: acct-1")
}
