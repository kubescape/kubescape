package lsp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/core"
	v1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubScannerFactory struct {
	called   bool
	scanInfo *cautils.ScanInfo
	ids      []cautils.PolicyIdentifier
	err      error
}

func (s *stubScannerFactory) NewLocalScanner(base *cautils.ScanInfo, ids []cautils.PolicyIdentifier) (*core.LocalScanner, error) {
	s.called = true
	s.scanInfo = base
	s.ids = append([]cautils.PolicyIdentifier(nil), ids...)
	return nil, s.err
}

func TestClaimStdout(t *testing.T) {
	origStdout := os.Stdout
	origStderr := os.Stderr
	origProtocolOut := protocolOut
	t.Cleanup(func() {
		os.Stdout = origStdout
		os.Stderr = origStderr
		protocolOut = origProtocolOut
	})

	t.Run("nil command is a no-op", func(t *testing.T) {
		os.Stdout = origStdout
		protocolOut = origProtocolOut

		ClaimStdout(nil)

		assert.Same(t, origStdout, os.Stdout)
		assert.Same(t, origProtocolOut, protocolOut)
	})

	t.Run("command without protocol annotation is a no-op", func(t *testing.T) {
		os.Stdout = origStdout
		protocolOut = origProtocolOut

		ClaimStdout(&cobra.Command{Use: "scan"})
		assert.Same(t, origStdout, os.Stdout)
		assert.Same(t, origProtocolOut, protocolOut)

		ClaimStdout(&cobra.Command{
			Use:         "other",
			Annotations: map[string]string{stdoutAnnotation: "false"},
		})
		assert.Same(t, origStdout, os.Stdout)
		assert.Same(t, origProtocolOut, protocolOut)
	})

	t.Run("annotated LSP command redirects os.Stdout to os.Stderr and preserves protocolOut", func(t *testing.T) {
		fakeOut, err := os.CreateTemp(t.TempDir(), "stdout-*")
		require.NoError(t, err)
		t.Cleanup(func() { _ = fakeOut.Close() })

		fakeErr, err := os.CreateTemp(t.TempDir(), "stderr-*")
		require.NoError(t, err)
		t.Cleanup(func() { _ = fakeErr.Close() })

		os.Stdout = fakeOut
		os.Stderr = fakeErr
		protocolOut = nil

		ClaimStdout(GetLSPCmd(nil))

		assert.Same(t, fakeOut, protocolOut, "protocolOut should keep the original stdout handle")
		assert.Same(t, fakeErr, os.Stdout, "os.Stdout should be redirected to os.Stderr")
	})
}

func TestGetLSPCmd_MetadataAndArgs(t *testing.T) {
	factory := &stubScannerFactory{err: errors.New("should not run")}
	cmd := GetLSPCmd(factory)

	assert.Equal(t, "lsp", cmd.Use)
	assert.Equal(t, "true", cmd.Annotations[stdoutAnnotation])
	assert.True(t, cmd.SilenceUsage)
	assert.True(t, cmd.SilenceErrors)

	cmd.SetArgs([]string{"unexpected-arg"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.False(t, factory.called, "command should fail arg validation before creating a scanner")
}

func TestGetLSPCmd_UnsupportedBuild(t *testing.T) {
	tests := []struct {
		name string
		ks   any
	}{
		{name: "nil kubescape instance", ks: nil},
		{name: "non-factory value", ks: struct{}{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := GetLSPCmd(tt.ks)
			cmd.SetArgs([]string{})

			err := cmd.Execute()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "language server is not supported by this build")
		})
	}
}

func TestGetLSPCmd_ScannerFactoryWiringAndErrorPropagation(t *testing.T) {
	wantErr := errors.New("scanner init failed")
	factory := &stubScannerFactory{err: wantErr}

	cmd := GetLSPCmd(factory)
	cmd.SetArgs([]string{})

	err := cmd.Execute()
	require.ErrorIs(t, err, wantErr)
	require.True(t, factory.called)
	require.NotNil(t, factory.scanInfo)
	assert.Equal(t, cautils.ScanTypeRepo, factory.scanInfo.ScanType)

	expectedIDs := cautils.BuildPolicyIdentifiers([]string{"workloadscan", "allcontrols"}, v1.KindFramework)
	assert.Equal(t, expectedIDs, factory.ids)
}

func TestGetLSPCmd_FlagsAndPolicySelection(t *testing.T) {
	t.Run("custom controls, frameworks, and exclude-controls", func(t *testing.T) {
		wantErr := errors.New("stop after init")
		factory := &stubScannerFactory{err: wantErr}

		cmd := GetLSPCmd(factory)
		cmd.SetArgs([]string{
			"--debounce", "250ms",
			"--scan-on-change",
			"--frameworks", "nsa",
			"--controls", "C-0013,C-0017",
			"--exclude-controls", "C-0001, C-0002",
		})

		err := cmd.Execute()
		require.ErrorIs(t, err, wantErr)
		require.True(t, factory.called)
		assert.Equal(t, []string{"C-0001", "C-0002"}, factory.scanInfo.ExcludeControls)

		expected := append(
			cautils.BuildPolicyIdentifiers([]string{"nsa"}, v1.KindFramework),
			cautils.BuildPolicyIdentifiers([]string{"C-0013", "C-0017"}, v1.KindControl)...,
		)
		assert.Equal(t, expected, factory.ids)
	})

	t.Run("controls without frameworks omits default frameworks", func(t *testing.T) {
		wantErr := errors.New("stop after init")
		factory := &stubScannerFactory{err: wantErr}

		cmd := GetLSPCmd(factory)
		cmd.SetArgs([]string{"--controls", "C-0017"})

		err := cmd.Execute()
		require.ErrorIs(t, err, wantErr)
		assert.Equal(t, cautils.BuildPolicyIdentifiers([]string{"C-0017"}, v1.KindControl), factory.ids)
	})

	t.Run("rejects negative debounce", func(t *testing.T) {
		factory := &stubScannerFactory{}
		cmd := GetLSPCmd(factory)
		cmd.SetArgs([]string{"--debounce", "-1s"})

		err := cmd.Execute()
		require.ErrorContains(t, err, "invalid --debounce")
		assert.False(t, factory.called)
	})

	t.Run("wires --exceptions as absolute path into ScanInfo.UseExceptions", func(t *testing.T) {
		wantErr := errors.New("stop after init")
		factory := &stubScannerFactory{err: wantErr}

		relPath := filepath.Join("testdata", "exceptions.json")
		wantAbs, err := filepath.Abs(relPath)
		require.NoError(t, err)

		cmd := GetLSPCmd(factory)
		cmd.SetArgs([]string{"--exceptions", relPath})

		err = cmd.Execute()
		require.ErrorIs(t, err, wantErr)
		require.True(t, factory.called)
		assert.Equal(t, wantAbs, factory.scanInfo.UseExceptions)
	})

	t.Run("rejects empty or whitespace --exceptions", func(t *testing.T) {
		factory := &stubScannerFactory{}
		cmd := GetLSPCmd(factory)
		cmd.SetArgs([]string{"--exceptions", "   "})

		err := cmd.Execute()
		require.ErrorContains(t, err, "--exceptions needs a file path")
		assert.False(t, factory.called)
	})

	t.Run("rejects directory path for --exceptions", func(t *testing.T) {
		factory := &stubScannerFactory{}
		dir := t.TempDir()
		cmd := GetLSPCmd(factory)
		cmd.SetArgs([]string{"--exceptions", dir})

		err := cmd.Execute()
		require.ErrorContains(t, err, "must be a file, not a directory")
		assert.False(t, factory.called)
	})
}

type recordingScanner struct {
	calls int
}

func (r *recordingScanner) Scan(context.Context, core.LocalInput) (*core.ScanResult, error) {
	r.calls++
	return &core.ScanResult{}, nil
}

func TestExceptionsFallbackScanner(t *testing.T) {
	dir := t.TempDir()
	exceptionsPath := filepath.Join(dir, "exceptions.json")

	primary := &recordingScanner{}
	absTestdata := func(parts ...string) string {
		p, err := filepath.Abs(filepath.Join(parts...))
		require.NoError(t, err)
		return p
	}
	baseInfo := &cautils.ScanInfo{
		UseFrom:         []string{absTestdata("..", "..", "core", "cautils", "getter", "testdata", "NSA.json")},
		ControlsInputs:  absTestdata("..", "..", "core", "cautils", "getter", "testdata", "controls-inputs.json"),
		UseExceptions:   exceptionsPath,
		Local:           true,
		NoClusterAccess: true,
	}
	baseInfo.SetScanType(cautils.ScanTypeControl)
	ids := cautils.BuildPolicyIdentifiers([]string{"C-0017"}, v1.KindControl)

	ks := &core.Kubescape{Ctx: context.Background()}
	fb := newExceptionsFallbackScanner(exceptionsPath, primary, ks, baseInfo, ids)
	t.Cleanup(fb.close)

	podPath := filepath.Join(dir, "pod.yaml")
	require.NoError(t, os.WriteFile(podPath, []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\n  namespace: default\nspec:\n  containers:\n  - name: c\n    image: nginx\n"), 0o600))

	// Before exceptions.json exists, fallback uses an empty local exceptions file
	// so scans succeed without degradation and primary is not called.
	res, err := fb.Scan(context.Background(), core.LocalInput{Paths: []string{dir}})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.False(t, res.Degraded, "missing exceptions file should fall back to empty local exceptions cleanly")
	assert.Equal(t, 0, primary.calls)
	require.NotEmpty(t, fb.emptyFilePath)
	_, statErr := os.Stat(fb.emptyFilePath)
	require.NoError(t, statErr)

	// Once exceptions.json is created on disk, Scan immediately switches to primary.
	require.NoError(t, os.WriteFile(exceptionsPath, []byte("[]\n"), 0o600))
	_, err = fb.Scan(context.Background(), core.LocalInput{Paths: []string{dir}})
	require.NoError(t, err)
	assert.Equal(t, 1, primary.calls)

	// Broken symlink is NOT treated as missing — it delegates to primary so the
	// broken link error surfaces instead of being silently masked.
	require.NoError(t, os.Remove(exceptionsPath))
	if err := os.Symlink(filepath.Join(dir, "does-not-exist.json"), exceptionsPath); err == nil {
		_, err = fb.Scan(context.Background(), core.LocalInput{Paths: []string{dir}})
		require.NoError(t, err)
		assert.Equal(t, 2, primary.calls)
	}

	tmpPath := fb.emptyFilePath
	fb.close()
	_, statErr = os.Stat(tmpPath)
	assert.True(t, os.IsNotExist(statErr), "close must remove temporary empty exceptions file")
}
