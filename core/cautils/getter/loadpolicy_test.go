package getter

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kubescape/kubescape/v4/internal/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func MockNewLoadPolicy() *LoadPolicy {
	return &LoadPolicy{
		filePaths: []string{""},
	}
}

func TestLoadPolicy(t *testing.T) {
	t.Parallel()

	const (
		testFramework = "MITRE"
		testControl   = "C-0053"
	)

	t.Run("with GetFramework", func(t *testing.T) {
		t.Run("should retrieve named framework", func(t *testing.T) {
			t.Parallel()

			p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
			fw, err := p.GetFramework(testFramework)
			require.NoError(t, err)
			require.NotNil(t, fw)

			require.Equal(t, testFramework, fw.Name)
		})

		t.Run("should fail to retrieve framework", func(t *testing.T) {
			t.Parallel()

			p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
			fw, err := p.GetFramework("wrong")
			require.Error(t, err)
			require.Nil(t, fw)
		})

		t.Run("edge case: should error on empty framework", func(t *testing.T) {
			t.Parallel()

			p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
			fw, err := p.GetFramework("")
			require.ErrorIs(t, err, ErrNameRequired)
			require.Nil(t, fw)
		})

		t.Run("edge case: corrupted json", func(t *testing.T) {
			t.Parallel()

			const invalidFramework = "invalid-fw"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidFramework)})
			fw, err := p.GetFramework(invalidFramework)
			require.Error(t, err)
			require.Nil(t, fw)
		})

		t.Run("edge case: missing json", func(t *testing.T) {
			t.Parallel()

			const invalidFramework = "nowheretobefound"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidFramework)})
			_, err := p.GetFramework(invalidFramework)
			require.Error(t, err)
		})
	})

	t.Run("with GetControl", func(t *testing.T) {
		t.Run("should retrieve named control from framework", func(t *testing.T) {
			t.Parallel()

			const (
				expectedControlName = "Access container service account"
			)
			p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
			ctrl, err := p.GetControl(testControl)
			require.NoError(t, err)
			require.NotNil(t, ctrl)

			require.Equal(t, testControl, ctrl.ControlID)
			require.Equal(t, expectedControlName, ctrl.Name)
		})

		t.Run("with single control descriptor", func(t *testing.T) {
			const (
				singleControl       = "C-0001"
				expectedControlName = "Forbidden Container Registries"
			)

			t.Run("should retrieve named control from control descriptor", func(t *testing.T) {
				t.Parallel()

				p := NewLoadPolicy([]string{testFrameworkFile(singleControl)})
				ctrl, err := p.GetControl(singleControl)
				require.NoError(t, err)
				require.NotNil(t, ctrl)

				require.Equal(t, singleControl, ctrl.ControlID)
				require.Equal(t, expectedControlName, ctrl.Name)
			})

			t.Run("should fail to retrieve named control from control descriptor", func(t *testing.T) {
				t.Parallel()

				p := NewLoadPolicy([]string{testFrameworkFile(singleControl)})
				ctrl, err := p.GetControl("wrong")
				require.Error(t, err)
				require.Nil(t, ctrl)
			})
		})

		t.Run("with framework descriptor", func(t *testing.T) {
			t.Run("should fail to retrieve named control", func(t *testing.T) {
				t.Parallel()

				const testControl = "wrong"
				p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
				ctrl, err := p.GetControl(testControl)
				require.ErrorIs(t, err, ErrControlNotMatching)
				require.Nil(t, ctrl)
			})
		})

		t.Run("edge case: corrupted json", func(t *testing.T) {
			t.Parallel()

			const invalidControl = "invalid-fw"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidControl)})
			_, err := p.GetControl(invalidControl)
			require.Error(t, err)
		})

		t.Run("edge case: missing json", func(t *testing.T) {
			t.Parallel()

			const invalidControl = "nowheretobefound"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidControl)})
			_, err := p.GetControl(invalidControl)
			require.Error(t, err)
		})

		t.Run("edge case: should error on empty control", func(t *testing.T) {
			t.Parallel()

			p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
			ctrl, err := p.GetControl("")
			require.ErrorIs(t, err, ErrIDRequired)
			require.Nil(t, ctrl)
		})
	})

	t.Run("with ListFrameworks", func(t *testing.T) {
		t.Run("should return all frameworks in the policy path", func(t *testing.T) {
			t.Parallel()

			const (
				extraFramework = "NSA"
				attackTracks   = "attack-tracks"
			)
			p := NewLoadPolicy([]string{
				testFrameworkFile(testFramework),
				testFrameworkFile(extraFramework),
				testFrameworkFile(extraFramework), // should  be deduped
				testFrameworkFile(attackTracks),   // should be ignored
			})
			fws, err := p.ListFrameworks()
			require.NoError(t, err)
			require.Len(t, fws, 2)

			require.Equal(t, testFramework, fws[0])
			require.Equal(t, extraFramework, fws[1])
		})

		t.Run("should not return an empty framework", func(t *testing.T) {
			t.Parallel()

			const (
				extraFramework = "NSA"
				attackTracks   = "attack-tracks"
				controlsInputs = "controls-inputs"
			)
			p := NewLoadPolicy([]string{
				testFrameworkFile(testFramework),
				testFrameworkFile(extraFramework),
				testFrameworkFile(attackTracks),   // should be ignored
				testFrameworkFile(controlsInputs), // should be ignored
			})
			fws, err := p.ListFrameworks()
			require.NoError(t, err)
			require.Len(t, fws, 2)
			require.NotContains(t, fws, "")

			require.Equal(t, testFramework, fws[0])
			require.Equal(t, extraFramework, fws[1])
		})

		t.Run("should skip unreadable file and return the rest", func(t *testing.T) {
			t.Parallel()

			const (
				extraFramework = "NSA"
				nowhere        = "nowheretobeseen"
			)
			p := NewLoadPolicy([]string{
				testFrameworkFile(testFramework),
				testFrameworkFile(extraFramework),
				testFrameworkFile(nowhere), // should be skipped, not raise an error
			})
			fws, err := p.ListFrameworks()
			require.NoError(t, err)
			require.Len(t, fws, 2)

			require.Equal(t, testFramework, fws[0])
			require.Equal(t, extraFramework, fws[1])
		})
	})

	t.Run("edge case: policy without path", func(t *testing.T) {
		t.Parallel()

		p := NewLoadPolicy([]string{})
		require.Empty(t, p.filePath())
	})

	t.Run("with GetFrameworks", func(t *testing.T) {
		const extraFramework = "NSA"

		t.Run("should return all configured frameworks", func(t *testing.T) {
			t.Parallel()

			p := NewLoadPolicy([]string{
				testFrameworkFile(testFramework),
				testFrameworkFile(extraFramework),
			})
			fws, err := p.GetFrameworks()
			require.NoError(t, err)
			require.Len(t, fws, 2)

			require.Equal(t, testFramework, fws[0].Name)
			require.Equal(t, extraFramework, fws[1].Name)
		})

		t.Run("should return dedupe configured frameworks", func(t *testing.T) {
			t.Parallel()

			const attackTracks = "attack-tracks"
			p := NewLoadPolicy([]string{
				testFrameworkFile(testFramework),
				testFrameworkFile(extraFramework),
				testFrameworkFile(extraFramework),
				testFrameworkFile(attackTracks), // should be ignored
			})
			fws, err := p.GetFrameworks()
			require.NoError(t, err)
			require.Len(t, fws, 2)

			require.Equal(t, testFramework, fws[0].Name)
			require.Equal(t, extraFramework, fws[1].Name)
		})
	})

	t.Run("with ListControls", func(t *testing.T) {
		t.Run("skips controls with blank IDs", func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			write := func(name, data string) string {
				path := filepath.Join(dir, name)
				require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
				return path
			}
			empty := write("empty.json", `{"name":"test","controls":[{}]}`)
			standalone := write("standalone.json", `{"controlID":"  ","name":"Invalid"}`)
			got, err := NewLoadPolicy([]string{empty, standalone}).ListControls()
			require.NoError(t, err)
			assert.Empty(t, got)

			mixed := write("mixed.json", `{"name":"NSA","controls":[
				{"controlID":"C-0002","name":"Second"},
				{}, {"controlID":"","name":"Empty"}, {"controlID":" \t "},
				{"controlID":"C-0001","name":"First"}
			]}`)
			other := write("other.json", `{"name":"MITRE","controls":[{"controlID":"C-0002","name":"Second"}]}`)
			got, err = NewLoadPolicy([]string{mixed, other}).ListControls()
			require.NoError(t, err)
			require.Equal(t, []string{"C-0002|Second|MITRE, NSA", "C-0001|First|NSA"}, got)
		})

		t.Run("should return controls", func(t *testing.T) {
			t.Parallel()

			p := NewLoadPolicy([]string{testFrameworkFile(testFramework)})
			controlIDs, err := p.ListControls()
			require.NoError(t, err)
			require.Greater(t, len(controlIDs), 0)
			require.Equal(t, fmt.Sprintf("%s|Access container service account|%s", testControl, testFramework), controlIDs[0])
		})

		t.Run("ListControlInfos should preserve delimiters in names", func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			fwPath := filepath.Join(dir, "team-prod.json")
			pipeFwPath := filepath.Join(dir, "pipe.json")
			ctrlPath := filepath.Join(dir, "standalone.json")
			require.NoError(t, os.WriteFile(fwPath, []byte(`{"name":"Team,Prod","controls":[{"controlID":"C-9102","name":"Check | verify"}]}`), 0o600))
			require.NoError(t, os.WriteFile(pipeFwPath, []byte(`{"name":"Ops|Blue","controls":[{"controlID":"C-9102","name":"Check | verify"}]}`), 0o600))
			require.NoError(t, os.WriteFile(ctrlPath, []byte(`{"controlID":"C-9104","name":"Standalone | check"}`), 0o600))

			infos, err := NewLoadPolicy([]string{fwPath, pipeFwPath, ctrlPath}).ListControlInfos()
			require.NoError(t, err)
			require.Equal(t, []ControlInfo{
				{ID: "C-9102", Name: "Check | verify", Frameworks: []string{"Ops|Blue", "Team,Prod"}},
				{ID: "C-9104", Name: "Standalone | check", Frameworks: []string{}},
			}, infos)
		})
	})

	t.Run("with GetAttackTracks", func(t *testing.T) {
		t.Run("should return attack tracks", func(t *testing.T) {
			t.Parallel()

			const attackTracks = "attack-tracks"
			p := NewLoadPolicy([]string{testFrameworkFile(attackTracks)})
			tracks, err := p.GetAttackTracks()
			require.NoError(t, err)
			require.Greater(t, len(tracks), 0)

			for _, track := range tracks {
				require.Equal(t, "AttackTrack", track.Kind)
			}
		})

		t.Run("edge case: corrupted json", func(t *testing.T) {
			t.Parallel()

			const invalidTracks = "invalid-fw"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidTracks)})
			_, err := p.GetAttackTracks()
			require.Error(t, err)
		})

		t.Run("edge case: missing json", func(t *testing.T) {
			t.Parallel()

			const invalidTracks = "nowheretobefound"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidTracks)})
			_, err := p.GetAttackTracks()
			require.Error(t, err)
		})
	})

	t.Run("with GetControlsInputs", func(t *testing.T) {
		const cluster = "dummy" // unused parameter at the moment

		t.Run("should return control inputs for a cluster", func(t *testing.T) {
			t.Parallel()

			fixture, expected := writeTempJSONControlInputs(t)
			t.Cleanup(func() {
				_ = os.Remove(fixture)
			})

			p := NewLoadPolicy([]string{fixture})
			inputs, err := p.GetControlsInputs(context.TODO(), cluster)
			require.NoError(t, err)
			require.EqualValues(t, expected, inputs)

			contents, err := os.ReadFile(fixture)
			require.NoError(t, err)
			digest := sha256.Sum256(contents)
			path, gotDigest, ok := p.ConsumedFileDigest()
			require.True(t, ok)
			require.Equal(t, fixture, path)
			require.Equal(t, fmt.Sprintf("sha256:%x", digest), gotDigest)
		})

		t.Run("edge case: corrupted json", func(t *testing.T) {
			t.Parallel()

			const invalidInputs = "invalid-fw"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidInputs)})
			_, err := p.GetControlsInputs(context.TODO(), cluster)
			require.Error(t, err)
		})

		t.Run("edge case: missing json", func(t *testing.T) {
			t.Parallel()

			const invalidInputs = "nowheretobefound"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidInputs)})
			_, err := p.GetControlsInputs(context.TODO(), cluster)
			require.Error(t, err)
		})
	})

	t.Run("with GetExceptions", func(t *testing.T) {
		const cluster = "dummy" // unused parameter at the moment

		t.Run("should return exceptions", func(t *testing.T) {
			t.Parallel()

			const exceptions = "exceptions"

			p := NewLoadPolicy([]string{testFrameworkFile(exceptions)})
			exceptionPolicies, err := p.GetExceptions(context.TODO(), cluster)
			require.NoError(t, err)

			require.Greater(t, len(exceptionPolicies), 0)
			t.Logf("len=%d", len(exceptionPolicies))
			for _, policy := range exceptionPolicies {
				require.NotEmpty(t, policy.Name)
			}
		})

		t.Run("edge case: corrupted json", func(t *testing.T) {
			t.Parallel()

			const invalidInputs = "invalid-fw"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidInputs)})
			_, err := p.GetExceptions(context.TODO(), cluster)
			require.Error(t, err)
		})

		t.Run("edge case: missing json", func(t *testing.T) {
			t.Parallel()

			const invalidInputs = "nowheretobefound"
			p := NewLoadPolicy([]string{testFrameworkFile(invalidInputs)})
			_, err := p.GetExceptions(context.TODO(), cluster)
			require.Error(t, err)
		})
	})
}

func testFrameworkFile(framework string) string {
	return filepath.Join(testutils.CurrentDir(), "testdata", fmt.Sprintf("%s.json", framework))
}

func TestLoadPolicyMultiPathFallback(t *testing.T) {
	t.Parallel()

	writeFile := func(t *testing.T, dir, name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}

	t.Run("GetFramework skips missing file and uses next valid one", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		missingPath := filepath.Join(tmpDir, "missing.json")
		validPath := writeFile(t, tmpDir, "valid.json", `{"name": "MyFramework", "controls": []}`)

		p := NewLoadPolicy([]string{missingPath, validPath})
		fw, err := p.GetFramework("MyFramework")
		require.NoError(t, err)
		require.NotNil(t, fw)
		require.Equal(t, "MyFramework", fw.Name)
	})

	t.Run("GetFramework skips corrupt json and uses next valid one", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		corruptPath := writeFile(t, tmpDir, "corrupt.json", `"{not valid json`)
		validPath := writeFile(t, tmpDir, "valid.json", `{"name": "MyFramework", "controls": []}`)

		p := NewLoadPolicy([]string{corruptPath, validPath})
		fw, err := p.GetFramework("MyFramework")
		require.NoError(t, err)
		require.NotNil(t, fw)
		require.Equal(t, "MyFramework", fw.Name)
	})

	t.Run("GetFrameworks skips missing file and returns frameworks from valid files", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		missingPath := filepath.Join(tmpDir, "missing.json")
		validPath := writeFile(t, tmpDir, "valid.json", `{"name": "MyFramework", "controls": []}`)

		p := NewLoadPolicy([]string{missingPath, validPath})
		fws, err := p.GetFrameworks()
		require.NoError(t, err)
		require.Len(t, fws, 1)
		require.Equal(t, "MyFramework", fws[0].Name)
	})

	t.Run("GetFrameworks skips non-framework JSON objects with empty name", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		controlsInputsPath := writeFile(t, tmpDir, "controls-inputs.json", `{"allowedRegistries": ["docker.io"]}`)
		validPath := writeFile(t, tmpDir, "nsa.json", `{"name": "nsa", "controls": []}`)

		p := NewLoadPolicy([]string{controlsInputsPath, validPath})
		fws, err := p.GetFrameworks()
		require.NoError(t, err)
		require.Len(t, fws, 1)
		require.Equal(t, "nsa", fws[0].Name)
	})

	t.Run("ListFrameworks skips missing file and returns names from valid files", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		missingPath := filepath.Join(tmpDir, "missing.json")
		validPath := writeFile(t, tmpDir, "valid.json", `{"name": "MyFramework", "controls": []}`)

		p := NewLoadPolicy([]string{missingPath, validPath})
		names, err := p.ListFrameworks()
		require.NoError(t, err)
		require.Contains(t, names, "MyFramework")
	})
}

func TestLoadPolicy_OversizedFileRejected(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "oversized.json")
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxPolicyFileBytes+1))
	require.NoError(t, f.Close())

	t.Run("GetControl", func(t *testing.T) {
		p := NewLoadPolicy([]string{filePath})
		_, err := p.GetControl("C-0001")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrPolicyTooLarge)
	})

	t.Run("GetExceptions", func(t *testing.T) {
		p := NewLoadPolicy([]string{filePath})
		_, err := p.GetExceptions(context.Background(), "")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrPolicyTooLarge)
	})

	t.Run("GetAttackTracks", func(t *testing.T) {
		p := NewLoadPolicy([]string{filePath})
		_, err := p.GetAttackTracks()
		require.Error(t, err)
		require.ErrorIs(t, err, ErrPolicyTooLarge)
	})

	t.Run("CacheSource", func(t *testing.T) {
		p := NewLoadPolicy([]string{filePath})
		require.Equal(t, fmt.Sprintf("unreadable-file:%q", filePath), p.CacheSource())
	})

	t.Run("fileDigest", func(t *testing.T) {
		_, err := fileDigest(filePath)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrPolicyTooLarge)
	})
}

func TestLoadPolicy_NonRegularFileRejected(t *testing.T) {
	// /dev/null is a character device, not a regular file
	if _, err := os.Stat("/dev/null"); err == nil {
		p := NewLoadPolicy([]string{"/dev/null"})

		t.Run("GetControl", func(t *testing.T) {
			_, err := p.GetControl("C-0001")
			require.Error(t, err)
			require.ErrorIs(t, err, ErrPolicyNotRegular)
		})

		t.Run("GetExceptions", func(t *testing.T) {
			_, err := p.GetExceptions(context.Background(), "")
			require.Error(t, err)
			require.ErrorIs(t, err, ErrPolicyNotRegular)
		})
	}
}

func TestLoadPolicy_DirectoryRejected(t *testing.T) {
	dir := t.TempDir()
	p := NewLoadPolicy([]string{dir})

	_, err := p.GetExceptions(context.Background(), "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "is a directory, not a file")
}

// TestReadControlsInputsFile: the file is held to the rules GetControlsInputs
// applies, and every refusal keeps its cause.
func TestReadControlsInputsFile(t *testing.T) {
	write := func(t *testing.T, content string) string {
		path := filepath.Join(t.TempDir(), "controls-inputs.json")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}

	t.Run("a JSON object of control inputs is decoded", func(t *testing.T) {
		inputs, err := ReadControlsInputsFile(write(t, `{"key1":["val1","val2"],"key2":[]}`))

		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"key1": {"val1", "val2"}, "key2": {}}, inputs)
	})
	t.Run("an empty object decodes to no inputs", func(t *testing.T) {
		inputs, err := ReadControlsInputsFile(write(t, `{}`))

		require.NoError(t, err)
		assert.Empty(t, inputs)
	})
	t.Run("a missing file", func(t *testing.T) {
		_, err := ReadControlsInputsFile(filepath.Join(t.TempDir(), "missing.json"))

		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("a file that is not a JSON object of control inputs", func(t *testing.T) {
		_, err := ReadControlsInputsFile(write(t, `["key1"]`))

		require.Error(t, err)
	})
	t.Run("a directory", func(t *testing.T) {
		_, err := ReadControlsInputsFile(t.TempDir())

		require.ErrorContains(t, err, "is a directory, not a file")
	})
	t.Run("an oversized file", func(t *testing.T) {
		path := write(t, "")
		require.NoError(t, os.Truncate(path, maxPolicyFileBytes+1))

		_, err := ReadControlsInputsFile(path)

		require.ErrorIs(t, err, ErrPolicyTooLarge)
	})
}

func TestReadPolicyFile(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "policy.json")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}

	t.Run("a valid file", func(t *testing.T) {
		content := `{"key1":["val1","val2"]}`
		data, err := ReadPolicyFile(write(t, content))
		require.NoError(t, err)
		assert.Equal(t, []byte(content), data)
	})
	t.Run("a missing file", func(t *testing.T) {
		_, err := ReadPolicyFile(filepath.Join(t.TempDir(), "missing.json"))
		require.Error(t, err)
	})
	t.Run("a directory", func(t *testing.T) {
		_, err := ReadPolicyFile(t.TempDir())
		require.ErrorContains(t, err, "is a directory, not a file")
	})
	t.Run("an oversized file", func(t *testing.T) {
		path := write(t, "")
		require.NoError(t, os.Truncate(path, maxPolicyFileBytes+1))
		_, err := ReadPolicyFile(path)
		require.ErrorIs(t, err, ErrPolicyTooLarge)
	})
}

func TestReadPolicyFilePrefix(t *testing.T) {
	writeBytes := func(t *testing.T, body []byte) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "policy.json")
		require.NoError(t, os.WriteFile(p, body, 0o600))
		return p
	}

	t.Run("reads only requested prefix bytes", func(t *testing.T) {
		p := writeBytes(t, []byte{0xff, 0xfe, '[', 0x00, ']', 0x00})
		got, err := ReadPolicyFilePrefix(p, 3)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xff, 0xfe, '['}, got)
	})
	t.Run("reads shorter files without error", func(t *testing.T) {
		p := writeBytes(t, []byte{0xff, 0xfe})
		got, err := ReadPolicyFilePrefix(p, 3)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xff, 0xfe}, got)
	})
	t.Run("reads prefix of oversized file without loading whole file", func(t *testing.T) {
		p := writeBytes(t, []byte{0xfe, 0xff, 0x00, '['})
		require.NoError(t, os.Truncate(p, maxPolicyFileBytes+1024))
		got, err := ReadPolicyFilePrefix(p, 3)
		require.NoError(t, err)
		assert.Equal(t, []byte{0xfe, 0xff, 0x00}, got)
	})
	t.Run("rejects missing file and directory", func(t *testing.T) {
		_, err := ReadPolicyFilePrefix(filepath.Join(t.TempDir(), "missing.json"), 3)
		require.Error(t, err)
		_, err = ReadPolicyFilePrefix(t.TempDir(), 3)
		require.ErrorContains(t, err, "is a directory, not a file")
	})
}

func writeTempJSONControlInputs(t testing.TB) (string, map[string][]string) {
	fileName := testFrameworkFile("control-inputs")
	mock := map[string][]string{
		"key1": {
			"val1", "val2",
		},
		"key2": {
			"val3", "val4",
		},
	}

	buf, err := json.Marshal(mock)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(fileName, buf, 0600))

	return fileName, mock
}
