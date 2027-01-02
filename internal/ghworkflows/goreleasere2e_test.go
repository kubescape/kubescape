// Package ghworkflows holds repository-hygiene tests. This file guards the
// GoReleaser post-build E2E hook, which runs smoke tests against the release
// binary when RUN_E2E is enabled.
//
// The hook spans three files that can drift apart silently: .goreleaser.yaml
// invokes .github/scripts/goreleaser-post-e2e.sh, 02-release.yaml enables it,
// and docs/goreleaser-e2e.md documents the environment variables. The script
// also lives under .github/** and the document matches 00-pr-scanner.yaml's
// "**/*.md" deny-list, so without these checks a PR touching only one of them
// would run no validation at all.
//
// Deliberately test-only: this is a repository-hygiene guard, so it adds no
// production surface.
package ghworkflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	// goreleaserE2EScriptPath is called from builds[].hooks.post in
	// .goreleaser.yaml.
	goreleaserE2EScriptPath = ".github/scripts/goreleaser-post-e2e.sh"

	// goreleaserE2EDocPath documents the hook and its environment variables.
	goreleaserE2EDocPath = "docs/goreleaser-e2e.md"

	// goreleaserE2EDocLink is how docs/README.md must index that document.
	goreleaserE2EDocLink = "[GoReleaser E2E Hook](goreleaser-e2e.md)"
)

// goreleaserE2EHook is the subset of a builds[].hooks.post entry the hook
// contract depends on.
type goreleaserE2EHook struct {
	Cmd string   `yaml:"cmd"`
	Env []string `yaml:"env"`
}

// goreleaserE2EConfig decodes the build hooks that goreleaserConfig omits.
type goreleaserE2EConfig struct {
	Builds []struct {
		ID    string `yaml:"id"`
		Hooks struct {
			Post []goreleaserE2EHook `yaml:"post"`
		} `yaml:"hooks"`
	} `yaml:"builds"`
}

func loadGoreleaserE2EConfig(t *testing.T) goreleaserE2EConfig {
	t.Helper()

	content, err := os.ReadFile(goreleaserConfigPath(t))
	require.NoErrorf(t, err, "cannot read %s", goreleaserConfigName)

	var config goreleaserE2EConfig
	require.NoErrorf(t, yaml.Unmarshal(content, &config),
		"%s is not valid YAML; GoReleaser would fail the release run", goreleaserConfigName)

	return config
}

// TestGoreleaserPostE2EHook keeps the hook configuration, the shell script and
// its documentation in step with each other.
func TestGoreleaserPostE2EHook(t *testing.T) {
	t.Run("config calls the hook script for the cli build", func(t *testing.T) {
		config := loadGoreleaserE2EConfig(t)

		var found bool
		for _, build := range config.Builds {
			if build.ID != "cli" {
				continue
			}
			found = true

			require.Lenf(t, build.Hooks.Post, 1,
				"the cli build must have exactly one post hook, found %d", len(build.Hooks.Post))

			hook := build.Hooks.Post[0]
			assert.Equalf(t, "sh "+goreleaserE2EScriptPath, hook.Cmd,
				"the cli post hook must call %s", goreleaserE2EScriptPath)
			assert.Containsf(t, hook.Env, "GOOS={{ .Os }}",
				"the cli post hook must pass GOOS to the script")
			assert.Containsf(t, hook.Env, "GOARCH={{ .Arch }}",
				"the cli post hook must pass GOARCH to the script")
		}

		require.Truef(t, found, "%s has no cli build; the hook assertion checked nothing", goreleaserConfigName)
	})

	t.Run("script exists and has valid POSIX shell syntax", func(t *testing.T) {
		scriptPath := filepath.Join(repoRoot(t), filepath.FromSlash(goreleaserE2EScriptPath))

		info, err := os.Stat(scriptPath)
		require.NoErrorf(t, err, "cannot find %s", goreleaserE2EScriptPath)
		require.Falsef(t, info.IsDir(), "%s is a directory", goreleaserE2EScriptPath)

		script, err := os.ReadFile(scriptPath)
		require.NoErrorf(t, err, "cannot read %s", goreleaserE2EScriptPath)

		assert.Containsf(t, string(script), "RUN_E2E",
			"%s must check RUN_E2E", goreleaserE2EScriptPath)
		assert.Containsf(t, string(script), "E2E_FAIL_ON_ERROR",
			"%s must check E2E_FAIL_ON_ERROR", goreleaserE2EScriptPath)

		if runtime.GOOS == "windows" {
			t.Skip("sh -n is not available on Windows")
		}
		sh, err := exec.LookPath("sh")
		if err != nil {
			t.Skipf("sh is not on PATH: %v", err)
		}

		cmd := exec.Command(sh, "-n", scriptPath)
		output, err := cmd.CombinedOutput()
		require.NoErrorf(t, err, "sh -n %s failed:\n%s", goreleaserE2EScriptPath, output)
	})

	t.Run("documentation exists, names the settings, and is indexed", func(t *testing.T) {
		docPath := filepath.Join(repoRoot(t), filepath.FromSlash(goreleaserE2EDocPath))
		content, err := os.ReadFile(docPath)
		require.NoErrorf(t, err, "cannot read %s", goreleaserE2EDocPath)

		doc := string(content)
		for _, want := range []string{
			goreleaserE2EScriptPath,
			"RUN_E2E",
			"E2E_FAIL_ON_ERROR",
			"GOOS",
			"GOARCH",
		} {
			assert.Containsf(t, doc, want,
				"%s must document %s so users can configure the hook", goreleaserE2EDocPath, want)
		}

		index, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "README.md"))
		require.NoError(t, err)
		assert.Containsf(t, string(index), goreleaserE2EDocLink,
			"docs/README.md must index %s as %s", goreleaserE2EDocPath, goreleaserE2EDocLink)
	})

	t.Run("release workflow enables the hook", func(t *testing.T) {
		var found bool
		for _, step := range releaseSteps(t) {
			if !strings.HasPrefix(step.Uses, goreleaserAction) {
				continue
			}
			found = true

			assert.Equalf(t, "true", step.Env["RUN_E2E"],
				"%s's %q step must set `RUN_E2E: \"true\"` in its `env:`; tagged releases would otherwise skip the smoke tests",
				releaseWorkflowName, step.Name)
		}

		require.Truef(t, found, "%s has no step using %s; the release hook guard needs updating to follow it",
			releaseWorkflowName, goreleaserAction)
	})
}
