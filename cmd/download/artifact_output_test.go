package download

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestArtifactOutputDirectoryFlag(t *testing.T) {
	for _, name := range []string{"bundle.json", "bundle"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), name)
			if name == "bundle.json" {
				require.NoError(t, os.Mkdir(dir, 0o700))
			}
			ks := &recordingDownloadKS{}
			cmd := GetDownloadCmd(ks)
			cmd.SetArgs([]string{"artifacts", "--output", dir})
			require.NoError(t, cmd.Execute())
			require.NotNil(t, ks.captured)
			require.Equal(t, dir, ks.captured.Path)
			require.Empty(t, ks.captured.FileName)
		})
	}
}
