package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryptionConfigLoadAndSaveRoundTrip(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.toml")
	content := `[data]
data_dir = "` + tmpDir + `"

[encryption]
enabled = true
provider = "keyfile"

[encryption.keyfile]
path = "keys/archive.key"

[encryption.exec]
command = "/usr/local/bin/fetch-key"
`
	req.NoError(os.WriteFile(cfgPath, []byte(content), 0o600))

	loaded, err := Load(cfgPath, "")
	req.NoError(err)
	ast.True(loaded.Encryption.Enabled)
	ast.Equal("keyfile", loaded.Encryption.Provider)
	ast.Equal(filepath.Join(tmpDir, "keys/archive.key"), loaded.Encryption.Keyfile.Path)
	ast.Equal("/usr/local/bin/fetch-key", loaded.Encryption.Exec.Command)
	// Encrypted archives force SQLite analytics at runtime...
	ast.Equal(AnalyticsEngineSQL, loaded.Analytics.Engine)
	ast.False(loaded.Analytics.AutoBuildCache)

	// ...without baking engine = "sql" into config.toml after disabling encryption and saving.
	loaded.Encryption.Enabled = false
	req.NoError(loaded.Save())

	raw, err := os.ReadFile(cfgPath)
	req.NoError(err)
	ast.NotContains(string(raw), `engine = "sql"`)

	reloaded, err := Load(cfgPath, "")
	req.NoError(err)
	ast.False(reloaded.Encryption.Enabled)
	ast.Equal(AnalyticsEngineAuto, reloaded.Analytics.Engine)
	ast.True(reloaded.Analytics.AutoBuildCache)
}
