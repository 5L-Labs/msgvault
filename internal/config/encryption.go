package config

// EncryptionConfig holds SQLCipher encryption-at-rest configuration.
type EncryptionConfig struct {
	Enabled  bool          `toml:"enabled"`
	Provider string        `toml:"provider"` // keyring | keyfile | env | exec
	Keyfile  KeyfileConfig `toml:"keyfile"`
	Exec     ExecConfig    `toml:"exec"`
}

// KeyfileConfig holds keyfile provider configuration.
type KeyfileConfig struct {
	Path string `toml:"path"`
}

// ExecConfig holds external command provider configuration.
type ExecConfig struct {
	Command string `toml:"command"`
}

func (c *Config) applyEncryptionSettings(explicit bool) {
	c.Encryption.Keyfile.Path = expandPath(c.Encryption.Keyfile.Path)
	if explicit {
		c.Encryption.Keyfile.Path = resolveRelative(c.Encryption.Keyfile.Path, c.HomeDir)
	}
	if c.Encryption.Enabled {
		// DuckDB's sqlite_scanner cannot read SQLCipher files and a Parquet
		// cache would write plaintext metadata to disk. Serve analytics from
		// SQLite instead, capturing prior values so Config.Save() does not
		// permanently rewrite user analytics settings in config.toml.
		c.runtimeConfigState.analyticsEngine.capture(c.Analytics.Engine, AnalyticsEngineSQL)
		c.runtimeConfigState.analyticsAutoBuildCache.capture(c.Analytics.AutoBuildCache, false)
		c.Analytics.Engine = AnalyticsEngineSQL
		c.Analytics.AutoBuildCache = false
	}
}
