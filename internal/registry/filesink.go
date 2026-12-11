package registry

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// FileConfigSink is a ConfigSink backed by a local file: the
// service's own configuration cache. Each service (database node,
// framework host) keeps its cache as a JSON file in its own
// encrypted directory; reading it is a local file read, not a
// database connection, so the cache can be consulted before any
// database exists or is reachable.
//
// The file holds exactly the persisted record (the ResolvedConfig
// JSON produced by MarshalResolved). Writes are atomic: the new
// record is written to a temporary file in the same directory,
// synced, and renamed over the cache file, so a crash mid-write
// leaves either the old record or the new one, never a partial
// record.
type FileConfigSink struct {
	Path string
}

// NewFileConfigSink returns a FileConfigSink for the given path.
func NewFileConfigSink(path string) *FileConfigSink {
	return &FileConfigSink{Path: path}
}

// Save implements ConfigSink.
func (s *FileConfigSink) Save(_ context.Context, cfg ResolvedConfig) error {
	text, err := MarshalResolved(cfg)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create configuration cache directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".ratls-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create configuration cache temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename has happened
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return fmt.Errorf("write configuration cache %s: %w", s.Path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync configuration cache %s: %w", s.Path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close configuration cache %s: %w", s.Path, err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("chmod configuration cache %s: %w", s.Path, err)
	}
	if err := os.Rename(tmpName, s.Path); err != nil {
		return fmt.Errorf("replace configuration cache %s: %w", s.Path, err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Load implements ConfigSink. A missing cache file is not an
// error: it reports no record. Any other read failure, and any
// parse failure, is a distinct named error — never silently
// treated as "no saved configuration".
func (s *FileConfigSink) Load(_ context.Context) (*ResolvedConfig, error) {
	b, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read configuration cache %s: %w", s.Path, err)
	}
	cfg, err := UnmarshalResolved(string(b))
	if err != nil {
		return nil, fmt.Errorf("parse configuration cache %s: %w", s.Path, err)
	}
	return cfg, nil
}
