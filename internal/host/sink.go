package host

import (
	"context"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// dbConfigSink persists the resolved contract configuration to the
// database service, in a single-row table.
type dbConfigSink struct {
	db appgw.DBClient
}

const configSchema = `CREATE TABLE IF NOT EXISTS ratls_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	config TEXT NOT NULL
)`

func newDBConfigSink(db appgw.DBClient) *dbConfigSink { return &dbConfigSink{db: db} }

func (s *dbConfigSink) ensure(ctx context.Context) error {
	return s.db.Execute(ctx, configSchema)
}

// Save implements registry.ConfigSink.
func (s *dbConfigSink) Save(ctx context.Context, cfg registry.ResolvedConfig) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	text, err := registry.MarshalResolved(cfg)
	if err != nil {
		return err
	}
	return s.db.Execute(ctx, `INSERT OR REPLACE INTO ratls_config (id, config) VALUES (1, ?)`, text)
}

// Load implements registry.ConfigSink.
func (s *dbConfigSink) Load(ctx context.Context) (*registry.ResolvedConfig, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	_, rows, err := s.db.Query(ctx, `SELECT config FROM ratls_config WHERE id = 1`)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	text, _ := rows[0][0].(string)
	if text == "" {
		return nil, nil
	}
	return registry.UnmarshalResolved(text)
}
