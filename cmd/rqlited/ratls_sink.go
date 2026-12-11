package main

import (
	"context"

	commandproto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/store"
)

// storeConfigSink persists the resolved contract configuration to
// the shared configuration table in this node's own database. All
// nodes and framework hosts use the same single-row table.
//
// The table holds the persisted configuration record. It takes
// part in every resolution: the follower compares the contract
// chain's configuration with this record by version and adopts
// the higher of the two, writing the higher back over the lower;
// when the contract cannot be read at all, this record is the
// fallback. A database node never depends on the table to start:
// before its store is open or has a leader, every operation here
// simply fails, which the registry follower treats as
// "no saved configuration". It implements registry.ConfigSink.
type storeConfigSink struct {
	str *store.Store
}

const ratlsConfigSchema = `CREATE TABLE IF NOT EXISTS ratls_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	config TEXT NOT NULL
)`

func stmt(sql string, params ...string) *commandproto.Request {
	ps := make([]*commandproto.Parameter, 0, len(params))
	for _, p := range params {
		ps = append(ps, &commandproto.Parameter{Value: &commandproto.Parameter_S{S: p}})
	}
	return &commandproto.Request{
		Statements: []*commandproto.Statement{{Sql: sql, Parameters: ps}},
	}
}

func (s storeConfigSink) exec(ctx context.Context, sql string, params ...string) error {
	_, _, err := s.str.Execute(ctx, &commandproto.ExecuteRequest{Request: stmt(sql, params...)})
	return err
}

// Save implements registry.ConfigSink.
func (s storeConfigSink) Save(ctx context.Context, cfg registry.ResolvedConfig) error {
	if err := s.exec(ctx, ratlsConfigSchema); err != nil {
		return err
	}
	text, err := registry.MarshalResolved(cfg)
	if err != nil {
		return err
	}
	return s.exec(ctx, `INSERT OR REPLACE INTO ratls_config (id, config) VALUES (1, ?)`, text)
}

// Load implements registry.ConfigSink.
func (s storeConfigSink) Load(ctx context.Context) (*registry.ResolvedConfig, error) {
	if err := s.exec(ctx, ratlsConfigSchema); err != nil {
		return nil, err
	}
	rows, _, _, err := s.str.Query(ctx, &commandproto.QueryRequest{
		Request: stmt(`SELECT config FROM ratls_config WHERE id = 1`),
		Level:   commandproto.ConsistencyLevel_LINEARIZABLE,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 || len(rows[0].Values) == 0 || len(rows[0].Values[0].Parameters) == 0 {
		return nil, nil
	}
	text := rows[0].Values[0].Parameters[0].GetS()
	if text == "" {
		return nil, nil
	}
	return registry.UnmarshalResolved(text)
}
