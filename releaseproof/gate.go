package releaseproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/releaseproof/wire"
)

// Source reads an untrusted value from MeasurementRegistry.getConfig.
type Source interface {
	GetConfig(context.Context, [32]byte) ([]byte, error)
}

// ConfigKey indexes the certificate by the raw 32-byte MRENCLAVE.
func ConfigKey(m [32]byte) [32]byte {
	return sha256.Sum256(append([]byte(Domain+"/measurement\x00"), m[:]...))
}

// Gate caches only successful static checks for one immutable trust set.
// The caller must still authorize the measurement for each connection.
type Gate struct {
	source Source
	v      *Verifier
	hash   [32]byte
	seen   sync.Map
}

func decode(b []byte, target any) error {
	if len(b) == 0 || len(b) > 4096 {
		return errors.New("missing or oversized release record")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing release data")
	}
	return nil
}

func NewGate(pins string, source Source) (*Gate, error) {
	if source == nil {
		return nil, errors.New("release proof requires a contract source")
	}
	var t Trust
	if err := decode([]byte(pins), &t); err != nil {
		return nil, fmt.Errorf("decode release trust: %w", err)
	}
	v, err := New(t)
	if err != nil {
		return nil, err
	}
	return &Gate{source: source, v: v, hash: wire.PinHash(pins)}, nil
}

func (g *Gate) PinHash() [32]byte { return g.hash }

// Verify is called only after checking that the peer is in scope. The
// cache cannot add a node to the contract or authorize a former upgrade.
func (g *Gate) Verify(ctx context.Context, m [32]byte) error {
	if g == nil || g.v == nil || m == [32]byte{} {
		return errors.New("missing release gate or measurement")
	}
	if _, ok := g.seen.Load(m); ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data, err := g.source.GetConfig(ctx, ConfigKey(m))
	if err != nil {
		return fmt.Errorf("fetch release proof for %x: %w", m, err)
	}
	var e Evidence
	if err := decode(data, &e); err != nil {
		return fmt.Errorf("decode release proof for %x: %w", m, err)
	}
	if err := g.v.Verify(m, e); err != nil {
		return fmt.Errorf("verify release %x: %w", m, err)
	}
	g.seen.Store(m, struct{}{})
	return nil
}
