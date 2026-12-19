// Package releaseclient checks a login response before an app uses the
// session. The app supplies the contract, release baseline and trust file.
package releaseclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/releaseproof"
)

type Config struct {
	RPC       string
	ChainID   uint64
	Contract  string
	Baseline  string
	TrustJSON string
}

// Client holds a cache of verified immutable releases across logins.
type Client struct {
	reg      *registry.FollowingRegistry
	baseline [32]byte
	gate     *releaseproof.Gate
}

func New(config Config) (*Client, error) {
	if strings.TrimSpace(config.RPC) == "" || config.ChainID == 0 || !common.IsHexAddress(config.Contract) ||
		common.HexToAddress(config.Contract) == (common.Address{}) {
		return nil, errors.New("missing or invalid registry configuration")
	}
	m, err := registry.ParseMeasurement(config.Baseline)
	if err != nil || m == [32]byte{} {
		return nil, errors.New("invalid release baseline")
	}
	reg := registry.NewFollowingRegistry(config.RPC, config.ChainID, common.HexToAddress(config.Contract))
	gate, err := releaseproof.NewGate(config.TrustJSON, reg)
	if err != nil {
		return nil, err
	}
	return &Client{reg: reg, baseline: m, gate: gate}, nil
}

// Session contains only fields covered by the verified report data.
type Session struct {
	ID             string
	UserID         string
	NegotiationKey []byte
	ExpiresAt      int64
}

// VerifyAuth takes the exact request bytes retained by the app and the raw
// response body. Generate a fresh negotiation key for each attempt. This
// entry point uses the Intel root and the default strict TCB policy.
func (c *Client) VerifyAuth(ctx context.Context, request, response []byte, wantUser string) (*Session, error) {
	if len(request) == 0 || len(request) > 1<<20 || len(response) > 1<<20 || wantUser == "" {
		return nil, errors.New("invalid login transcript or missing expected identity")
	}
	var r appclient.AuthResponse
	if err := json.Unmarshal(response, &r); err != nil {
		return nil, fmt.Errorf("decode login response: %w", err)
	}
	r.BindRequest(request)
	snap, err := c.reg.ReleaseSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	expected, err := snap.LoginMeasurements(c.baseline)
	if err != nil {
		return nil, err
	}
	if err := r.VerifyRelease(ctx, c.gate, "", expected, wantUser, nil); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(r.NegotiationKey)
	if err != nil {
		return nil, err
	}
	return &Session{ID: r.SessionID, UserID: r.UserID, NegotiationKey: key, ExpiresAt: r.ExpiresAt}, nil
}
