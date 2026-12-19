package appclient

import (
	"context"

	"github.com/rqlite/rqlite/v10/releaseproof"
)

// VerifyFixtureRelease is available only to the software quote integration test.
func (r *AuthResponse) VerifyFixtureRelease(ctx context.Context, gate *releaseproof.Gate, root []byte, pcs string, expected []string, user string) error {
	return r.verify(ctx, gate, root, pcs, expected, user, nil)
}
