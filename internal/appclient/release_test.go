package appclient_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/releaseproof"
	"github.com/rqlite/rqlite/v10/releaseproof/wire"
)

type releaseRecords map[[32]byte][]byte

func (r releaseRecords) GetConfig(_ context.Context, key [32]byte) ([]byte, error) {
	return r[key], nil
}

func TestReleaseLogin(t *testing.T) {
	dir := os.Getenv("XTEE_RELEASE_TEST_DIR")
	if dir == "" {
		t.Skip("requires an isolated build pinned to the prover fixture")
	}
	if !wire.Required() {
		t.Fatal("release trust missing from test build")
	}
	var m [32]byte
	for i := range m {
		m[i] = byte(i + 1)
	}
	f := newMeasuredFixture(t, m)
	record, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	records := make(releaseRecords)
	gate, err := releaseproof.NewGate(wire.Pins(), records)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.keys.register(appgw.LoginKeyTypeEd25519, pub, []string{appgw.KemTypeX25519MLKEM768})
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := appclient.AuthenticatePubkey(ctx, f.ts.Client(), f.ts.URL,
		appclient.NewEd25519PubkeyLogin(priv), appgw.KemTypeX25519MLKEM768, dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	user := appgw.LoginUserID(pub)
	check := func(a *appclient.AuthResponse) error {
		return a.VerifyFixtureRelease(ctx, gate, f.rootPEM, f.collateral, f.expected, user)
	}
	if check(r) == nil {
		t.Fatal("accepted login without proof")
	}
	records[releaseproof.ConfigKey(m)] = record
	if err := check(r); err != nil {
		t.Fatal(err)
	}
	if r.Verify(f.rootPEM, f.collateral, f.expected, user, nil) == nil {
		t.Fatal("legacy verifier accepted a pinned build")
	}
	if r.VerifyRelease(ctx, gate, f.collateral, f.expected, user, nil) == nil {
		t.Fatal("production verifier accepted a software authority")
	}
	for _, change := range []func(*appclient.AuthResponse){
		func(a *appclient.AuthResponse) { a.SessionID += "x" },
		func(a *appclient.AuthResponse) { a.ExpiresAt++ },
		func(a *appclient.AuthResponse) { a.BindRequest([]byte("different request")) },
		func(a *appclient.AuthResponse) { a.NegotiationKey = "AQ==" },
	} {
		copy := *r
		change(&copy)
		if check(&copy) == nil {
			t.Fatal("changed login accepted with a cached release proof")
		}
	}
	session, key := answerSession(t, r, dk)
	f.sealedRoundTrip(t, session, key)
}
