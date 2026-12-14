package ratlsboot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeEntrypoint plays the container entrypoint's half of the
// PCCS channel: it watches the request file and copies each
// requested value into the applied marker, as the entrypoint
// does after rewriting the QCNL configuration and restarting
// the AESM service.
func fakeEntrypoint(t *testing.T, p *pccsPublisher) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			if b, err := os.ReadFile(p.requestPath); err == nil {
				v := strings.TrimSpace(string(b))
				if cur, err := os.ReadFile(p.appliedPath); err != nil ||
					strings.TrimSpace(string(cur)) != v {
					_ = os.WriteFile(p.appliedPath, []byte(v+"\n"), 0o644)
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
}

func TestPCCSPublishConfirmedByEntrypoint(t *testing.T) {
	dir := t.TempDir()
	p := &pccsPublisher{
		requestPath: filepath.Join(dir, "pccs_url"),
		appliedPath: filepath.Join(dir, "pccs_url.applied"),
		timeout:     5 * time.Second,
	}
	fakeEntrypoint(t, p)
	const u = "https://pccs.example.test/sgx/certification/v4/"
	if !p.publish(context.Background(), u) {
		t.Fatal("publish was not confirmed although the entrypoint applied the value")
	}
	b, err := os.ReadFile(p.requestPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) != u {
		t.Fatalf("request file carries %q, want %q", strings.TrimSpace(string(b)), u)
	}
}

func TestPCCSPublishTimesOutWithoutEntrypoint(t *testing.T) {
	dir := t.TempDir()
	p := &pccsPublisher{
		requestPath: filepath.Join(dir, "pccs_url"),
		appliedPath: filepath.Join(dir, "pccs_url.applied"),
		timeout:     300 * time.Millisecond,
	}
	start := time.Now()
	if p.publish(context.Background(), "https://pccs.example.test/sgx/certification/v4/") {
		t.Fatal("publish reported confirmation with no entrypoint applying the value")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("publish waited %v, far beyond its timeout", elapsed)
	}
}

func TestPCCSURLInForcePrefersBootstrapOverDefault(t *testing.T) {
	b := &Boot{params: Params{PCCSURL: "https://bootstrap.example.test/sgx/certification/v4/"}}
	u, ok := b.pccsURLInForce(context.Background())
	if !ok || u != b.params.PCCSURL {
		t.Fatalf("got (%q, %v), want the bootstrap value", u, ok)
	}
	b2 := &Boot{}
	u, ok = b2.pccsURLInForce(context.Background())
	if !ok || u != DefaultPCCSURL {
		t.Fatalf("got (%q, %v), want the baked-in default", u, ok)
	}
}
