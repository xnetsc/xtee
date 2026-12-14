package ratlsboot

import (
	"context"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultPCCSURL is the PCCS URL baked into the delivered
// image's QCNL configuration: the Intel PCS certification API
// root, which the quote provider fetches the platform's PCK
// certificate chain from when a quote is generated. It is the
// value in force until a deployment's initial configuration or
// the contract names another (see Params.PCCSURL and
// registry.KeyPCCSURL). Three places hold this same value and
// must agree: this constant, the QCNL files the Dockerfile
// bakes into the image, and the container entrypoint's initial
// applied value.
const DefaultPCCSURL = "https://api.trustedservices.intel.com/sgx/certification/v4/"

// pccsApplyTimeout bounds one publish's wait for the container
// entrypoint to confirm it applied the published value. The
// wait exists so the identity issuance that follows a publish
// (at startup, and on the re-issuance a configuration change
// triggers) is generated against the new endpoint in the
// normal case, where the entrypoint applies the value within
// a second or two. It is a bound, not a gate: when it expires
// the node proceeds, and quotes keep using the previous
// endpoint until the entrypoint applies the new one.
const pccsApplyTimeout = 30 * time.Second

const pccsApplyPoll = 200 * time.Millisecond

// A pccsPublisher hands the PCCS URL in force to the container
// entrypoint, which owns the AESM service the quote provider
// runs inside. The quote provider reads its QCNL configuration
// only when the AESM service starts, so an adopted endpoint
// takes effect on the quote generation path only once the
// entrypoint has rewritten that configuration and restarted
// the service; the publisher is the node's half of that
// mechanism.
//
// The channel is a pair of files on a plain host mount the
// manifest adds for exactly this purpose (RATLS_PCCS_URL_FILE
// names the request file; the applied marker is the same path
// with ".applied" appended). The node writes the URL it has in
// force into the request file; the entrypoint watches the
// file, and when the value changes it rewrites the QCNL
// configuration, restarts the AESM service, and writes the
// applied value into the marker file. Trust flows one way:
// the value the node acts on always comes from its own adopted
// configuration, never from these files. The marker is only a
// status signal the node waits on; a forged or stale marker
// can make the node believe an endpoint was applied when it
// was not, and nothing worse — the quotes themselves keep
// being generated against whatever endpoint the AESM service
// is actually configured with, and every quote is verified by
// its consumers against the Intel trust anchor regardless of
// which endpoint the chain was fetched from.
//
// A nil publisher (the manifest named no request file: any
// run outside the delivered container form, where there is no
// AESM service to re-point) disables publishing entirely.
type pccsPublisher struct {
	requestPath string
	appliedPath string
	timeout     time.Duration
}

func pccsPublisherFromEnv() *pccsPublisher {
	f := os.Getenv("RATLS_PCCS_URL_FILE")
	if f == "" {
		return nil
	}
	return &pccsPublisher{
		requestPath: f,
		appliedPath: f + ".applied",
		timeout:     pccsApplyTimeout,
	}
}

// publish writes rawurl as the requested PCCS URL and waits
// for the entrypoint's applied marker to name the same URL,
// reporting whether the marker confirmed the application
// within the timeout. The write is a rename over the request
// file, so the entrypoint never reads a half-written value.
func (p *pccsPublisher) publish(ctx context.Context, rawurl string) bool {
	tmp, err := os.CreateTemp(filepath.Dir(p.requestPath), ".pccs-url-*")
	if err != nil {
		log.Printf("RA-TLS: writing the PCCS URL request file failed: %v; quote generation keeps the endpoint the AESM service is configured with", err)
		return false
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(rawurl + "\n"); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		log.Printf("RA-TLS: writing the PCCS URL request file failed: %v; quote generation keeps the endpoint the AESM service is configured with", err)
		return false
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		log.Printf("RA-TLS: writing the PCCS URL request file failed: %v; quote generation keeps the endpoint the AESM service is configured with", err)
		return false
	}
	if err := os.Rename(tmpName, p.requestPath); err != nil {
		os.Remove(tmpName)
		log.Printf("RA-TLS: publishing the PCCS URL to the container entrypoint failed: %v; quote generation keeps the endpoint the AESM service is configured with", err)
		return false
	}
	deadline := time.Now().Add(p.timeout)
	for {
		if b, err := os.ReadFile(p.appliedPath); err == nil &&
			strings.TrimSpace(string(b)) == rawurl {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(pccsApplyPoll):
		}
	}
}

// pccsEndpointText renders a PCCS URL for the log as scheme
// and host only, under the same rule as the registry's
// endpoint rendering: a URL may embed credentials, and the log
// carries the endpoint's identity, never its secrets.
func pccsEndpointText(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable endpoint)"
	}
	return u.Scheme + "://" + u.Host
}

// pccsURLInForce resolves the PCCS URL currently in force:
// the adopted contract entry when the follower has one, then
// the bootstrap value, then the baked-in default. The second
// result is false when the follower's read failed, in which
// case the caller keeps the value already in force rather than
// fall back to an earlier source on a transient error.
func (b *Boot) pccsURLInForce(ctx context.Context) (string, bool) {
	if b.follower != nil {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		u, ok, err := b.follower.PCCSURL(rctx)
		cancel()
		if err != nil {
			b.logSourceError("PCCS URL", err)
			return "", false
		}
		if ok {
			return u, true
		}
	}
	if b.params.PCCSURL != "" {
		return b.params.PCCSURL, true
	}
	return DefaultPCCSURL, true
}

// publishPCCS hands the PCCS URL in force to the container
// entrypoint whenever it differs from the value last handed
// over, and records the hand-over once the entrypoint confirms
// the application. A hand-over the entrypoint does not confirm
// in time is logged and retried on the next refresh round: the
// value recorded as in force is the confirmed one, so a slow
// or absent entrypoint never silently becomes the node's
// belief about which endpoint quotes are generated against.
func (b *Boot) publishPCCS(ctx context.Context) {
	if b.pccs == nil {
		return
	}
	u, ok := b.pccsURLInForce(ctx)
	if !ok || u == b.pccsInForce {
		return
	}
	if b.pccs.publish(ctx, u) {
		log.Printf("RA-TLS: PCCS URL for quote generation applied by the container entrypoint: %s; the PCK certificate chain is fetched from this endpoint from now on", pccsEndpointText(u))
		b.pccsInForce = u
		return
	}
	log.Printf("RA-TLS: PCCS URL %s published to the container entrypoint but not confirmed applied within %s; quotes keep using the previous endpoint until the entrypoint applies it", pccsEndpointText(u), b.pccs.timeout)
}
