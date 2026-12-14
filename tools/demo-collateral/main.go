// Command demo-collateral is the demo deployment's own
// collateral service: a small reverse proxy in front of the
// Intel PCS collateral endpoint that adds the CORS headers a
// browser needs. The demo page verifies the node's quote in
// the browser and must fetch the DCAP collateral documents
// (TCB info, QE identity, PCK chain and CRLs) to do it; the
// Intel endpoint serves those documents but sends no CORS
// headers, so a browser cannot fetch them from it directly.
// This service fetches nothing on its own initiative and
// stores nothing: it forwards each request to the Intel PCS
// endpoint unchanged, returns the answer with its status,
// headers and body unchanged, and adds the CORS headers so
// the demo page can read it. The headers are part of the
// answer, not decoration: two of the documents carry their
// issuer chain in a response header (TCB-Info-Issuer-Chain
// on the TCB info, SGX-Enclave-Identity-Issuer-Chain on the
// QE identity) instead of in the body, so a proxy that
// dropped headers would drop the chains, and the chains
// additionally have to be named in
// Access-Control-Expose-Headers before a page script may
// read them.
// It is part of the demo, not of the node: clients that are
// not browsers (the node itself, the Go app client) keep
// fetching collateral from the Intel endpoint directly.
//
// Usage: demo-collateral <listen-addr>
package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

const pcsBase = "https://api.trustedservices.intel.com"

// hopByHop names the response headers that belong to one
// transport hop and are never forwarded; Content-Length is
// the receiving side's own framing and is left to it as
// well. Every other header the Intel endpoint sends passes
// through, including the issuer-chain headers above.
var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Content-Length":      true,
}

func main() {
	if len(os.Args) != 2 {
		log.Fatalf("usage: demo-collateral <listen-addr>")
	}
	upstream := &http.Client{Timeout: 60 * time.Second}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		target := pcsBase + r.URL.RequestURI()
		upReq, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		resp, err := upstream.Do(upReq)
		if err != nil {
			log.Printf("demo-collateral: fetch %s failed: %v", target, err)
			http.Error(w, "collateral fetch failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for name, values := range resp.Header {
			if hopByHop[http.CanonicalHeaderKey(name)] {
				continue
			}
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.Header().Set("Access-Control-Expose-Headers",
			"TCB-Info-Issuer-Chain, SGX-Enclave-Identity-Issuer-Chain, SGX-PCK-Certificate-Issuer-Chain")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
	log.Printf("demo-collateral: serving the Intel PCS collateral endpoint with browser CORS headers on %s", os.Args[1])
	log.Fatal(http.ListenAndServe(os.Args[1], mux))
}
