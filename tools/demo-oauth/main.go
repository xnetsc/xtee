// Command demo-oauth is the demo deployment's own OAuth
// server. It is a demo component, not a test helper: in the
// hardware demo (docker/demo-pack.sh, docker/demo-run.sh) it
// plays the OAuth provider role for real, on the demo machine,
// and nothing in that deployment's sign-in flow goes to an
// external provider.
//
// It is an OpenID Connect implicit-flow provider with one
// registered client and a set of demo accounts, all stated on
// its pages and in its startup output:
//
//   - GET /authorize renders a real authorization page: it
//     shows the requesting client id, the requested scope and
//     the demo accounts, and only a person clicking "Sign in
//     and authorize" on that page (choosing the account to
//     sign in as) submits the approval. There is no
//     auto-approval path: a bare /authorize request never
//     issues a token.
//   - The approval (POST /authorize/confirm) answers with the
//     implicit flow's 302 redirect to the client's
//     redirect_uri, carrying a freshly minted, nonce-bound ID
//     token in the fragment. Declining redirects with
//     error=access_denied instead.
//   - GET /jwks.json publishes the signing key set, and
//     GET /token?nonce=... mints a token bound to the given
//     nonce for the first demo account, for non-browser app
//     clients (the reference app client drives /auth the same
//     way a production app client does).
//
// Tokens are PS256 JWTs whose issuer (iss) is this server's
// own identifier: the service address it is started with,
// never an external provider's name. The audience is always
// the registered client id; an authorization request naming
// any other client id is refused. The nonce claim, when the
// flow carries one, is signed into the token unchanged: that
// is how the framework binds a token to the exact combined
// (X25519MLKEM768) encapsulation key the app client submits
// to /auth (the client places the key's SHA-256 hash in the
// nonce).
//
// Usage:
//
//	demo-oauth <listen-addr> <issuer> <client-id>
//
// <issuer> is this server's own service address (for the demo
// deployment, its container address on the demo network); it
// is the iss of every token and the value the node's OAuth
// configuration expects for the demo provider.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// demoAccounts are the accounts the authorization page offers.
// They are demo accounts: the page names them as such, and
// choosing one is the sign-in. The first is the account the
// /token endpoint mints for.
var demoAccounts = []string{"demo-user", "demo-operator"}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type server struct {
	issuer   string
	display  string
	clientID string
	key      *rsa.PrivateKey
	kid      string
	jwks     map[string]any
}

func (s *server) mint(subject, nonce string) string {
	claims := map[string]any{
		"iss": s.issuer,
		"aud": s.clientID,
		"sub": subject,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	header := b64([]byte(`{"alg":"PS256","kid":"` + s.kid + `","typ":"JWT"}`))
	payloadRaw, _ := json.Marshal(claims)
	input := header + "." + b64(payloadRaw)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, s.key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		panic(err)
	}
	return input + "." + b64(sig)
}

func (s *server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(s.jwks)
}

func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprintln(w, s.mint(demoAccounts[0], r.URL.Query().Get("nonce")))
}

// authorizeParams validates the parameters an authorization
// request and its confirmation share. It returns a problem
// string, empty when the parameters are acceptable.
func (s *server) authorizeProblem(q url.Values) string {
	if rt := q.Get("response_type"); rt != "" && rt != "id_token" {
		return "unsupported response_type " + rt
	}
	if cid := q.Get("client_id"); cid != s.clientID {
		return "unregistered client_id " + cid
	}
	if q.Get("redirect_uri") == "" {
		return "missing redirect_uri"
	}
	return ""
}

func redirectWith(redirectURI string, frag url.Values) string {
	sep := "#"
	if strings.Contains(redirectURI, "#") {
		sep = "&"
	}
	return redirectURI + sep + frag.Encode()
}

func (s *server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if problem := s.authorizeProblem(q); problem != "" {
		http.Error(w, problem, http.StatusBadRequest)
		return
	}
	scope := q.Get("scope")
	if scope == "" {
		scope = "openid"
	}
	hidden := ""
	for _, name := range []string{"response_type", "client_id", "redirect_uri", "scope", "nonce", "state"} {
		hidden += fmt.Sprintf("<input type=\"hidden\" name=%q value=%q>", name, q.Get(name))
	}
	scopes := ""
	for _, sc := range strings.Fields(scope) {
		label := sc
		if sc == "openid" {
			label = "Confirm your identity (openid)"
		}
		scopes += fmt.Sprintf("<li>%s</li>", html.EscapeString(label))
	}
	accountRows := ""
	for i, a := range demoAccounts {
		initial := "U"
		if i == 1 {
			initial = "O"
		}
		checked := ""
		if i == 0 {
			checked = " checked"
		}
		accountRows += fmt.Sprintf("<label class=\"acct\"><input type=\"radio\" name=\"subject\" value=%q%s><span class=\"avatar\">%s</span><span class=\"who\">%s<span class=\"sub\">demo account</span></span></label>", a, checked, initial, html.EscapeString(a))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign in — xtee demo OAuth server</title>
<style>
  body { font-family: Arial, sans-serif; background: #f0f2f5; margin: 0; padding: 3em 1em; color: #1f1f1f; }
  .card { max-width: 28em; margin: 0 auto; background: #fff; border: 1px solid #dadce0; border-radius: 1.2em; padding: 2.2em 2.4em 1.6em; }
  .mark { width: 3em; height: 3em; border-radius: 50%%; background: #1a73e8; color: #fff; font-size: 1.5em; font-weight: 700; display: flex; align-items: center; justify-content: center; margin: 0 auto; }
  .brand { text-align: center; font-size: 1.3em; margin-top: .3em; }
  h1 { text-align: center; font-weight: 400; font-size: 1.5em; margin: .6em 0 .2em; }
  .to { text-align: center; color: #444; margin: 0 0 1.4em; }
  .choose { font-size: .9em; color: #444; margin: 0 0 .4em; }
  .acct { display: flex; align-items: center; gap: .8em; padding: .6em .4em; border-top: 1px solid #e8eaed; cursor: pointer; }
  .acct:hover { background: #f6faff; }
  .acct input { accent-color: #1a73e8; }
  .avatar { width: 2em; height: 2em; border-radius: 50%%; background: #7b5ea7; color: #fff; display: flex; align-items: center; justify-content: center; font-weight: 700; flex: none; }
  .who { display: flex; flex-direction: column; }
  .sub { font-size: .8em; color: #666; }
  .wants { background: #f8f9fa; border-radius: .6em; padding: .8em 1em; margin: 1.2em 0; font-size: .92em; }
  .wants ul { margin: .3em 0 0; padding-left: 1.2em; }
  .btns { display: flex; justify-content: space-between; margin-top: 1.6em; }
  button { font-size: .95em; border-radius: 2em; padding: .55em 1.5em; cursor: pointer; }
  .allow { background: #1a73e8; color: #fff; border: 1px solid #1a73e8; }
  .cancel { background: #fff; color: #1a73e8; border: 1px solid #dadce0; }
  .fine { font-size: .78em; color: #666; text-align: center; margin-top: 1.6em; line-height: 1.5; }
</style></head>
<body>
<div class="card">
  <div class="mark">x</div>
  <div class="brand">xtee</div>
  <h1>Sign in</h1>
  <p class="to">to continue to <b>%s</b></p>
  <form method="POST" action="/authorize/confirm">
%s
  <p class="choose">Choose an account</p>
%s
  <div class="wants"><b>%s</b> will receive:
    <ul>%s</ul>
  </div>
  <div class="btns">
    <button type="submit" class="cancel" name="decision" value="deny">Cancel</button>
    <button type="submit" class="allow" name="decision" value="approve">Allow</button>
  </div>
  </form>
  <p class="fine">This is the demo deployment's own sign-in service
  (%s). It is not Google or any other provider; it only looks
  familiar. Nothing is issued until you choose Allow.<br>
  You will return to <code>%s</code>.</p>
</div>
</body>
</html>`,
		html.EscapeString(s.clientID),
		hidden, accountRows,
		html.EscapeString(s.clientID), scopes,
		html.EscapeString(s.display), html.EscapeString(q.Get("redirect_uri")))
}

func (s *server) handleAuthorizeConfirm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "malformed form", http.StatusBadRequest)
		return
	}
	q := r.Form
	if problem := s.authorizeProblem(q); problem != "" {
		http.Error(w, problem, http.StatusBadRequest)
		return
	}
	subject := q.Get("subject")
	known := false
	for _, a := range demoAccounts {
		if subject == a {
			known = true
		}
	}
	if !known {
		http.Error(w, "unknown demo account "+subject, http.StatusBadRequest)
		return
	}
	frag := url.Values{}
	if q.Get("decision") == "approve" {
		frag.Set("id_token", s.mint(subject, q.Get("nonce")))
	} else {
		frag.Set("error", "access_denied")
	}
	if st := q.Get("state"); st != "" {
		frag.Set("state", st)
	}
	w.Header().Set("Location", redirectWith(q.Get("redirect_uri"), frag))
	w.WriteHeader(http.StatusFound)
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>xtee demo OAuth server</title></head>
<body>
<h1>xtee demo OAuth server</h1>
<p>The demo deployment's own OAuth server. Service address: <code>%s</code>.
Registered client: <code>%s</code>. Demo accounts: %s.</p>
<p>Endpoints: <code>/authorize</code> (authorization page),
<code>/jwks.json</code> (signing keys), <code>/token</code> (token
minting for non-browser app clients).</p>
</body>
</html>`, html.EscapeString(s.display), html.EscapeString(s.clientID),
		html.EscapeString(strings.Join(demoAccounts, ", ")))
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: demo-oauth <listen-addr> <issuer> <client-id>")
		os.Exit(2)
	}
	addr, issuer, clientID := os.Args[1], os.Args[2], os.Args[3]
	// The address shown to people on the pages. It defaults
	// to the issuer; a deployment whose issuer is an internal
	// address sets DEMO_OAUTH_DISPLAY_ADDRESS to the public
	// one so the pages never show an internal address. It is
	// display only: tokens keep naming the issuer.
	display := os.Getenv("DEMO_OAUTH_DISPLAY_ADDRESS")
	if display == "" {
		display = issuer
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	// The key id names this exact key and no other: it is
	// derived from the key itself, so a restart (which
	// generates a fresh key) publishes a fresh kid, and a
	// verifier that cached the previous key set refetches on
	// the unknown kid instead of failing signatures against
	// a same-named different key.
	kidSum := sha256.Sum256(key.PublicKey.N.Bytes())
	kid := "demo-" + fmt.Sprintf("%x", kidSum[:4])
	s := &server{
		issuer:   issuer,
		display:  display,
		clientID: clientID,
		key:      key,
		kid:      kid,
		jwks: map[string]any{
			"keys": []map[string]any{{
				"kid": kid,
				"kty": "RSA",
				"n":   b64(key.PublicKey.N.Bytes()),
				"e":   b64(big.NewInt(int64(key.PublicKey.E)).Bytes()),
			}},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks.json", s.handleJWKS)
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("/authorize/confirm", s.handleAuthorizeConfirm)
	mux.HandleFunc("/", s.handleIndex)

	fmt.Printf("demo-oauth: listening on %s, issuer %s, client %s, demo accounts %s\n",
		addr, issuer, clientID, strings.Join(demoAccounts, ", "))
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, "demo-oauth:", err)
		os.Exit(1)
	}
}
