// Package appclient provides the app client side of session
// establishment with a framework host: obtaining an ID token bound
// to a freshly generated session negotiation key (of any group
// of the negotiation menu), and
// verifying the host's attestation binding on the /auth response
// before the session is used. It is shared by the test and
// benchmark tools; a production app client performs exactly the
// same steps.
package appclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/releaseproof"
	"github.com/rqlite/rqlite/v10/releaseproof/wire"
)

// KeyBindingNonce computes the nonce that binds a session
// negotiation key to an ID token: the
// base64url encoding (no padding) of the SHA-256 hash of the
// key bytes. The binding is over the key bytes, the same for
// every negotiation group. The client places this value in the OAuth
// flow, the provider signs it into the token, and the host
// checks the submitted key against it.
func KeyBindingNonce(encapsulationKey []byte) string {
	h := sha256.Sum256(encapsulationKey)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// FetchBoundToken asks a token endpoint for an ID token carrying
// the key binding for the given encapsulation key. In production
// the token comes from the OAuth provider's flow, which echoes the
// nonce the client supplied; the test minter (tools/e2e-jwks)
// takes it as the "nonce" query parameter of its /token endpoint.
func FetchBoundToken(ctx context.Context, client *http.Client, mintURL string, encapsulationKey []byte) (string, error) {
	u := mintURL + "?nonce=" + KeyBindingNonce(encapsulationKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch bound token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("fetch bound token: %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// PubkeyLogin is a client's public-key login credential: a
// login key pair whose public key is registered in the registry
// contract (under the key's SHA-256 hash) for a deployment
// without an OAuth provider. The private key never leaves the
// client; a login presents the public key and proves possession
// of the private key by signing the gateway's one-time
// challenge. The session the login establishes is held under
// the key's identity handle, appgw.LoginUserID of the public
// key.
type PubkeyLogin struct {
	// KeyType is the key's type, under its TLS-style name
	// (appgw.LoginKeyType*).
	KeyType string
	// PublicKey is the login public key in its type's canonical
	// byte form: the bytes the registration's hash is taken over
	// and the bytes a login presents.
	PublicKey []byte
	sign      func(message []byte) ([]byte, error)
}

// NewEd25519PubkeyLogin builds the credential for an Ed25519
// login key.
func NewEd25519PubkeyLogin(key ed25519.PrivateKey) *PubkeyLogin {
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeEd25519,
		PublicKey: key.Public().(ed25519.PublicKey),
		sign: func(message []byte) ([]byte, error) {
			return ed25519.Sign(key, message), nil
		},
	}
}

// NewECDSAP256PubkeyLogin builds the credential for an ECDSA
// P-256 login key. The public key's canonical form is the
// uncompressed SEC 1 point encoding; signatures are ASN.1 DER
// over the message's SHA-256 digest, the gateway's form.
func NewECDSAP256PubkeyLogin(key *ecdsa.PrivateKey) *PubkeyLogin {
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeECDSAP256,
		PublicKey: elliptic.Marshal(elliptic.P256(), key.X, key.Y),
		sign: func(message []byte) ([]byte, error) {
			digest := sha256.Sum256(message)
			return ecdsa.SignASN1(rand.Reader, key, digest[:])
		},
	}
}

// NewECDSAP384PubkeyLogin builds the credential for an ECDSA
// P-384 login key. The public key's canonical form is the
// uncompressed SEC 1 point encoding; signatures are ASN.1 DER
// over the message's SHA-384 digest, the gateway's form.
func NewECDSAP384PubkeyLogin(key *ecdsa.PrivateKey) *PubkeyLogin {
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeECDSAP384,
		PublicKey: elliptic.Marshal(elliptic.P384(), key.X, key.Y),
		sign: func(message []byte) ([]byte, error) {
			digest := sha512.Sum384(message)
			return ecdsa.SignASN1(rand.Reader, key, digest[:])
		},
	}
}

// NewECDSAP521PubkeyLogin builds the credential for an ECDSA
// P-521 login key. The public key's canonical form is the
// uncompressed SEC 1 point encoding; signatures are ASN.1 DER
// over the message's SHA-512 digest, the gateway's form.
func NewECDSAP521PubkeyLogin(key *ecdsa.PrivateKey) *PubkeyLogin {
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeECDSAP521,
		PublicKey: elliptic.Marshal(elliptic.P521(), key.X, key.Y),
		sign: func(message []byte) ([]byte, error) {
			digest := sha512.Sum512(message)
			return ecdsa.SignASN1(rand.Reader, key, digest[:])
		},
	}
}

// NewECDSASecp256k1PubkeyLogin builds the credential for an
// ECDSA secp256k1 login key in its plain form
// (appgw.LoginKeyTypeECDSAK1). The public key's canonical form
// is the SubjectPublicKeyInfo the gateway's own parser reads
// (appgw.MarshalSecp256k1PublicKey); signatures are ASN.1 DER
// over the message's SHA-256 digest, the form the menu's other
// ECDSA types carry.
func NewECDSASecp256k1PubkeyLogin(key *secp256k1.PrivateKey) (*PubkeyLogin, error) {
	pubKey, err := appgw.MarshalSecp256k1PublicKey(key.PubKey())
	if err != nil {
		return nil, err
	}
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeECDSAK1,
		PublicKey: pubKey,
		sign: func(message []byte) ([]byte, error) {
			digest := sha256.Sum256(message)
			return k1ecdsa.Sign(key, digest[:]).Serialize(), nil
		},
	}, nil
}

// NewECDSASecp256k1PersonalSignPubkeyLogin builds the
// credential for an ECDSA secp256k1 login key in its Ethereum
// form (appgw.LoginKeyTypeECDSAK1Eth): the same key and the
// same canonical public key bytes as the plain form, with
// personal_sign signatures (EIP-191) over the login message:
// the recoverable 65-byte r, s, v form under the EIP-191
// digest (appgw.EthPersonalSignDigest), the recovery value
// last, as Ethereum carries it.
func NewECDSASecp256k1PersonalSignPubkeyLogin(key *secp256k1.PrivateKey) (*PubkeyLogin, error) {
	pubKey, err := appgw.MarshalSecp256k1PublicKey(key.PubKey())
	if err != nil {
		return nil, err
	}
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeECDSAK1Eth,
		PublicKey: pubKey,
		sign: func(message []byte) ([]byte, error) {
			compact := k1ecdsa.SignCompact(key, appgw.EthPersonalSignDigest(message), false)
			sig := make([]byte, 0, 65)
			sig = append(sig, compact[1:]...)
			sig = append(sig, compact[0])
			return sig, nil
		},
	}, nil
}

// NewEd448PubkeyLogin builds the credential for an Ed448 login
// key.
func NewEd448PubkeyLogin(key ed448.PrivateKey) *PubkeyLogin {
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeEd448,
		PublicKey: key.Public().(ed448.PublicKey),
		sign: func(message []byte) ([]byte, error) {
			return ed448.Sign(key, message, ""), nil
		},
	}
}

// NewRSAPubkeyLogin builds the credential for an RSA login key
// under one of the RSA types (the appgw.LoginKeyTypeRSAPSS*
// and appgw.LoginKeyTypeRSAPKCS1* names). The type fixes both
// the public key's canonical form and the signature: under an
// rsa_pss_rsae_* or rsa_pkcs1_* type the key bytes are the
// ordinary SubjectPublicKeyInfo of the RSA key; under an
// rsa_pss_pss_* type they are the id-RSASSA-PSS
// SubjectPublicKeyInfo restricted to the type's hash
// (appgw.MarshalRSAPSSPublicKey). Signatures under an
// rsa_pss_* type are RSA-PSS over the type's digest with a
// salt length equal to the digest size, the form the TLS
// schemes prescribe; under an rsa_pkcs1_* type they are
// RSASSA-PKCS1-v1_5 over the type's digest.
func NewRSAPubkeyLogin(keyType string, key *rsa.PrivateKey) (*PubkeyLogin, error) {
	var hash crypto.Hash
	var pubKey []byte
	var err error
	switch keyType {
	case appgw.LoginKeyTypeRSAPSSRSAE256, appgw.LoginKeyTypeRSAPSSPSS256, appgw.LoginKeyTypeRSAPKCS1SHA256:
		hash = crypto.SHA256
	case appgw.LoginKeyTypeRSAPSSRSAE384, appgw.LoginKeyTypeRSAPSSPSS384, appgw.LoginKeyTypeRSAPKCS1SHA384:
		hash = crypto.SHA384
	case appgw.LoginKeyTypeRSAPSSRSAE512, appgw.LoginKeyTypeRSAPSSPSS512, appgw.LoginKeyTypeRSAPKCS1SHA512:
		hash = crypto.SHA512
	default:
		return nil, fmt.Errorf("key type %q is not an RSA login key type", keyType)
	}
	pkcs1 := keyType == appgw.LoginKeyTypeRSAPKCS1SHA256 ||
		keyType == appgw.LoginKeyTypeRSAPKCS1SHA384 ||
		keyType == appgw.LoginKeyTypeRSAPKCS1SHA512
	switch keyType {
	case appgw.LoginKeyTypeRSAPSSRSAE256, appgw.LoginKeyTypeRSAPSSRSAE384, appgw.LoginKeyTypeRSAPSSRSAE512,
		appgw.LoginKeyTypeRSAPKCS1SHA256, appgw.LoginKeyTypeRSAPKCS1SHA384, appgw.LoginKeyTypeRSAPKCS1SHA512:
		pubKey, err = x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return nil, err
		}
	default:
		pubKey, err = appgw.MarshalRSAPSSPublicKey(&key.PublicKey, hash)
		if err != nil {
			return nil, err
		}
	}
	return &PubkeyLogin{
		KeyType:   keyType,
		PublicKey: pubKey,
		sign: func(message []byte) ([]byte, error) {
			var digest []byte
			switch hash {
			case crypto.SHA256:
				h := sha256.Sum256(message)
				digest = h[:]
			case crypto.SHA384:
				h := sha512.Sum384(message)
				digest = h[:]
			case crypto.SHA512:
				h := sha512.Sum512(message)
				digest = h[:]
			}
			if pkcs1 {
				return rsa.SignPKCS1v15(rand.Reader, key, hash, digest)
			}
			return rsa.SignPSS(rand.Reader, key, hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
		},
	}, nil
}

// NewMLDSA65PubkeyLogin builds the credential for an ML-DSA-65
// login key.
func NewMLDSA65PubkeyLogin(key *mldsa.PrivateKey) *PubkeyLogin {
	pub := key.Public().(*mldsa.PublicKey)
	return &PubkeyLogin{
		KeyType:   appgw.LoginKeyTypeMLDSA65,
		PublicKey: pub.Bytes(),
		sign: func(message []byte) ([]byte, error) {
			return key.Sign(rand.Reader, message, nil)
		},
	}
}

// AuthenticatePubkey performs public-key login against the
// gateway at baseURL (the gateway's /auth address root): it
// fetches a one-time challenge, signs it with the login key,
// and submits the login — the public key, the signature, the
// declared session key-negotiation type (kemType, an
// appgw.KemType* name) and the encapsulation key of that type —
// returning the host's /auth response. The caller verifies the
// response with AuthResponse.Verify before using the session,
// exactly as for an OAuth login, with the expected user id
// appgw.LoginUserID of the login public key.
func AuthenticatePubkey(ctx context.Context, client *http.Client, baseURL string, login *PubkeyLogin, kemType string, encapsulationKey []byte) (*AuthResponse, error) {
	challenge, err := FetchLoginChallenge(ctx, client, baseURL)
	if err != nil {
		return nil, err
	}
	sig, err := login.sign(appgw.LoginMessage(challenge))
	if err != nil {
		return nil, fmt.Errorf("sign login challenge: %w", err)
	}
	reqBody, err := json.Marshal(map[string]any{
		"provider":  "pubkey",
		"publicKey": base64.StdEncoding.EncodeToString(login.PublicKey),
		"kemType":   kemType,
		"kemKey":    base64.StdEncoding.EncodeToString(encapsulationKey),
		"challenge": challenge,
		"signature": base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		return nil, err
	}
	return submitAuth(ctx, client, baseURL, "application/json", "public-key login", reqBody)
}

// AuthenticateJWT performs login by an externally issued JWT
// against the gateway at baseURL: it presents the token itself
// as the /auth body, the shape the gateway recognises as this
// form. The token is one the client obtained from its issuer
// before this call, in the flow the gateway's challenge orders:
// the client first took a one-time challenge from the gateway
// (FetchLoginChallenge), composed the login nonce from the
// declared session key-negotiation type, the encapsulation
// key of that type and the challenge
// (appgw.ComposeLoginNonce), carried the composition to the
// issuer as the nonce of its login there, and the issuer
// signed the composition into the token's nonce claim; the
// token declares its negotiation in the nonce and nowhere
// else. This function builds and signs nothing: the token
// arrives whole from the issuer, and presenting it is all
// that remains. The caller verifies the response with
// AuthResponse.Verify before using the session, with the
// expected user id the token's subject.
func AuthenticateJWT(ctx context.Context, client *http.Client, baseURL string, token string) (*AuthResponse, error) {
	return submitAuth(ctx, client, baseURL, "application/jwt", "JWT login", []byte(token))
}

// AuthenticateOAuth performs OAuth login against the gateway
// at baseURL: it submits the provider name, the ID token the
// client obtained from that provider and the encapsulation
// key of the flow's one negotiation type, the hybrid
// X25519MLKEM768 (appgw.GenerateHybridKey builds the pair). OAuth
// negotiation carries no declared type: the multi-type
// discipline of public-key login rests on registering the
// key with its types, OAuth registers no key, and there is
// nothing a declaration could be judged against, so the flow
// negotiates the one type it has always used and the request
// has no type field. The token must carry
// the key binding for the submitted key (KeyBindingNonce of
// the encapsulation key, placed in the OAuth flow before the
// token was issued): the gateway checks the submitted key
// against the token's signed nonce and refuses a key the
// token does not bind. The
// caller verifies the response with AuthResponse.Verify
// before using the session, with the expected user id the
// token's subject.
func AuthenticateOAuth(ctx context.Context, client *http.Client, baseURL string, provider, idToken string, encapsulationKey []byte) (*AuthResponse, error) {
	reqBody, err := json.Marshal(map[string]any{
		"provider": provider,
		"idToken":  idToken,
		"kemKey":   base64.StdEncoding.EncodeToString(encapsulationKey),
	})
	if err != nil {
		return nil, err
	}
	return submitAuth(ctx, client, baseURL, "application/json", "OAuth login", reqBody)
}

// submitAuth posts one login presentation to the gateway's
// /auth and returns the host's response: the tail every login
// presentation ends in, whatever form it took. Errors carry
// the presentation's own name (what the caller attempted).
func submitAuth(ctx context.Context, client *http.Client, baseURL string, contentType string, form string, body []byte) (*AuthResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", form, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s: %s: %s", form, resp.Status, strings.TrimSpace(string(raw)))
	}
	var out AuthResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s response: %w", form, err)
	}
	out.BindRequest(body)
	return &out, nil
}

// FetchLoginChallenge asks the gateway for a one-time login
// challenge. A public-key login signs it directly; a JWT
// login's client composes the login nonce from it (the
// declared negotiation type, the negotiation key and the
// challenge) and carries the composition to the token's
// issuer as the nonce of its login there, and the issuer
// signs the composition into the token's nonce claim.
func FetchLoginChallenge(ctx context.Context, client *http.Client, baseURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth/challenge", strings.NewReader("{}"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch login challenge: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("fetch login challenge: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("login challenge response: %w", err)
	}
	if out.Challenge == "" {
		return "", fmt.Errorf("login challenge response carries no challenge")
	}
	return out.Challenge, nil
}

// Sequencer issues the sequence numbers for one session's
// envelopes. Numbers start at 1 and are handed out atomically, so
// concurrent requests of the session never share one; the order
// in which requests arrive at the host does not matter, only that
// no number is used twice.
type Sequencer struct {
	next atomic.Uint64
}

// Next returns the session's next sequence number.
func (s *Sequencer) Next() uint64 { return s.next.Add(1) }

// SealRequest seals one request payload into the wire form of
// the session envelope under the given sequence number, bound to
// the request's method and target (path plus query): the
// envelope proves key possession for exactly this request, and
// the gateway refuses it for any other.
func SealRequest(key []byte, seq uint64, method, target string, payload []byte) ([]byte, error) {
	env, err := appgw.SealRequest(key, seq, method, target, payload)
	if err != nil {
		return nil, err
	}
	return appgw.EncodeEnvelope(env)
}

// OpenResponse decrypts a response envelope body and returns the
// plugin's status code and the response body. The response must
// carry the sequence of the request it answers; a response
// sealed under any other sequence is refused before decryption.
// The status comes from inside the authenticated payload, so it
// is the status the plugin produced, not one rewritten in
// transit.
func OpenResponse(key []byte, wantSeq uint64, body []byte) (int, []byte, error) {
	env, err := appgw.DecodeEnvelope(body)
	if err != nil {
		return 0, nil, fmt.Errorf("response is not an envelope: %w", err)
	}
	if env.Seq != wantSeq {
		return 0, nil, fmt.Errorf("response sequence %d does not match request sequence %d", env.Seq, wantSeq)
	}
	return appgw.OpenResponse(key, env)
}

// SealRequestStream returns a reader emitting the wire form
// of a streaming-mode request (see appgw.StreamHeader) whose
// plaintext is read from the given reader: the plaintext is
// sealed frame by frame as it is produced, bound to the
// request's sequence, method and target exactly as SealRequest
// binds a message envelope, and the stream's frames follow the
// source's own write pieces. The caller sends the returned
// reader as the request body and declares the mode with the
// appgw.StreamHeader header; a request sent without that header
// is judged a message-mode request and refused, and one sent
// with it but carrying a message envelope is refused the same
// way — the header and the body form must agree.
func SealRequestStream(key []byte, seq uint64, method, target string, plaintext io.Reader) (io.Reader, error) {
	return appgw.SealRequestStreamReader(plaintext, key, seq, method, target)
}

// OpenResponseStream opens a streaming-mode response body: it
// verifies the stream's preamble and first frame and returns
// the plugin's status code — carried inside the first frame's
// authenticated plaintext, as in the message mode — and a
// reader over the response plaintext. The reader releases each
// frame's plaintext as that frame arrives and verifies, so the
// caller reads the head of the response while the host is
// still producing its tail; a stream that ends before its
// final frame, or whose frames stop verifying, surfaces as a
// read error, never as a clean end of stream. The stream must
// answer the request with sequence wantSeq: a stream sealed
// for any other sequence is refused before its first frame is
// opened.
func OpenResponseStream(key []byte, wantSeq uint64, body io.Reader) (int, io.Reader, error) {
	seq, sr, err := appgw.OpenResponseStream(body, key)
	if err != nil {
		return 0, nil, fmt.Errorf("response is not a stream envelope: %w", err)
	}
	if seq != wantSeq {
		return 0, nil, fmt.Errorf("response sequence %d does not match request sequence %d", seq, wantSeq)
	}
	first, _, err := sr.ReadFrame()
	if err != nil {
		return 0, nil, fmt.Errorf("response stream does not open: %w", err)
	}
	if len(first) < 2 {
		return 0, nil, fmt.Errorf("appgw: response payload of %d bytes carries no status code", len(first))
	}
	status := int(binary.BigEndian.Uint16(first[:2]))
	return status, &streamBodyReader{head: first[2:], rest: sr}, nil
}

// streamBodyReader serves the remainder of a response stream's
// first frame, then the stream itself.
type streamBodyReader struct {
	head []byte
	rest *appgw.StreamReader
}

func (r *streamBodyReader) Read(p []byte) (int, error) {
	if len(r.head) > 0 {
		n := copy(p, r.head)
		r.head = r.head[n:]
		return n, nil
	}
	return r.rest.Read(p)
}

// AuthResponse is the framework host's /auth response.
type AuthResponse struct {
	SessionID string `json:"sessionId"`
	// NegotiationKey is the node's answer to the negotiation
	// key this login submitted: the node's ephemeral
	// negotiation public key itself for the Diffie-Hellman
	// groups, the encapsulation ciphertext for ML-KEM and the
	// hybrid groups.
	NegotiationKey string `json:"negotiationKey"`
	ExpiresAt      int64  `json:"expiresAt"`
	UserID         string `json:"userId"`
	// Attestation is the bare hardware attestation for the
	// exchange: a DCAP quote, base64 wrapped, no certificate
	// carrier. Release mode also covers the request and session.
	Attestation string `json:"attestation"`
	requestHash [32]byte
}

// BindRequest records the exact bytes the client sent. The Authenticate
// helpers call this automatically. A manually decoded response must use
// the locally retained body, never a value supplied by the host.
func (r *AuthResponse) BindRequest(body []byte) {
	r.requestHash = [32]byte{}
	if len(body) > 0 {
		r.requestHash = sha256.Sum256(body)
	}
}

// VerifyRelease requires hardware attestation and an independently pinned
// certificate for the attested measurement. Use a fresh negotiation key
// for each login. A proof failure is terminal for this session.
func (r *AuthResponse) VerifyRelease(ctx context.Context, gate *releaseproof.Gate, collateralURL string, expected []string, wantUserID string, policy *ratls.TCBPolicy) error {
	if gate == nil || r.requestHash == [32]byte{} {
		return fmt.Errorf("release verification requires trust and a local login request")
	}
	if wire.Required() && gate.PinHash() != wire.PinHash(wire.Pins()) {
		return fmt.Errorf("release trust differs from the client build")
	}
	if policy != nil && policy.AllowDebug {
		return fmt.Errorf("release verification requires production enclaves")
	}
	return r.verify(ctx, gate, nil, collateralURL, expected, wantUserID, policy)
}

// Verify checks the response's attestation binding, in full:
//
//  1. the carried attestation is a bare DCAP quote whose
//     signature chain verifies and anchors at the Intel SGX
//     Root CA (in tests, at the software authority's root,
//     accepted through the verifier's anchor hook when
//     extraRootPEM names it), whose enclave attributes are
//     acceptable, and whose DCAP collateral, fetched from the
//     PCS endpoint at collateralURL (the default Intel PCS
//     endpoint when empty) and evaluated in full, passes
//     (ratls.Verifier.VerifyQuote). The platform TCB policy the
//     collateral is evaluated against is the embedding app's
//     own deployment configuration, supplied as policy (the
//     same policy value the deployment's nodes take from the
//     registry contract's ratls.config.tcbPolicy entry or its
//     bootstrap value); a nil policy applies the verifier's
//     strict default, which accepts only fully up to date
//     platforms;
//  2. the quote's measurement is in the expected set;
//  3. the quote's report data is the SHA-512 hash of the
//     response's negotiation key bytes: the proof was issued
//     for exactly the negotiation key this response carries,
//     so a negotiation key substituted on the way fails here;
//  4. the authenticated user id is the expected one.
//
// Any failure means the response did not provably come from the
// attested TEE the client intended to talk to, and the session
// must be refused. Later traffic needs no such check: only the
// TEE knows the session password, so traffic that decrypts under
// it is thereby proven to come from the TEE (and the reverse for
// requests).
func (r *AuthResponse) Verify(extraRootPEM []byte, collateralURL string, expected []string, wantUserID string, policy *ratls.TCBPolicy) error {
	if wire.Required() {
		return fmt.Errorf("release proof required: use VerifyRelease or FingerprintCache.Verify")
	}
	return r.verify(context.Background(), nil, extraRootPEM, collateralURL, expected, wantUserID, policy)
}

func (r *AuthResponse) verify(ctx context.Context, gate *releaseproof.Gate, extraRootPEM []byte, collateralURL string, expected []string, wantUserID string, policy *ratls.TCBPolicy) error {
	quoteRaw, err := base64.StdEncoding.DecodeString(r.Attestation)
	if err != nil {
		return fmt.Errorf("attestation is not base64: %w", err)
	}
	negotiationKey, err := base64.StdEncoding.DecodeString(r.NegotiationKey)
	if err != nil {
		return fmt.Errorf("negotiation key is not base64: %w", err)
	}
	v := &ratls.Verifier{Collateral: ratls.NewHTTPCollateralProvider(collateralURL)}
	if policy != nil {
		v.Policy = func() (ratls.TCBPolicy, bool) { return *policy, true }
	}
	if len(extraRootPEM) > 0 {
		block, _ := pem.Decode(extraRootPEM)
		if block == nil {
			return fmt.Errorf("extra root is not PEM")
		}
		rootCert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("parse extra root: %w", err)
		}
		v.AnchorHook = func() *x509.Certificate { return rootCert }
	}
	q, err := v.VerifyQuote(quoteRaw)
	if err != nil {
		return fmt.Errorf("host attestation: %w", err)
	}
	if len(expected) == 0 {
		return fmt.Errorf("no expected host measurements configured")
	}
	known := false
	for _, s := range expected {
		want, err := registry.ParseMeasurement(s)
		if err != nil {
			return fmt.Errorf("expected measurement: %w", err)
		}
		if want == q.MRENCLAVE {
			known = true
			break
		}
	}
	if !known {
		return &fingerprintMismatchError{m: q.MRENCLAVE}
	}
	reportData := sha512.Sum512(negotiationKey)
	if gate != nil {
		if len(negotiationKey) == 0 || r.SessionID == "" || r.UserID == "" || r.ExpiresAt <= time.Now().Unix() {
			return fmt.Errorf("incomplete or expired release session")
		}
		reportData = wire.ReportData(gate.PinHash(), r.requestHash, negotiationKey, r.SessionID, r.UserID, r.ExpiresAt)
	}
	if q.ReportData != reportData {
		return fmt.Errorf("attestation report data does not bind the response's negotiation key")
	}
	if wantUserID != "" && r.UserID != wantUserID {
		return fmt.Errorf("host authenticated user %q, want %q", r.UserID, wantUserID)
	}
	if gate != nil {
		return gate.Verify(ctx, q.MRENCLAVE)
	}
	return nil
}
