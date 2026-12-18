package appgw

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Login by an externally issued JWT. The business flow: the
// client first takes a one-time challenge from this gateway,
// carries the challenge to another server (the issuer) as the
// nonce of its login there, and receives a JWT in which the
// issuer has signed the challenge into the token's nonce claim;
// the client then presents the JWT to /auth, and the gateway
// logs the client in under the token's subject. The challenge
// travels inside the token, bound by the issuer's signature: a
// challenge presented outside the token would bind to nothing,
// so this form accepts no challenge beside the token.
//
// The signing key is the issuer's: the issuer holds the
// private key, and the issuer's public key is what stands
// registered in the registry contract, under the SHA-256 hash
// of its canonical bytes, in the same registration a login key
// stands in (LoginKeySource). The token carries that public
// key in its jwk header parameter, in JWK form; the gateway
// reduces the JWK to the key's canonical bytes (the byte form
// the registration's hash is taken over, per key type), reads
// the registration under the hash, checks the token's alg
// against the registered type, and verifies the JWS signature
// under the key. Only with the signature verified are the
// claims judged: the nonce names a live challenge of this
// gateway and is consumed; the token is unexpired; and the
// session key negotiation the token declares (the kemType and
// kemKey claims, carrying the same facts the field form
// carries) stands in the registration's recorded list with the
// presented key of the declared type. The session is then
// established by the same completeAuth tail every login method
// ends in, held under the token's subject, with the token's
// issuer as its provider name and the verified claim set as
// its session details: the identity side is an OAuth login's
// handling of a token's claims, unchanged.

// jwkPublicKey is the JWK (RFC 7517) of an issuer's public
// key, the form the jwk header parameter of a login token
// carries. Only the public members are read; a token carrying
// private members gains nothing by them (they are ignored,
// never used).
type jwkPublicKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// canonicalKey reduces a JWK to the login key's canonical byte
// form (the form classifyLoginKey judges and the registration
// hash is taken over) and names the key's form, by which the
// token's alg declares a login key type (jwsDeclaredKeyType).
// The shapes mirror the canonical forms of pubkey.go: raw
// bytes for the OKP curves, the uncompressed SEC 1 point for
// the NIST curves, the SubjectPublicKeyInfo for secp256k1 and
// for RSA (an ordinary rsaEncryption key: a JWK carries no
// id-RSASSA-PSS key restriction, so an rsa_pss_pss_* key has
// no JWK form and cannot be presented in a token).
func (j *jwkPublicKey) canonicalKey() ([]byte, string, error) {
	switch j.Kty {
	case "OKP":
		x, err := b64urlDecode(j.X)
		if err != nil {
			return nil, "", fmt.Errorf("jwk x member is not base64url: %w", err)
		}
		switch j.Crv {
		case "Ed25519":
			if len(x) != ed25519.PublicKeySize {
				return nil, "", fmt.Errorf("Ed25519 public key is %d bytes, want %d", len(x), ed25519.PublicKeySize)
			}
			return x, "Ed25519", nil
		case "Ed448":
			if len(x) != ed448.PublicKeySize {
				return nil, "", fmt.Errorf("Ed448 public key is %d bytes, want %d", len(x), ed448.PublicKeySize)
			}
			return x, "Ed448", nil
		}
		return nil, "", fmt.Errorf("OKP curve %q is not a login key curve", j.Crv)
	case "EC":
		var curve elliptic.Curve
		var size int
		switch j.Crv {
		case "P-256":
			curve, size = elliptic.P256(), 32
		case "P-384":
			curve, size = elliptic.P384(), 48
		case "P-521":
			curve, size = elliptic.P521(), 66
		case "secp256k1":
			size = 32
		default:
			return nil, "", fmt.Errorf("EC curve %q is not a login key curve", j.Crv)
		}
		xBytes, err := b64urlDecode(j.X)
		if err != nil {
			return nil, "", fmt.Errorf("jwk x member is not base64url: %w", err)
		}
		yBytes, err := b64urlDecode(j.Y)
		if err != nil {
			return nil, "", fmt.Errorf("jwk y member is not base64url: %w", err)
		}
		if len(xBytes) != size || len(yBytes) != size {
			return nil, "", fmt.Errorf("EC coordinates are %d and %d bytes, want %d each for %s", len(xBytes), len(yBytes), size, j.Crv)
		}
		point := make([]byte, 0, 1+2*size)
		point = append(point, 0x04)
		point = append(point, xBytes...)
		point = append(point, yBytes...)
		if j.Crv == "secp256k1" {
			key, err := parseSecp256k1Point(point)
			if err != nil {
				return nil, "", err
			}
			canonical, err := MarshalSecp256k1PublicKey(key)
			if err != nil {
				return nil, "", err
			}
			return canonical, "secp256k1", nil
		}
		if !isECPoint(curve, point) {
			return nil, "", fmt.Errorf("EC point does not lie on %s", j.Crv)
		}
		return point, j.Crv, nil
	case "RSA":
		nBytes, err := b64urlDecode(j.N)
		if err != nil {
			return nil, "", fmt.Errorf("jwk n member is not base64url: %w", err)
		}
		eBytes, err := b64urlDecode(j.E)
		if err != nil {
			return nil, "", fmt.Errorf("jwk e member is not base64url: %w", err)
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if n.Sign() <= 0 || !eBig.IsInt64() || eBig.Int64() < 3 || eBig.Int64()%2 == 0 {
			return nil, "", fmt.Errorf("RSA public key parameters are not usable (modulus or exponent invalid)")
		}
		canonical, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: int(eBig.Int64())})
		if err != nil {
			return nil, "", err
		}
		return canonical, "RSA", nil
	}
	return nil, "", fmt.Errorf("jwk key type %q carries no login key", j.Kty)
}

// jwsDeclaredKeyType names the login key type a token declares
// by its alg (the JOSE algorithm identifier of RFC 7518 and
// RFC 8812) together with the form of the key its jwk carries.
// The empty string names no type: the pair declares nothing
// this gateway can judge, and the login is refused rather than
// guessed at. Two registered types have no entry by
// construction: ecdsa_secp256k1_personal_sign, whose signature
// is an EIP-191 wrapping of a message and not a JWS signature
// over a signing input at all, and mldsa65, for which JOSE has
// no standard algorithm identifier or key form (only drafts
// name them, and a draft does not make a standard). A key
// registered under either type logs in by the JSON field form,
// never by a token.
func jwsDeclaredKeyType(alg, form string) string {
	switch alg {
	case "EdDSA":
		switch form {
		case "Ed25519":
			return LoginKeyTypeEd25519
		case "Ed448":
			return LoginKeyTypeEd448
		}
	case "ES256":
		if form == "P-256" {
			return LoginKeyTypeECDSAP256
		}
	case "ES384":
		if form == "P-384" {
			return LoginKeyTypeECDSAP384
		}
	case "ES512":
		if form == "P-521" {
			return LoginKeyTypeECDSAP521
		}
	case "ES256K":
		if form == "secp256k1" {
			return LoginKeyTypeECDSAK1
		}
	case "PS256":
		if form == "RSA" {
			return LoginKeyTypeRSAPSSRSAE256
		}
	case "PS384":
		if form == "RSA" {
			return LoginKeyTypeRSAPSSRSAE384
		}
	case "PS512":
		if form == "RSA" {
			return LoginKeyTypeRSAPSSRSAE512
		}
	case "RS256":
		if form == "RSA" {
			return LoginKeyTypeRSAPKCS1SHA256
		}
	case "RS384":
		if form == "RSA" {
			return LoginKeyTypeRSAPKCS1SHA384
		}
	case "RS512":
		if form == "RSA" {
			return LoginKeyTypeRSAPKCS1SHA512
		}
	}
	return ""
}

// verifyLoginTokenSignature verifies a login token's JWS
// signature under the issuer's public key (in canonical form),
// judged under the registered key type: the signature covers
// the token's signing input (the encoded header and payload,
// joined by a dot) in the JOSE signature encoding of the
// type's algorithm. The encodings differ from the JSON field
// form's: an ECDSA signature is the fixed-width r and s
// concatenated, not ASN.1 DER; the EdDSA, RSA-PSS and
// PKCS#1 v1.5 constructions are the field form's own, over
// this input.
func verifyLoginTokenSignature(keyType string, pubKey, signingInput, signature []byte) error {
	switch keyType {
	case LoginKeyTypeEd25519:
		return verifyEd25519Login(pubKey, signingInput, signature)
	case LoginKeyTypeEd448:
		return verifyEd448Login(pubKey, signingInput, signature)
	case LoginKeyTypeECDSAP256:
		return verifyJWSECDSA(pubKey, elliptic.P256(), sha256Digest, 32, signingInput, signature)
	case LoginKeyTypeECDSAP384:
		return verifyJWSECDSA(pubKey, elliptic.P384(), sha384Digest, 48, signingInput, signature)
	case LoginKeyTypeECDSAP521:
		return verifyJWSECDSA(pubKey, elliptic.P521(), sha512Digest, 66, signingInput, signature)
	case LoginKeyTypeECDSAK1:
		key, err := parseSecp256k1LoginKey(pubKey)
		if err != nil {
			return err
		}
		if len(signature) != 64 {
			return fmt.Errorf("JWS secp256k1 signature is %d bytes, want 64 (r, s)", len(signature))
		}
		var rBytes, sBytes [32]byte
		copy(rBytes[:], signature[:32])
		copy(sBytes[:], signature[32:])
		var r, s secp256k1.ModNScalar
		if r.SetBytes(&rBytes) != 0 || s.SetBytes(&sBytes) != 0 {
			return fmt.Errorf("secp256k1 signature values are out of range")
		}
		digest := sha256Digest(signingInput)
		if !k1ecdsa.NewSignature(&r, &s).Verify(digest, key) {
			return fmt.Errorf("secp256k1 signature does not verify")
		}
		return nil
	case LoginKeyTypeRSAPSSRSAE256:
		return verifyJWSRSAPSS(pubKey, signingInput, signature, crypto.SHA256, sha256Digest)
	case LoginKeyTypeRSAPSSRSAE384:
		return verifyJWSRSAPSS(pubKey, signingInput, signature, crypto.SHA384, sha384Digest)
	case LoginKeyTypeRSAPSSRSAE512:
		return verifyJWSRSAPSS(pubKey, signingInput, signature, crypto.SHA512, sha512Digest)
	case LoginKeyTypeRSAPKCS1SHA256:
		return verifyJWSPKCS1v15(pubKey, signingInput, signature, crypto.SHA256, sha256Digest)
	case LoginKeyTypeRSAPKCS1SHA384:
		return verifyJWSPKCS1v15(pubKey, signingInput, signature, crypto.SHA384, sha384Digest)
	case LoginKeyTypeRSAPKCS1SHA512:
		return verifyJWSPKCS1v15(pubKey, signingInput, signature, crypto.SHA512, sha512Digest)
	}
	return fmt.Errorf("registered key type %q cannot sign a login token", keyType)
}

// verifyJWSECDSA verifies a JWS ECDSA signature: the
// fixed-width r and s values concatenated, over the digest of
// the signing input.
func verifyJWSECDSA(pubKey []byte, curve elliptic.Curve, digestOf func([]byte) []byte, coordSize int, signingInput, signature []byte) error {
	if len(signature) != 2*coordSize {
		return fmt.Errorf("JWS ECDSA signature is %d bytes, want %d (r, s)", len(signature), 2*coordSize)
	}
	x, y := elliptic.Unmarshal(curve, pubKey)
	if x == nil {
		return fmt.Errorf("public key is not an uncompressed %s point", curve.Params().Name)
	}
	r := new(big.Int).SetBytes(signature[:coordSize])
	s := new(big.Int).SetBytes(signature[coordSize:])
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digestOf(signingInput), r, s) {
		return fmt.Errorf("ECDSA %s signature does not verify", curve.Params().Name)
	}
	return nil
}

// verifyJWSRSAPSS verifies a JWS RSA-PSS signature under an
// rsaEncryption key: RSA-PSS over the digest of the signing
// input with a salt length equal to the digest size, the form
// the product's RSA types prescribe.
func verifyJWSRSAPSS(pubKey, signingInput, signature []byte, hash crypto.Hash, digestOf func([]byte) []byte) error {
	key, family, err := parseRSALoginKey(pubKey)
	if err != nil {
		return err
	}
	if family != rsaFamilyRSAE {
		return fmt.Errorf("public key is an %s key, not an %s key", rsaFamilyName(family), rsaFamilyName(rsaFamilyRSAE))
	}
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}
	if err := rsa.VerifyPSS(key, hash, digestOf(signingInput), signature, opts); err != nil {
		return fmt.Errorf("RSA-PSS signature does not verify: %w", err)
	}
	return nil
}

// verifyJWSPKCS1v15 verifies a JWS RSASSA-PKCS1-v1_5
// signature under an rsaEncryption key: PKCS#1 v1.5 over the
// digest of the signing input. The issuers of the tokens this
// path verifies sign with the scheme their own systems use,
// and RS256 with its siblings is the scheme real issuers
// sign with; the menu carries it here exactly as it carries
// it on the field form (see pubkey.go).
func verifyJWSPKCS1v15(pubKey, signingInput, signature []byte, hash crypto.Hash, digestOf func([]byte) []byte) error {
	key, family, err := parseRSALoginKey(pubKey)
	if err != nil {
		return err
	}
	if family != rsaFamilyRSAE {
		return fmt.Errorf("public key is an %s key, not an %s key", rsaFamilyName(family), rsaFamilyName(rsaFamilyRSAE))
	}
	if err := rsa.VerifyPKCS1v15(key, hash, digestOf(signingInput), signature); err != nil {
		return fmt.Errorf("RSA PKCS#1 v1.5 signature does not verify: %w", err)
	}
	return nil
}

// loginToken is a presented login token reduced to its parts:
// the header's alg and issuer key, the claim set, and the
// signature with the signing input it covers.
type loginToken struct {
	alg          string
	pubKey       []byte
	declaredType string
	claims       map[string]any
	signingInput string
	signature    []byte
}

// parseLoginToken parses a JWS compact serialization into its
// parts. It verifies nothing: the parse only reduces the
// presentation to the facts the login flow then judges. A body
// that does not parse as this structure is a bad request.
func parseLoginToken(body string) (*loginToken, error) {
	parts := strings.Split(body, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("a login token is a JWS compact serialization of three parts, this body has %d", len(parts))
	}
	headerRaw, err := b64urlDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("login token header is not base64url: %w", err)
	}
	var header struct {
		Alg string          `json:"alg"`
		JWK json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return nil, fmt.Errorf("login token header is not a JSON object: %w", err)
	}
	if header.Alg == "" {
		return nil, fmt.Errorf("login token header carries no alg")
	}
	if len(header.JWK) == 0 {
		return nil, fmt.Errorf("login token header carries no jwk")
	}
	var jwk jwkPublicKey
	if err := json.Unmarshal(header.JWK, &jwk); err != nil {
		return nil, fmt.Errorf("login token jwk is not a JWK object: %w", err)
	}
	pubKey, form, err := jwk.canonicalKey()
	if err != nil {
		return nil, err
	}
	payloadRaw, err := b64urlDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("login token payload is not base64url: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return nil, fmt.Errorf("login token payload is not a JSON object: %w", err)
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("login token signature is not base64url: %w", err)
	}
	return &loginToken{
		alg:          header.Alg,
		pubKey:       pubKey,
		declaredType: jwsDeclaredKeyType(header.Alg, form),
		claims:       claims,
		signingInput: parts[0] + "." + parts[1],
		signature:    signature,
	}, nil
}

// handleJWTAuth performs login by an externally issued JWT,
// presented to /auth as the raw token (a JWS compact
// serialization), the shape handleAuth routes here. The checks
// run in their fixed order: the issuer key against its
// registration (the registration stands under the key's hash;
// the key's actual type is the registered type; the type the
// token declares by its alg is the registered type), then the
// signature under that key, and only then the claims (the
// nonce consumed as the live challenge it names, the token
// unexpired, the declared negotiation standing in the
// registration's list with a key of its type). Any check that
// fails ends the login: no session is created.
func (s *Server) handleJWTAuth(w http.ResponseWriter, r *http.Request, body []byte) {
	authFail := func(err error) {
		log.Printf("appgw: authentication failed (provider jwt, client %s): %v", r.RemoteAddr, err)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
	}
	if s.LoginKeys == nil {
		authFail(fmt.Errorf("JWT login is not enabled on this deployment: no login key registration source is configured"))
		return
	}
	token, err := parseLoginToken(string(body))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	keyHash := sha256.Sum256(token.pubKey)
	keyType, kemTypes, found, err := s.LoginKeys.LoginKey(r.Context(), keyHash)
	if err != nil {
		log.Printf("appgw: looking up the login key registration under hash %x failed: %v; refusing the login", keyHash, err)
		http.Error(w, "login key lookup failed", http.StatusInternalServerError)
		return
	}
	if !found {
		authFail(fmt.Errorf("no login key is registered under the token key's hash %x", keyHash))
		return
	}
	actualTypes, determinable := classifyLoginKey(token.pubKey)
	if !determinable {
		authFail(fmt.Errorf("the registered key type under hash %x is %q, but the token key's type cannot be determined: it matches no supported key type's byte shape", keyHash, keyType))
		return
	}
	if !contains(actualTypes, keyType) {
		authFail(fmt.Errorf("the registered key type under hash %x is %q, but the token key is actually %s", keyHash, keyType, describeLoginKeyTypes(actualTypes)))
		return
	}
	if token.declaredType == "" {
		authFail(fmt.Errorf("the token's alg %q over its jwk key declares no login key type this gateway can judge", token.alg))
		return
	}
	if token.declaredType != keyType {
		authFail(fmt.Errorf("the token declares key type %q, but the registered key type under hash %x is %q", token.declaredType, keyHash, keyType))
		return
	}
	if err := verifyLoginTokenSignature(keyType, token.pubKey, []byte(token.signingInput), token.signature); err != nil {
		authFail(err)
		return
	}
	// The claims, judged only now that the signature has
	// verified: everything the token states is the issuer's
	// statement, and this is where it is believed.
	nonce, ok := claimString(token.claims, "nonce")
	if !ok || nonce == "" {
		authFail(fmt.Errorf("the login token carries no nonce claim"))
		return
	}
	rec, ok := s.loginChallenges().take(nonce)
	if !ok {
		authFail(fmt.Errorf("unknown login challenge"))
		return
	}
	if !s.now().Before(rec.expiresAt) {
		authFail(fmt.Errorf("login challenge expired"))
		return
	}
	exp, ok := claimUnixTime(token.claims, "exp")
	if !ok {
		authFail(fmt.Errorf("the login token carries no expiry"))
		return
	}
	if !s.now().Before(time.Unix(exp, 0)) {
		authFail(fmt.Errorf("the login token is expired"))
		return
	}
	subject, ok := claimString(token.claims, "sub")
	if !ok || subject == "" {
		authFail(fmt.Errorf("the login token carries no subject"))
		return
	}
	issuer, ok := claimString(token.claims, "iss")
	if !ok || issuer == "" {
		authFail(fmt.Errorf("the login token carries no issuer"))
		return
	}
	kemType, ok := claimString(token.claims, "kemType")
	if !ok || kemType == "" {
		authFail(fmt.Errorf("the login token declares no session key type"))
		return
	}
	if !contains(kemTypes, kemType) {
		authFail(fmt.Errorf("session key type %q is not in the list registered under hash %x", kemType, keyHash))
		return
	}
	kemKeyClaim, ok := claimString(token.claims, "kemKey")
	if !ok || kemKeyClaim == "" {
		authFail(fmt.Errorf("the login token carries no session negotiation key"))
		return
	}
	kemBytes, err := b64urlDecode(kemKeyClaim)
	if err != nil {
		authFail(fmt.Errorf("the login token's session negotiation key is not base64url: %v", err))
		return
	}
	actualKemType, determinable := classifyKemKey(kemBytes)
	if !determinable {
		authFail(fmt.Errorf("the login token declares session key type %q, but its negotiation key's type cannot be determined: it parses as no supported type", kemType))
		return
	}
	if actualKemType != kemType {
		authFail(fmt.Errorf("the login token declares session key type %q, but its negotiation key is actually %q", kemType, actualKemType))
		return
	}
	encapsulate, ok := kemEncapsulators[kemType]
	if !ok {
		authFail(fmt.Errorf("session key type %q is not supported by this gateway", kemType))
		return
	}
	shared, ciphertext, err := encapsulate(kemBytes)
	if err != nil {
		http.Error(w, "bad kemKey", http.StatusBadRequest)
		return
	}
	// The session records the verified claim set of the token
	// this login was established on, as an OAuth login records
	// its ID token's (see SessionDetails).
	details := &SessionDetails{OAuth: &OAuthDetails{Claims: token.claims}}
	s.completeAuth(w, r, subject, issuer, details, kemBytes, shared, ciphertext)
}

// claimString reads one claim of a claim set as a string.
func claimString(claims map[string]any, name string) (string, bool) {
	v, ok := claims[name].(string)
	return v, ok
}

// claimUnixTime reads one claim of a claim set as a Unix time
// in seconds. JSON numbers arrive as float64 (or json.Number
// from a decoder that keeps them); both are accepted.
func claimUnixTime(claims map[string]any, name string) (int64, bool) {
	switch v := claims[name].(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
