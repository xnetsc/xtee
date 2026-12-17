package appclient_test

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
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// stubPubkeyGateway stands in for the gateway's public-key
// login endpoints: it issues one fixed challenge and, on /auth,
// records the login request and verifies its signature the way
// the real gateway does, under the login key the test built,
// before answering with a canned /auth response.
type stubPubkeyGateway struct {
	challenge string
	verify    func(pubKey, message, sig []byte) bool

	got map[string]any
}

func (g *stubPubkeyGateway) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/challenge", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge": g.challenge, "expiresAt": 0})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode /auth body: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		g.got = body
		pubKey, _ := base64.StdEncoding.DecodeString(body["publicKey"].(string))
		sig, _ := base64.StdEncoding.DecodeString(body["signature"].(string))
		if !g.verify(pubKey, appgw.LoginMessage(body["challenge"].(string)), sig) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sessionId":     "sess-1",
			"userId":        appgw.LoginUserID(pubKey),
			"kemCiphertext": base64.StdEncoding.EncodeToString([]byte("ciphertext")),
			"signature":     base64.StdEncoding.EncodeToString([]byte("host signature")),
		})
	})
	return mux
}

// parseRSASPki reads an RSA public key out of its DER
// SubjectPublicKeyInfo, of either RSA algorithm form. The
// standard library's x509 parser knows no RSASSA-PSS public
// keys, so the stub gateway walks the DER itself, as the real
// gateway does by its own parser.
func parseRSASPki(der []byte) *rsa.PublicKey {
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil
	}
	var inner struct {
		N *big.Int
		E int
	}
	if _, err := asn1.Unmarshal(spki.SubjectPublicKey.Bytes, &inner); err != nil || inner.N == nil {
		return nil
	}
	return &rsa.PublicKey{N: inner.N, E: inner.E}
}

func TestAuthenticatePubkey(t *testing.T) {
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	kemBytes := dk.EncapsulationKey()

	cases := map[string]struct {
		build  func(t *testing.T) *appclient.PubkeyLogin
		verify func(pubKey, message, sig []byte) bool
	}{
		appgw.LoginKeyTypeEd25519: {
			build: func(t *testing.T) *appclient.PubkeyLogin {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return appclient.NewEd25519PubkeyLogin(priv)
			},
			verify: func(pubKey, message, sig []byte) bool {
				return ed25519.Verify(ed25519.PublicKey(pubKey), message, sig)
			},
		},
		appgw.LoginKeyTypeECDSAP256: {
			build: func(t *testing.T) *appclient.PubkeyLogin {
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return appclient.NewECDSAP256PubkeyLogin(priv)
			},
			verify: func(pubKey, message, sig []byte) bool {
				x, y := elliptic.Unmarshal(elliptic.P256(), pubKey)
				if x == nil {
					return false
				}
				digest := sha256.Sum256(message)
				return ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], sig)
			},
		},
		appgw.LoginKeyTypeMLDSA65: {
			build: func(t *testing.T) *appclient.PubkeyLogin {
				priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
				if err != nil {
					t.Fatal(err)
				}
				return appclient.NewMLDSA65PubkeyLogin(priv)
			},
			verify: func(pubKey, message, sig []byte) bool {
				pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubKey)
				if err != nil {
					return false
				}
				return mldsa.Verify(pub, message, sig, nil) == nil
			},
		},
		appgw.LoginKeyTypeEd448: {
			build: func(t *testing.T) *appclient.PubkeyLogin {
				_, priv, err := ed448.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return appclient.NewEd448PubkeyLogin(priv)
			},
			verify: func(pubKey, message, sig []byte) bool {
				return ed448.Verify(ed448.PublicKey(pubKey), message, sig, "")
			},
		},
		appgw.LoginKeyTypeECDSAP384: {
			build: func(t *testing.T) *appclient.PubkeyLogin {
				priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return appclient.NewECDSAP384PubkeyLogin(priv)
			},
			verify: func(pubKey, message, sig []byte) bool {
				x, y := elliptic.Unmarshal(elliptic.P384(), pubKey)
				if x == nil {
					return false
				}
				digest := sha512.Sum384(message)
				return ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, digest[:], sig)
			},
		},
		appgw.LoginKeyTypeECDSAP521: {
			build: func(t *testing.T) *appclient.PubkeyLogin {
				priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return appclient.NewECDSAP521PubkeyLogin(priv)
			},
			verify: func(pubKey, message, sig []byte) bool {
				x, y := elliptic.Unmarshal(elliptic.P521(), pubKey)
				if x == nil {
					return false
				}
				digest := sha512.Sum512(message)
				return ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P521(), X: x, Y: y}, digest[:], sig)
			},
		},
	}
	// The six RSA types share one generated RSA key; the stub
	// verifies each under its type's hash through the standard
	// library's own SPKI parser, a different code path from the
	// gateway's.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaHashes := map[string]crypto.Hash{
		appgw.LoginKeyTypeRSAPSSRSAE256: crypto.SHA256,
		appgw.LoginKeyTypeRSAPSSRSAE384: crypto.SHA384,
		appgw.LoginKeyTypeRSAPSSRSAE512: crypto.SHA512,
		appgw.LoginKeyTypeRSAPSSPSS256:  crypto.SHA256,
		appgw.LoginKeyTypeRSAPSSPSS384:  crypto.SHA384,
		appgw.LoginKeyTypeRSAPSSPSS512:  crypto.SHA512,
	}
	for keyType, hash := range rsaHashes {
		cases[keyType] = struct {
			build  func(t *testing.T) *appclient.PubkeyLogin
			verify func(pubKey, message, sig []byte) bool
		}{
			build: func(t *testing.T) *appclient.PubkeyLogin {
				login, err := appclient.NewRSAPubkeyLogin(keyType, rsaKey)
				if err != nil {
					t.Fatal(err)
				}
				return login
			},
			verify: func(pubKey, message, sig []byte) bool {
				pub := parseRSASPki(pubKey)
				if pub == nil {
					return false
				}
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
				return rsa.VerifyPSS(pub, hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash}) == nil
			},
		}
	}
	for keyType, tc := range cases {
		t.Run(keyType, func(t *testing.T) {
			login := tc.build(t)
			if login.KeyType != keyType {
				t.Fatalf("login KeyType = %q, want %q", login.KeyType, keyType)
			}
			gw := &stubPubkeyGateway{challenge: "the-challenge", verify: tc.verify}
			ts := httptest.NewServer(gw.handler(t))
			defer ts.Close()

			resp, err := appclient.AuthenticatePubkey(context.Background(), ts.Client(), ts.URL, login, appgw.KemTypeX25519MLKEM768, kemBytes)
			if err != nil {
				t.Fatalf("AuthenticatePubkey: %v", err)
			}
			if resp.SessionID != "sess-1" {
				t.Fatalf("session id = %q, want sess-1", resp.SessionID)
			}
			if resp.UserID != appgw.LoginUserID(login.PublicKey) {
				t.Fatalf("user id = %q, want the key handle %q", resp.UserID, appgw.LoginUserID(login.PublicKey))
			}
			if gw.got["provider"] != "pubkey" {
				t.Fatalf("request provider = %v, want pubkey", gw.got["provider"])
			}
			if gw.got["challenge"] != "the-challenge" {
				t.Fatalf("request challenge = %v, want the issued challenge", gw.got["challenge"])
			}
			if gw.got["kemType"] != appgw.KemTypeX25519MLKEM768 {
				t.Fatalf("request kemType = %v, want %s", gw.got["kemType"], appgw.KemTypeX25519MLKEM768)
			}
			gotKey, _ := base64.StdEncoding.DecodeString(gw.got["publicKey"].(string))
			if string(gotKey) != string(login.PublicKey) {
				t.Fatal("request publicKey differs from the login key's canonical bytes")
			}
			gotKem, _ := base64.StdEncoding.DecodeString(gw.got["kemKey"].(string))
			if string(gotKem) != string(kemBytes) {
				t.Fatal("request kemKey differs from the submitted encapsulation key")
			}
		})
	}
}
