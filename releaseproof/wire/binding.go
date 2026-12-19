// Package wire contains the release-mode login binding shared with the
// embedded host. This package must also build in a Go plugin.
package wire

import (
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/binary"
	"strings"
)

// Replace the literal null with the independently distributed trust.json
// before building a proof-enforcing node or client. No runtime override.
//
//go:embed trust.json
var embedded string

func Pins() string { return strings.TrimSpace(embedded) }

func Required() bool { return Pins() != "null" }

func PinHash(pins string) [32]byte {
	return sha256.Sum256([]byte(strings.TrimSpace(pins)))
}

// ReportData binds an exact, fresh login request to its response. The
// client must generate a new encapsulation key for every login and retain
// the digest of the bytes it actually sent. No server-supplied digest is
// accepted as the challenge.
func ReportData(pins, request [32]byte, key []byte, sessionID, userID string, expiresAt int64) [64]byte {
	h := sha512.New()
	h.Write([]byte("xtee/auth/release/v1\x00"))
	h.Write(pins[:])
	h.Write(request[:])
	var word [8]byte
	for _, field := range [][]byte{key, []byte(sessionID), []byte(userID)} {
		binary.BigEndian.PutUint64(word[:], uint64(len(field)))
		h.Write(word[:])
		h.Write(field)
	}
	binary.BigEndian.PutUint64(word[:], uint64(expiresAt))
	h.Write(word[:])
	return [64]byte(h.Sum(nil))
}
