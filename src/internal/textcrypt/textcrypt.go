// Package textcrypt implements the 3DNT1 text encryption format:
// "3DNT1:" followed by Base64 of
//
//	version(1) | kdfProfile(1) | salt(16) | nonce(24) | ciphertext+tag
//
// The prefix and 42-byte header are authenticated as additional data,
// so the format type and version are domain-separated. Legacy "PCTX1:"
// messages are still read exactly as produced (header-only AAD).
// Encryption is
// XChaCha20-Poly1305 with a key derived by Argon2id. The decoder accepts
// only known KDF profiles, so a forged message cannot request unbounded
// memory or time.
package textcrypt

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	prefix       = "3DNT1:"
	legacyPrefix = "PCTX1:"
	version      = 1
	headerLen    = 42 // version + profile + salt(16) + nonce(24)
	saltLen      = 16
	maxTextSize = 256 * 1024
)

// ErrOpen is the single error returned for a wrong password, tampered
// data, or a malformed message, so callers cannot distinguish them.
var ErrOpen = errors.New("textcrypt: cannot open message")

// ErrTooLarge is returned when sealing text above the size limit.
var ErrTooLarge = errors.New("textcrypt: text too large")

type kdfProfile struct {
	time    uint32
	memory  uint32 // KiB
	threads uint8
}

// Known KDF profiles. Profile 1: Argon2id, 64 MiB, 3 passes, 4 lanes.
var kdfProfiles = map[byte]kdfProfile{
	1: {time: 3, memory: 64 * 1024, threads: 4},
}

const currentProfile = 1

func deriveKey(password, salt []byte, p kdfProfile) []byte {
	return argon2.IDKey(password, salt, p.time, p.memory, p.threads, chacha20poly1305.KeySize)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Seal encrypts plaintext under password and returns the 3DNT1 string.
// The password slice is not modified; callers should wipe it after use.
func Seal(password, plaintext []byte) (string, error) {
	if len(plaintext) > maxTextSize {
		return "", ErrTooLarge
	}
	header := make([]byte, headerLen)
	header[0] = version
	header[1] = currentProfile
	if _, err := rand.Read(header[2:]); err != nil {
		return "", err
	}
	salt := header[2 : 2+saltLen]
	nonce := header[2+saltLen:]

	key := deriveKey(password, salt, kdfProfiles[currentProfile])
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad(prefix, header))
	blob := append(header, sealed...)
	return prefix + base64.StdEncoding.EncodeToString(blob), nil
}

func aad(p string, header []byte) []byte {
	out := make([]byte, 0, len(p)+len(header))
	out = append(out, p...)
	return append(out, header...)
}

// Open decrypts a 3DNT1 string, or a legacy PCTX1 string exactly as
// produced. Any failure returns ErrOpen and no output.
func Open(password []byte, message string) ([]byte, error) {
	var p string
	switch {
	case strings.HasPrefix(message, prefix):
		p = prefix
	case strings.HasPrefix(message, legacyPrefix):
		p = legacyPrefix
	default:
		return nil, ErrOpen
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(message[len(p):]))
	if err != nil || len(blob) < headerLen+chacha20poly1305.Overhead {
		return nil, ErrOpen
	}
	if len(blob) > headerLen+maxTextSize+chacha20poly1305.Overhead {
		return nil, ErrOpen
	}
	header := blob[:headerLen]
	if header[0] != version {
		return nil, ErrOpen
	}
	profile, ok := kdfProfiles[header[1]]
	if !ok {
		return nil, ErrOpen
	}
	salt := header[2 : 2+saltLen]
	nonce := header[2+saltLen:]

	key := deriveKey(password, salt, profile)
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, ErrOpen
	}
	// Legacy PCTX1 was produced with header-only AAD; 3DNT1 binds the
	// prefix. Swapping prefixes therefore fails authentication.
	ad := header
	if p == prefix {
		ad = aad(p, header)
	}
	plaintext, err := aead.Open(nil, nonce, blob[headerLen:], ad)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}
