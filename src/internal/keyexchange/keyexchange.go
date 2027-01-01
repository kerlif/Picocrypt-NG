// Package keyexchange implements phase 1 of the key-exchange spec:
// portable identities (X25519 + Ed25519), symmetric-key text, and
// recipient text via HPKE. Formats (Base64 with prefix, first decoded
// byte is the version, header authenticated as AAD):
//
//	3DNI1: version(1) | type(1) | x25519Public(32) | ed25519Public(32) | nameLen(1) | name
//	3DNK1: version(1) | alg(1) | salt(16) | nonce(24) | ciphertext+tag
//	3DNR1: version(1) | alg(1) | enc(32) | ciphertext+tag
//
// 3DNK1 derives its XChaCha20-Poly1305 key with HKDF-SHA256 from a
// 32-byte vault key. 3DNR1 uses HPKE DHKEM(X25519, HKDF-SHA256) +
// HKDF-SHA256 + ChaCha20-Poly1305 (pinned HPKE ids: KEM 0x0020,
// KDF 0x0001, AEAD 0x0003; alg byte 1 selects exactly this suite).
// No recipient or key identifier appears in any header. In 3DNR1 the
// sender signing key and signature live inside the ciphertext; the
// signature covers prefix, version, algorithm, recipient fingerprint,
// enc, and content with length-delimited encoding.
package keyexchange

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	prefixIdentity  = "3DNI1:"
	prefixSymmetric = "3DNK1:"
	prefixRecipient = "3DNR1:"
	prefixExport    = "3DNE1:"

	version      = 1
	algSymmetric = 1 // HKDF-SHA256 + XChaCha20-Poly1305
	algRecipient = 1 // HPKE DHKEM(X25519,HKDF-SHA256)+HKDF-SHA256+ChaCha20-Poly1305

	// IdentityPortable is the only identity type in phase 1. The
	// device-bound type arrives in phase 5.
	IdentityPortable = 1

	maxTextSize = 256 * 1024
	maxNameSize = 64
	keySize     = 32
	saltLen     = 16
	nonceLen    = 24
	encLen      = 32

	symmetricHeaderLen = 2 + saltLen + nonceLen
	recipientHeaderLen = 2 + encLen
	identityFixedLen   = 2 + 32 + 32 + 1
	innerFixedLen      = 1 + 32 + 32 + 2 + ed25519.SignatureSize
)

// ErrOpen is the single error for malformed input, unknown
// version/algorithm/type, wrong key, tampering, or bad signature.
// Callers get no output on failure.
var ErrOpen = errors.New("keyexchange: cannot open")

// ErrTooLarge is returned when sealing text above the size limit.
var ErrTooLarge = errors.New("keyexchange: text too large")

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Identity is a portable identity: X25519 agreement + Ed25519 signing.
// Private material is held as raw bytes so the vault can store it.
type Identity struct {
	AgreementPrivate []byte // 32 bytes
	SigningSeed      []byte // 32 bytes
}

// PublicIdentity is the shareable half. Name is an untrusted suggestion.
type PublicIdentity struct {
	Type            byte
	AgreementPublic []byte // 32 bytes
	SigningPublic   []byte // 32 bytes
	Name            string
}

// GenerateIdentity creates a fresh portable identity.
func GenerateIdentity() (Identity, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return Identity{}, err
	}
	return Identity{AgreementPrivate: priv.Bytes(), SigningSeed: seed}, nil
}

// Public returns the public half of the identity.
func (id Identity) Public(name string) (PublicIdentity, error) {
	priv, err := ecdh.X25519().NewPrivateKey(id.AgreementPrivate)
	if err != nil || len(id.SigningSeed) != ed25519.SeedSize {
		return PublicIdentity{}, ErrOpen
	}
	signing := ed25519.NewKeyFromSeed(id.SigningSeed)
	return PublicIdentity{
		Type:            IdentityPortable,
		AgreementPublic: priv.PublicKey().Bytes(),
		SigningPublic:   append([]byte(nil), signing.Public().(ed25519.PublicKey)...),
		Name:            name,
	}, nil
}

// FingerprintBytes is SHA-256 over the domain, type id, and both
// public keys.
func (p PublicIdentity) FingerprintBytes() []byte {
	h := sha256.New()
	h.Write([]byte("3dn identity fingerprint v1"))
	h.Write([]byte{p.Type})
	h.Write(p.AgreementPublic)
	h.Write(p.SigningPublic)
	return h.Sum(nil)
}

// Fingerprint is the full fingerprint in uppercase hex groups of 4.
func (p PublicIdentity) Fingerprint() string {
	raw := strings.ToUpper(hex.EncodeToString(p.FingerprintBytes()))
	var groups []string
	for i := 0; i < len(raw); i += 4 {
		groups = append(groups, raw[i:i+4])
	}
	return strings.Join(groups, " ")
}

func (p PublicIdentity) valid() bool {
	return p.Type == IdentityPortable &&
		len(p.AgreementPublic) == 32 && len(p.SigningPublic) == 32 &&
		len(p.Name) <= maxNameSize && utf8.ValidString(p.Name)
}

// EncodePublic renders a 3DNI1 public identity string.
func EncodePublic(p PublicIdentity) (string, error) {
	if !p.valid() {
		return "", ErrOpen
	}
	blob := make([]byte, 0, identityFixedLen+len(p.Name))
	blob = append(blob, version, p.Type)
	blob = append(blob, p.AgreementPublic...)
	blob = append(blob, p.SigningPublic...)
	blob = append(blob, byte(len(p.Name)))
	blob = append(blob, p.Name...)
	return prefixIdentity + base64.StdEncoding.EncodeToString(blob), nil
}

func decodePrefixed(message, prefix string, minLen, maxLen int) ([]byte, error) {
	if !strings.HasPrefix(message, prefix) {
		return nil, ErrOpen
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(message[len(prefix):]))
	if err != nil || len(blob) < minLen || len(blob) > maxLen {
		return nil, ErrOpen
	}
	if blob[0] != version {
		return nil, ErrOpen
	}
	return blob, nil
}

// DecodePublic parses a 3DNI1 string. Unknown type or version and any
// trailing bytes are rejected.
func DecodePublic(message string) (PublicIdentity, error) {
	blob, err := decodePrefixed(message, prefixIdentity, identityFixedLen, identityFixedLen+maxNameSize)
	if err != nil {
		return PublicIdentity{}, err
	}
	nameLen := int(blob[identityFixedLen-1])
	if len(blob) != identityFixedLen+nameLen {
		return PublicIdentity{}, ErrOpen
	}
	p := PublicIdentity{
		Type:            blob[1],
		AgreementPublic: append([]byte(nil), blob[2:34]...),
		SigningPublic:   append([]byte(nil), blob[34:66]...),
		Name:            string(blob[identityFixedLen:]),
	}
	if !p.valid() {
		return PublicIdentity{}, ErrOpen
	}
	if _, err := ecdh.X25519().NewPublicKey(p.AgreementPublic); err != nil {
		return PublicIdentity{}, ErrOpen
	}
	return p, nil
}

// SealSymmetric encrypts plaintext under a 32-byte vault key (3DNK1).
func SealSymmetric(key, plaintext []byte) (string, error) {
	if len(key) != keySize {
		return "", ErrOpen
	}
	if len(plaintext) > maxTextSize {
		return "", ErrTooLarge
	}
	header := make([]byte, symmetricHeaderLen)
	header[0] = version
	header[1] = algSymmetric
	if _, err := rand.Read(header[2:]); err != nil {
		return "", err
	}
	return sealSymmetricWith(key, plaintext, header)
}

func sealSymmetricWith(key, plaintext, header []byte) (string, error) {
	derived, err := hkdf.Key(sha256.New, key, header[2:2+saltLen],
		"3dn symmetric text v1", chacha20poly1305.KeySize)
	if err != nil {
		return "", err
	}
	defer wipe(derived)
	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return "", err
	}
	aad := append([]byte(prefixSymmetric), header...)
	sealed := aead.Seal(nil, header[2+saltLen:], plaintext, aad)
	return prefixSymmetric + base64.StdEncoding.EncodeToString(append(header, sealed...)), nil
}

// OpenSymmetric decrypts a 3DNK1 string. Any failure: ErrOpen, no output.
func OpenSymmetric(key []byte, message string) ([]byte, error) {
	if len(key) != keySize {
		return nil, ErrOpen
	}
	blob, err := decodePrefixed(message, prefixSymmetric,
		symmetricHeaderLen+chacha20poly1305.Overhead,
		symmetricHeaderLen+maxTextSize+chacha20poly1305.Overhead)
	if err != nil || blob[1] != algSymmetric {
		return nil, ErrOpen
	}
	header := blob[:symmetricHeaderLen]
	derived, err := hkdf.Key(sha256.New, key, header[2:2+saltLen],
		"3dn symmetric text v1", chacha20poly1305.KeySize)
	if err != nil {
		return nil, ErrOpen
	}
	defer wipe(derived)
	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, ErrOpen
	}
	aad := append([]byte(prefixSymmetric), header...)
	plaintext, err := aead.Open(nil, header[2+saltLen:], blob[symmetricHeaderLen:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

func writeField(buf *bytes.Buffer, field []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(field)))
	buf.Write(lenBuf[:])
	buf.Write(field)
}

// signatureTranscript is the length-delimited data the sender signs:
// prefix, version, algorithm, recipient fingerprint, enc, content.
func signatureTranscript(prefix string, recipientFingerprint, enc, content []byte) []byte {
	var buf bytes.Buffer
	writeField(&buf, []byte("3dn recipient signature v1"))
	writeField(&buf, []byte(prefix))
	writeField(&buf, []byte{version})
	writeField(&buf, []byte{algRecipient})
	writeField(&buf, recipientFingerprint)
	writeField(&buf, enc)
	writeField(&buf, content)
	return buf.Bytes()
}

// SealRecipient encrypts plaintext to the recipient identity (3DNR1),
// signed by the sender identity inside the ciphertext.
func SealRecipient(sender Identity, recipient PublicIdentity, plaintext []byte) (string, error) {
	return sealRecipient(prefixRecipient, "3dn recipient text v1", sender, recipient, plaintext)
}

func sealRecipient(prefix, info string, sender Identity, recipient PublicIdentity, plaintext []byte) (string, error) {
	if !recipient.valid() || len(sender.SigningSeed) != ed25519.SeedSize {
		return "", ErrOpen
	}
	if len(plaintext) > maxTextSize {
		return "", ErrTooLarge
	}
	senderPublic, err := sender.Public("")
	if err != nil {
		return "", err
	}
	recipientKey, err := ecdh.X25519().NewPublicKey(recipient.AgreementPublic)
	if err != nil {
		return "", ErrOpen
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(recipientKey)
	if err != nil {
		return "", ErrOpen
	}
	enc, hpkeSender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(),
		hpke.ChaCha20Poly1305(), []byte(info))
	if err != nil || len(enc) != encLen {
		return "", ErrOpen
	}
	header := make([]byte, 0, recipientHeaderLen)
	header = append(header, version, algRecipient)
	header = append(header, enc...)

	signing := ed25519.NewKeyFromSeed(sender.SigningSeed)
	signature := ed25519.Sign(signing,
		signatureTranscript(prefix, recipient.FingerprintBytes(), enc, plaintext))

	inner := make([]byte, 0, innerFixedLen+len(plaintext))
	inner = append(inner, IdentityPortable)
	inner = append(inner, senderPublic.AgreementPublic...)
	inner = append(inner, senderPublic.SigningPublic...)
	var sigLen [2]byte
	binary.BigEndian.PutUint16(sigLen[:], uint16(len(signature)))
	inner = append(inner, sigLen[:]...)
	inner = append(inner, signature...)
	inner = append(inner, plaintext...)

	aad := append([]byte(prefix), header...)
	sealed, err := hpkeSender.Seal(aad, inner)
	wipe(inner)
	if err != nil {
		return "", ErrOpen
	}
	return prefix + base64.StdEncoding.EncodeToString(append(header, sealed...)), nil
}

// OpenRecipient decrypts a 3DNR1 string with the recipient identity
// and verifies the sender signature. It returns the sender public
// identity (name empty; trust is the caller's contact check) and the
// content. Any failure: ErrOpen, no output.
func OpenRecipient(recipient Identity, message string) (PublicIdentity, []byte, error) {
	return openRecipient(prefixRecipient, "3dn recipient text v1", recipient, message)
}

func openRecipient(prefix, info string, recipient Identity, message string) (PublicIdentity, []byte, error) {
	blob, err := decodePrefixed(message, prefix,
		recipientHeaderLen+innerFixedLen+chacha20poly1305.Overhead,
		recipientHeaderLen+innerFixedLen+maxTextSize+chacha20poly1305.Overhead)
	if err != nil || blob[1] != algRecipient {
		return PublicIdentity{}, nil, ErrOpen
	}
	header := blob[:recipientHeaderLen]
	enc := header[2:]

	recipientPublic, err := recipient.Public("")
	if err != nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	priv, err := ecdh.X25519().NewPrivateKey(recipient.AgreementPrivate)
	if err != nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	hpkePriv, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	hpkeRecipient, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA256(),
		hpke.ChaCha20Poly1305(), []byte(info))
	if err != nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	aad := append([]byte(prefix), header...)
	inner, err := hpkeRecipient.Open(aad, blob[recipientHeaderLen:])
	if err != nil || len(inner) < innerFixedLen {
		wipe(inner)
		return PublicIdentity{}, nil, ErrOpen
	}
	defer wipe(inner)
	if inner[0] != IdentityPortable {
		return PublicIdentity{}, nil, ErrOpen
	}
	sigLen := int(binary.BigEndian.Uint16(inner[65:67]))
	if sigLen != ed25519.SignatureSize || len(inner) < innerFixedLen {
		return PublicIdentity{}, nil, ErrOpen
	}
	sender := PublicIdentity{
		Type:            inner[0],
		AgreementPublic: append([]byte(nil), inner[1:33]...),
		SigningPublic:   append([]byte(nil), inner[33:65]...),
	}
	signature := inner[67 : 67+sigLen]
	content := inner[innerFixedLen:]
	if !ed25519.Verify(ed25519.PublicKey(sender.SigningPublic),
		signatureTranscript(prefix, recipientPublic.FingerprintBytes(), enc, content), signature) {
		return PublicIdentity{}, nil, ErrOpen
	}
	return sender, append([]byte(nil), content...), nil
}
