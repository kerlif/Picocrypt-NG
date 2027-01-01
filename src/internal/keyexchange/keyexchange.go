// Package keyexchange implements phase 1 of the key-exchange spec:
// portable identities (X25519 + Ed25519), symmetric-key text, and
// recipient text via HPKE. Formats (Base64 with prefix, first decoded
// byte is the version, header authenticated as AAD):
//
//	3DNI1: version(1) | type(1) | x25519Public(32) | ed25519Public(32) | nameLen(1) | name
//	3DNK1: version(1) | alg(1) | salt(16) | nonce(24) | ciphertext+tag
//	3DNR1: version(1) | alg(1) | enc(32) | ciphertext+tag
//
// Device-bound identities (type 2, phase 5) carry P-256 public keys
// (65-byte uncompressed points) in 3DNI1; recipient text to them is
// alg 2: HPKE DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 +
// ChaCha20-Poly1305 (pinned HPKE ids: KEM 0x0010, KDF 0x0001,
// AEAD 0x0003), enc is the 65-byte ephemeral point. A device-bound
// sender signs ECDSA P-256/SHA-256, ASN.1 DER length-prefixed inside
// the ciphertext (inner version 2); a portable sender keeps the
// original inner layout, so existing messages are unchanged.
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
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/elliptic"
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
	algRecipient       = 1 // HPKE DHKEM(X25519,HKDF-SHA256)+HKDF-SHA256+ChaCha20-Poly1305
	algRecipientDevice = 2 // HPKE DHKEM(P-256,HKDF-SHA256)+HKDF-SHA256+ChaCha20-Poly1305

	IdentityPortable = 1
	// IdentityDevice is the device-bound identity: P-256 ECDH +
	// ECDSA in Android Keystore, never exportable.
	IdentityDevice = 2

	maxTextSize = 256 * 1024
	maxNameSize = 64
	keySize     = 32
	saltLen     = 16
	nonceLen    = 24
	encLen       = 32
	deviceEncLen = 65
	deviceKeyLen = 65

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

func (p PublicIdentity) keyLen() int {
	if p.Type == IdentityDevice {
		return deviceKeyLen
	}
	return 32
}

func (p PublicIdentity) valid() bool {
	if len(p.Name) > maxNameSize || !utf8.ValidString(p.Name) {
		return false
	}
	switch p.Type {
	case IdentityPortable:
		if len(p.AgreementPublic) != 32 || len(p.SigningPublic) != 32 {
			return false
		}
		_, err := ecdh.X25519().NewPublicKey(p.AgreementPublic)
		return err == nil
	case IdentityDevice:
		if len(p.AgreementPublic) != deviceKeyLen || len(p.SigningPublic) != deviceKeyLen {
			return false
		}
		if _, err := ecdh.P256().NewPublicKey(p.AgreementPublic); err != nil {
			return false
		}
		_, err := parseP256Public(p.SigningPublic)
		return err == nil
	}
	return false
}

func parseP256Public(b []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), b)
	if x == nil {
		return nil, ErrOpen
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

// DevicePublic builds a device-bound public identity from the two
// P-256 public keys (65-byte uncompressed points).
func DevicePublic(name string, agreementPublic, signingPublic []byte) (PublicIdentity, error) {
	p := PublicIdentity{
		Type:            IdentityDevice,
		AgreementPublic: append([]byte(nil), agreementPublic...),
		SigningPublic:   append([]byte(nil), signingPublic...),
		Name:            name,
	}
	if !p.valid() {
		return PublicIdentity{}, ErrOpen
	}
	return p, nil
}

// EncodePublic renders a 3DNI1 public identity string.
func EncodePublic(p PublicIdentity) (string, error) {
	if !p.valid() {
		return "", ErrOpen
	}
	blob := make([]byte, 0, 2+2*p.keyLen()+1+len(p.Name))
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
	blob, err := decodePrefixed(message, prefixIdentity, identityFixedLen, 2+2*deviceKeyLen+1+maxNameSize)
	if err != nil {
		return PublicIdentity{}, err
	}
	probe := PublicIdentity{Type: blob[1]}
	keyLen := probe.keyLen()
	fixedLen := 2 + 2*keyLen + 1
	if len(blob) < fixedLen {
		return PublicIdentity{}, ErrOpen
	}
	nameLen := int(blob[fixedLen-1])
	if len(blob) != fixedLen+nameLen {
		return PublicIdentity{}, ErrOpen
	}
	p := PublicIdentity{
		Type:            blob[1],
		AgreementPublic: append([]byte(nil), blob[2:2+keyLen]...),
		SigningPublic:   append([]byte(nil), blob[2+keyLen:2+2*keyLen]...),
		Name:            string(blob[fixedLen:]),
	}
	if !p.valid() {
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
func signatureTranscript(prefix string, alg byte, recipientFingerprint, enc, content []byte) []byte {
	var buf bytes.Buffer
	writeField(&buf, []byte("3dn recipient signature v1"))
	writeField(&buf, []byte(prefix))
	writeField(&buf, []byte{version})
	writeField(&buf, []byte{alg})
	writeField(&buf, recipientFingerprint)
	writeField(&buf, enc)
	writeField(&buf, content)
	return buf.Bytes()
}

// Sender is a signing identity: its public half plus a sign function
// over the transcript. A portable sender signs Ed25519 in-process; a
// device-bound sender signs ECDSA P-256/SHA-256 (ASN.1 DER) inside
// Android Keystore through a callback, so its private key never
// leaves Keystore.
type Sender struct {
	Public PublicIdentity
	Sign   func(transcript []byte) ([]byte, error)
}

// PortableSender adapts a stored portable identity to a Sender.
func PortableSender(id Identity) (Sender, error) {
	pub, err := id.Public("")
	if err != nil {
		return Sender{}, err
	}
	signing := ed25519.NewKeyFromSeed(id.SigningSeed)
	return Sender{Public: pub, Sign: func(transcript []byte) ([]byte, error) {
		return ed25519.Sign(signing, transcript), nil
	}}, nil
}

// Opener is a recipient identity able to open recipient text: its
// public half plus the HPKE private key. For a device-bound identity
// the private key is an external ecdh.KeyExchanger backed by
// Android Keystore.
type Opener struct {
	Public     PublicIdentity
	PrivateKey ecdh.KeyExchanger
}

// PortableOpener adapts a stored portable identity to an Opener.
func PortableOpener(id Identity) (Opener, error) {
	pub, err := id.Public("")
	if err != nil {
		return Opener{}, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(id.AgreementPrivate)
	if err != nil {
		return Opener{}, ErrOpen
	}
	return Opener{Public: pub, PrivateKey: priv}, nil
}

func algForRecipient(recipient PublicIdentity) (alg byte, wantEnc int) {
	if recipient.Type == IdentityDevice {
		return algRecipientDevice, deviceEncLen
	}
	return algRecipient, encLen
}

// SealRecipient encrypts plaintext to the recipient identity (3DNR1),
// signed by the sender identity inside the ciphertext.
func SealRecipient(sender Identity, recipient PublicIdentity, plaintext []byte) (string, error) {
	s, err := PortableSender(sender)
	if err != nil {
		return "", err
	}
	return sealRecipient(prefixRecipient, "3dn recipient text v1", s, recipient, plaintext, false)
}

// SealRecipientSigned is SealRecipient with any Sender, including a
// device-bound identity signing through Keystore.
func SealRecipientSigned(sender Sender, recipient PublicIdentity, plaintext []byte) (string, error) {
	return sealRecipient(prefixRecipient, "3dn recipient text v1", sender, recipient, plaintext, false)
}

func sealRecipient(prefix, info string, sender Sender, recipient PublicIdentity, plaintext []byte, isExport bool) (string, error) {
	if !recipient.valid() || !sender.Public.valid() || sender.Sign == nil {
		return "", ErrOpen
	}
	if len(plaintext) > maxTextSize {
		return "", ErrTooLarge
	}
	alg, wantEnc := algForRecipient(recipient)
	headerByte := alg
	if isExport && alg == algRecipientDevice {
		// Export mode 2 is the password mode; device-recipient
		// exports are mode 3.
		headerByte = 3
	}
	var recipientKey *ecdh.PublicKey
	var err error
	if recipient.Type == IdentityDevice {
		recipientKey, err = ecdh.P256().NewPublicKey(recipient.AgreementPublic)
	} else {
		recipientKey, err = ecdh.X25519().NewPublicKey(recipient.AgreementPublic)
	}
	if err != nil {
		return "", ErrOpen
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(recipientKey)
	if err != nil {
		return "", ErrOpen
	}
	enc, hpkeSender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(),
		hpke.ChaCha20Poly1305(), []byte(info))
	if err != nil || len(enc) != wantEnc {
		return "", ErrOpen
	}
	header := make([]byte, 0, 2+wantEnc)
	header = append(header, version, headerByte)
	header = append(header, enc...)

	signature, err := sender.Sign(signatureTranscript(
		prefix, headerByte, recipient.FingerprintBytes(), enc, plaintext))
	if err != nil || len(signature) == 0 || len(signature) > 255 {
		return "", ErrOpen
	}

	var inner []byte
	if sender.Public.Type == IdentityPortable {
		// Original inner layout, unchanged for portable senders.
		inner = make([]byte, 0, innerFixedLen+len(plaintext))
		inner = append(inner, IdentityPortable)
		inner = append(inner, sender.Public.AgreementPublic...)
		inner = append(inner, sender.Public.SigningPublic...)
	} else {
		// Inner version 2: sender type and length-prefixed keys, so
		// P-256 points and variable-length ECDSA signatures fit.
		inner = append(inner, 2, sender.Public.Type,
			byte(len(sender.Public.AgreementPublic)))
		inner = append(inner, sender.Public.AgreementPublic...)
		inner = append(inner, byte(len(sender.Public.SigningPublic)))
		inner = append(inner, sender.Public.SigningPublic...)
	}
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
	opener, err := PortableOpener(recipient)
	if err != nil {
		return PublicIdentity{}, nil, err
	}
	return openRecipient(prefixRecipient, "3dn recipient text v1", opener, message, false)
}

// OpenRecipientWith is OpenRecipient with any Opener, including a
// device-bound identity opening through Keystore.
func OpenRecipientWith(opener Opener, message string) (PublicIdentity, []byte, error) {
	return openRecipient(prefixRecipient, "3dn recipient text v1", opener, message, false)
}

func openRecipient(prefix, info string, opener Opener, message string, isExport bool) (PublicIdentity, []byte, error) {
	if !opener.Public.valid() || opener.PrivateKey == nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	alg, wantEnc := algForRecipient(opener.Public)
	headerByte := alg
	if isExport && alg == algRecipientDevice {
		headerByte = 3
	}
	headerLen := 2 + wantEnc
	blob, err := decodePrefixed(message, prefix,
		headerLen+innerFixedLen+chacha20poly1305.Overhead,
		headerLen+2+2*deviceKeyLen+2+255+maxTextSize+chacha20poly1305.Overhead)
	if err != nil || blob[1] != headerByte {
		return PublicIdentity{}, nil, ErrOpen
	}
	header := blob[:headerLen]
	enc := header[2:]

	hpkePriv, err := hpke.NewDHKEMPrivateKey(opener.PrivateKey)
	if err != nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	hpkeRecipient, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA256(),
		hpke.ChaCha20Poly1305(), []byte(info))
	if err != nil {
		return PublicIdentity{}, nil, ErrOpen
	}
	aad := append([]byte(prefix), header...)
	inner, err := hpkeRecipient.Open(aad, blob[headerLen:])
	if err != nil || len(inner) < innerFixedLen {
		wipe(inner)
		return PublicIdentity{}, nil, ErrOpen
	}
	defer wipe(inner)

	var sender PublicIdentity
	var signature, content []byte
	switch inner[0] {
	case IdentityPortable:
		sigLen := int(binary.BigEndian.Uint16(inner[65:67]))
		if sigLen != ed25519.SignatureSize {
			return PublicIdentity{}, nil, ErrOpen
		}
		sender = PublicIdentity{
			Type:            inner[0],
			AgreementPublic: append([]byte(nil), inner[1:33]...),
			SigningPublic:   append([]byte(nil), inner[33:65]...),
		}
		signature = inner[67 : 67+sigLen]
		content = inner[innerFixedLen:]
	case 2:
		// Inner version 2 (device-bound sender).
		if len(inner) < 4 {
			return PublicIdentity{}, nil, ErrOpen
		}
		agreeLen := int(inner[2])
		if agreeLen != deviceKeyLen || len(inner) < 3+agreeLen+1 {
			return PublicIdentity{}, nil, ErrOpen
		}
		signLen := int(inner[3+agreeLen])
		headLen := 3 + agreeLen + 1 + signLen + 2
		if signLen != deviceKeyLen || len(inner) < headLen {
			return PublicIdentity{}, nil, ErrOpen
		}
		sigLen := int(binary.BigEndian.Uint16(inner[headLen-2 : headLen]))
		if sigLen == 0 || sigLen > 255 || len(inner) < headLen+sigLen {
			return PublicIdentity{}, nil, ErrOpen
		}
		sender = PublicIdentity{
			Type:            inner[1],
			AgreementPublic: append([]byte(nil), inner[3:3+agreeLen]...),
			SigningPublic:   append([]byte(nil), inner[4+agreeLen:4+agreeLen+signLen]...),
		}
		signature = inner[headLen : headLen+sigLen]
		content = inner[headLen+sigLen:]
	default:
		return PublicIdentity{}, nil, ErrOpen
	}
	if !sender.valid() {
		return PublicIdentity{}, nil, ErrOpen
	}
	transcript := signatureTranscript(
		prefix, headerByte, opener.Public.FingerprintBytes(), enc, content)
	switch sender.Type {
	case IdentityPortable:
		if !ed25519.Verify(ed25519.PublicKey(sender.SigningPublic), transcript, signature) {
			return PublicIdentity{}, nil, ErrOpen
		}
	case IdentityDevice:
		pub, err := parseP256Public(sender.SigningPublic)
		if err != nil {
			return PublicIdentity{}, nil, ErrOpen
		}
		digest := sha256.Sum256(transcript)
		if !ecdsa.VerifyASN1(pub, digest[:], signature) {
			return PublicIdentity{}, nil, ErrOpen
		}
	default:
		return PublicIdentity{}, nil, ErrOpen
	}
	return sender, append([]byte(nil), content...), nil
}
