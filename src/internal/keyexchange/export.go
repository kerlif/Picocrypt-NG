package keyexchange

// 3DNE1 key export, phase 4. Two modes share the prefix; the second
// decoded byte selects the mode and unknown modes are rejected:
//
//	mode 1 (recipient): version | 1 | enc(32) | HPKE ciphertext+tag,
//	  signed by the sender identity inside the ciphertext, exactly as
//	  3DNR1 but domain-separated by prefix and HPKE info, so a 3DNR1
//	  message can never be replayed as an export or vice versa.
//	mode 3 (device recipient): version | 3 | enc(65) | HPKE
//	  ciphertext+tag, DHKEM(P-256) to a device-bound identity.
//	mode 2 (password): version | 2 | salt(16) | nonce(24) |
//	  ciphertext+tag, Argon2id (64 MiB, 3 passes, 4 lanes, the known
//	  textcrypt profile) then XChaCha20-Poly1305, prefix and header
//	  as AAD.
//
// The payload is opaque to this package (the vault slot schema JSON).
// Device-bound keys are never part of a payload; the caller excludes
// them and tells the user. No plaintext export exists.

import (
	"crypto/rand"
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	exportModeRecipient       = 1
	exportModePassword        = 2
	exportModeDeviceRecipient = 3

	exportPasswordHeaderLen = 2 + saltLen + nonceLen
)

// SealExportRecipient exports payload to the recipient public identity,
// signed by the sender identity inside the ciphertext.
func SealExportRecipient(sender Identity, recipient PublicIdentity, payload []byte) (string, error) {
	s, err := PortableSender(sender)
	if err != nil {
		return "", err
	}
	return sealRecipient(prefixExport, "3dn key export v1", s, recipient, payload, true)
}

// SealExportRecipientSigned is SealExportRecipient with any Sender,
// including a device-bound identity signing through Keystore. The
// payload never contains device-bound private keys.
func SealExportRecipientSigned(sender Sender, recipient PublicIdentity, payload []byte) (string, error) {
	return sealRecipient(prefixExport, "3dn key export v1", sender, recipient, payload, true)
}

// OpenExportRecipient opens a recipient-mode 3DNE1 with one identity
// and verifies the sender signature. It returns the sender public
// identity (trust is the caller's contact check) and the payload.
func OpenExportRecipient(recipient Identity, message string) (PublicIdentity, []byte, error) {
	opener, err := PortableOpener(recipient)
	if err != nil {
		return PublicIdentity{}, nil, err
	}
	return openRecipient(prefixExport, "3dn key export v1", opener, message, true)
}

// OpenExportRecipientWith is OpenExportRecipient with any Opener,
// including a device-bound identity opening through Keystore.
func OpenExportRecipientWith(opener Opener, message string) (PublicIdentity, []byte, error) {
	return openRecipient(prefixExport, "3dn key export v1", opener, message, true)
}

// SealExportPassword exports payload under a backup password. The
// caller enforces the 6+ random-word policy; this only seals.
func SealExportPassword(password, payload []byte) (string, error) {
	if len(password) == 0 {
		return "", ErrOpen
	}
	if len(payload) > maxTextSize {
		return "", ErrTooLarge
	}
	header := make([]byte, exportPasswordHeaderLen)
	header[0] = version
	header[1] = exportModePassword
	if _, err := rand.Read(header[2:]); err != nil {
		return "", err
	}
	key := argon2.IDKey(password, header[2:2+saltLen], 3, 64*1024, 4, chacha20poly1305.KeySize)
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	aad := append([]byte(prefixExport), header...)
	sealed := aead.Seal(nil, header[2+saltLen:], payload, aad)
	return prefixExport + base64.StdEncoding.EncodeToString(append(header, sealed...)), nil
}

// OpenExportPassword opens a password-mode 3DNE1. Wrong password,
// tampering, unknown mode, or a recipient-mode message: ErrOpen and
// no output.
func OpenExportPassword(password []byte, message string) ([]byte, error) {
	if len(password) == 0 || !strings.HasPrefix(message, prefixExport) {
		return nil, ErrOpen
	}
	blob, err := decodePrefixed(message, prefixExport,
		exportPasswordHeaderLen+chacha20poly1305.Overhead,
		exportPasswordHeaderLen+maxTextSize+chacha20poly1305.Overhead)
	if err != nil || blob[1] != exportModePassword {
		return nil, ErrOpen
	}
	header := blob[:exportPasswordHeaderLen]
	key := argon2.IDKey(password, header[2:2+saltLen], 3, 64*1024, 4, chacha20poly1305.KeySize)
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, ErrOpen
	}
	aad := append([]byte(prefixExport), header...)
	payload, err := aead.Open(nil, header[2+saltLen:], blob[exportPasswordHeaderLen:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return payload, nil
}

// ExportMode reports the mode byte of a 3DNE1 string (1 recipient,
// 2 password) so the caller can ask for the right credential. It
// reveals nothing beyond what the header already shows.
func ExportMode(message string) (int, error) {
	if !strings.HasPrefix(message, prefixExport) {
		return 0, ErrOpen
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(message[len(prefixExport):]))
	if err != nil || len(blob) < 2 || blob[0] != version ||
		(blob[1] != exportModeRecipient && blob[1] != exportModePassword &&
			blob[1] != exportModeDeviceRecipient) {
		return 0, ErrOpen
	}
	return int(blob[1]), nil
}
