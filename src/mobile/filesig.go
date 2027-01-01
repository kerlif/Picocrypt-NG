package mobile

import (
	"encoding/base64"
	"encoding/json"

	"Picocrypt-NG/internal/keyexchange"
)

// SignFileHash signs a streaming-computed SHA-256 and size with a
// stored portable identity (3DNS1). The filename is never signed.
func SignFileHash(agreementPrivate, signingSeed string, hash []byte, size int64) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	if size < 0 {
		return "", keyexchange.ErrOpen
	}
	return keyexchange.SignFileHashPortable(id, hash, uint64(size))
}

// SignFileHashFromDevice signs with this slot's device-bound identity
// through Keystore (3DNS1).
func SignFileHashFromDevice(agreementPublic, signingPublic []byte, signer DeviceSigner, hash []byte, size int64) (string, error) {
	sender, err := deviceSender(agreementPublic, signingPublic, signer)
	if err != nil {
		return "", err
	}
	if size < 0 {
		return "", keyexchange.ErrOpen
	}
	return keyexchange.SignFileHash(sender, hash, uint64(size))
}

// VerifyFileHash verifies a 3DNS1 against a file hash and size and
// returns JSON {fingerprint}. Trust is the caller's contact check:
// fingerprint in contacts is trusted, otherwise a valid signature
// from an unknown signer. Invalid input is an error.
func VerifyFileHash(message string, hash []byte, size int64) (string, error) {
	if size < 0 {
		return "", keyexchange.ErrOpen
	}
	signer, err := keyexchange.VerifyFileHash(message, hash, uint64(size))
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{"fingerprint": signer.Fingerprint()})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SealFileKeyToRecipient wraps a per-file key in 3DNE1 signed by a
// stored portable identity to a contact, with the SHA-256 and size
// of the encrypted .pcv. The key slice is wiped.
func SealFileKeyToRecipient(agreementPrivate, signingSeed, recipientPublic string, key, pcvHash []byte, pcvSize int64) (string, error) {
	defer wipeBytes(key)
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	recipient, err := keyexchange.DecodePublic(recipientPublic)
	if err != nil || pcvSize < 0 {
		return "", keyexchange.ErrOpen
	}
	return keyexchange.SealFileKeyPortable(id, recipient, key, pcvHash, uint64(pcvSize))
}

// SealFileKeyFromDevice is SealFileKeyToRecipient signed by this
// slot's device-bound identity through Keystore.
func SealFileKeyFromDevice(agreementPublic, signingPublic []byte, signer DeviceSigner, recipientPublic string, key, pcvHash []byte, pcvSize int64) (string, error) {
	defer wipeBytes(key)
	sender, err := deviceSender(agreementPublic, signingPublic, signer)
	if err != nil {
		return "", err
	}
	recipient, err := keyexchange.DecodePublic(recipientPublic)
	if err != nil || pcvSize < 0 {
		return "", keyexchange.ErrOpen
	}
	return keyexchange.SealFileKey(sender, recipient, key, pcvHash, uint64(pcvSize))
}

func fileKeyJSON(sender keyexchange.PublicIdentity, key, hash []byte, size uint64) (string, error) {
	defer wipeBytes(key)
	out, err := json.Marshal(map[string]any{
		"senderFingerprint": sender.Fingerprint(),
		"keyBase64":         base64.StdEncoding.EncodeToString(key),
		"sha256Base64":      base64.StdEncoding.EncodeToString(hash),
		"size":              size,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// OpenFileKeyWithIdentity opens a wrapped per-file key with one
// stored identity. JSON: senderFingerprint, keyBase64, sha256Base64,
// size. The caller matches the hash against the received .pcv and
// checks the sender fingerprint before decrypting, and saves the key
// in the vault only with explicit consent.
func OpenFileKeyWithIdentity(agreementPrivate, signingSeed, message string) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	sender, key, hash, size, err := keyexchange.OpenFileKeyPortable(id, message)
	if err != nil {
		return "", err
	}
	return fileKeyJSON(sender, key, hash, size)
}

// OpenFileKeyWithDevice opens a wrapped per-file key addressed to
// this slot's device-bound identity, agreeing through Keystore.
func OpenFileKeyWithDevice(agreementPublic, signingPublic []byte, exchanger ECDHExchanger, message string) (string, error) {
	opener, err := deviceOpener(agreementPublic, signingPublic, exchanger)
	if err != nil {
		return "", err
	}
	sender, key, hash, size, err := keyexchange.OpenFileKey(opener, message)
	if err != nil {
		return "", err
	}
	return fileKeyJSON(sender, key, hash, size)
}
