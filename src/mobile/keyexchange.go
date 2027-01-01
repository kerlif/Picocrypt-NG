package mobile

import (
	"encoding/base64"
	"encoding/json"

	"Picocrypt-NG/internal/keyexchange"
)

// GeneratePortableIdentity creates a portable identity for one vault
// slot and returns JSON: name, agreementPrivate and signingSeed
// (Base64), and the shareable 3DNI1 publicIdentity.
func GeneratePortableIdentity(name string) (string, error) {
	id, err := keyexchange.GenerateIdentity()
	if err != nil {
		return "", err
	}
	pub, err := id.Public(name)
	if err != nil {
		return "", err
	}
	encoded, err := keyexchange.EncodePublic(pub)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{
		"name":             name,
		"agreementPrivate": base64.StdEncoding.EncodeToString(id.AgreementPrivate),
		"signingSeed":      base64.StdEncoding.EncodeToString(id.SigningSeed),
		"publicIdentity":   encoded,
		"fingerprint":      pub.Fingerprint(),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// IdentityFingerprint validates a 3DNI1 public identity and returns
// its full fingerprint in groups of 4, for contact confirmation.
func IdentityFingerprint(publicIdentity string) (string, error) {
	pub, err := keyexchange.DecodePublic(publicIdentity)
	if err != nil {
		return "", err
	}
	return pub.Fingerprint(), nil
}

func decodeIdentity(agreementPrivate, signingSeed string) (keyexchange.Identity, error) {
	priv, err := base64.StdEncoding.DecodeString(agreementPrivate)
	if err != nil {
		return keyexchange.Identity{}, err
	}
	seed, err := base64.StdEncoding.DecodeString(signingSeed)
	if err != nil {
		wipeBytes(priv)
		return keyexchange.Identity{}, err
	}
	return keyexchange.Identity{AgreementPrivate: priv, SigningSeed: seed}, nil
}

// PublicIdentityFor derives the shareable 3DNI1 and fingerprint from a
// stored identity; the vault schema does not store the public copy.
func PublicIdentityFor(name, agreementPrivate, signingSeed string) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	pub, err := id.Public(name)
	if err != nil {
		return "", err
	}
	encoded, err := keyexchange.EncodePublic(pub)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{
		"publicIdentity": encoded,
		"fingerprint":    pub.Fingerprint(),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// IdentityInfo validates a pasted 3DNI1 and returns its suggested
// name and full fingerprint, for contact confirmation.
func IdentityInfo(publicIdentity string) (string, error) {
	pub, err := keyexchange.DecodePublic(publicIdentity)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{
		"name":        pub.Name,
		"fingerprint": pub.Fingerprint(),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SealRecipientText encrypts to a contact 3DNI1, signed by the
// sender identity inside the ciphertext (3DNR1).
func SealRecipientText(agreementPrivate, signingSeed, recipientPublic, plaintext string) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	recipient, err := keyexchange.DecodePublic(recipientPublic)
	if err != nil {
		return "", err
	}
	return keyexchange.SealRecipient(id, recipient, []byte(plaintext))
}

// OpenRecipientText decrypts a 3DNR1 with one stored identity and
// returns JSON: content and the sender fingerprint. Trust is the
// caller's contact check against that fingerprint.
func OpenRecipientText(agreementPrivate, signingSeed, message string) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	sender, content, err := keyexchange.OpenRecipient(id, message)
	if err != nil {
		return "", err
	}
	defer wipeBytes(content)
	out, err := json.Marshal(map[string]string{
		"content":           string(content),
		"senderFingerprint": sender.Fingerprint(),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SealSymmetricText encrypts under a Base64 32-byte vault key (3DNK1).
func SealSymmetricText(keyBase64, plaintext string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(keyBase64)
	if err != nil {
		return "", err
	}
	defer wipeBytes(key)
	return keyexchange.SealSymmetric(key, []byte(plaintext))
}

// OpenSymmetricText decrypts a 3DNK1 under a Base64 32-byte vault key.
func OpenSymmetricText(keyBase64, message string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(keyBase64)
	if err != nil {
		return "", err
	}
	defer wipeBytes(key)
	content, err := keyexchange.OpenSymmetric(key, message)
	if err != nil {
		return "", err
	}
	defer wipeBytes(content)
	return string(content), nil
}

// SealExportToRecipient exports the vault payload to a contact 3DNI1,
// signed by the sender identity inside the ciphertext (3DNE1 mode 1).
func SealExportToRecipient(agreementPrivate, signingSeed, recipientPublic, payload string) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	recipient, err := keyexchange.DecodePublic(recipientPublic)
	if err != nil {
		return "", err
	}
	return keyexchange.SealExportRecipient(id, recipient, []byte(payload))
}

// OpenExportFromRecipient opens a recipient-mode 3DNE1 with one stored
// identity; JSON: payload and senderFingerprint for the preview.
func OpenExportFromRecipient(agreementPrivate, signingSeed, message string) (string, error) {
	id, err := decodeIdentity(agreementPrivate, signingSeed)
	if err != nil {
		return "", err
	}
	defer wipeBytes(id.AgreementPrivate)
	defer wipeBytes(id.SigningSeed)
	sender, payload, err := keyexchange.OpenExportRecipient(id, message)
	if err != nil {
		return "", err
	}
	defer wipeBytes(payload)
	out, err := json.Marshal(map[string]string{
		"payload":           string(payload),
		"senderFingerprint": sender.Fingerprint(),
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SealExportWithPassword exports the vault payload under a backup
// password (3DNE1 mode 2). The password slice is wiped.
func SealExportWithPassword(password []byte, payload string) (string, error) {
	defer wipeBytes(password)
	return keyexchange.SealExportPassword(password, []byte(payload))
}

// OpenExportWithPassword opens a password-mode 3DNE1. The password
// slice is wiped.
func OpenExportWithPassword(password []byte, message string) (string, error) {
	defer wipeBytes(password)
	payload, err := keyexchange.OpenExportPassword(password, message)
	if err != nil {
		return "", err
	}
	defer wipeBytes(payload)
	return string(payload), nil
}

// ExportModeOf reports 1 (recipient) or 2 (password) for a 3DNE1.
func ExportModeOf(message string) (int, error) {
	return keyexchange.ExportMode(message)
}
