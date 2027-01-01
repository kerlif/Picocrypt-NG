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
