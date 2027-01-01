package mobile

import (
	"encoding/json"

	"Picocrypt-NG/internal/keyexchange"
)

// DeviceSigner is implemented in Kotlin over an Android Keystore
// P-256 ECDSA private key. It returns an ASN.1 DER signature over
// SHA-256 of the data; the private key never leaves Keystore.
type DeviceSigner interface {
	Sign(data []byte) ([]byte, error)
}

func devicePublic(name string, agreementPublic, signingPublic []byte) (keyexchange.PublicIdentity, error) {
	return keyexchange.DevicePublic(name, agreementPublic, signingPublic)
}

func deviceSender(agreementPublic, signingPublic []byte, signer DeviceSigner) (keyexchange.Sender, error) {
	pub, err := devicePublic("", agreementPublic, signingPublic)
	if err != nil || signer == nil {
		return keyexchange.Sender{}, keyexchange.ErrOpen
	}
	return keyexchange.Sender{Public: pub, Sign: signer.Sign}, nil
}

func deviceOpener(agreementPublic, signingPublic []byte, exchanger ECDHExchanger) (keyexchange.Opener, error) {
	pub, err := devicePublic("", agreementPublic, signingPublic)
	if err != nil || exchanger == nil {
		return keyexchange.Opener{}, keyexchange.ErrOpen
	}
	priv, err := newKeystoreExchanger(agreementPublic, exchanger)
	if err != nil {
		return keyexchange.Opener{}, err
	}
	return keyexchange.Opener{Public: pub, PrivateKey: priv}, nil
}

// DevicePublicIdentity renders the shareable 3DNI1 and fingerprint of
// a device-bound identity from its two P-256 public keys.
func DevicePublicIdentity(name string, agreementPublic, signingPublic []byte) (string, error) {
	pub, err := devicePublic(name, agreementPublic, signingPublic)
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

// SealRecipientFromDevice encrypts to a contact 3DNI1 (portable or
// device-bound), signed by this slot's device-bound identity through
// Keystore (3DNR1).
func SealRecipientFromDevice(agreementPublic, signingPublic []byte, signer DeviceSigner, recipientPublic, plaintext string) (string, error) {
	sender, err := deviceSender(agreementPublic, signingPublic, signer)
	if err != nil {
		return "", err
	}
	recipient, err := keyexchange.DecodePublic(recipientPublic)
	if err != nil {
		return "", err
	}
	return keyexchange.SealRecipientSigned(sender, recipient, []byte(plaintext))
}

// OpenRecipientWithDevice decrypts a 3DNR1 addressed to this slot's
// device-bound identity, agreeing through Keystore. JSON: content
// and senderFingerprint.
func OpenRecipientWithDevice(agreementPublic, signingPublic []byte, exchanger ECDHExchanger, message string) (string, error) {
	opener, err := deviceOpener(agreementPublic, signingPublic, exchanger)
	if err != nil {
		return "", err
	}
	sender, content, err := keyexchange.OpenRecipientWith(opener, message)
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

// SealExportFromDevice exports the vault payload to a contact 3DNI1,
// signed by this slot's device-bound identity (3DNE1). The payload
// never contains device-bound private keys.
func SealExportFromDevice(agreementPublic, signingPublic []byte, signer DeviceSigner, recipientPublic, payload string) (string, error) {
	sender, err := deviceSender(agreementPublic, signingPublic, signer)
	if err != nil {
		return "", err
	}
	recipient, err := keyexchange.DecodePublic(recipientPublic)
	if err != nil {
		return "", err
	}
	return keyexchange.SealExportRecipientSigned(sender, recipient, []byte(payload))
}

// OpenExportWithDevice opens a recipient-mode 3DNE1 addressed to this
// slot's device-bound identity. JSON: payload and senderFingerprint.
func OpenExportWithDevice(agreementPublic, signingPublic []byte, exchanger ECDHExchanger, message string) (string, error) {
	opener, err := deviceOpener(agreementPublic, signingPublic, exchanger)
	if err != nil {
		return "", err
	}
	sender, payload, err := keyexchange.OpenExportRecipientWith(opener, message)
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
