package mobile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
)

// ECDHExchanger is implemented in Kotlin over an Android Keystore
// P-256 private key. The private key never leaves Keystore; Go only
// receives the ECDH shared secret for one ephemeral public key.
type ECDHExchanger interface {
	ECDH(remotePublicKey []byte) ([]byte, error)
}

type keystoreExchanger struct {
	pub      *ecdh.PublicKey
	callback ECDHExchanger
}

func (k *keystoreExchanger) Curve() ecdh.Curve { return ecdh.P256() }

func (k *keystoreExchanger) PublicKey() *ecdh.PublicKey { return k.pub }

func (k *keystoreExchanger) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	secret, err := k.callback.ECDH(remote.Bytes())
	if err != nil {
		return nil, err
	}
	if len(secret) != 32 {
		wipeBytes(secret)
		return nil, errors.New("hpke spike: bad shared secret length")
	}
	return secret, nil
}

var errHpkeSpike = errors.New("hpke spike failed")

// newKeystoreExchanger wraps a Kotlin Keystore ECDH callback as an
// ecdh.KeyExchanger for HPKE DHKEM(P-256).
func newKeystoreExchanger(publicKey []byte, callback ECDHExchanger) (*keystoreExchanger, error) {
	pub, err := ecdh.P256().NewPublicKey(publicKey)
	if err != nil || callback == nil {
		return nil, errHpkeSpike
	}
	return &keystoreExchanger{pub: pub, callback: callback}, nil
}

// HpkeSpike is the phase 0 device-bound-key prototype: it seals a
// fixed test message to the Keystore public key with HPKE
// DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305, then
// opens it through the Kotlin ECDH callback, and checks that a
// tampered ciphertext fails. It returns a short status string with
// no secret material.
func HpkeSpike(publicKey []byte, callback ECDHExchanger) (string, error) {
	if callback == nil {
		return "", errHpkeSpike
	}
	pub, err := ecdh.P256().NewPublicKey(publicKey)
	if err != nil {
		return "", errHpkeSpike
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return "", errHpkeSpike
	}
	hpkePriv, err := hpke.NewDHKEMPrivateKey(&keystoreExchanger{pub: pub, callback: callback})
	if err != nil {
		return "", errHpkeSpike
	}
	info := []byte("picocrypt-text hpke spike v0")
	plaintext := []byte("اختبار HPKE 🔐 phase 0")
	sealed, err := hpke.Seal(hpkePub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
	if err != nil {
		return "", errHpkeSpike
	}
	opened, err := hpke.Open(hpkePriv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		wipeBytes(opened)
		return "", errHpkeSpike
	}
	wipeBytes(opened)
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	if bad, err := hpke.Open(hpkePriv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, tampered); err == nil {
		wipeBytes(bad)
		return "", errHpkeSpike
	}
	return "HPKE OK: DHKEM(P-256) + HKDF-SHA256 + ChaCha20-Poly1305, tamper rejected", nil
}
