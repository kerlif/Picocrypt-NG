package mobile

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

type fakeExchanger struct{ priv *ecdh.PrivateKey }

func (f fakeExchanger) ECDH(remotePublicKey []byte) ([]byte, error) {
	remote, err := ecdh.P256().NewPublicKey(remotePublicKey)
	if err != nil {
		return nil, err
	}
	return f.priv.ECDH(remote)
}

func TestHpkeSpikeWithExternalExchanger(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	status, err := HpkeSpike(priv.PublicKey().Bytes(), fakeExchanger{priv: priv})
	if err != nil {
		t.Fatal(err)
	}
	if status == "" {
		t.Fatal("empty status")
	}
	if _, err := HpkeSpike([]byte{1, 2, 3}, fakeExchanger{priv: priv}); err == nil {
		t.Fatal("bad public key accepted")
	}
}
