package keyexchange

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestFileSignatureRoundtripAndTamper(t *testing.T) {
	signer, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("ملف للاختبار 📄")
	hash := sha256.Sum256(content)
	sig, err := SignFileHashPortable(signer, hash[:], uint64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sig, "3DNS1:") {
		t.Fatalf("prefix: %s", sig)
	}
	got, err := VerifyFileHash(sig, hash[:], uint64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := signer.Public("")
	if got.Fingerprint() != pub.Fingerprint() {
		t.Fatal("fingerprint mismatch")
	}
	// One changed byte in the file is detected.
	altered := append([]byte(nil), content...)
	altered[0] ^= 1
	alteredHash := sha256.Sum256(altered)
	if _, err := VerifyFileHash(sig, alteredHash[:], uint64(len(content))); err == nil {
		t.Fatal("altered file verified")
	}
	// Wrong size is detected.
	if _, err := VerifyFileHash(sig, hash[:], uint64(len(content))+1); err == nil {
		t.Fatal("wrong size verified")
	}
	// Tampering any byte of the signature blob fails.
	blob, err := base64.StdEncoding.DecodeString(sig[len("3DNS1:"):])
	if err != nil {
		t.Fatal(err)
	}
	for i := range blob {
		tampered := append([]byte(nil), blob...)
		tampered[i] ^= 1
		msg := "3DNS1:" + base64.StdEncoding.EncodeToString(tampered)
		if _, err := VerifyFileHash(msg, hash[:], uint64(len(content))); err == nil {
			t.Fatalf("tampered byte %d verified", i)
		}
	}
	// Trailing bytes and unknown prefix are rejected.
	if _, err := VerifyFileHash(sig+"AAAA", hash[:], uint64(len(content))); err == nil {
		t.Fatal("trailing bytes verified")
	}
	if _, err := VerifyFileHash("3DNR1:"+sig[len("3DNS1:"):], hash[:], uint64(len(content))); err == nil {
		t.Fatal("wrong prefix verified")
	}
}

func TestDeviceFileSignature(t *testing.T) {
	agree, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signPub := elliptic.Marshal(elliptic.P256(), signKey.X, signKey.Y)
	pub, err := DevicePublic("", agree.PublicKey().Bytes(), signPub)
	if err != nil {
		t.Fatal(err)
	}
	sender := Sender{Public: pub, Sign: func(transcript []byte) ([]byte, error) {
		digest := sha256.Sum256(transcript)
		return ecdsa.SignASN1(rand.Reader, signKey, digest[:])
	}}
	hash := sha256.Sum256([]byte("device signed"))
	sig, err := SignFileHash(sender, hash[:], 13)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyFileHash(sig, hash[:], 13)
	if err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint() != pub.Fingerprint() || got.Type != IdentityDevice {
		t.Fatal("device signer mismatch")
	}
}

func TestFileKeyWrapRoundtripAndOtherRecipient(t *testing.T) {
	sender, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPub, _ := recipient.Public("مستلم")
	key := bytes.Repeat([]byte{7}, 32)
	pcvHash := sha256.Sum256([]byte("fake pcv bytes"))
	wrapped, err := SealFileKeyPortable(sender, recipientPub, key, pcvHash[:], 14)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(wrapped, "3DNE1:") {
		t.Fatalf("prefix: %s", wrapped)
	}
	gotSender, gotKey, gotHash, gotSize, err := OpenFileKeyPortable(recipient, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	senderPub, _ := sender.Public("")
	if gotSender.Fingerprint() != senderPub.Fingerprint() {
		t.Fatal("sender fingerprint mismatch")
	}
	if !bytes.Equal(gotKey, key) || !bytes.Equal(gotHash, pcvHash[:]) || gotSize != 14 {
		t.Fatal("payload mismatch")
	}
	// Another recipient cannot open the key.
	if _, _, _, _, err := OpenFileKeyPortable(other, wrapped); err == nil {
		t.Fatal("other recipient opened the file key")
	}
	// A vault export is never replayed as a file key, and vice versa.
	export, err := SealExportRecipient(sender, recipientPub, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := OpenFileKeyPortable(recipient, export); err == nil {
		t.Fatal("vault export opened as file key")
	}
	if _, _, err := OpenExportRecipient(recipient, wrapped); err == nil {
		t.Fatal("file key opened as vault export")
	}
}
