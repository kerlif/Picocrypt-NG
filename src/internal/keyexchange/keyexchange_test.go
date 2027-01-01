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

var testPlaintext = []byte("سلام 🔐 مرحبا")

func rangeBytes(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func senderIdentity() Identity {
	return Identity{AgreementPrivate: rangeBytes(1, 32), SigningSeed: rangeBytes(33, 32)}
}

func recipientIdentity() Identity {
	return Identity{AgreementPrivate: rangeBytes(65, 32), SigningSeed: rangeBytes(97, 32)}
}

// Fixed vectors generated with an independent implementation
// (Python cryptography: HKDF-SHA256, XChaCha20-Poly1305, RFC 9180
// HPKE DHKEM(X25519,HKDF-SHA256)+HKDF-SHA256+ChaCha20-Poly1305,
// Ed25519) from the fixed keys above.
const (
	vectorSymmetric = "3DNK1:AQEQERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY31H3+684Vd9/dYgTgJj1tu9R1/J1Yi7eqLlhz3wi1eENPrgUnk7p+sA=="
	vectorIdentity  = "3DNI1:AQFksQGx0L5ahwS9B4+YlQAfwD6On5Ui8YjdEo2YRtSEZogtDqOyhk56WH8+aYzqRFmZgxLmVeBfpei1EZ2LqsjNCNiq2YbYs9mK"
	vectorRecipient = "3DNR1:AQGIMYa4ALQdXPBClpXamzzE8yjrzRhKbkgvpXjBA/BsdwWTUBna77QqcG2EuAmDu0NS7yw/H4WEKJmL4NJqoRPfbvx6ci8Unfe8RIsayIkgHBht/8XKArIcQSkdA3tGqaXLhOGJqd4F/mz3XPmziJQfT8kgDlbz8QAYe40nnrTDdt+25PL1HJtagP8yaJfNHRtDsFuHIBGaxM75+uWjGqJY7K97hDt1aQS6z6Dfy+fAwHTcGjQMj7xL3MkSIPLfpXTHEJMeGuWbitp30g=="
)

func TestGoldenSymmetricVector(t *testing.T) {
	opened, err := OpenSymmetric(rangeBytes(0, 32), vectorSymmetric)
	if err != nil || !bytes.Equal(opened, testPlaintext) {
		t.Fatalf("golden symmetric vector: %v %q", err, opened)
	}
}

func TestGoldenIdentityVector(t *testing.T) {
	public, err := DecodePublic(vectorIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if public.Name != "تنسي" {
		t.Fatalf("name %q", public.Name)
	}
	want := "E10C 16A1 6130 FAA2 EEE4 39C3 C4ED DDEA C1EC DE64 0454 EA58 0671 9FC2 36B1 013D"
	if public.Fingerprint() != want {
		t.Fatalf("fingerprint %s", public.Fingerprint())
	}
	encoded, err := EncodePublic(public)
	if err != nil || encoded != vectorIdentity {
		t.Fatalf("re-encode: %v %s", err, encoded)
	}
}

func TestGoldenRecipientVector(t *testing.T) {
	sender, opened, err := OpenRecipient(recipientIdentity(), vectorRecipient)
	if err != nil || !bytes.Equal(opened, testPlaintext) {
		t.Fatalf("golden recipient vector: %v %q", err, opened)
	}
	want := "DB52 9D7D DFFB 8726 D70B CD70 F8EA 1509 5A90 8196 B8EA B52E 035E A7F8 2F5B 2BD8"
	if sender.Fingerprint() != want {
		t.Fatalf("sender fingerprint %s", sender.Fingerprint())
	}
}

func TestSymmetricRoundtripArabicEmoji(t *testing.T) {
	key := rangeBytes(7, 32)
	sealed, err := SealSymmetric(key, testPlaintext)
	if err != nil || !strings.HasPrefix(sealed, "3DNK1:") {
		t.Fatalf("seal: %v %s", err, sealed)
	}
	opened, err := OpenSymmetric(key, sealed)
	if err != nil || !bytes.Equal(opened, testPlaintext) {
		t.Fatalf("open: %v %q", err, opened)
	}
	if out, err := OpenSymmetric(rangeBytes(9, 32), sealed); err == nil || out != nil {
		t.Fatal("wrong key must fail with no output")
	}
}

func TestRecipientRoundtripArabicEmoji(t *testing.T) {
	sender, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPublic, err := recipient.Public("مستلم")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealRecipient(sender, recipientPublic, testPlaintext)
	if err != nil || !strings.HasPrefix(sealed, "3DNR1:") {
		t.Fatalf("seal: %v %s", err, sealed)
	}
	gotSender, opened, err := OpenRecipient(recipient, sealed)
	if err != nil || !bytes.Equal(opened, testPlaintext) {
		t.Fatalf("open: %v %q", err, opened)
	}
	senderPublic, _ := sender.Public("")
	if gotSender.Fingerprint() != senderPublic.Fingerprint() {
		t.Fatal("sender fingerprint mismatch")
	}
	other, _ := GenerateIdentity()
	if _, out, err := OpenRecipient(other, sealed); err == nil || out != nil {
		t.Fatal("other identity must not open recipient text")
	}
}

func tamperEveryByte(t *testing.T, prefix, message string, open func(string) error) {
	t.Helper()
	blob, err := base64.StdEncoding.DecodeString(message[len(prefix):])
	if err != nil {
		t.Fatal(err)
	}
	for i := range blob {
		mutated := append([]byte(nil), blob...)
		mutated[i] ^= 1
		if err := open(prefix + base64.StdEncoding.EncodeToString(mutated)); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
}

func TestTamperEveryByteSymmetric(t *testing.T) {
	tamperEveryByte(t, prefixSymmetric, vectorSymmetric, func(m string) error {
		out, err := OpenSymmetric(rangeBytes(0, 32), m)
		if err == nil && out != nil {
			t.Fatal("output on failure")
		}
		return err
	})
}

func TestTamperEveryByteRecipient(t *testing.T) {
	tamperEveryByte(t, prefixRecipient, vectorRecipient, func(m string) error {
		_, out, err := OpenRecipient(recipientIdentity(), m)
		if err == nil && out != nil {
			t.Fatal("output on failure")
		}
		return err
	})
}

func TestTamperEveryByteIdentity(t *testing.T) {
	// Name bytes may change (untrusted suggestion) but then the
	// fingerprint must stay identical; every other byte must reject
	// or change the fingerprint.
	blob, _ := base64.StdEncoding.DecodeString(vectorIdentity[len(prefixIdentity):])
	base, _ := DecodePublic(vectorIdentity)
	for i := range blob {
		mutated := append([]byte(nil), blob...)
		mutated[i] ^= 1
		decoded, err := DecodePublic(prefixIdentity + base64.StdEncoding.EncodeToString(mutated))
		if err == nil && decoded.Fingerprint() == base.Fingerprint() && i < identityFixedLen {
			t.Fatalf("tampered header/key byte %d kept fingerprint", i)
		}
	}
}

func TestUnknownRejected(t *testing.T) {
	for _, m := range []string{"", "3DNK1:", "3DNK1:!!!", "PCTK1:AAAA",
		"3DNK2:" + vectorSymmetric[len(prefixSymmetric):],
		strings.Repeat("A", maxTextSize*2)} {
		if out, err := OpenSymmetric(rangeBytes(0, 32), m); err == nil || out != nil {
			t.Fatalf("accepted %q", m[:min(len(m), 16)])
		}
	}
	if _, err := SealSymmetric(rangeBytes(0, 32), make([]byte, maxTextSize+1)); err == nil {
		t.Fatal("oversize accepted")
	}
	if _, err := SealSymmetric(rangeBytes(0, 31), testPlaintext); err == nil {
		t.Fatal("short key accepted")
	}
}

func FuzzDecodePublic(f *testing.F) {
	f.Add(vectorIdentity)
	f.Add("3DNI1:")
	f.Fuzz(func(t *testing.T, message string) {
		if len(message) > 4096 {
			t.Skip()
		}
		public, err := DecodePublic(message)
		if err == nil {
			if _, err := EncodePublic(public); err != nil {
				t.Fatalf("decoded identity does not re-encode: %v", err)
			}
		}
	})
}

func FuzzOpenSymmetric(f *testing.F) {
	f.Add(vectorSymmetric)
	f.Add("3DNK1:")
	f.Fuzz(func(t *testing.T, message string) {
		if len(message) > maxTextSize*2 {
			t.Skip()
		}
		out, err := OpenSymmetric(rangeBytes(0, 32), message)
		if err != nil && out != nil {
			t.Fatal("output on failure")
		}
	})
}

func FuzzOpenRecipient(f *testing.F) {
	f.Add(vectorRecipient)
	f.Add("3DNR1:")
	f.Fuzz(func(t *testing.T, message string) {
		if len(message) > maxTextSize*2 {
			t.Skip()
		}
		_, out, err := OpenRecipient(recipientIdentity(), message)
		if err != nil && out != nil {
			t.Fatal("output on failure")
		}
	})
}

// Device-bound identity (phase 5): P-256 keys stand in for Keystore
// keys here; on device the private halves never leave Keystore and
// sign/agree through callbacks.
func deviceKeys(t *testing.T) (Sender, Opener, PublicIdentity) {
	t.Helper()
	agree, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := DevicePublic("جهاز", agree.PublicKey().Bytes(),
		elliptic.Marshal(elliptic.P256(), signing.X, signing.Y))
	if err != nil {
		t.Fatal(err)
	}
	sender := Sender{Public: pub, Sign: func(transcript []byte) ([]byte, error) {
		digest := sha256.Sum256(transcript)
		return ecdsa.SignASN1(rand.Reader, signing, digest[:])
	}}
	return sender, Opener{Public: pub, PrivateKey: agree}, pub
}

func TestDeviceIdentityPublicRoundtrip(t *testing.T) {
	_, _, pub := deviceKeys(t)
	encoded, err := EncodePublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePublic(encoded)
	if err != nil || decoded.Type != IdentityDevice ||
		decoded.Fingerprint() != pub.Fingerprint() || decoded.Name != "جهاز" {
		t.Fatalf("device identity roundtrip: %v %+v", err, decoded)
	}
}

func TestDeviceRecipientRoundtrip(t *testing.T) {
	sender, opener, pub := deviceKeys(t)
	sealed, err := SealRecipientSigned(sender, pub, testPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	gotSender, opened, err := OpenRecipientWith(opener, sealed)
	if err != nil || !bytes.Equal(opened, testPlaintext) ||
		gotSender.Fingerprint() != pub.Fingerprint() {
		t.Fatalf("device roundtrip: %v %q", err, opened)
	}
	// A portable identity cannot open device-recipient text, and a
	// device opener cannot open portable-recipient text.
	if _, out, err := OpenRecipient(recipientIdentity(), sealed); err == nil || out != nil {
		t.Fatal("portable identity must not open device text")
	}
	portableSealed, err := SealRecipient(senderIdentity(),
		mustPublic(t, recipientIdentity()), testPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := OpenRecipientWith(opener, portableSealed); err == nil || out != nil {
		t.Fatal("device identity must not open portable text")
	}
	// Device sender to portable recipient, and portable sender to
	// device recipient, both verify.
	cross, err := SealRecipientSigned(sender, mustPublic(t, recipientIdentity()), testPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	gotSender, opened, err = OpenRecipient(recipientIdentity(), cross)
	if err != nil || !bytes.Equal(opened, testPlaintext) ||
		gotSender.Fingerprint() != pub.Fingerprint() {
		t.Fatalf("device-to-portable: %v %q", err, opened)
	}
	cross2, err := SealRecipient(senderIdentity(), pub, testPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, opened, err = OpenRecipientWith(opener, cross2); err != nil ||
		!bytes.Equal(opened, testPlaintext) {
		t.Fatalf("portable-to-device: %v %q", err, opened)
	}
}

func mustPublic(t *testing.T, id Identity) PublicIdentity {
	t.Helper()
	pub, err := id.Public("")
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestDeviceExportMode3(t *testing.T) {
	sender, opener, pub := deviceKeys(t)
	sealed, err := SealExportRecipientSigned(sender, pub, testPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := ExportMode(sealed)
	if err != nil || mode != 3 {
		t.Fatalf("export mode %d %v", mode, err)
	}
	if _, out, err := OpenExportRecipient(recipientIdentity(), sealed); err == nil || out != nil {
		t.Fatal("portable identity must not open device export")
	}
	gotSender, payload, err := OpenExportRecipientWith(opener, sealed)
	if err != nil || !bytes.Equal(payload, testPlaintext) ||
		gotSender.Fingerprint() != pub.Fingerprint() {
		t.Fatalf("device export: %v %q", err, payload)
	}
	// A device recipient message is not an export and vice versa.
	text, err := SealRecipientSigned(sender, pub, testPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := OpenExportRecipientWith(opener, text); err == nil || out != nil {
		t.Fatal("recipient text must not open as export")
	}
}
