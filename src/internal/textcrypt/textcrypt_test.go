package textcrypt

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// Golden vector generated with an independent implementation
// (argon2-cffi + PyCryptodome): password "correct horse battery staple",
// salt 00..0f, nonce 00..17, profile 1.
const goldenMessage = "PCTX1:AQEAAQIDBAUGBwgJCgsMDQ4PAAECAwQFBgcICQoLDA0ODxAREhMUFRYXOsO+byARoDRBQKXZBhQQxyBp8cXU0fdVdcPgy8JfQl4zeq+vHQ=="
const goldenPlaintext = "مرحبا TENSI 🔐"

func TestGoldenVectorOpens(t *testing.T) {
	got, err := Open([]byte("correct horse battery staple"), goldenMessage)
	if err != nil {
		t.Fatalf("Open(golden) error: %v", err)
	}
	if string(got) != goldenPlaintext {
		t.Fatalf("Open(golden) = %q, want %q", got, goldenPlaintext)
	}
}

func TestPrefixSwapFails(t *testing.T) {
	password := []byte("correct horse battery staple")
	// Legacy message relabelled as new must fail.
	swapped := prefix + goldenMessage[len(legacyPrefix):]
	if got, err := Open(password, swapped); err != ErrOpen || got != nil {
		t.Fatalf("legacy-as-new: got %q err %v", got, err)
	}
	// New message relabelled as legacy must fail.
	message, err := Seal(password, []byte(goldenPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	swapped = legacyPrefix + message[len(prefix):]
	if got, err := Open(password, swapped); err != ErrOpen || got != nil {
		t.Fatalf("new-as-legacy: got %q err %v", got, err)
	}
}

func TestRoundtripArabicEmoji(t *testing.T) {
	password := []byte("كلمة سر قوية 123")
	plaintext := []byte("نص عربي مع إيموجي 🔐✨ وأرقام 0123456789")
	message, err := Seal(password, plaintext)
	if err != nil {
		t.Fatalf("Seal error: %v", err)
	}
	if !strings.HasPrefix(message, prefix) {
		t.Fatalf("message missing prefix: %q", message)
	}
	got, err := Open(password, message)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("roundtrip = %q, want %q", got, plaintext)
	}
}

func TestWrongPasswordFailsNoOutput(t *testing.T) {
	got, err := Open([]byte("wrong password"), goldenMessage)
	if err != ErrOpen {
		t.Fatalf("err = %v, want ErrOpen", err)
	}
	if got != nil {
		t.Fatalf("output = %q, want nil", got)
	}
}

func TestTamperAnyByteFails(t *testing.T) {
	blob, err := base64.StdEncoding.DecodeString(goldenMessage[len(legacyPrefix):])
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("correct horse battery staple")
	for i := range blob {
		tampered := bytes.Clone(blob)
		tampered[i] ^= 0x01
		message := legacyPrefix + base64.StdEncoding.EncodeToString(tampered)
		got, err := Open(password, message)
		if err != ErrOpen || got != nil {
			t.Fatalf("tamper byte %d: got %q err %v, want nil ErrOpen", i, got, err)
		}
	}
}

func TestUnknownProfileRejected(t *testing.T) {
	blob, err := base64.StdEncoding.DecodeString(goldenMessage[len(legacyPrefix):])
	if err != nil {
		t.Fatal(err)
	}
	blob[1] = 99 // unknown KDF profile: must not derive with attacker parameters
	message := legacyPrefix + base64.StdEncoding.EncodeToString(blob)
	if _, err := Open([]byte("correct horse battery staple"), message); err != ErrOpen {
		t.Fatalf("err = %v, want ErrOpen", err)
	}
}

func TestMalformedRejected(t *testing.T) {
	for _, message := range []string{"", "hello", "3DNT1:", "3DNT1:!!!", "3DNT2:AAAA", "PCTX2:AAAA", "3DNK1:AAAA"} {
		if _, err := Open([]byte("pw"), message); err != ErrOpen {
			t.Fatalf("Open(%q) err = %v, want ErrOpen", message, err)
		}
	}
}

func TestTooLargeRejected(t *testing.T) {
	if _, err := Seal([]byte("pw"), make([]byte, maxTextSize+1)); err != ErrTooLarge {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
