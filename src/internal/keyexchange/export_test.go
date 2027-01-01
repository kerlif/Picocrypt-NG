package keyexchange

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestExportRecipientRoundtrip(t *testing.T) {
	sender, _ := GenerateIdentity()
	recipient, _ := GenerateIdentity()
	recipientPub, _ := recipient.Public("صديق 🔐")
	payload := []byte(`{"entries":[{"n":"مفتاح","s":"سر 🔑"}]}`)
	msg, err := SealExportRecipient(sender, recipientPub, payload)
	if err != nil || !strings.HasPrefix(msg, prefixExport) {
		t.Fatalf("seal: %v", err)
	}
	if mode, _ := ExportMode(msg); mode != exportModeRecipient {
		t.Fatalf("mode %d", mode)
	}
	gotSender, got, err := OpenExportRecipient(recipient, msg)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("open: %v", err)
	}
	senderPub, _ := sender.Public("")
	if gotSender.Fingerprint() != senderPub.Fingerprint() {
		t.Fatal("sender fingerprint mismatch")
	}
	// Other identity cannot open; recipient text cannot replay as export.
	other, _ := GenerateIdentity()
	if _, _, err := OpenExportRecipient(other, msg); err == nil {
		t.Fatal("other identity opened export")
	}
	text, _ := SealRecipient(sender, recipientPub, payload)
	if _, _, err := OpenExportRecipient(recipient, text); err == nil {
		t.Fatal("3DNR1 replayed as export")
	}
	if _, err := OpenExportPassword([]byte("x"), msg); err == nil {
		t.Fatal("recipient export opened by password")
	}
}

func TestExportPasswordRoundtripAndTamper(t *testing.T) {
	payload := []byte("نسخة احتياطية 🔐")
	msg, err := SealExportPassword([]byte("one-two-three-four-five-six"), payload)
	if err != nil {
		t.Fatal(err)
	}
	if mode, _ := ExportMode(msg); mode != exportModePassword {
		t.Fatalf("mode %d", mode)
	}
	got, err := OpenExportPassword([]byte("one-two-three-four-five-six"), msg)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("open: %v", err)
	}
	if _, err := OpenExportPassword([]byte("wrong"), msg); err == nil {
		t.Fatal("wrong password opened")
	}
	blob, _ := base64.StdEncoding.DecodeString(msg[len(prefixExport):])
	for i := range blob {
		tampered := append([]byte(nil), blob...)
		tampered[i] ^= 1
		bad := prefixExport + base64.StdEncoding.EncodeToString(tampered)
		if out, err := OpenExportPassword([]byte("one-two-three-four-five-six"), bad); err == nil || out != nil {
			t.Fatalf("tamper at %d opened", i)
		}
	}
}

func FuzzOpenExport(f *testing.F) {
	f.Add(prefixExport + "AAAA")
	f.Add(prefixExport)
	f.Add("3DNE1:not-base64!!")
	id, _ := GenerateIdentity()
	f.Fuzz(func(t *testing.T, msg string) {
		if len(msg) > 512*1024 {
			t.Skip()
		}
		_, _ = OpenExportPassword([]byte("pw"), msg)
		_, _, _ = OpenExportRecipient(id, msg)
		_, _ = ExportMode(msg)
	})
}
