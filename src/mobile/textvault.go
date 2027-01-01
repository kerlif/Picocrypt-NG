package mobile

import (
	"encoding/json"
	"errors"
	"unicode/utf8"

	"Picocrypt-NG/internal/textcrypt"
	"Picocrypt-NG/internal/vaultslots"
)

// SealText encrypts plaintext with the 3DNT1 text format. The password
// slice is wiped before returning, on success and on failure.
func SealText(password []byte, plaintext string) (string, error) {
	defer wipeBytes(password)
	if !utf8.ValidString(plaintext) {
		return "", textcrypt.ErrOpen
	}
	return textcrypt.Seal(password, []byte(plaintext))
}

// OpenText decrypts a 3DNT1 or legacy PCTX1 message. Any failure returns a single generic
// error and no output. The password slice is wiped before returning.
func OpenText(password []byte, message string) (string, error) {
	defer wipeBytes(password)
	plaintext, err := textcrypt.Open(password, message)
	if err != nil {
		return "", err
	}
	defer wipeBytes(plaintext)
	if !utf8.Valid(plaintext) {
		return "", errors.New("textcrypt: cannot open message")
	}
	return string(plaintext), nil
}

// CreateVault builds a two-slot vault file with one used slot. The
// password slice is wiped before returning.
func CreateVault(password []byte, content string) ([]byte, error) {
	defer wipeBytes(password)
	return vaultslots.Create(password, []byte(content))
}

// CreateVaultDual builds a vault with real and decoy slots. Both
// passwords are set only at creation and must differ; both slices are
// wiped before returning.
func CreateVaultDual(passwordA []byte, contentA string, passwordB []byte, contentB string) ([]byte, error) {
	defer wipeBytes(passwordA)
	defer wipeBytes(passwordB)
	return vaultslots.CreateDual(passwordA, []byte(contentA), passwordB, []byte(contentB))
}

// OpenVault tries both slots and returns the matching content. Any
// failure is a single generic error. The password slice is wiped.
func OpenVault(password []byte, file []byte) (string, error) {
	defer wipeBytes(password)
	content, err := vaultslots.Open(password, file)
	if err != nil {
		return "", err
	}
	defer wipeBytes(content)
	if !utf8.Valid(content) {
		return "", vaultslots.ErrOpen
	}
	return string(content), nil
}

// OpenVaultWithSlot is OpenVault plus the opened slot position (0 or
// 1) as JSON {content, slot}, so the app can use that slot's
// device-bound Keystore identity. The password slice is wiped.
func OpenVaultWithSlot(password []byte, file []byte) (string, error) {
	defer wipeBytes(password)
	content, slot, err := vaultslots.OpenWithIndex(password, file)
	if err != nil {
		return "", err
	}
	defer wipeBytes(content)
	if !utf8.Valid(content) {
		return "", vaultslots.ErrOpen
	}
	out, err := json.Marshal(map[string]any{
		"content": string(content),
		"slot":    slot,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SaveVault re-seals the slot the password opens, preserving the other
// slot's bytes exactly. The password slice is wiped.
func SaveVault(password []byte, file []byte, content string) ([]byte, error) {
	defer wipeBytes(password)
	return vaultslots.Save(password, file, []byte(content))
}

// ExportVault encrypts the opened slot's content as a 3DNT1 message
// under a separate export password. Both slices are wiped.
func ExportVault(password []byte, file []byte, exportPassword []byte) (string, error) {
	defer wipeBytes(password)
	defer wipeBytes(exportPassword)
	content, err := vaultslots.Open(password, file)
	if err != nil {
		return "", err
	}
	defer wipeBytes(content)
	return textcrypt.Seal(exportPassword, content)
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
