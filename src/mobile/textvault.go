package mobile

import (
	"errors"
	"unicode/utf8"

	"Picocrypt-NG/internal/textcrypt"
)

// SealText encrypts plaintext with the PCTX1 text format. The password
// slice is wiped before returning, on success and on failure.
func SealText(password []byte, plaintext string) (string, error) {
	defer wipeBytes(password)
	if !utf8.ValidString(plaintext) {
		return "", textcrypt.ErrOpen
	}
	return textcrypt.Seal(password, []byte(plaintext))
}

// OpenText decrypts a PCTX1 message. Any failure returns a single generic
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

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
