// Package vaultslots implements the two-slot vault file: two fixed-size
// slots in random order. Each used slot is XChaCha20-Poly1305 with an
// Argon2id-derived key (same profile as PCTX1), its own salt and nonce,
// and random padding inside the authenticated plaintext, so every vault
// file is exactly FileSize bytes whether the second slot is used or not.
// An unused slot is random bytes. Opening always tries both slots, so
// timing does not reveal which slot matched.
package vaultslots

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	SlotSize   = 64 * 1024
	FileSize   = 2 * SlotSize
	headerLen  = 42 // version + profile + salt(16) + nonce(24)
	saltLen    = 16
	version    = 1
	profileID  = 1
	lenPrefix  = 4
	MaxContent = SlotSize - headerLen - chacha20poly1305.Overhead - lenPrefix
)

// ErrOpen is the single error for a wrong password, tampered data, or a
// malformed vault file.
var ErrOpen = errors.New("vaultslots: cannot open vault")

// ErrTooLarge is returned when content does not fit one slot.
var ErrTooLarge = errors.New("vaultslots: content too large")

// ErrSamePassword is returned when both slot passwords are identical.
var ErrSamePassword = errors.New("vaultslots: passwords must differ")

func deriveKey(password, salt []byte) []byte {
	// Profile 1, same as PCTX1: Argon2id 64 MiB, 3 passes, 4 lanes.
	return argon2.IDKey(password, salt, 3, 64*1024, 4, chacha20poly1305.KeySize)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func sealSlot(password, content []byte) ([]byte, error) {
	if len(content) > MaxContent {
		return nil, ErrTooLarge
	}
	slot := make([]byte, SlotSize)
	header := slot[:headerLen]
	header[0] = version
	header[1] = profileID
	if _, err := rand.Read(header[2:]); err != nil {
		return nil, err
	}
	plain := make([]byte, SlotSize-headerLen-chacha20poly1305.Overhead)
	defer wipe(plain)
	binary.BigEndian.PutUint32(plain[:lenPrefix], uint32(len(content)))
	copy(plain[lenPrefix:], content)
	if _, err := rand.Read(plain[lenPrefix+len(content):]); err != nil {
		return nil, err
	}
	key := deriveKey(password, header[2:2+saltLen])
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	aead.Seal(slot[headerLen:headerLen], header[2+saltLen:], plain, header)
	return slot, nil
}

func openSlot(password, slot []byte) ([]byte, bool) {
	if len(slot) != SlotSize {
		return nil, false
	}
	header := slot[:headerLen]
	// Always derive, even for a random unused slot, so both slots cost
	// the same time.
	key := deriveKey(password, header[2:2+saltLen])
	defer wipe(key)
	if header[0] != version || header[1] != profileID {
		return nil, false
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, header[2+saltLen:], slot[headerLen:], header)
	if err != nil {
		return nil, false
	}
	defer wipe(plain)
	if len(plain) < lenPrefix {
		return nil, false
	}
	n := binary.BigEndian.Uint32(plain[:lenPrefix])
	if int(n) > len(plain)-lenPrefix {
		return nil, false
	}
	content := make([]byte, n)
	copy(content, plain[lenPrefix:lenPrefix+n])
	return content, true
}

func randomSlot() ([]byte, error) {
	slot := make([]byte, SlotSize)
	_, err := rand.Read(slot)
	return slot, err
}

func assemble(first, second []byte) ([]byte, error) {
	file := make([]byte, 0, FileSize)
	flip, err := rand.Int(rand.Reader, big.NewInt(2))
	if err != nil {
		return nil, err
	}
	if flip.Int64() == 0 {
		file = append(file, first...)
		file = append(file, second...)
	} else {
		file = append(file, second...)
		file = append(file, first...)
	}
	return file, nil
}

// Create builds a vault with one used slot and one random slot.
func Create(password, content []byte) ([]byte, error) {
	used, err := sealSlot(password, content)
	if err != nil {
		return nil, err
	}
	unused, err := randomSlot()
	if err != nil {
		return nil, err
	}
	return assemble(used, unused)
}

// CreateDual builds a vault with two used slots (real and decoy). Both
// passwords are set only here, at creation, and must differ.
func CreateDual(passwordA, contentA, passwordB, contentB []byte) ([]byte, error) {
	if string(passwordA) == string(passwordB) {
		return nil, ErrSamePassword
	}
	slotA, err := sealSlot(passwordA, contentA)
	if err != nil {
		return nil, err
	}
	slotB, err := sealSlot(passwordB, contentB)
	if err != nil {
		return nil, err
	}
	return assemble(slotA, slotB)
}

// Open tries both slots and returns the matching content.
func Open(password, file []byte) ([]byte, error) {
	content, _, err := openWithIndex(password, file)
	return content, err
}

// OpenWithIndex is Open plus the position (0 or 1) of the slot the
// password opened, so the caller can pick that slot's device-bound
// Keystore key set. Both slots are always tried.
func OpenWithIndex(password, file []byte) ([]byte, int, error) {
	return openWithIndex(password, file)
}

func openWithIndex(password, file []byte) ([]byte, int, error) {
	if len(file) != FileSize {
		return nil, -1, ErrOpen
	}
	content0, ok0 := openSlot(password, file[:SlotSize])
	content1, ok1 := openSlot(password, file[SlotSize:])
	switch {
	case ok0 && !ok1:
		return content0, 0, nil
	case ok1 && !ok0:
		return content1, 1, nil
	default:
		wipe(content0)
		wipe(content1)
		return nil, -1, ErrOpen
	}
}

// Save re-seals the slot that password opens with new content and fresh
// salt/nonce. The other slot's bytes are preserved exactly: it cannot be
// re-encrypted from inside without its own password.
func Save(password, file, content []byte) ([]byte, error) {
	_, index, err := openWithIndex(password, file)
	if err != nil {
		return nil, err
	}
	sealed, err := sealSlot(password, content)
	if err != nil {
		return nil, err
	}
	out := make([]byte, FileSize)
	copy(out, file)
	copy(out[index*SlotSize:], sealed)
	return out, nil
}
