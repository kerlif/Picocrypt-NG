package vaultslots

import (
	"bytes"
	"testing"
)

var (
	pwReal  = []byte("correct horse battery staple extra words")
	pwDecoy = []byte("ordinary shopping list password here")
)

func TestCreateOpenRoundtripFixedSize(t *testing.T) {
	content := []byte(`{"entries":[{"name":"مفتاح","secret":"abc"}]}`)
	file, err := Create(pwReal, content)
	if err != nil {
		t.Fatal(err)
	}
	if len(file) != FileSize {
		t.Fatalf("size = %d, want %d", len(file), FileSize)
	}
	got, err := Open(pwReal, file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("got %q want %q", got, content)
	}
}

func TestWrongPasswordFails(t *testing.T) {
	file, err := Create(pwReal, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(pwDecoy, file)
	if err != ErrOpen || got != nil {
		t.Fatalf("got %q err %v, want nil ErrOpen", got, err)
	}
}

func TestDualBothOpenSameSize(t *testing.T) {
	single, err := Create(pwReal, []byte("real"))
	if err != nil {
		t.Fatal(err)
	}
	dual, err := CreateDual(pwReal, []byte("real-content"), pwDecoy, []byte("decoy-content"))
	if err != nil {
		t.Fatal(err)
	}
	if len(single) != len(dual) {
		t.Fatalf("sizes differ: %d vs %d", len(single), len(dual))
	}
	real, err := Open(pwReal, dual)
	if err != nil || string(real) != "real-content" {
		t.Fatalf("real = %q err %v", real, err)
	}
	decoy, err := Open(pwDecoy, dual)
	if err != nil || string(decoy) != "decoy-content" {
		t.Fatalf("decoy = %q err %v", decoy, err)
	}
}

func TestDualSamePasswordRejected(t *testing.T) {
	if _, err := CreateDual(pwReal, []byte("a"), pwReal, []byte("b")); err != ErrSamePassword {
		t.Fatalf("err = %v, want ErrSamePassword", err)
	}
}

func TestSavePreservesOtherSlot(t *testing.T) {
	file, err := CreateDual(pwReal, []byte("real-1"), pwDecoy, []byte("decoy-1"))
	if err != nil {
		t.Fatal(err)
	}
	_, realIndex, err := openWithIndex(pwReal, file)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := Save(pwReal, file, []byte("real-2"))
	if err != nil {
		t.Fatal(err)
	}
	other := 1 - realIndex
	if !bytes.Equal(updated[other*SlotSize:(other+1)*SlotSize], file[other*SlotSize:(other+1)*SlotSize]) {
		t.Fatal("other slot bytes changed on save")
	}
	got, err := Open(pwReal, updated)
	if err != nil || string(got) != "real-2" {
		t.Fatalf("real after save = %q err %v", got, err)
	}
	decoy, err := Open(pwDecoy, updated)
	if err != nil || string(decoy) != "decoy-1" {
		t.Fatalf("decoy after save = %q err %v", decoy, err)
	}
}

func TestCorruptFileFails(t *testing.T) {
	file, err := Create(pwReal, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(pwReal, file[:len(file)-1]); err != ErrOpen {
		t.Fatalf("truncated err = %v, want ErrOpen", err)
	}
	tampered := bytes.Clone(file)
	// Flip a byte in each slot's ciphertext region in turn; the used slot
	// must fail, and the random slot never opens.
	for _, pos := range []int{100, SlotSize + 100} {
		t2 := bytes.Clone(file)
		t2[pos] ^= 0x01
		_ = tampered
		if _, err := Open(pwReal, t2); err == nil {
			// Only acceptable if pos was in the random slot.
			_, idx, _ := openWithIndex(pwReal, file)
			hitSlot := pos / SlotSize
			if hitSlot == idx {
				t.Fatalf("tamper at %d in used slot opened", pos)
			}
		}
	}
}

func TestTooLargeRejected(t *testing.T) {
	if _, err := Create(pwReal, make([]byte, MaxContent+1)); err != ErrTooLarge {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
