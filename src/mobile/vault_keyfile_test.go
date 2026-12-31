package mobile

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
)

// A vault file key supplied from memory must be indistinguishable from the
// same bytes in a keyfile on disk: encrypt via the sentinel, decrypt via a
// real keyfile file (the desktop Picocrypt NG path).
func TestVaultKeyfileMemoryMatchesKeyfileFile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		temp := t.TempDir()
		plain := writePCV3MobileFile(t, temp, "plain.txt", "vault keyfile contents")
		volume := filepath.Join(temp, "plain.txt.pcv")
		out := filepath.Join(temp, "out.txt")
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(i + 1)
		}
		keyfilePath := filepath.Join(temp, "vault.key")
		if err := os.WriteFile(keyfilePath, key, 0o600); err != nil {
			t.Fatal(err)
		}

		if SetVaultKeyfile(make([]byte, 31)) {
			t.Fatal("short vault key accepted")
		}
		armed := append([]byte(nil), key...)
		if !SetVaultKeyfile(armed) {
			t.Fatal("vault key refused")
		}
		if !allZero(armed) {
			t.Fatal("caller vault key slice not wiped")
		}
		start := StartPCV3(
			pcv3WriteTestEnvelope("write-normal", "keyfiles", "unordered", "standard", false, "", plain, volume, []string{vaultKeyfileSentinel}),
			nil,
		)
		if start == nil || start.Code() != "" || start.Operation() == nil {
			t.Fatalf("vault-key encrypt start = %#v", start)
		}
		operation := start.Operation()
		t.Cleanup(func() { cleanupOperation(operation.ID()) })
		synctest.Wait()
		if snapshot := operation.Snapshot(); snapshot.Outcome() != "success" {
			t.Fatalf("vault-key encrypt outcome = %s", pcv3MobileSnapshotText(snapshot))
		}
		// Pending key is one-shot: a second sentinel start must refuse.
		again := StartPCV3(
			pcv3TestEnvelope("read-normal", "keyfiles", "unordered", volume, out, []string{vaultKeyfileSentinel}),
			nil,
		)
		if again == nil || again.Code() != pcv3BridgeKeyfileUnavailable {
			t.Fatalf("second sentinel start = %#v", again)
		}
		// Desktop path: same bytes as a keyfile file decrypt the volume.
		dec := StartPCV3(
			pcv3TestEnvelope("read-normal", "keyfiles", "unordered", volume, out, []string{keyfilePath}),
			nil,
		)
		if dec == nil || dec.Code() != "" || dec.Operation() == nil {
			t.Fatalf("keyfile-file decrypt start = %#v", dec)
		}
		decOperation := dec.Operation()
		t.Cleanup(func() { cleanupOperation(decOperation.ID()) })
		synctest.Wait()
		if snapshot := decOperation.Snapshot(); snapshot.Outcome() != "success" {
			t.Fatalf("keyfile-file decrypt outcome = %s", pcv3MobileSnapshotText(snapshot))
		}
		got, err := os.ReadFile(out)
		if err != nil || string(got) != "vault keyfile contents" {
			t.Fatalf("decrypted = %q, %v", got, err)
		}
	})
}
