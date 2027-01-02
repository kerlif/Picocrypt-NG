# 3DN Vault formats and security limits

This document describes the formats this fork adds on top of Picocrypt NG.
File encryption (PCV3) is inherited unchanged; see
[`Internals.md`](../Internals.md) and
[`SECURITY_CONTRACT.md`](SECURITY_CONTRACT.md) for it. Nothing here is a
compatibility promise for experimental builds, and none of the new formats
has had an independent security audit yet.

## Common rules

- Every text format is a prefix (`3DNT1:` etc.) followed by base64. The
  prefix and the binary header are authenticated as associated data, so a
  payload cannot be replayed under a different prefix or header.
- Unknown versions, types, algorithms, trailing bytes and oversized inputs
  are rejected with a single generic error and no output. Failure never
  reveals which check failed.
- Text payloads are limited to 256 KiB.
- The Android app has no INTERNET permission and no network code.

## `3DNT1:` — password text

Base64 of `version | KDF profile | salt (16) | nonce (24) | ciphertext+tag`.
Argon2id profile 1 is 64 MiB, 3 passes, 4 lanes; only known KDF profiles
are accepted, so a crafted header cannot force weaker or absurd parameters.
The key encrypts with XChaCha20-Poly1305. Legacy `PCTX1:` messages remain
readable; their prefix was outside the AAD, and prefix swapping in either
direction fails authentication.

## Vault file

Two fixed 64 KiB slots in random order. Each slot has its own salt and
nonce and random padding inside the authenticated plaintext; an unused
slot is random bytes. Opening tries both slots; saving reseals the open
slot and preserves the other slot's bytes. The real and decoy passwords
are both set only at creation, must differ, and new passwords under 16
characters are rejected. The decoy starts empty and is filled by the user.
An outer AES-GCM Android Keystore wrapper and atomic writes protect the
file at rest; a corrupt vault file errors and is never deleted. Limits:
100 contacts, 100 key items, names up to 64 bytes, secrets up to 192
bytes; a worst-case full vault is proven by test to fit the slot.

The optional fingerprint lock guards the app UI only. It is deliberately
never tied to opening the vault, so it cannot reveal which slot is real.
Screenshots are always forbidden in the Text and Vault tabs. Leaving the
app or 120 seconds of inactivity locks the vault and text from any tab,
cancels running operations, and wipes any armed vault keyfile (which also
expires after 120 seconds on its own).

## `3DNI1:` — public identity

Version/type plus both public keys: X25519 + Ed25519 for a portable
identity (private half inside the encrypted vault slot), or P-256 ECDH +
ECDSA for a device-bound identity (private keys inside Android Keystore,
StrongBox first with fallback, never exported). The displayed name is
untrusted. The fingerprint is SHA-256 over the type and both public keys,
shown in groups of 4; compare it over another channel before trusting a
contact.

## `3DNK1:` — symmetric key text

Salt (16) and nonce (24); HKDF-SHA256 from a 32-byte vault key, then
XChaCha20-Poly1305 with prefix+header as AAD.

## `3DNR1:` — recipient text

HPKE (DHKEM(X25519 or P-256, HKDF-SHA256) + HKDF-SHA256 +
ChaCha20-Poly1305) to a contact. The header carries no recipient
identifier. The sender key and signature live inside the ciphertext; the
signature covers the prefix, version, algorithm, recipient fingerprint,
encapsulated key and content with length-delimited encoding. Decryption
shows the sender as trusted only when the signature fingerprint matches a
saved contact; otherwise it reports a valid signature from an unknown
sender.

## `3DNE1:` — vault export

- Mode 1: HPKE to a contact, signed inside, domain-separated from
  `3DNR1:`. Sends only items the user selects — never identities or
  contacts — and the importer rejects any identity in such a payload.
- Mode 2: backup passphrase (Argon2id 64 MiB / 3 / 4 +
  XChaCha20-Poly1305). New passphrases need at least six words of 3+
  characters and 32+ characters in total; short-token passphrases such as
  `a b c d e f` are refused, while existing backups still import. This is
  the only full-vault transfer mode.
- Mode 3: HPKE to a device-bound identity.

Device-bound identities are excluded from every export. Import shows a
preview of names and types only (plus the sender fingerprint in recipient
modes), saves nothing before confirmation, merges into the open slot
only, and skips exact duplicates and name conflicts. Export and import
work by copy/paste or through a file; the paste fields are height-capped
with internal scrolling so a long code cannot hide the password field.

## Fresh-file copy size

A freshly written document can carry a stale block-aligned provider size
smaller than the real file. The copy adopts a larger `fstat` size only
for an unbounded regular file at offset 0, records it before copying (so
the native selection fingerprint, staging plan, keyfile and multi-file
paths all use it), requires the copied byte count to equal it, and
re-checks `fstat` size and modification time afterwards, so a file still
growing is rejected rather than encrypted incomplete. If the provider
size catches up during the copy it is accepted only when it equals
`fstat` before/after and the copied bytes with all other metadata
unchanged; a modification-time or MIME change rejects the copy for a
fresh retry.

## Limits and honest boundaries

- No account, no server, no password reset: a forgotten vault, decoy or
  export passphrase cannot be recovered by anyone.
- The decoy slot is plausible-deniability support, not a guarantee: file
  sizes, timestamps and app-usage metadata remain visible on the device.
- Clipboard clearing is best-effort: sensitive copies are marked on
  Android 13+ and a clear is attempted after 60 seconds without reading
  the clipboard back, but process death, OEM clipboard history or sync,
  or the receiving app can retain the content.
- The six-word passphrase generator draws uniformly from the 7776-word
  EFF large wordlist (CC BY 3.0 US), about 77.5 bits; hyphenated words
  are excluded from the draw so word counting stays exact.
- Keystore protection level depends on the device (software, TEE or
  StrongBox); the app reports the real level and never claims hardware
  backing it does not have. The vault password remains the basis.
- If a contact export from a build before the P0 fixes was ever sent,
  treat every secret and identity in that vault as exposed and rotate
  them.
- Until an independent specialist review of the vault, identity and
  export formats is done, treat 3DN Vault as personal, experimental
  software and keep another copy of anything important.
