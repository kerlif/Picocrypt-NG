<a href="https://github.com/kerlif/3DN-Vault/actions/workflows/my-android.yml"><img src="https://github.com/kerlif/3DN-Vault/actions/workflows/my-android.yml/badge.svg"></a>

<p align="center"><img align="center" src="/images/3dn-vault-logo.svg" width="256" alt="3DN Vault"></p>

# 3DN Vault

3DN Vault encrypts files, text and keys locally on Android. It is a fork of
[Picocrypt NG](https://github.com/Picocrypt-NG/Picocrypt-NG): the file
encryption core (PCV3) is inherited unchanged, and three tabs are added on
top of it — **Files**, **Text** and **Vault** — with an encrypted key vault
that has a decoy slot, portable and device-bound identities, contacts, and
signed recipient messages. Everything runs offline; the Android app declares
no `INTERNET` permission.

3DN Vault is free software under the GNU General Public License v3.0 (see
[LICENSE](LICENSE)). The name is written **3DN**; the Android package is
`io.github.kerlif.mdnvault` because a package segment cannot start with a
digit (`m` is `3` rotated 180°).

<br>
<table align="center">
  <tr>
    <td align="center" width="50%"><img src="/images/screenshot-files.svg" width="100%" alt="3DN Vault Files tab on Android"></td>
    <td align="center" width="50%"><img src="/images/screenshot-text.svg" width="100%" alt="3DN Vault Text tab on Android"></td>
  </tr>
  <tr>
    <td align="center"><strong>Files</strong></td>
    <td align="center"><strong>Text</strong></td>
  </tr>
</table>

<p align="center"><em>Screenshots from the actual Android app: the Files and Text tabs. The Vault tab cannot be screenshotted — screenshots are always forbidden there by design.</em></p>

<!--  DO NOT REMOVE (but you can add more lines)  -->
# History

3DN Vault is a fork of Picocrypt NG, itself a community-developed
continuation of the archived [Picocrypt](https://github.com/Picocrypt)
project.

*The original Picocrypt author does not endorse, develop, nor support
Picocrypt NG. Neither the Picocrypt nor the Picocrypt NG maintainers endorse,
develop, nor support 3DN Vault.*

When referencing Picocrypt NG, please always include the "NG" suffix to
ensure distinction. When referencing this fork, please use "3DN Vault" so
its added formats and security properties are not attributed upstream.
<!--/ DO NOT REMOVE  -->

# Downloads

Read the [features and limitations](#features) before using 3DN Vault.

There is no stable release yet. Current Android builds are produced by the
`my-android` GitHub Actions workflow in this repository and signed with the
project's own key; download the APK artifact from a successful run and
verify it before installing. Desktop, CLI and browser builds of the
inherited core are published by
[Picocrypt NG](https://github.com/Picocrypt-NG/Picocrypt-NG/releases/latest),
not by this fork.

## Android

The native Android app requires Android 8.0 or newer and supports
<code>armeabi-v7a</code>, <code>arm64-v8a</code>, <code>x86</code>, and
<code>x86_64</code>. PCV3 file operations require sufficient available memory
for the fixed 1 GiB KDF, including on 32-bit devices. The Text and Vault
features use a lighter 64 MiB Argon2id profile (see
[Technical details](#technical-details)) and work on phones where the file
KDF is heavy.

**APK verification:**

- Application ID: `io.github.kerlif.mdnvault`
- The signing-certificate fingerprint will be published here with the first
  stable release. Until then, verify the APK came from a workflow run in
  this repository and check its checksum against the run artifact.

Verify the APK signature and certificate with
`apksigner verify --print-certs <apk>`.

When you select a folder, the Android app shows the file and empty folder
counts. Review any proposed omissions and name changes before copying. A
virtual document may need to be exported from its original app first. If you
accept omissions, keep the originals. Your storage provider may change
modification times on extraction.

For local Android builds and architecture details, see
<a href="android/README.md">android/README.md</a>.

## Desktop, CLI and Web

This repository still carries the inherited Picocrypt NG desktop, CLI and
browser code, but 3DN Vault releases target Android. For maintained desktop,
command-line and browser builds, use
[Picocrypt NG](https://github.com/Picocrypt-NG/Picocrypt-NG). Files encrypted
by 3DN Vault's Files tab are ordinary PCV3 volumes and open in Picocrypt NG;
the Text and Vault formats below are specific to this fork.

## Translations

The inherited interface bundles application UI catalogs for English, Russian,
German, French, Spanish, Simplified Chinese, Hindi, Korean, Arabic, Catalan,
Estonian, Finnish, Italian, Brazilian Portuguese, Japanese, Polish,
Ukrainian, Turkish, Traditional Chinese, Dutch, Indonesian, Persian,
Vietnamese, European Portuguese, Czech, Swedish, Hebrew, Bengali, Thai, and
Romanian. New 3DN Vault strings ship in Arabic, French and English; other
languages fall back until they are translated. The in-app settings (gear
icon) can follow the system language or force Arabic, French or English on
every supported Android version; changing it restarts the screen and locks
Text and Vault. The (i) icon opens a short in-app guide to the three tabs
and the safety rules.

# Scope

3DN Vault encrypts selected files and folders, short text messages, and a
small vault of keys and identities. It does not provide full-disk
encryption, cloud sync, or account recovery: there is no server and no
password reset. New file encryption uses PCV3; supported legacy v1/v2
volumes remain readable.

# Features

The app has three swipeable tabs. **Files** is the inherited Picocrypt NG
file encryption. **Text** encrypts and decrypts short messages.
**Vault** stores keys, identities and contacts behind a password, with an
optional decoy slot.

<ul>
	<li><strong>Files (PCV3, unchanged)</strong>: Password, keyfiles, or both; Paranoid mode (Serpent-CTR plus HMAC-SHA3); Reed-Solomon error correction; compression; split into chunks; D1 deniable containers; comments (plaintext in Normal mode — never put secrets in them). A 32-byte key stored in the vault can be armed in memory as a keyfile for one operation (it expires after 120 seconds and is wiped on lock), without writing a temporary plaintext keyfile. See <a href="Internals.md">Internals</a> for the PCV3 format.</li>
	<li><strong>Text (<code>3DNT1:</code>)</strong>: Encrypt short text with a password and copy or share the result. XChaCha20-Poly1305 with Argon2id (64 MiB, 3 passes, 4 lanes), the prefix and header authenticated as AAD, a 256 KiB limit, and a single generic error with no output on failure. Legacy <code>PCTX1:</code> messages remain readable. Sensitive copies are marked on Android 13+ and a clipboard clear is attempted after 60 seconds without reading the clipboard back; the clear is best-effort, not guaranteed (process death, OEM clipboard history or sync, or the receiving app can retain it), and it also clears anything copied from another app in that minute.</li>
	<li><strong>Vault with decoy slot</strong>: Two fixed 64 KiB slots in random order, each sealed with its own salt and nonce and random padding inside the authenticated plaintext; an unused slot is random bytes. The real and decoy passwords are both set only at creation and must differ; opening tries both slots, and saving reseals the open slot while preserving the other slot's bytes. The decoy starts empty and is filled by the user — there is no fixed decoy content. New vault passwords under 16 characters are rejected, and a six-word passphrase generator is built in, drawing uniformly from the 7776-word EFF large wordlist (Electronic Frontier Foundation, CC BY 3.0 US, https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt), about 77.5 bits. A copy button appears only while the generated words are still exactly in both password fields; it uses the sensitive clipboard clear, and the warning beside it states that losing the words loses the vault.</li>
	<li><strong>Identities and contacts (<code>3DNI1:</code>)</strong>: Portable X25519/Ed25519 identities whose private half stays inside the encrypted vault slot, plus contacts imported from their public identity string after comparing the full SHA-256 fingerprint over another channel (the add-contact dialog stays open until verification returns, so the fingerprint confirmation appears on the first attempt).</li>
	<li><strong>Recipient messages (<code>3DNR1:</code>)</strong>: HPKE (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305) to a contact, signed inside the ciphertext by one of your identities; the header carries no recipient identifier. Decryption shows the sender as trusted only when the signature fingerprint matches a saved contact.</li>
	<li><strong>Symmetric key messages (<code>3DNK1:</code>)</strong>: Encrypt text directly with a 32-byte key stored in the vault (HKDF-SHA256 + XChaCha20-Poly1305).</li>
	<li><strong>Encrypted export / import (<code>3DNE1:</code>)</strong>: Export the vault by copy/paste or save it to a file, and import by paste or from a file, either encrypted to a contact (HPKE, signed inside) or with a backup passphrase of at least six words of 3+ characters and 32+ characters in total (Argon2id + XChaCha20-Poly1305); short-token passphrases such as "a b c d e f" are refused, while existing backups still import. Import shows a preview of names and types only, merges into the open slot after confirmation, and skips exact duplicates. The paste fields are height-capped with internal scrolling, so a long import code cannot push the export-password field off screen. Device-bound identities are never exported. Exporting <em>to a contact</em> sends only items you select — never identities or contacts — and the importer rejects any identity found in such a payload. Full-vault transfer is backup-passphrase only.</li>
	<li><strong>Device-bound identity</strong>: On Android 12 (API 31)+, each vault slot also has a P-256 ECDH/ECDSA identity generated inside Android Keystore (StrongBox first, with fallback). Private keys never leave Keystore and are excluded from every export. See <a href="#device-bound-identity-android">below</a>.</li>
	<li><strong>Fresh-file copy size</strong>: A freshly written document can carry a stale block-aligned provider size (for example 5,373,952 declared while <code>fstat</code> reports the complete 11,290,905-byte regular file). The adopted size is recorded before copying, so the native selection fingerprint, staging plan, keyfile and multi-file paths all use it instead of rejecting bytes beyond the stale recorded size. The copy accepts that larger <code>fstat</code> size only for an unbounded regular file at offset 0, requires the copied byte count to equal it, and re-checks <code>fstat</code> size and modification time after copying, so a file still growing is rejected. If the provider size catches up during the copy it is accepted only when it equals <code>fstat</code> before/after and the copied bytes with all other metadata unchanged; a modification-time or MIME change rejects the copy for a fresh retry.</li>
	<li><strong>Locking</strong>: One activity-level lock owner: leaving the app or 120 seconds of inactivity locks the vault and text tabs from any tab, cancels running operations, and wipes any armed vault keyfile. Screenshots are always forbidden in Text and Vault, including mid-swipe. An optional fingerprint lock guards the app UI only — it never opens the vault, so it cannot expose which slot is real. Its unlock screen follows the system light/dark theme and shows the centered 3DN logo with a small pill button below; one tap opens the system prompt, which on Android 10+ also offers the device PIN, pattern or password beside the fingerprint.</li>
</ul>

# Technical details

| Format | Purpose | Construction |
|---|---|---|
| PCV3 (`.pcv`) | Files | Inherited unchanged: XChaCha20, keyed BLAKE2b-512, Argon2id fixed 1 GiB; Paranoid adds Serpent-256-CTR + HMAC-SHA3-512 |
| `3DNT1:` | Password text | Argon2id 64 MiB / 3 / 4 → XChaCha20-Poly1305, prefix+header as AAD, known KDF profiles only, 256 KiB limit |
| Vault file | Keys, identities, contacts | Two fixed 64 KiB slots, random order, per-slot salt/nonce, random padding inside authenticated plaintext, outer AES-GCM Android Keystore wrapper, atomic writes |
| `3DNI1:` | Public identity | Version/type + X25519 + Ed25519 (portable) or P-256 (device-bound); fingerprint = SHA-256 over type + both public keys |
| `3DNK1:` | Symmetric text | HKDF-SHA256 from a 32-byte vault key → XChaCha20-Poly1305, prefix+header as AAD |
| `3DNR1:` | Recipient text | HPKE DHKEM(X25519 or P-256) + HKDF-SHA256 + ChaCha20-Poly1305, sender key and signature inside the ciphertext |
| `3DNE1:` | Vault export | Mode 1: HPKE to a contact, signed inside. Mode 2: Argon2id 64 MiB / 3 / 4 + XChaCha20-Poly1305 backup passphrase. Mode 3: HPKE to a device-bound identity |

Full format descriptions and security limits live in
<a href="docs/FORMATS.md">docs/FORMATS.md</a>.

Unknown versions, types, algorithms, trailing bytes and oversized inputs are
rejected with a single generic error and no output. The new formats are
covered by independent golden vectors, tamper and wrong-key tests, and
parser fuzzing. File encryption itself is not redesigned by this fork.

Vault limits: 100 contacts, 100 key items, names up to 64 bytes, secrets up
to 192 bytes; a worst-case full vault is proven by test to fit the fixed
slot size, and a clear error is shown before any write that would not fit.

# Security

For more information on how the inherited file format handles cryptography,
see <a href="Internals.md">Internals</a> for the technical details.

3DN Vault protects stored data and assumes a trusted host while credentials
and plaintext are in use. It does not protect against a compromised endpoint
or attempt to prevent side-channel analysis. There is no network code in the
Android app and no account to recover: a forgotten vault password, decoy
password or export passphrase cannot be reset by anyone.

The decoy slot is plausible-deniability support, not a guarantee: both slots
behave identically and the decoy content is whatever you put there, but
file sizes, timestamps and app-usage metadata remain visible to someone with
the device. The fingerprint lock is a UI lock only and is deliberately never
tied to opening the vault.

PCV3 authenticates its header, records and final record before publishing
ordinary plaintext. Legacy v1 lacks the v2 full-header HMAC. In legacy v2
keyfile volumes, the authentication, Serpent and rekey subkeys are
password-derived without the keyfile; recover these volumes and re-encrypt
them as PCV3.

If you ever sent a contact export made by a build before the P0 fixes, treat
every secret and identity that was in your vault at the time as exposed:
rotate them and re-encrypt what depends on them.

# AI Usage

AI tools (LLMs) assist development in this project. 3DN Vault builds on
Picocrypt NG, which builds on upstream Picocrypt commit `7e403a2`,
[audited by Radically Open Security in 2024](https://github.com/Picocrypt/storage/blob/main/Picocrypt.Audit.Report.pdf),
with subsequent v2 changes and the PCV3 format. The historical audit applies
to that upstream revision, not to later changes, PCV3, or any 3DN Vault
format. The vault, identity and export formats in this fork have not had an
independent security audit; until they do, treat 3DN Vault as personal,
experimental software and keep another copy of anything important.

# FAQ

**Does the "Delete files" feature shred files?**

No. 3DN Vault deletes files without securely erasing their contents. Copies
may remain in SSD storage, snapshots and backups. See the
[source-deletion limits](docs/SECURITY_CONTRACT.md#publication-and-source-retention).

**Is 3DN Vault quantum-secure?**

File and text encryption use symmetric cryptography with large security
margins, which is generally less affected by known quantum speedups than
public-key cryptography. Identities and recipient messages use X25519,
Ed25519 and P-256, which a large quantum computer could break. This is not
a guarantee against all future cryptanalytic developments; password strength
and endpoint security still matter.

**What happens if I forget my vault or export password?**

Nothing can recover it. There is no server, no reset and no backdoor. Keep
an encrypted export and its passphrase somewhere safe, separate from the
phone.

# Acknowledgements
Thank you to the Picocrypt and Picocrypt NG projects and contributors, whose
file-encryption core this fork inherits, and to the significant contributors
on [Open Collective](https://opencollective.com/picocrypt) who helped secure
the original Picocrypt project's audit:
<ul>
	<li><strong>Mikołaj ($1674)</strong></li>
	<li><strong>Guest ($842)</strong></li>
	<li><strong>YellowNight ($818)</strong></li>
	<li>Incognito ($135)</li>
	<li>akp ($98)</li>
	<li>JC ($90)</li>
	<li>evelian ($50)</li>
	<li>jp26 ($50)</li>
	<li>guest-116103ad ($50)</li>
	<li>Guest ($27)</li>
	<li>Gittan Pade ($25)</li>
	<li>Pokabu ($20)</li>
	<li>oli ($20)</li>
	<li>Bright ($20)</li>
	<li>Incognito ($20)</li>
	<li>Guest ($20)</li>
	<li>JokiBlue ($20)</li>
	<li>Guest ($20)</li>
	<li>Markus ($15)</li>
	<li>EN ($15)</li>
	<li>Guest ($13)</li>
	<li>Tybbs ($10)</li>
	<li>N. Chin ($10)</li>
	<li>Manjot ($10)</li>
	<li>Phil P. ($10)</li>
	<li>Raymond ($10)</li>
	<li>Cohen ($10)</li>
	<li>EuA ($10)</li>
	<li>geevade ($10)</li>
	<li>Guest ($10)</li>
</ul>
<!-- Last updated July 12, 2024 -->

## Device-bound identity (Android)

On Android 12 (API 31) and newer, each vault slot has a device-bound
identity: P-256 ECDH agreement and P-256 ECDSA signing keys generated
inside Android Keystore at vault creation or upgrade (StrongBox first,
with automatic fallback; both slot sets are always generated together,
even for an unused slot). The public half is a type-2 `3DNI1` identity
others can write to; recipient text to it is HPKE DHKEM(P-256,
HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305 through Go's
`crypto/hpke`, opened through a gomobile callback that runs ECDH
inside Keystore, and its signatures are ECDSA P-256/SHA-256 in ASN.1
DER form. Private keys never leave Keystore, are never exported, and
are excluded from every export payload. Clearing app data or
uninstalling removes them with the app; verify that on a real device
before relying on it, and keep an encrypted export as the recovery
path. Below API 31 the device identity is hidden.

The Vault tab's protection test runs on the open slot's real agreement
key: it seals a fixed test message to its public key, opens it through
Keystore, and verifies that a one-byte tamper is rejected.

The result popup shows only the protection level reported by
`KeyInfo.securityLevel`, with plain guidance per level:

| Level | Meaning |
|---|---|
| StrongBox | Dedicated security chip; strongest available |
| TEE | Isolated trusted environment in the processor |
| Software only | Protected by system software; an ordinary app cannot copy the key, but a compromised system (root, kernel exploit) could reach deeper than with hardware |
| Unknown | The device did not report a level; treat as software |

This key is an extra layer, never a replacement for the vault
password, and the app must state the real level rather than claim
hardware protection it does not have.
