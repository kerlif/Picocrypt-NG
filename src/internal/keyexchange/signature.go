package keyexchange

// 3DNS1 file signature and the per-file key wrap for sending a file
// to a recipient (files-and-identity spec step 3).
//
// 3DNS1 is a separate file signing the SHA-256 (computed streaming by
// the caller) and size of a file, plus the signer fingerprint. The
// filename is not signed and never relied on. Layout (Base64 with
// prefix, first decoded byte is the version):
//
//	version(1) | signerType(1) | agreeLen(1) | agreementPublic |
//	signLen(1) | signingPublic | size(8, big-endian) | sha256(32) |
//	sigLen(2, big-endian) | signature
//
// The signature transcript is length-delimited and domain-separated:
// "3dn file signature v1", prefix, version, signer type, signer
// fingerprint, sha256, size. A portable signer signs Ed25519 raw; a
// device-bound signer signs ECDSA P-256/SHA-256 ASN.1 DER through
// Keystore. Verification returns the signer public identity; whether
// that fingerprint is trusted is the caller's contact check, giving
// the three results: trusted, valid signature from unknown, invalid.
//
// Sending a file to a recipient: the caller generates a fresh 32-byte
// file key for that file only, encrypts with the core as a keyfile
// only, then wraps the key here in 3DNE1 signed to the recipient
// public key together with the SHA-256 and size of the resulting
// .pcv. The wrap uses its own HPKE info string, so a vault export can
// never be replayed as a file key or vice versa. On receipt the
// caller verifies the sender signature (inside the wrap) and that
// the hash matches the received .pcv before decrypting; the key is
// saved in the vault only with explicit consent.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
)

const prefixSignature = "3DNS1:"

const (
	fileKeyPayloadLen = 1 + keySize + sha256.Size + 8
	signatureFixedLen = 2 + 1 + 1 + 8 + sha256.Size + 2
)

func fileSignatureTranscript(signer PublicIdentity, hash []byte, size uint64) []byte {
	var buf bytes.Buffer
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], size)
	writeField(&buf, []byte("3dn file signature v1"))
	writeField(&buf, []byte(prefixSignature))
	writeField(&buf, []byte{version})
	writeField(&buf, []byte{signer.Type})
	writeField(&buf, signer.FingerprintBytes())
	writeField(&buf, hash)
	writeField(&buf, sizeBuf[:])
	return buf.Bytes()
}

// SignFileHash signs a file hash and size with any Sender, including
// a device-bound identity signing through Keystore (3DNS1).
func SignFileHash(sender Sender, hash []byte, size uint64) (string, error) {
	if !sender.Public.valid() || sender.Sign == nil || len(hash) != sha256.Size {
		return "", ErrOpen
	}
	signature, err := sender.Sign(fileSignatureTranscript(sender.Public, hash, size))
	if err != nil || len(signature) == 0 || len(signature) > 255 {
		return "", ErrOpen
	}
	if sender.Public.Type == IdentityPortable && len(signature) != ed25519.SignatureSize {
		return "", ErrOpen
	}
	blob := make([]byte, 0, signatureFixedLen+2*deviceKeyLen+len(signature))
	blob = append(blob, version, sender.Public.Type,
		byte(len(sender.Public.AgreementPublic)))
	blob = append(blob, sender.Public.AgreementPublic...)
	blob = append(blob, byte(len(sender.Public.SigningPublic)))
	blob = append(blob, sender.Public.SigningPublic...)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], size)
	blob = append(blob, sizeBuf[:]...)
	blob = append(blob, hash...)
	var sigLen [2]byte
	binary.BigEndian.PutUint16(sigLen[:], uint16(len(signature)))
	blob = append(blob, sigLen[:]...)
	blob = append(blob, signature...)
	return prefixSignature + base64.StdEncoding.EncodeToString(blob), nil
}

// SignFileHashPortable is SignFileHash with a stored portable identity.
func SignFileHashPortable(signer Identity, hash []byte, size uint64) (string, error) {
	s, err := PortableSender(signer)
	if err != nil {
		return "", err
	}
	return SignFileHash(s, hash, size)
}

// VerifyFileHash verifies a 3DNS1 signature against a file hash and
// size. It returns the signer public identity on a valid signature;
// trust is the caller's contact check. Any tampering, unknown
// version/type, or trailing bytes: ErrOpen and no output.
func VerifyFileHash(message string, hash []byte, size uint64) (PublicIdentity, error) {
	if len(hash) != sha256.Size || !strings.HasPrefix(message, prefixSignature) {
		return PublicIdentity{}, ErrOpen
	}
	blob, err := decodePrefixed(message, prefixSignature,
		signatureFixedLen+32+32+ed25519.SignatureSize,
		signatureFixedLen+2*deviceKeyLen+255)
	if err != nil {
		return PublicIdentity{}, err
	}
	signerType := blob[1]
	probe := PublicIdentity{Type: signerType}
	keyLen := probe.keyLen()
	if signerType != IdentityPortable && signerType != IdentityDevice {
		return PublicIdentity{}, ErrOpen
	}
	if len(blob) < 3+keyLen+1 {
		return PublicIdentity{}, ErrOpen
	}
	if int(blob[2]) != keyLen || int(blob[3+keyLen]) != keyLen {
		return PublicIdentity{}, ErrOpen
	}
	headLen := 3 + keyLen + 1 + keyLen + 8 + sha256.Size + 2
	if len(blob) < headLen {
		return PublicIdentity{}, ErrOpen
	}
	signer := PublicIdentity{
		Type:            signerType,
		AgreementPublic: append([]byte(nil), blob[3:3+keyLen]...),
		SigningPublic:   append([]byte(nil), blob[4+keyLen:4+2*keyLen]...),
	}
	if !signer.valid() {
		return PublicIdentity{}, ErrOpen
	}
	signedSize := binary.BigEndian.Uint64(blob[4+2*keyLen : 12+2*keyLen])
	signedHash := blob[12+2*keyLen : 12+2*keyLen+sha256.Size]
	sigLen := int(binary.BigEndian.Uint16(blob[headLen-2 : headLen]))
	if sigLen == 0 || sigLen > 255 || len(blob) != headLen+sigLen {
		return PublicIdentity{}, ErrOpen
	}
	if signedSize != size || !bytes.Equal(signedHash, hash) {
		return PublicIdentity{}, ErrOpen
	}
	signature := blob[headLen:]
	transcript := fileSignatureTranscript(signer, hash, size)
	switch signerType {
	case IdentityPortable:
		if sigLen != ed25519.SignatureSize ||
			!ed25519.Verify(ed25519.PublicKey(signer.SigningPublic), transcript, signature) {
			return PublicIdentity{}, ErrOpen
		}
	case IdentityDevice:
		pub, err := parseP256Public(signer.SigningPublic)
		if err != nil {
			return PublicIdentity{}, ErrOpen
		}
		digest := sha256.Sum256(transcript)
		if !ecdsa.VerifyASN1(pub, digest[:], signature) {
			return PublicIdentity{}, ErrOpen
		}
	}
	return signer, nil
}

// SealFileKey wraps a per-file key in 3DNE1 signed to the recipient,
// together with the SHA-256 and size of the encrypted .pcv result.
func SealFileKey(sender Sender, recipient PublicIdentity, key, pcvHash []byte, pcvSize uint64) (string, error) {
	if len(key) != keySize || len(pcvHash) != sha256.Size {
		return "", ErrOpen
	}
	payload := make([]byte, 0, fileKeyPayloadLen)
	payload = append(payload, version)
	payload = append(payload, key...)
	payload = append(payload, pcvHash...)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], pcvSize)
	payload = append(payload, sizeBuf[:]...)
	defer wipe(payload)
	return sealRecipient(prefixExport, "3dn file key wrap v1", sender, recipient, payload, true)
}

// SealFileKeyPortable is SealFileKey with a stored portable identity.
func SealFileKeyPortable(sender Identity, recipient PublicIdentity, key, pcvHash []byte, pcvSize uint64) (string, error) {
	s, err := PortableSender(sender)
	if err != nil {
		return "", err
	}
	return SealFileKey(s, recipient, key, pcvHash, pcvSize)
}

// OpenFileKey opens a wrapped per-file key with any Opener and
// verifies the sender signature inside. It returns the sender public
// identity, the file key, and the SHA-256 and size of the .pcv the
// key belongs to; the caller must match the hash against the
// received file before decrypting. Another recipient cannot open it.
func OpenFileKey(opener Opener, message string) (PublicIdentity, []byte, []byte, uint64, error) {
	sender, payload, err := openRecipient(prefixExport, "3dn file key wrap v1", opener, message, true)
	if err != nil {
		return PublicIdentity{}, nil, nil, 0, err
	}
	defer wipe(payload)
	if len(payload) != fileKeyPayloadLen || payload[0] != version {
		return PublicIdentity{}, nil, nil, 0, ErrOpen
	}
	key := append([]byte(nil), payload[1:1+keySize]...)
	hash := append([]byte(nil), payload[1+keySize:1+keySize+sha256.Size]...)
	size := binary.BigEndian.Uint64(payload[1+keySize+sha256.Size:])
	return sender, key, hash, size, nil
}

// OpenFileKeyPortable is OpenFileKey with a stored portable identity.
func OpenFileKeyPortable(recipient Identity, message string) (PublicIdentity, []byte, []byte, uint64, error) {
	opener, err := PortableOpener(recipient)
	if err != nil {
		return PublicIdentity{}, nil, nil, 0, err
	}
	return OpenFileKey(opener, message)
}
