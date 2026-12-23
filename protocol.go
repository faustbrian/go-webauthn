package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/big"
)

type authenticatorData struct {
	flags      byte
	counter    uint32
	id, key    []byte
	aaguid     [16]byte
	extensions map[any]any
	algorithm  Algorithm
}

func parseAuthenticator(wire []byte, rpid string, registration bool) (authenticatorData, error) {
	var a authenticatorData
	if len(wire) < 37 || len(wire) > 4096 {
		return a, Invalid{Field: "authenticator_data"}
	}
	rp := sha256.Sum256([]byte(rpid))
	if !bytes.Equal(wire[:32], rp[:]) {
		return a, Denied{}
	}
	a.flags = wire[32]
	a.counter = binary.BigEndian.Uint32(wire[33:37])
	// WebAuthn CR20260526 §7.1/7.2: this selected profile requires both UP and
	// UV; reserved bits are zero, BE is immutable and BS without BE is invalid.
	if a.flags&0x05 != 0x05 || a.flags&0x22 != 0 || a.flags&0x10 != 0 && a.flags&0x08 == 0 {
		return a, Denied{}
	}
	offset := 37
	if registration {
		if a.flags&0x40 == 0 || len(wire) < 55 {
			return a, Invalid{Field: "attested_credential"}
		}
		copy(a.aaguid[:], wire[37:53])
		n := int(binary.BigEndian.Uint16(wire[53:55]))
		offset = 55
		if n == 0 || n > 1024 || n > len(wire)-offset {
			return a, Invalid{Field: "credential_id"}
		}
		a.id = bytes.Clone(wire[offset : offset+n])
		offset += n
		r := cborReader{wire: wire[offset:]}
		v, e := r.read(0)
		if e != nil {
			return a, e
		}
		key, ok := v.(map[any]any)
		if !ok {
			return a, Invalid{Field: "cose_key"}
		}
		if a.algorithm, _, e = coseKey(key); e != nil {
			return a, e
		}
		a.key = bytes.Clone(wire[offset : offset+r.offset])
		offset += r.offset
	} else if a.flags&0x40 != 0 {
		return a, Invalid{Field: "unexpected_attested_data"}
	}
	if a.flags&0x80 != 0 {
		ext, e := parseCBOR(wire[offset:])
		if e != nil {
			return a, e
		}
		a.extensions = ext
		offset = len(wire)
	}
	if offset != len(wire) {
		return a, Invalid{Field: "authenticator_trailing"}
	}
	return a, nil
}

func coseKey(m map[any]any) (Algorithm, any, error) {
	alg, ok := cborInteger(m[uint64(3)])
	if !ok {
		return 0, nil, Invalid{Field: "cose_key"}
	}
	switch alg {
	case int64(ES256):
		key, err := es256Key(m)
		return ES256, key, err
	case int64(EdDSA):
		// RFC 9053 §2.2 / §7: this profile selects only public OKP Ed25519,
		// with exact 32-octet x. Reject Ed448, X25519 and private members.
		kty, k := cborInteger(m[uint64(1)])
		crv, c := cborInteger(m[int64(-1)])
		x, xok := m[int64(-2)].([]byte)
		if len(m) != 4 || !k || !c || kty != 1 || crv != 6 || !xok || len(x) != ed25519.PublicKeySize {
			return 0, nil, Invalid{Field: "cose_key"}
		}
		return EdDSA, ed25519.PublicKey(bytes.Clone(x)), nil
	case int64(RS256):
		key, err := rsaKey(m)
		return RS256, key, err
	default:
		return 0, nil, Invalid{Field: "cose_key"}
	}
}

func rsaKey(m map[any]any) (*rsa.PublicKey, error) {
	kty, ok := cborInteger(m[uint64(1)])
	n, nok := m[int64(-1)].([]byte)
	e, eok := m[int64(-2)].([]byte)
	// RFC 8230 §4 uses unsigned, minimum-length big-endian n/e byte strings.
	// The named compatibility profile fixes e=65537 and at least 2048 bits.
	// Cap n at 1 KiB before big.Int allocation to bound hostile RSA work;
	// zero padding cannot bypass either the bit or byte limit. Private and
	// alternate members are not accepted as a public verification key.
	if len(m) != 4 || !ok || kty != 3 || !nok || len(n) < 256 || len(n) > 1024 || n[0] == 0 || n[len(n)-1]&1 == 0 || !eok || !bytes.Equal(e, []byte{1, 0, 1}) {
		return nil, Invalid{Field: "cose_key"}
	}
	modulus := new(big.Int).SetBytes(n)
	if modulus.BitLen() < 2048 {
		return nil, Invalid{Field: "cose_key"}
	}
	return &rsa.PublicKey{N: modulus, E: 65537}, nil
}

func es256Key(m map[any]any) (*ecdsa.PublicKey, error) {
	// COSE EC2 requires kty=2, alg=-7, crv=1 and exactly 32-byte coordinates.
	// Private-key members and alternate algorithms cannot cross this boundary.
	if len(m) != 5 {
		return nil, Invalid{Field: "cose_key"}
	}
	kty, k := cborInteger(m[uint64(1)])
	alg, a := cborInteger(m[uint64(3)])
	crv, c := cborInteger(m[int64(-1)])
	x, xok := m[int64(-2)].([]byte)
	y, yok := m[int64(-3)].([]byte)
	if !k || !a || !c || kty != 2 || alg != -7 || crv != 1 || !xok || !yok || len(x) != 32 || len(y) != 32 {
		return nil, Invalid{Field: "cose_key"}
	}
	point := make([]byte, 0, 1+len(x)+len(y))
	point = append(append(append(point, 4), x...), y...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, Invalid{Field: "cose_point"}
	}
	return key, nil
}
func registrationCredential(att, id, client []byte, r CeremonyRecord, clientExt map[string]json.RawMessage) (Credential, error) {
	var c Credential
	m, e := parseCBOR(att)
	if e != nil {
		return c, e
	}
	if len(m) != 3 {
		return c, Invalid{Field: "attestation"}
	}
	fmt, ok := m["fmt"].(string)
	statement, sok := m["attStmt"].(map[any]any)
	auth, aok := m["authData"].([]byte)
	if !ok || !sok || !aok {
		return c, Invalid{Field: "attestation"}
	}
	a, e := parseAuthenticator(auth, r.Intent.RPID, true)
	if e != nil {
		return c, e
	}
	if !bytes.Equal(a.id, id) {
		return c, Denied{}
	}
	if !allowsAlgorithm(r.Intent.Algorithms, a.algorithm) {
		return c, Denied{}
	}
	if e = verifyAttestation(r.Intent.Attestation, fmt, statement, auth, client, a); e != nil {
		return c, e
	}
	ext, e := selectedExtensions(r.Intent.Extensions, a.extensions, clientExt, true)
	if e != nil {
		return c, e
	}
	c = Credential{TenantID: r.Intent.Context.TenantID, UserID: r.Intent.Context.UserID, RPID: r.Intent.RPID, ID: bytes.Clone(id), UserHandle: bytes.Clone(r.Intent.UserHandle), PublicKey: a.key, Algorithm: int32(a.algorithm), AAGUID: a.aaguid, Counter: a.counter, BackupEligible: a.flags&8 != 0, BackupState: a.flags&16 != 0, Extensions: ext, Version: 1}
	return c, nil
}
func assertionCredential(b browserResponse, client []byte, r CeremonyRecord, before Credential) (Credential, bool, error) {
	after, risk, _, err := assertionVerdict(b, client, r, before, false)
	return after, risk, err
}

// assertionVerdict verifies one assertion. With cloneVerdict selected, a
// genuinely signed assertion whose counter does not advance past a nonzero
// stored counter on a non-backup-eligible credential yields a clone verdict:
// After keeps the counter, marks the credential compromised and advances its
// version. Backup-eligible credentials keep counter-risk evidence only, and a
// credential without counter support (stored zero) never yields a verdict.
func assertionVerdict(b browserResponse, client []byte, r CeremonyRecord, before Credential, cloneVerdict bool) (Credential, bool, bool, error) {
	after, risk, clone, err := assertionTransition(b, client, r, before)
	if clone && !cloneVerdict {
		return Credential{}, false, false, Denied{}
	}
	return after, risk, clone, err
}

func assertionTransition(b browserResponse, client []byte, r CeremonyRecord, before Credential) (Credential, bool, bool, error) {
	if before.Compromised {
		return Credential{}, false, false, Denied{}
	}
	if before.Version == 0 || before.Version == math.MaxUint64 {
		return Credential{}, false, false, Denied{}
	}
	if b.Response.UserHandle != nil {
		h, e := decodeBase64(*b.Response.UserHandle, 64)
		if e != nil || !bytes.Equal(h, before.UserHandle) {
			return Credential{}, false, false, Denied{}
		}
	}
	auth, e := decodeBase64(b.Response.AuthenticatorData, 4096)
	if e != nil {
		return Credential{}, false, false, e
	}
	a, e := parseAuthenticator(auth, r.Intent.RPID, false)
	if e != nil {
		return Credential{}, false, false, e
	}
	if (a.flags&8 != 0) != before.BackupEligible {
		return Credential{}, false, false, Denied{}
	}
	m, e := parseCBOR(before.PublicKey)
	if e != nil {
		return Credential{}, false, false, e
	}
	algorithm, key, e := coseKey(m)
	if e != nil || int32(algorithm) != before.Algorithm || !allowsAlgorithm(r.Intent.Algorithms, algorithm) {
		return Credential{}, false, false, Denied{}
	}
	sig, e := decodeBase64(b.Response.Signature, signatureLimit(key))
	if e != nil {
		return Credential{}, false, false, e
	}
	if !verifyCredentialSignature(key, auth, client, sig) {
		return Credential{}, false, false, Denied{}
	}
	risk := before.BackupEligible && a.counter <= before.Counter
	if !before.BackupEligible && before.Counter > 0 && a.counter <= before.Counter {
		// The signature is genuine, so this is clone evidence, not a failed
		// assertion. The caller decides whether to record the verdict.
		cloned := cloneCredential(before)
		cloned.Compromised, cloned.PublicKey = true, nil
		cloned.Version++
		return cloned, false, true, nil
	}
	after := cloneCredential(before)
	after.Counter = max(before.Counter, a.counter)
	after.BackupState = a.flags&16 != 0
	after.Version++
	// cloneCredential retains enrollment metadata unchanged: credProps and
	// credProtect are creation-only (WebAuthn §10.4 / CTAP2.1 §12.1), never
	// refreshed from even signed unsolicited assertion extension output.
	return after, risk, false, nil
}
func selectedExtensions(selected ExtensionRequestSet, auth map[any]any, client map[string]json.RawMessage, registration bool) (ExtensionOutputSet, error) {
	var out ExtensionOutputSet
	// Both selected extensions are creation-only (WebAuthn CR20260526 §10.4,
	// FIDO CTAP2.1 §12.1). Even signed unsolicited assertion data must not
	// replace enrollment metadata or acquire fresh extension authority.
	if !registration {
		return out, nil
	}
	if selected.CredentialProperties {
		if raw, ok := client["credProps"]; ok {
			var v struct {
				RK *bool `json:"rk"`
			}
			if len(raw) > 256 || json.Unmarshal(raw, &v) != nil || v.RK == nil {
				return out, Invalid{Field: "credprops"}
			}
			out.CredentialProperties = &CredentialPropertiesOutput{ResidentKey: *v.RK, Authority: BrowserReported}
		}
	}
	if selected.CredentialProtection != 0 {
		if value, ok := auth["credProtect"]; ok {
			n, ok := cborInteger(value)
			if !ok || n < 1 || n > 3 {
				return out, Invalid{Field: "credprotect"}
			}
			if selected.EnforceCredentialProtection && n < int64(selected.CredentialProtection) {
				return out, Denied{}
			}
			out.CredentialProtection = &CredentialProtectionOutput{Policy: uint8(n), Authority: UnattestedAuthenticator}
		} else if selected.EnforceCredentialProtection {
			return out, Denied{}
		}
	}
	return out, nil
}

// verifyAttestation implements WebAuthn CR20260526 §8.2 self attestation only.
// A credential-key signature does not establish manufacturer/device trust.
func verifyAttestation(policy AttestationPolicy, format string, statement map[any]any, auth, client []byte, a authenticatorData) error {
	switch policy {
	case NoneAttestation:
		if format != "none" || len(statement) != 0 {
			return Denied{}
		}
		return nil
	case PackedSelfAttestation:
		// Exactly alg/sig excludes x5c, ECDAA and unsupported trust profiles.
		if format != "packed" || len(statement) != 2 {
			return Denied{}
		}
		alg, ok := cborInteger(statement["alg"])
		sig, sigOK := statement["sig"].([]byte)
		if !ok || alg != int64(a.algorithm) || !sigOK {
			return Denied{}
		}
		m, err := parseCBOR(a.key)
		if err != nil {
			return err
		}
		_, key, err := coseKey(m)
		if err != nil {
			return err
		}
		if len(sig) == 0 || len(sig) > signatureLimit(key) || !verifyCredentialSignature(key, auth, client, sig) {
			return Denied{}
		}
		return nil
	}
	return Denied{}
}

func signatureLimit(key any) int {
	if public, ok := key.(*rsa.PublicKey); ok {
		return public.Size()
	}
	return 80 // Bounded ECDSA DER and Ed25519 signatures.
}

func verifyCredentialSignature(key any, auth, client, sig []byte) bool {
	// WebAuthn §7/§8.2 signs exact authenticator bytes and the hash of the
	// original clientDataJSON bytes, never reserialization or a prehashed EdDSA.
	clientHash := sha256.Sum256(client)
	signed := make([]byte, 0, len(auth)+len(clientHash))
	signed = append(signed, auth...)
	signed = append(signed, clientHash[:]...)
	switch public := key.(type) {
	case *ecdsa.PublicKey:
		hash := sha256.Sum256(signed)
		return ecdsa.VerifyASN1(public, hash[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(public, signed, sig)
	case *rsa.PublicKey:
		hash := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(public, crypto.SHA256, hash[:], sig) == nil
	}
	return false
}
