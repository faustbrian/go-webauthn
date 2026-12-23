# Changelog

## Unreleased

- Add opt-in `Config.CloneVerdict`. A genuine assertion that does not advance
  a non-backup-eligible credential's nonzero counter is finalized as a
  compromised credential (`Credential.Compromised`, `AssertionMutation.Clone`)
  and returns `CloneDetected`, never a verified assertion. A compromised
  credential is denied before signature work. Off keeps the plain denial.

- Require `github.com/faustbrian/go-identifier/v3` v3.0.0 instead of v2. The
  public API is unchanged.

- Add an explicit packed-self attestation profile with exact credential-key
  algorithm/signature verification, frozen ceremony/digest policy and direct
  conveyance. None fallback, certificate/ECDAA trust and unknown statements
  deny. The zero none profile remains byte-compatible; device provenance and
  browser interoperability are not established by self attestation.

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, tests including the `postgres`
  integration tests against a PostgreSQL service container, glippy,
  govulncheck, gosec and gitleaks. The repository no longer depends on
  go-library-tools; `.golib.yaml`, `modules.json`, `packages.json`, the golib
  Makefile and the cspell setup are removed.
- Require `golang.org/x/sys` and record its `go.sum` entries so the module
  builds for linux/amd64 in readonly module mode, where `golang.org/x/crypto`
  imports `golang.org/x/sys/cpu`. Behavior is unchanged.

- Parse ES256 COSE public keys with `ecdsa.ParseUncompressedPublicKey`
  instead of the deprecated `IsOnCurve` and raw coordinates, and list every
  `reflect.Kind` in the nil-store check, for the Golib lint floor. Accepted
  and rejected keys are unchanged.
- Add explicitly selected RS256 none-attestation registration and identified/
  discoverable assertions with COSE RSA exponent 65537, a bounded 2048..8192-bit
  modulus and PKCS#1 v1.5/SHA-256 signatures. Preserve existing nil/default
  ES256 bytes and exact ordered ceremony policy. RSA authenticator/browser
  interoperability and whole-unit qualification remain unverified.

- Add explicit Ed25519 algorithm selection for none-attestation registration
  and identified/discoverable assertions. Ordered algorithm policy is copied,
  exactly advertised and frozen into ceremony authority; changing it rejects
  in-flight ceremonies. Nil configuration, existing ES256 records and challenge
  fingerprints remain unchanged. Ed25519 browser interoperability and whole-unit
  release qualification remain unverified.

- Add optional resident-required registration and usernameless assertions for
  existing active users, with mandatory RP-wide credential/handle matching,
  original pre-auth flow binding and atomic credential finalization. Existing
  identified APIs remain supported; this does not provide signup or sessions.

- Add an unqualified, identified-user WebAuthn none/ES256 ceremony candidate
  with exact tenant/RP/origin policy, opaque reveal-once challenge custody,
  selected typed extensions and durable PostgreSQL credential transitions.
  It does not issue sessions or provide passkey orchestration; full protocol,
  interoperability and release qualification remain incomplete.
- Keep extension inputs creation-only and preserve their original registration
  authority across assertions. Configuration requires canonical serialized
  origins; default-port and empty-port spellings are rejected, not normalized.
