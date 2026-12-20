# go-webauthn

**Selected identified-user and discoverable none or opt-in packed-self attestation, ES256 or opt-in Ed25519/RS256 profiles; whole-unit qualification
and release remain incomplete.**

The root module owns WebAuthn protocol verification. The independent
[`postgres`](postgres) module owns real durable ceremony and credential storage
through the existing identity coordinator. Neither owns identity enrollment
authorization, sessions, passkey workflows, browser UI or HTTP routes.

The candidate defaults to ES256, with explicit Ed25519 or RS256 selection, `none` attestation, exact tenant/
RP/origin binding, mandatory UP/UV, 32-byte opaque user handles, five-minute
single-use challenges, typed `credProps`/`credProtect`, backup flags and counter
policy. Unsupported variants fail closed. Source identity, precise bounds and
authority distinctions are in [protocol sources](docs/protocol-sources.md).

The [documentation map](docs/index.md) links the retained complete goal and
the selected implementation's security boundaries.

## Public flow

1. An existing trusted identity workflow authorizes enrollment/use and selects
   tenant before looking up RP configuration. `CeremonyContext` is correlation,
   not authentication or authorization proof.
2. Construct the concrete native store with the primary pool and public
   coordinator policy, then construct `webauthn.New` with that store, fixed
   tenant/RP/version/origins, explicit timeout and an opaque
   `NewChallengeDigestKey` value. The service copies mutable configuration.
3. `BeginRegistration` commits a digest-only ceremony before returning browser
   options. `TransferJSON` reveals the challenge once to a synchronous delivery
   callback outside SQL. A retry returns original safe ceremony metadata but
   cannot re-reveal its challenge.
4. `VerifyRegistration` accepts bounded browser JSON, verifies the selected
   protocol, then atomically consumes the ceremony and inserts one credential.
   Only successful finalization produces an opaque `VerifiedRegistration`.
5. `BeginAssertion` selects the identified subject and nonempty credential
   allowlist. `VerifyAssertion` verifies exact client-data bytes and signature,
   then atomically consumes the ceremony and updates counter/backup/version
   before returning an opaque `VerifiedAssertion`.

### Explicit Ed25519 selection

`Config.Algorithms` is an ordered allowlist: for example,
`[]webauthn.Algorithm{webauthn.ES256, webauthn.EdDSA}` enables both, while
`[]webauthn.Algorithm{webauthn.EdDSA}` selects only Ed25519. `EdDSA` means the
exact COSE `alg=-8`, `kty=1`, `crv=6`, 32-byte public-key profile; Ed448,
X25519, RSA, private-key members and other algorithm/key combinations deny.
The service copies the list, advertises exactly that order in creation options,
and binds the frozen selection into every registration/assertion ceremony.
Nil retains the existing ES256-only profile and original serialized rows and
challenge digests; an explicit empty, duplicate or unsupported list is invalid.
Changing the policy rejects old in-flight ceremonies instead of widening them;
also advance `RelyingParty.Version` when changing configuration.

Existing credential records and migrations are unchanged. Assertions dispatch
from the stored COSE key and matching algorithm, never by signature inference.
Ed25519 verifies the exact authenticator-data/client-hash message with Go's
standard crypto implementation; there is no pre-hashed mode or algorithm fallback.
Identified and discoverable paths retain the same current-subject, one-use,
counter/backup, rollback and historical-recovery contracts. Independent Ed25519
crypto fixtures are exercised, but actual Ed25519 browser/authenticator
interoperability remains unverified; retained Chromium evidence is ES256-only.

### Packed self attestation

Set `Config.Attestation = webauthn.PackedSelfAttestation` to select the
self-only profile. The zero value `NoneAttestation` retains the existing
none format, serialized ceremony rows and challenge digests. Both identified
and discoverable ceremonies freeze the exact policy; advance `RelyingParty.Version`
when changing it. In-flight ceremonies cannot be reinterpreted under a new policy.

Self-only creation requests `attestation: "direct"`, and requires a `packed`
statement containing only `alg` and `sig`. The statement algorithm must match
the credential's selected ES256, Ed25519 or RS256 key, and its signature must
cover the exact authenticator bytes and original client-data hash. A `none`
response is a denied downgrade, not a fallback. Certificate-backed `x5c`, ECDAA,
other formats and unknown statement members deny; there is no trust-store lookup
or network access. UP/UV, origin, tenant, challenge and atomic finalization
requirements remain unchanged, and the enrolled credential uses the existing
assertion API.

Self attestation proves credential-key possession, **not device provenance,
manufacturer trust or hardware protection**. Enrollment extension metadata
retains its existing non-provenance authority classification. Root public-flow
tests cover registration, assertion and denial; real PostgreSQL adapter proof
is separate. Self-attestation browser interoperability remains unverified.

### Discoverable credentials

For existing active users, set `BeginRegistrationRequest.ResidentKeyRequired`
to request resident-required creation with UV. The default remains the existing
nonresident-discouraged profile. `none` attestation and unsigned `credProps`
cannot prove physical residency or device provenance.

Construct `NewDiscoverable` with a `DiscoverableStore`. Native support requires
an adapter revision implementing this seam and forward migration 2; older adapter
revisions remain identified-only and are rejected by `NewDiscoverable`.
`BeginDiscoverableAssertion` takes a trusted `CeremonyContext` with empty
`UserID` and a bounded `AnonymousFlowID`, never a browser-selected account.
It emits no credential allowlist or user handle. Retain that original pre-auth
flow, tenant, actor and ceremony for `VerifyDiscoverableAssertion`; supply a new
completion command ID. The signed response must contain a matching 32-byte
handle. Resolution binds RP, credential ID and RP-wide handle mapping to one
tenant/user; the final transaction checks that user is currently active and
atomically consumes the original ceremony and updates counter/backup/version.
The returned `VerifiedAssertion.Credential()` identifies the resolved subject;
its `Context()` retains the anonymous command, not a fabricated authenticated user.

Use `BeginDiscoverableAssertionOperation` or `DiscoverableAssertionOperation`
for exact original-command recovery. Neither replay nor recovery issues fresh
verification. The [option contract tests](discoverable_test.go) preserve resident
selection, UV and usernameless option shape. The optional store must finalize
this protocol path durably before any verified result can be issued.
Signup, session issuance, credential management and conditional UI are excluded.

Every operation uses its own random `identity.NewCommandID`. Preserve that ID
and complete original input across retries. An unknown acknowledgement returns
no challenge or verified evidence; `Recover` uses that original command and
scope. A committed replay returns typed `Replay`, not renewed authentication.
Recovery reports only historical outcome and cannot recreate challenge bytes.

The concrete public-path walkthrough is
[the PostgreSQL consumer test](postgres/ceremony_integration_test.go). It is not
evidence of signup, sessions, HTTP integration or complete browser conformance.

### Native enrollment participation

The PostgreSQL adapter additionally offers invocation-local
`RegistrationCreation` and `RegistrationFinalization` for the closed native
passkey enrollment profile. These reuse the real root-produced opaque inputs
and protocol SQL within the parent's existing coordinator Work; they never
open an independent domain transaction. The
[composition contract](docs/registration-participation.md) specifies original
input binding, creation custody, final checks and historical recovery.

The participant does not supply the parent's fresh authentication, factor/risk
admission, identity credential insertion, metadata store, or passkey workflow.
Protocol-participant integration tests therefore do not establish a complete
passkey consumer. Existing standalone ceremony APIs retain their behavior.

## Ownership and operations

The caller owns pool lifetime, migration execution, bounded authorization policy,
the challenge-digest key and any explicit copies made during delivery. The
library owns no background goroutine or global user authority. Never log or
snapshot challenge-bearing browser options, raw responses, handles or credentials.
`Challenge.Discard` invalidates every unrevealed alias; ordinary diagnostics
cannot inspect its closure-backed custody, including enclosing wrappers.

Install the public identity kernel, audit and outbox histories, then
`postgres.MigrationSource` through the existing migration owner. Discoverable
support requires forward migration 2 before new binaries run; identified rows
remain compatible and old binaries cannot select anonymous rows. The native
adapter never opens a private domain transaction. Current active-subject,
expiry and optimistic checks remain under the sole coordinator transaction,
including its final check after audit/lifecycle persistence.
A reserved command that is denied or rolled back can retain its separate
original no-change failure audit; it cannot retain a partial success mutation
or lifecycle effect.

RS256 is the explicit compatibility profile: COSE RSA, exponent 65537,
2048..8192-bit minimally encoded odd modulus and PKCS#1 v1.5/SHA-256.
PSS, SHA-1 and other RSA profiles are rejected. Signature bounds derive from
the validated key size; existing nil/default ES256 ceremony bytes are unchanged.
The official public-key and independent OpenSSL fixtures establish selected
cryptographic behavior, not RSA authenticator/browser interoperability.

Current exclusions include shared RP tenancy,
trusted attestation/metadata, credential management, key rotation,
passkeys, sessions and reference/HTTP composition. They remain requirements of
the complete retained goals, not silently removed obligations.

## Verification and release

Consumer fixtures cover the selected real-PostgreSQL ceremony, failure,
concurrency and recovery paths, including actual Chromium output checked by
pinned WPT helpers and WebCrypto. This is not the full WPT suite. The candidate
has independent final source review for its retained identified profile. The native adapter's selected public
protocol-library pin passes real PostgreSQL/race and actual Chrome/WPT consumer
checks. The native adapter is available through public module revision
`v0.0.0-20261019012703-3ad12d242248`; its downloaded source matches the reviewed
implementation. The focused account-authority consumer additionally proves that
suspension after challenge issuance denies otherwise-valid registration and
assertion without consuming either ceremony or changing credential/success
effects. This is the selected M15 ceremony profile, not passkey/session support.
Whole-unit qualification additionally retains the full original goal's coverage,
mutation, security, compatibility, lifecycle and release obligations. A local
test or source pin is not a release, whole-unit conformance or production claim.

Use Go 1.27.2 for verification. Both modules retain Go 1.27.0 as their
minimum. The [historical repository goal](docs/goal.md) is not a runtime or
release qualification claim. An ordinary standalone checkout is sufficient,
without sibling repositories or goal ledgers.

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test` with the
`integration` tag, the glippy lint configured in `.glippy.toml`, govulncheck
and gosec, for the root and `postgres` modules. Tool versions are pinned in
`tools/go.mod`, so the Go toolchain is the only prerequisite. Run one step with
`scripts/check.sh test` (or `vet`, `lint`, `vuln`, `gosec`). The `postgres`
integration tests need a disposable loopback PostgreSQL server in
`TEST_DATABASE_URL`; they create and drop a database and audit roles per test.
CI provides one as a service container.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Secret scanning runs gitleaks
with `.gitleaks.toml` over new commits on every change and over full history
on the weekly schedule; reviewed false positives go in `.gitleaksignore` as
exact finding fingerprints. Passing these checks is not runtime security or
release qualification.

## License

MIT. See [LICENSE](LICENSE), [SECURITY.md](SECURITY.md) and the
[versioned threat model](docs/security/threat-model-v1.md). The embedded
unmodified PSL retains its MPL 2.0 notice.
