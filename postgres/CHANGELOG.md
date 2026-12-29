# Changelog

## Unreleased

- Add `Store.SecurityKeySelfDisable`: the same self-removal participant in
  the exact identity.mfa.disable security-key parent (schema
  `mfa-security-key-disable`, lifecycle factor.removed.v1, actor the user).
  A disable participant refuses the factor-management parent and the
  reverse.

- Add `Store.SecurityKeySelfRemoval` and `SecurityKeySelfRemovalRequest`:
  the account holder's own security-key removal, the same protocol
  participant as `SecurityKeyAdminRemoval` (terminal successor without a
  public key, one effect, a repeat denies). Its parent must be the
  `identity.mfa.factor-update` security-key removal operation whose actor
  is the user, with the factor-authority lifecycle `factor.removed.v1`.
  `SecurityKeyAdminRemoval` is unchanged.

- Add the security-key step-up stage: `SecurityKeyStepUpScope`,
  `Store.SecurityKeyStepUpAssertionCreation`,
  `Store.SecurityKeyStepUpAssertionFinalization` and
  `Store.LoadSecurityKeyStepUpCredential`. It serves an authenticated
  user's own identified assertion for one session, purpose and record,
  under the `identity.mfa.security-key-step-up-options` and `-verify`
  operations. Options stores a digest of that scope on the ceremony
  (migration 7 adds the nullable `webauthn.ceremonies.step_up_scope_digest`
  column with its check added `NOT VALID`, and migration 8 validates the
  check as a separate step). `LoadSecurityKeyStepUpCredential` takes the scope the parent
  will finalize under and refuses with `Denied`, before any reservation,
  a ceremony stored under another session, purpose or record or with no
  digest. The ceremony consume also matches the digest, as a fail-closed
  backstop for a race. Login ceremonies keep the column NULL and are never
  consumed as a step-up. The counter transition,
  the `CounterRisk` handling and the clone refusal are identical to the
  login security-key assertion. The lifecycle describes the record that
  really changes: options issues a challenge and moves no record, so the
  operation is record-free and records
  `mfa.security-key.step-up-challenge-created.v1` with no versions; verify
  records `factor.verified.v1` with the WebAuthn credential's own version
  move, which the stage binds to the assertion's before and after
  credential versions. The login stage is unchanged.

- `ReadUserAnonymizeWebAuthnCompletion` wraps an absent checkpoint in
  `kernel.ErrUserAnonymizeCompletionPending`, keeping
  `ErrUserAnonymizeCheckpointAbsent` in the chain, so the kernel owner
  application's callers retry. Every other error is unchanged.

- Add `UserAnonymizeContributor`, the `webauthn` consumer of user
  anonymization, and `UserAnonymizeMigrationSource`. In bounded batches under
  the kernel's pending admission and lawful-hold lock it turns each of the
  user's credentials into a keyless tombstone that keeps its RP, credential ID
  and user handle, deletes the user's ceremonies, and empties every JSON
  snapshot of the user's effects, including anonymous discoverable and
  passkey-first signup effects that name the user, keeping their IDs as
  pseudonymous evidence.
  The final batch stores one signed `LifecycleAcknowledgementV1` (applied, or
  not-applicable when the user had no WebAuthn rows), which `Status` and the
  trusted same-primary `ReadUserAnonymizeWebAuthnCompletion` authenticate.

- Require go-identity/postgres with the factor-reset cascade (via the
  identity outbox pin). An administrative MFA reset parent must now record its
  factor action for that cascade before `SecurityKeyAdminRemoval` can commit;
  the participant itself is unchanged.

- Finalize a selected clone verdict only through the discoverable assertion
  participant under the passkey `identity.passkey.mark-compromised`
  credential-compromise command (`clone-verdict-v1` schema) and the
  `passkey.compromised.v1` lifecycle, so the kernel disables the credential
  reference and advances the user and credential epochs in the same Work. The
  standalone and identified assertion paths refuse it; malformed verdict
  transitions are rejected.

- Add `SecurityKeyAdminRemoval`, a protocol participant for the exact
  administrative MFA reset parent (`identity.admin.mfa-reset`, a distinct
  administrator actor, the `factor.reset.v1` lifecycle). In the parent's Work it
  erases the target user's security-key public key under a terminal successor
  version, records one effect and repeats both in the final Check, so the key
  can no longer verify. No migration is needed.

- Add explicitly selected MFA security-key registration and identified assertion
  participants under the existing parent coordinator. Preserve root protocol
  verification, exact continuation/actor/browser attribution, reveal-once
  challenge custody and original retry snapshots. Install the optional
  `SecurityKeyMigrationSource` before selecting anonymous MFA effects; default
  passkey profiles and installed history remain unchanged. The participant
  alone neither activates a factor nor completes an authenticated session.

- Retain the root verifier's opt-in packed-self attestation policy in existing
  ceremony and effect records. Real PostgreSQL consumer tests exercise selected
  ES256, Ed25519 and RS256 registration/assertion, restart, fail-closed denials,
  replay and unchanged legacy none intent. No schema migration is added.

- Breaking for signup parents: with the go-identity and
  go-identity/postgres v0.0.0-20261215234454-565a6689f618 floor, the
  identity kernel owns `identity.passkey.register-verify.signup-v1` as
  passkey-only account creation. A verify parent that inserts
  `identity.users` itself now fails closed with `webauthn: unavailable`.
  Signup parents must take their fields from
  `PasskeyRegistrationFields`, plan a `PasskeyRegistrationPlan`, call
  `PasskeyRegistrationDomain.Apply` before the participant's `Apply`,
  register an outbox contributor that implements
  `PersistPasskeyRegistration`, and install the kernel's Status,
  Credential, PasswordRegistration, PasswordSignupAcceptance and
  PasskeyRegistration migrations. The
  go-transactional-outbox/postgres/identity floor rises to
  v0.0.0-20261026011803-e03d6969b19b, the first version with that
  contributor.

- Stage portable standalone WebAuthn device metadata at the tracked
  subject cut. Preserve passkey ownership and exclude credentials, key
  material, relying-party details and usernames from the export.

- Offer an optional concurrent index for passkey registration provenance,
  including signup effects without a parent user ID.

- Offer an optional concurrent index for standalone registration provenance.
  Preserve installed migration history and exclude passkey-owned effects.

- Ignore the deferred coordinator abort result explicitly, call the
  enrollment phase's `generate` through its promoted method in both
  `Generate` methods, and simplify a removal-assertion condition and the
  signup flow character check, for the Golib lint floor. Behavior is
  unchanged.
- Accept explicitly selected, root-verified RS256 in the existing registration
  and assertion participant profiles. Exact original ordered policy, credential
  algorithm and final commit/recovery authority remain mandatory; legacy nil
  stays ES256-only. Existing storage and installed migrations are unchanged.

- Accept root-verified Ed25519 and explicit mixed ES256/Ed25519 profiles in
  native passkey registration/signup, identified/preauthentication, discovery,
  update, session-enrollment and removal-assertion participants. Preserve each
  original ordered allowlist, verified credential algorithm and exact retained
  retry/recovery identity; nil stays ES256-only and unsupported or duplicate
  selections deny. Existing APIs, default consumers and installed migration
  histories remain unchanged.

- Add explicit self-user removal-assertion options and atomic verified assertion
  consumption plus credential removal in the native parent's sole Work. Both
  authenticating-key and distinct-key removal retain independent optimistic
  versions, original assertion expiry and exact final successor fences. Install
  additive migration 6 before selecting this profile; it retains source and target
  snapshots without changing existing history or password-proof deletion.
  Session, remaining usable key, policy and identity effects remain parent-owned.
  A same-Work remaining-credential fence verifies live protocol state against
  retained original resident-registration provenance without treating historical
  ceremony expiry as credential expiry. Unknown outcomes release no verification
  and recover only the original command.

- Add explicitly selected session-bound additional enrollment: original UV
  assertion options, atomic assertion consumption plus registration options,
  and matching registration finalization share the native parent's Work.
  Compound effects retain exact source/creation identities and enforce the
  original assertion expiry through registration precommit; a later ceremony
  cannot renew enrollment authority. Legacy enrollment/signup finalization
  cannot consume a session-bound ceremony. Install additive migration 5 before
  using this adapter revision. Existing migration history and participant
  profiles remain unchanged; current session, risk and metadata authority stay
  parent-owned, and retries/recovery never reissue challenge or verification.

- Add explicitly selected self-human assertion participation for native passkey
  rename. Protected update-action options and finalization schemas cannot substitute
  for sign-in; finalization and original recovery retain the parent's exact
  metadata N-to-N+1 lifecycle independently of protocol counter versions.
  Original-session/action binding, current authority, risk and metadata changes
  remain parent-owned. Existing sign-in APIs and installed schema are unchanged.

- Add explicit anonymous-flow registration participation for the passkey
  `.signup-v1` parent using real root-issued resident-required UV/ES256
  transitions. Pending options create no identity, stable user handle or
  credential. Verification binds the original stored flow and prospective
  user, promotes its ceremony association once, and inserts the handle and
  credential in the parent's sole transaction after parent-owned identity
  creation. Risk, signup authority, MFA and sessions stay parent-owned;
  existing self-user enrollment is unchanged. Install forward migration 4
  before using this adapter revision, including retained enrollment/discovery;
  populated history and old-binary schema access remain compatible.

- Add native self-user credential removal participation in the existing
  passkey delete parent's sole transaction. Exact optimistic protocol state is
  replaced by a key-erased, versioned terminal row; RP-wide credential and
  handle reservations remain, so registration cannot resurrect the old ID.
  Current lookups and retained assertion snapshots deny removed credentials,
  while old verifier queries fail closed without a schema migration. Parent
  fresh-proof, passkey authority and session effects remain parent-owned;
  retained protocol effects support original-command recovery, not new
  authentication or authenticator-local erasure.

- Add explicit native resident-discovery assertion participation with anonymous
  service/flow-attributed options and opaque verified-target finalization under
  the self-human parent. Original anonymous ceremony consumption, current
  mapping locks, exact retry history and original-command recovery remain in
  the parent's sole Work. Identified participants and standalone discovery are
  unchanged; passkey identifier/risk/session admission stays parent-owned.
  Apply forward migration 3 before enabling native discovery options; it adds
  only that anonymous parent purpose and preserves user/flow exclusivity and
  all existing populated protocol rows.

- Add explicitly selected identified preauthentication assertion participation:
  options retain their trusted ingress service actor through signature
  verification, and only the opaque verified transition binds the final native
  parent to the verified self-user. Original protocol attribution and exact
  retry/recovery identity remain retained; existing self-user and registration
  APIs are unchanged. This seam does not itself authenticate or issue sessions.

- Add opaque identified ES256 assertion participation for native passkey
  signin options and verification. Ceremony creation and one-use credential
  counter/version updates can share the parent's existing identity-coordinator
  Work and metadata, with current-user/final-expiry fences and original-command
  recovery. Unknown and replayed commits release no challenge or verification.
  Standalone APIs, registration participants and migrations remain unchanged;
  this protocol seam alone is not a complete authenticated passkey workflow.

- Add opt-in resident-required ES256 registration participation for the native
  passkey enrollment owner. Ceremony creation and verified credential insertion
  can share the parent's existing identity-coordinator Work, proof use and
  mapping instead of committing separately. Parent-bound native effects retain
  original-command recovery; failure, replay and unknown acknowledgement do
  not release challenges or new verification. Existing standalone APIs and
  installed migration history are unchanged. This is a protocol composition
  prerequisite, not a complete passkey enrollment or authentication workflow.

- Support the root verifier's opt-in Ed25519 profile through existing atomic
  identified/discoverable credential storage and original-command recovery.
  Algorithm policy is retained in ceremony JSON; existing schema and legacy
  ES256 row bytes require no additional migration.

- Add anonymous discoverable ceremony resolution, active-subject fencing and
  atomic challenge/counter/backup updates through the existing coordinator.
  Apply forward migration 2 before new binaries; existing identified records
  and historical recovery remain compatible.

- Add a forward-only PostgreSQL ceremony/credential participant candidate using
  the public identity coordinator with atomic consumption, credential CAS,
  RP-wide uniqueness, native evidence and original-command recovery. Install
  the identity, audit and outbox prerequisites before this adapter's migration.
  This first profile rejects shared-RP tenancy and remains unqualified.
- Preserve the original typed unknown outcome when a noncommit recovery's
  acknowledgement is lost, so subsequent same-scope recovery can reconcile
  history without retrying effects or recreating challenge custody.
