# MFA security-key participation

These opt-in PostgreSQL participants let the MFA owner compose the public
WebAuthn `Store` in its existing coordinator transaction. They do not provide
an MFA service, authenticate an identity, activate a factor, consume a child
on their own, or issue a session. Root protocol parsing, signatures, challenge
binding and counter transitions stay with `webauthn.Service`.

Install the unchanged `MigrationSource` history, then
`SecurityKeyMigrationSource{Version: ...}` at a permanently allocated version
above all installed/selected migrations. Its single forward constraint
extension admits only the two anonymous MFA assertion effect purposes. It
does not change ceremony subject constraints or existing rows.

The parent descriptor is exactly owner `identity/mfa/postgres`, contract
`identity.mfa`, version 1. Operations use owner `identity/mfa`, schema version
1 and schema ID `mfa-` followed by the operation's suffix below. Every
lifecycle uses event index zero.

| Store selector | Operation suffix | Parent subject and lifecycle |
| --- | --- | --- |
| `SecurityKeyRegistrationCreation` | `security-key-register-options` | Self-user, required record; `factor.enrollment-created.v1`, 0 to 1 |
| `SecurityKeyRegistrationFinalization` | `security-key-register-verify` | Self-user, required record; `factor.enrolled.v1`, N greater than zero to N+1 |
| `SecurityKeyAssertionCreation` | `security-key-assert-options` | Original service actor and anonymous browser flow, omitted record; `mfa.security-key.challenge-created.v1`, 0 to 0 |
| `SecurityKeyAssertionFinalization` | `security-key-assert-verify` | Same service actor and anonymous browser flow, omitted record; `session.created.v1`, 0 to 0 |

Registration accepts the root's non-resident-required creation only. Assertions
are identified, with an explicit enrolled-factor credential allowlist and the
original user handle. Primary passkey and usernameless/discoverable participants
remain separate. Selecting a primary passkey credential as a second factor
requires a distinct real enrollment; these participants do not create one.

Both assertion selectors require the original `SecurityKeyContinuationScope`.
Finalization requires a real `MFACompletionContributor` with the exact child,
subject and positive original policy/factor/continuation generations in the
same protected invocation. The parent must still authenticate the child and
original password/browser, fence current policy and factor ownership, preserve
the original remember choice and budget, and atomically complete the factor,
child and session. The protocol ceremony remains identified even though that
parent is anonymous. Its retained effect uses the exact ceremony as metadata,
not a competing parent command or session authority.

Inside the genuine root `Store` callbacks, borrow its opaque creation or
verified transition. Append `Fields` to the parent's original command; call
`Validate` during preparation, `Apply` in that exact parent's protected Work,
and `Check` during final precommit. For creation, call `Generate` once after
acknowledged reservation and before Work opens, and defer `Discard` on every
path. Return `Result` only with the actual final parent receipt. Copies share
serial-use custody; they must never run concurrently. Unknown, failure,
recovery and replay return no challenge or new verified evidence.

Assertion finalization captures the exact frozen completion metadata from
`MFACompletionConsumption` during protected `Apply`. Final `Check` revalidates
that retained scalar scope with the same original owner and live feature,
command and lifecycle; it does not call the Apply-only accessor or renew child
authority. The accessor remains unavailable during the owner's final check.

`RecoverSecurityKey` joins only the original parent's genuine recovery Work.
Any protocol effect under a still-pending parent remains unknown; absence is
noncommit evidence, not permission to retry with another command. The existing
`LoadSecurityKeyCredential` returns the exact original pre-transition input for an exact
MFA assertion retry, never today's counter rebased as history. Removal of the
live cryptographic credential prevents that retained snapshot being returned.
The selected MFA Store wrapper delegates its `LoadCredential` to this explicit
method; ordinary native `LoadCredential` remains unchanged and performs no MFA
read. Matching selected retries use one read. A selected miss falls back to
ordinary retained/current credential lookup and can use three bounded reads.

The native participant tests prove the protocol/parent seam, including a real
registration, post-protocol parent rollback and original anonymous attribution.
The assertion regression also exercises a genuine signed root assertion through
the real capability participant and coordinator's retained-preparation path,
original-owner final check and commit. Forced final-check denial rolls back the
credential transition, ceremony consumption, protocol effect and child use;
exact retries disclose no fresh verified result. Original primary admission and
the child issuance row are explicitly seeded test fixtures, not a new verifier.
They are not proof of an MFA service or a committed authenticated session.
