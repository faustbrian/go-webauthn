//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

func (s *securityKeyParentStore) LoadCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	return s.Store.LoadSecurityKeyCredential(ctx, q, id)
}

// Test-only original-primary admission oracle. It retains a fixed marker through
// the coordinator's real retained preparation path, never a factor proof.
type securityKeyFixtureAdmission struct{ owner *securityKeyOwner }

func (a securityKeyFixtureAdmission) Check(ctx context.Context) error { return ctx.Err() }
func (a securityKeyFixtureAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	return a.owner.GenerateFeaturePreparation(ctx, a.owner.command, generation)
}
func (p *securityKeyOwner) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command || p.completion == nil {
		return identity.ForbiddenError{}
	}
	_, _, _, err := w.FeatureScope(p)
	return err
}
func (p *securityKeyOwner) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}
func (p *securityKeyOwner) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.command || p.completion == nil || generation == 0 || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	return []byte("security-key-primary-admission-fixture"), nil
}
func (p *securityKeyOwner) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if c != p.command || p.completion == nil || generation == 0 || string(wire) != "security-key-primary-admission-fixture" || ctx.Err() != nil {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return c, p.plan, nil
}
func (p *securityKeyOwner) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if c != p.command || p.completion == nil || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	return securityKeyFixtureAdmission{p}, nil
}
func (p *securityKeyOwner) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	return securityKeyFixtureAdmission{p}, nil
}

func (s *securityKeyParentStore) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	participant, err := s.Store.SecurityKeyAssertionFinalization(input, s.scope)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	m, _ := input.Mutation()
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	p := &securityKeyOwner{
		finalization: participant,
		op:           securityKeyTestOperation("security-key-assert-verify", true),
		life:         kernel.LifecyclePlan{EventType: "session.created.v1"},
		child:        s.child,
		completion: &kernel.MFACompletionPlan{ID: s.scope.ContinuationID, UserID: m.Context.UserID,
			ScopeDigest: [32]byte{3}, PolicyVersion: 1, FactorVersion: 1, ContinuationVersion: 1},
		denyCheck: s.denyCheck,
	}
	s.lastAssertion = p
	result, runErr := s.execute(ctx, p, m.Context, fields)
	s.lastError = runErr
	c, err := participant.Result(result)
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	return c, result.Outcome, err
}

// Original primary/child admission is a labeled seeded fixture, not a new
// verifier. Real WebAuthn signatures, public one-use participant and actual
// native coordinator Apply/final Check/commit/rollback are exercised. This is
// protocol-parent custody proof, not an authenticated-session/MFA service claim.
func TestSecurityKeyAssertionFinalCheckPostgres(t *testing.T) {
	for _, deny := range []bool{false, true} {
		name := "commit"
		if deny {
			name = "final-check-denial"
		}
		t.Run(name, func(t *testing.T) {
			ctx, pool, config, native := nativeFixture(t)
			preparation, err := (kernel.CounterPreparationMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{
				Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 100}, Version: 101}, Version: 102}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range preparation[len(preparation)-3:] {
				if _, err = pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("original preparation fixture history", err)
				}
			}
			history, err := (webauthnpg.SecurityKeyMigrationSource{Version: 7}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
				t.Fatal(err)
			}
			migration, err := fs.ReadFile(capabilitypg.Migrations(), "001_identity_one_use.sql")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, strings.Split(string(migration), "-- +migrations Down")[0]); err != nil {
				t.Fatal(err)
			}
			childID, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			flowID, err := identity.NewPreAuthTransactionID()
			if err != nil {
				t.Fatal(err)
			}
			parent := &securityKeyParentStore{Store: native, pool: pool, config: config,
				scope: webauthnpg.SecurityKeyContinuationScope{ContinuationID: childID, PreAuthID: flowID}}
			key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
			if err != nil {
				t.Fatal(err)
			}
			service, err := webauthn.New(webauthn.Config{TenantID: "tenant-a",
				RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1},
				ChallengeKey: key, MaximumDuration: 5 * time.Second}, webauthn.Dependencies{Store: parent})
			if err != nil {
				t.Fatal(err)
			}
			fresh := func(actor identity.ActorID) webauthn.CeremonyContext {
				id, e := identity.NewCommandID()
				if e != nil {
					t.Fatal(e)
				}
				return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: actor, CorrelationID: "security-key-final-check"}
			}
			handle, id := bytes.Repeat([]byte{4}, 32), []byte("selected-second-factor")
			options, err := service.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: fresh("user-a"), UserHandle: handle, Origin: "https://login.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			ceremony, _ := options.Ceremony()
			challenge := optionChallenge(t, ctx, options.TransferJSON)
			signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.VerifyRegistration(ctx, webauthn.VerifyRegistrationRequest{Context: fresh("user-a"), CeremonyID: ceremony.ID,
				Origin: "https://login.example.com", Response: registrationResponse(t, signer, id, challenge, 0x45, 1), ExpectedVersion: 1})
			if err != nil {
				t.Fatal(err)
			}
			assertion, err := service.BeginAssertion(ctx, webauthn.BeginAssertionRequest{Context: fresh("transport"), UserHandle: handle,
				Origin: "https://login.example.com", AllowedCredentials: [][]byte{id}})
			if err != nil {
				t.Fatal(err)
			}
			assertionCeremony, _ := assertion.Ceremony()
			assertionChallenge := optionChallenge(t, ctx, assertion.TransferJSON)
			var now time.Time
			if err = pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			child := kernel.CapabilityPlan{CapabilityID: string(childID), Purpose: "identity.mfa.complete", ReplayKeyVersion: 1,
				ReplayDigest: [32]byte{4}, ProofFingerprint: [32]byte{5}, ExpiresAt: now.UTC().Truncate(time.Second).Add(time.Minute), MaxUses: 1}
			_, err = pool.Raw().Exec(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses) VALUES('tenant-a',$1,$2,$3,$4,$5,$6,$7)`,
				string(child.Purpose), child.ReplayKeyVersion, child.ReplayDigest[:], child.CapabilityID, child.ProofFingerprint[:], child.ExpiresAt, child.MaxUses)
			if err != nil {
				t.Fatal(err)
			}
			parent.child, parent.denyCheck = &child, deny
			request := webauthn.VerifyAssertionRequest{Context: fresh("transport"), CeremonyID: assertionCeremony.ID,
				Origin: "https://login.example.com", Response: assertionResponse(t, signer, id, handle, assertionChallenge, 0x05, 2),
				ExpectedVersion: 1, ExpectedCredentialVersion: 1}
			verified, verifyErr := service.VerifyAssertion(ctx, request)
			phase := parent.lastAssertion
			if phase == nil {
				t.Fatalf("genuine assertion did not reach root finalization: %v", verifyErr)
			}
			if !phase.applied || !phase.accessorDenied || !phase.checked {
				var invalid identity.InvalidInputError
				_ = errors.As(parent.lastError, &invalid)
				t.Fatalf("genuine assertion did not survive original-owner final Check: %v; native %T %v field=%s; entered=%t apply-error=%T applied=%t final-accessor-denied=%t checked=%t", verifyErr, parent.lastError, parent.lastError, invalid.Field, phase.entered, phase.applyError, phase.applied, phase.accessorDenied, phase.checked)
			}
			var version, uses, effects, consumed int
			var state string
			read := func() {
				err = pool.Raw().QueryRow(ctx, `SELECT c.version::integer,k.uses,k.state,(SELECT count(*) FROM webauthn.effects WHERE purpose='identity.mfa.security-key-assert-verify'),(SELECT count(*) FROM webauthn.ceremonies WHERE ceremony_id=$2 AND consumed_by=$3) FROM webauthn.credentials c CROSS JOIN public.capability_identity_one_use k WHERE c.credential_id=$1 AND k.capability_id=$4`,
					id, assertionCeremony.ID, string(request.Context.CommandID), child.CapabilityID).Scan(&version, &uses, &state, &effects, &consumed)
				if err != nil {
					t.Fatal(err)
				}
			}
			read()
			if deny {
				if _, ok := verified.Credential(); verifyErr == nil || ok || version != 1 || uses != 0 || state != "released" || effects != 0 || consumed != 0 {
					t.Fatal("forced final denial retained provisional protocol/child effects", verifyErr, version, uses, state, effects, consumed)
				}
			} else {
				if _, ok := verified.Credential(); verifyErr != nil || !ok || version != 2 || uses != 1 || state != "finalized" || effects != 1 || consumed != 1 {
					t.Fatal("genuine assertion did not commit protocol and child together", verifyErr, version, uses, state, effects, consumed)
				}
			}
			parent.lastAssertion = nil
			retry, retryErr := service.VerifyAssertion(ctx, request)
			if _, ok := retry.Credential(); retryErr == nil || ok || parent.lastAssertion != nil && parent.lastAssertion.applied {
				t.Fatal("exact retry re-executed assertion or returned fresh verified result", retryErr)
			}
			read()
			if !deny && (version != 2 || uses != 1 || effects != 1 || consumed != 1) {
				t.Fatal("retry repeated committed protocol/child effects")
			}
			if deny && (version != 1 || uses != 0 || effects != 0 || consumed != 0) {
				t.Fatal("retry revived denied completion")
			}
		})
	}
}
