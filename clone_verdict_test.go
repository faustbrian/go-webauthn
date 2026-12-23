package webauthn

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
)

// cloneVerdictFixture signs an Ed25519 assertion carrying counter, so the
// counter comparison runs only after a genuine signature.
func cloneVerdictFixture(t *testing.T, counter byte, stored uint32, backupEligible bool) (browserResponse, []byte, CeremonyRecord, Credential) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, public...)
	flags := byte(0x05)
	if backupEligible {
		flags |= 0x18
	}
	before := Credential{Algorithm: -8, PublicKey: cose, Version: 3, Counter: stored, BackupEligible: backupEligible, BackupState: backupEligible}
	r := CeremonyRecord{Intent: CeremonyIntent{RPID: "example.com", Algorithms: []Algorithm{EdDSA}}}
	client := []byte(`{"type":"webauthn.get"}`)
	rp := sha256.Sum256([]byte("example.com"))
	auth := append(bytes.Clone(rp[:]), flags, 0, 0, 0, counter)
	hash := sha256.Sum256(client)
	b := browserResponse{}
	b.Response.AuthenticatorData = base64.RawURLEncoding.EncodeToString(auth)
	b.Response.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, append(bytes.Clone(auth), hash[:]...)))
	return b, client, r, before
}

func TestCloneVerdictOnlyForGenuineNonSyncedCounterRegression(t *testing.T) {
	b, client, r, before := cloneVerdictFixture(t, 5, 5, false)
	// Unselected: the regression stays a plain denial with no transition.
	if after, risk, clone, err := assertionVerdict(b, client, r, before, false); err == nil || clone || risk || after.Version != 0 {
		t.Fatal("unselected verdict produced a transition", err)
	}
	after, risk, clone, err := assertionVerdict(b, client, r, before, true)
	if err != nil || !clone || risk || !after.Compromised || after.PublicKey != nil || after.Counter != 5 || after.Version != 4 || before.Compromised || len(before.PublicKey) == 0 {
		t.Fatal("genuine regression did not yield an exact compromised successor", err)
	}
	// A forged signature with the same regressed counter is an ordinary
	// failure and never claims compromise.
	bad := b
	bad.Response.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if _, _, clone, err := assertionVerdict(bad, client, r, before, true); err == nil || clone {
		t.Fatal("forged assertion claimed compromise")
	}
	// Synced keys keep counter-risk evidence only; counterless keys never
	// yield a verdict.
	synced, sc, sr, sb := cloneVerdictFixture(t, 5, 5, true)
	if after, risk, clone, err := assertionVerdict(synced, sc, sr, sb, true); err != nil || clone || !risk || after.Compromised {
		t.Fatal("backup-eligible regression became a verdict", err)
	}
	zero, zc, zr, zb := cloneVerdictFixture(t, 0, 0, false)
	if after, _, clone, err := assertionVerdict(zero, zc, zr, zb, true); err != nil || clone || after.Compromised {
		t.Fatal("counterless authenticator became a verdict", err)
	}
	advanced, ac, ar, ab := cloneVerdictFixture(t, 6, 5, false)
	if after, _, clone, err := assertionVerdict(advanced, ac, ar, ab, true); err != nil || clone || after.Compromised || after.Counter != 6 {
		t.Fatal("advancing counter became a verdict", err)
	}
	// A compromised credential is denied before signature work: even a
	// forged signature returns the same plain denial, never a verdict.
	compromised := cloneCredential(ab)
	compromised.Compromised = true
	forged := advanced
	forged.Response.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	for _, response := range []browserResponse{advanced, forged} {
		if _, _, clone, err := assertionVerdict(response, ac, ar, compromised, true); !errors.As(err, new(Denied)) || clone {
			t.Fatal("compromised credential reached verification", err)
		}
	}
	var denied Denied
	if !errors.As(error(CloneDetected{}), &denied) || (CloneDetected{}).Error() != (Denied{}).Error() {
		t.Fatal("clone verdict is distinguishable from an ordinary denial")
	}
}
