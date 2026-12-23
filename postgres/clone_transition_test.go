package postgres

import (
	"testing"

	webauthn "github.com/faustbrian/go-webauthn"
)

func TestCloneTransitionAcceptsOnlyExactVerdictSuccessor(t *testing.T) {
	before := webauthn.Credential{TenantID: "tenant", UserID: "user", RPID: "example.com", ID: []byte{1}, UserHandle: make([]byte, 32), PublicKey: []byte{2}, Algorithm: -8, Counter: 5, Version: 3}
	ordinary := before
	ordinary.Counter, ordinary.Version = 6, 4
	if !cloneTransition(webauthn.AssertionMutation{Before: before, After: ordinary}) {
		t.Fatal("ordinary transition rejected")
	}
	verdict := before
	verdict.Compromised, verdict.PublicKey, verdict.Version = true, nil, 4
	if !cloneTransition(webauthn.AssertionMutation{Before: before, After: verdict, Clone: true}) {
		t.Fatal("exact verdict successor rejected")
	}
	for name, mutate := range map[string]func(*webauthn.AssertionMutation){
		"ordinary-marks-compromise": func(m *webauthn.AssertionMutation) { m.Clone = false },
		"counter-advanced":          func(m *webauthn.AssertionMutation) { m.After.Counter++ },
		"version-skipped":           func(m *webauthn.AssertionMutation) { m.After.Version++ },
		"not-compromised":           func(m *webauthn.AssertionMutation) { m.After.Compromised = false },
		"already-compromised":       func(m *webauthn.AssertionMutation) { m.Before.Compromised = true },
		"backup-eligible": func(m *webauthn.AssertionMutation) {
			m.Before.BackupEligible, m.After.BackupEligible = true, true
		},
		"counterless":  func(m *webauthn.AssertionMutation) { m.Before.Counter, m.After.Counter = 0, 0 },
		"counter-risk": func(m *webauthn.AssertionMutation) { m.CounterRisk = true },
		"key-kept":     func(m *webauthn.AssertionMutation) { m.After.PublicKey = m.Before.PublicKey },
		"key-changed":  func(m *webauthn.AssertionMutation) { m.After.PublicKey = []byte{3} },
	} {
		m := webauthn.AssertionMutation{Before: before, After: verdict, Clone: true}
		mutate(&m)
		if cloneTransition(m) {
			t.Fatal("malformed clone transition accepted", name)
		}
	}
	if !cloneTransition(webauthn.AssertionMutation{Before: before, After: verdict, Clone: true}) || cloneTransition(webauthn.AssertionMutation{Before: verdict, After: verdict}) {
		t.Fatal("compromised credential admitted an ordinary transition")
	}
}
