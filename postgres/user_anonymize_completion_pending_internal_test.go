package postgres

import (
	"errors"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestUserAnonymizeCompletionSourceWrapsPending(t *testing.T) {
	absent := userAnonymizeCompletionPending(ErrUserAnonymizeCheckpointAbsent)
	if !errors.Is(absent, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("an absent webauthn checkpoint must read as retryable pending and keep its own sentinel")
	}
	for _, other := range []error{nil, webauthn.Unavailable{}, webauthn.Invalid{Field: "x"}, webauthn.Conflict{}} {
		if got := userAnonymizeCompletionPending(other); got != other || got != nil && errors.Is(got, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("a non-absent outcome must pass unchanged", other)
		}
	}
}
