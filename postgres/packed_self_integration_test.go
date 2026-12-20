//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

func packedSelfResponse(t *testing.T, key crypto.Signer, algorithm webauthn.Algorithm, id []byte, challenge string, invalidSignature bool) []byte {
	t.Helper()
	var cose []byte
	switch public := key.Public().(type) {
	case *ecdsa.PublicKey:
		cose = []byte{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21}
		cose = append(cose, cborBytes(public.X.FillBytes(make([]byte, 32)))...)
		cose = append(cose, 0x22)
		cose = append(cose, cborBytes(public.Y.FillBytes(make([]byte, 32)))...)
	case ed25519.PublicKey:
		cose = append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21}, cborBytes(public)...)
	case *rsa.PublicKey:
		cose = rsaCOSEWire(public)
	default:
		t.Fatal("unsupported fixture key")
	}
	auth := authData(0x45, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(id)))
	auth = append(auth, id...)
	auth = append(auth, cose...)
	client := clientJSON("create", challenge)
	hash := sha256.Sum256(client)
	signed := append(bytes.Clone(auth), hash[:]...)
	var opts crypto.SignerOpts = crypto.Hash(0)
	if algorithm != webauthn.EdDSA {
		digest := sha256.Sum256(signed)
		signed, opts = digest[:], crypto.SHA256
	}
	signature, err := key.Sign(rand.Reader, signed, opts)
	if err != nil {
		t.Fatal(err)
	}
	if invalidSignature {
		signature[len(signature)-1] ^= 1
	}
	statement := append([]byte{0xa2}, cborText("alg")...)
	statement = append(statement, cborHead(1, int(-1-algorithm))...)
	statement = append(statement, cborText("sig")...)
	statement = append(statement, cborBytes(signature)...)
	attestation := append([]byte{0xa3}, cborText("fmt")...)
	attestation = append(attestation, cborText("packed")...)
	attestation = append(attestation, cborText("attStmt")...)
	attestation = append(attestation, statement...)
	attestation = append(attestation, cborText("authData")...)
	attestation = append(attestation, cborBytes(auth)...)
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(attestation)}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestPackedSelfRegistrationAssertionPostgres(t *testing.T) {
	ctx, pool, coordinator, store := nativeFixture(t)
	digestKey, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{131}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config := webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Packed self", Origins: []string{"https://login.example.com"}, Version: 1}, ChallengeKey: digestKey, MaximumDuration: 10 * time.Second, Attestation: webauthn.PackedSelfAttestation}
	fresh := func() webauthn.CeremonyContext {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "actor-a", CorrelationID: "packed-self"}
	}
	handle := bytes.Repeat([]byte{132}, 32)
	for index, algorithm := range []webauthn.Algorithm{webauthn.ES256, webauthn.EdDSA, webauthn.RS256} {
		t.Run(fmt.Sprint(algorithm), func(t *testing.T) {
			config.Algorithms = []webauthn.Algorithm{algorithm}
			svc, err := webauthn.New(config, webauthn.Dependencies{Store: store})
			if err != nil {
				t.Fatal(err)
			}
			options, err := svc.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{Context: fresh(), UserHandle: handle, Origin: config.RelyingParty.Origins[0]})
			if err != nil {
				t.Fatal("packed-self creation", err)
			}
			r, _ := options.Ceremony()
			var challenge string
			if err := options.TransferJSON(ctx, func(_ context.Context, wire []byte) error {
				var value struct {
					PublicKey struct{ Challenge, Attestation string } `json:"publicKey"`
				}
				if err := json.Unmarshal(wire, &value); err != nil {
					return err
				}
				if value.PublicKey.Attestation != "direct" {
					t.Fatal("packed-self conveyance not requested")
				}
				challenge = value.PublicKey.Challenge
				return nil
			}); err != nil || challenge == "" {
				t.Fatal("packed-self challenge", err)
			}
			store, err = webauthnpg.New(pool, webauthnpg.Config{Coordinator: coordinator, PolicyID: "webauthn-test", PolicyVersion: 1})
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := store.LoadCeremony(ctx, webauthn.Lookup{Context: fresh(), RPID: r.Intent.RPID, CeremonyID: r.ID})
			if err != nil || loaded.Intent.Attestation != webauthn.PackedSelfAttestation {
				t.Fatal("persisted packed-self policy lost on restart", err)
			}
			svc, err = webauthn.New(config, webauthn.Dependencies{Store: store})
			if err != nil {
				t.Fatal(err)
			}
			profile := participantProfile{algorithm: algorithm}
			key, id := profile.key(t), bytes.Repeat([]byte{byte(133 + index)}, 32)
			request := webauthn.VerifyRegistrationRequest{Context: fresh(), CeremonyID: r.ID, Origin: r.Intent.Origin, ExpectedVersion: 1, Response: packedSelfResponse(t, key, algorithm, id, challenge, false)}
			legacyConfig := config
			legacyConfig.Attestation = webauthn.NoneAttestation
			legacy, err := webauthn.New(legacyConfig, webauthn.Dependencies{Store: store})
			if err != nil {
				t.Fatal(err)
			}
			if result, err := legacy.VerifyRegistration(ctx, request); err == nil {
				t.Fatal("default policy reinterpreted packed-self ceremony")
			} else if _, ok := result.Credential(); ok {
				t.Fatal("profile mismatch exposed credential")
			}
			for _, denial := range []string{"none downgrade", "invalid signature", "wrong origin", "wrong tenant"} {
				t.Run(denial, func(t *testing.T) {
					bad := request
					bad.Context = fresh()
					switch denial {
					case "none downgrade":
						bad.Response = profile.registration(t, key, id, challenge, 0x45, 0)
					case "invalid signature":
						bad.Response = packedSelfResponse(t, key, algorithm, id, challenge, true)
					case "wrong origin":
						bad.Origin = "https://other.example.com"
					case "wrong tenant":
						bad.Context.TenantID = "tenant-b"
					}
					if result, err := svc.VerifyRegistration(ctx, bad); err == nil {
						t.Fatal("invalid packed-self registration accepted")
					} else if _, ok := result.Credential(); ok {
						t.Fatal("denial exposed credential")
					}
				})
			}
			var consumed bool
			var credentials int
			if err := pool.Raw().QueryRow(ctx, `SELECT consumed_by IS NOT NULL,(SELECT count(*) FROM webauthn.credentials WHERE credential_id=$2) FROM webauthn.ceremonies WHERE ceremony_id=$1`, r.ID, id).Scan(&consumed, &credentials); err != nil || consumed || credentials != 0 {
				t.Fatal("denied registration changed durable authority", err)
			}
			registered, err := svc.VerifyRegistration(ctx, request)
			if err != nil {
				t.Fatal("durable packed-self registration", err)
			}
			credential, ok := registered.Credential()
			if !ok || credential.Algorithm != int32(algorithm) || credential.Version != 1 {
				t.Fatal("packed-self credential identity")
			}
			var replay webauthn.Replay
			if result, err := svc.VerifyRegistration(ctx, request); !errors.As(err, &replay) {
				t.Fatal("registration replay not identified", err)
			} else if _, ok := result.Credential(); ok {
				t.Fatal("registration replay exposed verification")
			}
			repeated := request
			repeated.Context = fresh()
			if result, err := svc.VerifyRegistration(ctx, repeated); err == nil {
				t.Fatal("consumed registration reused by a new command")
			} else if _, ok := result.Credential(); ok {
				t.Fatal("consumed registration exposed verification")
			}
			assertion, err := svc.BeginAssertion(ctx, webauthn.BeginAssertionRequest{Context: fresh(), UserHandle: handle, Origin: r.Intent.Origin, AllowedCredentials: [][]byte{id}})
			if err != nil {
				t.Fatal(err)
			}
			ar, _ := assertion.Ceremony()
			ac := optionChallenge(t, ctx, assertion.TransferJSON)
			assertRequest := webauthn.VerifyAssertionRequest{Context: fresh(), CeremonyID: ar.ID, Origin: r.Intent.Origin, ExpectedVersion: 1, ExpectedCredentialVersion: 1, Response: profile.assertion(t, key, id, handle, ac, 0x05, 1)}
			verified, err := svc.VerifyAssertion(ctx, assertRequest)
			if err != nil {
				t.Fatal("packed-self credential assertion", err)
			}
			after, ok := verified.Credential()
			if !ok || after.Counter != 1 || after.Version != 2 || !bytes.Equal(after.PublicKey, credential.PublicKey) {
				t.Fatal("packed-self assertion mutation")
			}
			if result, err := svc.VerifyAssertion(ctx, assertRequest); !errors.As(err, &replay) {
				t.Fatal("assertion replay not identified", err)
			} else if _, ok := result.Credential(); ok {
				t.Fatal("assertion replay exposed verification")
			}
			assertRequest.Context = fresh()
			if result, err := svc.VerifyAssertion(ctx, assertRequest); err == nil {
				t.Fatal("consumed assertion reused by a new command")
			} else if _, ok := result.Credential(); ok {
				t.Fatal("consumed assertion exposed verification")
			}
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM webauthn.effects WHERE ceremony_id IN ($1,$2)`, r.ID, ar.ID).Scan(&effects); err != nil || effects != 4 {
				t.Fatal("denial/replay duplicated or lost durable effects", err)
			}
		})
	}
}

func TestPackedSelfLegacyIntentPostgres(t *testing.T) {
	ctx, pool, _, store := nativeFixture(t)
	key, _ := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{141}, 32))
	config := webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Legacy policy", Origins: []string{"https://login.example.com"}, Version: 1}, ChallengeKey: key, MaximumDuration: 10 * time.Second}
	svc, err := webauthn.New(config, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() webauthn.CeremonyContext {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "actor-a", CorrelationID: "legacy-policy"}
	}
	begin := webauthn.BeginRegistrationRequest{Context: fresh(), UserHandle: bytes.Repeat([]byte{142}, 32), Origin: config.RelyingParty.Origins[0]}
	options, err := svc.BeginRegistration(ctx, begin)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := options.Ceremony()
	challenge := optionChallenge(t, ctx, options.TransferJSON)
	var wire []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT record FROM webauthn.ceremonies WHERE ceremony_id=$1`, r.ID).Scan(&wire); err != nil || bytes.Contains(wire, []byte("Attestation")) {
		t.Fatal("default policy changed legacy persisted intent", err)
	}
	loaded, err := store.LoadCeremony(ctx, webauthn.Lookup{Context: fresh(), RPID: r.Intent.RPID, CeremonyID: r.ID})
	if err != nil || loaded.Intent.Attestation != webauthn.NoneAttestation {
		t.Fatal("legacy missing policy not interpreted as none", err)
	}
	profile := participantProfile{algorithm: webauthn.ES256}
	private := profile.key(t)
	id := bytes.Repeat([]byte{143}, 32)
	request := webauthn.VerifyRegistrationRequest{Context: fresh(), CeremonyID: r.ID, Origin: r.Intent.Origin, ExpectedVersion: 1, Response: profile.registration(t, private, id, challenge, 0x45, 0)}
	config.Attestation = webauthn.PackedSelfAttestation
	strict, err := webauthn.New(config, webauthn.Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.VerifyRegistration(ctx, request); err == nil {
		t.Fatal("packed-self policy reinterpreted a legacy ceremony")
	}
	if retry, err := svc.BeginRegistration(ctx, begin); err != nil {
		t.Fatal("legacy original creation identity changed", err)
	} else if err := retry.TransferJSON(ctx, func(context.Context, []byte) error { t.Fatal("replay revealed challenge"); return nil }); err == nil {
		t.Fatal("legacy creation replay did not withhold challenge")
	}
	if _, err := svc.VerifyRegistration(ctx, request); err != nil {
		t.Fatal("legacy none ceremony no longer usable", err)
	}
}
