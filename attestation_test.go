package webauthn

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Deliberate durable-participant seam: tests exercise the real public verifier,
// not SQL atomicity. The native adapter exercises that independently.
type selfAttestationStore struct {
	Store
	record        CeremonyRecord
	credential    Credential
	finalizations int
	consumed      bool
}

func (s *selfAttestationStore) CreateCeremony(ctx context.Context, c CeremonyCreation) (CeremonyRecord, Challenge, identity.CommitOutcome, error) {
	r, ch, err := c.Generate(ctx, time.Now())
	s.record, s.consumed = r, false
	return r, ch, identity.CommitOutcomeCommitted, err
}
func (s *selfAttestationStore) LoadCeremony(context.Context, Lookup) (CeremonyRecord, error) {
	if s.consumed {
		return CeremonyRecord{}, Denied{}
	}
	return cloneCeremony(s.record), nil
}
func (s *selfAttestationStore) LoadCredential(context.Context, Lookup, []byte) (Credential, error) {
	return cloneCredential(s.credential), nil
}
func (s *selfAttestationStore) FinalizeRegistration(_ context.Context, tr RegistrationTransition) (Credential, identity.CommitOutcome, error) {
	m, err := tr.Mutation()
	s.credential, s.consumed = m.Credential, true
	s.finalizations++
	return cloneCredential(s.credential), identity.CommitOutcomeCommitted, err
}
func (s *selfAttestationStore) FinalizeAssertion(_ context.Context, tr AssertionTransition) (Credential, identity.CommitOutcome, error) {
	m, err := tr.Mutation()
	s.credential, s.consumed = m.After, true
	s.finalizations++
	return cloneCredential(s.credential), identity.CommitOutcomeCommitted, err
}
func selfCommand(t *testing.T) CeremonyContext {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return CeremonyContext{CommandID: id, TenantID: "tenant", UserID: "user", ActorID: "actor", CorrelationID: "test"}
}
func selfService(t *testing.T, policy AttestationPolicy) (Service, *selfAttestationStore) {
	t.Helper()
	key, _ := NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	store := &selfAttestationStore{}
	svc, err := New(Config{TenantID: "tenant", RelyingParty: RelyingParty{ID: "example.com", Name: "Example", Origins: []string{"https://example.com"}, Version: 1}, ChallengeKey: key, MaximumDuration: time.Second, Algorithms: []Algorithm{EdDSA}, Attestation: policy}, Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return svc, store
}
func selfOptions(t *testing.T, svc Service) (CeremonyRecord, []byte) {
	t.Helper()
	options, err := svc.BeginRegistration(context.Background(), BeginRegistrationRequest{Context: selfCommand(t), Origin: "https://example.com", UserHandle: bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	record, _ := options.Ceremony()
	var client []byte
	err = options.TransferJSON(context.Background(), func(_ context.Context, wire []byte) error {
		var doc struct {
			PublicKey struct {
				Challenge   string `json:"challenge"`
				Attestation string `json:"attestation"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(wire, &doc); err != nil {
			return err
		}
		want := "none"
		if record.Intent.Attestation == PackedSelfAttestation {
			want = "direct"
		}
		if doc.PublicKey.Attestation != want {
			t.Errorf("conveyance = %s; want %s", doc.PublicKey.Attestation, want)
		}
		client = []byte(`{"type":"webauthn.create", "challenge":"` + doc.PublicKey.Challenge + `","origin":"https://example.com"}`)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return record, client
}
func selfCBORBytes(b []byte) []byte {
	out := []byte{0x59}
	out = binary.BigEndian.AppendUint16(out, uint16(len(b)))
	return append(out, b...)
}
func selfRegistration(t *testing.T, client []byte, change func(map[string]any)) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("example.com"))
	auth := append(bytes.Clone(rp[:]), 0x45, 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, 1)
	auth = append(auth, 42)
	auth = append(auth, append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, public...)...)
	hash := sha256.Sum256(client)
	stmt := map[string]any{"alg": byte(0x27), "sig": ed25519.Sign(private, append(bytes.Clone(auth), hash[:]...)), "auth": auth, "fmt": "packed"}
	if change != nil {
		change(stmt)
	}
	att := append([]byte{0xa3, 0x63, 'f', 'm', 't'}, append([]byte{byte(0x60 + len(stmt["fmt"].(string)))}, []byte(stmt["fmt"].(string))...)...)
	att = append(att, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a')
	att = append(att, selfCBORBytes(stmt["auth"].([]byte))...)
	att = append(att, 0x67, 'a', 't', 't', 'S', 't', 'm', 't')
	if stmt["fmt"] == "none" {
		att = append(att, 0xa0)
	} else {
		count := byte(2)
		if _, ok := stmt["x5c"]; ok {
			count++
		}
		if _, ok := stmt["ecdaaKeyId"]; ok {
			count++
		}
		att = append(att, 0xa0+count, 0x63, 'a', 'l', 'g', stmt["alg"].(byte), 0x63, 's', 'i', 'g')
		att = append(att, selfCBORBytes(stmt["sig"].([]byte))...)
		if _, ok := stmt["x5c"]; ok {
			att = append(att, 0x63, 'x', '5', 'c', 0x80)
		}
		if _, ok := stmt["ecdaaKeyId"]; ok {
			att = append(att, 0x6a, 'e', 'c', 'd', 'a', 'a', 'K', 'e', 'y', 'I', 'd', 0x40)
		}
	}
	b := browserResponse{ID: "Kg", RawID: "Kg", Type: "public-key"}
	b.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(client)
	b.Response.AttestationObject = base64.RawURLEncoding.EncodeToString(att)
	wire, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return wire, private
}
func TestPackedSelfAttestationPublicRoundTrip(t *testing.T) {
	svc, store := selfService(t, PackedSelfAttestation)
	r, client := selfOptions(t, svc)
	wire, private := selfRegistration(t, client, nil)
	result, err := svc.VerifyRegistration(context.Background(), VerifyRegistrationRequest{Context: selfCommand(t), CeremonyID: r.ID, Origin: r.Intent.Origin, Response: wire, ExpectedVersion: 1})
	if err != nil {
		t.Fatal("valid packed self registration rejected", err)
	}
	credential, ok := result.Credential()
	if !ok || credential.Algorithm != int32(EdDSA) || store.finalizations != 1 {
		t.Fatal("registration not finalized")
	}
	if _, err = svc.VerifyRegistration(context.Background(), VerifyRegistrationRequest{Context: selfCommand(t), CeremonyID: r.ID, Origin: r.Intent.Origin, Response: wire, ExpectedVersion: 1}); err == nil {
		t.Fatal("consumed ceremony accepted")
	}
	options, err := svc.BeginAssertion(context.Background(), BeginAssertionRequest{Context: selfCommand(t), Origin: r.Intent.Origin, UserHandle: credential.UserHandle, AllowedCredentials: [][]byte{credential.ID}})
	if err != nil {
		t.Fatal(err)
	}
	ar, _ := options.Ceremony()
	err = options.TransferJSON(context.Background(), func(_ context.Context, wire []byte) error {
		var d struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(wire, &d); err != nil {
			return err
		}
		client = []byte(`{"type":"webauthn.get","challenge":"` + d.PublicKey.Challenge + `","origin":"https://example.com"}`)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("example.com"))
	auth := append(bytes.Clone(rp[:]), 5, 0, 0, 0, 1)
	hash := sha256.Sum256(client)
	b := browserResponse{ID: "Kg", RawID: "Kg", Type: "public-key"}
	b.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(client)
	b.Response.AuthenticatorData = base64.RawURLEncoding.EncodeToString(auth)
	b.Response.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, append(auth, hash[:]...)))
	wire, _ = json.Marshal(b)
	assertion, err := svc.VerifyAssertion(context.Background(), VerifyAssertionRequest{Context: selfCommand(t), CeremonyID: ar.ID, Origin: ar.Intent.Origin, Response: wire, ExpectedVersion: 1, ExpectedCredentialVersion: 1})
	after, ok := assertion.Credential()
	if err != nil || !ok || after.Counter != 1 || store.finalizations != 2 {
		t.Fatal("self-enrolled assertion failed", err)
	}
}
func TestPackedSelfAttestationDeniesBeforeFinalization(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy AttestationPolicy
		mutate func(map[string]any)
	}{
		{"default rejects packed", NoneAttestation, nil},
		{"none downgrade", PackedSelfAttestation, func(m map[string]any) { m["fmt"] = "none" }},
		{"bad signature", PackedSelfAttestation, func(m map[string]any) { m["sig"] = make([]byte, 64) }},
		{"wrong algorithm", PackedSelfAttestation, func(m map[string]any) { m["alg"] = byte(0x26) }},
		{"certificate", PackedSelfAttestation, func(m map[string]any) { m["x5c"] = true }},
		{"ecdaa", PackedSelfAttestation, func(m map[string]any) { m["ecdaaKeyId"] = true }},
		{"missing UV", PackedSelfAttestation, func(m map[string]any) { m["auth"].([]byte)[32] = 0x41 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store := selfService(t, tc.policy)
			r, client := selfOptions(t, svc)
			wire, _ := selfRegistration(t, client, tc.mutate)
			result, err := svc.VerifyRegistration(context.Background(), VerifyRegistrationRequest{Context: selfCommand(t), CeremonyID: r.ID, Origin: r.Intent.Origin, Response: wire, ExpectedVersion: 1})
			var denied Denied
			_, ok := result.Credential()
			if !errors.As(err, &denied) || ok || store.finalizations != 0 || store.consumed {
				t.Fatal("invalid self registration reached finalization", err)
			}
		})
	}
}

func TestPackedSelfAttestationPolicyAndScopeAreFrozen(t *testing.T) {
	svc, store := selfService(t, PackedSelfAttestation)
	r, client := selfOptions(t, svc)
	wire, _ := selfRegistration(t, client, nil)
	for _, tc := range []struct {
		name   string
		mutate func(*VerifyRegistrationRequest)
	}{
		{"tenant", func(r *VerifyRegistrationRequest) { r.Context.TenantID = "other" }},
		{"origin", func(r *VerifyRegistrationRequest) { r.Origin = "https://other.example.com" }},
		{"client bytes", func(r *VerifyRegistrationRequest) {
			var b browserResponse
			_ = json.Unmarshal(r.Response, &b)
			b.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(append(bytes.Clone(client), ' '))
			r.Response, _ = json.Marshal(b)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := VerifyRegistrationRequest{Context: selfCommand(t), CeremonyID: r.ID, Origin: r.Intent.Origin, Response: bytes.Clone(wire), ExpectedVersion: 1}
			tc.mutate(&request)
			if _, err := svc.VerifyRegistration(context.Background(), request); err == nil || store.finalizations != 0 {
				t.Fatal("wrong scope or changed client bytes accepted")
			}
		})
	}
	original := cloneCeremony(store.record)
	store.record.Intent.Attestation = NoneAttestation
	if _, err := svc.VerifyRegistration(context.Background(), VerifyRegistrationRequest{Context: selfCommand(t), CeremonyID: r.ID, Origin: r.Intent.Origin, Response: wire, ExpectedVersion: 1}); err == nil || store.finalizations != 0 {
		t.Fatal("changed stored policy accepted")
	}
	if sameIntent(original.Intent, store.record.Intent) {
		t.Fatal("attestation not bound to stored intent")
	}
	challenge := bytes.Repeat([]byte{1}, 32)
	if challengeDigest([32]byte{1}, original, challenge) == challengeDigest([32]byte{1}, store.record, challenge) {
		t.Fatal("challenge did not bind attestation")
	}
	legacy, _ := json.Marshal(store.record)
	if bytes.Contains(legacy, []byte("Attestation")) {
		t.Fatal("zero policy changed legacy row shape")
	}
	cfg := svc.(*service).config
	cfg.Attestation = AttestationPolicy(255)
	if result, err := New(cfg, Dependencies{Store: store}); err == nil || result != nil {
		t.Fatal("unknown policy accepted")
	}
}

func TestPackedSelfAttestationES256AndRS256(t *testing.T) {
	client := []byte(`{"type":"webauthn.create", "exact":"original bytes"}`)
	auth := []byte("bounded authenticator data signed verbatim")
	clientHash := sha256.Sum256(client)
	message := append(bytes.Clone(auth), clientHash[:]...)
	digest := sha256.Sum256(message)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32}, point[1:33]...)
	cose = append(cose, 0x22, 0x58, 32)
	cose = append(cose, point[33:]...)
	ecSig, err := ecdsa.SignASN1(rand.Reader, ec, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, rsaPrivate, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		algorithm Algorithm
		key, sig  []byte
	}{
		{"ES256", ES256, cose, ecSig},
		{"RS256", RS256, rsaCOSE(&rsaPrivate.PublicKey), rsaSig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := authenticatorData{algorithm: tc.algorithm, key: tc.key}
			stmt := map[any]any{"alg": int64(tc.algorithm), "sig": tc.sig}
			if err := verifyAttestation(PackedSelfAttestation, "packed", stmt, auth, client, a); err != nil {
				t.Fatal("valid self statement denied", err)
			}
			if err := verifyAttestation(PackedSelfAttestation, "packed", stmt, auth, append(bytes.Clone(client), ' '), a); err == nil {
				t.Fatal("modified original client bytes accepted")
			}
			stmt["sig"] = make([]byte, len(tc.sig))
			if err := verifyAttestation(PackedSelfAttestation, "packed", stmt, auth, client, a); err == nil {
				t.Fatal("invalid self signature accepted")
			}
		})
	}
}
