package mfa

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

const (
	testRPID   = "example.com"
	testOrigin = "https://console.example.com"
)

// softAuthenticator is a software ES256 security key ("none" attestation).
type softAuthenticator struct {
	key     *ecdsa.PrivateKey
	id      []byte
	counter uint32
	origin  string
}

func newSoftAuthenticator(t *testing.T) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softAuthenticator{key: key, id: id, origin: testOrigin}
}

func (a *softAuthenticator) authData(flags byte, attested []byte) []byte {
	hash := sha256.Sum256([]byte(testRPID))
	data := append([]byte{}, hash[:]...)
	data = append(data, flags)
	data = binary.BigEndian.AppendUint32(data, a.counter)
	return append(data, attested...)
}

func (a *softAuthenticator) clientData(t *testing.T, kind string, challenge protocol.URLEncodedBase64) []byte {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge.String(), "origin": a.origin, "crossOrigin": false})
	return raw
}

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func (a *softAuthenticator) register(t *testing.T, options *protocol.CredentialCreation) []byte {
	t.Helper()
	public, err := webauthncbor.Marshal(map[int64]any{
		1: int64(webauthncose.EllipticKey), 3: int64(webauthncose.AlgES256), -1: int64(webauthncose.P256),
		-2: a.key.X.FillBytes(make([]byte, 32)), -3: a.key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	attested := make([]byte, 16)
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.id)))
	attested = append(append(attested, a.id...), public...)
	authData := a.authData(0x01|0x04|0x40, attested) // UP | UV | AT
	object, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	body, _ := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key", "response": map[string]any{
		"attestationObject": b64(object), "clientDataJSON": b64(a.clientData(t, "webauthn.create", options.Response.Challenge)),
	}})
	return body
}

func (a *softAuthenticator) assert(t *testing.T, options *protocol.CredentialAssertion) string {
	t.Helper()
	a.counter++
	authData := a.authData(0x01|0x04, nil)
	clientData := a.clientData(t, "webauthn.get", options.Response.Challenge)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key", "response": map[string]any{
		"authenticatorData": b64(authData), "clientDataJSON": b64(clientData), "signature": b64(signature),
	}})
	return string(body)
}

func newWebAuthnFixture(t *testing.T, requiredForAdmins bool) *mfaFixture {
	t.Helper()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	f := &mfaFixture{
		now:   time.Now().UTC(),
		alice: &domain.User{Id: "alice", Email: "alice@example.com", Role: domain.RoleCompanyEmployee, Status: domain.UserStatusActive},
		admin: &domain.User{Id: "root", Email: "root@example.com", Role: domain.RoleAdmin, Status: domain.UserStatusActive},
	}
	f.sessions = &fakeSessions{users: map[string]*domain.User{"alice": f.alice, "root": f.admin}}
	sealer, _ := NewSealer([]byte(strings.Repeat("m", 32)), rand.Reader)
	option, err := WithWebAuthn(WebAuthnConfig{RPID: testRPID, RPDisplayName: "Tikti", Origins: []string{testOrigin}}, NewRedisCeremonyStore(client))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(NewRedisStore(client), NewRedisChallengeStore(client), sealer, f.sessions, f.sessions, nil, nil,
		Policy{RequiredForAdmins: requiredForAdmins, ChallengeTTL: 5 * time.Minute}, WithClock(func() time.Time { return f.now }), option)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func registerKey(t *testing.T, f *mfaFixture, user *domain.User, key *softAuthenticator) []string {
	t.Helper()
	id, options, err := f.svc.BeginWebAuthnRegistration(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	if options.Response.RelyingParty.ID != testRPID {
		t.Fatalf("rp id %q", options.Response.RelyingParty.ID)
	}
	codes, err := f.svc.FinishWebAuthnRegistration(context.Background(), user, id, "YubiKey", key.register(t, options))
	if err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	return codes
}

func signInWithKey(t *testing.T, f *mfaFixture, user *domain.User, key *softAuthenticator) (*domain.SignInResp, error) {
	t.Helper()
	challenge, err := f.svc.BeginSignIn(context.Background(), user)
	if err != nil || challenge == nil {
		t.Fatalf("begin sign-in: %+v %v", challenge, err)
	}
	options, err := f.svc.BeginWebAuthnAssertion(context.Background(), challenge.Credential)
	if err != nil {
		t.Fatalf("begin assertion: %v", err)
	}
	return f.svc.Finalize(context.Background(), challenge.Credential, MethodWebAuthn, key.assert(t, options))
}

func TestWebAuthnOnlyEnrollmentAndSignIn(t *testing.T) {
	f := newWebAuthnFixture(t, false)
	key := newSoftAuthenticator(t)
	codes := registerKey(t, f, f.alice, key)
	if len(codes) != recoveryCodeCount {
		t.Fatalf("first factor must issue recovery codes: %d", len(codes))
	}
	status, _ := f.svc.Status(context.Background(), f.alice)
	if !status.Enrolled || strings.Join(status.Methods, ",") != "webauthn,recovery_code" || len(status.Authenticators) != 1 {
		t.Fatalf("status: %+v", status)
	}
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
	if challenge == nil || challenge.Kind != domain.MFAChallengeRequired {
		t.Fatal("WebAuthn-only enrolment must require MFA")
	}
	session, err := signInWithKey(t, f, f.alice, key)
	if err != nil || session.IdToken == "" || strings.Join(f.sessions.last, ",") != "hwk,mfa,pwd" {
		t.Fatalf("assertion sign-in: %+v %v %v", session, err, f.sessions.last)
	}
	// Second key: no new recovery codes; duplicate registration refused.
	second := newSoftAuthenticator(t)
	if again := registerKey(t, f, f.alice, second); again != nil {
		t.Fatal("recovery codes regenerated for an additional factor")
	}
	id, options, _ := f.svc.BeginWebAuthnRegistration(context.Background(), f.alice)
	if len(options.Response.CredentialExcludeList) != 2 {
		t.Fatalf("existing credentials not excluded: %d", len(options.Response.CredentialExcludeList))
	}
	if _, err := f.svc.FinishWebAuthnRegistration(context.Background(), f.alice, id, "dup", key.register(t, options)); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate credential: %v", err)
	}
	// Adding TOTP later keeps the authenticators.
	start, err := f.svc.StartEnrollment(context.Background(), f.alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Activate(context.Background(), f.alice, f.code(secretOf(t, start))); err != nil {
		t.Fatal(err)
	}
	status, _ = f.svc.Status(context.Background(), f.alice)
	if len(status.Authenticators) != 2 || strings.Join(status.Methods, ",") != "totp,webauthn,recovery_code" {
		t.Fatalf("TOTP enrolment dropped authenticators: %+v", status)
	}
}

func TestWebAuthnRejections(t *testing.T) {
	f := newWebAuthnFixture(t, false)
	key := newSoftAuthenticator(t)
	registerKey(t, f, f.alice, key)

	t.Run("wrong origin", func(t *testing.T) {
		key.origin = "https://evil.example.net"
		defer func() { key.origin = testOrigin }()
		if _, err := signInWithKey(t, f, f.alice, key); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("phished origin accepted: %v", err)
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		if _, err := signInWithKey(t, f, f.alice, newSoftAuthenticator(t)); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("unregistered authenticator accepted: %v", err)
		}
	})
	t.Run("ceremony is single use", func(t *testing.T) {
		challenge, _ := f.svc.BeginSignIn(context.Background(), f.alice)
		options, _ := f.svc.BeginWebAuthnAssertion(context.Background(), challenge.Credential)
		assertion := key.assert(t, options)
		if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodWebAuthn, "{}"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("garbage assertion: %v", err)
		}
		if _, err := f.svc.Finalize(context.Background(), challenge.Credential, MethodWebAuthn, assertion); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("assertion accepted after its ceremony was consumed: %v", err)
		}
	})
	t.Run("cloned authenticator", func(t *testing.T) {
		if _, err := signInWithKey(t, f, f.alice, key); err != nil {
			t.Fatalf("baseline: %v", err)
		}
		key.counter -= 2 // the next assertion presents a lower counter
		if _, err := signInWithKey(t, f, f.alice, key); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("sign-count regression accepted: %v", err)
		}
	})
	t.Run("registration session bound to user", func(t *testing.T) {
		id, options, _ := f.svc.BeginWebAuthnRegistration(context.Background(), f.alice)
		if _, err := f.svc.FinishWebAuthnRegistration(context.Background(), f.admin, id, "x", newSoftAuthenticator(t).register(t, options)); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("registration ceremony used by another user: %v", err)
		}
	})
}

func TestWebAuthnRemovalAndForcedEnrollment(t *testing.T) {
	f := newWebAuthnFixture(t, true)
	challenge, _ := f.svc.BeginSignIn(context.Background(), f.admin)
	if challenge.Kind != domain.MFAChallengeEnrollmentRequired {
		t.Fatal("admin not forced to enrol")
	}
	key := newSoftAuthenticator(t)
	id, options, err := f.svc.BeginWebAuthnRegistration(context.Background(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	codes, session, err := f.svc.FinishWebAuthnRegistrationWithTicket(context.Background(), challenge.Credential, id, "Laptop passkey", key.register(t, options))
	if err != nil || session == nil || len(codes) != recoveryCodeCount {
		t.Fatalf("forced enrolment with a passkey: %v", err)
	}
	status, _ := f.svc.Status(context.Background(), f.admin)
	if err := f.svc.RemoveWebAuthn(context.Background(), f.admin, status.Authenticators[0].ID, MethodRecoveryCode, codes[0]); !errors.Is(err, ErrPolicy) {
		t.Fatalf("admin removed the last factor: %v", err)
	}

	alice := newSoftAuthenticator(t)
	aliceCodes := registerKey(t, f, f.alice, alice)
	status, _ = f.svc.Status(context.Background(), f.alice)
	if err := f.svc.RemoveWebAuthn(context.Background(), f.alice, status.Authenticators[0].ID, MethodWebAuthn, ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatal("removal without a TOTP or recovery code")
	}
	if err := f.svc.RemoveWebAuthn(context.Background(), f.alice, status.Authenticators[0].ID, MethodRecoveryCode, aliceCodes[1]); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if status, _ = f.svc.Status(context.Background(), f.alice); status.Enrolled {
		t.Fatal("enrolment kept after removing the only factor")
	}
}
