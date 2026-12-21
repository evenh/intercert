package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
)

const testClientID = "intercert-test"

// fakeIssuer is an OIDC provider for tests. It serves the discovery document and the JWKS, and
// signs tokens.
type fakeIssuer struct {
	*httptest.Server

	key    *rsa.PrivateKey
	signer jose.Signer
	// token is the response of the token endpoint, for the login tests of the UI.
	token map[string]any
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{key: key, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.URL,
			"jwks_uri":                              f.URL + "/keys",
			"authorization_endpoint":                f.URL + "/authorize",
			"token_endpoint":                        f.URL + "/token",
			"device_authorization_endpoint":         f.URL + "/device",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f.token)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// sign returns a signed token with the default claims, changed by claims.
func (f *fakeIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	c := map[string]any{
		"iss": f.URL, "aud": testClientID, "sub": "user-1", "name": "Ada", "scp": "openid admin",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := f.signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *fakeIssuer) config() config.OIDC {
	return config.OIDC{
		Issuer: f.URL, ClientID: testClientID,
		AdminRoles: []string{"intercert.admin"}, ViewerRoles: []string{"intercert.read"},
	}
}

func testVerifier(t *testing.T, f *fakeIssuer) *tokenVerifier {
	t.Helper()
	v := newTokenVerifier(t.Context(), f.config(), slog.New(slog.DiscardHandler))
	if v.state.Load() == nil {
		t.Fatal("the discovery of the test issuer failed")
	}
	return v
}

func withToken(ctx context.Context, token string) context.Context {
	return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
}

// TestAdminAuthentication makes sure that only a valid token from the issuer authenticates an
// admin call, and that the role comes from the role claim.
func TestAdminAuthentication(t *testing.T) {
	t.Parallel()
	f := newFakeIssuer(t)
	other := newFakeIssuer(t)
	a := newAuthenticator(nil, slog.New(slog.DiscardHandler))
	a.tokens = testVerifier(t, f)
	method := api.AdminService_ListMachines_FullMethodName

	tests := []struct {
		name  string
		ctx   context.Context
		code  codes.Code
		role  role
		actor string
	}{
		{"admin", withToken(t.Context(), f.sign(t, map[string]any{"roles": []string{"intercert.admin"}})),
			codes.OK, roleAdmin, "Ada (user-1)"},
		{"viewer", withToken(t.Context(), f.sign(t, map[string]any{"roles": []string{"x", "intercert.read"}})),
			codes.OK, roleViewer, "Ada (user-1)"},
		{"no role", withToken(t.Context(), f.sign(t, map[string]any{"name": nil})), codes.OK, roleNone, "user-1"},
		{"no token", t.Context(), codes.Unauthenticated, roleNone, ""},
		{"ID token, no scope", withToken(t.Context(), f.sign(t, map[string]any{"scp": nil})),
			codes.Unauthenticated, roleNone, ""},
		{"wrong scope", withToken(t.Context(), f.sign(t, map[string]any{"scp": "read"})),
			codes.Unauthenticated, roleNone, ""},
		{"scope claim", withToken(t.Context(), f.sign(t, map[string]any{"scp": nil, "scope": "admin"})),
			codes.OK, roleNone, "Ada (user-1)"},
		{"wrong audience", withToken(t.Context(), f.sign(t, map[string]any{"aud": "other"})),
			codes.Unauthenticated, roleNone, ""},
		{"wrong issuer", withToken(t.Context(), other.sign(t, map[string]any{"iss": f.URL})),
			codes.Unauthenticated, roleNone, ""},
		{"expired", withToken(t.Context(), f.sign(t, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()})),
			codes.Unauthenticated, roleNone, ""},
		{"not a JWT", withToken(t.Context(), "abc"), codes.Unauthenticated, roleNone, ""},
	}
	for _, tt := range tests {
		ctx, err := a.authenticate(tt.ctx, method)
		if status.Code(err) != tt.code {
			t.Errorf("%s: authenticate = %v, want %v", tt.name, err, tt.code)
			continue
		}
		if err != nil {
			continue
		}
		p, _ := principalFrom(ctx)
		if p.role != tt.role || p.actor() != tt.actor {
			t.Errorf("%s: principal = %+v (%s), want role %v and actor %q", tt.name, p, p.actor(), tt.role, tt.actor)
		}
	}

	// A machine certificate does not authorize an admin method, and a token does not authorize
	// a machine method.
	_, err := a.authenticate(withMachine(t.Context(), store.Machine{ID: "m1"}), method)
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("admin method with a machine and no token = %v, want Unauthenticated", err)
	}
	token := f.sign(t, map[string]any{"roles": []string{"intercert.admin"}})
	_, err = a.authenticate(withToken(t.Context(), token), api.CertificateIssuerService_IssueCert_FullMethodName)
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("machine method with a token = %v, want Unauthenticated", err)
	}
	off := newAuthenticator(nil, slog.New(slog.DiscardHandler))
	if _, err = off.authenticate(withToken(t.Context(), token), method); status.Code(err) != codes.Unimplemented {
		t.Errorf("admin method without OIDC = %v, want Unimplemented", err)
	}
}

// TestThrottle makes sure that the OIDC client sends at most one GET for each URL in each
// keyFetchInterval, so that tokens with unknown key IDs cannot flood the provider.
func TestThrottle(t *testing.T) {
	t.Parallel()
	var gets atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { gets.Add(1) }))
	defer provider.Close()
	client := oidcClient()
	get := func(path string) error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, provider.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		return err
	}
	if err := get("/keys"); err != nil {
		t.Fatal(err)
	}
	if err := get("/keys"); err == nil {
		t.Error("a second GET of the same URL at once succeeded")
	}
	if err := get("/other"); err != nil {
		t.Errorf("a GET of another URL = %v, want nil", err)
	}
	if got := gets.Load(); got != 2 {
		t.Errorf("the provider got %d requests, want 2", got)
	}
}

// downTransport fails each request while down is true.
type downTransport struct{ down atomic.Bool }

func (d *downTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if d.down.Load() {
		return nil, errors.New("the provider is down")
	}
	return http.DefaultTransport.RoundTrip(r)
}

// TestVerifierStartsWithoutProvider makes sure that the verifier works if the issuer is down at
// the start, refuses the calls with Unavailable until the issuer is up, and does not try again
// more often than discoveryInterval.
func TestVerifierStartsWithoutProvider(t *testing.T) {
	t.Parallel()
	f := newFakeIssuer(t)
	transport := &downTransport{}
	transport.down.Store(true)
	v := &tokenVerifier{
		client: &http.Client{Transport: transport}, issuer: f.URL, audience: testClientID,
		scope: "admin", roleClaim: "roles", admins: []string{"intercert.admin"},
	}
	a := newAuthenticator(nil, slog.New(slog.DiscardHandler))
	a.tokens = v
	ctx := withToken(t.Context(), f.sign(t, map[string]any{"roles": []string{"intercert.admin"}}))
	method := api.AdminService_ListMachines_FullMethodName

	if _, err := v.discover(ctx); !errors.Is(err, errOIDCUnavailable) {
		t.Fatalf("discover with the issuer down = %v, want errOIDCUnavailable", err)
	}
	transport.down.Store(false)
	if _, err := a.authenticate(ctx, method); status.Code(err) != codes.Unavailable {
		t.Fatalf("authenticate right after a failed discovery = %v, want Unavailable", err)
	}
	v.last = time.Now().Add(-discoveryInterval)
	ctx, err := a.authenticate(ctx, method)
	if err != nil {
		t.Fatalf("authenticate with the issuer up: %v", err)
	}
	if p, _ := principalFrom(ctx); p.role != roleAdmin {
		t.Errorf("role = %v, want admin", p.role)
	}
}
