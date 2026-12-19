package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"google.golang.org/grpc/metadata"

	"github.com/evenh/intercert/pkg/config"
)

// role is what a principal can do. An admin can also do what a viewer can do.
type role int

const (
	roleNone role = iota
	roleViewer
	roleAdmin
)

func (r role) String() string {
	switch r {
	case roleAdmin:
		return "admin"
	case roleViewer:
		return "viewer"
	case roleNone:
	}
	return ""
}

// principal is an administrator or a viewer, from a verified token.
type principal struct {
	subject string
	name    string
	role    role
}

// actor returns the name and the subject for the audit.
func (p principal) actor() string {
	if p.name == "" {
		return p.subject
	}
	return p.name + " (" + p.subject + ")"
}

// principalKey is the context key for the principal of an admin call.
type principalKey struct{}

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(principalKey{}).(principal)
	return p, ok
}

// tokenVerifier verifies the OIDC tokens of administrators and finds their role.
type tokenVerifier struct {
	client    *http.Client   // For each request to the OIDC provider.
	provider  *oidc.Provider // The web UI uses its endpoints for the login.
	verifier  *oidc.IDTokenVerifier
	scope     string
	roleClaim string
	admins    []string
	viewers   []string
}

// oidcTimeout is the longest time of one request to the OIDC provider.
const oidcTimeout = 30 * time.Second

// keyFetchInterval is the shortest time between two GET requests for the same URL at the OIDC
// provider. go-oidc gets the signing keys again for each token with an unknown key ID, and each
// caller can send such a token. Without a limit, the provider can block the server.
const keyFetchInterval = 30 * time.Second

// throttle is an [http.RoundTripper] that sends at most one GET request for each URL in each
// keyFetchInterval. It refuses the others. The URLs are those of the discovery document.
type throttle struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (t *throttle) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		url := r.URL.String()
		t.mu.Lock()
		if time.Since(t.last[url]) < keyFetchInterval {
			t.mu.Unlock()
			return nil, fmt.Errorf("the last request for %s was less than %s ago", url, keyFetchInterval)
		}
		t.last[url] = time.Now()
		t.mu.Unlock()
	}
	return http.DefaultTransport.RoundTrip(r)
}

// oidcClient returns the HTTP client for the OIDC provider, with a timeout and the throttle.
func oidcClient() *http.Client {
	return &http.Client{Timeout: oidcTimeout, Transport: &throttle{last: map[string]time.Time{}}}
}

// newTokenVerifier gets the discovery document of the issuer. go-oidc gets the signing keys
// when it sees a new key ID.
func newTokenVerifier(ctx context.Context, c config.OIDC) (*tokenVerifier, error) {
	client := oidcClient()
	ctx = oidc.ClientContext(ctx, client) // The key set keeps the client of this ctx.
	provider, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("get the OIDC discovery document of %s: %w", c.Issuer, err)
	}
	return &tokenVerifier{
		client:    client,
		provider:  provider,
		verifier:  provider.Verifier(&oidc.Config{ClientID: cmp.Or(c.Audience, c.ClientID)}),
		scope:     cmp.Or(c.Scope, "admin"),
		roleClaim: cmp.Or(c.RoleClaim, "roles"),
		admins:    c.AdminRoles,
		viewers:   c.ViewerRoles,
	}, nil
}

// verify checks the signature, the issuer, the audience, the expiry and the scope of raw. Then
// it returns the principal. A token without an admin or viewer role gives roleNone.
func (v *tokenVerifier) verify(ctx context.Context, raw string) (principal, error) {
	token, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return principal{}, err
	}
	var claims map[string]any
	if err = token.Claims(&claims); err != nil {
		return principal{}, fmt.Errorf("read the claims: %w", err)
	}
	// Entra ID uses "scp", RFC 9068 uses "scope". Both are lists with spaces.
	scp, _ := claims["scp"].(string)
	scope, _ := claims["scope"].(string)
	if !slices.Contains(strings.Fields(scp+" "+scope), v.scope) {
		return principal{}, fmt.Errorf("the token does not have the scope %q", v.scope)
	}
	return v.principal(token.Subject, claims), nil
}

// principal returns the principal for the claims of a verified token.
func (v *tokenVerifier) principal(subject string, claims map[string]any) principal {
	p := principal{subject: subject}
	for _, key := range []string{"name", "preferred_username", "email"} {
		if s, ok := claims[key].(string); ok && s != "" {
			p.name = s
			break
		}
	}
	var roles []string
	switch r := claims[v.roleClaim].(type) {
	case string:
		roles = strings.Fields(r)
	case []any:
		for _, x := range r {
			if s, ok := x.(string); ok {
				roles = append(roles, s)
			}
		}
	}
	has := func(allowed []string) bool {
		return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(allowed, r) })
	}
	switch {
	case has(v.admins):
		p.role = roleAdmin
	case has(v.viewers):
		p.role = roleViewer
	}
	return p
}

// bearerToken returns the token in the metadata "authorization: Bearer <token>".
func bearerToken(ctx context.Context) (string, error) {
	values := metadata.ValueFromIncomingContext(ctx, "authorization")
	if len(values) != 1 {
		return "", errors.New("the call has no bearer token")
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || token == "" {
		return "", errors.New("the call has no bearer token")
	}
	return token, nil
}
