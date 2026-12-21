package server

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/caddyserver/certmagic"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

// The web UI is server-rendered from embedded templates. static/bootstrap.min.css is Bootstrap
// 5.3.9 from https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/css/bootstrap.min.css, SHA-256
// 9caac977a0af0c2229abd397eee3345899c4020da2a1a0b711c1cc543fe3719d. TestStaticFiles makes sure
// of the hash, so a change of the file is deliberate.
//
//go:embed web
var webFiles embed.FS

// actionDelete is the action of a form that deletes an item.
const actionDelete = "delete"

const (
	sessionCookie   = "intercert_session"
	loginCookie     = "intercert_login"
	sessionLifetime = 8 * time.Hour
	loginLifetime   = 10 * time.Minute
	sessionKeyName  = "intercert/ui/session-key"
	sessionKeyLock  = "intercert/ui/session-key"
	sessionKeySize  = 32
	loginFailed     = "Login failed"
	// contentSecurityPolicy allows scripts, styles and forms only from the server itself.
	contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// ui is the web UI. Each page calls the methods of AdminService with the principal of the
// session, so the UI and the gRPC API have one authorization path.
type ui struct {
	admin  *AdminService
	oauth  *oauth2.Config
	tokens *tokenVerifier
	key    []byte // HMAC key of the cookies. All replicas use the same key.
	secure bool   // The cookies are Secure, because the public URL is https.
	pages  map[string]*template.Template
	audit  *auditLog
	logger *slog.Logger
}

// newUI returns the web UI. The session key comes from storage, so a session is valid on all
// replicas.
func newUI(
	ctx context.Context,
	c config.OIDC,
	tokens *tokenVerifier,
	admin *AdminService,
	storage certmagic.Storage,
	audit *auditLog,
	logger *slog.Logger,
) (*ui, error) {
	public, err := url.Parse(c.PublicURL)
	if err != nil || public.Host == "" {
		return nil, fmt.Errorf("server.oidc.public-url %q is not a valid URL", c.PublicURL)
	}
	var secret string
	if c.ClientSecretFile != "" {
		data, readErr := os.ReadFile(c.ClientSecretFile)
		if readErr != nil {
			return nil, fmt.Errorf("read the OIDC client secret: %w", readErr)
		}
		secret = strings.TrimSpace(string(data))
	}
	key, err := loadOrCreateKey(ctx, storage)
	if err != nil {
		return nil, err
	}
	pages, err := parsePages()
	if err != nil {
		return nil, err
	}
	return &ui{
		admin: admin,
		oauth: &oauth2.Config{
			ClientID: c.ClientID, ClientSecret: secret,
			RedirectURL: strings.TrimSuffix(public.String(), "/") + "/callback",
			Scopes:      []string{oidc.ScopeOpenID, "profile", "email"},
		},
		tokens: tokens,
		key:    key,
		secure: public.Scheme == "https",
		pages:  pages,
		audit:  audit,
		logger: logger,
	}, nil
}

// loadOrCreateKey returns the session key from storage. If storage has none, it makes one.
func loadOrCreateKey(ctx context.Context, storage certmagic.Storage) ([]byte, error) {
	if err := storage.Lock(ctx, sessionKeyLock); err != nil {
		return nil, fmt.Errorf("lock the session key: %w", err)
	}
	defer func() { _ = storage.Unlock(context.WithoutCancel(ctx), sessionKeyLock) }()
	key, err := storage.Load(ctx, sessionKeyName)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("load the session key: %w", err)
	}
	key = make([]byte, sessionKeySize)
	_, _ = rand.Read(key) // rand.Read never returns an error.
	if err = storage.Store(ctx, sessionKeyName, key); err != nil {
		return nil, fmt.Errorf("store the session key: %w", err)
	}
	return key, nil
}

// staticVersion returns a short hash of the static files. The layout adds it to the URLs of the
// files, so a browser loads the new files after an upgrade, in spite of the cache.
func staticVersion() string {
	h := sha256.New()
	_ = fs.WalkDir(webFiles, "web/static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, readErr := webFiles.ReadFile(path)
		h.Write(data)
		return readErr
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// timeLayout is the layout of a time in the UI and in messages.
const timeLayout = "2006-01-02 15:04 UTC"

// templateFuncs returns the functions of the templates.
func templateFuncs(version string) template.FuncMap {
	return template.FuncMap{
		"static":  func(name string) string { return "/static/" + name + "?v=" + version },
		"minutes": func(seconds int64) int64 { return seconds / 60 },
		"short": func(s string) string {
			const n = 12
			if len(s) <= n {
				return s
			}
			return s[:n] + "…"
		},
		"when": func(unix int64) string {
			if unix == 0 {
				return "never"
			}
			return time.Unix(unix, 0).UTC().Format(timeLayout)
		},
		// date formats a time of a certificate. Unlike when, 0 is a time, not "never".
		"date": func(unix int64) string { return time.Unix(unix, 0).UTC().Format(timeLayout) },
		// join gives the values with a space between them, or with the separator in the second argument.
		"join":       func(s []string, sep ...string) string { return strings.Join(s, cmp.Or(strings.Join(sep, ""), " ")) },
		"actionText": actionText,
		"limitLevel": limitLevel,
		"windowText": windowText,
		"expiresIn":  expiresIn,
		"inc":        func(i int) int { return i + 1 },
		"list":       func(v ...string) []string { return v },
		"has":        slices.Contains[[]string],
		"machineState": func(m *api.Machine) string {
			return strings.ToLower(strings.TrimPrefix(m.GetState().String(), "ENROLLMENT_STATE_"))
		},
		"nameState": func(n *api.MachineName) string {
			return strings.ToLower(strings.TrimPrefix(n.GetState().String(), "NAME_STATE_"))
		},
		"sortURL":      sortURL,
		"sortMark":     sortMark,
		"pendingNames": pendingCount,
		"certState":    certState,
		"holderState":  holderState,
		// badge gives the Bootstrap classes for a state: green good, amber waiting, red bad.
		// stateLabel is the text of a state in the UI. An approved machine works, so the UI says
		// "ready".
		"stateLabel": func(state string) string {
			if state == "approved" {
				return "ready"
			}
			return state
		},
		"badge": func(state string) string {
			switch state {
			case "approved", "allowed", "allow", stateCurrent, stateDelivered:
				return "bg-success-subtle text-success-emphasis border-success-subtle"
			case "pending", "manual", stateCheckFailed:
				return "bg-warning-subtle text-warning-emphasis border-warning-subtle"
			case "denied", "deny", "revoked", stateOutdated:
				return "bg-danger-subtle text-danger-emphasis border-danger-subtle"
			}
			return "bg-secondary-subtle text-secondary-emphasis border-secondary-subtle"
		},
	}
}

// The states of a certificate on a machine.
const (
	stateCurrent     = "current"
	stateDelivered   = "delivered"
	stateOutdated    = "outdated"
	stateCheckFailed = "check failed"
	stateUnknown     = "unknown"
)

// certState returns the state of a certificate on a machine. The certificate that the check
// address shows is the best evidence. Without a check, the delivered certificate is the evidence.
func certState(s *api.CertificateStatus) string {
	current := s.GetCurrent().GetSha256()
	switch {
	case current == "":
		return stateUnknown
	case s.GetServed() != nil && s.GetServed().GetSha256() == current:
		return stateCurrent
	case s.GetServed() != nil:
		return stateOutdated
	case s.GetCheckError() != "":
		return stateCheckFailed
	case s.GetDelivered().GetSha256() == current:
		return stateDelivered
	}
	return stateOutdated
}

// holderState returns the state of a machine in the list of a certificate. A superseded
// certificate has no current certificate to compare with, so its machines are outdated.
func holderState(h *api.CertificateHolder) string {
	switch {
	case h.GetState() == api.HolderState_HOLDER_STATE_NOT_REPORTED:
		return "not reported"
	case h.GetStatus().GetCurrent() == nil:
		return stateOutdated
	}
	return certState(h.GetStatus())
}

// parsePages returns one template for each page, with the layout.
func parsePages() (map[string]*template.Template, error) {
	pages := map[string]*template.Template{}
	funcs := templateFuncs(staticVersion()) // The hash of the static files is made once.
	for _, name := range []string{"machines", "machine", "audit", "check", "error", "policy", "keys", "key_created", "insights", "settings", "certificates"} {
		t, err := template.New(name).Funcs(funcs).
			ParseFS(webFiles, "web/templates/layout.html", "web/templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("parse the template %s: %w", name, err)
		}
		pages[name] = t
	}
	return pages, nil
}

// register adds the routes of the UI to mux.
func (u *ui) register(mux *http.ServeMux) {
	static, _ := fs.Sub(webFiles, "web/static")
	files := http.FileServerFS(static)
	mux.Handle(
		"GET /static/",
		http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=86400")
			files.ServeHTTP(w, r)
		})),
	)
	mux.HandleFunc("GET /login", u.login)
	mux.HandleFunc("GET /callback", u.callback)
	protect := http.NewCrossOriginProtection()
	page := func(pattern string, h func(http.ResponseWriter, *http.Request, principal)) {
		mux.Handle(pattern, protect.Handler(u.withSession(h)))
	}
	page("POST /logout", u.logout)
	page("GET /{$}", func(w http.ResponseWriter, r *http.Request, _ principal) {
		http.Redirect(w, r, "/machines", http.StatusSeeOther)
	})
	page("GET /machines", u.machines)
	page("GET /machines/{id}", u.machine)
	page("POST /machines/{id}/{action}", u.decide)
	page("GET /certificates", u.certificates)
	page("GET /audit", u.auditPage)
	page("GET /check", u.check)
	page("POST /check", u.check)
	u.registerPolicy(page)
}

// withSession calls h with the principal of the session. Without a session, a GET goes to the
// login, and a POST gets 401.
func (u *ui) withSession(h func(http.ResponseWriter, *http.Request, principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var s session
		if c, err := r.Cookie(sessionCookie); err == nil && u.verifyCookie(c.Value, &s) == nil &&
			time.Now().Unix() < s.Expires {
			p := principal{subject: s.Subject, name: s.Name, role: s.Role}
			h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)), p)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
	})
}

// session is the content of the session cookie.
// ponytail: the role is fixed at the login. A changed role applies at the next login, at the
// latest after sessionLifetime.
type session struct {
	Subject string `json:"sub"`
	Name    string `json:"name"`
	Role    role   `json:"role"`
	Expires int64  `json:"exp"`
}

// loginState is the content of the login cookie, from the redirect to the provider to the callback.
type loginState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"` // The local path to open after the login.
	Expires  int64  `json:"exp"`
}

// signCookie returns v as JSON with an HMAC-SHA256 signature.
func (u *ui) signCookie(v any) string {
	data, _ := json.Marshal(v)
	payload := base64.RawURLEncoding.EncodeToString(data)
	mac := hmac.New(sha256.New, u.key)
	mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyCookie puts the signed value into v if the signature is valid.
func (u *ui) verifyCookie(value string, v any) error {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok {
		return errors.New("the cookie has no signature")
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, u.key)
	mac.Write([]byte(payload))
	if !hmac.Equal(got, mac.Sum(nil)) {
		return errors.New("the signature of the cookie is not valid")
	}
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func (u *ui) setCookie(w http.ResponseWriter, name, value string, lifetime time.Duration) {
	//nolint:gosec // Secure follows the scheme of the public URL. Only a local test uses http.
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(lifetime.Seconds()),
		HttpOnly: true, Secure: u.secure, SameSite: http.SameSiteLaxMode,
	})
}

// provider returns the OAuth configuration and the ID token verifier. They need the discovery
// document of the provider. If it is not available, provider shows a 503 page and returns false.
func (u *ui) provider(w http.ResponseWriter, r *http.Request) (*oauth2.Config, *oidc.IDTokenVerifier, bool) {
	st, err := u.tokens.discover(r.Context())
	if err != nil {
		u.logger.WarnContext(r.Context(), "cannot use the OIDC provider", "error", err)
		u.render(w, r, http.StatusServiceUnavailable, "error", page{Title: "Not available", Data: message{
			"Not available", "The login provider is not available. Try again in some minutes.",
		}})
		return nil, nil, false
	}
	oauth := *u.oauth
	oauth.Endpoint = st.provider.Endpoint()
	return &oauth, st.provider.Verifier(&oidc.Config{ClientID: oauth.ClientID}), true
}

// login sends the browser to the provider with PKCE, a state and a nonce.
func (u *ui) login(w http.ResponseWriter, r *http.Request) {
	l := loginState{
		State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(),
		Next: localPath(r.URL.Query().Get("next")), Expires: time.Now().Add(loginLifetime).Unix(),
	}
	oauth, _, ok := u.provider(w, r)
	if !ok {
		return
	}
	u.setCookie(w, loginCookie, u.signCookie(l), loginLifetime)
	//nolint:gosec // The URL comes from the discovery document of the configured issuer.
	http.Redirect(w, r, oauth.AuthCodeURL(l.State, oauth2.S256ChallengeOption(l.Verifier), oidc.Nonce(l.Nonce)), http.StatusFound)
}

// callback exchanges the code for tokens, validates the ID token and starts the session.
func (u *ui) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var l loginState
	c, err := r.Cookie(loginCookie)
	if err != nil || u.verifyCookie(c.Value, &l) != nil || time.Now().Unix() >= l.Expires ||
		r.URL.Query().Get("state") != l.State {
		u.render(w, r, http.StatusBadRequest, "error", page{Title: loginFailed, Data: message{
			loginFailed, "The login expired or did not start here. Open the UI again.",
		}})
		return
	}
	oauth, idVerifier, ok := u.provider(w, r)
	if !ok {
		return
	}
	u.setCookie(w, loginCookie, "", -1)
	if u.tokens.client != nil {
		ctx = oidc.ClientContext(ctx, u.tokens.client)
	}
	token, err := oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(l.Verifier))
	if err != nil {
		u.loginFailed(w, r, fmt.Errorf("exchange the code: %w", err))
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := idVerifier.Verify(ctx, raw)
	if err != nil {
		u.loginFailed(w, r, fmt.Errorf("validate the ID token: %w", err))
		return
	}
	if idToken.Nonce != l.Nonce {
		u.loginFailed(w, r, errors.New("the nonce of the ID token does not match"))
		return
	}
	var claims map[string]any
	if err = idToken.Claims(&claims); err != nil {
		u.loginFailed(w, r, fmt.Errorf("read the claims: %w", err))
		return
	}
	p := u.tokens.principal(idToken.Subject, claims)
	u.audit.logger.InfoContext(ctx, "web login", logEvent, "ui", methodKey, "Login", "ip", clientIP(r), "actor", p.actor(), "role", p.role.String())
	if p.role == roleNone {
		u.render(w, r, http.StatusForbidden, "error", page{Title: "No access", Data: message{
			"No access", "You logged in as " + p.actor() + ", but you have no intercert role. Ask an administrator.",
		}})
		return
	}
	u.setCookie(w, sessionCookie, u.signCookie(session{
		Subject: p.subject, Name: p.name, Role: p.role, Expires: time.Now().Add(sessionLifetime).Unix(),
	}), sessionLifetime)
	http.Redirect(w, r, l.Next, http.StatusSeeOther)
}

// localPath returns p if it is a path on this server, else "/machines". It stops an open
// redirect through the next parameter of the login. Browsers remove tabs and line breaks from
// a URL, so a control character can make "/\t/host" into "//host".
func localPath(p string) string {
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(p, "/") ||
		strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.ContainsFunc(p, unicode.IsControl) {
		return "/machines"
	}
	return p
}

func (u *ui) loginFailed(w http.ResponseWriter, r *http.Request, err error) {
	u.logger.WarnContext(r.Context(), "a web login failed", "error", err)
	u.render(w, r, http.StatusUnauthorized, "error", page{Title: loginFailed, Data: message{
		loginFailed, "The provider did not accept the login. Open the UI again.",
	}})
}

func (u *ui) logout(w http.ResponseWriter, r *http.Request, _ principal) {
	u.setCookie(w, sessionCookie, "", -1)
	u.render(w, r, http.StatusOK, "error", page{Title: "Logged out", Data: message{
		"Logged out", "You logged out of intercert. Open the UI again to log in.",
	}})
}

// page is the data of a template.
type page struct {
	Title string
	Nav   string
	User  *userView
	Admin bool
	Data  any
}

type userView struct{ Name, Role string }

type message struct{ Title, Message string }

// newPage returns the data of a template for the user p.
func newPage(p principal, title, nav string, data any) page {
	return page{
		Title: title, Nav: nav, Admin: p.role >= roleAdmin, Data: data,
		User: &userView{Name: cmp.Or(p.name, p.subject), Role: p.role.String()},
	}
}

func (u *ui) render(w http.ResponseWriter, r *http.Request, code int, name string, data page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.WriteHeader(code)
	if err := u.pages[name].ExecuteTemplate(w, "layout", data); err != nil {
		u.logger.ErrorContext(r.Context(), "cannot render the page", "page", name, "error", err)
	}
}

// httpStatus returns the HTTP status for an error of AdminService.
func httpStatus(err error) int {
	switch status.Code(err) { //nolint:exhaustive // The other codes give 500.
	case codes.PermissionDenied:
		return http.StatusForbidden
	case codes.NotFound:
		return http.StatusNotFound
	case codes.InvalidArgument:
		return http.StatusBadRequest
	case codes.AlreadyExists, codes.FailedPrecondition:
		return http.StatusConflict
	case codes.ResourceExhausted:
		return http.StatusTooManyRequests
	case codes.Unavailable:
		return http.StatusServiceUnavailable
	case codes.Unimplemented:
		return http.StatusNotImplemented
	default:
		return http.StatusInternalServerError
	}
}

// fail renders the error page for an error of AdminService.
func (u *ui) fail(w http.ResponseWriter, r *http.Request, p principal, err error) {
	code := httpStatus(err)
	u.render(w, r, code, "error", newPage(p, http.StatusText(code), "", message{
		http.StatusText(code), status.Convert(err).Message(),
	}))
}

func (u *ui) machines(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := u.admin.ListMachines(r.Context(), &api.ListMachinesRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	machines := slices.DeleteFunc(res.GetMachines(), func(m *api.Machine) bool { return !matches(m, q) })
	sortKey, dir := r.URL.Query().Get("sort"), r.URL.Query().Get("dir")
	if cmpFunc := machineSort(sortKey); cmpFunc != nil {
		slices.SortStableFunc(machines, func(a, b *api.Machine) int {
			if dir == sortDesc {
				return cmpFunc(b, a)
			}
			return cmpFunc(a, b)
		})
	} else {
		sortKey, dir = "", ""
		// The default: the machines that wait for a decision come first.
		slices.SortStableFunc(machines, func(a, b *api.Machine) int {
			return cmp.Compare(waitRank(a), waitRank(b))
		})
	}
	online := 0
	for _, m := range machines {
		if m.GetOnline() {
			online++
		}
	}
	u.render(w, r, http.StatusOK, "machines", newPage(p, "Machines", "machines", struct {
		Machines        []*api.Machine
		Query           string
		Sort, Dir       string
		Online, Offline int
	}{machines, r.URL.Query().Get("q"), sortKey, dir, online, len(machines) - online}))
}

const (
	sortAsc  = "asc"
	sortDesc = "desc"
	// sortByState is the name of the state column in the query of the machine list.
	sortByState = "state"
	// sortByNames is the name of the DNS names column.
	sortByNames = "names"
)

// machineSort returns the comparison of a column of the machine list, or nil for a name that is
// not a column. The function compares in the ascending order. For "status", online comes first.
func machineSort(col string) func(a, b *api.Machine) int {
	switch col {
	case "status":
		return func(a, b *api.Machine) int { return cmp.Compare(boolRank(!a.GetOnline()), boolRank(!b.GetOnline())) }
	case "hostname":
		return func(a, b *api.Machine) int {
			return cmp.Compare(strings.ToLower(a.GetHostname()), strings.ToLower(b.GetHostname()))
		}
	case "id":
		return func(a, b *api.Machine) int { return cmp.Compare(a.GetId(), b.GetId()) }
	case sortByState:
		return func(a, b *api.Machine) int { return cmp.Compare(a.GetState(), b.GetState()) }
	case sortByNames:
		return func(a, b *api.Machine) int {
			return cmp.Or(cmp.Compare(pendingCount(a), pendingCount(b)), cmp.Compare(len(a.GetNames()), len(b.GetNames())))
		}
	case "seen":
		return func(a, b *api.Machine) int { return cmp.Compare(a.GetLastSeen(), b.GetLastSeen()) }
	case "key":
		return func(a, b *api.Machine) int { return cmp.Compare(a.GetEnrollmentKey(), b.GetEnrollmentKey()) }
	}
	return nil
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func pendingCount(m *api.Machine) int {
	n := 0
	for _, name := range m.GetNames() {
		if name.GetState() == api.NameState_NAME_STATE_PENDING {
			n++
		}
	}
	return n
}

// sortURL returns the link of a column header. A click on the column that is sorted now
// reverses the order. The link keeps the filter.
func sortURL(col, sortKey, dir, query string) string {
	d := sortAsc
	if col == sortKey && dir == sortAsc {
		d = sortDesc
	}
	v := url.Values{"sort": {col}, "dir": {d}}
	if query != "" {
		v.Set("q", query)
	}
	return "/machines?" + v.Encode()
}

// sortMark returns the arrow for the column that is sorted now.
func sortMark(col, sortKey, dir string) string {
	switch {
	case col != sortKey:
		return ""
	case dir == sortDesc:
		return " \u25BC"
	}
	return " \u25B2"
}

// waitRank is 0 for a machine that waits for a decision, and 1 for the others.
func waitRank(m *api.Machine) int {
	if m.GetState() == api.EnrollmentState_ENROLLMENT_STATE_PENDING || pendingCount(m) > 0 {
		return 0
	}
	return 1
}

// matches reports whether the filter q matches m. An empty q matches all machines.
func matches(m *api.Machine, q string) bool {
	if q == "" {
		return true
	}
	fields := []string{
		strings.ToLower(m.GetId()), strings.ToLower(m.GetHostname()), strings.ToLower(m.GetState().String()),
		strings.ToLower(m.GetEnrollmentKey()),
	}
	for _, n := range m.GetNames() {
		fields = append(fields, strings.ToLower(n.GetDnsName()))
	}
	return slices.ContainsFunc(fields, func(f string) bool { return strings.Contains(f, q) })
}

func (u *ui) machine(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := u.admin.GetMachine(r.Context(), &api.GetMachineRequest{MachineId: r.PathValue("id")})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	m := res.GetMachine()
	u.render(w, r, http.StatusOK, "machine", newPage(p, m.GetHostname(), "machines", struct {
		Machine *api.Machine
	}{m}))
}

// decide runs an action of an administrator and goes back to the machine.
func (u *ui) decide(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, id, action := r.Context(), r.PathValue("id"), r.PathValue("action")
	var err error
	var names []string
	switch action {
	case "approve":
		_, err = u.admin.ApproveMachine(ctx, &api.ApproveMachineRequest{MachineId: id})
	case "deny":
		_, err = u.admin.DenyMachine(ctx, &api.DenyMachineRequest{MachineId: id})
	case "revoke":
		// A compromised machine gets new keys for its names, and the CA revokes its old certificates.
		_, err = u.admin.RevokeMachine(ctx, &api.RevokeMachineRequest{MachineId: id, Compromised: r.PostFormValue("compromised") == "true"})
	case actionDelete:
		_, err = u.admin.DeleteMachine(ctx, &api.DeleteMachineRequest{MachineId: id})
	case "names":
		var state api.NameState
		switch r.PostFormValue("state") {
		case "allowed":
			state = api.NameState_NAME_STATE_ALLOWED
		case "denied":
			state = api.NameState_NAME_STATE_DENIED
		default:
			err = status.Error(codes.InvalidArgument, "decide allowed or denied")
		}
		names = r.PostForm["dns_name"]
		if err == nil && len(names) == 0 {
			err = status.Error(codes.InvalidArgument, "select a DNS name")
		}
		if err != nil {
			break
		}
		_, err = u.admin.DecideNames(ctx, &api.DecideNamesRequest{MachineId: id, State: state, DnsNames: names})
	case "reconcile":
		_, err = u.admin.ReconcileMachine(ctx, &api.ReconcileMachineRequest{MachineId: id})
	case "renew":
		names = []string{r.PostFormValue("dns_name")}
		_, err = u.admin.RenewCertificate(ctx, &api.RenewCertificateRequest{DnsName: names[0]})
	default:
		http.NotFound(w, r)
		return
	}
	u.logWeb(r, p, action, err, "machine_id", id, "dns_names", names)
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	if action == actionDelete {
		// The machine does not exist any more.
		http.Redirect(w, r, "/machines", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/machines/"+url.PathEscape(id), http.StatusSeeOther)
}

// certificates shows the certificate of each name, with the machines that have it. With
// ?superseded=1 it also shows the older certificates in the history.
func (u *ui) certificates(w http.ResponseWriter, r *http.Request, p principal) {
	superseded := r.URL.Query().Get("superseded") == "1"
	res, err := u.admin.ListCertificates(r.Context(), &api.ListCertificatesRequest{IncludeSuperseded: superseded})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	u.render(w, r, http.StatusOK, "certificates", newPage(p, "Certificates", "certificates", struct {
		Entries    []*api.CertificateEntry
		Superseded bool
	}{res.GetCertificates(), superseded}))
}

func (u *ui) auditPage(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := u.admin.ListAudit(r.Context(), &api.ListAuditRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	u.render(w, r, http.StatusOK, "audit", newPage(p, "Audit", "audit", struct {
		Entries []*api.AuditEntry
	}{res.GetEntries()}))
}

// check shows the form of the certificate check. If the query has a host name, it also shows
// the result.
func (u *ui) check(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	data := struct {
		Name, Port, MachineID, Hostname, Error string
		Result                                 *api.CheckCertificateResponse
	}{
		Name: r.FormValue("dns_name"), Port: cmp.Or(r.FormValue("port"), strconv.Itoa(defaultPort)),
		MachineID: r.FormValue("machine_id"),
	}
	if data.MachineID != "" {
		if res, err := u.admin.GetMachine(ctx, &api.GetMachineRequest{MachineId: data.MachineID}); err == nil {
			data.Hostname = res.GetMachine().GetHostname()
		}
	}
	code := http.StatusOK
	// A GET only fills the form. The check runs on a POST, which the cross-origin protection
	// covers, so another site cannot make the server connect to a host.
	if r.Method == http.MethodPost && data.Name != "" {
		port, err := strconv.ParseUint(data.Port, 10, 16)
		if err != nil {
			err = status.Errorf(codes.InvalidArgument, "%q is not a valid port", data.Port)
		} else {
			data.Result, err = u.admin.CheckCertificate(ctx, &api.CheckCertificateRequest{
				DnsName: data.Name, Port: uint32(port), MachineId: data.MachineID,
			})
		}
		u.logWeb(r, p, "check", err, "dns_name", data.Name, "port", data.Port, "machine_id", data.MachineID)
		if err != nil {
			code, data.Error = httpStatus(err), status.Convert(err).Message()
		}
	}
	u.render(w, r, code, "check", newPage(p, "Check", "check", data))
}

// clientIP returns the address of the browser for the audit log. Behind the Istio gateway,
// X-Envoy-External-Address has the address that the gateway trusts. The address is only for
// the log and never authorizes a request.
func clientIP(r *http.Request) string {
	if a := r.Header.Get("X-Envoy-External-Address"); a != "" {
		return a
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
