package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// uiTest is a web UI on a test database, with a fake OIDC provider.
type uiTest struct {
	t      *testing.T
	issuer *fakeIssuer
	ui     *ui
	mux    *http.ServeMux
}

func newUITest(t *testing.T) *uiTest {
	t.Helper()
	db := storetest.OpenDB(t)
	if _, err := store.EnrollMachine(t.Context(), db, store.Machine{
		ID: "m1", Hostname: "web1", State: store.MachinePending, PublicKey: []byte{1},
	}); err != nil {
		t.Fatal(err)
	}
	f := newFakeIssuer(t)
	c := f.config()
	c.PublicURL = "https://intercert.example.com"
	tokens := testVerifier(t, f)
	logger := slog.New(slog.DiscardHandler)
	u, err := newUI(
		t.Context(),
		c,
		tokens,
		NewAdminService(db, noCertificate, localChecks(), nil, logger),
		&certmagic.FileStorage{Path: t.TempDir()},
		newAuditLog(logger),
		logger,
	)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	u.register(mux)
	return &uiTest{t: t, issuer: f, ui: u, mux: mux}
}

// do sends a request and returns the response with its body.
func (u *uiTest) do(req *http.Request) (*http.Response, string) {
	rec := httptest.NewRecorder()
	u.mux.ServeHTTP(rec, req)
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

// login runs the login with an ID token that has roles, and returns the session cookie.
func (u *uiTest) login(roles []string) (*http.Response, *http.Cookie) {
	t := u.t
	t.Helper()
	res, _ := u.do(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/login", nil))
	if res.StatusCode != http.StatusFound {
		t.Fatalf("/login = %d", res.StatusCode)
	}
	redirect, err := url.Parse(res.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(redirect.String(), u.issuer.URL+"/authorize") ||
		redirect.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("/login redirects to %v, want the provider with PKCE", redirect)
	}
	loginCookie := res.Cookies()[0]
	u.issuer.token = map[string]any{
		"access_token": "a", "token_type": "Bearer",
		"id_token": u.issuer.sign(t, map[string]any{"nonce": redirect.Query().Get("nonce"), "roles": roles}),
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/callback?code=c&state="+url.QueryEscape(redirect.Query().Get("state")), nil)
	req.AddCookie(loginCookie)
	res, _ = u.do(req)
	for _, c := range res.Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Errorf("session cookie = %+v, want HttpOnly, Secure and SameSite=Lax", c)
			}
			return res, c
		}
	}
	return res, nil
}

func (u *uiTest) request(method, path string, session *http.Cookie, form url.Values) (*http.Response, string) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequestWithContext(u.t.Context(), method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if session != nil {
		req.AddCookie(session)
	}
	return u.do(req)
}

// TestUILogin makes sure that a page needs a session, that the login makes one, and that a
// user without a role gets no session.
func TestUILogin(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	if res, _ := u.request(http.MethodGet, "/machines", nil, nil); res.StatusCode != http.StatusSeeOther ||
		res.Header.Get("Location") != "/login?next=%2Fmachines" {
		t.Fatalf("/machines without a session = %d %s, want a redirect to /login", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := u.request(http.MethodPost, "/machines/m1/approve", nil, url.Values{}); res.StatusCode !=
		http.StatusUnauthorized {
		t.Errorf("POST without a session = %d, want 401", res.StatusCode)
	}
	res, session := u.login([]string{"intercert.read"})
	if session == nil || res.Header.Get("Location") != "/machines" {
		t.Fatalf("login = %d, no session", res.StatusCode)
	}
	res, body := u.request(http.MethodGet, "/machines", session, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "web1") || strings.Contains(body, "Approve") {
		t.Fatalf("/machines as viewer = %d, want web1 without the Approve button", res.StatusCode)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
	if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("a page has no nosniff or no referrer policy: %v", res.Header)
	}

	tampered := *session
	tampered.Value = strings.Replace(session.Value, ".", "x.", 1)
	if res, _ = u.request(http.MethodGet, "/machines", &tampered, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("/machines with a changed cookie = %d, want a redirect", res.StatusCode)
	}
	if res, session = u.login(nil); session != nil || res.StatusCode != http.StatusForbidden {
		t.Errorf("login without a role = %d with session %v, want 403 and no session", res.StatusCode, session)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/callback?code=c&state=x", nil)
	if res, _ = u.do(req); res.StatusCode != http.StatusBadRequest {
		t.Errorf("/callback without a login = %d, want 400", res.StatusCode)
	}
}

// TestUIActions makes sure that an admin can decide, that a viewer cannot, and that a request
// from another origin cannot.
func TestUIActions(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	_, viewer := u.login([]string{"intercert.read"})
	_, admin := u.login([]string{"intercert.admin"})

	if res, _ := u.request(http.MethodPost, "/machines/m1/approve", viewer, url.Values{}); res.StatusCode !=
		http.StatusForbidden {
		t.Errorf("approve as viewer = %d, want 403", res.StatusCode)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/machines/m1/approve", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(admin)
	if res, _ := u.do(req); res.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin approve = %d, want 403", res.StatusCode)
	}
	res, _ := u.request(http.MethodPost, "/machines/m1/approve", admin, url.Values{})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/machines/m1" {
		t.Fatalf("approve as admin = %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, body := u.request(http.MethodGet, "/machines/m1", admin, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, ">ready<") {
		t.Errorf("/machines/m1 after approve = %d, want state ready", res.StatusCode)
	}
	res, _ = u.request(http.MethodPost, "/machines/m1/names", admin,
		url.Values{"state": {"denied"}, "dns_name": {"vault.example.com"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("deny a name = %d", res.StatusCode)
	}
	if res, _ = u.request(http.MethodPost, "/machines/m1/delete", viewer, url.Values{}); res.StatusCode != http.StatusForbidden {
		t.Errorf("delete as viewer = %d, want 403", res.StatusCode)
	}
	res, body = u.request(http.MethodGet, "/audit", viewer, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "approve_machine") ||
		!strings.Contains(body, "deny_names") {
		t.Errorf("/audit = %d, want both decisions", res.StatusCode)
	}
	if res, _ = u.request(http.MethodGet, "/machines/none", viewer, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("/machines/none = %d, want 404", res.StatusCode)
	}
	// m1 enrolled a moment ago, so it is online. An admin can delete it all the same.
	_, body = u.request(http.MethodGet, "/machines/m1", admin, nil)
	if !strings.Contains(body, "/machines/m1/delete") {
		t.Errorf("the page of an online machine has no delete form")
	}
	res, _ = u.request(http.MethodPost, "/machines/m1/delete", admin, url.Values{})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/machines" {
		t.Errorf("delete of an online machine = %d %s, want a redirect to /machines", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ = u.request(http.MethodGet, "/machines/m1", viewer, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("/machines/m1 after the delete = %d, want 404", res.StatusCode)
	}
	res, body = u.request(http.MethodGet, "/check?dns_name=web1.example.com", viewer, nil)
	if res.StatusCode != http.StatusOK || strings.Contains(body, "no certificate") {
		t.Errorf("GET /check = %d, want the form only", res.StatusCode)
	}
	res, body = u.request(http.MethodPost, "/check", viewer, url.Values{"dns_name": {"web1.example.com"}})
	if res.StatusCode != http.StatusNotFound || !strings.Contains(body, "no certificate for web1.example.com") {
		t.Errorf("/check of an unknown name = %d, want 404 with the reason", res.StatusCode)
	}
}

func noCertificate(context.Context, string) (*x509.Certificate, error) { return nil, fs.ErrNotExist }

// TestCertState makes sure that the state of a certificate on a machine uses the best evidence.
func TestCertState(t *testing.T) {
	t.Parallel()
	cur, old := &api.CertificateInfo{Sha256: "AA"}, &api.CertificateInfo{Sha256: "BB"}
	tests := []struct {
		s    *api.CertificateStatus
		want string
	}{
		{&api.CertificateStatus{Delivered: cur}, "unknown"},
		{&api.CertificateStatus{Current: cur, Delivered: old, Served: cur}, "current"},
		{&api.CertificateStatus{Current: cur, Delivered: cur, Served: old}, "outdated"},
		{&api.CertificateStatus{Current: cur, Delivered: cur, CheckError: "refused"}, "check failed"},
		{&api.CertificateStatus{Current: cur, Delivered: cur}, "delivered"},
		{&api.CertificateStatus{Current: cur, Delivered: old}, "outdated"},
		{&api.CertificateStatus{Current: cur}, "outdated"},
	}
	for i, tt := range tests {
		if got := certState(tt.s); got != tt.want {
			t.Errorf("%d: certState = %q, want %q", i, got, tt.want)
		}
	}
}

// TestLocalPath makes sure that the login goes back only to a path on the server.
func TestLocalPath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"/check?dns_name=a.example.com": "/check?dns_name=a.example.com",
		"":                              "/machines",
		"https://evil.example.com":      "/machines",
		"//evil.example.com":            "/machines",
		`/\evil.example.com`:            "/machines",
		"/\t/evil.example.com":          "/machines",
		"/\n/evil.example.com":          "/machines",
		"/%09/evil.example.com":         "/%09/evil.example.com",
	} {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestStaticFiles makes sure that the pinned Bootstrap file did not change by mistake.
func TestStaticFiles(t *testing.T) {
	t.Parallel()
	data, err := webFiles.ReadFile("web/static/bootstrap.min.css")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != "9caac977a0af0c2229abd397eee3345899c4020da2a1a0b711c1cc543fe3719d" {
		t.Errorf("SHA-256 of bootstrap.min.css = %s. If you changed it, update the comment in ui.go", got)
	}
	if _, err = parsePages(); err != nil {
		t.Fatal(err)
	}
}

// TestMachineSorts makes sure that each column sorts, that online comes first in the status
// column, and that a click on the sorted column reverses the order.
func TestMachineSorts(t *testing.T) {
	t.Parallel()
	web := &api.Machine{Id: "2", Hostname: "web", Online: true, LastSeen: 20, EnrollmentKey: "b"}
	db := &api.Machine{Id: "1", Hostname: "DB", LastSeen: 10, EnrollmentKey: "a"}
	for col, want := range map[string]string{
		"status": "web", "hostname": "DB", "id": "DB", "seen": "DB", "key": "DB",
	} {
		cmpFunc := machineSort(col)
		if cmpFunc == nil {
			t.Fatalf("no sort for %q", col)
		}
		first := web
		if cmpFunc(db, web) < 0 {
			first = db
		}
		if first.GetHostname() != want {
			t.Errorf("sort %s: first = %s, want %s", col, first.GetHostname(), want)
		}
	}
	for _, tt := range []struct{ col, sortKey, dir, want string }{
		{"hostname", "", "", "/machines?dir=asc&sort=hostname"},
		{"hostname", "hostname", "asc", "/machines?dir=desc&sort=hostname"},
		{"hostname", "hostname", "desc", "/machines?dir=asc&sort=hostname"},
		{"seen", "hostname", "asc", "/machines?dir=asc&sort=seen"},
	} {
		if got := sortURL(tt.col, tt.sortKey, tt.dir, ""); got != tt.want {
			t.Errorf("sortURL(%q, %q, %q) = %s, want %s", tt.col, tt.sortKey, tt.dir, got, tt.want)
		}
	}
	if got := sortURL("id", "", "", "web 1"); got != "/machines?dir=asc&q=web+1&sort=id" {
		t.Errorf("sortURL with a filter = %s", got)
	}
}

// TestUIPolicy makes sure that an administrator can make a key and a rule in the UI, that the
// page shows the key once, and that a viewer can read but not change.
func TestUIPolicy(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	_, viewer := u.login([]string{"intercert.read"})
	_, admin := u.login([]string{"intercert.admin"})

	if res, _ := u.request(http.MethodPost, "/keys", viewer, url.Values{"name": {"ansible"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("make a key as viewer = %d, want 403", res.StatusCode)
	}
	res, body := u.request(http.MethodPost, "/keys", admin, url.Values{
		"name": {"ansible"}, "expires": {"2999-01-31"}, "expires-time": {"15:00"}, "max-uses": {"1"},
	})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Copy the key now") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("make a key = %d, want the key once with no-store", res.StatusCode)
	}
	if res, body = u.request(http.MethodGet, "/keys", viewer, nil); res.StatusCode != http.StatusOK ||
		!strings.Contains(body, "ansible") || !strings.Contains(body, "0 / 1") || strings.Contains(body, "Make a key") {
		t.Errorf("GET /keys as viewer = %d, want the list without the form", res.StatusCode)
	}

	res, body = u.request(http.MethodPost, "/policy/rules", admin, url.Values{
		"action": {"allow"}, "names": {"*.db.example.com\n"}, "keys": {"ansible"}, "comment": {"databases"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add a rule = %d %s", res.StatusCode, body)
	}
	res, body = u.request(http.MethodPost, "/policy/rules", admin, url.Values{"action": {"allow"}, "keys": {"nope"}})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "does not exist") {
		t.Errorf("rule with an unknown key = %d, want 400 with the reason", res.StatusCode)
	}
	if res, _ = u.request(http.MethodPost, "/keys/ansible/delete", admin, url.Values{}); res.StatusCode != http.StatusConflict {
		t.Errorf("delete a key in use = %d, want 409", res.StatusCode)
	}
	res, body = u.request(http.MethodGet, "/policy", admin, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "*.db.example.com") || !strings.Contains(body, "databases") ||
		!strings.Contains(body, "Add rule") {
		t.Errorf("GET /policy = %d, want the rule and the form", res.StatusCode)
	}
	if res, body = u.request(http.MethodGet, "/policy", viewer, nil); res.StatusCode != http.StatusOK || strings.Contains(body, "Add rule") {
		t.Errorf("GET /policy as viewer = %d, want no form", res.StatusCode)
	}
	if res, _ = u.request(http.MethodPost, "/policy/defaults", admin, url.Values{"with_key": {"allow"}, "without_key": {"deny"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("set the defaults = %d", res.StatusCode)
	}
	res, body = u.request(http.MethodGet, "/audit", viewer, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "create_enrollment_key") || !strings.Contains(body, "create_policy_rule") {
		t.Errorf("/audit = %d, want the policy changes", res.StatusCode)
	}
}

// TestUICertificates makes sure that the page needs a session, shows the names of the machines,
// and has the checkbox for the superseded certificates.
func TestUICertificates(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	if err := store.DecideNames(t.Context(), u.ui.admin.db, "m1", store.NameAllowed, []string{"web.example.com"}); err != nil {
		t.Fatal(err)
	}
	_, viewer := u.login([]string{"intercert.read"})
	res, body := u.request(http.MethodGet, "/certificates", viewer, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "web.example.com") || !strings.Contains(body, "no certificate") ||
		!strings.Contains(body, "Show superseded certificates") || strings.Contains(body, " checked") {
		t.Errorf("GET /certificates = %d, want the name, no certificate and an unchecked box", res.StatusCode)
	}
	if res, body = u.request(http.MethodGet, "/certificates?superseded=1", viewer, nil); res.StatusCode != http.StatusOK || !strings.Contains(body, " checked") {
		t.Errorf("GET /certificates?superseded=1 = %d, want a checked box", res.StatusCode)
	}
	if res, _ = u.request(http.MethodGet, "/certificates", nil, nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("GET /certificates without a session = %d, want a redirect to the login", res.StatusCode)
	}
}

func TestFormExpiry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		date, clock string
		want        int64
		wantErr     bool
	}{
		{"", "", 0, false},
		{"2027-01-31", "", time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC).Unix(), false},
		{"2027-01-31", "15:00", time.Date(2027, 1, 31, 15, 0, 0, 0, time.UTC).Unix(), false},
		{"", "15:00", 0, true},
		{"31.01.2027", "", 0, true},
	}
	for _, tt := range tests {
		got, err := formExpiry(tt.date, tt.clock)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("formExpiry(%q, %q) = %d, %v, want %d, error %v", tt.date, tt.clock, got, err, tt.want, tt.wantErr)
		}
	}
}
