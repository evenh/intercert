package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

// fakeProvider serves the discovery document, a device endpoint and a token endpoint. The token
// endpoint gives "access-<n>" for the call n.
func fakeProvider(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	mux := http.NewServeMux()
	var url string
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": url, "jwks_uri": url + "/keys", "authorization_endpoint": url + "/authorize",
			"token_endpoint": url + "/token", "device_authorization_endpoint": url + "/device",
		})
	})
	mux.HandleFunc("POST /device", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "d1", "user_code": "ABCD-EFGH", "verification_uri": url + "/login",
			"expires_in": 60, "interval": 1,
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access-" + strconv.Itoa(int(n)), "token_type": "Bearer",
			"refresh_token": "refresh", "expires_in": 3600, "grant": r.FormValue("grant_type"),
		})
	})
	s := httptest.NewServer(mux)
	url = s.URL
	t.Cleanup(s.Close)
	return s, &calls
}

// TestAdminToken makes sure that the CLI uses a valid cached token, refreshes an expired one,
// and does a device login without a cached token.
func TestAdminToken(t *testing.T) {
	t.Parallel()
	provider, calls := fakeProvider(t)
	cache := filepath.Join(t.TempDir(), "admin-token.json")
	var prompt bytes.Buffer
	l := oidcLogin{issuer: provider.URL, clientID: "cli", cache: cache, prompt: &prompt}

	token, err := adminToken(t.Context(), l)
	if err != nil || token != "access-1" || !strings.Contains(prompt.String(), "ABCD-EFGH") {
		t.Fatalf("device login = %q, %v, prompt %q", token, err, prompt.String())
	}
	if info, statErr := os.Stat(cache); statErr != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("token cache = %v, %v, want mode 0600", info, statErr)
	}

	if token, err = adminToken(t.Context(), l); err != nil || token != "access-1" || calls.Load() != 1 {
		t.Fatalf("cached token = %q, %v after %d calls, want the cached token", token, err, calls.Load())
	}

	expired := &oauth2.Token{AccessToken: "old", RefreshToken: "refresh", Expiry: time.Now().Add(-time.Minute)}
	if err = writeToken(cache, l.key(), expired); err != nil {
		t.Fatal(err)
	}
	if token, err = adminToken(t.Context(), l); err != nil || token != "access-2" || calls.Load() != 2 {
		t.Fatalf("refreshed token = %q, %v after %d calls", token, err, calls.Load())
	}

	// A token for another client ID is not valid for this login.
	l.clientID = "other"
	if token, err = adminToken(t.Context(), l); err != nil || token != "access-3" || strings.Count(prompt.String(), "ABCD-EFGH") != 2 {
		t.Fatalf("token for another client ID = %q, %v, want a new device login", token, err)
	}
}

// TestPrintCheck makes sure that the check command fails if the host does not show the
// certificate of intercert.
func TestPrintCheck(t *testing.T) {
	t.Parallel()
	cert := &api.CertificateInfo{Serial: "0A", Sha256: "AA:BB"}
	tests := []struct {
		name    string
		res     *api.CheckCertificateResponse
		wantErr bool
	}{
		{"match", &api.CheckCertificateResponse{Expected: cert, Presented: cert, Match: true}, false},
		{"other", &api.CheckCertificateResponse{Expected: cert, Presented: &api.CertificateInfo{Serial: "09"}}, true},
		{"no connection", &api.CheckCertificateResponse{Expected: cert, Error: "connection refused"}, true},
	}
	for _, tt := range tests {
		var out strings.Builder
		if err := printCheck(&out, tt.res); (err != nil) != tt.wantErr {
			t.Errorf("%s: printCheck = %v, want an error: %v", tt.name, err, tt.wantErr)
		}
		if !strings.Contains(out.String(), "0A") {
			t.Errorf("%s: output %q has no serial", tt.name, out.String())
		}
	}
}

func TestParseExpiry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"2027-01-31", time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC).Unix(), false},
		{"2027-01-31T15:00:00+01:00", time.Date(2027, 1, 31, 14, 0, 0, 0, time.UTC).Unix(), false},
		{"2027-01-31T14:00:00Z", time.Date(2027, 1, 31, 14, 0, 0, 0, time.UTC).Unix(), false},
		{"2027-01-31 15:00", 0, true},
		{"tomorrow", 0, true},
	}
	for _, tt := range tests {
		got, err := parseExpiry(tt.in)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("parseExpiry(%q) = %d, %v, want %d, error %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestKeyUses(t *testing.T) {
	t.Parallel()
	if got := keyUses(&api.EnrollmentKey{Uses: 1, MaxUses: 5}); got != "1/5" {
		t.Errorf("keyUses with a limit = %q, want 1/5", got)
	}
	if got := keyUses(&api.EnrollmentKey{Uses: 3}); got != "3/-" {
		t.Errorf("keyUses without a limit = %q, want 3/-", got)
	}
}
