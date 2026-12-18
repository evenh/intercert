package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store/storetest"
)

// TestSettings makes sure that the settings have a default, that only an administrator and only a
// valid value can change them, that the change is in the audit, and that machines get it with
// their next ping.
func TestSettings(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	s := NewAdminService(db, nil, nil, nil, slog.New(slog.DiscardHandler))
	issuer := &IssuerService{db: db, logger: slog.New(slog.DiscardHandler)}
	admin, viewer := withPrincipal(t.Context(), roleAdmin), withPrincipal(t.Context(), roleViewer)
	update := func(seconds int64) error {
		_, err := s.UpdateSettings(admin, &api.UpdateSettingsRequest{Settings: &api.Settings{ReconcileIntervalSeconds: seconds}})
		return err
	}

	got, err := s.GetSettings(viewer, &api.GetSettingsRequest{})
	if err != nil || got.GetSettings().GetReconcileIntervalSeconds() != 3600 {
		t.Fatalf("default = %v, %v, want 3600 seconds", got, err)
	}
	ping, err := issuer.Ping(t.Context(), &api.PingRequest{})
	if err != nil || ping.GetReconcileIntervalSeconds() != 3600 {
		t.Fatalf("ping = %v, %v, want 3600 seconds", ping, err)
	}

	_, err = s.UpdateSettings(viewer, &api.UpdateSettingsRequest{Settings: &api.Settings{ReconcileIntervalSeconds: 600}})
	wantCode(t, "update as viewer", err, codes.PermissionDenied)
	wantCode(t, "too short", update(299), codes.InvalidArgument)
	wantCode(t, "too long", update(48*3600), codes.InvalidArgument)
	wantCode(t, "no value", update(0), codes.InvalidArgument)
	if err = update(900); err != nil {
		t.Fatal(err)
	}
	if got, err = s.GetSettings(viewer, &api.GetSettingsRequest{}); err != nil || got.GetSettings().GetReconcileIntervalSeconds() != 900 {
		t.Fatalf("after update = %v, %v, want 900 seconds", got, err)
	}
	if ping, err = issuer.Ping(t.Context(), &api.PingRequest{}); err != nil || ping.GetReconcileIntervalSeconds() != 900 {
		t.Fatalf("ping after update = %v, %v, want 900 seconds", ping, err)
	}
	assertAudit(t, db, map[string]int{"update_settings": 1})
}

// TestUISettings makes sure that an administrator can change the settings in the UI and that a
// viewer sees them without the form.
func TestUISettings(t *testing.T) {
	t.Parallel()
	u := newUITest(t)
	_, viewer := u.login([]string{"intercert.read"})
	_, admin := u.login([]string{"intercert.admin"})
	if res, _ := u.request(http.MethodPost, "/settings", viewer, url.Values{"reconcile_minutes": {"30"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("save as viewer = %d, want 403", res.StatusCode)
	}
	if res, _ := u.request(http.MethodPost, "/settings", admin, url.Values{"reconcile_minutes": {"abc"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("save a text = %d, want 400", res.StatusCode)
	}
	if res, _ := u.request(http.MethodPost, "/settings", admin, url.Values{"reconcile_minutes": {"30"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("save = %d, want 303", res.StatusCode)
	}
	res, body := u.request(http.MethodGet, "/settings", admin, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `value="30"`) || !strings.Contains(body, "Save") {
		t.Errorf("GET /settings as admin = %d, want the value 30 and the form", res.StatusCode)
	}
	if res, body = u.request(http.MethodGet, "/settings", viewer, nil); res.StatusCode != http.StatusOK || strings.Contains(body, "Save") {
		t.Errorf("GET /settings as viewer = %d, want no form", res.StatusCode)
	}
}
