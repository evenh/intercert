package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
)

// registerPolicy adds the routes of the policy and the enrollment keys.
func (u *ui) registerPolicy(page func(string, func(http.ResponseWriter, *http.Request, principal))) {
	page("GET /policy", u.policy)
	page("POST /policy/rules", u.saveRule)
	page("POST /policy/rules/{id}", u.saveRule)
	page("POST /policy/rules/{id}/{action}", u.ruleAction)
	page("POST /policy/defaults", u.setDefaults)
	page("GET /insights", u.insights)
	page("POST /insights/pauses/{name}/clear", u.clearPause)
	page("GET /keys", u.keys)
	page("POST /keys", u.createKey)
	page("POST /keys/{name}/delete", u.deleteKey)
	page("GET /settings", u.settings)
	page("POST /settings", u.saveSettings)
}

// logWeb writes the audit line of an action in the UI.
func (u *ui) logWeb(r *http.Request, p principal, action string, err error, attrs ...any) {
	u.audit.logger.InfoContext(r.Context(), "web action", append([]any{
		logEvent, "ui", methodKey, action, "ip", clientIP(r), "actor", p.actor(), logCode, status.Code(err).String(),
	}, attrs...)...)
}

// policy shows the rules and the defaults. With ?edit=<ID>, the form has the values of that rule.
func (u *ui) policy(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	res, err := u.admin.GetPolicy(ctx, &api.GetPolicyRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	keys, err := u.admin.ListEnrollmentKeys(ctx, &api.ListEnrollmentKeysRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	data := struct {
		Policy *api.GetPolicyResponse
		Keys   []*api.EnrollmentKey
		Edit   *api.PolicyRule // The rule in the form. An empty rule for a new rule.
	}{Policy: res, Keys: keys.GetKeys(), Edit: &api.PolicyRule{Action: api.PolicyAction_POLICY_ACTION_MANUAL}}
	if id, parseErr := strconv.ParseInt(r.URL.Query().Get("edit"), 10, 64); parseErr == nil {
		for _, rule := range res.GetRules() {
			if rule.GetId() == id {
				data.Edit = rule
			}
		}
	}
	u.render(w, r, http.StatusOK, "policy", newPage(p, "Policy", "policy", data))
}

// saveRule adds a rule, or changes the rule in the path.
func (u *ui) saveRule(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		u.fail(w, r, p, status.Error(codes.InvalidArgument, "the form is not valid"))
		return
	}
	action := actionFromText(r.PostFormValue("action"))
	rule := &api.PolicyRule{
		Names: lines(r.PostFormValue("names")), Hostnames: lines(r.PostFormValue("hostnames")),
		Cidrs: lines(r.PostFormValue("cidrs")), Keys: r.PostForm["keys"], Action: action,
		Comment: r.PostFormValue("comment"),
	}
	var err error
	if idText := r.PathValue("id"); idText != "" {
		rule.Id, err = strconv.ParseInt(idText, 10, 64)
		if err != nil {
			u.fail(w, r, p, status.Error(codes.InvalidArgument, "the rule ID is not valid"))
			return
		}
		_, err = u.admin.UpdatePolicyRule(ctx, &api.UpdatePolicyRuleRequest{Rule: rule})
	} else {
		_, err = u.admin.CreatePolicyRule(ctx, &api.CreatePolicyRuleRequest{Rule: rule})
	}
	u.logWeb(r, p, "save_rule", err, "rule_id", rule.GetId())
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/policy", http.StatusSeeOther)
}

// ruleAction deletes a rule, or moves it up or down.
func (u *ui) ruleAction(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		u.fail(w, r, p, status.Error(codes.InvalidArgument, "the rule ID is not valid"))
		return
	}
	action := r.PathValue("action")
	switch action {
	case actionDelete:
		_, err = u.admin.DeletePolicyRule(ctx, &api.DeletePolicyRuleRequest{Id: id})
	case "up", "down":
		_, err = u.admin.MovePolicyRule(ctx, &api.MovePolicyRuleRequest{Id: id, Up: action == "up"})
	default:
		http.NotFound(w, r)
		return
	}
	u.logWeb(r, p, action+"_rule", err, "rule_id", id)
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/policy", http.StatusSeeOther)
}

// setDefaults sets the two actions for the machines that no rule matches.
func (u *ui) setDefaults(w http.ResponseWriter, r *http.Request, p principal) {
	_, err := u.admin.SetPolicyDefaults(r.Context(), &api.SetPolicyDefaultsRequest{
		DefaultWithKey: actionFromText(r.PostFormValue("with_key")), DefaultWithoutKey: actionFromText(r.PostFormValue("without_key")),
	})
	u.logWeb(r, p, "set_policy_defaults", err)
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/policy", http.StatusSeeOther)
}

// keys shows the enrollment keys and the form for a new key.
func (u *ui) keys(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := u.admin.ListEnrollmentKeys(r.Context(), &api.ListEnrollmentKeysRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	u.render(w, r, http.StatusOK, "keys", newPage(p, "Enrollment keys", "keys", res.GetKeys()))
}

// createKey makes a key and shows it. The server does not keep the key. The page that shows it
// must not stay in a cache or in the history of the browser.
func (u *ui) createKey(w http.ResponseWriter, r *http.Request, p principal) {
	req := &api.CreateEnrollmentKeyRequest{Name: r.PostFormValue("name")}
	var err error
	if req.Expires, err = formExpiry(r.PostFormValue("expires"), r.PostFormValue("expires-time")); err != nil {
		u.fail(w, r, p, status.Error(codes.InvalidArgument, "the expiry must be a date like 2027-01-31 and an optional time like 15:00"))
		return
	}
	if v := r.PostFormValue("max-uses"); v != "" {
		n, parseErr := strconv.ParseInt(v, 10, 32)
		if parseErr != nil {
			u.fail(w, r, p, status.Error(codes.InvalidArgument, "the use limit must be a number"))
			return
		}
		req.MaxUses = int32(n)
	}
	res, err := u.admin.CreateEnrollmentKey(r.Context(), req)
	u.logWeb(r, p, "create_enrollment_key", err, "key", req.GetName(), "max_uses", req.GetMaxUses())
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	u.render(w, r, http.StatusOK, "key_created", newPage(p, "Enrollment key", "keys", res))
}

func (u *ui) deleteKey(w http.ResponseWriter, r *http.Request, p principal) {
	name := r.PathValue("name")
	_, err := u.admin.DeleteEnrollmentKey(r.Context(), &api.DeleteEnrollmentKeyRequest{Name: name})
	u.logWeb(r, p, "delete_enrollment_key", err, "key", name)
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/keys", http.StatusSeeOther)
}

// lines returns the non-empty lines of a text area.
func lines(s string) []string {
	var out []string
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// actionFromText returns the action of the text of a form field. A text that is not an action
// gives the unspecified action, and the admin API refuses it.
func actionFromText(s string) api.PolicyAction {
	return api.PolicyAction(api.PolicyAction_value["POLICY_ACTION_"+strings.ToUpper(s)])
}

// actionText returns the action as the lowercase word of the form fields.
func actionText(a api.PolicyAction) string {
	return strings.ToLower(strings.TrimPrefix(a.String(), "POLICY_ACTION_"))
}

// insights shows the certificates under management and the use of the ACME rate limits.
func (u *ui) insights(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := u.admin.GetInsights(r.Context(), &api.GetInsightsRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	u.render(w, r, http.StatusOK, "insights", newPage(p, "Insights", "insights", res))
}

// limitLevel tells how close an ACME limit is: "ok", "warn" at 70 percent, or "danger" at the limit.
func limitLevel(l *api.AcmeLimit) string {
	switch {
	case l.GetUsed() >= l.GetLimit():
		return "danger"
	case l.GetUsed()*10 >= l.GetLimit()*7: // 70 percent.
		return "warn"
	}
	return "ok"
}

// windowText returns the length of a time window of the given seconds in hours or days.
func windowText(seconds int64) string { return durationText(time.Duration(seconds) * time.Second) }

// durationText returns d in hours or days.
func durationText(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= day {
		return fmt.Sprintf("%d days", d/day)
	}
	if d == time.Hour {
		return "1 hour"
	}
	return fmt.Sprintf("%d hours", d/time.Hour)
}

// expiresIn returns the time until the Unix time as text, for example "in 12 days" or "expired".
func expiresIn(unix int64) string {
	left := time.Until(time.Unix(unix, 0))
	switch {
	case left <= 0:
		return "expired"
	case left < 48*time.Hour:
		return fmt.Sprintf("in %d hours", int(left.Hours()))
	}
	return fmt.Sprintf("in %d days", int(left.Hours()/24))
}

// clearPause removes the pause of a DNS name.
func (u *ui) clearPause(w http.ResponseWriter, r *http.Request, p principal) {
	name := r.PathValue("name")
	_, err := u.admin.ClearAcmePause(r.Context(), &api.ClearAcmePauseRequest{DnsName: name})
	u.logWeb(r, p, "clear_acme_pause", err, "dns_name", name)
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/insights", http.StatusSeeOther)
}

// settings shows the settings of the server.
func (u *ui) settings(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := u.admin.GetSettings(r.Context(), &api.GetSettingsRequest{})
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	u.render(w, r, http.StatusOK, "settings", newPage(p, "Settings", "settings", res.GetSettings()))
}

// saveSettings changes the settings. The form has the reconcile interval in minutes.
func (u *ui) saveSettings(w http.ResponseWriter, r *http.Request, p principal) {
	minutes, err := strconv.ParseInt(r.PostFormValue("reconcile_minutes"), 10, 64)
	if err != nil {
		u.fail(w, r, p, status.Error(codes.InvalidArgument, "the reconcile interval must be a number of minutes"))
		return
	}
	_, err = u.admin.UpdateSettings(r.Context(), &api.UpdateSettingsRequest{
		Settings: &api.Settings{ReconcileIntervalSeconds: minutes * 60},
	})
	u.logWeb(r, p, "update_settings", err)
	if err != nil {
		u.fail(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// formExpiry returns the expiry of the key form as Unix seconds, or 0 if date is empty. Without a
// time, the key is valid until the end of the date. The time is in UTC.
func formExpiry(date, clock string) (int64, error) {
	switch {
	case date == "" && clock == "":
		return 0, nil
	case clock == "":
		return config.ExpiryEndOfDay(date)
	}
	t, err := time.Parse("2006-01-02T15:04", date+"T"+clock)
	if err != nil {
		return 0, fmt.Errorf("parse the expiry: %w", err)
	}
	return t.Unix(), nil
}
