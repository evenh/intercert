package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"github.com/prometheus/client_golang/prometheus"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

const waitPost = 10 * time.Second

// fakeSlack is a webhook that gives each message to posts.
type fakeSlack struct {
	srv   *httptest.Server
	posts chan string
}

func newFakeSlack(t *testing.T, status int) *fakeSlack {
	t.Helper()
	f := &fakeSlack{posts: make(chan string, 100)}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		f.posts <- body.Text
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// notifier returns a notifier for f that runs until the test ends. Each call is one replica.
func (f *fakeSlack) notifier(t *testing.T, db *sql.DB) *notifier {
	t.Helper()
	n := newNotifierFor(f.srv.URL, "https://intercert.example.com/", db, slog.New(slog.DiscardHandler))
	n.client = f.srv.Client()
	done := make(chan struct{})
	go func() { defer close(done); n.run(t.Context()) }()
	t.Cleanup(func() { <-done })
	return n
}

func (f *fakeSlack) next(t *testing.T) string {
	t.Helper()
	select {
	case text := <-f.posts:
		return text
	case <-time.After(waitPost):
		t.Fatal("no message arrived")
		return ""
	}
}

// drain makes sure that all messages of the notifier are posted, and returns them. The worker is
// in order, so the sentinel arrives after the earlier messages of the same notifier.
func (f *fakeSlack) drain(t *testing.T, notifiers ...*notifier) []string {
	t.Helper()
	for i, n := range notifiers {
		n.notify(notification{kind: store.NotifyExpiring, subject: "sentinel" + string(rune('a'+i)), text: "sentinel"})
	}
	var got []string
	for sentinels := 0; sentinels < len(notifiers); {
		if text := f.next(t); text == "sentinel" {
			sentinels++
		} else {
			got = append(got, text)
		}
	}
	return got
}

func count(t *testing.T, n *notifier, result string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(n.results)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range families[0].GetMetric() {
		if m.GetLabel()[0].GetValue() == result {
			return m.GetCounter().GetValue()
		}
	}
	return -1
}

// TestNotifyOrderFailed makes sure that a failed order posts one message with the name, the error
// and the end of the pause, and that the other replica does not post it again.
func TestNotifyOrderFailed(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	slack := newFakeSlack(t, http.StatusOK)
	a, b := slack.notifier(t, db), slack.notifier(t, db)
	logger := slog.New(slog.DiscardHandler)
	data := map[string]any{
		"identifier": "web.example.com", "renewal": true,
		"error": acme.Problem{Type: acme.ProblemTypeDNS, Detail: "no <TXT> record"},
	}
	recordACMEEvent(t.Context(), db, a, logger, "cert_failed", data)
	recordACMEEvent(t.Context(), db, b, logger, "cert_failed", data)
	got := slack.drain(t, a, b)
	if len(got) != 1 {
		t.Fatalf("messages = %q, want one", got)
	}
	for _, want := range []string{"*web.example.com*", "no &lt;TXT&gt; record", "wait until", "<https://intercert.example.com/insights|Insights>"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("message %q has no %q", got[0], want)
		}
	}
}

// TestNotifyEnrollment makes sure that a machine that waits for approval posts one message, with
// the hostname and the short ID, also if the machine enrolls again.
func TestNotifyEnrollment(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	slack := newFakeSlack(t, http.StatusOK)
	n := slack.notifier(t, db)
	s := NewEnrollmentService(db, testCA(t), testPolicy(db), time.Hour, slog.New(slog.DiscardHandler))
	s.notify = n
	key := newKey(t)
	req := &api.EnrollRequest{Csr: newCSR(t, key), Hostname: "web1.example.com"}
	var id string
	for range 2 {
		res, err := s.Enroll(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		id = res.GetEnrollment().GetMachineId()
	}
	got := slack.drain(t, n)
	if len(got) != 1 {
		t.Fatalf("messages = %q, want one", got)
	}
	for _, want := range []string{"*web1.example.com*", "ID " + id[:12] + ")", "/machines/" + id, "Enrollment key: none"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("message %q has no %q", got[0], want)
		}
	}
	if strings.Contains(got[0], id) && !strings.Contains(got[0], "/machines/"+id) {
		t.Errorf("message %q has the long ID outside the link", got[0])
	}
}

// TestNotifyExpiry makes sure that a certificate with less than 20% of its lifetime left posts one
// message, for two checks on two replicas, and that a healthy certificate and a name without a
// certificate post nothing.
func TestNotifyExpiry(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := store.DecideNames(ctx, db, "m1", store.NameAllowed,
		[]string{"fresh.example.com", "old.example.com", "dead.example.com", "none.example.com"}); err != nil {
		t.Fatal(err)
	}
	reportStatus(t, db, "m1", "fresh.example.com", "old.example.com", "dead.example.com", "none.example.com")
	now := time.Now()
	lifetime := 90 * 24 * time.Hour
	certs := map[string]*x509.Certificate{
		"fresh.example.com": {NotBefore: now.Add(-lifetime / 10), NotAfter: now.Add(lifetime * 9 / 10)},
		"old.example.com":   {NotBefore: now.Add(-lifetime * 9 / 10), NotAfter: now.Add(lifetime / 10)},
		"dead.example.com":  {NotBefore: now.Add(-lifetime - time.Hour), NotAfter: now.Add(-time.Hour)},
	}
	certificate := func(_ context.Context, name string) (*x509.Certificate, error) {
		if c, ok := certs[name]; ok {
			return c, nil
		}
		return nil, fs.ErrNotExist
	}
	slack := newFakeSlack(t, http.StatusOK)
	a, b := slack.notifier(t, db), slack.notifier(t, db)
	for range 2 {
		for _, n := range []*notifier{a, b} {
			if err := n.checkExpiry(ctx, certificate); err != nil {
				t.Fatal(err)
			}
		}
	}
	msgs := slack.drain(t, a, b)
	got := strings.Join(msgs, "\n")
	if len(msgs) != 2 || !strings.Contains(got, "*old.example.com* expires") ||
		!strings.Contains(got, "*dead.example.com* expired") || strings.Contains(got, "fresh") || strings.Contains(got, "none") {
		t.Errorf("messages = %q, want one for old and one for dead", got)
	}
}

func reportStatus(t *testing.T, db *sql.DB, machine string, names ...string) {
	t.Helper()
	var statuses []store.CertificateStatus
	for _, name := range names {
		statuses = append(statuses, store.CertificateStatus{MachineID: machine, DNSName: name})
	}
	if err := store.ReportStatus(t.Context(), db, statuses); err != nil {
		t.Fatal(err)
	}
}

// TestNotifyUnusedName makes sure that a name that no approved machine reported posts nothing,
// because the server does not renew it on purpose.
func TestNotifyUnusedName(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := store.DecideNames(ctx, db, "m1", store.NameAllowed, []string{"idle.example.com"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := func(context.Context, string) (*x509.Certificate, error) {
		return &x509.Certificate{NotBefore: now.Add(-90 * 24 * time.Hour), NotAfter: now.Add(time.Hour)}, nil
	}
	slack := newFakeSlack(t, http.StatusOK)
	n := slack.notifier(t, db)
	if err := n.checkExpiry(ctx, certificate); err != nil {
		t.Fatal(err)
	}
	if got := slack.drain(t, n); len(got) != 0 {
		t.Errorf("messages = %q, want none", got)
	}
}

// TestNotifyResend makes sure that the hourly check posts, one time, a message for a pending
// machine and a paused name that the queue dropped before.
func TestNotifyResend(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	slack := newFakeSlack(t, http.StatusOK)
	n := slack.notifier(t, db)
	if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: "m1", Hostname: "web1", State: store.MachinePending, PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	recordACMEEvent(ctx, db, nil, slog.New(slog.DiscardHandler), "cert_failed", map[string]any{
		"identifier": "web.example.com", "error": acme.Problem{Type: acme.ProblemTypeDNS, Detail: "bad"},
	})
	for range 2 {
		if err := n.resend(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got := strings.Join(slack.drain(t, n), "\n")
	if strings.Count(got, "*web1*") != 1 || strings.Count(got, "*web.example.com*") != 1 {
		t.Errorf("messages = %q, want one for the machine and one for the name", got)
	}
}

// TestNotifyResendMany makes sure that one resend posts a message for each pending machine, also
// if there are more machines than the queue holds, and that it drops nothing.
func TestNotifyResendMany(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	slack := newFakeSlack(t, http.StatusOK)
	n := slack.notifier(t, db)
	const machines = 3 * notifyQueue
	for i := range machines {
		m := store.Machine{ID: fmt.Sprintf("m%03d", i), Hostname: fmt.Sprintf("web%03d", i), State: store.MachinePending, PublicKey: []byte{byte(i)}}
		if _, err := store.EnrollMachine(ctx, db, m); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.resend(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(slack.drain(t, n)); got != machines {
		t.Errorf("messages = %d, want %d", got, machines)
	}
	if got := count(t, n, notifyDropped); got != 0 {
		t.Errorf("dropped = %v, want 0", got)
	}
}

// TestNotifySlowWebhook makes sure that a slow webhook does not block the caller. The queue
// takes a few messages, and the others are dropped and counted.
func TestNotifySlowWebhook(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // Runs before srv.Close.
	n := newNotifierFor(srv.URL, "", db, slog.New(slog.DiscardHandler))
	n.client = srv.Client()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); n.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done }) // Runs before the cleanups above.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := range 4 * notifyQueue {
			n.notify(notification{kind: store.NotifyExpiring, subject: string(rune('a' + i)), text: "x"})
		}
	}()
	select {
	case <-finished:
	case <-time.After(waitPost):
		t.Fatal("notify blocked")
	}
	if got := count(t, n, notifyDropped); got < 2*notifyQueue {
		t.Errorf("dropped = %v, want at least %d", got, 2*notifyQueue)
	}
}

// TestNotifyFailedPost makes sure that a failed post counts, does not show the URL, and lets the
// next event send the message again.
func TestNotifyFailedPost(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	bad := newFakeSlack(t, http.StatusInternalServerError)
	good := newFakeSlack(t, http.StatusOK)
	n := bad.notifier(t, db)
	msg := notification{kind: store.NotifyExpiring, subject: "a.example.com", text: "x"}
	n.deliver(t.Context(), msg)
	if got := count(t, n, notifyFailed); got != 1 {
		t.Fatalf("failed = %v, want 1", got)
	}
	n.url, n.client = good.srv.URL, good.srv.Client()
	n.deliver(t.Context(), msg)
	if got := good.next(t); got != "x" || count(t, n, notifySent) != 1 {
		t.Errorf("after the release: message %q, sent %v, want x and 1", got, count(t, n, notifySent))
	}
	n.url = "https://127.0.0.1:1/services/T000/SECRET"
	err := n.post(t.Context(), "x")
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("post to a closed port = %v, want an error without the URL", err)
	}
}

// TestNewNotifier makes sure that an empty path turns the messages off and that the file must
// have an https URL.
func TestNewNotifier(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.DiscardHandler)
	if n, err := newNotifier(&config.ServerConfig{}, nil, logger); n != nil || err != nil {
		t.Errorf("empty path = %v, %v, want nil", n, err)
	}
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "hook")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	n, err := newNotifier(&config.ServerConfig{SlackWebhookURLFile: write("https://hooks.slack.com/services/T/B/x\n")}, nil, logger)
	if err != nil || n.url != "https://hooks.slack.com/services/T/B/x" {
		t.Errorf("good file = %v, %v", n, err)
	}
	for _, content := range []string{"", "http://hooks.slack.com/x", "not a url"} {
		if _, err = newNotifier(&config.ServerConfig{SlackWebhookURLFile: write(content)}, nil, logger); err == nil {
			t.Errorf("content %q: want an error", content)
		}
	}
	if _, err = newNotifier(&config.ServerConfig{SlackWebhookURLFile: "/nonexistent"}, nil, logger); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file = %v, want not exist", err)
	}
}
