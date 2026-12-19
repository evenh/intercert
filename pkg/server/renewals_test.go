package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
)

func TestRenewalsReachAllMatchingSubscribers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &IssuerService{
			renewals: &renewalSubscriptions{},
			logger:   slog.New(slog.DiscardHandler),
			policy:   allowAll(),
		}
		ctx, cancel := context.WithCancel(withMachine(t.Context(), store.Machine{ID: "m1"}))
		defer cancel()
		first, second, unrelated := make(chan string, 1), make(chan string, 1), make(chan string, 1)
		for name, sent := range map[string]chan string{
			"EXAMPLE.COM.": first, "example.com": second, "other.example.com": unrelated,
		} {
			go func() {
				stream := &testRenewalServer{ctx: ctx, sent: sent}
				if err := s.OnCertificateRenewal(
					&api.OnCertificateRenewalRequest{DnsNames: []string{name}},
					stream,
				); !errors.Is(
					err,
					context.Canceled,
				) {
					t.Errorf("stream returned %v", err)
				}
			}()
		}
		synctest.Wait()

		data := map[string]any{"identifier": "example.com", "renewal": true}
		if err := s.renewals.publish(ctx, "cert_obtaining", data); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(first)+len(second)+len(unrelated) != 0 {
			t.Fatal("notified subscribers before renewal was saved")
		}
		if err := s.renewals.publish(ctx, "cert_obtained", data); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * spreadPerStream) // Two streams get the event with a spread delay.
		synctest.Wait()
		if len(first) != 1 || len(second) != 1 || len(unrelated) != 0 {
			t.Fatal("renewal did not reach exactly the matching subscribers")
		}
		if <-first != "example.com" || <-second != "example.com" {
			t.Fatal("notification did not use the certificate identifier")
		}
		cancel()
		synctest.Wait()
		if len(s.renewals.subscribers) != 0 {
			t.Fatal("cancelled streams are still subscribed")
		}
	})
}

func TestRenewalPublisherDoesNotWaitForSlowSubscriber(t *testing.T) {
	t.Parallel()
	s := &renewalSubscriptions{}
	_, stop := s.subscribe("m1", []string{"example.com"})
	defer stop()
	for range 2 {
		if err := s.publish(
			t.Context(),
			"cert_obtained",
			map[string]any{"identifier": "example.com", "renewal": true},
		); err != nil {
			t.Fatal(err)
		}
	}
}

type testRenewalServer struct {
	api.CertificateIssuerService_OnCertificateRenewalServer

	ctx  context.Context
	sent chan<- string
}

func (s *testRenewalServer) Context() context.Context { return s.ctx }

func (*testRenewalServer) SendHeader(metadata.MD) error { return nil }

func (s *testRenewalServer) Send(res *api.OnCertificateRenewalResponse) error {
	s.sent <- res.GetDnsName()
	return nil
}

// TestRenewalsReachAllReplicas makes sure that a renewal on one replica reaches the streams of
// another replica through Postgres, also after the listener connection drops.
func TestRenewalsReachAllReplicas(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	replica := func() *renewalSubscriptions {
		r := &renewalSubscriptions{notify: func(ctx context.Context, name string) error {
			return store.Notify(ctx, db, store.ChannelRenewed, name)
		}}
		c := &machineChecks{streams: r}
		wg.Go(func() { store.Listen(ctx, db, slog.New(slog.DiscardHandler), c.handle, nil) })
		return r
	}
	a, b := replica(), replica()
	events, stop := b.subscribe("m1", []string{"web.example.com"})
	defer stop()

	// A notification before LISTEN is active is lost, so publish until the event arrives.
	renewed := map[string]any{"identifier": "web.example.com", "renewal": true}
	expectEvent := func(what string) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			if err := a.publish(ctx, "cert_obtained", renewed); err != nil {
				t.Fatal(err)
			}
			select {
			case event := <-events:
				if event.GetDnsName() != "web.example.com" {
					t.Fatalf("%s: event for %q", what, event.GetDnsName())
				}
				return
			case <-time.After(100 * time.Millisecond):
			case <-deadline:
				t.Fatalf("%s: replica b got no renewal event", what)
			}
		}
	}
	expectEvent("first event")

	// Close the listener connections of this test. The listeners connect again. Other tests use
	// the same database, so the application name selects the connections of this test.
	if _, err := db.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE (query LIKE 'LISTEN %' OR query LIKE 'SELECT clock_timestamp%') AND application_name = current_setting('application_name')
		AND pid <> pg_backend_pid()`); err != nil {
		t.Fatal(err)
	}
	expectEvent("event after reconnect")
}

// TestRenewalStreamLimits makes sure that a machine cannot open a stream with too many or
// invalid names, or too many streams.
func TestRenewalStreamLimits(t *testing.T) {
	t.Parallel()
	s := &IssuerService{renewals: &renewalSubscriptions{}, logger: slog.New(slog.DiscardHandler), policy: allowAll()}
	ctx := withMachine(t.Context(), store.Machine{ID: "m1"})
	for range maxRenewalStreams {
		_, stop := s.renewals.subscribe("m1", []string{"example.com"})
		defer stop()
	}
	tests := []struct {
		name  string
		ctx   context.Context
		names []string
		code  codes.Code
	}{
		{"too many names", ctx, make([]string, maxEnrollNames+1), codes.InvalidArgument},
		{"invalid name", ctx, []string{"a b"}, codes.InvalidArgument},
		{"too many streams", ctx, []string{"example.com"}, codes.ResourceExhausted},
	}
	for _, tt := range tests {
		err := s.OnCertificateRenewal(&api.OnCertificateRenewalRequest{DnsNames: tt.names},
			&testRenewalServer{ctx: tt.ctx})
		if status.Code(err) != tt.code {
			t.Errorf("%s: OnCertificateRenewal = %v, want %v", tt.name, err, tt.code)
		}
	}
}

// TestDeliverChanged makes sure that a certificate that changed while the listener was down
// reaches the streams that want it, and only those.
func TestDeliverChanged(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	ctx := t.Context()
	r := &renewalSubscriptions{}
	web, stopWeb := r.subscribe("m1", []string{"web.example.com", "*.wild.example.com"})
	defer stopWeb()
	other, stopOther := r.subscribe("m2", []string{"other.example.com"})
	defer stopOther()
	for _, key := range []string{
		"certificates/acme/web.example.com/web.example.com.crt",
		"certificates/acme/wildcard_.wild.example.com/wildcard_.wild.example.com.crt",
		"certificates/acme/web.example.com/web.example.com.key", // Not a certificate file.
	} {
		if _, err := db.ExecContext(ctx, "INSERT INTO certmagic_data (key, value, size) VALUES ($1, '\\x00', 1)", key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO certmagic_data (key, value, size, modified)
		VALUES ('certificates/acme/other.example.com/other.example.com.crt', '\\x00', 1, now() - interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if err := r.deliverChanged(ctx, db, time.Now().Add(-time.Minute), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for range 2 {
		select {
		case e := <-web:
			got[e.GetDnsName()] = true
		case <-time.After(time.Second):
			t.Fatalf("got %v, want web.example.com and *.wild.example.com", got)
		}
	}
	if !got["web.example.com"] || !got["*.wild.example.com"] {
		t.Errorf("got %v, want web.example.com and *.wild.example.com", got)
	}
	select {
	case e := <-web:
		t.Errorf("extra event %q", e.GetDnsName())
	case e := <-other:
		t.Errorf("event %q for a certificate that did not change", e.GetDnsName())
	default:
	}
}

// TestFullQueueClosesTheStream makes sure that a stream with a full queue ends, so that the
// client connects again and reconciles, and that an event is never dropped without a sign.
func TestFullQueueClosesTheStream(t *testing.T) {
	t.Parallel()
	s := &renewalSubscriptions{}
	events, stop := s.subscribe("m1", []string{"example.com"})
	defer stop()
	for range cap(events) {
		s.deliver("example.com")
	}
	s.deliver("example.com") // The queue is full now.
	if s.count() != 0 {
		t.Fatal("the stream with a full queue is still subscribed")
	}
	n := 0
	for range events { // The channel is closed, so the range ends.
		n++
	}
	if n != cap(events) {
		t.Fatalf("got %d events before the close, want %d", n, cap(events))
	}
}

// TestReconcileReachesTheMachine makes sure that a reconcile gives each name of the machine an
// event at once, and that an empty machine ID means all machines, with the spread delay.
func TestReconcileReachesTheMachine(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &renewalSubscriptions{}
		one, stopOne := s.subscribe("m1", []string{"a.example.com", "b.example.com"})
		defer stopOne()
		two, stopTwo := s.subscribe("m2", []string{"c.example.com"})
		defer stopTwo()
		s.deliverReconcile("m1")
		if len(one) != 2 || len(two) != 0 {
			t.Fatalf("got %d and %d events, want 2 and 0", len(one), len(two))
		}
		s.deliverReconcile("")
		time.Sleep(2 * spreadPerStream)
		synctest.Wait()
		if len(one) != 4 || len(two) != 1 {
			t.Fatalf("got %d and %d events after a reconcile of all, want 4 and 1", len(one), len(two))
		}
	})
}

// TestSpreadGrowsWithStreams makes sure that one stream gets no delay, and that the longest
// delay grows with the number of streams up to its limit.
func TestSpreadGrowsWithStreams(t *testing.T) {
	t.Parallel()
	if d := spread(1); d != 0 {
		t.Errorf("spread(1) = %v, want 0", d)
	}
	for _, n := range []int{2, 100, 100000} {
		limit := min(time.Duration(n)*spreadPerStream, spreadLongest)
		for range 100 {
			if d := spread(n); d < 0 || d >= limit {
				t.Fatalf("spread(%d) = %v, want below %v", n, d, limit)
			}
		}
	}
}

// TestReconcileStopsAtFullQueue makes sure that a reconcile does not send to a stream that a full
// queue closed. A send on the closed channel panics.
func TestReconcileStopsAtFullQueue(t *testing.T) {
	t.Parallel()
	s := &renewalSubscriptions{}
	events, stop := s.subscribe("m1", []string{"a.example.com", "b.example.com"})
	defer stop()
	for range cap(events) {
		s.deliver("a.example.com")
	}
	s.deliverReconcile("m1") // Panics if it sends again after the close.
	if s.count() != 0 {
		t.Errorf("streams = %d, want 0 after a full queue", s.count())
	}
}
