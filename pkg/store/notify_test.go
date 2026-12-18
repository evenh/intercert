package store

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestListenReconnects makes sure that Listen connects again after the database closes its
// connection, that it calls gap with a time before the loss, and that it gets the
// notifications after the new connection.
func TestListenReconnects(t *testing.T) {
	t.Parallel()
	url := testDatabaseURL(t)
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	app := "listen_" + randomHex(t, 6)
	cfg.RuntimeParams["search_path"] = createSchema(t, url)
	cfg.RuntimeParams["application_name"] = app
	db, err := openConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	received := make(chan string, 8)
	gaps := make(chan time.Time, 8)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go Listen(ctx, db, slog.New(slog.DiscardHandler), func(channel, payload string) {
		if channel == ChannelRenewed {
			received <- payload
		}
	}, func(_ context.Context, since time.Time) { gaps <- since })

	notify := func(payload string) {
		t.Helper()
		if notifyErr := Notify(ctx, db, ChannelRenewed, payload); notifyErr != nil {
			t.Fatal(notifyErr)
		}
	}
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-received:
			if got != want {
				t.Fatalf("notification = %q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no notification %q", want)
		}
	}
	// The first connection is not a gap. Send until the listener runs.
	for got := false; !got; {
		notify("first")
		select {
		case <-received:
			got = true
		case <-time.After(100 * time.Millisecond):
		}
	}
	select {
	case <-gaps:
		t.Fatal("gap called for the first connection")
	default:
	}

	before := time.Now()
	if _, err = db.ExecContext(ctx, `
		SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE application_name = $1 AND pid <> pg_backend_pid() AND query LIKE 'SELECT clock_timestamp%'`, app); err != nil {
		t.Fatal(err)
	}
	select {
	case since := <-gaps:
		if since.After(before) {
			t.Errorf("gap since %v is after the loss at %v", since, before)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("gap not called after the connection closed")
	}
	notify("second")
	expect("second")
}

// TestListenKeepsConnectionAfterPing makes sure that the ping of an idle connection does not
// close it. A close would call gap again and again.
func TestListenKeepsConnectionAfterPing(t *testing.T) { //nolint:paralleltest // It changes pingInterval.
	db := testDB(t)
	old := pingInterval
	pingInterval = 100 * time.Millisecond
	received := make(chan string, 4)
	gaps := make(chan time.Time, 4)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Listen(ctx, db, slog.New(slog.DiscardHandler), func(_, payload string) { received <- payload },
			func(_ context.Context, since time.Time) { gaps <- since })
	}()
	t.Cleanup(func() { stop(); <-done; pingInterval = old })
	time.Sleep(time.Second) // About ten pings.
	for got := false; !got; {
		if err := Notify(ctx, db, ChannelRenewed, "x"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-received:
			got = true
		case <-time.After(200 * time.Millisecond):
		}
	}
	select {
	case <-gaps:
		t.Error("the listener connected again after a ping")
	default:
	}
}
