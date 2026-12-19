package store

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestListenReconnects makes sure that Listen connects again after the database closes its
// connection, that it calls gap with a time before the loss, and that it gets the
// notifications after the new connection. A failed gap must come again with the same time.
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
	var calls atomic.Int32
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go Listen(ctx, db, slog.New(slog.DiscardHandler), func(channel, payload string) {
		if channel == ChannelRenewed {
			received <- payload
		}
	}, func(_ context.Context, since time.Time) error {
		gaps <- since
		if calls.Add(1) == 1 {
			return errors.New("the first gap fails")
		}
		return nil
	})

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
	expectGap(t, gaps, before, "after the connection closed")
	expectGap(t, gaps, before, "again after it failed")
	notify("second")
	expect("second")
}

// expectGap waits for a call of gap with a time before the loss.
func expectGap(t *testing.T, gaps <-chan time.Time, before time.Time, when string) {
	t.Helper()
	select {
	case since := <-gaps:
		if since.After(before) {
			t.Errorf("gap %s since %v is after the loss at %v", when, since, before)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("gap not called %s", when)
	}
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
			func(_ context.Context, since time.Time) error { gaps <- since; return nil })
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

// blackholeProxy is a TCP proxy to Postgres. After blackhole, the connections that exist stay
// open but pass no data in any direction, like a connection that the network dropped. New
// connections work.
type blackholeProxy struct {
	addr  string
	mu    sync.Mutex
	conns []*proxyConn
}

type proxyConn struct {
	dead atomic.Bool
}

func newBlackholeProxy(t *testing.T, target string) *blackholeProxy {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &blackholeProxy{addr: ln.Addr().String()}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			client, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			server, dialErr := (&net.Dialer{}).DialContext(t.Context(), "tcp", target)
			if dialErr != nil {
				_ = client.Close()
				continue
			}
			c := &proxyConn{}
			p.mu.Lock()
			p.conns = append(p.conns, c)
			p.mu.Unlock()
			go c.pipe(server, client)
			go c.pipe(client, server)
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		}
	}()
	return p
}

// pipe copies from src to dst. If the connection is dead, it reads and drops the data.
func (c *proxyConn) pipe(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 && !c.dead.Load() {
			if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *blackholeProxy) blackhole() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.dead.Store(true)
	}
}

// TestListenHalfOpenConnection makes sure that Listen finds a connection that passes no data and
// does not close, connects again, and calls gap with a time before the first lost notification.
func TestListenHalfOpenConnection(t *testing.T) { //nolint:paralleltest // It changes pingInterval and pingTimeout.
	url := testDatabaseURL(t)
	direct, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	proxy := newBlackholeProxy(t, net.JoinHostPort(direct.Host, strconv.Itoa(int(direct.Port))))
	viaProxy := direct.Copy()
	viaProxy.Host, viaProxy.Fallbacks = "127.0.0.1", nil
	_, port, _ := net.SplitHostPort(proxy.addr)
	portNumber, _ := strconv.Atoi(port)
	viaProxy.Port = uint16(portNumber)
	listenDB, err := openConfig(t.Context(), viaProxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listenDB.Close() })
	sendDB, err := openConfig(t.Context(), direct)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sendDB.Close() })

	oldInterval, oldTimeout := pingInterval, pingTimeout
	pingInterval, pingTimeout = 200*time.Millisecond, 500*time.Millisecond
	received := make(chan string, 8)
	gaps := make(chan time.Time, 8)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Listen(ctx, listenDB, slog.New(slog.DiscardHandler), func(_, payload string) { received <- payload },
			func(_ context.Context, since time.Time) error { gaps <- since; return nil })
	}()
	t.Cleanup(func() { stop(); <-done; pingInterval, pingTimeout = oldInterval, oldTimeout })

	send := func(payload string) {
		t.Helper()
		if notifyErr := Notify(ctx, sendDB, ChannelRenewed, payload); notifyErr != nil {
			t.Fatal(notifyErr)
		}
	}
	waitFor := func(want string) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case got := <-received:
				if got == want {
					return
				}
			case <-deadline:
				t.Fatalf("no notification %q", want)
			}
		}
	}
	tag := randomHex(t, 4)
	for got := false; !got; { // Send until the listener runs.
		send("before-" + tag)
		select {
		case <-received:
			got = true
		case <-time.After(100 * time.Millisecond):
		}
	}
	proxy.blackhole()
	lost := time.Now()
	send("lost-" + tag) // Goes to the dead connection.
	select {
	case since := <-gaps:
		if since.After(lost) {
			t.Errorf("gap since %v is after the first lost notification at %v", since, lost)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the listener did not find the connection that passes no data")
	}
	send("after-" + tag)
	waitFor("after-" + tag)
}
