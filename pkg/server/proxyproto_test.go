package server

import (
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// proxyHeader returns a PROXY v2 header with the command, the family and the address bytes.
func proxyHeader(cmd, family byte, addr []byte) []byte {
	h := append([]byte{}, proxySignature...)
	h = append(h, cmd, family)
	h = binary.BigEndian.AppendUint16(h, uint16(len(addr)))
	return append(h, addr...)
}

func TestProxyConn(t *testing.T) {
	t.Parallel()
	tcp4 := []byte{192, 0, 2, 7, 10, 0, 0, 1, 0x12, 0x67, 0x18, 0x9c}
	tcp6 := make([]byte, proxyAddr6Len)
	copy(tcp6, net.ParseIP("2001:db8::7"))
	copy(tcp6[16:], net.ParseIP("2001:db8::1"))
	binary.BigEndian.PutUint16(tcp6[32:], 4711)
	tests := []struct {
		name   string
		data   []byte
		remote string // "" means the address of the connection.
		fails  bool
		keep   bool // The connection has no header, so the reader gets all bytes.
	}{
		{"tcp4", proxyHeader(proxyCmdProxy, proxyTCP4, tcp4), "192.0.2.7:4711", false, false},
		{"tcp6", proxyHeader(proxyCmdProxy, proxyTCP6, tcp6), "[2001:db8::7]:4711", false, false},
		{"local", proxyHeader(proxyCmdLocal, 0, nil), "", false, false},
		{"unix family", proxyHeader(proxyCmdProxy, 0x31, make([]byte, 216)), "", false, false},
		{"no header", []byte("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03 the TLS handshake"), "", false, true},
		{"v1 header", []byte("PROXY TCP4 192.0.2.7 10.0.0.1 4711 6300\r\n"), "", false, true},
		{"unknown command", proxyHeader(0x22, proxyTCP4, tcp4), "", true, false},
		{"too long", proxyHeader(proxyCmdProxy, proxyTCP4, make([]byte, maxProxyHeader+1)), "", true, false},
		{"short", proxyHeader(proxyCmdProxy, proxyTCP4, tcp4)[:20], "", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := append(slices.Clip(tt.data), "hello"...)
			c := pipeConn(t, data)
			want := "hello"
			if tt.keep {
				want = string(data)
			}
			got := make([]byte, len(want))
			_, err := io.ReadFull(c, got)
			if tt.fails {
				if err == nil {
					t.Fatalf("Read = %q, want an error", got)
				}
				return
			}
			if err != nil || string(got) != want {
				t.Fatalf("Read = %q, %v, want %q", got, err, want)
			}
			if remote := cmp.Or(tt.remote, c.Conn.RemoteAddr().String()); c.RemoteAddr().String() != remote {
				t.Errorf("RemoteAddr = %s, want %s", c.RemoteAddr(), remote)
			}
		})
	}
}

// pipeConn returns a proxyConn on one end of a pipe. The other end writes data.
func pipeConn(t *testing.T, data []byte) *proxyConn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	go func() { _, _ = client.Write(data) }()
	return trustedConn(server)
}

// trustedConn returns a proxyConn on c with a remote address that can send a header.
func trustedConn(c net.Conn) *proxyConn {
	return &proxyConn{
		Conn:    remoteConn{c, netip.MustParseAddrPort("10.0.0.1:5000")},
		trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}
}

// TestProxyConnSlowSender makes sure that a connection that sends nothing stops at the header
// timeout, and that the deadline of the caller applies again after the header.
func TestProxyConnSlowSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		c := trustedConn(server)
		start := time.Now()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = %v, want a timeout", err)
		}
		if d := time.Since(start); d != proxyHeaderTimeout {
			t.Errorf("the header timeout is %s, want %s", d, proxyHeaderTimeout)
		}

		client2, server2 := net.Pipe()
		defer client2.Close()
		c2 := trustedConn(server2)
		if err := c2.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = client2.Write(proxyHeader(proxyCmdLocal, 0, nil)) }()
		start = time.Now()
		if _, err := c2.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = %v, want a timeout", err)
		}
		if d := time.Since(start); d != time.Second {
			t.Errorf("the read stopped after %s, want the deadline of the caller (1s)", d)
		}
	})
}

// TestProxyConnTrusted makes sure that only a trusted address can send a header, and that other
// addresses can still connect without one.
func TestProxyConnTrusted(t *testing.T) {
	t.Parallel()
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	header := proxyHeader(proxyCmdProxy, proxyTCP4, []byte{192, 0, 2, 7, 10, 0, 0, 1, 0x12, 0x67, 0x18, 0x9c})
	for _, tt := range []struct {
		name    string
		remote  string
		data    []byte
		trusted []netip.Prefix
		fails   bool
	}{
		{"trusted with header", "10.1.2.3:5000", header, trusted, false},
		{"other with header", "192.0.2.9:5000", header, trusted, true},
		{"other without header", "192.0.2.9:5000", nil, trusted, false},
		{"no trusted proxies, with header", "10.1.2.3:5000", header, nil, true},
		{"no trusted proxies, without header", "10.1.2.3:5000", nil, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := pipeConn(t, append(slices.Clip(tt.data), "hello"...))
			c.Conn = remoteConn{c.Conn, netip.MustParseAddrPort(tt.remote)}
			c.trusted = tt.trusted
			got := make([]byte, len("hello"))
			_, err := io.ReadFull(c, got)
			if tt.fails != (err != nil) {
				t.Fatalf("Read = %q, %v, want an error: %t", got, err, tt.fails)
			}
		})
	}
}

// remoteConn is a connection with another remote address.
type remoteConn struct {
	net.Conn

	addr netip.AddrPort
}

func (c remoteConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.addr) }

// TestProxyListener makes sure that Accept does not wait for the header.
func TestProxyListener(t *testing.T) {
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := proxyListener{Listener: inner}
	defer ln.Close()
	for range 2 { // The first connection sends nothing.
		c, dialErr := net.Dial("tcp", ln.Addr().String())
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer c.Close()
	}
	for range 2 {
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			t.Fatal(acceptErr)
		}
		_ = c.Close()
	}
}
