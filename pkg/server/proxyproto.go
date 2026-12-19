package server

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// proxyHeaderTimeout is the longest time to read a PROXY header.
	proxyHeaderTimeout = 5 * time.Second
	// proxyFixedLen is the length of the fixed part of a PROXY v2 header: the 12 bytes of the
	// signature, the version and command, the family, and the length of the rest (2 bytes).
	proxyFixedLen = 16
	// maxProxyHeader is the largest PROXY header after the fixed part. Larger headers have TLVs
	// that intercert does not need.
	maxProxyHeader = 1024

	proxyCmdLocal = 0x20
	proxyCmdProxy = 0x21
	proxyTCP4     = 0x11
	proxyTCP6     = 0x21
	proxyAddr4Len = 12
	proxyAddr6Len = 36

	// proxySignature starts each PROXY v2 header.
	proxySignature = "\r\n\r\n\x00\r\nQUIT\n"
)

// proxyListener reads a PROXY v2 header at the start of each connection, if the connection
// has one. The address in the header becomes the remote address of the connection. A
// connection without a header keeps its own address, so machines can connect through a load
// balancer and directly. A TLS handshake never starts with the first byte of the signature.
// A connection that starts with it, but has no valid v2 header, gets an error on its first
// read, and the gRPC server closes it. A header from an address that is not in trusted also
// gets an error. Thus with an empty trusted list, no connection can send a header.
type proxyListener struct {
	net.Listener

	trusted []netip.Prefix
}

// Accept returns the next connection at once. The connection reads its header on the first
// read, in the goroutine of the connection, so a slow sender cannot block other connections.
func (l proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: c, trusted: l.trusted}, nil
}

type proxyConn struct {
	net.Conn

	trusted []netip.Prefix

	once   sync.Once
	r      *bufio.Reader // Reads the bytes after the header.
	remote net.Addr
	err    error

	mu       sync.Mutex
	deadline time.Time // The read deadline of the caller.
}

func (c *proxyConn) Read(b []byte) (int, error) {
	c.once.Do(c.readHeader)
	if c.err != nil {
		return 0, c.err
	}
	return c.r.Read(b)
}

// RemoteAddr returns the source address from the header.
func (c *proxyConn) RemoteAddr() net.Addr {
	c.once.Do(c.readHeader)
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *proxyConn) SetDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *proxyConn) SetReadDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return c.Conn.SetReadDeadline(t)
}

func (c *proxyConn) setReadDeadline(t time.Time) {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
}

// readHeader reads the header, if there is one, with a deadline. Then it sets the read deadline
// of the caller again.
func (c *proxyConn) readHeader() {
	c.mu.Lock()
	restore := c.deadline
	c.mu.Unlock()
	limit := time.Now().Add(proxyHeaderTimeout)
	if !restore.IsZero() && restore.Before(limit) {
		limit = restore
	}
	if c.err = c.Conn.SetReadDeadline(limit); c.err != nil {
		return
	}
	c.r = bufio.NewReader(c.Conn)
	first, err := c.r.Peek(1)
	switch {
	case err != nil:
		c.err = err
	case first[0] == proxySignature[0] && !c.trustedSource():
		c.err = errors.New("the address cannot send a PROXY header (server.trusted-proxies)")
	case first[0] == proxySignature[0]:
		c.remote, c.err = readProxyHeader(c.r)
	}
	if c.err != nil {
		c.err = fmt.Errorf("read the PROXY header from %s: %w", c.Conn.RemoteAddr(), c.err)
		return
	}
	c.err = c.Conn.SetReadDeadline(restore)
}

// trustedSource reports whether the address of the connection can send a PROXY header.
func (c *proxyConn) trustedSource() bool {
	addr, err := netip.ParseAddrPort(c.Conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	return slices.ContainsFunc(c.trusted, func(p netip.Prefix) bool { return p.Contains(addr.Addr().Unmap()) })
}

// readProxyHeader reads a PROXY v2 header from r. It returns the source address, or nil for a
// LOCAL command or an address family other than TCP over IPv4 or IPv6.
func readProxyHeader(r io.Reader) (net.Addr, error) {
	var fixed [proxyFixedLen]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, err
	}
	sig := len(proxySignature)
	if string(fixed[:sig]) != proxySignature {
		return nil, errors.New("the connection does not start with a PROXY v2 header")
	}
	command, family := fixed[sig], fixed[sig+1]
	n := int(binary.BigEndian.Uint16(fixed[sig+2:]))
	if n > maxProxyHeader {
		return nil, fmt.Errorf("the PROXY header has %d bytes, more than %d", n, maxProxyHeader)
	}
	rest := make([]byte, n)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	switch command {
	case proxyCmdLocal:
		return nil, nil //nolint:nilnil // A LOCAL header has no address. The caller keeps its own.
	case proxyCmdProxy:
	default:
		return nil, fmt.Errorf("the PROXY header has the unknown command 0x%02x", command)
	}
	// The address block has the source address, the destination address, the source port and the
	// destination port.
	switch {
	case family == proxyTCP4 && n >= proxyAddr4Len:
		ip, _ := netip.AddrFromSlice(rest[0:4])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(rest[8:10]))), nil
	case family == proxyTCP6 && n >= proxyAddr6Len:
		ip, _ := netip.AddrFromSlice(rest[0:16])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(rest[32:34]))), nil
	default:
		return nil, nil //nolint:nilnil // Another family has no TCP address. The caller keeps its own.
	}
}
