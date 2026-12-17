// Package doh sends DNS queries to a DNS over HTTPS resolver (RFC 8484).
package doh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	queryTimeout = 10 * time.Second
	maxResponse  = 64 << 10 // The largest DNS message.
	mediaType    = "application/dns-message"
	listenTries  = 10
)

// Proxy is a DNS server on the loopback address. It sends each query to a DNS over HTTPS
// resolver.
type Proxy struct {
	// Addr is the UDP and TCP address of the proxy, for example 127.0.0.1:53124.
	Addr string

	url    string
	client *http.Client
	logger *slog.Logger
}

// Start starts a Proxy for the resolver at rawURL. The proxy stops when ctx is canceled.
//
// The HTTP client of the proxy finds the address of the resolver with the system resolver.
// If rawURL has an IP address, for example https://1.1.1.1/dns-query, no query goes to the
// system resolver.
func Start(ctx context.Context, rawURL string, logger *slog.Logger) (*Proxy, error) {
	dialer := &net.Dialer{Timeout: queryTimeout}
	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DialContext:       dialer.DialContext,
		ForceAttemptHTTP2: true,
	}
	return start(ctx, rawURL, &http.Client{Transport: transport, Timeout: queryTimeout}, logger)
}

func start(ctx context.Context, rawURL string, client *http.Client, logger *slog.Logger) (*Proxy, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the DNS over HTTPS URL %q must be an https URL", rawURL)
	}
	pc, ln, err := listen(ctx)
	if err != nil {
		return nil, err
	}
	p := &Proxy{Addr: ln.Addr().String(), url: rawURL, client: client, logger: logger}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { p.serveDNS(ctx, w, q) })
	servers := []*dns.Server{{PacketConn: pc, Handler: handler}, {Listener: ln, Handler: handler}}
	for _, s := range servers {
		go func() {
			if serveErr := s.ActivateAndServe(); serveErr != nil && ctx.Err() == nil {
				logger.ErrorContext(ctx, "the DNS proxy stopped", "error", serveErr)
			}
		}()
	}
	context.AfterFunc(ctx, func() {
		for _, s := range servers {
			_ = s.Shutdown()
		}
	})
	logger.InfoContext(ctx, "the DNS proxy sends queries to the DNS over HTTPS resolver", "url", rawURL, "address", p.Addr)
	return p, nil
}

// listen opens a UDP and a TCP listener on the same loopback port.
func listen(ctx context.Context) (net.PacketConn, net.Listener, error) {
	var lc net.ListenConfig
	var err error
	for range listenTries {
		var pc net.PacketConn
		if pc, err = lc.ListenPacket(ctx, "udp", "127.0.0.1:0"); err != nil {
			continue
		}
		var ln net.Listener
		if ln, err = lc.Listen(ctx, "tcp", pc.LocalAddr().String()); err != nil {
			_ = pc.Close() // Another program has the TCP port. Try another port.
			continue
		}
		return pc, ln, nil
	}
	return nil, nil, fmt.Errorf("listen for the DNS proxy: %w", err)
}

func (p *Proxy) serveDNS(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	r, err := p.exchange(ctx, q)
	if err != nil {
		p.logger.WarnContext(ctx, "the DNS over HTTPS query failed", "error", err)
		r = new(dns.Msg)
		r.SetRcode(q, dns.RcodeServerFailure)
	}
	r.Id = q.Id
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if opt := q.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		r.Truncate(size) // The client asks again over TCP.
	}
	_ = w.WriteMsg(r) // The client asks again if the write fails.
}

// exchange sends q to the resolver and returns the answer.
func (p *Proxy) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	q = q.Copy()
	q.Id = 0 // RFC 8484 recommends ID 0, so that HTTP caches can use the response.
	wire, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack the DNS query: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("make the DNS over HTTPS request: %w", err)
	}
	req.Header.Set("Content-Type", mediaType)
	req.Header.Set("Accept", mediaType)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send the DNS over HTTPS request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the DNS over HTTPS resolver returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("read the DNS over HTTPS response: %w", err)
	}
	r := new(dns.Msg)
	if err = r.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack the DNS response: %w", err)
	}
	if len(r.Question) != 1 || len(q.Question) != 1 ||
		!strings.EqualFold(r.Question[0].Name, q.Question[0].Name) || r.Question[0].Qtype != q.Question[0].Qtype {
		return nil, errors.New("the DNS response is for another question")
	}
	return r, nil
}
