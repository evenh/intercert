package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/miekg/dns"
)

const (
	// dohTimeout is the longest time that the server waits for a TXT record to propagate.
	// ponytail: a resolver can cache a negative answer for the SOA minimum TTL of the zone. A
	// longer timeout covers it. If a zone has a larger minimum, set dns-propagation-delay.
	dohTimeout = 10 * time.Minute
	// dohInterval is the time between two queries.
	dohInterval = 5 * time.Second
	// dohQueryTimeout is the longest time of one query.
	dohQueryTimeout = 10 * time.Second
	// dohMaxResponse is the largest DNS message that the server reads.
	dohMaxResponse = 64 << 10
	dohMediaType   = "application/dns-message"
)

// dohSolver is a DNS-01 solver that checks the propagation of the TXT record with DNS over
// HTTPS (RFC 8484). Use it if a firewall blocks DNS queries to the authoritative nameservers.
// The embedded solver writes and deletes the record.
type dohSolver struct {
	*certmagic.DNS01Solver

	url    string
	client *http.Client
}

// newDoHSolver returns a dohSolver that sends its queries to rawURL.
func newDoHSolver(s *certmagic.DNS01Solver, rawURL string) (*dohSolver, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the DNS over HTTPS URL %q must be an https URL", rawURL)
	}
	return &dohSolver{DNS01Solver: s, url: rawURL, client: &http.Client{Timeout: dohQueryTimeout}}, nil
}

// Wait waits for PropagationDelay. Then it queries the resolver until the TXT record has the
// key authorization of challenge.
func (s *dohSolver) Wait(ctx context.Context, challenge acme.Challenge) error {
	name, want := challenge.DNS01TXTRecordName(), challenge.DNS01KeyAuthorization()
	ctx, cancel := context.WithTimeout(ctx, s.PropagationDelay+dohTimeout)
	defer cancel()
	delay := s.PropagationDelay
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the TXT record %s: %w", name, errors.Join(ctx.Err(), lastErr))
		case <-time.After(delay):
		}
		delay = dohInterval
		var found bool
		found, lastErr = s.hasTXT(ctx, name, want)
		if found {
			return nil
		}
	}
}

// hasTXT tells if the TXT record name has the value want.
func (s *dohSolver) hasTXT(ctx context.Context, name, want string) (bool, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	q.Id = 0 // RFC 8484 recommends ID 0, so that HTTP caches can use the response.
	wire, err := q.Pack()
	if err != nil {
		return false, fmt.Errorf("pack the DNS query: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(wire))
	if err != nil {
		return false, fmt.Errorf("make the DNS over HTTPS request: %w", err)
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)
	resp, err := s.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("send the DNS over HTTPS request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("the DNS over HTTPS resolver returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxResponse))
	if err != nil {
		return false, fmt.Errorf("read the DNS over HTTPS response: %w", err)
	}
	r := new(dns.Msg)
	if err = r.Unpack(body); err != nil {
		return false, fmt.Errorf("unpack the DNS response: %w", err)
	}
	for _, rr := range r.Answer {
		if txt, ok := rr.(*dns.TXT); ok && strings.Join(txt.Txt, "") == want {
			return true, nil
		}
	}
	return false, nil
}
