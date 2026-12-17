package doh

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const bigRecords = 40 // Enough TXT records to need more than 512 bytes, so UDP truncates.

// resolver is a DNS over HTTPS resolver for the tests.
func resolver(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if r.Header.Get("Content-Type") != mediaType || q.Unpack(body) != nil || q.Id != 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		hdr := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
		switch name := q.Question[0].Name; {
		case name == "fail.example.com.":
			http.Error(w, "fail", http.StatusBadGateway)
			return
		case name == "a.example.com." && hdr.Rrtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, 1)})
		case name == "big.example.com." && hdr.Rrtype == dns.TypeTXT:
			for i := range bigRecords {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr, Txt: []string{"record-" + strconv.Itoa(i)}})
			}
		}
		wire, _ := m.Pack()
		w.Header().Set("Content-Type", mediaType)
		_, _ = w.Write(wire)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestProxy(t *testing.T) {
	t.Parallel()
	ts := resolver(t)
	p, err := start(t.Context(), ts.URL+"/dns-query", ts.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	// CertMagic uses a Go resolver like this one for the ACME client.
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, p.Addr)
		},
	}

	t.Run("Go resolver", func(t *testing.T) {
		t.Parallel()
		addrs, lookupErr := r.LookupHost(t.Context(), "a.example.com")
		if lookupErr != nil || !slices.Equal(addrs, []string{"192.0.2.1"}) {
			t.Fatalf("LookupHost = %v, %v", addrs, lookupErr)
		}
	})

	t.Run("truncated UDP answer", func(t *testing.T) {
		t.Parallel()
		txt, lookupErr := r.LookupTXT(t.Context(), "big.example.com")
		if lookupErr != nil || len(txt) != bigRecords {
			t.Fatalf("LookupTXT = %d records, %v, want %d", len(txt), lookupErr, bigRecords)
		}
	})

	t.Run("resolver error", func(t *testing.T) {
		t.Parallel()
		if _, lookupErr := r.LookupHost(t.Context(), "fail.example.com"); lookupErr == nil {
			t.Fatal("LookupHost of a failed name = nil error")
		}
	})

	t.Run("DNS client", func(t *testing.T) {
		t.Parallel()
		q := new(dns.Msg)
		q.SetQuestion("a.example.com.", dns.TypeA)
		for _, network := range []string{"udp", "tcp"} {
			c := dns.Client{Net: network}
			in, _, exchangeErr := c.ExchangeContext(t.Context(), q, p.Addr)
			if exchangeErr != nil || len(in.Answer) != 1 || in.Id != q.Id {
				t.Fatalf("%s exchange = %v, %v", network, in, exchangeErr)
			}
		}
	})
}

func TestStartURL(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"http://resolver.test/dns-query", "resolver.test", "https://"} {
		if _, err := start(t.Context(), u, http.DefaultClient, slog.New(slog.DiscardHandler)); err == nil ||
			!strings.Contains(err.Error(), "https URL") {
			t.Errorf("start(%q) = %v, want a URL error", u, err)
		}
	}
}
