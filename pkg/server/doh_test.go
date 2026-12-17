package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/miekg/dns"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// dohResolver returns a transport that answers each TXT query with the value of txt().
func dohResolver(t *testing.T, txt func() string) roundTripFunc {
	t.Helper()
	return func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != dohMediaType {
			t.Errorf("request = %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			t.Fatalf("unpack the query: %v", err)
		}
		m := new(dns.Msg)
		m.SetReply(q)
		if v := txt(); v != "" {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{v},
			})
		}
		wire, _ := m.Pack()
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(wire))}, nil
	}
}

func TestDoHSolverWait(t *testing.T) {
	t.Parallel()
	challenge := acme.Challenge{KeyAuthorization: "token.thumbprint", Identifier: acme.Identifier{Value: "a.example.com"}}
	want := challenge.DNS01KeyAuthorization()

	t.Run("record appears", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			queries := 0
			s, err := newDoHSolver(&certmagic.DNS01Solver{PropagationDelay: time.Minute}, "https://resolver.test/dns-query")
			if err != nil {
				t.Fatal(err)
			}
			s.client.Transport = dohResolver(t, func() string {
				queries++
				if queries < 3 {
					return "old value"
				}
				return want
			})
			start := time.Now()
			if err = s.Wait(t.Context(), challenge); err != nil {
				t.Fatal(err)
			}
			if got, wantWait := time.Since(start), time.Minute+2*dohInterval; got != wantWait {
				t.Errorf("Wait took %s, want %s", got, wantWait)
			}
		})
	})

	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			s, err := newDoHSolver(&certmagic.DNS01Solver{}, "https://resolver.test/dns-query")
			if err != nil {
				t.Fatal(err)
			}
			s.client.Transport = dohResolver(t, func() string { return "" })
			if err = s.Wait(t.Context(), challenge); err == nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Wait = %v, want a deadline error", err)
			}
		})
	})
}

func TestNewDoHSolverURL(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"http://resolver.test/dns-query", "resolver.test", "https://"} {
		if _, err := newDoHSolver(&certmagic.DNS01Solver{}, u); err == nil {
			t.Errorf("newDoHSolver(%q) = nil error, want an error", u)
		}
	}
}
