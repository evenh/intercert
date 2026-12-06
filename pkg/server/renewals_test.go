package server

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"

	"google.golang.org/grpc/metadata"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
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
	_, stop := s.subscribe([]string{"example.com"})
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
