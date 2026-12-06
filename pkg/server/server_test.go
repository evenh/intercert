package server

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
)

func TestServeStopsWithOpenRenewalStream(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	api.RegisterCertificateIssuerServiceServer(s, &IssuerService{
		renewals: &renewalSubscriptions{},
		logger:   slog.New(slog.DiscardHandler),
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, s, ln, 100*time.Millisecond) }()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := api.NewCertificateIssuerServiceClient(conn).
		OnCertificateRenewal(t.Context(), &api.OnCertificateRenewalRequest{DnsNames: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Header(); err != nil { // the stream is established on the server
		t.Fatal(err)
	}

	cancel()
	select {
	case err = <-done:
		if err != nil {
			t.Fatalf("serve returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after shutdown with an open stream")
	}
}
