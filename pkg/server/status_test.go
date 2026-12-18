package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"io/fs"
	"log/slog"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/config"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
	"github.com/evenh/intercert/pkg/tlscheck"
)

// TestCheckOnMachine makes sure that a check request goes from the replica of the admin call to
// the replica of the renewal stream, and that the answer of the machine comes back.
func TestCheckOnMachine(t *testing.T) {
	t.Parallel()
	db := storetest.OpenDB(t)
	for _, m := range []store.Machine{
		{ID: "m1", Hostname: "web1", State: store.MachineApproved, PublicKey: []byte{1}},
		{ID: "m2", Hostname: "web2", State: store.MachinePending, PublicKey: []byte{2}},
	} {
		if _, err := store.EnrollMachine(t.Context(), db, m); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	logger := slog.New(slog.DiscardHandler)
	replica := func() *IssuerService {
		r := &renewalSubscriptions{}
		c := &machineChecks{streams: r, notify: func(ctx context.Context, channel, payload string) error {
			return store.Notify(ctx, db, channel, payload)
		}}
		wg.Go(func() { store.Listen(ctx, db, logger, c.handle, nil) })
		p := allowAll()
		p.Rules = []config.Rule{{Names: []string{"denied.example.com"}, Action: config.ActionDeny}}
		return &IssuerService{renewals: r, checks: c, db: db, logger: logger, policy: p}
	}
	a, b := replica(), replica()
	waitForListeners(ctx, t, db, a, b)

	certPEM, _ := newServerCertPEM(t, 5)
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// The machine has its renewal stream on replica b, and answers each check request.
	events, stop := b.renewals.subscribe("m1", []string{"web.example.com"})
	defer stop()
	wg.Go(func() { answerChecks(ctx, t, b, events, tlscheck.Info(cert)) })

	admin := NewAdminService(db, func(_ context.Context, name string) (*x509.Certificate, error) {
		if name == "web.example.com" {
			return cert, nil
		}
		return nil, fs.ErrNotExist
	}, a.checks, nil, logger)
	viewer := withPrincipal(ctx, roleViewer)
	res, err := admin.CheckCertificate(
		viewer,
		&api.CheckCertificateRequest{DnsName: "web.example.com", MachineId: "m1"},
	)
	if err != nil || !res.GetMatch() || res.GetAddress() != "127.0.0.1:443" {
		t.Fatalf("check on the machine = %v, %v, want a match", res, err)
	}
	got, err := admin.GetMachine(viewer, &api.GetMachineRequest{MachineId: "m1"})
	m := got.GetMachine()
	if err != nil || len(m.GetCertificates()) != 1 || m.GetCertificates()[0].GetCurrent() == nil ||
		m.GetCertificates()[0].GetReported() == 0 {
		t.Fatalf("GetMachine = %v, %v, want the reported certificate with the current one", m, err)
	}
	if _, err = admin.CheckCertificate(viewer, &api.CheckCertificateRequest{
		DnsName: "web.example.com", MachineId: "m2",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("check on a pending machine = %v, want FailedPrecondition", err)
	}

	m1 := withMachine(ctx, store.Machine{ID: "m1"})
	// The status of a name that the machine cannot have changes nothing.
	if _, err = a.ReportStatus(m1, &api.ReportStatusRequest{
		Statuses: []*api.CertificateStatus{{DnsName: "denied.example.com", CheckAddress: "127.0.0.1:443"}},
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ = admin.GetMachine(
		viewer,
		&api.GetMachineRequest{MachineId: "m1"},
	); len(
		got.GetMachine().GetCertificates(),
	) != 1 {
		t.Errorf("GetMachine = %v, want only the certificate of the allowed name", got.GetMachine())
	}

	tests := []struct {
		name string
		ctx  context.Context
		req  *api.ReportStatusRequest
		code codes.Code
	}{
		{"no machine", ctx, &api.ReportStatusRequest{}, codes.Unauthenticated},
		{"invalid name", m1, &api.ReportStatusRequest{Statuses: []*api.CertificateStatus{{DnsName: "a b"}}},
			codes.InvalidArgument},
		{"too many", m1, &api.ReportStatusRequest{Statuses: make([]*api.CertificateStatus, maxStatuses+1)},
			codes.InvalidArgument},
	}
	for _, tt := range tests {
		if _, err = a.ReportStatus(tt.ctx, tt.req); status.Code(err) != tt.code {
			t.Errorf("%s: ReportStatus = %v, want %v", tt.name, err, tt.code)
		}
	}
}

// waitForListeners waits until each replica gets notifications. A notification before LISTEN
// is active is lost.
func waitForListeners(ctx context.Context, t *testing.T, db *sql.DB, replicas ...*IssuerService) {
	t.Helper()
	for _, r := range replicas {
		events, stop := r.renewals.subscribe("warm-up", []string{"warm.example.com"})
		deadline := time.After(10 * time.Second)
	wait:
		for {
			if err := store.Notify(ctx, db, store.ChannelRenewed, "warm.example.com"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-events:
				break wait
			case <-time.After(100 * time.Millisecond):
			case <-deadline:
				t.Fatal("the replica does not listen")
			}
		}
		stop()
	}
}

// answerChecks is a fake machine m1 on replica r. It answers each check request with served.
// The channels of Postgres are the same for all schemas, so it can also get the requests of
// other tests. An error after the end of the test is not a failure.
func answerChecks(ctx context.Context, t *testing.T, r *IssuerService, events <-chan *api.OnCertificateRenewalResponse, served *api.CertificateInfo) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-events:
			if _, err := r.ReportStatus(withMachine(ctx, store.Machine{ID: "m1"}), &api.ReportStatusRequest{
				CheckId: event.GetCheckId(),
				Statuses: []*api.CertificateStatus{{
					DnsName: event.GetDnsName(), CheckAddress: "127.0.0.1:443", Served: served,
				}},
			}); err != nil && ctx.Err() == nil {
				t.Error(err)
			}
		}
	}
}
