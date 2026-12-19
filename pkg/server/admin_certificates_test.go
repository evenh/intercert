package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"io/fs"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/store/storetest"
	"github.com/evenh/intercert/pkg/tlscheck"
)

// TestListCertificates makes sure that each machine with an allowed name shows with the state of
// its certificate, that a superseded certificate shows only on request, with the machines that
// still have it, and that an order and a pause show on their name.
func TestListCertificates(t *testing.T) {
	t.Parallel()
	ctx, db := t.Context(), storetest.OpenDB(t)
	fake := func(serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Raw: []byte{byte(serial)}, NotAfter: time.Now().Add(24 * time.Hour),
		}
	}
	oldCert, newCert := fake(1), fake(2)
	certificate := func(_ context.Context, name string) (*x509.Certificate, error) {
		if name == "web.example.com" {
			return newCert, nil
		}
		return nil, fs.ErrNotExist
	}
	s := NewAdminService(db, certificate, localChecks(), nil, slog.New(slog.DiscardHandler))
	seedCertificates(t, db, oldCert, newCert)

	if _, err := s.ListCertificates(ctx, &api.ListCertificatesRequest{}); status.Code(err) != codes.Unauthenticated &&
		status.Code(err) != codes.PermissionDenied {
		t.Errorf("a call without a role = %v, want a refusal", err)
	}
	viewer := withPrincipal(ctx, roleViewer)
	res, err := s.ListCertificates(viewer, &api.ListCertificatesRequest{})
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]*api.CertificateEntry{}
	for _, e := range res.GetCertificates() {
		entries[e.GetDnsName()] = e
	}
	if len(res.GetCertificates()) != 3 {
		t.Fatalf("got %d entries, want 3 (superseded ones are hidden)", len(res.GetCertificates()))
	}
	states := map[string]api.HolderState{}
	for _, h := range entries["web.example.com"].GetHolders() {
		states[h.GetMachineId()] = h.GetState()
	}
	if states["current"] != api.HolderState_HOLDER_STATE_CURRENT || states["outdated"] != api.HolderState_HOLDER_STATE_OUTDATED ||
		states["silent"] != api.HolderState_HOLDER_STATE_NOT_REPORTED {
		t.Errorf("holder states = %v, want current, outdated and not reported", states)
	}
	if entries["web.example.com"].GetObtained() == 0 {
		t.Error("the current certificate has no time of receipt, but the history has it")
	}
	if entries["new.example.com"].GetOrder() == nil || entries["new.example.com"].GetCertificate() != nil {
		t.Errorf("new.example.com = %v, want an order and no certificate", entries["new.example.com"])
	}
	if entries["stuck.example.com"].GetPause() == nil {
		t.Errorf("stuck.example.com = %v, want a pause", entries["stuck.example.com"])
	}
	checkLastFailure(t, entries)

	res, err = s.ListCertificates(viewer, &api.ListCertificatesRequest{IncludeSuperseded: true})
	if err != nil {
		t.Fatal(err)
	}
	var superseded []*api.CertificateEntry
	for _, e := range res.GetCertificates() {
		if e.GetSuperseded() {
			superseded = append(superseded, e)
		}
	}
	if len(superseded) != 1 || superseded[0].GetCertificate().GetSerial() != tlscheck.Info(oldCert).GetSerial() ||
		len(superseded[0].GetHolders()) != 1 || superseded[0].GetHolders()[0].GetMachineId() != "outdated" {
		t.Errorf("superseded = %v, want the old certificate with machine outdated as holder", superseded)
	}
}

// seedCertificates makes three machines with an allowed name, the reports of two of them, the
// history of both certificates, an order and a pause.
func seedCertificates(t *testing.T, db *sql.DB, oldCert, newCert *x509.Certificate) {
	t.Helper()
	ctx := t.Context()
	for _, id := range []string{"current", "outdated", "silent"} {
		if _, err := store.EnrollMachine(ctx, db, store.Machine{ID: id, Hostname: id, State: store.MachineApproved, PublicKey: []byte(id)}); err != nil {
			t.Fatal(err)
		}
		if err := store.DecideNames(ctx, db, id, store.NameAllowed, []string{"web.example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.DecideNames(ctx, db, "silent", store.NameAllowed, []string{"new.example.com", "stuck.example.com"}); err != nil {
		t.Fatal(err)
	}
	for id, cert := range map[string]*x509.Certificate{"current": newCert, "outdated": oldCert} {
		if err := store.ReportStatus(ctx, db, []store.CertificateStatus{
			{MachineID: id, DNSName: "web.example.com", Delivered: marshalInfo(tlscheck.Info(cert))},
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, cert := range []*x509.Certificate{oldCert, newCert} {
		info := tlscheck.Info(cert)
		if err := store.RecordCertificate(ctx, db, store.CertificateRecord{DNSName: "web.example.com", SHA256: info.GetSha256(), Info: marshalInfo(info)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.StartOrder(ctx, db, "new.example.com", false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordACMEEvent(ctx, db, store.ACMEEvent{DNSName: "stuck.example.com", Error: "timeout"}); err != nil {
		t.Fatal(err)
	}
}

// checkLastFailure makes sure that only the name with a failed newest order has a last failure.
func checkLastFailure(t *testing.T, entries map[string]*api.CertificateEntry) {
	t.Helper()
	if got := entries["stuck.example.com"].GetLastFailure().GetError(); got != "timeout" {
		t.Errorf("stuck.example.com last failure = %q, want timeout", got)
	}
	if entries["web.example.com"].GetLastFailure() != nil {
		t.Errorf("web.example.com has a last failure, want none")
	}
}
