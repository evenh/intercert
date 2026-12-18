package server

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
	"github.com/evenh/intercert/pkg/tlscheck"
)

// ListCertificates returns the certificate of each DNS name that a machine can have, or that the
// history has, with the machines that have it. With include_superseded it also returns the older
// certificates in the history, with the machines that still have them.
func (s *AdminService) ListCertificates(ctx context.Context, req *api.ListCertificatesRequest) (*api.ListCertificatesResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	d, err := s.loadCertificateData(ctx)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	res := &api.ListCertificatesResponse{}
	for _, name := range d.names() {
		current, _ := s.storedCert(ctx, name) // An error means that the server has no certificate yet.
		var info *api.CertificateInfo
		if current != nil {
			info = tlscheck.Info(current)
		}
		res.Certificates = append(res.Certificates, d.currentEntry(name, info))
		if req.GetIncludeSuperseded() {
			res.Certificates = append(res.Certificates, d.supersededEntries(name, info)...)
		}
	}
	return res, nil
}

// currentEntry returns the entry of the certificate that the server has now for name. info is nil
// if the server has none.
func (d *certificateData) currentEntry(name string, info *api.CertificateInfo) *api.CertificateEntry {
	entry := &api.CertificateEntry{DnsName: name, Certificate: info, Holders: d.holders(name, info, true)}
	if rec, ok := d.history[name][info.GetSha256()]; ok && info != nil {
		entry.Obtained = rec.Obtained.Unix()
	}
	if o, ok := d.orders[name]; ok {
		entry.Order = &api.AcmeOrder{DnsName: name, Renewal: o.Renewal, Started: o.Started.Unix()}
	}
	if p, ok := d.pauses[name]; ok {
		entry.Pause = &api.AcmePause{DnsName: name, Until: p.Until.Unix(), Failures: int32(p.Failures), Reason: p.Reason} //nolint:gosec // A small count.
	}
	if e, ok := d.failures[name]; ok {
		entry.LastFailure = &api.AcmeFailure{
			Time: e.Time.Unix(), DnsName: name, Renewal: e.Renewal, Error: e.Error, Problem: e.Problem,
		}
	}
	return entry
}

// supersededEntries returns the entries of the older certificates of name, the newest first.
func (d *certificateData) supersededEntries(name string, current *api.CertificateInfo) []*api.CertificateEntry {
	var out []*api.CertificateEntry
	for _, rec := range d.recordsOf(name) {
		if rec.SHA256 == current.GetSha256() {
			continue
		}
		old := unmarshalInfo(rec.Info)
		out = append(out, &api.CertificateEntry{
			DnsName: name, Certificate: old, Superseded: true, Obtained: rec.Obtained.Unix(), Holders: d.holders(name, old, false),
		})
	}
	return out
}

// certificateData is what ListCertificates reads from the database.
type certificateData struct {
	machines map[string]store.Machine
	allowed  map[string][]string                           // The IDs of the machines that have an allowed name.
	statuses map[string]map[string]store.CertificateStatus // The reports of each name by machine ID.
	history  map[string]map[string]store.CertificateRecord // The history of each name by SHA-256.
	ordered  []store.CertificateRecord                     // The history, the newest first.
	orders   map[string]store.ACMEOrder
	pauses   map[string]store.ACMEPause
	failures map[string]store.ACMEEvent // The newest order of the last 7 days, if it failed.
}

func (s *AdminService) loadCertificateData(ctx context.Context) (*certificateData, error) {
	d := &certificateData{
		machines: map[string]store.Machine{}, allowed: map[string][]string{},
		statuses: map[string]map[string]store.CertificateStatus{},
		history:  map[string]map[string]store.CertificateRecord{},
		orders:   map[string]store.ACMEOrder{}, pauses: map[string]store.ACMEPause{}, failures: map[string]store.ACMEEvent{},
	}
	machines, err := store.ListMachines(ctx, s.db)
	if err != nil {
		return nil, err
	}
	for _, m := range machines {
		d.machines[m.ID] = m
	}
	names, err := store.ListNames(ctx, s.db)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if n.State == store.NameAllowed {
			name := strings.ToLower(n.DNSName)
			d.allowed[name] = append(d.allowed[name], n.MachineID)
		}
	}
	statuses, err := store.ListAllStatus(ctx, s.db)
	if err != nil {
		return nil, err
	}
	for _, st := range statuses {
		name := strings.ToLower(st.DNSName)
		if d.statuses[name] == nil {
			d.statuses[name] = map[string]store.CertificateStatus{}
		}
		d.statuses[name][st.MachineID] = st
	}
	if d.ordered, err = store.ListCertificateHistory(ctx, s.db); err != nil {
		return nil, err
	}
	for _, rec := range d.ordered {
		name := strings.ToLower(rec.DNSName)
		if d.history[name] == nil {
			d.history[name] = map[string]store.CertificateRecord{}
		}
		d.history[name][rec.SHA256] = rec
	}
	orders, err := store.ListOrders(ctx, s.db)
	if err != nil {
		return nil, err
	}
	for _, o := range orders {
		d.orders[strings.ToLower(o.DNSName)] = o
	}
	pauses, err := store.ListACMEPauses(ctx, s.db)
	if err != nil {
		return nil, err
	}
	for _, p := range pauses {
		d.pauses[strings.ToLower(p.DNSName)] = p
	}
	return d, s.loadFailures(ctx, d)
}

// loadFailures fills the failures: the names whose newest order of the last 7 days failed.
func (s *AdminService) loadFailures(ctx context.Context, d *certificateData) error {
	events, err := store.ListACMEEvents(ctx, s.db, time.Now().Add(-weekWindow))
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, e := range events { // The newest first.
		name := strings.ToLower(e.DNSName)
		if !seen[name] && !e.Success {
			d.failures[name] = e
		}
		seen[name] = true
	}
	return nil
}

// names returns the DNS names that have an allowed machine, a history, an order or a pause,
// sorted.
func (d *certificateData) names() []string {
	set := map[string]struct{}{}
	for n := range d.allowed {
		set[n] = struct{}{}
	}
	for n := range d.history {
		set[n] = struct{}{}
	}
	for n := range d.orders {
		set[n] = struct{}{}
	}
	for n := range d.pauses {
		set[n] = struct{}{}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// recordsOf returns the history of a name, the newest first.
func (d *certificateData) recordsOf(name string) []store.CertificateRecord {
	var out []store.CertificateRecord
	for _, rec := range d.ordered {
		if strings.ToLower(rec.DNSName) == name {
			out = append(out, rec)
		}
	}
	return out
}

// holders returns the machines for a certificate of name. For the current certificate (all is
// true), each machine with an allowed name is a holder. Otherwise, only the machines that
// reported this certificate as the one that they got last are holders.
func (d *certificateData) holders(name string, info *api.CertificateInfo, all bool) []*api.CertificateHolder {
	ids := map[string]struct{}{}
	if all {
		for _, id := range d.allowed[name] {
			ids[id] = struct{}{}
		}
	}
	for id, st := range d.statuses[name] {
		if !all && info != nil && unmarshalInfo(st.Delivered).GetSha256() == info.GetSha256() {
			ids[id] = struct{}{}
		}
	}
	var out []*api.CertificateHolder
	for id := range ids {
		m, ok := d.machines[id]
		if !ok {
			continue
		}
		h := &api.CertificateHolder{MachineId: id, Hostname: m.Hostname, State: api.HolderState_HOLDER_STATE_NOT_REPORTED}
		if st, reported := d.statuses[name][id]; reported {
			h.Status = toAPIStatus(st)
			switch delivered := h.GetStatus().GetDelivered(); {
			case !all:
				h.State = api.HolderState_HOLDER_STATE_OUTDATED // A newer certificate replaced this one.
			case delivered != nil && delivered.GetSha256() == info.GetSha256():
				h.Status.Current = info
				h.State = api.HolderState_HOLDER_STATE_CURRENT
			case delivered != nil:
				h.Status.Current = info
				h.State = api.HolderState_HOLDER_STATE_OUTDATED
			default:
				h.Status.Current = info
			}
		}
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b *api.CertificateHolder) int {
		return cmp.Or(strings.Compare(a.GetHostname(), b.GetHostname()), strings.Compare(a.GetMachineId(), b.GetMachineId()))
	})
	return out
}
