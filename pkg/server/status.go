package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
)

// maxStatuses is the largest number of statuses in one report.
const maxStatuses = 100

// checkRequest asks a machine to check a certificate now. It goes to all replicas, because any
// replica can have the renewal stream of the machine.
type checkRequest struct {
	ID        string `json:"id"`
	MachineID string `json:"machine_id"`
	DNSName   string `json:"dns_name"`
}

// machineChecks sends check requests to the machines and tells the waiting admin call when the
// answer is in the database.
type machineChecks struct {
	streams *renewalSubscriptions
	// notify sends a notification to all replicas.
	notify func(ctx context.Context, channel, payload string) error

	mu      sync.Mutex
	waiters map[string]chan struct{}
}

// request sends a check request for dnsName to the machine. The returned channel closes when the
// answer is in the database. The caller must call the returned function when it stops waiting.
func (c *machineChecks) request(ctx context.Context, machineID, dnsName string) (<-chan struct{}, func(), error) {
	req := checkRequest{ID: rand.Text(), MachineID: machineID, DNSName: dnsName}
	done := make(chan struct{})
	c.mu.Lock()
	if c.waiters == nil {
		c.waiters = map[string]chan struct{}{}
	}
	c.waiters[req.ID] = done
	c.mu.Unlock()
	stop := func() {
		c.mu.Lock()
		delete(c.waiters, req.ID)
		c.mu.Unlock()
	}
	payload, _ := json.Marshal(req)
	if err := c.notify(ctx, store.ChannelCheck, string(payload)); err != nil {
		stop()
		return nil, nil, err
	}
	return done, stop, nil
}

// finish tells the replica that waits for the check id that the answer is in the database.
func (c *machineChecks) finish(ctx context.Context, id string) error {
	return c.notify(ctx, store.ChannelCheckDone, id)
}

func (c *machineChecks) done(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch, ok := c.waiters[id]; ok {
		close(ch)
		delete(c.waiters, id)
	}
}

// reconcile tells the streams of the machine on all replicas to ask for their certificates again.
// An empty machineID means all machines.
func (c *machineChecks) reconcile(ctx context.Context, machineID string) error {
	payload, _ := json.Marshal(reconcileRequest{MachineID: machineID})
	return c.notify(ctx, store.ChannelReconcile, string(payload))
}

// reconcileRequest asks the machine to get its certificates again.
type reconcileRequest struct {
	MachineID string `json:"machine_id"`
}

// handle takes the notifications of all replicas.
func (c *machineChecks) handle(channel, payload string) {
	switch channel {
	case store.ChannelRenewed:
		c.streams.deliver(payload)
	case store.ChannelCheck:
		var req checkRequest
		if json.Unmarshal([]byte(payload), &req) == nil {
			c.streams.deliverCheck(req.MachineID, req.DNSName, req.ID)
		}
	case store.ChannelCheckDone:
		c.done(payload)
	case store.ChannelReconcile:
		var req reconcileRequest
		if json.Unmarshal([]byte(payload), &req) == nil {
			c.streams.deliverReconcile(req.MachineID)
		}
	}
}

// ReportStatus records the state of the certificates on the machine of the call. If the report
// answers a check request, it tells the replica that waits for the answer.
func (s *IssuerService) ReportStatus(ctx context.Context, req *api.ReportStatusRequest) (*api.ReportStatusResponse, error) {
	m, ok := machineFrom(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "the call has no machine")
	}
	if len(req.GetStatuses()) > maxStatuses {
		return nil, status.Errorf(codes.InvalidArgument, "a report can have not more than %d statuses", maxStatuses)
	}
	// A machine reports only the names that it can have, so it cannot fill the table.
	pol, err := s.policy.current(ctx)
	if err != nil {
		s.logger.ErrorContext(ctx, "cannot load the policy", "machine_id", m.ID, "error", err)
		return nil, status.Error(codes.Unavailable, "cannot authorize the DNS names")
	}
	statuses := make([]store.CertificateStatus, 0, len(req.GetStatuses()))
	for _, st := range req.GetStatuses() {
		name := renewalName(st.GetDnsName())
		if !validDNSName(name) {
			return nil, status.Errorf(codes.InvalidArgument, "%q is not a valid DNS name", st.GetDnsName())
		}
		can, allowErr := pol.allowed(ctx, m, name, peerIP(ctx))
		if allowErr != nil {
			s.logger.ErrorContext(ctx, "cannot authorize the DNS name", "machine_id", m.ID, "error", allowErr)
			return nil, status.Error(codes.Unavailable, "cannot authorize the DNS names")
		}
		if !can {
			s.logger.WarnContext(ctx, "ignored the status of a name that the machine cannot have", "machine_id", m.ID, "dns_name", name)
			continue
		}
		statuses = append(statuses, store.CertificateStatus{
			MachineID: m.ID, DNSName: name,
			Delivered: marshalInfo(st.GetDelivered()), CheckAddress: clip(st.GetCheckAddress()),
			Served: marshalInfo(st.GetServed()), CheckError: clip(st.GetCheckError()),
		})
	}
	if err = store.ReportStatus(ctx, s.db, statuses); err != nil {
		s.logger.ErrorContext(ctx, "cannot record the status", "machine_id", m.ID, "error", err)
		return nil, status.Error(codes.Unavailable, "cannot record the status")
	}
	if id := req.GetCheckId(); id != "" {
		if err = s.checks.finish(ctx, id); err != nil {
			s.logger.WarnContext(ctx, "cannot tell the replicas about the answer to a check", "machine_id", m.ID, "error", err)
		}
	}
	return &api.ReportStatusResponse{}, nil
}

// marshalInfo returns info as protojson, or nil if info is nil.
func marshalInfo(info *api.CertificateInfo) json.RawMessage {
	if info == nil {
		return nil
	}
	data, _ := protojson.Marshal(info) // A message without Any fields always marshals.
	return data
}

// unmarshalInfo returns the CertificateInfo in data, or nil if data is empty or not valid.
func unmarshalInfo(data json.RawMessage) *api.CertificateInfo {
	if len(data) == 0 {
		return nil
	}
	info := &api.CertificateInfo{}
	if err := protojson.Unmarshal(data, info); err != nil {
		return nil
	}
	return info
}

// toAPIStatus returns s for the admin API.
func toAPIStatus(s store.CertificateStatus) *api.CertificateStatus {
	return &api.CertificateStatus{
		DnsName: s.DNSName, Delivered: unmarshalInfo(s.Delivered), CheckAddress: s.CheckAddress,
		Served: unmarshalInfo(s.Served), CheckError: s.CheckError, Reported: s.Reported.Unix(),
	}
}

// toAPIPause returns p for the admin API.
func toAPIPause(p store.ACMEPause) *api.AcmePause {
	return &api.AcmePause{DnsName: p.DNSName, Until: p.Until.Unix(), Failures: int32(p.Failures), Reason: p.Reason} //nolint:gosec // A small count.
}

// toAPIOrder returns o for the admin API.
func toAPIOrder(o store.ACMEOrder) *api.AcmeOrder {
	return &api.AcmeOrder{DnsName: o.DNSName, Renewal: o.Renewal, Started: o.Started.Unix()}
}

// toAPIFailure returns the failed order e for the admin API.
func toAPIFailure(e store.ACMEEvent) *api.AcmeFailure {
	return &api.AcmeFailure{Time: e.Time.Unix(), DnsName: e.DNSName, Renewal: e.Renewal, Error: e.Error, Problem: e.Problem}
}
